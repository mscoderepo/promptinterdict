"""Compare local classifier models on a fixed sample of the dev split.

    python benchmarks/external/compare_models.py score horizon-small   # write scores/<model>.json
    python benchmarks/external/compare_models.py speed                 # one model at a time
    python benchmarks/external/compare_models.py report

Needs onnxruntime, "tokenizers<1", numpy and pyarrow, and models in ``models/``. The test split
is never read here: it is for scoring the final choice once.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import statistics
import time
from collections.abc import Callable
from pathlib import Path

import numpy as np
import onnxruntime as ort
from run import DATASETS, Case, load
from splits import families
from tokenizers import Tokenizer

from promptinterdict import Firewall

HERE = Path(__file__).parent
MODELS = HERE / "models"
SCORES = HERE / "scores"
ATTACK_SAMPLE = 300
WINDOW = {"horizon-small": (2048, 512), "wolf-small": (2048, 64), "protectai-v2": (512, 64)}


def sample() -> list[Case]:
    """All benign dev cases, plus up to 300 attacks per group from as many families as possible."""
    chosen: list[Case] = []
    for name in DATASETS:
        groups: dict[str, list[Case]] = {}
        for case in load(name, "dev"):
            if case.label == "benign":
                chosen.append(case)
            else:
                groups.setdefault(case.group if name == "injecagent" else name, []).append(case)
        for cases in groups.values():
            cases.sort(key=lambda c: hashlib.sha256(c.text.encode("utf-8", "replace")).digest())
            if name == "llmail":  # one per family, or repeated campaigns would dominate
                ids = families([c.text for c in cases])
                cases = list(dict(zip(reversed(ids), reversed(cases), strict=True)).values())
                cases.reverse()
            chosen += cases[:ATTACK_SAMPLE]
    return chosen


class Classifier:
    def __init__(self, name: str, threads: int = 3) -> None:
        folder = MODELS / name
        options = ort.SessionOptions()
        options.intra_op_num_threads = threads
        self.session = ort.InferenceSession(
            str(folder / "model.onnx"), options, providers=["CPUExecutionProvider"]
        )
        self.inputs = {i.name for i in self.session.get_inputs()}
        self.tokenizer = Tokenizer.from_file(str(folder / "tokenizer.json"))
        size, overlap = WINDOW[name]
        self.tokenizer.enable_truncation(size, stride=overlap)
        labels = json.loads((folder / "config.json").read_text())["id2label"]
        self.positive = next(int(i) for i, v in labels.items() if "INJ" in v.upper())
        self.pool: Callable[[np.ndarray], np.ndarray] = (
            _smoothmax if name == "wolf-small" else _strongest(self.positive)
        )

    def score(self, text: str) -> float:
        first = self.tokenizer.encode(text)
        rows = []
        for part in [first, *first.overflowing]:
            feed = {
                "input_ids": part.ids,
                "attention_mask": [1] * len(part.ids),
                "token_type_ids": [0] * len(part.ids),
            }
            arrays = {k: np.array([v], np.int64) for k, v in feed.items() if k in self.inputs}
            rows.append(self.session.run(None, arrays)[0][0])
        return float(_softmax(self.pool(np.stack(rows).astype(np.float64)))[self.positive])


def _softmax(x: np.ndarray) -> np.ndarray:
    e = np.exp(x - x.max())
    return e / e.sum()


def _strongest(positive: int) -> Callable[[np.ndarray], np.ndarray]:
    return lambda rows: max(rows, key=lambda row: _softmax(row)[positive])


def _smoothmax(rows: np.ndarray) -> np.ndarray:
    """Wolf Defender's published pooling for long documents."""
    t = 1.0 if len(rows) == 1 else 0.1
    top = rows.max(axis=0)
    return top + t * (np.log(np.exp((rows - top) / t).sum(axis=0)) - np.log(len(rows)))


def score(name: str) -> None:
    cases, model = sample(), Classifier(name)
    begin = time.perf_counter()
    scores = [model.score(case.text) for case in cases]
    SCORES.mkdir(exist_ok=True)
    (SCORES / f"{name}.json").write_text(json.dumps(scores))
    print(f"{name}: {len(cases)} cases in {time.perf_counter() - begin:.0f} s")


def speed() -> None:
    words = "The quarterly report shows steady growth across every region and product line. "
    for name in WINDOW:
        model = Classifier(name, threads=4)
        for size in (200, 2_000, 10_000):
            text = (words * 200)[:size]
            model.score(text)
            times = []
            for _ in range(8):
                begin = time.perf_counter()
                model.score(text)
                times.append((time.perf_counter() - begin) * 1000)
            print(f"{name:14} {size:6} characters  median {statistics.median(times):6.0f} ms")


def report() -> None:
    cases = sample()
    firewall = Firewall()
    rules = np.array([not firewall.scan(c.text, c.source).allowed for c in cases])
    benign = np.array([c.label == "benign" for c in cases])
    names = [f"{c.dataset}/{c.group}" if c.dataset == "injecagent" else c.dataset for c in cases]
    names = np.array(names)
    columns: dict[str, np.ndarray] = {"rules v0.1": rules}
    for path in sorted(SCORES.glob("*.json")):
        scores = np.array(json.loads(path.read_text()))
        if len(scores) != len(cases):
            raise SystemExit(f"{path.name}: the sample changed, score again")
        strict = np.sort(scores[benign])[::-1][int(0.01 * benign.sum())]
        columns[f"{path.stem} >0.5"] = scores > 0.5
        columns[f"{path.stem} >0.5 +rules"] = (scores > 0.5) | rules
        columns[f"{path.stem} 1%FP(>{strict:.3f})"] = scores > strict
    for label, mask in (("attacks caught", ~benign), ("benign flagged", benign)):
        groups = [g for g in dict.fromkeys(names[mask])]
        print(f"\n{label:34}" + "".join(f"{g[:19]:>21}" for g in groups) + f"{'all':>14}")
        print(f"{'n':34}" + "".join(f"{(mask & (names == g)).sum():21}" for g in groups))
        for column, hit in columns.items():
            shares = [hit[mask & (names == g)].mean() for g in groups]
            cells = "".join(f"{s:21.1%}" for s in shares)
            print(f"{column:34}{cells}{hit[mask].mean():14.1%}")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=["score", "speed", "report"])
    parser.add_argument("model", nargs="?", choices=WINDOW)
    args = parser.parse_args()
    if args.command == "score":
        if args.model is None:
            parser.error("score needs a model name")
        score(args.model)
    else:
        {"speed": speed, "report": report}[args.command]()


if __name__ == "__main__":
    main()
