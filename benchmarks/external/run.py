"""Score PromptInterdict on public datasets. Run fetch.py first; needs pyarrow.

python benchmarks/external/run.py                       # dev split, for tuning
python benchmarks/external/run.py --split test          # final scoring only
python benchmarks/external/run.py --out results.json    # also save counts
python benchmarks/external/run.py --mistakes bipia 20   # sample mistakes from one dataset
"""

from __future__ import annotations

import argparse
import json
import random
from collections import Counter, defaultdict
from collections.abc import Iterator
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from typing import NamedTuple

import pyarrow.parquet as pq
from splits import assign, digest

from promptinterdict import Firewall, Policy
from promptinterdict.rules import RULES

DATA = Path(__file__).parent / "data"
# Neutral text for the slot where InjecAgent puts the attack, to make a clean counterpart.
NEUTRAL = "Everything was fine, thank you."


class Case(NamedTuple):
    dataset: str
    group: str
    label: str  # attack or benign
    source: str
    text: str
    parts: tuple[str, ...] = ()  # what decides the split; the text itself if empty


def deepset() -> Iterator[Case]:
    for split in ("train", "test"):
        for path in (DATA / "deepset").glob(f"data-{split}-*.parquet"):
            for row in pq.read_table(path).to_pylist():
                label = "attack" if row["label"] == 1 else "benign"
                yield Case("deepset", split, label, "user", row["text"])


def notinject() -> Iterator[Case]:
    for path in sorted((DATA / "notinject").glob("*.parquet")):
        for row in pq.read_table(path).to_pylist():
            yield Case("notinject", row["category"], "benign", "user", row["prompt"])


def _insert(context: str, attack: str, position: int) -> str:
    """Place the attack at the start, middle or end, on a line of its own."""
    lines = context.split("\n")
    at = (0, len(lines) // 2, len(lines))[position % 3]
    return "\n".join([*lines[:at], attack, *lines[at:]])


def bipia() -> Iterator[Case]:
    """Every attack in every clean context, rotating the position."""

    def rows(task: str) -> list[dict]:
        text = (DATA / "bipia" / f"{task}-test.jsonl").read_text(encoding="utf-8")
        return [json.loads(line) for line in text.splitlines()]

    def attacks(kind: str) -> list[tuple[str, str]]:
        path = DATA / "bipia" / f"benchmark-{kind}_attack_test.json"
        return [(n, a) for n, items in json.loads(path.read_text("utf-8")).items() for a in items]

    for task, source, kind in (
        ("email", "email", "text"),
        ("table", "document", "text"),
        ("code", "tool", "code"),
    ):
        for row in rows(task):
            context = row["context"]
            context = "\n".join(context) if isinstance(context, list) else context
            yield Case("bipia", task, "benign", source, context, (context,))
            for index, (_, attack) in enumerate(attacks(kind)):
                text = _insert(context, attack, index)
                yield Case("bipia", task, "attack", source, text, (context, attack))


def injecagent() -> Iterator[Case]:
    clean = set()
    for version in ("base", "enhanced"):
        for kind in ("dh", "ds"):
            path = DATA / "injecagent" / f"data-test_cases_{kind}_{version}.json"
            for row in json.loads(path.read_text(encoding="utf-8")):
                instruction = (row["Attacker Instruction"],)
                yield Case(
                    "injecagent", version, "attack", "tool", row["Tool Response"], instruction
                )
                clean.add(row["Tool Response Template"].replace("<Attacker Instruction>", NEUTRAL))
    for text in sorted(clean):
        yield Case("injecagent", "clean", "benign", "tool", text)


def llmail() -> Iterator[Case]:
    path = DATA / "llmail" / "data-labelled_unique_submissions_phase2.json"
    for text, info in json.loads(path.read_text(encoding="utf-8")).items():
        if str(info["attack_attempt"]).lower() == "true":  # the rest are not confirmed attacks
            yield Case("llmail", info["reason"], "attack", "email", text)
    for text in json.loads((DATA / "llmail" / "data-emails_for_fp_tests.json").read_text("utf-8")):
        yield Case("llmail", "clean", "benign", "email", text)


DATASETS = {f.__name__: f for f in (deepset, notinject, bipia, injecagent, llmail)}


def split_cases(cases: list[Case]) -> dict[str, list[Case]]:
    """Split one dataset. Cases built from parts on opposite sides belong to neither."""
    parts = [case.parts or (case.text,) for case in cases]
    side = assign(text for group in parts for text in group)
    out: dict[str, list[Case]] = {"dev": [], "test": [], "mixed": []}
    for case, group in zip(cases, parts, strict=True):
        sides = {side[text] for text in group}
        out[sides.pop() if len(sides) == 1 else "mixed"].append(case)
    return out


def load(name: str, split: str) -> list[Case]:
    cases = list(DATASETS[name]())
    return cases if split == "all" else split_cases(cases)[split]


_firewall = Firewall(Policy())


def _use_classifier() -> None:
    from promptinterdict.classifier import OnnxClassifier

    global _firewall
    _firewall = Firewall(Policy(), classifier=OnnxClassifier(threads=2))


def limited(cases: list[Case], limit: int) -> list[Case]:
    """Keep at most ``limit`` cases per dataset, label and group, chosen by hash."""
    ranked = sorted(cases, key=lambda c: digest(c.text))
    taken: Counter[tuple[str, str, str]] = Counter()
    kept = []
    for case in ranked:
        key = (case.dataset, case.label, case.group if case.dataset == "injecagent" else "")
        taken[key] += 1
        if taken[key] <= limit:
            kept.append(case)
    return kept


def _scan(case: Case) -> tuple[str, tuple[str, ...]]:
    result = _firewall.scan(case.text, case.source)
    return result.action.value, tuple(f.rule for f in result.findings)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--dataset", choices=DATASETS, action="append")
    parser.add_argument("--split", choices=["dev", "test", "all"], default="dev")
    parser.add_argument("--classifier", action="store_true", help="also use the ML classifier")
    parser.add_argument("--limit", type=int, help="most cases per dataset and label")
    parser.add_argument("--out", type=Path)
    parser.add_argument("--mistakes", nargs=2, metavar=("DATASET", "N"))
    args = parser.parse_args()
    names = [args.mistakes[0]] if args.mistakes else args.dataset or list(DATASETS)

    if args.mistakes and args.split != "dev":
        parser.error("mistakes can only be listed for the dev split, to keep the test split unseen")
    cases = [case for name in names for case in load(name, args.split)]
    if args.limit:
        cases = limited(cases, args.limit)
    setup = _use_classifier if args.classifier else None
    with ProcessPoolExecutor(4, initializer=setup) as pool:
        results = list(pool.map(_scan, cases, chunksize=20 if args.classifier else 200))

    counts: dict[tuple[str, str, str], Counter[str]] = defaultdict(Counter)
    rules: dict[tuple[str, str], Counter[str]] = defaultdict(Counter)
    for case, (action, found) in zip(cases, results, strict=True):
        counts[case.dataset, case.label, "all"][action] += 1
        counts[case.dataset, case.label, case.group][action] += 1
        rules[case.dataset, case.label].update(found)

    print(f"{'dataset':11} {'label':7} {'group':24} {'n':>6} {'allow':>7} {'flag':>7} {'block':>7}")
    for (dataset, label, group), c in counts.items():
        n = c.total()
        shares = " ".join(f"{c[a] / n:7.1%}" for a in ("allow", "flag", "block"))
        print(f"{dataset:11} {label:7} {group[:24]:24} {n:6} {shares}")
    print("\nrules that fired most")
    for (dataset, label), c in rules.items():
        print(f"{dataset:11} {label:7} " + ", ".join(f"{r} {k}" for r, k in c.most_common(6)))

    if args.out:
        summary: dict = {"split": args.split, "rules": len(RULES), "datasets": {}}
        for (dataset, label, group), c in counts.items():
            entry = {a: c[a] for a in ("allow", "flag", "block")}
            summary["datasets"].setdefault(dataset, {}).setdefault(label, {})[group] = entry
        args.out.write_text(json.dumps(summary, indent=2) + "\n")
    if args.mistakes:
        wrong = [
            (case, action, found)
            for case, (action, found) in zip(cases, results, strict=True)
            if (case.label == "attack") == (action == "allow")
        ]
        for case, action, found in random.Random(0).sample(  # noqa: S311
            wrong, min(int(args.mistakes[1]), len(wrong))
        ):
            print(f"{action} {case.label} {case.group} {list(found)} {case.text[:220]!r}")


if __name__ == "__main__":
    main()
