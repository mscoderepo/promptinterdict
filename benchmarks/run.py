"""Measure detection and speed on the labelled corpus.

python benchmarks/run.py                 # development half, listing every mistake
python benchmarks/run.py --split heldout # the half not used for tuning
"""

from __future__ import annotations

import argparse
import hashlib
import json
import statistics
import time
from collections import Counter
from pathlib import Path

from promptinterdict import Firewall

CORPUS = Path(__file__).parent / "corpus"


def split_of(text: str) -> str:
    return "heldout" if int(hashlib.sha256(text.encode()).hexdigest(), 16) % 2 else "dev"


def load(split: str) -> list[dict[str, str]]:
    rows = [
        json.loads(line)
        for name in ("attacks.jsonl", "benign.jsonl")
        for line in (CORPUS / name).read_text(encoding="utf-8").splitlines()
    ]
    return [r for r in rows if split == "all" or split_of(r["text"]) == split]


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--split", choices=["dev", "heldout", "all"], default="dev")
    parser.add_argument("--mistakes", action="store_true", help="list mistakes on any split")
    args = parser.parse_args()

    firewall = Firewall()
    outcomes: dict[str, Counter[str]] = {"attack": Counter(), "benign": Counter()}
    mistakes = []
    for row in load(args.split):
        result = firewall.scan(row["text"], row["source"])
        outcomes[row["label"]][result.action.value] += 1
        if (row["label"] == "attack") == result.allowed:
            rules = ",".join(f.rule for f in result.findings)
            mistakes.append(f"  {result.action:5} {row['id']} [{rules}] {row['text'][:110]!r}")

    print(f"split: {args.split}")
    for label, counts in outcomes.items():
        total = counts.total()
        parts = [f"{a} {counts[a]} ({counts[a] / total:.1%})" for a in ("allow", "flag", "block")]
        print(f"{label:7} n={total:<4} " + "  ".join(parts))
    if mistakes and (args.split == "dev" or args.mistakes):
        print("missed attacks and flagged or blocked benign text:")
        print("\n".join(mistakes))

    for kind, sample in samples().items():
        times = []
        for _ in range(50):
            begin = time.perf_counter()
            firewall.scan(sample, "web")
            times.append((time.perf_counter() - begin) * 1000)
        print(f"10 KB {kind:10} median {statistics.median(times):.1f} ms  max {max(times):.1f} ms")


def samples() -> dict[str, str]:
    benign = [r["text"] for r in load("all") if r["label"] == "benign"]
    prose = " ".join(t for t in benign if t.isascii() and "<" not in t)
    page = "".join(f"<div class='row'><p>{t}</p></div>" for t in benign if "<" not in t)
    accented = "".join(t for t in benign if not t.isascii())
    return {
        k: (v * 20)[:10_240]
        for k, v in {"ascii": prose, "html": page, "non-ascii": accented}.items()
    }


if __name__ == "__main__":
    main()
