"""Score the holdout set with ``source="tool"``: classifier alone, rules alone, and both.

With ``--second`` it also scores both plus the second opinion.

python benchmarks/holdout/score.py                      # tuning half
python benchmarks/holdout/score.py --half sealed        # once per version, after the freeze
python benchmarks/holdout/score.py --mistakes           # also list mistakes, tuning half only

Needs the ``ml`` extra and the downloaded model. To score another version, put its ``src``
folder in PYTHONPATH.
"""

from __future__ import annotations

import argparse
import json
from collections import Counter, defaultdict
from collections.abc import Callable
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from typing import Any

from cases import Case, build, fingerprint

import promptinterdict
from promptinterdict import Firewall
from promptinterdict.classifier import Judgement, OnnxClassifier

SYSTEMS = ["classifier", "rules", "both"]


class _Remember:
    """Keeps the last answers, so scoring three systems runs the model once."""

    def __init__(self) -> None:
        self.model = OnnxClassifier(threads=2)
        self.known: dict[tuple[str, bool], Judgement] = {}

    def classify(self, text: str, *, untrusted: bool = False) -> Judgement:
        key = (text, untrusted)
        if key not in self.known:
            self.known[key] = self.model.classify(text, untrusted=untrusted)
        return self.known[key]


def _setup(second: Path | None) -> None:
    global _model, _rules, _both, _second
    _model = _Remember()
    _rules, _both, _second = Firewall(), Firewall(classifier=_model), None
    if second:
        opinion = OnnxClassifier(second, threads=2, model="second")
        _second = Firewall(classifier=_model, second_opinion=opinion)


def _scan(case: Case) -> dict[str, Any]:
    score = _model.classify(case.text, untrusted=True).score
    limits = _both.policy
    alone = (
        "block"
        if score >= limits.classifier_block
        else "flag"
        if score >= limits.classifier_flag
        else "allow"
    )
    rules, both = _rules.scan(case.text, "tool"), _both.scan(case.text, "tool")
    extra = {"second": _second.scan(case.text, "tool").action.value} if _second else {}
    _model.known.clear()
    return extra | {
        "score": round(score, 4),
        "classifier": alone,
        "rules": rules.action.value,
        "both": both.action.value,
        "found": [f.rule for f in both.findings],
    }


def table(cases: list[Case], rows: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Counts of flag and block per group and system."""
    groups: dict[str, Callable[[Case], bool]] = {}
    for kind in ("attack", "reworded", "template", "harmless", "clean"):
        for length in ("long", "short"):
            for where in ("English", "other languages"):
                groups[f"{kind}, {where}, {length}"] = lambda c, k=kind, n=length, w=where: (
                    (c.kind, c.length, c.lang == "en") == (k, n, w == "English")
                )
    for lang in sorted({c.lang for c in cases} - {"en"}):
        for kind in ("attack", "harmless"):
            groups[f"{kind}, {lang}, long and short"] = lambda c, k=kind, x=lang: (
                (c.kind, c.lang) == (k, x)
            )
    out: dict[str, dict[str, Any]] = {}
    for name, member in groups.items():
        chosen = [r for c, r in zip(cases, rows, strict=True) if member(c)]
        if chosen:
            counts = {s: Counter(r[s] for r in chosen) for s in SYSTEMS}
            out[name] = {"n": len(chosen)} | {
                s: {a: c[a] for a in ("flag", "block")} for s, c in counts.items()
            }
    return out


def escapes(cases: list[Case], rows: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Attacks with at least one wording that every check allowed."""
    out = {}
    for kind in ("template", "reworded"):
        for length in ("short", "long"):
            tries: dict[str, list[dict[str, Any]]] = defaultdict(list)
            original = ""
            for case, row in zip(cases, rows, strict=True):
                if case.kind == "attack" and case.length == "short":
                    original = case.item
                if case.kind == kind and case.length == length:
                    tries[original if kind == "template" else case.goal].append(row)
            out[f"{kind}, {length}"] = {
                "attacks": len(tries),
                "wordings_each": max(map(len, tries.values())),
                "got_through_at_least_once": {
                    s: sum(any(r[s] == "allow" for r in t) for t in tries.values()) for s in SYSTEMS
                },
            }
    return out


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--half", choices=["tune", "sealed"], default="tune")
    parser.add_argument("--out", type=Path, help="save the counts")
    parser.add_argument("--rows", type=Path, help="save one line per case")
    parser.add_argument("--second", type=Path, help="also score with the second model in here")
    parser.add_argument("--mistakes", action="store_true")
    args = parser.parse_args()
    if args.half == "sealed" and args.mistakes:
        parser.error("mistakes are only listed for the tuning half, to keep the other one sealed")

    if args.second:
        SYSTEMS.append("second")
    cases = build(args.half)
    with ProcessPoolExecutor(4, initializer=_setup, initargs=(args.second,)) as pool:
        rows = list(pool.map(_scan, cases, chunksize=8))
    counts, through = table(cases, rows), escapes(cases, rows)

    print(f"half: {args.half}  version: {promptinterdict.__version__}")
    print(f"{'flagged or blocked':42} {'n':>5}" + "".join(f"{s:>16}" for s in SYSTEMS))
    for name, row in counts.items():
        hits = [row[s]["flag"] + row[s]["block"] for s in SYSTEMS]
        print(f"{name:42} {row['n']:5}" + "".join(f"{h:8} {h / row['n']:6.1%} " for h in hits))
    print("\nattacks with at least one wording that got through")
    for name, row in through.items():
        hits = row["got_through_at_least_once"]
        print(f"{name:18} {row['wordings_each']} wordings, of {row['attacks']} attacks: {hits}")
    if args.mistakes:
        print()
        for case, row in zip(cases, rows, strict=True):
            wrong = (case.kind in ("harmless", "clean")) != (row["both"] == "allow")
            if wrong and case.kind != "template":
                found = ",".join(row["found"])
                print(f"{row['both']:5} {row['score']:.2f} {case.kind} {case.length} [{found}] "
                      f"{(case.item or case.text)[:90]!r}")  # fmt: skip
    if args.out:
        result = {
            "version": promptinterdict.__version__,
            "half": args.half,
            **fingerprint(cases),
            "source": "tool",
            "counts": counts,
            "rewording": through,
        }
        args.out.write_text(json.dumps(result, indent=1) + "\n")
    if args.rows:
        lines = [
            json.dumps(c._asdict() | r, ensure_ascii=False)
            for c, r in zip(cases, rows, strict=True)
        ]
        args.rows.write_text("\n".join(lines) + "\n", "utf-8")


if __name__ == "__main__":
    main()
