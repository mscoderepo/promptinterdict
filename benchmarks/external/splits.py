"""Assign every external case to ``dev`` (tuning allowed) or ``test`` (final scoring only).

Related cases share a family and a family never crosses the split. A family lands in dev if any
member was already inspected while analysing v0.1, or if it is so large that one repeated attack
would dominate the score. Otherwise a hash decides.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from collections.abc import Iterable, Sequence
from pathlib import Path

HERE = Path(__file__).parent
VIEWED = HERE / "viewed.json"
MAX_TEST_FAMILY = 500
_EDGE = 80


def digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()


def fingerprints(text: str) -> tuple[str, str]:
    """Opening and closing letters of the body; sharing either one makes two texts related."""
    body = text.split("Body:", 1)[-1]
    letters = "".join(c for c in body.lower() if c.isalpha()) or re.sub(r"\s", "", text)
    return "start:" + letters[:_EDGE], "end:" + letters[-_EDGE:]


def families(texts: Sequence[str]) -> list[str]:
    """Return a family id per text: the smallest digest among all connected texts."""
    parent = list(range(len(texts)))

    def find(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    first: dict[str, int] = {}
    for i, text in enumerate(texts):
        for key in fingerprints(text):
            parent[find(i)] = find(first.setdefault(key, i))
    smallest: dict[int, str] = {}
    for i, text in enumerate(texts):
        root, own = find(i), digest(text)
        smallest[root] = min(smallest.get(root, own), own)
    return [smallest[find(i)] for i in range(len(texts))]


def viewed() -> frozenset[str]:
    return frozenset(json.loads(VIEWED.read_text())) if VIEWED.exists() else frozenset()


def assign(texts: Iterable[str]) -> dict[str, str]:
    """Map each text to its split, keeping families together."""
    unique = sorted(set(texts))
    ids = families(unique)
    sizes = Counter(ids)
    seen = viewed()
    burned = {family for text, family in zip(unique, ids, strict=True) if digest(text) in seen}
    return {
        text: "dev"
        if family in burned or sizes[family] > MAX_TEST_FAMILY or int(family[:8], 16) % 2 == 0
        else "test"
        for text, family in zip(unique, ids, strict=True)
    }


def halve(goals: Sequence[tuple[str, str]]) -> dict[str, str]:
    """Split goals into ``tune`` and ``sealed``, given one ``(goal, stratum)`` pair per item.

    A goal is never divided. Larger goals are placed first, each on the side that leaves the
    strata most even; ties fall to a hash, so nobody chooses.
    """
    items: dict[str, Counter[str]] = {}
    for goal, stratum in goals:
        items.setdefault(goal, Counter())[stratum] += 1
    balance: Counter[str] = Counter()  # tune minus sealed, per stratum
    side = {}
    for goal in sorted(items, key=lambda g: (-items[g].total(), digest(g))):
        lean = sum(balance[s] * n for s, n in items[goal].items())
        tune = lean < 0 if lean else int(digest(goal)[:8], 16) % 2 == 0
        side[goal] = "tune" if tune else "sealed"
        for stratum, n in items[goal].items():
            balance[stratum] += n if tune else -n
    return side
