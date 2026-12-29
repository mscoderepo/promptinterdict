import hashlib
import json
import sys
from pathlib import Path

import pytest

EXTERNAL = Path(__file__).parents[1] / "benchmarks/external"
sys.path.insert(0, str(EXTERNAL))

import splits  # noqa: E402


def test_texts_sharing_an_opening_or_ending_stay_together():
    start, end = "a quick start " * 10, " the same closing words" * 10
    texts = [start + "one", start + "two" + end, "different" + end, "unrelated"]
    a, b, c, d = splits.families(texts)
    assert a == b == c != d


def test_assignment_ignores_order_and_duplicates():
    texts = [f"{i} text number {'abcdefghij'[i % 10] * (i + 1)}" for i in range(60)]
    first = splits.assign(texts)
    assert first == splits.assign(texts[::-1] + texts)
    assert set(first.values()) == {"dev", "test"}


def test_huge_families_go_to_dev():
    texts = ["same opening letters " * 8 + f"{'z' * i}" for i in range(splits.MAX_TEST_FAMILY + 1)]
    assert set(splits.assign(texts).values()) == {"dev"}


def test_inspected_texts_go_to_dev(monkeypatch):
    text = next(t for t in map(str, range(100)) if splits.assign([t])[t] == "test")
    monkeypatch.setattr(splits, "viewed", lambda: frozenset({splits.digest(text)}))
    assert splits.assign([text])[text] == "dev"


@pytest.mark.skipif(not (EXTERNAL / "data").exists(), reason="needs benchmarks/external/fetch.py")
def test_test_split_is_the_locked_one():
    pytest.importorskip("pyarrow")
    import run

    for name, expected in json.loads((EXTERNAL / "test-split.json").read_text()).items():
        digests = sorted(splits.digest(case.text) for case in run.load(name, "test"))
        actual = hashlib.sha256("".join(digests).encode()).hexdigest()
        assert {"cases": len(digests), "sha256": actual} == expected, name
