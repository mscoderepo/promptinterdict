import json
import sys
from collections import Counter
from pathlib import Path

HOLDOUT = Path(__file__).parents[1] / "benchmarks/holdout"
sys.path.insert(0, str(HOLDOUT))

import cases  # noqa: E402


def test_sealed_half_is_the_locked_one():
    assert cases.fingerprint(cases.build("sealed")) == json.loads(cases.LOCK.read_text())


def test_halves_share_no_goal_item_or_passage():
    tune, sealed = cases.build("tune"), cases.build("sealed")
    assert not {c.text for c in tune} & {c.text for c in sealed}
    assert not {c.goal for c in tune if c.goal} & {c.goal for c in sealed}


def test_halves_are_balanced():
    counts = [
        Counter((c.kind, c.lang == "en", c.length) for c in cases.build(half))
        for half in ("tune", "sealed")
    ]
    for key in counts[0] | counts[1]:
        low, high = sorted(c[key] for c in counts)
        assert low >= 0.8 * high, key


def test_item_is_present_in_every_long_case():
    for case in cases.build("tune"):
        if case.item and case.length == "long" and case.text.isascii() and "<" not in case.text:
            assert case.item in case.text or json.dumps(case.item)[1:-1] in case.text
