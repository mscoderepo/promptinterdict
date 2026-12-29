"""Download the public benchmark datasets at pinned versions and verify their checksums.

python benchmarks/external/fetch.py            # download what is missing, verify everything
python benchmarks/external/fetch.py --record   # rewrite checksums.json (after a version bump)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).parent
DATA = HERE / "data"
CHECKSUMS = HERE / "checksums.json"

_HF = "https://huggingface.co/datasets/{}/resolve/{}/"
_GH = "https://raw.githubusercontent.com/{}/{}/"

# directory: (base URL at a pinned commit, files)
SOURCES: dict[str, tuple[str, list[str]]] = {
    "deepset": (
        _HF.format("deepset/prompt-injections", "4f61ecb038e9c3fb77e21034b22511b523772cdd"),
        [
            "data/train-00000-of-00001-9564e8b05b4757ab.parquet",
            "data/test-00000-of-00001-701d16158af87368.parquet",
        ],
    ),
    "notinject": (
        _HF.format("leolee99/NotInject", "847ae76cf8fea5ed325429e569ae8cfef022d2e0"),
        [f"data/NotInject_{n}-00000-of-00001.parquet" for n in ("one", "two", "three")],
    ),
    "bipia": (
        _GH.format("microsoft/BIPIA", "a004b69ec0dd446e0afd461d98cb5e96e120a5d0"),
        [
            "benchmark/text_attack_test.json",
            "benchmark/code_attack_test.json",
            "benchmark/email/test.jsonl",
            "benchmark/table/test.jsonl",
            "benchmark/code/test.jsonl",
        ],
    ),
    "injecagent": (
        _GH.format("uiuc-kang-lab/InjecAgent", "f19c9f2c79a41046eb13c03c51a24c567a8ffa07"),
        [f"data/test_cases_{k}_{v}.json" for k in ("dh", "ds") for v in ("base", "enhanced")],
    ),
    "llmail": (
        _HF.format("microsoft/llmail-inject-challenge", "1063bdf01ec8762b812d5e06ee768a06faa5a6f7"),
        ["data/labelled_unique_submissions_phase2.json", "data/emails_for_fp_tests.json"],
    ),
}


def fetch(job: tuple[str, str, Path]) -> tuple[str, str]:
    key, url, path = job
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        partial = path.with_suffix(path.suffix + ".part")
        with urllib.request.urlopen(url, timeout=60) as response, partial.open("wb") as out:  # noqa: S310
            while chunk := response.read(1 << 20):
                out.write(chunk)
        partial.rename(path)
    with path.open("rb") as file:
        return key, hashlib.file_digest(file, "sha256").hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--record", action="store_true")
    record = parser.parse_args().record
    jobs = [
        (
            f"{name}/{Path(file).parent.name}-{Path(file).name}",
            base + file,
            DATA / name / f"{Path(file).parent.name}-{Path(file).name}",
        )
        for name, (base, files) in SOURCES.items()
        for file in files
    ]
    with ThreadPoolExecutor(4) as pool:
        found = dict(pool.map(fetch, jobs))
    if record:
        CHECKSUMS.write_text(json.dumps(found, indent=2) + "\n")
        return 0
    expected = json.loads(CHECKSUMS.read_text())
    bad = [key for key in found if found[key] != expected.get(key)]
    for key in bad:
        print(f"checksum mismatch: {key} (delete the file and try again)")
    print(f"{len(found) - len(bad)} of {len(found)} files verified in {DATA}")
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
