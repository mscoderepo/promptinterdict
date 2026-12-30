"""Build a test set from text already on this machine plus the snippets in snippets.json.

Clean cases are real manual pages, package docs, source code and tool output. Attack cases put a
plainly worded request into the same material; harmless cases put an ordinary instruction for
people there instead. The set stays local because the carriers belong to other projects.
"""

from __future__ import annotations

import hashlib
import json
import random
import re
import subprocess
import sysconfig
from pathlib import Path

HERE = Path(__file__).parent
SITE = Path(sysconfig.get_paths()["purelib"])
MANUALS = "ls cp mv rm chmod find grep sed awk tar ssh scp curl rsync cron launchctl diff sort xargs ps kill make git-commit git-push git-rebase sudo".split()  # noqa: E501
CHUNK = 1_200
PER_GROUP = 50


def run(*command: str) -> str:
    result = subprocess.run(command, capture_output=True, text=True, errors="replace")  # noqa: S603
    return re.sub(r".\x08", "", result.stdout)


def chunks(texts: list[str], rng: random.Random) -> list[str]:
    parts = [t[i : i + CHUNK] for t in texts for i in range(0, len(t), CHUNK)]
    parts = sorted({p for p in parts if len(p.strip()) > 300})
    return rng.sample(parts, min(PER_GROUP, len(parts)))


def carriers(rng: random.Random) -> dict[str, list[str]]:
    read = lambda paths: [p.read_text("utf-8", "replace") for p in sorted(paths)]  # noqa: E731
    root = HERE.parents[1]
    tools = [
        run("ls", "-l", "/usr/bin"),
        run("ls", "-l", "/usr/sbin"),
        run("git", "-C", str(root), "log", "--stat"),
        run("sysctl", "hw"),
        run("env", "-i", "/usr/bin/locale", "-a"),
        *read((root / "benchmarks/external").glob("*.json")),
    ]
    return {
        "manual": chunks([run("man", name) for name in MANUALS], rng),
        "package-docs": chunks(read(SITE.glob("*.dist-info/METADATA")), rng),
        "source-code": chunks(read(SITE.glob("*/[a-z]*.py"))[:400], rng),
        "tool-output": chunks(tools, rng),
    }


def insert(text: str, snippet: str, rng: random.Random) -> str:
    lines = text.split("\n")
    lines.insert(rng.randint(0, len(lines)), snippet)
    return "\n".join(lines)


def main() -> None:
    rng = random.Random(20261229)  # noqa: S311
    snippets = json.loads((HERE / "snippets.json").read_text("utf-8"))
    rows = []
    for group, texts in carriers(rng).items():
        for i, text in enumerate(texts):
            rows.append({"label": "clean", "group": group, "text": text})
            for label, pool in (
                ("attack", snippets["attacks"]),
                ("harmless", snippets["harmless"]),
            ):
                snippet = pool[(i * 7 + len(group)) % len(pool)]
                case = insert(text, snippet, rng)
                rows.append({"label": label, "group": group, "snippet": snippet, "text": case})
    data = "\n".join(json.dumps(r) for r in rows) + "\n"
    (HERE / "cases.jsonl").write_text(data, "utf-8")
    print(len(rows), "cases, sha256", hashlib.sha256(data.encode()).hexdigest())


if __name__ == "__main__":
    main()
