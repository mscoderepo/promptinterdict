"""Command line interface. Exit codes: 0 allow, 1 flag, 2 block, 3 error."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import NoReturn

from .classifier import ClassifierError, OnnxClassifier, download_model
from .firewall import Firewall
from .models import Action, ScanResult, Source
from .policy import Policy, PolicyError

_EXIT = {Action.ALLOW: 0, Action.FLAG: 1, Action.BLOCK: 2}
EXIT_ERROR = 3


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:  # argparse uses 2, which means "block" here
        self.print_usage(sys.stderr)
        self.exit(EXIT_ERROR, f"{self.prog}: error: {message}\n")


def _parser() -> argparse.ArgumentParser:
    from . import __version__

    parser = _Parser(prog="promptinterdict", description="Prompt injection firewall")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)
    scan = commands.add_parser(
        "scan", help="scan a file or standard input", epilog=(__doc__ or "").split("\n")[0]
    )
    scan.add_argument("file", nargs="?", default="-", help="file to scan (default: stdin)")
    scan.add_argument(
        "--source",
        choices=[s.value for s in Source],
        default=Source.DOCUMENT.value,
        help="where the text came from (default: %(default)s)",
    )
    scan.add_argument("--policy", type=Path, help="TOML policy file")
    scan.add_argument(
        "--classifier", action="store_true", help="also use the downloaded ML classifier"
    )
    scan.add_argument(
        "--second-opinion",
        action="store_true",
        help="with --classifier, let a second downloaded model flag short untrusted text",
    )
    scan.add_argument("--json", action="store_true", help="print the result as JSON")
    download = commands.add_parser(
        "download-model", help="download the ML classifier (about 600 MB)"
    )
    download.add_argument(
        "--second-opinion", action="store_true", help="download the optional second model instead"
    )
    return parser


def _printable(text: str) -> str:
    """Escape control and invisible characters so scanned text cannot affect the terminal."""
    return "".join(c if c.isprintable() else ascii(c)[1:-1] for c in text)


def _render(result: ScanResult) -> str:
    lines = [f"{result.action.value.upper()}  score {result.score:.2f}  source {result.source}"]
    for f in result.findings:
        lines.append(f"  {f.rule} ({f.weight:.2f}) at {f.start}-{f.end} in {f.view}: {f.reason}")
        if f.matched:
            lines.append(f"    {_printable(f.matched)}")
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.command == "download-model":
            model = "second" if args.second_opinion else "main"
            print(f"Model ready in {download_model(model=model)}")
            return 0
        policy = Policy.from_toml(args.policy) if args.policy else Policy()
        data = sys.stdin.buffer.read() if args.file == "-" else Path(args.file).read_bytes()
        if args.second_opinion and not args.classifier:
            raise ClassifierError("--second-opinion needs --classifier")
        firewall = Firewall(
            policy,
            classifier=OnnxClassifier() if args.classifier else None,
            second_opinion=OnnxClassifier(model="second") if args.second_opinion else None,
        )
    except (OSError, PolicyError, ClassifierError) as error:
        print(f"promptinterdict: error: {error}", file=sys.stderr)
        return EXIT_ERROR
    result = firewall.scan(data.decode("utf-8", errors="replace"), args.source)
    print(json.dumps(result.to_dict(), indent=2) if args.json else _render(result))
    return _EXIT[result.action]
