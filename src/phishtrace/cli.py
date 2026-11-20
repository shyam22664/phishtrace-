"""Command line interface.

Phase 1 provides a small inspection command; later phases extend it with
full analysis, report formats, Splunk output and the evaluation subcommand.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence

from . import __version__
from .config import load_config
from .intake import FileSource
from .parser import describe_parts, parse_email


def build_parser() -> argparse.ArgumentParser:
    """Build the top-level argument parser."""
    parser = argparse.ArgumentParser(prog="phishtrace", description="Static phishing email analysis")
    parser.add_argument("--version", action="version", version=f"phishtrace {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)
    analyze = subparsers.add_parser("analyze", help="Analyse a .eml file or a directory")
    analyze.add_argument("path", help="Email file or directory of .eml files")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the CLI and return a process exit code."""
    args = build_parser().parse_args(argv)
    config = load_config()
    if args.command == "analyze":
        for name, raw in FileSource(args.path).fetch():
            parsed = parse_email(raw, config, source_name=name)
            print(f"== {name} ==")
            if parsed.msg is not None:
                for header in ("From", "Reply-To", "Return-Path", "Subject", "Date"):
                    value = parsed.msg.get(header)
                    if value:
                        print(f"{header}: {value}")
            print(f"text parts: {len(parsed.text)} chars, html: {len(parsed.html)} chars")
            print(f"attachments: {len(parsed.attachments)}")
            for part in describe_parts(parsed.msg):
                print(f"  part {part['index']}: {part['type']} filename={part['filename']!r}")
            for note in parsed.notes:
                print(f"  note: {note}")
        return 0
    return 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
