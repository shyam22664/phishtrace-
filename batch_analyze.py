#!/usr/bin/env python3
"""Batch-analyze every .eml in a folder and write a report to a text file."""
from __future__ import annotations

import io
import os
import sys
import traceback

PROJECT = r"C:\Users\ADMIN\Desktop\phishtrace"
sys.path.insert(0, os.path.join(PROJECT, "src"))
os.chdir(PROJECT)

TARGET = os.path.join(PROJECT, "tests", "temp_unzip")
OUTPUT = os.path.join(PROJECT, "batch_results.txt")

from phishtrace.analyzer import analyze_email
from phishtrace.config import load_config


def collect_eml_files(root: str) -> list[str]:
    """Return every .eml file under ``root`` (recursively)."""
    found: list[str] = []
    for dirpath, _dirnames, filenames in os.walk(root):
        for name in filenames:
            if name.lower().endswith(".eml"):
                found.append(os.path.join(dirpath, name))
    return sorted(found)


def main() -> int:
    config = load_config()
    lines: list[str] = []
    lines.append("=" * 78)
    lines.append("PhishTrace batch analysis")
    lines.append(f"Target folder: {TARGET}")
    lines.append("=" * 78)

    if not os.path.isdir(TARGET):
        lines.append(f"ERROR: target folder does not exist: {TARGET}")
        _write(OUTPUT, lines)
        return 1

    files = collect_eml_files(TARGET)
    lines.append(f"Found {len(files)} .eml file(s)\n")

    summary = {"legitimate": 0, "suspicious": 0, "phishing": 0, "error": 0}

    for path in files:
        rel = os.path.relpath(path, TARGET)
        lines.append("-" * 78)
        lines.append(f"FILE: {rel}")
        try:
            with open(path, "rb") as handle:
                raw = handle.read()
            result = analyze_email(raw, rel, config)
            summary[result.verdict] = summary.get(result.verdict, 0) + 1

            auth = result.auth or {}
            lines.append(f"  verdict      : {result.verdict}")
            lines.append(f"  score        : {result.score}")
            lines.append(f"  confidence   : {result.confidence}")
            lines.append(
                "  auth         : "
                f"spf={auth.get('spf')} dkim={auth.get('dkim')} dmarc={auth.get('dmarc')} "
                f"trust={auth.get('auth_trust')}"
            )
            if result.findings:
                lines.append("  findings     :")
                for finding in result.findings:
                    lines.append(
                        f"    - {finding.rule_id} ({finding.points:+d}) [{finding.severity}] "
                        f"{finding.detail}"
                    )
            else:
                lines.append("  findings     : (none)")
            if result.notes:
                lines.append("  notes        :")
                for note in result.notes:
                    lines.append(f"    * {note}")
        except Exception as exc:  # noqa: BLE001 - batch runner must not stop
            summary["error"] += 1
            lines.append(f"  ERROR        : {exc}")
            lines.append(traceback.format_exc())
        lines.append("")

    lines.append("=" * 78)
    lines.append("SUMMARY")
    for key in ("legitimate", "suspicious", "phishing", "error"):
        lines.append(f"  {key:<12}: {summary.get(key, 0)}")
    lines.append(f"  total       : {len(files)}")
    lines.append("=" * 78)

    _write(OUTPUT, lines)
    # Also print a short view so the terminal shows something.
    print("\n".join(lines[-12:]))
    return 0


def _write(path: str, lines: list[str]) -> None:
    with io.open(path, "w", encoding="utf-8") as handle:
        handle.write("\n".join(lines))


if __name__ == "__main__":
    raise SystemExit(main())