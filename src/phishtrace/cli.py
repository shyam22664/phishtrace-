"""Command line interface for analysis, reports, hunt packs and evaluation."""

from __future__ import annotations

import argparse
import logging
import sys
from collections.abc import Sequence
from pathlib import Path

from . import __version__, report, sigma_out
from .analyzer import analyze_email
from .config import load_config
from .evaluate import run_evaluation
from .intake import FileSource
from .parser import parse_email

logger = logging.getLogger(__name__)


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="phishtrace",
        description="Explainable static analysis of suspicious email.",
    )
    parser.add_argument("--version", action="version", version=f"phishtrace {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    analyze = subparsers.add_parser("analyze", help="Analyse a .eml file or directory")
    analyze.add_argument("path", help="Email file or directory of .eml files")
    analyze.add_argument("--format", choices=["console", "json", "markdown"], default="console")
    analyze.add_argument("--output", help="Directory for report files")
    analyze.add_argument("--splunk", action="store_true", help="Write a Splunk hunt pack")
    analyze.add_argument("--sigma", action="store_true", help="Write Sigma-style rules")
    analyze.add_argument("--enrich", choices=["vt"], help="Optional VirusTotal hash lookup")
    analyze.add_argument("--config", help="Path to config directory or scoring YAML")
    analyze.add_argument(
        "--save-attachments",
        action="store_true",
        help="Save attachments as .bin files under quarantine/ (never executed)",
    )
    analyze.add_argument("--no-color", action="store_true", help="Disable ANSI colour")
    analyze.add_argument("-v", "--verbose", action="count", default=0)

    evaluate = subparsers.add_parser("evaluate", help="Evaluate the sample dataset")
    evaluate.add_argument("--samples", default="samples/eml", help="Directory of sample .eml files")
    evaluate.add_argument("--labels", default="samples/labels.json", help="Path to labels JSON")
    evaluate.add_argument("--output", default="docs", help="Directory for evaluation.md")
    evaluate.add_argument("-v", "--verbose", action="count", default=0)
    return parser


def _report_root(args: argparse.Namespace, config) -> Path:
    """Return the output directory for artifacts."""
    if args.output:
        return Path(args.output)
    configured = config.settings.get("report", {}).get("default_output_dir", "reports")
    return Path(configured)


def _save_attachments(raw: bytes, source_name: str, config, base_dir: Path) -> int:
    """Save attachments as ``.bin`` files under quarantine/ and return the count."""
    parsed = parse_email(raw, config, source_name=source_name)
    if not parsed.attachments:
        return 0
    quarantine = base_dir / "quarantine"
    quarantine.mkdir(parents=True, exist_ok=True)
    for index, attachment in enumerate(parsed.attachments, start=1):
        safe = Path(attachment.filename).name or f"attachment-{index}"
        (quarantine / f"{index:02d}_{safe}.bin").write_bytes(attachment.payload)
    return len(parsed.attachments)


def _write_artifacts(result, args: argparse.Namespace, config) -> None:
    """Write Splunk and Sigma artifacts for one result when requested."""
    stem = Path(result.source_name).stem
    outdir = Path(args.output) if args.output else _report_root(args, config) / stem
    if args.splunk:
        path = report.write_text(outdir / "hunt_pack.spl", result.splunk_queries.get("text", ""))
        result.splunk_queries["hunt_pack_path"] = str(path)
    if args.sigma:
        for index, document in enumerate(sigma_out.generate_rules(result), start=1):
            report.write_text(outdir / f"sigma_{index:02d}.yml", document)


def _print_batch_summary(results) -> None:
    """Print a one-line-per-sample summary table."""
    try:
        from rich.console import Console
        from rich.table import Table

        table = Table(title="PhishTrace batch summary")
        table.add_column("Sample")
        table.add_column("Verdict")
        table.add_column("Score", justify="right")
        table.add_column("Findings", justify="right")
        for result in results:
            table.add_row(
                result.source_name,
                result.verdict.upper(),
                str(result.score),
                str(len(result.findings)),
            )
        Console().print(table)
    except Exception:
        print("\nBatch summary:")
        for result in results:
            print(
                f"  {result.source_name:<44} {result.verdict.upper():<12} "
                f"score={result.score:<3} findings={len(result.findings)}"
            )


def _run_analyze(args: argparse.Namespace) -> int:
    """Execute the ``analyze`` subcommand."""
    config = load_config(args.config)
    source = FileSource(args.path)
    color = not args.no_color and sys.stdout.isatty()
    results = []
    exit_code = 0

    for name, raw in source.fetch():
        stem = Path(name).stem
        base = Path(args.output) if args.output else _report_root(args, config)
        if args.save_attachments:
            saved = _save_attachments(raw, name, config, base / stem)
            if saved:
                print(f"Saved {saved} attachment(s) to {base / stem / 'quarantine'}")
        result = analyze_email(raw, name, config, enrich=args.enrich == "vt")
        results.append(result)
        _write_artifacts(result, args, config)

        if args.format == "console":
            print(report.render_console(result, config, color=color))
            print()
        elif args.output:
            suffix = "json" if args.format == "json" else "md"
            path = report.write_report(result, args.format, base / f"{stem}.{suffix}", config)
            print(f"Wrote {path}")
        else:
            text = (
                report.render_json(result)
                if args.format == "json"
                else report.render_markdown(result, config)
            )
            print(text)
            print()

        if result.verdict == "phishing":
            exit_code = 2
        elif result.verdict == "inconclusive" and exit_code == 0:
            exit_code = 3

    if not results:
        print(f"No .eml files found at {args.path}", file=sys.stderr)
        return 1

    if len(results) > 1 and args.format == "console":
        _print_batch_summary(results)
    return exit_code


def _run_evaluate(args: argparse.Namespace) -> int:
    """Execute the ``evaluate`` subcommand."""
    metrics = run_evaluation(args.samples, args.labels, args.output)
    print(f"Samples: {metrics['total']}")
    print(f"Accuracy: {metrics['accuracy'] * 100:.1f}%")
    for label in ("legitimate", "suspicious", "phishing"):
        row = metrics["per_class"][label]
        print(
            f"  {label:<11} support={row['support']:<3} "
            f"precision={row['precision']:.2f} recall={row['recall']:.2f}"
        )
    if metrics["misses"]:
        print("Misclassified:")
        for miss in metrics["misses"]:
            print(
                f"  {miss['sample']}: label={miss['label']} predicted={miss['predicted']} "
                f"score={miss['score']}"
            )
    else:
        print("Misclassified: none")
    if metrics.get("output_path"):
        print(f"Written: {metrics['output_path']}")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """Run the CLI and return a process exit code."""
    args = build_parser().parse_args(argv)
    logging.basicConfig(
        level=max(logging.WARNING - 10 * getattr(args, "verbose", 0), logging.DEBUG),
        format="%(levelname)s %(name)s: %(message)s",
    )
    try:
        if args.command == "analyze":
            return _run_analyze(args)
        if args.command == "evaluate":
            return _run_evaluate(args)
    except (OSError, ValueError) as exc:
        logger.error("%s", exc)
        return 1
    return 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
