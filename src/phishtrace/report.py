"""Console, JSON and Markdown report rendering and safe file output."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from . import mitre
from .config import Config
from .models import AnalysisResult
from .urls import defang

_RED = "\033[91m"
_YELLOW = "\033[93m"
_GREEN = "\033[92m"
_BOLD = "\033[1m"
_RESET = "\033[0m"

_VERDICT_COLOURS = {"phishing": _RED, "suspicious": _YELLOW, "legitimate": _GREEN}


def _colour(text: str, code: str, enabled: bool) -> str:
    """Wrap text in an ANSI colour when colour output is enabled."""
    return f"{code}{text}{_RESET}" if enabled else text


def _display_score(result: AnalysisResult, config: Config) -> int:
    """Return the capped display score."""
    return min(result.score, int(config.scoring.get("score_display_cap", 10)))


def md_escape(value: Any) -> str:
    """Escape untrusted text so it cannot inject Markdown or HTML structure."""
    text = str(value or "").replace("\\", "\\\\").replace("|", "\\|").replace("`", "\\`")
    text = text.replace("<", "&lt;").replace(">", "&gt;")
    return re.sub(r"\s+", " ", text).strip()


def recommended_actions(result: AnalysisResult) -> list[str]:
    """Generate response actions from the verdict and the IOC types present."""
    if result.verdict == "inconclusive":
        return ["Input could not be analysed; provide a valid .eml file and re-run."]
    if result.verdict == "legitimate":
        return ["No blocking action required; close as benign after analyst review."]
    actions = ["Remove the email from user mailboxes and notify the recipient."]
    types = {ioc.type for ioc in result.iocs}
    rules = {finding.rule_id for finding in result.findings}
    if "domain" in types:
        actions.append("Block the listed domains at DNS and the web proxy.")
    if "ip" in types:
        actions.append("Block the listed IP addresses at the firewall.")
    if "sha256" in types:
        actions.append("Block the attachment hashes in EDR / antivirus.")
    if "ATT_HTML_CRED_FORM" in rules or "BODY_CREDENTIAL_REQUEST" in rules:
        actions.append("Force a password reset for any user who clicked or submitted credentials.")
    actions.append("Hunt across endpoint and network telemetry with the generated Splunk queries.")
    actions.append("Escalate to incident response if any hunt query returns a match.")
    return actions


def render_console(result: AnalysisResult, config: Config, color: bool = False) -> str:
    """Render the concise console report."""
    display = _display_score(result, config)
    verdict_text = _colour(result.verdict.upper(), _VERDICT_COLOURS.get(result.verdict, ""), color)
    lines = [
        _colour(f"PhishTrace report: {result.source_name}", _BOLD, color),
        f"Verdict: {verdict_text}   Score: {display}/10 (raw {result.score})",
        "",
        "Why (each line = points):",
    ]
    if result.findings:
        for finding in result.findings:
            lines.append(f"  {finding.points:+d}  {finding.rule_id:<24} {finding.detail}")
    else:
        lines.append("  +0  (no findings)")

    auth = result.auth
    lines.extend(
        [
            "",
            f"Authentication: SPF={auth.get('spf', 'missing')}  "
            f"DKIM={auth.get('dkim', 'missing')}  DMARC={auth.get('dmarc', 'missing')}",
            f"Sender: {result.headers_summary.get('from', '')}   "
            f"Reply-To: {result.headers_summary.get('reply_to', '') or '(none)'}",
        ]
    )
    origin = result.headers_summary.get("origin_ip")
    if origin:
        lines.append(f"Likely origin IP: {defang(origin)}")

    lines.append("")
    lines.append("IOCs:")
    if result.iocs:
        for item in result.iocs:
            lines.append(f"  {item.type:<8} {item.defanged:<48} ({item.source})")
    else:
        lines.append("  (none)")

    techniques = ", ".join(result.mitre) if result.mitre else "(none)"
    lines.extend(
        [
            "",
            f"MITRE ATT&CK: {techniques}",
            f"Splunk hunt queries: {result.splunk_queries.get('count', 0)} generated",
        ]
    )
    if result.splunk_queries.get("hunt_pack_path"):
        lines.append(f"Splunk hunt pack: {result.splunk_queries['hunt_pack_path']}")
    lines.append("")
    lines.append("Recommended actions: " + " ".join(recommended_actions(result)))
    if result.notes:
        lines.append("")
        lines.append("Notes:")
        lines.extend(f"  - {note}" for note in result.notes)
    return "\n".join(lines)


def render_json(result: AnalysisResult) -> str:
    """Render the stable JSON representation of the result."""
    return json.dumps(result.to_dict(), indent=2, ensure_ascii=False)


def render_markdown(result: AnalysisResult, config: Config) -> str:
    """Render a SOC-ticket style Markdown report with escaped untrusted values."""
    summary = result.headers_summary
    display = _display_score(result, config)
    lines = [
        f"# PhishTrace report: {md_escape(result.source_name)}",
        "",
        f"**Verdict:** {result.verdict.upper()}  |  **Score:** {display}/10 (raw {result.score})",
        "",
        "## Summary",
        "",
        "| Field | Value |",
        "|---|---|",
        f"| From | {md_escape(summary.get('from', ''))} |",
        f"| Reply-To | {md_escape(summary.get('reply_to', '') or '(none)')} |",
        f"| Return-Path | {md_escape(summary.get('return_path', '') or '(none)')} |",
        f"| Subject | {md_escape(summary.get('subject', ''))} |",
        f"| Date | {md_escape(summary.get('date', ''))} |",
        f"| Likely origin IP | {md_escape(defang(summary.get('origin_ip', '')) or '(unknown)')} |",
        f"| SPF | {md_escape(result.auth.get('spf', 'missing'))} |",
        f"| DKIM | {md_escape(result.auth.get('dkim', 'missing'))} |",
        f"| DMARC | {md_escape(result.auth.get('dmarc', 'missing'))} |",
        "",
        "## Timeline",
        "",
    ]
    if summary.get("date"):
        lines.append(f"- Date header: {md_escape(summary['date'])}")
    received = summary.get("received", [])
    for index, hop in enumerate(received, start=1):
        lines.append(
            f"- Received {index}: from {md_escape(hop.get('from', ''))} by "
            f"{md_escape(hop.get('by', ''))} ({md_escape(defang(hop.get('ip', '')))}) "
            f"at {md_escape(hop.get('timestamp', ''))}"
        )
    if not summary.get("date") and not received:
        lines.append("- No timeline information available.")

    lines.extend(
        ["", "## Evidence", "", "| Points | Rule | Severity | Evidence |", "|---:|---|---|---|"]
    )
    if result.findings:
        for finding in result.findings:
            lines.append(
                f"| {finding.points:+d} | {md_escape(finding.rule_id)} | "
                f"{md_escape(finding.severity)} | {md_escape(finding.detail)} |"
            )
    else:
        lines.append("| +0 | (none) | info | No rules triggered |")

    lines.extend(
        ["", "## Indicators of Compromise", "", "| Type | Defanged | Source |", "|---|---|---|"]
    )
    if result.iocs:
        for item in result.iocs:
            lines.append(
                f"| {md_escape(item.type)} | {md_escape(item.defanged)} | "
                f"{md_escape(item.source)} |"
            )
    else:
        lines.append("| - | (none) | - |")

    lines.extend(["", "## MITRE ATT&CK", ""])
    if result.mitre:
        for technique in result.mitre:
            lines.append(f"- {md_escape(technique)} - {md_escape(mitre.describe(technique))}")
    else:
        lines.append("- No techniques mapped.")

    lines.extend(["", "## Splunk hunt queries", "", "```spl"])
    hunt_text = result.splunk_queries.get("text", "").rstrip()
    lines.append(hunt_text if hunt_text else "# No huntable indicators were found.")
    lines.extend(["```", ""])

    lines.extend(["## Recommended actions", ""])
    for action in recommended_actions(result):
        lines.append(f"- {md_escape(action)}")
    lines.append("")

    lines.extend(["## Analyst notes", ""])
    if result.notes:
        for note in result.notes:
            lines.append(f"- {md_escape(note)}")
    else:
        lines.append("- None.")
    lines.extend(
        [
            "",
            "## Limitations",
            "",
            "- Static analysis only: nothing is executed, rendered, opened or visited.",
            "- Image-only phishing, QR codes, and newly registered domains are not detected.",
            "- Encrypted attachments cannot be inspected; forged Received headers are possible.",
            "- See `docs/limitations.md` for the complete list.",
            "",
            "---",
            "",
            "Automated static analysis; analyst confirmation required.",
            "",
        ]
    )
    return "\n".join(lines)


def write_text(path: str | Path, text: str) -> Path:
    """Write text to ``path``, creating parent directories as needed."""
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(text, encoding="utf-8")
    return destination


def write_report(result: AnalysisResult, fmt: str, path: str | Path, config: Config) -> Path:
    """Write a JSON or Markdown report to ``path``."""
    if fmt == "json":
        return write_text(path, render_json(result))
    if fmt == "markdown":
        return write_text(path, render_markdown(result, config))
    raise ValueError(f"Unsupported report format: {fmt}")
