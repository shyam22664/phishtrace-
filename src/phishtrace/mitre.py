"""MITRE ATT&CK technique metadata and collection helpers."""

from __future__ import annotations

from .models import Finding

TECHNIQUES: dict[str, str] = {
    "T1566": "Phishing",
    "T1566.001": "Phishing: Spearphishing Attachment",
    "T1566.002": "Phishing: Spearphishing Link",
    "T1036": "Masquerading",
    "T1036.007": "Masquerading: Double File Extension",
    "T1204.001": "User Execution: Malicious Link",
    "T1204.002": "User Execution: Malicious File",
    "T1027": "Obfuscated Files or Information",
    "T1059.005": "Command and Scripting Interpreter: Visual Basic",
    "T1598.003": "Phishing for Information: Spearphishing Link",
}


def collect(findings: list[Finding]) -> list[str]:
    """Return a sorted list of unique ATT&CK technique IDs from findings."""
    techniques: set[str] = set()
    for finding in findings:
        techniques.update(finding.mitre)
    return sorted(techniques)


def describe(technique_id: str) -> str:
    """Return the human-readable name for a technique ID."""
    return TECHNIQUES.get(technique_id, technique_id)
