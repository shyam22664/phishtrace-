"""Shared dataclasses used by every PhishTrace module."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class Finding:
    """One explainable scoring contribution with concrete evidence."""

    rule_id: str
    title: str
    detail: str
    points: int
    severity: str
    mitre: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Return the finding as a JSON-serialisable dictionary."""
        return asdict(self)


@dataclass
class IOC:
    """An indicator of compromise with a defanged display form."""

    type: str
    value: str
    defanged: str
    source: str
    hunt: bool = True
    note: str = ""
    trusted: bool = False
    trust_reason: str = ""
    count: int = 1
    samples: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Return the IOC as a JSON-serialisable dictionary."""
        return asdict(self)


@dataclass
class AttachmentInfo:
    """Static analysis facts about one attachment."""

    filename: str
    declared_type: str
    detected_type: str
    size: int
    sha256: str
    sha1: str
    md5: str
    flags: list[str] = field(default_factory=list)
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Return the attachment facts as a JSON-serialisable dictionary."""
        return asdict(self)


@dataclass
class AnalysisResult:
    """Complete outcome of analysing one email."""

    source_name: str
    headers_summary: dict[str, Any] = field(default_factory=dict)
    auth: dict[str, Any] = field(default_factory=dict)
    urls: list[dict[str, Any]] = field(default_factory=list)
    attachments: list[AttachmentInfo] = field(default_factory=list)
    iocs: list[IOC] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    score: int = 0
    verdict: str = "legitimate"
    confidence: str = "medium"
    mitre: list[str] = field(default_factory=list)
    splunk_queries: dict[str, Any] = field(default_factory=dict)
    enrichment: dict[str, Any] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Return the whole result as a JSON-serialisable dictionary."""
        return {
            "source_name": self.source_name,
            "headers_summary": self.headers_summary,
            "auth": self.auth,
            "urls": self.urls,
            "attachments": [a.to_dict() for a in self.attachments],
            "iocs": [i.to_dict() for i in self.iocs],
            "findings": [f.to_dict() for f in self.findings],
            "score": self.score,
            "raw_score": self.score,
            "verdict": self.verdict,
            "mitre": self.mitre,
            "splunk_queries": self.splunk_queries,
            "enrichment": self.enrichment,
            "notes": self.notes,
        }
