"""Optional Sigma-style rule export, one rule per indicator type."""

from __future__ import annotations

import uuid
from typing import Any

import yaml

from .domains import is_ip
from .models import AnalysisResult
from .urls import defang


def _rule(
    ioc_type: str,
    value: str,
    detection: dict[str, Any],
    tags: list[str],
    level: str,
) -> dict[str, Any]:
    """Build one Sigma rule dictionary."""
    rule_id = str(uuid.uuid5(uuid.NAMESPACE_URL, f"phishtrace:{ioc_type}:{value.lower()}"))
    return {
        "title": f"PhishTrace {ioc_type} indicator: {defang(value)}",
        "id": rule_id,
        "status": "experimental",
        "description": (
            f"Detects activity related to the {ioc_type} {defang(value)} observed in a "
            "suspicious email analysed by PhishTrace."
        ),
        "logsource": {"product": "windows", "service": "sysmon"},
        "detection": detection,
        "falsepositives": [
            "Legitimate business traffic to the same indicator",
            "Shared hosting, CDN or NAT addresses",
        ],
        "level": level,
        "tags": tags,
    }


def generate_rules(result: AnalysisResult) -> list[str]:
    """Return YAML documents for every huntable indicator in the result."""
    tags = [f"attack.{technique.lower()}" for technique in result.mitre] or ["attack.t1566.002"]
    documents: list[str] = []
    seen: set[tuple[str, str]] = set()
    for ioc in result.iocs:
        if not getattr(ioc, "hunt", True):
            continue
        key = (ioc.type, ioc.value.lower())
        if key in seen:
            continue
        seen.add(key)
        if ioc.type == "domain":
            if is_ip(ioc.value):
                continue
            rule = _rule(
                "domain",
                ioc.value,
                {
                    "selection": {
                        "EventID": 22,
                        "QueryName": [ioc.value, f"*.{ioc.value}"],
                    },
                    "condition": "selection",
                },
                tags,
                "high",
            )
        elif ioc.type == "ip":
            rule = _rule(
                "ip",
                ioc.value,
                {"selection": {"EventID": 3, "DestinationIp": ioc.value}, "condition": "selection"},
                tags,
                "high",
            )
        elif ioc.type == "sha256":
            rule = _rule(
                "sha256",
                ioc.value,
                {
                    "selection": {"EventID": 1, "Hashes|contains": ioc.value},
                    "condition": "selection",
                },
                tags,
                "high",
            )
        elif ioc.type == "filename":
            rule = _rule(
                "filename",
                ioc.value,
                {
                    "selection": {"EventID": 11, "TargetFilename|endswith": ioc.value},
                    "condition": "selection",
                },
                tags,
                "medium",
            )
        else:
            continue
        documents.append(yaml.safe_dump(rule, sort_keys=False, default_flow_style=False))
    return documents
