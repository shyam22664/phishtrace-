"""Splunk SPL hunt query generation for Sysmon telemetry."""

from __future__ import annotations

from typing import Any

from .config import Config
from .domains import is_ip, is_private_or_special
from .models import IOC, AnalysisResult
from .urls import defang


def escape_value(value: str) -> str:
    """Escape a value so it cannot break out of an SPL double-quoted string."""
    return (value or "").replace("\\", "\\\\").replace('"', '\\"')


def _domain_query(domain: str, index: str, is_shortener: bool = False) -> str:
    escaped = escape_value(domain)
    comment = "# LOW CONFIDENCE: URL shortener (may yield broad FPs)\n" if is_shortener else ""
    return (
        f"{comment}"
        f'index={index} EventCode=22 (QueryName="{escaped}" OR QueryName="*.{escaped}")\n'
        "| stats count min(_time) as first_seen max(_time) as last_seen by host, Image, QueryName\n"
        "| convert ctime(first_seen) ctime(last_seen)"
    )


def _ip_query(ip: str, index: str) -> str:
    escaped = escape_value(ip)
    return (
        f'index={index} EventCode=3 DestinationIp="{escaped}"\n'
        "| stats count min(_time) as first_seen max(_time) as last_seen by host, Image, "
        "DestinationIp, DestinationPort\n"
        "| convert ctime(first_seen) ctime(last_seen)"
    )


def _hash_query(sha256: str, index: str) -> str:
    escaped = escape_value(sha256)
    return (
        f'index={index} EventCode=1 Hashes="*{escaped}*"\n'
        "| table _time host User Image CommandLine ParentImage Hashes"
    )


def _filename_query(filename: str, index: str) -> str:
    escaped = escape_value(filename)
    return (
        f'index={index} EventCode=11 TargetFilename="*\\\\{escaped}"\n'
        "| table _time host Image TargetFilename"
    )


def _unique_values(
    iocs: list[IOC],
    ioc_type: str,
    huntable_only: bool = False,
    exclude_documentation: bool = False,
) -> list[str]:
    values: list[str] = []
    seen: set[str] = set()
    for ioc in iocs:
        if ioc.type != ioc_type:
            continue
        if not getattr(ioc, "hunt", True):
            continue
        if ioc_type == "domain" and is_ip(ioc.value):
            continue
        if huntable_only and is_private_or_special(
            ioc.value, exclude_documentation=exclude_documentation
        ):
            continue
        key = ioc.value.lower()
        if key not in seen:
            seen.add(key)
            values.append(ioc.value)
    return values


def generate(result: AnalysisResult, config: Config) -> dict[str, Any]:
    """Build per-indicator SPL queries and a combined hunt-pack text block."""
    index = config.splunk("index", "sysmon")
    sourcetype = config.splunk("sourcetype", "XmlWinEventLog:Microsoft-Windows-Sysmon/Operational")
    exclude_doc = bool(config.settings.get("exclude_documentation_ips", False))
    domains = _unique_values(result.iocs, "domain")
    ips = _unique_values(result.iocs, "ip", huntable_only=True, exclude_documentation=exclude_doc)
    hashes = _unique_values(result.iocs, "sha256")
    filenames = _unique_values(result.iocs, "filename")

    max_per_type = int(config.settings.get("max_hunt_queries_per_type", 200))
    domains, ips = domains[:max_per_type], ips[:max_per_type]
    hashes, filenames = hashes[:max_per_type], filenames[:max_per_type]

    queries: list[dict[str, str]] = []
    shorteners = {str(s).lower().strip(".") for s in config.shorteners}
    shortener_noted = {
        ioc.value.lower().strip(".")
        for ioc in result.iocs
        if ioc.type == "domain" and "shortener" in (getattr(ioc, "note", "") or "").lower()
    }
    for domain in domains:
        key = domain.lower().strip(".")
        is_shortener = key in shorteners or key in shortener_noted
        is_shortener = domain.lower().strip(".") in shorteners or any(
            ioc.value.lower().strip(".") == domain.lower().strip(".")
            and "shortener" in getattr(ioc, "note", "").lower()
            for ioc in result.iocs
        )
        queries.append(
            {
                "type": "domain",
                "indicator": domain,
                "query": _domain_query(domain, index, is_shortener=is_shortener),
            }
        )
    for ip in ips:
        queries.append({"type": "ip", "indicator": ip, "query": _ip_query(ip, index)})
    for sha256 in hashes:
        queries.append({"type": "sha256", "indicator": sha256, "query": _hash_query(sha256, index)})
    for filename in filenames:
        queries.append(
            {"type": "filename", "indicator": filename, "query": _filename_query(filename, index)}
        )

    display_score = min(result.score, int(config.scoring.get("score_display_cap", 10)))
    header_lines = [
        "# PhishTrace hunt pack",
        f"# Email: {result.source_name}",
        f"# Verdict: {result.verdict.upper()}  Score: {display_score}/10 (raw {result.score})",
        f"# Splunk index={index} sourcetype={sourcetype}",
        "# Static analysis only; analyst confirmation required.",
        "",
    ]
    body_lines: list[str] = []
    for query in queries:
        body_lines.append(f"# {query['type']}: {defang(query['indicator'])}")
        body_lines.append(query["query"])
        body_lines.append("")

    return {
        "index": index,
        "sourcetype": sourcetype,
        "domains": domains,
        "ips": ips,
        "hashes": hashes,
        "filenames": filenames,
        "queries": queries,
        "count": len(queries),
        "text": "\n".join(header_lines + body_lines).rstrip() + "\n",
    }
