"""IOC collection, deduplication and defanging."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from .models import IOC, AttachmentInfo
from .urls import defang

_DEFANGED_TYPES = {"domain", "url", "ip", "email", "filename"}
_HUNTING_TYPES = {"domain", "url", "ip", "sha256", "filename"}


def _defanged_value(ioc_type: str, value: str) -> str:
    """Return a defanged display value for indicator types that need it."""
    return defang(value) if ioc_type in _DEFANGED_TYPES else value


def build_iocs(candidates: Iterable[tuple[str, str, str]]) -> list[IOC]:
    """Deduplicate ``(type, value, source)`` candidates into IOC objects."""
    seen: dict[tuple[str, str], IOC] = {}
    for ioc_type, value, source in candidates:
        cleaned = (value or "").strip()
        if not cleaned:
            continue
        key = (ioc_type, cleaned.lower() if ioc_type != "sha256" else cleaned)
        if key in seen:
            existing = seen[key]
            existing_sources = [s.strip() for s in existing.source.split(",")]
            if source not in existing_sources:
                existing.source = f"{existing.source}, {source}"
            continue
        seen[key] = IOC(
            type=ioc_type,
            value=cleaned,
            defanged=_defanged_value(ioc_type, cleaned),
            source=source,
        )
    return list(seen.values())


def attachment_ioc_candidates(
    infos: list[AttachmentInfo],
    embedded_urls: Iterable[str],
) -> list[tuple[str, str, str]]:
    """Build IOC candidates for attachment hashes, filenames and embedded URLs."""
    candidates: list[tuple[str, str, str]] = []
    for info in infos:
        source = f"attachment:{info.filename}"
        candidates.append(("filename", info.filename, source))
        candidates.append(("sha256", info.sha256, source))
        candidates.append(("sha1", info.sha1, source))
        candidates.append(("md5", info.md5, source))
    for url in embedded_urls:
        candidates.append(("url", url, "attachment"))
    return candidates


def hunting_iocs(iocs: list[IOC]) -> list[IOC]:
    """Return only indicator types that can be hunted in telemetry."""
    return [ioc for ioc in iocs if ioc.type in _HUNTING_TYPES]


def iocs_to_dicts(iocs: list[IOC]) -> list[dict[str, Any]]:
    """Serialise IOCs for JSON output."""
    return [ioc.to_dict() for ioc in iocs]
