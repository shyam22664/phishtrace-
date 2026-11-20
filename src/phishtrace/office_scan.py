"""Macro and external-relationship inspection for Office documents (never executed)."""

from __future__ import annotations

import io
import re
import zipfile
from typing import Any

AUTOEXEC_TRIGGERS = ("AutoOpen", "Document_Open", "Workbook_Open", "AutoExec", "DocumentOpen")
SUSPICIOUS_KEYWORDS = (
    "Shell",
    "CreateObject",
    "WScript",
    "powershell",
    "URLDownloadToFile",
    "Environ",
)

_EXTERNAL_TARGET_RE = re.compile(rb'Target="(https?://[^"]+)"', re.IGNORECASE)


def _scan_macros(data: bytes, filename: str) -> tuple[bool, list[str], list[str], list[str]]:
    """Return macro presence, auto-exec triggers, keywords and notes."""
    notes: list[str] = []
    try:
        from oletools.olevba import VBA_Parser
    except Exception:  # pragma: no cover - declared dependency
        return False, [], [], ["oletools not available; macro scan skipped"]

    has_macros = False
    autoexec: set[str] = set()
    keywords: set[str] = set()
    parser = None
    try:
        parser = VBA_Parser(filename or "attachment", data=data)
        if parser.detect_vba_macros():
            has_macros = True
            for _name, _stream, _vba_name, code in parser.extract_macros():
                text = code or ""
                lowered = text.lower()
                for trigger in AUTOEXEC_TRIGGERS:
                    if trigger.lower() in lowered:
                        autoexec.add(trigger)
                for keyword in SUSPICIOUS_KEYWORDS:
                    if keyword.lower() in lowered:
                        keywords.add(keyword)
    except Exception as exc:
        notes.append(f"macro parsing failed: {exc}")
    finally:
        if parser is not None:
            try:
                parser.close()
            except Exception:  # pragma: no cover
                pass
    return has_macros, sorted(autoexec), sorted(keywords), notes


def _external_urls(data: bytes) -> list[str]:
    """Extract external relationship targets from an OOXML archive."""
    urls: list[str] = []
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            for name in archive.namelist():
                if not name.lower().endswith(".rels"):
                    continue
                try:
                    content = archive.read(name)
                except (KeyError, RuntimeError, zipfile.BadZipFile):
                    continue
                for match in _EXTERNAL_TARGET_RE.finditer(content):
                    urls.append(match.group(1).decode("utf-8", errors="replace"))
    except (zipfile.BadZipFile, OSError):
        pass
    return list(dict.fromkeys(urls))


def scan_office(data: bytes, filename: str = "") -> dict[str, Any]:
    """Detect VBA macros, auto-exec triggers, keywords and external template links."""
    from .filetype import detect_type

    if detect_type(data, filename) not in {"ole2", "docx", "xlsx", "pptx"}:
        return {
            "macros": False,
            "autoexec": [],
            "keywords": [],
            "external_urls": _external_urls(data),
            "notes": ["not an OLE2/OOXML document; macro scan skipped"],
        }
    has_macros, autoexec, keywords, notes = _scan_macros(data, filename)
    external_urls = _external_urls(data)
    return {
        "macros": has_macros,
        "autoexec": autoexec,
        "keywords": keywords,
        "external_urls": external_urls,
        "notes": notes,
    }
