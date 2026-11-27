"""Dependency-free file type detection using magic bytes."""

from __future__ import annotations

import io
import zipfile

_SIGNATURES: list[tuple[str, bytes, int]] = [
    ("pdf", b"%PDF", 0),
    ("ole2", bytes.fromhex("D0CF11E0A1B11AE1"), 0),
    ("pe", b"MZ", 0),
    ("zip", b"PK\x03\x04", 0),
    ("rar", b"Rar!\x1a\x07", 0),
    ("7z", b"7z\xbc\xaf\x27\x1c", 0),
    ("gzip", b"\x1f\x8b", 0),
    ("lnk", bytes.fromhex("4C00000001140200"), 0),
    ("elf", b"\x7fELF", 0),
    ("png", b"\x89PNG", 0),
    ("jpeg", b"\xff\xd8\xff", 0),
    ("gif", b"GIF8", 0),
    ("iso", b"CD001", 0x8001),
]


def _zip_subtype(data: bytes) -> str:
    """Name OOXML/JAR containers by looking at their internal paths."""
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            names = archive.namelist()[:200]
    except (zipfile.BadZipFile, OSError, RuntimeError):
        return "zip"
    lowered = [name.lower() for name in names]
    if any(name.startswith("word/") for name in lowered):
        return "docx"
    if any(name.startswith("xl/") for name in lowered):
        return "xlsx"
    if any(name.startswith("ppt/") for name in lowered):
        return "pptx"
    if any(name.startswith("meta-inf/") for name in lowered):
        return "jar"
    return "zip"


def _text_like(data: bytes) -> str:
    """Classify text-ish payloads as HTML, script or plain text."""
    sample = data[:2048].lstrip(b"\xef\xbb\xbf").strip().lower()
    if sample.startswith((b"<!doctype html", b"<html", b"<head", b"<body", b"<script")):
        return "html"
    if b"<svg" in sample[:1024]:
        return "svg"
    if sample.startswith((b"#!", b"#!/")):
        return "script"
    try:
        data[:2048].decode("utf-8")
        return "text"
    except UnicodeDecodeError:
        return "unknown"


def _magic_second_opinion(data: bytes) -> str:
    """Use python-magic when installed as a second opinion, never required."""
    try:
        import magic  # type: ignore[import-not-found]
    except Exception:
        return ""
    try:
        description = str(magic.from_buffer(data[:2048], mime=False)).lower()
    except Exception:
        return ""
    if "pdf document" in description:
        return "pdf"
    if "pe32" in description or "ms-dos executable" in description:
        return "pe"
    if "html" in description:
        return "html"
    if "zip archive" in description:
        return "zip"
    return ""


def detect_type(data: bytes, filename: str = "") -> str:
    """Return a coarse file type such as ``pdf``, ``pe``, ``docx`` or ``html``."""
    if not data:
        return "empty"
    for name, signature, offset in _SIGNATURES:
        if data[offset : offset + len(signature)] == signature:
            if name == "zip":
                return _zip_subtype(data)
            return name
    text_type = _text_like(data)
    if text_type != "unknown":
        return text_type
    return _magic_second_opinion(data) or "unknown"
