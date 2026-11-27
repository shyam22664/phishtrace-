"""Attachment orchestration: hashes, type checks and dispatch to scanners."""

from __future__ import annotations

import hashlib
import re
from pathlib import PurePosixPath
from typing import Any

from . import archive_scan, executable_scan, html_scan, office_scan, pdf_scan, svg_scan
from .config import Config
from .filetype import detect_type
from .models import AttachmentInfo
from .parser import RawAttachment

PDF_LURE_PHRASES = [
    "scan the qr code",
    "log in to verify",
    "verify your account",
    "verify your identity",
    "enable editing",
    "enable content",
    "document is locked",
    "invoice is locked",
    "sign in to view",
    "password protected",
    "click to view",
    "open in browser",
]


def check_pdf_lure(text_excerpt: str) -> str | None:
    """Return the first social-engineering phrase found in PDF text, or None."""
    if not text_excerpt:
        return None
    lowered = text_excerpt.lower()
    for phrase in PDF_LURE_PHRASES:
        if phrase in lowered:
            return phrase
    return None

EXPECTED_TYPES: dict[str, set[str]] = {
    ".pdf": {"pdf"},
    ".doc": {"ole2"},
    ".docx": {"docx"},
    ".docm": {"docx", "ole2"},
    ".xls": {"ole2"},
    ".xlsx": {"xlsx"},
    ".xlsm": {"xlsx", "ole2"},
    ".ppt": {"ole2"},
    ".pptx": {"pptx"},
    ".pptm": {"pptx", "ole2"},
    ".html": {"html"},
    ".htm": {"html"},
    ".svg": {"svg"},
    ".zip": {"zip"},
    ".rar": {"rar"},
    ".7z": {"7z"},
    ".gz": {"gzip"},
    ".tar": {"unknown", "text"},
    ".jpg": {"jpeg"},
    ".jpeg": {"jpeg"},
    ".png": {"png"},
    ".gif": {"gif"},
    ".exe": {"pe"},
    ".dll": {"pe"},
    ".scr": {"pe"},
    ".lnk": {"lnk"},
    ".iso": {"iso"},
    ".jar": {"jar"},
    ".js": {"script", "text"},
    ".vbs": {"text", "script"},
    ".txt": {"text", "html", "script"},
    ".csv": {"text"},
    ".rtf": {"text", "unknown"},
}


BIDI_CONTROLS = {
    "\u202a",
    "\u202b",
    "\u202c",
    "\u202d",
    "\u202e",
    "\u2066",
    "\u2067",
    "\u2068",
    "\u2069",
}
ZERO_WIDTH = {
    "\u200b",
    "\u200c",
    "\u200d",
    "\ufeff",
    "\u200e",
    "\u200f",
}


def escape_bidi_and_hidden(filename: str) -> str:
    """Escape Unicode bidi controls and zero-width characters for safe display."""
    result: list[str] = []
    for c in filename:
        if c in BIDI_CONTROLS or c in ZERO_WIDTH:
            result.append(f"<U+{ord(c):04X}>")
        else:
            result.append(c)
    return "".join(result)


def check_filename_spoof(filename: str) -> bool:
    """Return True if filename uses bidi controls, zero-width chars, or padding spaces."""
    if any(c in BIDI_CONTROLS or c in ZERO_WIDTH for c in filename):
        return True
    if re.search(r"\s{4,}\.[A-Za-z0-9]+$", filename):
        return True
    return False


def safe_filename(filename: str) -> str:
    """Return only the base name of an attachment path with hidden/bidi characters escaped."""
    base = PurePosixPath((filename or "unnamed").replace("\\", "/")).name or "unnamed"
    return escape_bidi_and_hidden(base)


def _suffixes(filename: str) -> list[str]:
    """Return lower-case suffixes of a filename, e.g. ``invoice.pdf.exe``."""
    return [suffix.lower() for suffix in PurePosixPath(safe_filename(filename)).suffixes]


def check_double_extension(filename: str, config: Config) -> bool:
    """Detect ``document.ext`` followed by an executable/script extension."""
    suffixes = _suffixes(filename)
    if len(suffixes) < 2:
        return False
    last = suffixes[-1]
    earlier = suffixes[:-1]
    return last in config.risky_extensions and any(
        item in config.document_extensions for item in earlier
    )


def check_risky_extension(filename: str, config: Config) -> bool:
    """Return True when the final extension is an executable or script type."""
    suffixes = _suffixes(filename)
    return bool(suffixes and suffixes[-1] in config.risky_extensions)


def check_type_mismatch(filename: str, detected_type: str) -> bool:
    """Return True when the detected type contradicts the filename extension."""
    suffixes = _suffixes(filename)
    if not suffixes or detected_type in {"unknown", "empty"}:
        return False
    expected = EXPECTED_TYPES.get(suffixes[-1])
    if not expected:
        return False
    return detected_type not in expected


def _hashes(payload: bytes) -> tuple[str, str, str]:
    """Return SHA-256, SHA-1 and MD5 hex digests for ``payload``."""
    return (
        hashlib.sha256(payload).hexdigest(),
        hashlib.sha1(payload).hexdigest(),
        hashlib.md5(payload).hexdigest(),
    )


def analyse_attachment(raw: RawAttachment, config: Config) -> AttachmentInfo:
    """Hash one attachment and run the scanner that matches its detected type."""
    payload = raw.payload
    sha256, sha1, md5 = _hashes(payload)
    detected = detect_type(payload, raw.filename)
    flags: list[str] = []
    details: dict[str, Any] = {}

    if check_double_extension(raw.filename, config):
        flags.append("double_extension")
    if check_risky_extension(raw.filename, config):
        flags.append("risky_type")
    if check_type_mismatch(raw.filename, detected):
        flags.append("type_mismatch")
    if check_filename_spoof(raw.filename):
        flags.append("filename_spoof")

    if raw.inspect:
        if detected == "pdf":
            pdf_details = pdf_scan.scan_pdf(payload)
            details["pdf"] = pdf_details
            if pdf_details["active"]:
                flags.append("pdf_active")
            if pdf_details.get("encrypted"):
                flags.append("encrypted")
            lure = check_pdf_lure(pdf_details.get("text_excerpt", ""))
            if lure:
                flags.append("pdf_text_credential")
                details["pdf"]["lure_phrase"] = lure
            # embedded file: from the structured scan, OR the raw /EmbeddedFile marker when parsing failed
            if pdf_details.get("embedded_files") or pdf_details.get("markers", {}).get("EmbeddedFile", 0):
                flags.append("pdf_embedded_file")
            if pdf_details.get("obfuscation"):
                flags.append("pdf_obfuscated")
            # a PDF pypdf cannot read is a known evasion trick: report it (low weight)
            if any(
                note.startswith(("structured scan failed", "PDF root object missing"))
                for note in pdf_details.get("notes", [])
            ):
                flags.append("pdf_parse_anomaly")
        elif detected in {"zip", "rar", "7z", "jar"}:
            if detected == "jar":
                archive_details = archive_scan.scan_zip(payload, config)
            else:
                archive_details = archive_scan.scan_archive(payload, config)
            details["archive"] = archive_details
            if archive_details.get("encrypted"):
                flags.append("encrypted")
            if archive_details.get("risky_entries"):
                flags.append("archive_risky")
            if archive_details.get("uninspectable"):
                flags.append("archive_uninspectable")
            if archive_details.get("zip_bomb"):
                flags.append("archive_bomb")
        elif detected in {"docx", "xlsx", "pptx", "ole2"}:
            details["office"] = office_scan.scan_office(payload, raw.filename)
            if details["office"]["macros"]:
                flags.append("macro_present")
            if details["office"]["autoexec"]:
                flags.append("macro_autoexec")
        elif detected == "html":
            details["html"] = html_scan.analyse_html(payload.decode("utf-8", errors="replace"))
        elif detected == "svg":
            details["svg"] = svg_scan.analyse_svg(payload.decode("utf-8", errors="replace"))
            if details["svg"]["active"]:
                flags.append("svg_active")
        elif detected == "pe":
            pe_details = executable_scan.scan_pe(payload)
            details["pe"] = pe_details
            if pe_details["embedded_urls"]:
                flags.append("pe_embedded_url")
            if pe_details["suspicious_strings"]:
                flags.append("pe_suspicious")
            if pe_details["packed"]:
                flags.append("pe_packed")
    else:
        details["skipped"] = "attachment exceeds the inspection size limit; hashed only"

    return AttachmentInfo(
        filename=safe_filename(raw.filename),
        declared_type=raw.declared_type,
        detected_type=detected,
        size=len(payload),
        sha256=sha256,
        sha1=sha1,
        md5=md5,
        flags=flags,
        details=details,
    )


def extracted_urls(info: AttachmentInfo) -> list[str]:
    """Return URLs found inside an attachment's scanner details."""
    urls: list[str] = []
    pdf_details = info.details.get("pdf")
    if isinstance(pdf_details, dict):
        urls.extend(pdf_details.get("uris", []))
    office_details = info.details.get("office")
    if isinstance(office_details, dict):
        urls.extend(office_details.get("external_urls", []))
    html_details = info.details.get("html")
    if isinstance(html_details, dict):
        for key in ("form_actions", "iframes", "meta_refresh"):
            urls.extend(str(item) for item in html_details.get(key, []))
    svg_details = info.details.get("svg")
    if isinstance(svg_details, dict):
        urls.extend(svg_details.get("uris", []))
    pe_details = info.details.get("pe")
    if isinstance(pe_details, dict):
        urls.extend(pe_details.get("embedded_urls", []))
    return list(
        dict.fromkeys(url for url in urls if url.lower().startswith(("http://", "https://")))
    )


def extracted_url_sources(infos: list[AttachmentInfo]) -> dict[str, list[str]]:
    """Map each URL found inside attachments to the attachment filenames that contain it."""
    url_map: dict[str, set[str]] = {}
    for info in infos:
        for url in extracted_urls(info):
            url_map.setdefault(url, set()).add(info.filename)
    return {url: sorted(files) for url, files in url_map.items()}


def analyse_attachments(raws: list[RawAttachment], config: Config) -> dict[str, Any]:
    """Analyse every attachment and aggregate notes and embedded URLs."""
    infos: list[AttachmentInfo] = []
    notes: list[str] = []
    urls: list[str] = []
    for raw in raws:
        info = analyse_attachment(raw, config)
        infos.append(info)
        urls.extend(extracted_urls(info))
        for source in ("pdf", "office", "archive"):
            scanner = info.details.get(source)
            if isinstance(scanner, dict):
                for note in scanner.get("notes", []):
                    notes.append(f"{info.filename}: {note}")
        if not raw.inspect:
            notes.append(f"{info.filename}: exceeds inspection size limit; hashed only")
    return {
        "attachments": infos,
        "notes": notes,
        "extracted_urls": list(dict.fromkeys(urls)),
        "extracted_url_sources": extracted_url_sources(infos),
    }


def encrypted_attachments(infos: list[AttachmentInfo]) -> list[AttachmentInfo]:
    """Return attachments that are encrypted (ZIP or PDF)."""
    return [info for info in infos if "encrypted" in info.flags]
