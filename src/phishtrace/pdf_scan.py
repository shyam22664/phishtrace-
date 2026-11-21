"""Raw-byte PDF inspection plus a guarded pypdf metadata pass (never rendered)."""

from __future__ import annotations

import io
import re
from typing import Any

PDF_MARKERS = [
    "JavaScript",
    "JS",
    "OpenAction",
    "AA",
    "Launch",
    "EmbeddedFile",
    "URI",
    "AcroForm",
    "RichMedia",
    "SubmitForm",
    "XFA",
]
ACTIVE_MARKERS = {"JavaScript", "JS", "OpenAction", "Launch"}

_RAW_URI_RE = re.compile(rb"/URI\s*\(([^)]{1,2048})\)")


def _normalise_hex_names(data: bytes) -> bytes:
    """Decode ``/J#61vaScript``-style hex escapes before marker matching."""
    return re.sub(rb"#([0-9A-Fa-f]{2})", lambda match: bytes([int(match.group(1), 16)]), data)


def _pypdf_details(data: bytes) -> dict[str, Any]:
    """Read encryption and link annotations through pypdf, tolerating failures."""
    details: dict[str, Any] = {"encrypted": False, "pages": None, "uris": [], "notes": []}
    try:
        from pypdf import PdfReader
    except Exception:  # pragma: no cover - pypdf is a declared dependency
        details["notes"].append("pypdf not available; raw scan only")
        return details
    try:
        reader = PdfReader(io.BytesIO(data))
        details["encrypted"] = bool(reader.is_encrypted)
        if reader.is_encrypted:
            try:
                reader.decrypt("")
            except Exception:
                details["notes"].append("encrypted PDF: metadata and annotations unavailable")
                return details
        details["pages"] = len(reader.pages)
        for page in reader.pages:
            try:
                annotations = page.get("/Annots")
                if not annotations:
                    continue
                for reference in annotations:
                    annotation = reference.get_object()
                    action = annotation.get("/A") if hasattr(annotation, "get") else None
                    if action and action.get("/URI"):
                        details["uris"].append(str(action.get("/URI")))
            except Exception:  # pragma: no cover - malformed page objects
                continue
    except Exception as exc:
        details["notes"].append(f"pypdf could not parse PDF: {exc}")
    return details


def scan_pdf(data: bytes) -> dict[str, Any]:
    """Count active-content markers and extract URIs from an untrusted PDF."""
    normalised = _normalise_hex_names(data)
    counts: dict[str, int] = {}
    for marker in PDF_MARKERS:
        pattern = re.compile(rb"/" + marker.encode("ascii") + rb"\b")
        counts[marker] = len(pattern.findall(normalised))

    raw_uris = [
        match.group(1).decode("latin-1", errors="replace")
        for match in _RAW_URI_RE.finditer(normalised)
    ]
    pypdf_details = _pypdf_details(data)
    uris = [
        uri
        for uri in [*raw_uris, *pypdf_details["uris"]]
        if uri.lower().startswith(("http://", "https://"))
    ]
    deduped = list(dict.fromkeys(uris))

    active = sorted(marker for marker in ACTIVE_MARKERS if counts.get(marker, 0) > 0)
    image_only_single_link = bool(
        deduped
        and not pypdf_details["notes"]
        and b"/Image" in normalised
        and b"BT" not in normalised
    )
    return {
        "markers": counts,
        "active_markers": active,
        "active": bool(active),
        "uris": deduped,
        "encrypted": pypdf_details["encrypted"],
        "pages": pypdf_details["pages"],
        "image_only_single_link": image_only_single_link,
        "notes": pypdf_details["notes"],
    }
