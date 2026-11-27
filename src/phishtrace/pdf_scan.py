"""PDF static analysis: raw-byte scan + structured pypdf walk.

Nothing is executed or rendered. The structured walk decompresses object streams
so it finds /JavaScript, /Launch, /URI etc. even when they live inside
compressed object streams. The raw scan is a second layer that catches anything
pypdf cannot parse.
"""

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
ACTIVE_MARKERS = {"JavaScript", "JS", "OpenAction", "Launch", "SubmitForm"}

_RAW_URI_RE = re.compile(rb"/URI\s*\(([^)]{1,2048})\)")
_HEX_ESCAPE_RE = re.compile(rb"#([0-9A-Fa-f]{2})")


def _normalise_hex_names(data: bytes) -> bytes:
    """Decode ``/J#61vaScript``-style hex escapes before marker matching."""
    return _HEX_ESCAPE_RE.sub(lambda match: bytes([int(match.group(1), 16)]), data)


def _walk_action(action: Any, uris: list[str], active_markers: set[str], js_snippets: list[str]) -> None:
    """Recursively walk a PDF action dictionary."""
    if not action or not hasattr(action, "get"):
        return
    action_type = action.get("/S")
    if action_type:
        s = str(action_type)
        if s in ("/JavaScript", "/JS"):
            active_markers.add("JavaScript")
            js = action.get("/JS")
            if js and hasattr(js, "get_object"):
                try:
                    js_snippets.append(str(js.get_object())[:200])
                except Exception:
                    pass
        elif s == "/OpenAction":
            active_markers.add("OpenAction")
        elif s == "/Launch":
            active_markers.add("Launch")
        elif s == "/SubmitForm":
            active_markers.add("SubmitForm")
        elif s == "/URI":
            uri = action.get("/URI")
            if uri:
                uris.append(str(uri))
        elif s == "/GoTo":
            pass  # internal navigation - not a finding
    # Recurse into nested actions (e.g., /Next)
    next_action = action.get("/Next")
    if next_action:
        _walk_action(next_action, uris, active_markers, js_snippets)


def _structured_scan(data: bytes) -> dict[str, Any]:
    """Walk the PDF object tree with pypdf and collect everything."""
    out: dict[str, Any] = {
        "uris": [],
        "js_snippets": [],
        "active_markers": set(),
        "text": "",
        "embedded_files": [],
        "notes": [],
        "encrypted": False,
        "pages": None,
        "ok": False,
    }
    try:
        from pypdf import PdfReader
    except Exception:  # pragma: no cover - pypdf is a declared dependency
        out["notes"].append("pypdf not available; structured scan skipped")
        return out
    try:
        reader = PdfReader(io.BytesIO(data))
        out["encrypted"] = bool(reader.is_encrypted)
        if reader.is_encrypted:
            out["notes"].append("encrypted PDF: structured scan limited")
            try:
                reader.decrypt("")
            except Exception:
                return out
        out["pages"] = len(reader.pages)
        out["ok"] = True

        # 1. Catalog-level OpenAction / AA
        root = reader.trailer.get("/Root")
        if root and hasattr(root, "get"):
            root_obj = root.get_object()
            for key in ("/OpenAction", "/AA"):
                action = root_obj.get(key)
                if action:
                    _walk_action(action, out["uris"], out["active_markers"], out["js_snippets"])

        # 2. Page annotations and actions
        for page in reader.pages:
            try:
                # Page-level AA
                aa = page.get("/AA")
                if aa:
                    _walk_action(aa, out["uris"], out["active_markers"], out["js_snippets"])
                # Annotations
                annots = page.get("/Annots")
                if annots:
                    for ref in annots:
                        try:
                            annot = ref.get_object()
                            action = annot.get("/A")
                            if action:
                                _walk_action(action, out["uris"], out["active_markers"], out["js_snippets"])
                            # Link annotations with /URI directly
                            uri = annot.get("/URI")
                            if uri:
                                out["uris"].append(str(uri))
                        except Exception:
                            continue
                # Text extraction (first 2000 chars)
                try:
                    text = page.extract_text() or ""
                    if text:
                        out["text"] += text[:2000]
                except Exception:
                    pass
            except Exception:
                continue

        # 3. Embedded files (name tree /EmbeddedFiles or /Names tree)
        try:
            names = reader.trailer.get("/Root", {}).get("/Names")
            if names and hasattr(names, "get"):
                names_obj = names.get_object()
                ef = names_obj.get("/EmbeddedFiles")
                if ef and hasattr(ef, "get"):
                    kids = ef.get("/Kids")
                    if kids:
                        for kid in kids:
                            kid_obj = kid.get_object()
                            names_list = kid_obj.get("/Names")
                            if names_list:
                                for i in range(0, len(names_list), 2):
                                    fname = str(names_list[i])
                                    fdict = names_list[i + 1].get_object()
                                    out["embedded_files"].append(fname)
        except Exception:
            pass

    except Exception as exc:
        out["notes"].append(f"structured scan failed: {exc}")

    return out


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

    # Structured scan (decompresses object streams, walks actions/annotations)
    structured = _structured_scan(data)

    # Merge URIs: raw scan + structured scan (pypdf finds links in compressed streams)
    all_uris = [*raw_uris, *structured["uris"]]
    uris = [
        uri
        for uri in all_uris
        if uri.lower().startswith(("http://", "https://"))
    ]
    deduped = list(dict.fromkeys(uris))

    # Active markers: raw counts + structured findings
    active = sorted(
        marker
        for marker in ACTIVE_MARKERS
        if counts.get(marker, 0) > 0 or marker in structured["active_markers"]
    )

    # Embedded files
    embedded_files = structured.get("embedded_files", [])

    # JS snippets
    js_snippets = structured.get("js_snippets", [])

    # Obfuscation: hex-escaped names found in raw bytes
    obfuscation = []
    if re.search(rb"/[A-Za-z]*#[0-9A-Fa-f]{2}[A-Za-z]*", normalised):
        obfuscation.append("hex-escaped name")

    # Text excerpt for lure detection
    text_excerpt = structured.get("text", "")

    # Image-only single link heuristic (kept for compat)
    image_only_single_link = bool(
        deduped
        and not structured["notes"]
        and b"/Image" in normalised
        and b"BT" not in normalised
    )

    return {
        "markers": counts,
        "active_markers": active,
        "active": bool(active),
        "uris": deduped,
        "encrypted": structured.get("encrypted", False),
        "pages": structured.get("pages"),
        "image_only_single_link": image_only_single_link,
        "notes": structured["notes"],
        "embedded_files": embedded_files,
        "js_snippets": js_snippets,
        "obfuscation": obfuscation or None,
        "text_excerpt": text_excerpt,
    }
