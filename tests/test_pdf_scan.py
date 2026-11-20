"""Tests for raw-byte PDF scanning."""

from __future__ import annotations

from phishtrace.pdf_scan import scan_pdf


def test_scan_pdf_active_markers_and_uri():
    payload = (
        b"%PDF-1.4\n"
        b"1 0 obj << /OpenAction 2 0 R /JavaScript (app.alert(1)) >> endobj\n"
        b"2 0 obj << /A << /S /URI /URI (http://203.0.113.9/login) >> >> endobj\n"
        b"%%EOF"
    )
    result = scan_pdf(payload)
    assert result["active"] is True
    assert "OpenAction" in result["active_markers"]
    assert "JavaScript" in result["active_markers"]
    assert "http://203.0.113.9/login" in result["uris"]


def test_scan_pdf_hex_obfuscated_marker():
    payload = b"%PDF-1.4\n/J#61vaScript (x)\n%%EOF"
    result = scan_pdf(payload)
    assert result["markers"]["JavaScript"] == 1
    assert result["active"] is True


def test_scan_pdf_clean_document():
    payload = b"%PDF-1.4\n1 0 obj << /Type /Catalog >> endobj\n%%EOF"
    result = scan_pdf(payload)
    assert result["active"] is False
    assert result["uris"] == []
    assert result["encrypted"] is False


def test_scan_pdf_survives_garbage():
    result = scan_pdf(b"%PDF-1.4\nthis is not a real pdf")
    assert isinstance(result["markers"], dict)
    assert isinstance(result["notes"], list)
