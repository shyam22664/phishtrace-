"""Tests for ZIP listing, password-in-body detection and bomb guards."""

from __future__ import annotations

import io
import zipfile

from phishtrace.archive_scan import find_password_in_body, scan_archive, scan_zip
from phishtrace.config import load_config


def _zip_bytes(names: dict[str, bytes]) -> bytes:
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, payload in names.items():
            archive.writestr(name, payload)
    return stream.getvalue()


def test_scan_zip_lists_entries_and_flags_risky_names():
    config = load_config()
    payload = _zip_bytes({"invoice.pdf.exe": b"MZ" + b"\x00" * 32, "readme.txt": b"hello"})
    result = scan_zip(payload, config)
    assert result["format"] == "zip"
    assert result["entry_count"] == 2
    assert "invoice.pdf.exe" in result["risky_entries"]
    assert result["encrypted"] is False


def test_scan_zip_bomb_guard():
    config = load_config()
    config.settings["limits"]["max_archive_uncompressed_bytes"] = 1
    payload = _zip_bytes({"big.txt": b"A" * 1000})
    result = scan_zip(payload, config)
    assert result["zip_bomb"] is True


def test_scan_zip_entry_limit():
    config = load_config()
    config.settings["limits"]["max_archive_entries"] = 1
    payload = _zip_bytes({"a.txt": b"a", "b.txt": b"b"})
    result = scan_zip(payload, config)
    assert result["truncated"] is True


def test_scan_archive_detects_rar_without_extracting():
    config = load_config()
    payload = b"Rar!\x1a\x07\x00" + b"\x00" * 32
    result = scan_archive(payload, config)
    assert result["format"] == "rar"
    assert result["notes"]
    assert result["entries"] == []


def test_find_password_in_body():
    config = load_config()
    assert find_password_in_body("Open the attachment. Password: 1234", config) == "Password: 1234"
    assert find_password_in_body("pwd=secret", config) == "pwd=secret"
    assert find_password_in_body("no secret here", config) == ""
