"""Safe archive inspection: list entries, never extract, with bomb guards."""

from __future__ import annotations

import io
import re
import zipfile
from typing import Any

from .config import Config
from .filetype import detect_type


def find_password_in_body(text: str, config: Config) -> str:
    """Return the password phrase found in the body, or an empty string."""
    for keyword in config.password_keywords:
        pattern = re.compile(
            rf"\b{re.escape(keyword)}\b\s*[:=]\s*(\S{{1,64}})",
            re.IGNORECASE,
        )
        match = pattern.search(text or "")
        if match:
            return match.group(0)
    return ""


def _entry_flags(name: str, config: Config) -> list[str]:
    """Return risky-name flags for one archive member without importing attachments."""
    from .attachments import check_double_extension, check_risky_extension

    flags: list[str] = []
    if check_double_extension(name, config):
        flags.append("double_extension")
    if check_risky_extension(name, config):
        flags.append("risky_extension")
    return flags


def scan_zip(data: bytes, config: Config) -> dict[str, Any]:
    """List ZIP members and detect encryption, risky names and zip bombs."""
    max_entries = config.limit("max_archive_entries", 1000)
    max_uncompressed = config.limit("max_archive_uncompressed_bytes", 536_870_912)
    max_ratio = config.limit("max_archive_ratio", 1000)

    result: dict[str, Any] = {
        "format": "zip",
        "entries": [],
        "entry_count": 0,
        "encrypted": False,
        "risky_entries": [],
        "total_uncompressed": 0,
        "compression_ratio": 0.0,
        "zip_bomb": False,
        "truncated": False,
        "notes": [],
    }
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except (zipfile.BadZipFile, OSError) as exc:
        result["notes"].append(f"ZIP could not be opened: {exc}")
        return result

    with archive:
        infos = archive.infolist()
        result["entry_count"] = len(infos)
        compressed_total = sum(info.compress_size for info in infos)
        uncompressed_total = sum(info.file_size for info in infos)
        result["total_uncompressed"] = uncompressed_total
        if compressed_total:
            result["compression_ratio"] = round(uncompressed_total / compressed_total, 2)

        for index, info in enumerate(infos):
            if index >= max_entries:
                result["truncated"] = True
                result["notes"].append(f"archive entry limit of {max_entries} reached")
                break
            encrypted = bool(info.flag_bits & 0x1)
            if encrypted:
                result["encrypted"] = True
            flags = _entry_flags(info.filename, config)
            result["entries"].append(
                {
                    "name": info.filename,
                    "size": info.file_size,
                    "compressed_size": info.compress_size,
                    "encrypted": encrypted,
                    "flags": flags,
                }
            )
            if flags:
                result["risky_entries"].append(info.filename)

            # One level nested ZIP / JAR inspection
            lower_name = info.filename.lower()
            if (
                lower_name.endswith((".zip", ".jar"))
                and info.file_size <= 10_000_000
                and not encrypted
            ):
                try:
                    inner_bytes = archive.read(info.filename)
                    with zipfile.ZipFile(io.BytesIO(inner_bytes)) as inner_zf:
                        for inner_info in inner_zf.infolist():
                            inner_flags = _entry_flags(inner_info.filename, config)
                            if inner_flags:
                                result["risky_entries"].append(
                                    f"{info.filename}->{inner_info.filename}"
                                )
                except Exception:
                    pass

    if uncompressed_total > max_uncompressed:
        result["zip_bomb"] = True
        result["notes"].append("archive expands beyond the configured size limit")
    if compressed_total and result["compression_ratio"] > max_ratio:
        result["zip_bomb"] = True
        result["notes"].append("archive compression ratio exceeds the configured limit")
    return result


def _is_rar_encrypted(data: bytes) -> bool:
    """Best-effort encryption detection for RAR4 and RAR5 without third-party libraries."""
    if data.startswith(b"Rar!\x1a\x07\x00"):  # RAR4
        # File header block flags: bit 0x0080 indicates encryption
        for i in range(7, min(len(data) - 5, 4096)):
            if data[i] in (0x73, 0x74):  # MAIN_HEAD or FILE_HEAD
                flags = int.from_bytes(data[i + 1 : i + 3], "little")
                if flags & 0x0080:
                    return True
    elif data.startswith(b"Rar!\x1a\x07\x01\x00"):  # RAR5
        # Archive encryption header block type is 4
        if b"\x04" in data[8 : min(len(data), 65536)]:
            return True
    return False


def _is_7z_encrypted(data: bytes) -> bool:
    """Best-effort encryption detection for 7-Zip by searching for AES coder ID bytes."""
    # 7z AES coder ID bytes: 06 F1 07 01
    return bytes.fromhex("06 F1 07 01") in data[:65536]


def scan_archive(data: bytes, config: Config) -> dict[str, Any]:
    """Inspect an archive by format; RAR/7z contents are never extracted."""
    detected = detect_type(data)
    if detected == "zip":
        return scan_zip(data, config)
    if detected in {"rar", "7z"}:
        encrypted = False
        if detected == "rar":
            encrypted = _is_rar_encrypted(data)
        elif detected == "7z":
            encrypted = _is_7z_encrypted(data)
        return {
            "format": detected,
            "entries": [],
            "entry_count": 0,
            "encrypted": encrypted,
            "uninspectable": True,
            "risky_entries": [],
            "total_uncompressed": 0,
            "compression_ratio": 0.0,
            "zip_bomb": False,
            "truncated": False,
            "notes": [
                f"{detected.upper()} contents cannot be inspected without extra dependencies"
            ],
        }
    return {
        "format": detected,
        "entries": [],
        "entry_count": 0,
        "encrypted": False,
        "uninspectable": False,
        "risky_entries": [],
        "total_uncompressed": 0,
        "compression_ratio": 0.0,
        "zip_bomb": False,
        "truncated": False,
        "notes": ["not an archive"],
    }
