"""Static PE executable analysis: header structure, embedded URLs/IPs and risky strings.

Nothing is executed. The module validates the DOS/PE headers, reads a handful of
header fields, extracts human-readable strings and checks for indicators that an
executable attachment is suspicious in a phishing context.
"""

from __future__ import annotations

import re
import struct
from typing import Any

_DOS_HEADER_SIZE = 64
_PE_SIGNATURE = b"PE\x00\x00"

_MACHINE_TYPES = {
    0x014C: "x86",
    0x0200: "IA64",
    0x8664: "x64",
}

_SUBSYSTEMS = {
    1: "native",
    2: "GUI",
    3: "console",
    5: "OS/2",
    7: "POSIX",
    9: "Windows CE",
    10: "UEFI application",
    11: "UEFI boot driver",
    12: "UEFI runtime driver",
    13: "native Windows",
}

_SUSPICIOUS_STRINGS = (
    "powershell",
    "powershel",
    "cscript",
    "wscript",
    "mshta",
    "bitsadmin",
    "certutil",
    "rundll32",
    "regsvr32",
    "vbscript",
    "javascript:",
    "eval(",
    "shell.exec",
    "wscript.shell",
    "http://",
    "https://",
    "ftp://",
    "createprocess",
    "virtualalloc",
    "createremotethread",
    "winhttp",
    "wscript.exec",
)

_URL_RE = re.compile(rb"https?://[^\x00-\x20\"'<>]+", re.IGNORECASE)
_IP_RE = re.compile(rb"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b")

_PACKED_SECTION_NAMES = {
    ".upx",
    ".packed",
    ".aspack",
    ".pepack",
    ".themida",
    ".vmp",
    ".mpack",
    ".pec2",
}


def scan_pe(data: bytes) -> dict[str, Any]:
    """Analyse a PE executable without executing it.

    Returns a dict with keys:
    - "valid": bool, True if DOS/PE headers parse correctly
    - "machine": str or None, target architecture
    - "subsystem": str or None, Windows subsystem
    - "is_dll"/"is_exe": bool
    - "sections": list of section names
    - "embedded_urls"/"embedded_ips": list of extracted URLs/IPs
    - "suspicious_strings": list of risky API/protocol strings found
    - "packed": bool, heuristic for packed/crypted executable
    - "notes": list of parsing notes
    """
    result: dict[str, Any] = {
        "valid": False,
        "machine": None,
        "subsystem": None,
        "is_dll": False,
        "is_exe": False,
        "sections": [],
        "embedded_urls": [],
        "embedded_ips": [],
        "suspicious_strings": [],
        "packed": False,
        "notes": [],
    }
    if len(data) < _DOS_HEADER_SIZE:
        result["notes"].append("too small to be a PE")
        return result
    if data[:2] != b"MZ":
        result["notes"].append("not a DOS MZ executable")
        return result
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew > len(data) - 4 or data[e_lfanew : e_lfanew + 4] != _PE_SIGNATURE:
        result["notes"].append("PE signature missing at e_lfanew")
        return result

    result["valid"] = True
    coff_offset = e_lfanew + 4
    machine, num_sections, size_optional_header, characteristics = struct.unpack_from(
        "<HHHH", data, coff_offset + 2
    )
    result["machine"] = _MACHINE_TYPES.get(machine, f"0x{machine:04X}")
    result["is_dll"] = bool(characteristics & 0x2000)
    result["is_exe"] = bool(characteristics & 0x0002)

    optional_offset = coff_offset + 20
    subsystem = struct.unpack_from("<H", data, optional_offset + 68)[0]
    result["subsystem"] = _SUBSYSTEMS.get(subsystem, f"0x{subsystem:04X}")

    section_offset = optional_offset + size_optional_header
    for i in range(num_sections):
        sec_offset = section_offset + i * 40
        if sec_offset + 40 > len(data):
            break
        name = data[sec_offset : sec_offset + 8].rstrip(b"\x00").decode(
            "ascii", errors="replace"
        )
        result["sections"].append(name)

    # Extract strings from the executable body.
    body_start = section_offset if section_offset < len(data) else len(data)
    body = data[body_start:]
    text = body.decode("latin-1", errors="replace").lower()
    urls = [m.group(0).decode("latin-1", errors="replace") for m in _URL_RE.finditer(body)]
    ips = [m.group(0).decode("latin-1", errors="replace") for m in _IP_RE.finditer(body)]
    suspicious = [s for s in _SUSPICIOUS_STRINGS if s.lower() in text]

    result["embedded_urls"] = list(dict.fromkeys(urls))[:20]
    result["embedded_ips"] = list(dict.fromkeys(ips))[:20]
    result["suspicious_strings"] = suspicious[:20]

    if any(name.lower() in _PACKED_SECTION_NAMES for name in result["sections"]):
        result["packed"] = True
        result["notes"].append("likely packed executable")

    if num_sections == 0:
        result["notes"].append("executable has no sections")
    return result
