"""Domain and address helpers shared by the analysis modules."""

from __future__ import annotations

import ipaddress
import re
from email.utils import parseaddr
from functools import lru_cache

import tldextract

_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())

DOCUMENTATION_NETWORKS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)


@lru_cache(maxsize=1024)
def split_host(host: str) -> tuple[str, str, str]:
    """Split a hostname into ``(subdomain, domain, suffix)`` offline."""
    host = (host or "").strip().strip(".").lower()
    if not host:
        return "", "", ""
    try:
        ipaddress.ip_address(host)
        return "", host, ""
    except ValueError:
        pass
    extracted = _EXTRACTOR(host)
    return extracted.subdomain, extracted.domain, extracted.suffix


@lru_cache(maxsize=1024)
def registered_domain(host: str) -> str:
    """Return the registered domain, with a last-two-labels fallback."""
    host = (host or "").strip().strip(".").lower()
    if not host:
        return ""
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    subdomain, domain, suffix = split_host(host)
    if suffix and domain:
        return f"{domain}.{suffix}"
    labels = [label for label in host.split(".") if label]
    if len(labels) >= 2:
        return ".".join(labels[-2:])
    return host


def host_from_address(value: str) -> str:
    """Extract the lower-case domain part from an email address or display name."""
    if not value:
        return ""
    match = re.search(r"@([A-Za-z0-9._-]+)", value)
    if match:
        return match.group(1).lower().strip(".")
    _, address = parseaddr(value)
    if "@" in address:
        return address.rsplit("@", 1)[1].lower().strip(".")
    return ""


def address_from_header(value: str) -> str:
    """Return the bare email address from a header value."""
    if not value:
        return ""
    _, address = parseaddr(value)
    return address.strip()


def canonical_ip(host: str) -> str | None:
    """Convert standard or obfuscated IP hosts to canonical dotted IP string."""
    cleaned = (host or "").strip().strip("[]").strip(".").lower()
    if not cleaned:
        return None
    try:
        addr = ipaddress.ip_address(cleaned)
        return str(addr)
    except ValueError:
        pass

    # Single integer decimal
    if re.fullmatch(r"[0-9]+", cleaned):
        try:
            val = int(cleaned, 10)
            if 0 <= val <= 0xFFFFFFFF:
                return str(ipaddress.IPv4Address(val))
        except (ValueError, OverflowError):
            pass

    # Single integer hex
    if re.fullmatch(r"0x[0-9a-f]+", cleaned):
        try:
            val = int(cleaned, 16)
            if 0 <= val <= 0xFFFFFFFF:
                return str(ipaddress.IPv4Address(val))
        except (ValueError, OverflowError):
            pass

    # Dotted notation with octal/hex/decimal parts
    parts = cleaned.split(".")
    if len(parts) == 4:
        parsed_parts: list[int] = []
        for p in parts:
            try:
                if p.startswith("0x"):
                    num = int(p, 16)
                elif p.startswith("0") and len(p) > 1 and all(c in "01234567" for c in p):
                    num = int(p, 8)
                elif p.isdigit():
                    num = int(p, 10)
                else:
                    return None
                if not (0 <= num <= 255):
                    return None
                parsed_parts.append(num)
            except (ValueError, OverflowError):
                return None
        return ".".join(str(n) for n in parsed_parts)

    return None


def is_ip(host: str) -> bool:
    """Return True when ``host`` is a literal or obfuscated IPv4/IPv6 address."""
    return canonical_ip(host) is not None


def is_documentation_ip(host: str) -> bool:
    """Return True for RFC 5737 documentation ranges used by the sample data."""
    canon = canonical_ip(host)
    if not canon:
        return False
    try:
        address = ipaddress.ip_address(canon)
    except ValueError:
        return False
    return any(address in network for network in DOCUMENTATION_NETWORKS)


def is_private_or_special(host: str, exclude_documentation: bool = False) -> bool:
    """Return True for private, loopback, link-local or otherwise unusable IPs.

    Documentation ranges are treated as usable by default so the bundled samples can show
    a plausible origin IP; they are still fake by design.
    """
    canon = canonical_ip(host)
    if not canon:
        return False
    if is_documentation_ip(canon):
        return exclude_documentation
    try:
        address = ipaddress.ip_address(canon)
    except ValueError:
        return False
    return (
        address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_reserved
        or address.is_unspecified
    )
