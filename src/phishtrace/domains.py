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


def is_ip(host: str) -> bool:
    """Return True when ``host`` is a literal IPv4/IPv6 address."""
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def is_documentation_ip(host: str) -> bool:
    """Return True for RFC 5737 documentation ranges used by the sample data."""
    try:
        address = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    return any(address in network for network in DOCUMENTATION_NETWORKS)


def is_private_or_special(host: str) -> bool:
    """Return True for private, loopback, link-local or otherwise unusable IPs.

    Documentation ranges are treated as usable so the bundled samples can show
    a plausible origin IP; they are still fake by design.
    """
    if is_documentation_ip(host):
        return False
    try:
        address = ipaddress.ip_address(host.strip("[]"))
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
