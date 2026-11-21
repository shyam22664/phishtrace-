"""Header analysis: authentication results, sender identity and Received chain."""

from __future__ import annotations

import re
from email.message import Message
from email.utils import parseaddr
from typing import Any

from .config import Config
from .domains import (
    address_from_header,
    host_from_address,
    is_private_or_special,
    registered_domain,
)

AUTH_RESULTS = {"pass", "fail", "softfail", "neutral", "none", "temperror", "permerror"}

_RECEIVED_IP_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
_MESSAGE_ID_RE = re.compile(r"<([^<>@\s]+)@([^<>\s]+)>")


def _normalise_result(value: str) -> str:
    """Return a lower-case auth result if it is one of the known values."""
    value = (value or "").strip().lower()
    return value if value in AUTH_RESULTS else value or "none"


def _find(pattern: str, text: str) -> str:
    """Return the first capture group for ``pattern`` in ``text`` or ``""``."""
    match = re.search(pattern, text, re.IGNORECASE)
    return match.group(1) if match else ""


def parse_authentication_results(msg: Message) -> dict[str, Any]:
    """Extract SPF, DKIM and DMARC results from Authentication-Results/Received-SPF."""
    result: dict[str, Any] = {
        "spf": "missing",
        "dkim": "missing",
        "dmarc": "missing",
        "smtp_mailfrom": "",
        "header_from": "",
        "dkim_d": "",
        "sources": [],
    }
    found: set[str] = set()

    for header in msg.get_all("Authentication-Results") or []:
        text = str(header)
        result["sources"].append("Authentication-Results")
        for key in ("spf", "dkim", "dmarc"):
            if key in found:
                continue
            value = _find(rf"\b{key}\s*=\s*([A-Za-z]+)", text)
            if value:
                result[key] = _normalise_result(value)
                found.add(key)
        if not result["smtp_mailfrom"]:
            result["smtp_mailfrom"] = _find(r"smtp\.mailfrom\s*=\s*([^\s;()]+)", text)
        if not result["header_from"]:
            result["header_from"] = _find(r"header\.from\s*=\s*([^\s;()]+)", text)
        if not result["dkim_d"]:
            result["dkim_d"] = _find(r"header\.d\s*=\s*([^\s;()]+)", text)

    if result["spf"] == "missing":
        received_spf = msg.get("Received-SPF")
        if received_spf:
            token = str(received_spf).strip().split()[0] if str(received_spf).strip() else ""
            if token:
                result["spf"] = _normalise_result(token)
                result["sources"].append("Received-SPF")

    return result


def _registrable(value: str) -> str:
    """Return the registered domain for a host or email address value."""
    if not value:
        return ""
    if "@" in value:
        return registered_domain(host_from_address(value))
    return registered_domain(value)


def check_domain_alignment(
    from_domain: str,
    dkim_d: str,
    mailfrom_domain: str,
) -> dict[str, Any]:
    """Check relaxed DMARC alignment between From, DKIM d= and SMTP MAIL FROM."""
    from_registered = _registrable(from_domain)
    dkim_registered = _registrable(dkim_d)
    mailfrom_registered = _registrable(mailfrom_domain)
    dkim_aligned = bool(from_registered and from_registered == dkim_registered)
    spf_aligned = bool(from_registered and from_registered == mailfrom_registered)
    return {
        "from_domain": from_domain.lower(),
        "from_registered": from_registered,
        "dkim_domain": dkim_d.lower(),
        "dkim_registered": dkim_registered,
        "mailfrom_domain": mailfrom_domain.lower(),
        "mailfrom_registered": mailfrom_registered,
        "dkim_aligned": dkim_aligned,
        "spf_aligned": spf_aligned,
        "dmarc_aligned": dkim_aligned or spf_aligned,
    }


def check_reply_to_mismatch(msg: Message) -> dict[str, Any]:
    """Compare the Reply-To registered domain with the From registered domain."""
    from_address = address_from_header(str(msg.get("From", "")))
    reply_to = str(msg.get("Reply-To", "")) or str(msg.get("Return-Path", ""))
    reply_address = address_from_header(reply_to)
    from_registered = _registrable(from_address)
    reply_registered = _registrable(reply_address)
    return {
        "from": from_address,
        "from_domain": from_registered,
        "reply_to": reply_address,
        "reply_to_domain": reply_registered,
        "mismatch": bool(
            from_registered and reply_registered and from_registered != reply_registered
        ),
    }


def check_return_path_mismatch(msg: Message) -> dict[str, Any]:
    """Compare the Return-Path registered domain with the From registered domain."""
    from_address = address_from_header(str(msg.get("From", "")))
    return_path = address_from_header(str(msg.get("Return-Path", "")))
    from_registered = _registrable(from_address)
    return_registered = _registrable(return_path)
    return {
        "from": from_address,
        "from_domain": from_registered,
        "return_path": return_path,
        "return_path_domain": return_registered,
        "mismatch": bool(
            from_registered and return_registered and from_registered != return_registered
        ),
    }


def check_display_name_spoof(msg: Message, brands: list[dict[str, Any]]) -> dict[str, Any]:
    """Detect a protected brand shown in the display name from a non-brand domain."""
    from_value = str(msg.get("From", ""))
    shown_name, from_address = parseaddr(from_value)
    from_registered = _registrable(from_address)
    lowered = (shown_name or "").lower()

    for brand in brands:
        name = str(brand.get("name", "")).lower()
        if not name or name not in lowered:
            continue
        brand_domains = {str(domain).lower() for domain in brand.get("domains", [])}
        if from_registered in brand_domains:
            continue
        return {
            "spoofed": True,
            "brand": name,
            "display_name": shown_name,
            "from_domain": from_registered,
            "reason": f"display name contains '{name}' but sender domain is '{from_registered}'",
        }
    return {
        "spoofed": False,
        "brand": "",
        "display_name": shown_name,
        "from_domain": from_registered,
    }


def _edit_distance(left: str, right: str) -> int:
    """Return the Levenshtein distance between two short strings."""
    if left == right:
        return 0
    if not left:
        return len(right)
    if not right:
        return len(left)
    previous = list(range(len(right) + 1))
    for i, left_char in enumerate(left, start=1):
        current = [i]
        for j, right_char in enumerate(right, start=1):
            cost = 0 if left_char == right_char else 1
            current.append(min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + cost))
        previous = current
    return previous[-1]


def _deconfuse(value: str) -> str:
    """Normalise common character substitutions used in look-alike domains."""
    return (
        value.lower()
        .replace("1", "l")
        .replace("0", "o")
        .replace("5", "s")
        .replace("rn", "m")
        .replace("vv", "w")
    )


def check_lookalike_domain(domain: str, brands: list[dict[str, Any]]) -> dict[str, Any]:
    """Detect look-alike sender domains using edit distance, substitutions and punycode."""
    host = (domain or "").strip().lower().strip(".")
    registered = registered_domain(host)
    if not registered:
        return {"lookalike": False, "brand": "", "method": ""}

    brand_entries = [
        (
            str(brand.get("name", "")).lower(),
            {str(item).lower() for item in brand.get("domains", [])},
        )
        for brand in brands
        if brand.get("name")
    ]
    for _, domains in brand_entries:
        if registered in domains:
            return {"lookalike": False, "brand": "", "method": ""}

    labels = registered.split(".")
    if any(label.startswith("xn--") for label in labels):
        return {"lookalike": True, "brand": "", "method": "punycode"}

    core_label = labels[0] if labels else ""
    deconfused_label = _deconfuse(core_label)

    for name, domains in brand_entries:
        if name in deconfused_label and core_label != name:
            return {"lookalike": True, "brand": name, "method": "character substitution"}
        if name in deconfused_label and registered not in domains:
            return {"lookalike": True, "brand": name, "method": "keyword in different domain"}
        distance = _edit_distance(deconfused_label, name)
        if 0 < distance <= 2:
            return {"lookalike": True, "brand": name, "method": "edit distance"}
    return {"lookalike": False, "brand": "", "method": ""}


def parse_received_chain(msg: Message) -> list[dict[str, Any]]:
    """Parse Received headers into hops, newest first."""
    hops: list[dict[str, Any]] = []
    for header in msg.get_all("Received") or []:
        text = str(header).replace("\r", " ").replace("\n", " ")
        from_match = re.search(r"\bfrom\s+(\S+)", text, re.IGNORECASE)
        by_match = re.search(r"\bby\s+(\S+)", text, re.IGNORECASE)
        ip_match = _RECEIVED_IP_RE.search(text)
        timestamp = text.rsplit(";", 1)[-1].strip() if ";" in text else ""
        ip = ip_match.group(1) if ip_match else ""
        hops.append(
            {
                "from": from_match.group(1).strip("()") if from_match else "",
                "by": by_match.group(1).strip("()") if by_match else "",
                "ip": ip,
                "timestamp": timestamp,
                "private": bool(ip) and is_private_or_special(ip),
            }
        )
    return hops


def likely_origin_ip(hops: list[dict[str, Any]]) -> str:
    """Return the likely originating public IP, reading hops bottom-up."""
    for hop in reversed(hops):
        ip = hop.get("ip", "")
        if ip and not is_private_or_special(ip):
            return ip
    return ""


def extract_misc_headers(msg: Message) -> dict[str, Any]:
    """Extract Message-ID alignment and other useful miscellaneous headers."""
    from_address = address_from_header(str(msg.get("From", "")))
    from_registered = _registrable(from_address)
    message_id = str(msg.get("Message-ID", ""))
    match = _MESSAGE_ID_RE.search(message_id)
    message_id_domain = match.group(2).lower() if match else ""
    return {
        "from": from_address,
        "from_registered": from_registered,
        "reply_to": address_from_header(str(msg.get("Reply-To", ""))),
        "return_path": address_from_header(str(msg.get("Return-Path", ""))),
        "message_id": message_id,
        "message_id_domain": message_id_domain,
        "message_id_registered": registered_domain(message_id_domain),
        "message_id_mismatch": bool(
            from_registered
            and message_id_domain
            and registered_domain(message_id_domain) != from_registered
        ),
        "list_unsubscribe": bool(msg.get("List-Unsubscribe")),
        "x_mailer": str(msg.get("X-Mailer", "")),
        "date": str(msg.get("Date", "")),
        "subject": str(msg.get("Subject", "")),
        "to": str(msg.get("To", "")),
    }


def analyse_headers(parsed: Any, config: Config) -> dict[str, Any]:
    """Run every header check and return one dictionary for scoring and reports."""
    msg = parsed.msg
    if msg is None:
        return {
            "auth": parse_authentication_results(Message()),
            "alignment": check_domain_alignment("", "", ""),
            "reply_to": check_reply_to_mismatch(Message()),
            "return_path": check_return_path_mismatch(Message()),
            "display_name": {"spoofed": False, "brand": "", "display_name": "", "from_domain": ""},
            "lookalike": {"lookalike": False, "brand": "", "method": ""},
            "received": [],
            "origin_ip": "",
            "misc": extract_misc_headers(Message()),
        }
    auth = parse_authentication_results(msg)
    alignment = check_domain_alignment(
        host_from_address(str(msg.get("From", ""))),
        auth.get("dkim_d", ""),
        auth.get("smtp_mailfrom", "") or host_from_address(str(msg.get("Return-Path", ""))),
    )
    reply_to = check_reply_to_mismatch(msg)
    return_path = check_return_path_mismatch(msg)
    display_name = check_display_name_spoof(msg, config.brands)
    lookalike = check_lookalike_domain(host_from_address(str(msg.get("From", ""))), config.brands)
    received = parse_received_chain(msg)
    misc = extract_misc_headers(msg)
    return {
        "auth": auth,
        "alignment": alignment,
        "reply_to": reply_to,
        "return_path": return_path,
        "display_name": display_name,
        "lookalike": lookalike,
        "received": received,
        "origin_ip": likely_origin_ip(received),
        "misc": misc,
    }
