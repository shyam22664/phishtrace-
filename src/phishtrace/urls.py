"""URL extraction, normalisation, obfuscation detection and defanging."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl, unquote, urlsplit

from bs4 import BeautifulSoup

from .config import Config
from .domains import is_ip, registered_domain, split_host

URL_RE = re.compile(r"(?i)\b(?:https?|hxxps?)://[^\s<>\"'\])]+")
DOMAIN_TEXT_RE = re.compile(r"(?i)\b((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24})\b")
_REDIRECT_PARAMS = {
    "url",
    "redirect",
    "redirect_uri",
    "next",
    "dest",
    "destination",
    "target",
    "continue",
    "return",
    "returnurl",
}


@dataclass
class NormalizedUrl:
    """A URL with its host, registered domain and detected risk flags."""

    raw: str
    scheme: str
    host: str
    registered: str
    userinfo: str = ""
    flags: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Return the normalised URL as a JSON-serialisable dictionary."""
        return {
            "raw": self.raw,
            "scheme": self.scheme,
            "host": self.host,
            "registered": self.registered,
            "userinfo": self.userinfo,
            "flags": list(self.flags),
        }


def _numeric_ip(host: str) -> bool:
    """Detect decimal, hex, octal and padded dotted forms of an IPv4 address."""
    lowered = host.lower()
    if re.fullmatch(r"[0-9]{1,10}", lowered):
        return int(lowered) <= 0xFFFFFFFF
    if re.fullmatch(r"0x[0-9a-f]{1,8}", lowered):
        return True
    parts = lowered.split(".")
    if 1 < len(parts) <= 4 and all(re.fullmatch(r"(0x[0-9a-f]+|0[0-7]+|[0-9]+)", p) for p in parts):
        return True
    return False


def _strip_url_punctuation(url: str) -> str:
    """Remove trailing sentence punctuation that is not part of a URL."""
    return url.rstrip(".,;:!?)]}'\"\u201d\u2019")


def _brand_domain_set(brands: list[dict[str, Any]]) -> set[str]:
    """Collect every domain that really belongs to a configured brand."""
    owned: set[str] = set()
    for brand in brands:
        for key in ("owned_domains", "domains"):
            owned.update(str(d).lower().strip(".") for d in brand.get(key, []))
    return owned


def _brand_used_as_subdomain(host: str, brands: list[dict[str, Any]]) -> bool:
    """Detect examplebank.com.evil.example: a real brand domain placed before another domain."""
    for brand_domain in _brand_domain_set(brands):
        if len(brand_domain) < 8:  # skip very short domains such as g.co (accidental hits)
            continue
        genuine = host == brand_domain or host.endswith(f".{brand_domain}")
        if not genuine and f"{brand_domain}." in f"{host}.":
            return True
    return False


def _looks_like_brand(host: str, brands: list[dict[str, Any]]) -> bool:
    """True when a URL host imitates a brand without belonging to it."""
    if not host:
        return False
    for brand_domain in _brand_domain_set(brands):
        if not brand_domain or len(brand_domain) < 8:
            continue
        if host == brand_domain or host.endswith(f".{brand_domain}"):
            return False  # genuine
        # Heuristic: brand name appears as a full label in the host
        if f".{brand_domain}." in f".{host}.":
            return True
    return False


def extract_urls(text: str, html: str = "") -> list[str]:
    """Extract unique URLs from plain text and common HTML attributes."""
    found: list[str] = []
    for match in URL_RE.finditer(text or ""):
        found.append(_strip_url_punctuation(match.group(0)))

    if html:
        soup = BeautifulSoup(html, "html.parser")
        for tag in soup.find_all(True):
            for attribute in ("href", "src", "action"):
                value = tag.get(attribute)
                if (
                    value
                    and isinstance(value, str)
                    and value.lower().startswith(("http://", "https://"))
                ):
                    found.append(_strip_url_punctuation(value))
            if tag.name == "meta" and str(tag.get("http-equiv", "")).lower() == "refresh":
                content = str(tag.get("content", ""))
                match = re.search(r"(?i)url\s*=\s*['\"]?([^'\"\s;]+)", content)
                if match:
                    found.append(_strip_url_punctuation(match.group(1)))
        for match in URL_RE.finditer(soup.get_text(" ")):
            found.append(_strip_url_punctuation(match.group(0)))

    unique: list[str] = []
    seen: set[str] = set()
    for url in found:
        cleaned = url.strip()
        if cleaned and cleaned.lower() not in seen:
            seen.add(cleaned.lower())
            unique.append(cleaned)
    return unique


def normalize_url(url: str, config: Config | None = None) -> NormalizedUrl:
    """Normalise a URL and flag common phishing obfuscation techniques."""
    raw = (url or "").strip()
    candidate = raw if "://" in raw else f"http://{raw}"
    try:
        parsed = urlsplit(candidate)
    except ValueError:
        return NormalizedUrl(raw=raw, scheme="", host="", registered="")

    host = unquote(parsed.hostname or "").lower().strip(".")
    scheme = parsed.scheme.lower()
    registered = registered_domain(host)
    flags: list[str] = []

    if _numeric_ip(host) or is_ip(host):
        flags.append("raw_ip")
    if "@" in parsed.netloc:
        flags.append("userinfo")
    if "xn--" in host or any(ord(char) > 127 for char in host):
        flags.append("punycode")

    _, _, suffix = split_host(host)
    if config is not None:
        if host in config.shorteners or registered in config.shorteners:
            flags.append("shortener")
        if suffix and suffix.lower() in config.suspicious_tlds:
            flags.append("suspicious_tld")
        # Lookalike brand detection
        if _looks_like_brand(host, config.brands):
            flags.append("lookalike_brand")
    if len([label for label in host.split(".") if label]) > 4:
        flags.append("excessive_subdomains")
    if len(raw) > 200:
        flags.append("long_url")

    query_pairs = parse_qsl(parsed.query, keep_blank_values=True)
    for name, value in query_pairs:
        if name.lower() in _REDIRECT_PARAMS and (
            "http://" in value.lower() or "https://" in value.lower()
        ):
            flags.append("redirect_param")
            break

    userinfo = ""
    if "@" in parsed.netloc:
        userinfo = parsed.netloc.rsplit("@", 1)[0]

    return NormalizedUrl(
        raw=raw,
        scheme=scheme,
        host=host,
        registered=registered,
        userinfo=userinfo,
        flags=flags,
    )


def _is_brand_domain(domain: str, brand: dict[str, Any]) -> bool:
    """Check if a domain belongs to a brand (exact match or subdomain of brand domains)."""
    owned = {d.lower().strip(".") for d in brand.get("owned_domains", [])}
    domains = {d.lower().strip(".") for d in brand.get("domains", [])}
    all_brand_domains = owned | domains
    
    if not domain:
        return False
    domain_lower = domain.lower().strip(".")
    # Check exact match
    if domain_lower in all_brand_domains:
        return True
    # Check if it's a subdomain of a brand domain
    for brand_domain in all_brand_domains:
        if domain_lower.endswith(f".{brand_domain}"):
            return True
    return False


def find_link_text_mismatches(html: str, config: Config | None = None) -> list[dict[str, str]]:
    """Find anchors whose visible text claims a domain different from the href."""
    mismatches: list[dict[str, str]] = []
    if not html:
        return mismatches
    soup = BeautifulSoup(html, "html.parser")
    for anchor in soup.find_all("a"):
        href = anchor.get("href")
        if not href or not isinstance(href, str):
            continue
        if not href.lower().startswith(("http://", "https://")):
            continue
        text = anchor.get_text(" ", strip=True)
        if not text:
            continue
        text_match = DOMAIN_TEXT_RE.search(text)
        if not text_match:
            continue
        text_domain = text_match.group(1).lower()
        try:
            href_host = urlsplit(href).hostname or ""
        except ValueError:
            continue
        text_registered = registered_domain(text_domain)
        href_registered = registered_domain(href_host)
        if text_registered and href_registered and text_registered != href_registered:
            # Check if both domains belong to the same brand (brand-owned redirectors)
            is_brand_redirect = False
            if config:
                for brand in config.brands:
                    brand_name = str(brand.get("name", "")).lower()
                    text_is_brand = _is_brand_domain(text_registered, brand)
                    href_is_brand = _is_brand_domain(href_registered, brand)
                    # Both belong to the same brand
                    if text_is_brand and href_is_brand:
                        is_brand_redirect = True
                        break
            if not is_brand_redirect:
                mismatches.append(
                    {
                        "text": text,
                        "text_domain": text_registered,
                        "href": href,
                        "href_domain": href_registered,
                    }
                )
    return mismatches


def defang(value: str) -> str:
    """Defang a URL, domain or email address for safe display."""
    text = value or ""
    text = text.replace("https://", "hxxps://").replace("http://", "hxxp://")
    text = text.replace(".", "[.]")
    text = text.replace("@", "[at]")
    return text


def defang_email(value: str) -> str:
    """Defang an email address (``@`` becomes ``[at]`` and dots are bracketed)."""
    return defang(value)


def analyse_urls(text: str, html: str, sender_domain: str, config: Config) -> dict[str, Any]:
    """Extract, normalise and compare every URL in a message body."""
    extracted = extract_urls(text, html)
    normalized_objects = [normalize_url(url, config) for url in extracted]
    normalized = [item.to_dict() for item in normalized_objects]
    mismatches = find_link_text_mismatches(html, config)
    sender_registered = registered_domain(sender_domain) if sender_domain else ""

    link_domains = [item.registered for item in normalized_objects if item.registered]
    differs = bool(sender_registered) and any(
        domain != sender_registered for domain in link_domains
    )
    all_sender = bool(sender_registered and link_domains) and all(
        domain == sender_registered for domain in link_domains
    )

    return {
        "urls": extracted,
        "normalized": normalized,
        "mismatches": mismatches,
        "sender_registered": sender_registered,
        "domain_differs_sender": differs,
        "all_links_sender_domain": all_sender,
    }
