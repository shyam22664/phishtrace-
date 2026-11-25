"""Core analysis entry point: raw email bytes in, :class:`AnalysisResult` out."""

from __future__ import annotations

import re
from dataclasses import replace
from typing import Any
from urllib.parse import urlsplit

from bs4 import BeautifulSoup

from . import (
    archive_scan,
    domains,
    enrichment,
    headers,
    html_scan,
    ioc,
    mitre,
    scoring,
    splunk,
    urls,
)
from .attachments import analyse_attachments
from .config import Config
from .models import AnalysisResult
from .parser import ParsedEmail, parse_email

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,255}\.[A-Za-z]{2,24}")

_HEADER_FIELD_RE = re.compile(
    rb"^(?:From|To|Subject|Date|Received|Message-ID|MIME-Version|Content-Type|Return-Path):",
    re.IGNORECASE | re.MULTILINE,
)


def _looks_like_email(raw: bytes) -> bool:
    return bool(raw and _HEADER_FIELD_RE.search(raw[:65536]))


def _html_to_text(html: str) -> str:
    """Strip tags from HTML for keyword matching without rendering anything."""
    if not html:
        return ""
    try:
        return BeautifulSoup(html, "html.parser").get_text(" ")
    except Exception:  # pragma: no cover - defensive
        return re.sub(r"<[^>]+>", " ", html)


def _ioc_candidates(
    parsed: ParsedEmail,
    header_info: dict[str, Any],
    url_analysis: dict[str, Any],
    attachment_result: dict[str, Any],
    body_text: str,
    config: Config | None = None,
) -> list[tuple[Any, ...]]:
    """Collect ``(type, value, source, [hunt, note])`` IOC candidates from every analysis layer."""
    candidates: list[tuple[Any, ...]] = []
    misc = header_info.get("misc", {})

    brand_domains: set[str] = set()
    shortener_domains: set[str] = set()
    if config is not None:
        for b in config.brands:
            for d in b.get("owned_domains", b.get("domains", [])):
                brand_domains.add(str(d).lower().strip("."))
        shortener_domains = {str(s).lower().strip(".") for s in config.shorteners}

    link_text_domains: set[str] = set()
    for mismatch in url_analysis.get("mismatches", []):
        td = mismatch.get("text_domain", "")
        if td:
            link_text_domains.add(td.lower().strip("."))

    def _tag_domain_or_url(val: str, host: str = "", reg: str = "") -> tuple[bool, str]:
        h = (host or val).lower().strip(".")
        r = (reg or domains.registered_domain(h) or h).lower().strip(".")
        if (
            h in brand_domains
            or r in brand_domains
            or any(h == b or h.endswith(f".{b}") for b in brand_domains)
            or h in link_text_domains
            or r in link_text_domains
        ):
            return False, "link text / brand"
        if h in shortener_domains or r in shortener_domains:
            return True, "URL shortener (low confidence)"
        return True, ""

    def _is_trusted_relay_ip(ip: str, hop: dict[str, Any], sender_domain: str) -> bool:
        """Check if an IP from a Received header is a trusted relay (both from and by are brand domains)."""
        if not config:
            return False
        from_host = hop.get("from", "")
        by_host = hop.get("by", "")
        if not from_host or not by_host:
            return False
        from_reg = domains.registered_domain(from_host).lower().strip(".")
        by_reg = domains.registered_domain(by_host).lower().strip(".")
        sender_reg = domains.registered_domain(sender_domain).lower().strip(".")
        # Trust if both from and by are the sender's domain or a brand domain
        if sender_reg and from_reg == sender_reg and by_reg == sender_reg:
            return True
        if from_reg in brand_domains and by_reg in brand_domains:
            return True
        return False

    sender_domain = misc.get("from_registered", "")

    if misc.get("from"):
        candidates.append(("email", misc["from"], "header:From"))
    if misc.get("reply_to") and misc["reply_to"] != misc.get("from"):
        candidates.append(("email", misc["reply_to"], "header:Reply-To"))
    if misc.get("return_path") and misc["return_path"] != misc.get("from"):
        candidates.append(("email", misc["return_path"], "header:Return-Path"))

    for hop in header_info.get("received", []):
        if hop.get("ip"):
            canon_hop = domains.canonical_ip(hop["ip"]) or hop["ip"]
            hunt = True
            note = ""
            if _is_trusted_relay_ip(canon_hop, hop, sender_domain):
                hunt = False
                note = "trusted relay"
            candidates.append(("ip", canon_hop, "header:Received", hunt, note))
    if header_info.get("origin_ip"):
        canon_origin = domains.canonical_ip(header_info["origin_ip"]) or header_info["origin_ip"]
        candidates.append(("ip", canon_origin, "header:Received"))

    for item in url_analysis.get("normalized", []):
        raw_url = item.get("raw", "")
        host = item.get("host", "")
        reg = item.get("registered", "")
        hunt, note = _tag_domain_or_url(raw_url, host=host, reg=reg)
        if raw_url:
            candidates.append(("url", raw_url, "body", hunt, note))
        canon = domains.canonical_ip(host) or domains.canonical_ip(reg)
        if canon:
            candidates.append(("ip", canon, "body link", hunt, note))
        elif reg:
            candidates.append(("domain", reg, "body link", hunt, note))

    for email in EMAIL_RE.findall(body_text):
        candidates.append(("email", email, "body", False, "email address"))
        domain = email.rsplit("@", 1)[-1]
        hunt, note = _tag_domain_or_url(domain)
        candidates.append(("domain", domain, "body email", hunt, note))

    infos = attachment_result.get("attachments", [])
    candidates.extend(
        ioc.attachment_ioc_candidates(infos, attachment_result.get("extracted_urls", []))
    )
    return candidates


def _merge_attachment_urls(
    url_analysis: dict[str, Any],
    attachment_result: dict[str, Any],
    sender_domain: str,
    config: Config,
) -> None:
    """Normalise links found inside attachments and add them to the body URL analysis."""
    normalized = url_analysis["normalized"]
    for item in normalized:
        item.setdefault("source", "body")
    seen = {item.get("raw") for item in normalized}
    for url, filenames in attachment_result.get("extracted_url_sources", {}).items():
        if url in seen:
            continue
        seen.add(url)
        entry = urls.normalize_url(url, config).to_dict()
        entry["source"] = "attachment:" + ", ".join(sorted(filenames))
        normalized.append(entry)
    sender_registered = url_analysis.get("sender_registered", "")
    link_domains = [item["registered"] for item in normalized if item.get("registered")]
    url_analysis["domain_differs_sender"] = bool(sender_registered) and any(
        d != sender_registered for d in link_domains)
    url_analysis["all_links_sender_domain"] = bool(sender_registered and link_domains) and all(
        d == sender_registered for d in link_domains)


def _merge_nested(
    result: AnalysisResult, parsed: ParsedEmail, config: Config, enrich: bool
) -> None:
    """Analyse forwarded messages and merge their findings with a nested prefix."""
    if not parsed.nested:
        return
    notes: list[str] = []
    for child in parsed.nested:
        child_depth = getattr(child, "depth", 1) or 1
        prefix = f"nested:{child_depth}: "
        child_result = analyse_parsed(child, config, enrich)
        for finding in child_result.findings:
            if finding.detail.startswith("nested:"):
                result.findings.append(finding)
            else:
                result.findings.append(replace(finding, detail=prefix + finding.detail))
        result.iocs.extend(child_result.iocs)
        result.urls.extend(child_result.urls)
        result.attachments.extend(child_result.attachments)
        result.enrichment.update(child_result.enrichment)
        notes.append(prefix + f"analysed forwarded message ({child.source_name or 'inline'})")
        notes.extend(child_result.notes)
    result.notes.extend(notes)
    summary = scoring.summarise_findings(result.findings, config)
    result.findings = summary["findings"]
    result.score = int(summary["score"])
    result.verdict = str(summary["verdict"])
    result.mitre = mitre.collect(result.findings)


def analyse_parsed(parsed: ParsedEmail, config: Config, enrich: bool = False) -> AnalysisResult:
    """Analyse an already parsed email, including any forwarded messages."""
    header_info = headers.analyse_headers(parsed, config)
    misc = header_info["misc"]
    body_text = f"{parsed.text}\n{_html_to_text(parsed.html)}"
    sender_domain = misc.get("from_registered", "")

    url_analysis = urls.analyse_urls(parsed.text, parsed.html, sender_domain, config)
    attachment_result = analyse_attachments(parsed.attachments, config)
    _merge_attachment_urls(url_analysis, attachment_result, sender_domain, config)
    body_html = html_scan.analyse_html(parsed.html)
    password_phrase = archive_scan.find_password_in_body(body_text, config)

    notes: list[str] = list(parsed.notes)
    notes.extend(attachment_result["notes"])

    enrichment_results: dict[str, dict[str, Any]] = {}
    if enrich:
        if enrichment.has_api_key():
            enrichment_results = enrichment.enrich_attachments(
                attachment_result["attachments"], config
            )
            notes.append("VirusTotal enrichment: attachment hash lookups only")
        else:
            notes.append("VirusTotal enrichment skipped: VT_API_KEY is not set")

    depth = getattr(parsed, "depth", 0) or 0
    auth_dict = header_info["auth"]
    signals: dict[str, Any] = {
        "depth": depth,
        "is_nested": depth > 0,
        "auth": auth_dict,
        "auth_trust": auth_dict.get("auth_trust", "unverified"),
        "alignment": header_info["alignment"],
        "reply_to": header_info["reply_to"],
        "return_path": header_info["return_path"],
        "display_name": header_info["display_name"],
        "lookalike": header_info["lookalike"],
        "misc": misc,
        "url_analysis": url_analysis,
        "body_text": body_text,
        "body_html": body_html,
        "attachments": attachment_result["attachments"],
        "password_phrase": password_phrase,
        "list_unsubscribe": misc.get("list_unsubscribe", False),
        "enrichment": enrichment_results,
    }
    scored = scoring.evaluate_signals(signals, config)

    if getattr(parsed, "nesting_depth_exceeded", False):
        scored["findings"].append(
            scoring.make_finding(
                config,
                "PARSE_NESTING_DEPTH",
                (
                    "MIME nesting depth limit (5) exceeded; deliberate deep nesting "
                    "is an evasion technique"
                ),
            )
        )
        scored = scoring.summarise_findings(scored["findings"], config)

    display_urls = [dict(item) for item in url_analysis["normalized"]]

    result = AnalysisResult(
        source_name=parsed.source_name,
        headers_summary=_headers_summary(header_info),
        auth=header_info["auth"],
        urls=display_urls,
        attachments=attachment_result["attachments"],
        iocs=ioc.build_iocs(
            _ioc_candidates(parsed, header_info, url_analysis, attachment_result, body_text, config)
        ),
        findings=list(scored["findings"]),
        score=int(scored["score"]),
        verdict=str(scored["verdict"]),
        mitre=mitre.collect(list(scored["findings"])),
        enrichment=enrichment_results,
        notes=notes,
    )

    brand_domains = {str(d).lower().strip(".") for b in config.brands for d in b.get("owned_domains", b.get("domains", []))}
    link_text_domains = {
        m.get("text_domain", "").lower().strip(".")
        for m in url_analysis.get("mismatches", [])
        if m.get("text_domain")
    }
    shortener_domains = {str(s).lower().strip(".") for s in config.shorteners}
    for indicator in result.iocs:
        if indicator.type in ("domain", "url"):
            val = indicator.value
            try:
                parsed_u = urlsplit(val if "://" in val else f"http://{val}")
                h = (parsed_u.hostname or val).lower().strip(".")
            except Exception:
                h = val.lower().strip(".")
            reg = domains.registered_domain(h).lower().strip(".")
            if (
                h in brand_domains
                or reg in brand_domains
                or any(h == b or h.endswith(f".{b}") for b in brand_domains)
                or h in link_text_domains
                or reg in link_text_domains
            ):
                indicator.hunt = False
                if "link text / brand" not in indicator.note:
                    indicator.note = (
                        f"{indicator.note}, link text / brand".strip(", ")
                        if indicator.note
                        else "link text / brand"
                    )
            elif h in shortener_domains or reg in shortener_domains:
                indicator.hunt = True
                if "shortener" not in indicator.note.lower():
                    indicator.note = (
                        f"{indicator.note}, URL shortener (low confidence)".strip(", ")
                        if indicator.note
                        else "URL shortener (low confidence)"
                    )

    _merge_nested(result, parsed, config, enrich)
    result.splunk_queries = splunk.generate(result, config)
    return result


def _headers_summary(header_info: dict[str, Any]) -> dict[str, Any]:
    """Return the header facts used by reports and JSON output."""
    misc = header_info.get("misc", {})
    return {
        "from": misc.get("from", ""),
        "from_registered": misc.get("from_registered", ""),
        "reply_to": misc.get("reply_to", ""),
        "return_path": misc.get("return_path", ""),
        "subject": misc.get("subject", ""),
        "date": misc.get("date", ""),
        "message_id": misc.get("message_id", ""),
        "x_mailer": misc.get("x_mailer", ""),
        "list_unsubscribe": misc.get("list_unsubscribe", False),
        "origin_ip": header_info.get("origin_ip", ""),
        "received": header_info.get("received", []),
        "alignment": header_info.get("alignment", {}),
        "display_name": header_info.get("display_name", {}),
        "lookalike": header_info.get("lookalike", {}),
    }


def analyze_email(
    raw: bytes,
    source_name: str,
    config: Config,
    enrich: bool = False,
) -> AnalysisResult:
    """Analyse raw RFC 822 bytes and return a complete, explainable result."""
    if not _looks_like_email(raw):
        reason = "empty input" if not raw.strip() else "no RFC 822 header fields found"
        return AnalysisResult(source_name=source_name, verdict="inconclusive",
                              confidence="low", notes=[f"input could not be analysed: {reason}"])
    parsed = parse_email(raw, config, source_name=source_name)
    return analyse_parsed(parsed, config, enrich=enrich)
