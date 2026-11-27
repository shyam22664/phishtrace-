"""Explainable, rule-based scoring with visible mitigating factors."""

import re
from dataclasses import replace
from typing import Any

from .config import Config
from .models import AttachmentInfo, Finding


def make_finding(config: Config, rule_id: str, detail: str) -> Finding:
    """Create a finding populated from the YAML rule definition."""
    rule = config.rule(rule_id)
    return Finding(
        rule_id=rule_id,
        title=str(rule.get("description", rule_id)),
        detail=detail,
        points=config.points(rule_id),
        severity=str(rule.get("severity", "info")),
        mitre=[str(item) for item in rule.get("mitre", [])],
    )


def _first_keyword(text: str, keywords: list[str]) -> str:
    """Return the first keyword found in ``text`` (case-insensitive)."""
    lowered = (text or "").lower()
    for keyword in keywords:
        if keyword.lower() in lowered:
            return keyword
    return ""


def verdict_for(score: int, config: Config) -> str:
    """Map a raw score to the configured verdict thresholds."""
    thresholds = config.thresholds
    if score <= int(thresholds.get("legitimate_max", 2)):
        return "legitimate"
    if score <= int(thresholds.get("suspicious_max", 5)):
        return "suspicious"
    return "phishing"


def _score_auth(signals: dict[str, Any], config: Config) -> list[Finding]:
    """Create findings for SPF, DKIM, DMARC and missing authentication."""
    findings: list[Finding] = []
    auth = signals.get("auth", {})
    spf = str(auth.get("spf", "missing")).lower()
    dkim = str(auth.get("dkim", "missing")).lower()
    dmarc = str(auth.get("dmarc", "missing")).lower()

    if spf == "fail":
        mailfrom = auth.get("smtp_mailfrom") or "unknown"
        findings.append(
            make_finding(config, "AUTH_SPF_FAIL", f"SPF result 'fail' for smtp.mailfrom={mailfrom}")
        )
    elif spf == "softfail":
        mailfrom = auth.get("smtp_mailfrom") or "unknown"
        findings.append(
            make_finding(
                config,
                "AUTH_SPF_SOFTFAIL",
                f"SPF result 'softfail' for smtp.mailfrom={mailfrom}",
            )
        )
    if dkim == "fail":
        findings.append(make_finding(config, "AUTH_DKIM_FAIL", "DKIM signature validation failed"))
    if dmarc == "fail":
        header_from = auth.get("header_from") or "unknown"
        findings.append(
            make_finding(
                config,
                "AUTH_DMARC_FAIL",
                f"DMARC result 'fail' for header.from={header_from}",
            )
        )
    if spf == "missing" and dkim == "missing" and dmarc == "missing":
        findings.append(
            make_finding(config, "AUTH_MISSING", "no SPF, DKIM or DMARC results were present")
        )
    return findings


def _score_identity(signals: dict[str, Any], config: Config) -> list[Finding]:
    """Create findings for sender-identity mismatches and look-alike domains."""
    findings: list[Finding] = []
    reply_to = signals.get("reply_to", {})
    if reply_to.get("mismatch"):
        findings.append(
            make_finding(
                config,
                "ID_REPLYTO_MISMATCH",
                f"Reply-To {reply_to.get('reply_to')} ({reply_to.get('reply_to_domain')}) "
                f"differs from From domain {reply_to.get('from_domain')}",
            )
        )
    is_nested = signals.get("is_nested", False)
    if not is_nested:
        return_path = signals.get("return_path", {})
        if return_path.get("mismatch"):
            findings.append(
                make_finding(
                    config,
                    "ID_RETURNPATH_MISMATCH",
                    f"Return-Path domain {return_path.get('return_path_domain')} differs from "
                    f"From domain {return_path.get('from_domain')}",
                )
            )
    display = signals.get("display_name", {})
    if display.get("spoofed"):
        findings.append(
            make_finding(config, "ID_DISPLAY_NAME_SPOOF", str(display.get("reason", "brand spoof")))
        )
    lookalike = signals.get("lookalike", {})
    if lookalike.get("lookalike"):
        brand = lookalike.get("brand") or "protected brand"
        findings.append(
            make_finding(
                config,
                "ID_LOOKALIKE_DOMAIN",
                f"sender domain resembles brand '{brand}' "
                f"({lookalike.get('method', 'look-alike')})",
            )
        )
    if not is_nested:
        misc = signals.get("misc", {})
        if misc.get("message_id_mismatch"):
            findings.append(
                make_finding(
                    config,
                    "ID_MSGID_MISMATCH",
                    f"Message-ID domain {misc.get('message_id_domain')} differs from From domain "
                    f"{misc.get('from_registered')}",
                )
            )
    return findings


_URL_FLAG_RULES = {
    "raw_ip": "URL_IP_HOST",
    "userinfo": "URL_USERINFO_TRICK",
    "punycode": "URL_PUNYCODE",
    "shortener": "URL_SHORTENER",
    "suspicious_tld": "URL_SUSPICIOUS_TLD",
    "redirect_param": "URL_REDIRECT_PARAM",
    "lookalike_brand": "URL_LOOKALIKE_DOMAIN",
}

_URL_FLAG_TEXT = {
    "raw_ip": "URL uses a raw IP host",
    "userinfo": "URL hides the destination with userinfo",
    "punycode": "URL uses a punycode/homograph host",
    "shortener": "URL uses a known shortener",
    "suspicious_tld": "URL uses a suspicious TLD",
    "redirect_param": "URL contains an encoded redirect parameter",
    "lookalike_brand": "URL domain imitates a brand",
}


def _score_urls(signals: dict[str, Any], config: Config) -> list[Finding]:
    """Create findings for URL obfuscation and link-text mismatches."""
    findings: list[Finding] = []
    analysis = signals.get("url_analysis", {})
    normalized = analysis.get("normalized", [])

    for flag, rule_id in _URL_FLAG_RULES.items():
        matching = [item for item in normalized if flag in item.get("flags", [])]
        if matching:
            first = matching[0]
            origin = str(first.get("source", "body"))
            where = f" (found inside {origin.split(':', 1)[1]})" if origin.startswith("attachment:") else ""
            findings.append(make_finding(config, rule_id,
                f"{_URL_FLAG_TEXT[flag]}: {first.get('raw', '')}{where}"))

    mismatches = analysis.get("mismatches", [])
    if mismatches:
        first = mismatches[0]
        findings.append(
            make_finding(
                config,
                "URL_TEXT_MISMATCH",
                f"link text '{first.get('text_domain')}' points to '{first.get('href_domain')}'",
            )
        )

    if analysis.get("domain_differs_sender"):
        findings.append(
            make_finding(
                config,
                "URL_DOMAIN_DIFFERS_SENDER",
                "at least one link uses a domain different from the sender (informational)",
            )
        )
    return findings


def _score_body(signals: dict[str, Any], config: Config) -> list[Finding]:
    """Create findings for urgency, credential requests and HTML body content."""
    findings: list[Finding] = []
    body_text = signals.get("body_text", "")

    urgency = _first_keyword(body_text, config.urgency_keywords)
    if urgency:
        findings.append(make_finding(config, "BODY_URGENCY", f"urgency phrase: '{urgency}'"))

    credential = _first_keyword(body_text, config.credential_keywords)
    if credential:
        findings.append(
            make_finding(config, "BODY_CREDENTIAL_REQUEST", f"credential request: '{credential}'")
        )
    return findings


def _attachment_collections(
    infos: list[AttachmentInfo],
) -> dict[str, list[str]]:
    """Group attachment filenames by the signals they raise."""
    groups: dict[str, list[str]] = {
        "double": [],
        "mismatch": [],
        "risky": [],
        "encrypted": [],
        "pdf_active": [],
        "pdf_uri": [],
        "pdf_text_credential": [],
        "pdf_embedded_file": [],
        "pdf_obfuscated": [],
        "pdf_parse_anomaly": [],
        "macro_autoexec": [],
        "macro_present": [],
        "html_form": [],
        "html_obfuscated": [],
        "archive_risky": [],
        "archive_uninspectable": [],
        "archive_bomb": [],
        "filename_spoof": [],
        "svg_active": [],
        "svg_script": [],
        "svg_event_handler": [],
    }
    for info in infos:
        name = info.filename
        if "filename_spoof" in info.flags:
            groups["filename_spoof"].append(name)
        if "double_extension" in info.flags:
            groups["double"].append(name)
        if "type_mismatch" in info.flags:
            groups["mismatch"].append(name)
        if "risky_type" in info.flags:
            groups["risky"].append(name)

        pdf = info.details.get("pdf")
        if isinstance(pdf, dict):
            if pdf.get("active"):
                groups["pdf_active"].append(name)
            if pdf.get("uris"):
                groups["pdf_uri"].append(name)
            if "pdf_text_credential" in info.flags:
                groups["pdf_text_credential"].append(name)
            if "pdf_embedded_file" in info.flags:
                groups["pdf_embedded_file"].append(name)
            if "pdf_obfuscated" in info.flags:
                groups["pdf_obfuscated"].append(name)
            if "pdf_parse_anomaly" in info.flags:
                groups["pdf_parse_anomaly"].append(name)

        archive = info.details.get("archive")
        if isinstance(archive, dict):
            if archive.get("encrypted") or "encrypted" in info.flags:
                groups["encrypted"].append(name)
            if archive.get("risky_entries") or "archive_risky" in info.flags:
                groups["archive_risky"].append(name)
            if archive.get("uninspectable") or "archive_uninspectable" in info.flags:
                groups["archive_uninspectable"].append(name)
            if archive.get("zip_bomb") or "archive_bomb" in info.flags:
                groups["archive_bomb"].append(name)
        elif "archive_risky" in info.flags:
            groups["archive_risky"].append(name)
        elif "archive_uninspectable" in info.flags:
            groups["archive_uninspectable"].append(name)
        elif "archive_bomb" in info.flags:
            groups["archive_bomb"].append(name)

        office = info.details.get("office")
        if isinstance(office, dict):
            if office.get("autoexec"):
                groups["macro_autoexec"].append(name)
            elif office.get("macros"):
                groups["macro_present"].append(name)

        html = info.details.get("html")
        if isinstance(html, dict):
            if html.get("password_form"):
                groups["html_form"].append(name)
            if html.get("obfuscation"):
                groups["html_obfuscated"].append(name)

        svg = info.details.get("svg")
        if isinstance(svg, dict):
            if svg.get("active"):
                groups["svg_active"].append(name)
            if svg.get("scripts"):
                groups["svg_script"].append(name)
            if svg.get("event_handlers"):
                groups["svg_event_handler"].append(name)
    return groups


def _score_attachments(signals: dict[str, Any], config: Config) -> list[Finding]:
    """Create findings for attachment flags and scanner details."""
    findings: list[Finding] = []
    infos: list[AttachmentInfo] = signals.get("attachments", [])
    groups = _attachment_collections(infos)

    def names(values: list[str]) -> str:
        return ", ".join(values)

    if groups["filename_spoof"]:
        findings.append(
            make_finding(
                config,
                "ATT_FILENAME_SPOOF",
                (
                    f"{names(groups['filename_spoof'])} uses "
                    "right-to-left override or spoofing characters"
                ),
            )
        )
    if groups["double"]:
        findings.append(
            make_finding(
                config, "ATT_DOUBLE_EXT", f"{names(groups['double'])} uses a double extension"
            )
        )
    if groups["mismatch"]:
        findings.append(
            make_finding(
                config,
                "ATT_TYPE_MISMATCH",
                f"{names(groups['mismatch'])} content does not match the filename extension",
            )
        )
    if groups["risky"]:
        findings.append(
            make_finding(
                config, "ATT_RISKY_TYPE", f"risky attachment type: {names(groups['risky'])}"
            )
        )
    if groups["encrypted"]:
        findings.append(
            make_finding(
                config,
                "ATT_ENCRYPTED_ARCHIVE",
                f"encrypted archive: {names(groups['encrypted'])}",
            )
        )
    if groups["pdf_active"]:
        findings.append(
            make_finding(
                config,
                "ATT_PDF_ACTIVE",
                f"PDF with active content: {names(groups['pdf_active'])}",
            )
        )
    if groups["pdf_uri"]:
        findings.append(
            make_finding(
                config, "ATT_PDF_URI", f"PDF with external links: {names(groups['pdf_uri'])}"
            )
        )
    if groups["pdf_text_credential"]:
        findings.append(
            make_finding(
                config,
                "ATTACHMENT_TEXT_CREDENTIAL",
                f"PDF text asks the reader to log in or scan a code: {names(groups['pdf_text_credential'])}",
            )
        )
    if groups["pdf_embedded_file"]:
        findings.append(
            make_finding(
                config,
                "ATTACHMENT_EMBEDDED_FILE",
                f"PDF contains embedded files: {names(groups['pdf_embedded_file'])}",
            )
        )
    if groups["pdf_obfuscated"]:
        findings.append(
            make_finding(
                config,
                "ATTACHMENT_OBFUSCATED",
                f"PDF uses obfuscated names or long filter chains: {names(groups['pdf_obfuscated'])}",
            )
        )
    if groups["pdf_parse_anomaly"]:
        findings.append(
            make_finding(
                config,
                "ATTACHMENT_PARSE_ANOMALY",
                f"PDF structure could not be fully parsed: {names(groups['pdf_parse_anomaly'])}",
            )
        )
    if groups["macro_autoexec"]:
        findings.append(
            make_finding(
                config,
                "ATT_MACRO_AUTOEXEC",
                f"Office macro with auto-exec trigger: {names(groups['macro_autoexec'])}",
            )
        )
    elif groups["macro_present"]:
        findings.append(
            make_finding(
                config,
                "ATT_MACRO_PRESENT",
                f"Office macro present: {names(groups['macro_present'])}",
            )
        )
    body_html = signals.get("body_html", {})
    form_sources = list(groups["html_form"])
    if body_html.get("password_form"):
        form_sources.append("HTML body")
    if form_sources:
        findings.append(
            make_finding(
                config,
                "ATT_HTML_CRED_FORM",
                f"HTML contains a password form: {names(form_sources)}",
            )
        )
    obfuscation_sources = list(groups["html_obfuscated"])
    if body_html.get("obfuscation"):
        obfuscation_sources.append("HTML body")
    if obfuscation_sources:
        findings.append(
            make_finding(
                config,
                "ATT_HTML_OBFUSCATED_JS",
                f"HTML uses obfuscated JavaScript: {names(obfuscation_sources)}",
            )
        )

    if groups["svg_active"]:
        findings.append(
            make_finding(
                config,
                "ATT_SVG_ACTIVE",
                f"SVG attachment contains active content: {names(groups['svg_active'])}",
            )
        )
    if groups["svg_script"]:
        findings.append(
            make_finding(
                config,
                "ATT_SVG_SCRIPT",
                f"SVG attachment contains scripts: {names(groups['svg_script'])}",
            )
        )
    if groups["svg_event_handler"]:
        findings.append(
            make_finding(
                config,
                "ATT_SVG_EVENT_HANDLER",
                f"SVG attachment uses event handlers: {names(groups['svg_event_handler'])}",
            )
        )

    password_phrase = signals.get("password_phrase", "")
    if password_phrase and groups["encrypted"]:
        findings.append(
            make_finding(
                config,
                "BODY_PASSWORD_FOR_ATTACHMENT",
                f"body supplies '{password_phrase}' and an encrypted attachment is present",
            )
        )
    if groups["archive_risky"]:
        findings.append(
            make_finding(
                config,
                "ATT_ARCHIVE_RISKY_CONTENT",
                f"archive contains executable or script content: {names(groups['archive_risky'])}",
            )
        )
    if groups["archive_uninspectable"]:
        findings.append(
            make_finding(
                config,
                "ATT_ARCHIVE_UNINSPECTABLE",
                (
                    "archive contents cannot be inspected without extra tools: "
                    f"{names(groups['archive_uninspectable'])}"
                ),
            )
        )
    if groups["archive_bomb"]:
        findings.append(
            make_finding(
                config,
                "ATT_ARCHIVE_BOMB",
                (
                    "archive decompression limits exceeded (zip bomb): "
                    f"{names(groups['archive_bomb'])}"
                ),
            )
        )
    return findings


def _score_enrichment(signals: dict[str, Any], config: Config) -> list[Finding]:
    """Create findings from optional VirusTotal hash enrichment."""
    findings: list[Finding] = []
    enrichment = signals.get("enrichment", {})
    malicious = [
        sha
        for sha, result in enrichment.items()
        if isinstance(result, dict) and result.get("malicious")
    ]
    if malicious:
        findings.append(
            make_finding(
                config,
                "ENRICH_KNOWN_MALICIOUS",
                f"VirusTotal marked {len(malicious)} attachment hash(es) malicious",
            )
        )
    return findings


def _score_mitigations(signals: dict[str, Any], config: Config) -> list[Finding]:
    """Create visible mitigating findings that lower the score."""
    findings: list[Finding] = []
    auth = signals.get("auth", {})
    alignment = signals.get("alignment", {})
    dmarc_pass = str(auth.get("dmarc", "")).lower() == "pass"
    auth_trust = signals.get("auth_trust", "unverified")

    if dmarc_pass and alignment.get("dmarc_aligned"):
        # Only apply DMARC_aligned mitigation if auth was verified by receiving server
        if auth_trust == "verified":
            findings.append(
                make_finding(
                    config,
                    "MIT_DMARC_ALIGNED_PASS",
                    "DMARC passed and the authenticated domain is aligned with From",
                )
            )
    if dmarc_pass and signals.get("list_unsubscribe"):
        # MIT_LIST_UNSUBSCRIBE is a mild positive signal, apply regardless of auth trust
        findings.append(
            make_finding(
                config,
                "MIT_LIST_UNSUBSCRIBE",
                "List-Unsubscribe header present on a DMARC-passing message",
            )
        )
    analysis = signals.get("url_analysis", {})
    if analysis.get("all_links_sender_domain") and analysis.get("normalized"):
        # Only apply MIT_ALL_LINKS_SENDER_DOMAIN if auth is verified
        # This prevents false confidence from forged authentication results
        if auth_trust == "verified":
            findings.append(
                make_finding(
                    config,
                    "MIT_ALL_LINKS_SENDER_DOMAIN",
                    "every extracted link uses the sender's registered domain",
                )
            )
    return findings


def summarise_findings(findings: list[Finding], config: Config) -> dict[str, Any]:
    """Recompute the score and verdict from a (possibly merged) finding list."""
    rule_counts: dict[str, int] = {}
    adjusted_findings: list[Finding] = []

    for f in findings:
        rid = f.rule_id
        if f.points <= 0:
            adjusted_findings.append(f)
            continue
        is_att_rule = rid.startswith("ATT_")
        count = rule_counts.get(rid, 0)
        max_allowed = 2 if is_att_rule else 1

        if count < max_allowed:
            rule_counts[rid] = count + 1
            adjusted_findings.append(f)
        else:
            detail = f.detail
            if "(also seen" not in detail and "nested:" in detail:
                match = re.search(r"nested:\d+", detail)
                loc = match.group(0) if match else "nested"
                detail = f"{detail} (also seen at {loc})"
            adjusted_findings.append(replace(f, points=0, detail=detail))

    verdict_floor_rules = set(getattr(config, "verdict_floor", []))
    has_verdict_floor = any(
        f.rule_id in verdict_floor_rules and f.points > 0 for f in adjusted_findings
    )
    floor_rule = next(
        (f.rule_id for f in adjusted_findings if f.rule_id in verdict_floor_rules and f.points > 0),
        None,
    )

    positive = sum(f.points for f in adjusted_findings if f.points > 0)
    negative = sum(f.points for f in adjusted_findings if f.points < 0)
    mitigation_cap = int(config.scoring.get("mitigation_cap", -2))

    if has_verdict_floor:
        applied_negative = 0
    else:
        applied_negative = max(negative, mitigation_cap)

    raw_score = max(0, positive + applied_negative)
    verdict = verdict_for(raw_score, config)
    floor_note = ""

    if has_verdict_floor and verdict == "legitimate":
        verdict = "suspicious"
        floor_note = f"Verdict raised to SUSPICIOUS by rule {floor_rule} regardless of mitigations."
        # Add a finding for the verdict floor
        adjusted_findings.append(
            Finding(
                rule_id="VERDICT_FLOOR",
                title="Verdict Floor Applied",
                detail=floor_note,
                points=0,
                severity="info",
                mitre=[],
            )
        )

    return {
        "findings": adjusted_findings,
        "score": raw_score,
        "verdict": verdict,
        "floor_note": floor_note,
    }


def evaluate_signals(signals: dict[str, Any], config: Config) -> dict[str, Any]:
    """Score all signals, apply the mitigation cap and return findings plus verdict."""
    findings: list[Finding] = []
    is_nested = signals.get("is_nested", False) or signals.get("depth", 0) > 0
    if not is_nested:
        findings.extend(_score_auth(signals, config))
    findings.extend(_score_identity(signals, config))
    findings.extend(_score_urls(signals, config))
    findings.extend(_score_body(signals, config))
    findings.extend(_score_attachments(signals, config))
    findings.extend(_score_enrichment(signals, config))
    if not is_nested:
        findings.extend(_score_mitigations(signals, config))
    return summarise_findings(findings, config)
