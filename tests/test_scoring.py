"""Tests for every scoring rule, mitigations and verdict thresholds."""

from __future__ import annotations

import copy

from phishtrace.config import RULE_IDS, load_config
from phishtrace.models import AttachmentInfo
from phishtrace.scoring import evaluate_signals, verdict_for


def _signals(**overrides):
    base = {
        "auth": {
            "spf": "missing",
            "dkim": "missing",
            "dmarc": "missing",
            "smtp_mailfrom": "",
            "header_from": "",
            "dkim_d": "",
        },
        "alignment": {},
        "reply_to": {"mismatch": False},
        "return_path": {"mismatch": False},
        "display_name": {"spoofed": False},
        "lookalike": {"lookalike": False},
        "misc": {"message_id_mismatch": False},
        "url_analysis": {
            "normalized": [],
            "mismatches": [],
            "domain_differs_sender": False,
            "all_links_sender_domain": False,
        },
        "body_text": "",
        "body_html": {},
        "attachments": [],
        "enrichment": {},
        "list_unsubscribe": False,
    }
    signals = copy.deepcopy(base)
    signals.update(overrides)
    return signals


def _attachment(**kwargs) -> AttachmentInfo:
    defaults = {
        "filename": "invoice.pdf.exe",
        "declared_type": "application/octet-stream",
        "detected_type": "pe",
        "size": 10,
        "sha256": "a" * 64,
        "sha1": "b" * 40,
        "md5": "c" * 32,
        "flags": [],
        "details": {},
    }
    defaults.update(kwargs)
    return AttachmentInfo(**defaults)


def _rule_ids(result) -> set[str]:
    return {finding.rule_id for finding in result["findings"]}


def test_all_configured_rule_ids_are_documented():
    config = load_config()
    assert set(RULE_IDS) == set(config.rules)


def test_auth_failures_score_and_verdict():
    config = load_config()
    signals = _signals(
        auth={
            "spf": "fail",
            "dkim": "fail",
            "dmarc": "fail",
            "smtp_mailfrom": "bad.example",
            "header_from": "examplebank.com",
            "dkim_d": "",
        }
    )
    result = evaluate_signals(signals, config)
    assert result["score"] == 6
    assert result["verdict"] == "phishing"
    assert {"AUTH_SPF_FAIL", "AUTH_DKIM_FAIL", "AUTH_DMARC_FAIL"} <= _rule_ids(result)


def test_spf_softfail_only_is_legitimate():
    config = load_config()
    result = evaluate_signals(_signals(auth={"spf": "softfail"}), config)
    assert result["score"] == 1
    assert result["verdict"] == "legitimate"


def test_auth_missing():
    config = load_config()
    result = evaluate_signals(_signals(), config)
    assert "AUTH_MISSING" in _rule_ids(result)


def test_identity_mismatches():
    config = load_config()
    signals = _signals(
        auth={"spf": "pass", "dkim": "pass", "dmarc": "pass"},
        reply_to={
            "mismatch": True,
            "reply_to": "x@freemail.example",
            "reply_to_domain": "freemail.example",
            "from_domain": "examplebank.com",
        },
        return_path={
            "mismatch": True,
            "return_path_domain": "other.example",
            "from_domain": "examplebank.com",
        },
        display_name={"spoofed": True, "reason": "brand spoof"},
        lookalike={"lookalike": True, "brand": "examplebank", "method": "character substitution"},
        misc={
            "message_id_mismatch": True,
            "message_id_domain": "other.example",
            "from_registered": "examplebank.com",
        },
    )
    result = evaluate_signals(signals, config)
    assert {
        "ID_REPLYTO_MISMATCH",
        "ID_RETURNPATH_MISMATCH",
        "ID_DISPLAY_NAME_SPOOF",
        "ID_LOOKALIKE_DOMAIN",
        "ID_MSGID_MISMATCH",
    } <= _rule_ids(result)
    assert result["score"] == 9


def test_url_obfuscation_rules():
    config = load_config()
    normalized = [
        {"raw": "http://203.0.113.9/x", "flags": ["raw_ip"]},
        {"raw": "http://examplebank.com@203.0.113.9/", "flags": ["userinfo"]},
        {"raw": "https://xn--bad.example/", "flags": ["punycode"]},
        {"raw": "https://bit.ly/x", "flags": ["shortener"]},
        {"raw": "https://login.bad.xyz/", "flags": ["suspicious_tld"]},
        {"raw": "https://track.example/?url=https://evil.example", "flags": ["redirect_param"]},
    ]
    result = evaluate_signals(
        _signals(
            auth={"spf": "pass", "dkim": "pass", "dmarc": "pass"},
            url_analysis={
                "normalized": normalized,
                "mismatches": [{"text_domain": "examplebank.com", "href_domain": "bad.example"}],
                "domain_differs_sender": True,
                "all_links_sender_domain": False,
            },
        ),
        config,
    )
    ids = _rule_ids(result)
    assert {
        "URL_IP_HOST",
        "URL_USERINFO_TRICK",
        "URL_PUNYCODE",
        "URL_SHORTENER",
        "URL_SUSPICIOUS_TLD",
        "URL_REDIRECT_PARAM",
        "URL_TEXT_MISMATCH",
        "URL_DOMAIN_DIFFERS_SENDER",
    } <= ids
    assert result["score"] == 14
    info = [f for f in result["findings"] if f.rule_id == "URL_DOMAIN_DIFFERS_SENDER"][0]
    assert info.points == 0


def test_body_rules_and_password_attachment():
    config = load_config()
    result = evaluate_signals(
        _signals(
            auth={"spf": "pass", "dkim": "pass", "dmarc": "pass"},
            body_text="Urgent: verify your account within 24 hours. Password: 1234",
            password_phrase="Password: 1234",
            attachments=[
                _attachment(
                    filename="secure.zip",
                    detected_type="zip",
                    flags=["encrypted"],
                    details={"archive": {"encrypted": True}},
                )
            ],
        ),
        config,
    )
    assert {
        "BODY_URGENCY",
        "BODY_CREDENTIAL_REQUEST",
        "BODY_PASSWORD_FOR_ATTACHMENT",
        "ATT_ENCRYPTED_ARCHIVE",
    } <= _rule_ids(result)
    assert result["score"] == 6


def test_attachment_rules():
    config = load_config()
    attachments = [
        _attachment(flags=["double_extension", "risky_type"]),
        _attachment(
            filename="statement.pdf",
            detected_type="html",
            flags=["type_mismatch"],
            details={"html": {"password_form": True, "obfuscation": ["eval("]}},
        ),
        _attachment(
            filename="scan.pdf",
            detected_type="pdf",
            flags=["pdf_active"],
            details={"pdf": {"active": True, "uris": ["https://evil.example/x"]}},
        ),
        _attachment(
            filename="macro.docm",
            detected_type="docx",
            flags=["macro_autoexec"],
            details={"office": {"macros": True, "autoexec": ["AutoOpen"]}},
        ),
    ]
    result = evaluate_signals(
        _signals(auth={"spf": "pass", "dkim": "pass", "dmarc": "pass"}, attachments=attachments),
        config,
    )
    assert {
        "ATT_DOUBLE_EXT",
        "ATT_RISKY_TYPE",
        "ATT_TYPE_MISMATCH",
        "ATT_PDF_ACTIVE",
        "ATT_PDF_URI",
        "ATT_MACRO_AUTOEXEC",
        "ATT_HTML_CRED_FORM",
        "ATT_HTML_OBFUSCATED_JS",
    } <= _rule_ids(result)
    assert "ATT_MACRO_PRESENT" not in _rule_ids(result)


def test_enrichment_rule():
    config = load_config()
    result = evaluate_signals(
        _signals(enrichment={"a" * 64: {"malicious": True, "detail": "5/70"}}), config
    )
    assert "ENRICH_KNOWN_MALICIOUS" in _rule_ids(result)
    assert result["score"] >= 5


def test_mitigations_are_visible_and_capped():
    config = load_config()
    signals = _signals(
        auth={
            "spf": "pass",
            "dkim": "pass",
            "dmarc": "pass",
            "smtp_mailfrom": "example.com",
            "header_from": "example.com",
        },
        alignment={"dmarc_aligned": True},
        list_unsubscribe=True,
        auth_trust="verified",
        body_text="urgent: verify your account http://example.com/redirect?url=https://evil.example",
        url_analysis={
            "normalized": [{"raw": "https://example.com/x", "flags": ["redirect_param"]}],
            "mismatches": [],
            "domain_differs_sender": False,
            "all_links_sender_domain": True,
        },
    )
    result = evaluate_signals(signals, config)
    ids = _rule_ids(result)
    assert {"MIT_DMARC_ALIGNED_PASS", "MIT_LIST_UNSUBSCRIBE", "MIT_ALL_LINKS_SENDER_DOMAIN"} <= ids
    positive = 1 + 1 + 1
    assert result["score"] == max(0, positive - 2)
    assert result["verdict"] == "legitimate"


def test_verdict_thresholds():
    config = load_config()
    assert verdict_for(0, config) == "legitimate"
    assert verdict_for(2, config) == "legitimate"
    assert verdict_for(3, config) == "suspicious"
    assert verdict_for(5, config) == "suspicious"
    assert verdict_for(6, config) == "phishing"
