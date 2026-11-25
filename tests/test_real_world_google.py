"""Tests for the real Google Gemini notification email.

These tests verify that a legitimate email from Google is handled correctly
and that the report shows all the expected evidence without false positives.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from phishtrace.analyzer import analyze_email
from phishtrace.config import load_config


FIXTURE_PATH = Path(__file__).resolve().parent / "fixtures" / "real" / "google_gemini_notification.eml"


@pytest.fixture
def google_result():
    """Analyze the Google Gemini notification email."""
    config = load_config()
    raw = FIXTURE_PATH.read_bytes()
    return analyze_email(raw, "google_gemini_notification.eml", config)


def test_legitimate_verdict_no_false_positive(google_result):
    """A legitimate Google notification must be LEGITIMATE, not suspicious or phishing."""
    assert google_result.verdict == "legitimate", (
        f"Expected LEGITIMATE, got {google_result.verdict} with score {google_result.score}"
    )
    assert google_result.score <= 2, f"Expected score <= 2, got {google_result.score}"


def test_authentication_details_parsed(google_result):
    """SPF, DKIM, DMARC must be extracted with full details, not just pass/fail."""
    auth = google_result.auth
    assert auth["spf"] == "pass", f"SPF should be pass, got {auth['spf']}"
    assert auth["dkim"] == "pass", f"DKIM should be pass, got {auth['dkim']}"
    assert auth["dmarc"] == "pass", f"DMARC should be pass, got {auth['dmarc']}"
    
    # New fields must be populated
    assert auth["dkim_domain"] == "google.com", f"dkim_domain should be google.com, got {auth['dkim_domain']}"
    assert auth["dkim_selector"] == "20260707", f"dkim_selector should be 20260707, got {auth['dkim_selector']}"
    assert auth["mailfrom_domain"] == "scoutcamp.bounces.google.com", (
        f"mailfrom_domain should be scoutcamp.bounces.google.com, got {auth['mailfrom_domain']}"
    )
    assert auth["dmarc_policy"] == "reject", f"dmarc_policy should be reject, got {auth['dmarc_policy']}"


def test_no_url_text_mismatch_false_positive(google_result):
    """URL_TEXT_MISMATCH should not fire for Google's c.gle redirector."""
    rule_ids = {f.rule_id for f in google_result.findings}
    assert "URL_TEXT_MISMATCH" not in rule_ids, (
        f"URL_TEXT_MISMATCH should not fire for first-party Google redirector c.gle, "
        f"but got rule_ids: {rule_ids}"
    )


def test_no_untrusted_iocs_hunt(google_result):
    """All URLs should be trusted first-party Google infrastructure."""
    url_iocs = [i for i in google_result.iocs if i.type == "url"]
    domain_iocs = [i for i in google_result.iocs if i.type == "domain"]
    
    # Check hunt flag - should be no hunt queries for trusted Google domains
    for ioc in url_iocs:
        assert ioc.hunt is False, f"URL IOC {ioc.value} should have hunt=False for trusted domain"
    
    for ioc in domain_iocs:
        assert ioc.hunt is False, f"Domain IOC {ioc.value} should have hunt=False for trusted domain"
    
    # c.gle should be in the IOCs
    cgle_iocs = [i for i in google_result.iocs if "c.gle" in i.value]
    assert cgle_iocs, "c.gle should be in URL IOCs"


def test_console_report_shows_evidence_and_careful_wording(google_result):
    """Console report must show authentication evidence and avoid 'safe' wording."""
    from phishtrace.report import render_console
    from phishtrace.config import load_config

    config = load_config()
    output = render_console(google_result, config)

    # Must show authentication table
    assert "SPF" in output, "Report should show SPF in authentication table"
    assert "DKIM" in output, "Report should show DKIM in authentication table"
    assert "DMARC" in output, "Report should show DMARC in authentication table"

    # Must NOT use the word "safe"
    assert "safe" not in output.lower(), "Report must not use the word 'safe'"


def test_splunk_queries_no_noise(google_result):
    """Splunk queries should not include trusted domains or relay IPs."""
    queries = google_result.splunk_queries.get("queries", [])
    
    # No hunt queries should be generated for a legitimate email with only trusted indicators
    for q in queries:
        assert "google.com" not in q.get("query", ""), "google.com should not appear in hunt queries"
        assert "c.gle" not in q.get("query", ""), "c.gle should not appear in hunt queries"
        assert "209.85.220.69" not in q.get("query", ""), "Mail relay IP should not appear in Sysmon queries"