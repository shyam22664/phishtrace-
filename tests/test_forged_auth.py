"""Tests for authentication trust - verifying that forged Authentication-Results are rejected.

These tests verify that the tool correctly determines whether authentication results
were produced by the receiving server or could have been written by the sender.
"""

from __future__ import annotations

import base64
from email.message import EmailMessage

import pytest

from phishtrace.analyzer import analyze_email
from phishtrace.config import load_config


def _make_forged_auth_email() -> bytes:
    """Create a phishing-looking email with forged Authentication-Results."""
    msg = EmailMessage()
    msg["From"] = '"Bank Security" <security@bank-example.com>'
    msg["To"] = "user@example.net"
    msg["Subject"] = "Urgent: Verify your account"
    msg["Date"] = "Mon, 22 Nov 2026 10:00:00 -0800"
    msg["Message-ID"] = "<fake123@attacker.example>"
    msg["Return-Path"] = "<attacker@example.com>"
    
    # Forged Authentication-Results - attacker claims SPF/DKIM/DMARC all pass
    # But there's no real Received header showing a trusted receiver
    msg["Authentication-Results"] = (
        "mx.attacker.example; "
        "spf=pass smtp.mailfrom=attacker@example.com; "
        "dkim=pass header.d=bank-example.com; "
        "dmarc=pass header.from=bank-example.com"
    )
    
    # Body with credential request
    msg.set_content(
        "Your account needs verification. Click: "
        "http://bank-example.com/verify?phish=1"
    )
    
    # Add a fake Received header (from attacker's server, not a trusted receiver)
    msg["Received"] = (
        "from attacker.example.com (attacker.example.com [1.2.3.4]) "
        "by attacker.example.com with ESMTP; Mon, 22 Nov 2026 10:00:00 -0800"
    )
    
    return msg.as_bytes()


def _make_verified_auth_email() -> bytes:
    """Create a legitimate-looking email with properly verified Authentication-Results."""
    msg = EmailMessage()
    msg["From"] = '"Bank Security" <security@bank-example.com>'
    msg["To"] = "user@example.net"
    msg["Subject"] = "Your statement is ready"
    msg["Date"] = "Mon, 22 Nov 2026 10:00:00 -0800"
    msg["Message-ID"] = "<verified123@google.com>"
    msg["Return-Path"] = "<security@bank-example.com>"
    
    # Real Authentication-Results from a trusted receiver's domain
    # The authserv-id (mx.google.com) matches a Received hop
    msg["Authentication-Results"] = (
        "mx.google.com; "
        "spf=pass smtp.mailfrom=security@bank-example.com; "
        "dkim=pass header.d=bank-example.com; "
        "dmarc=pass header.from=bank-example.com"
    )
    
    # Real Received headers from trusted servers
    msg["Received"] = (
        "from mail.bank-example.com (mail.bank-example.com [198.51.100.1]) "
        "by mx.google.com with ESMTPS id abc123; "
        "Mon, 22 Nov 2026 10:00:00 -0800"
    )
    
    msg.set_content("Your statement is ready to view.")
    
    return msg.as_bytes()


@pytest.fixture
def forged_result():
    """Analyze email with forged authentication results."""
    config = load_config()
    raw = _make_forged_auth_email()
    return analyze_email(raw, "forged_auth.eml", config)


@pytest.fixture
def verified_result():
    """Analyze email with verified authentication results."""
    config = load_config()
    raw = _make_verified_auth_email()
    return analyze_email(raw, "verified_auth.eml", config)


def test_unverified_auth_gets_no_mitigation(forged_result):
    """Forged authentication results must NOT trigger MIT_* mitigations."""
    # The email looks suspicious (credential request language, suspicious domain)
    # Even if it had passed authentication results, unverified auth should not help
    
    rule_ids = {f.rule_id for f in forged_result.findings}

    # No mitigation findings should apply
    mit_rules = [r for r in rule_ids if r.startswith("MIT_")]
    assert mit_rules == [], f"No MIT_* mitigations should apply for unverified auth, got {mit_rules}"

    # auth_trust should be unverified
    auth = forged_result.auth
    assert auth["auth_trust"] == "unverified", (
        f"auth_trust should be 'unverified' for forged auth results"
    )


def test_matching_authserv_id_is_verified(verified_result):
    """When authserv-id matches a received hop, auth_trust should be verified."""
    auth = verified_result.auth
    assert auth["auth_trust"] == "verified", (
        f"auth_trust should be 'verified' when authserv-id matches received hop"
    )
    
    # DKIM domain should be extracted correctly
    assert auth["dkim_domain"] == "bank-example.com", (
        f"dkim_domain should be bank-example.com, got {auth['dkim_domain']}"
    )