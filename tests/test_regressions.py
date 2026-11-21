"""Regression tests reproducing and verifying fixes for bugs identified during audit."""

from __future__ import annotations

from pathlib import Path

from phishtrace.analyzer import analyze_email
from phishtrace.config import load_config
from phishtrace.splunk import generate

SAMPLES_DIR = Path(__file__).resolve().parent.parent / "samples" / "eml"


def test_bug1_sample_09_10_ip_ioc_and_splunk() -> None:
    """Bug 1: URL IPs (e.g. 203.0.113.9) must be IOC type 'ip', generate EventCode 3 query, and no EventCode 22 query."""
    config = load_config()

    # Sample 09
    sample_09_path = SAMPLES_DIR / "sample_09_phish_ip_shortener.eml"
    raw_09 = sample_09_path.read_bytes()
    result_09 = analyze_email(raw_09, "sample_09", config)

    # Assert 203.0.113.9 is in IOCs as 'ip'
    ip_iocs = [i for i in result_09.iocs if i.type == "ip"]
    domain_iocs = [i for i in result_09.iocs if i.type == "domain"]

    assert any(i.value == "203.0.113.9" for i in ip_iocs), "203.0.113.9 must be present as type 'ip'"
    assert not any(i.value == "203.0.113.9" for i in domain_iocs), "203.0.113.9 must NOT be type 'domain'"

    queries = generate(result_09, config)["queries"]
    # Check Splunk queries: 203.0.113.9 should appear in EventCode 3 and NOT in EventCode 22
    dns_queries = [q["query"] for q in queries if q["type"] == "domain"]
    ip_queries = [q["query"] for q in queries if q["type"] == "ip"]

    assert any("DestinationIp=\"203.0.113.9\"" in q for q in ip_queries), "203.0.113.9 must have EventCode 3 query"
    assert not any("203.0.113.9" in q for q in dns_queries), "203.0.113.9 must not appear in DNS (EventCode 22) query"


def test_bug1_obfuscated_ips_canonicalized_and_private_filtered() -> None:
    """Bug 1: Decimal, hex, octal IP forms produce canonical dotted IP 192.168.1.1; private produces no hunt query."""
    config = load_config()

    email_content = (
        b"From: test@example.com\r\n"
        b"To: victim@example.com\r\n"
        b"Subject: Test\r\n\r\n"
        b"Links: http://3232235777/x and http://0xC0A80101/x and http://0300.0250.0.1/x\r\n"
    )
    result = analyze_email(email_content, "obfuscated_ips.eml", config)

    ip_iocs = [i for i in result.iocs if i.type == "ip"]
    assert any(i.value == "192.168.1.1" for i in ip_iocs), "Canonical IP 192.168.1.1 must be emitted as 'ip' IOC"

    domain_iocs = [i for i in result.iocs if i.type == "domain"]
    assert not any("192.168.1.1" in i.value or "3232235777" in i.value for i in domain_iocs)

    # Since 192.168.1.1 is private, it must produce no hunt query
    queries = generate(result, config)["queries"]
    assert not any("192.168.1.1" in q["query"] for q in queries)


def _make_nested_email(depth: int, auth_pass: bool = True) -> bytes:
    from email.message import EmailMessage

    current = EmailMessage()
    current["From"] = "inner@example.com"
    current["To"] = "recipient@example.com"
    current["Subject"] = "Nested memo"
    current.set_content("Please find the meeting notes attached.\r\n")

    for i in range(depth):
        msg = EmailMessage()
        if i == depth - 1 and auth_pass:
            msg["Authentication-Results"] = (
                "mx.example.com; dkim=pass (good); spf=pass (mx.example.com: domain of sender@example.com); "
                "dmarc=pass (p=reject) header.from=example.com"
            )
            msg["From"] = "sender@example.com"
        else:
            msg["From"] = f"forwarder{i}@example.com"
        msg["To"] = "victim@example.com"
        msg["Subject"] = f"Fwd: memo level {i}"
        msg.set_content(f"Forwarded level {i}")
        msg.add_attachment(current)
        current = msg
    return current.as_bytes()


def test_bug2_nested_benign_email() -> None:
    """Bug 2: Benign email forwarded 5 times with DMARC pass at top level must score legitimate."""
    config = load_config()
    raw = _make_nested_email(5, auth_pass=True)
    result = analyze_email(raw, "nested_5.eml", config)
    assert result.verdict == "legitimate", f"Expected legitimate, got {result.verdict} with score {result.score}"


def test_bug2_nested_8_deep() -> None:
    """Bug 2: Benign email nested 8 deep should be legitimate or suspicious, never phishing (score <= 3)."""
    config = load_config()
    raw = _make_nested_email(8, auth_pass=True)
    result = analyze_email(raw, "nested_8.eml", config)
    assert result.verdict != "phishing", f"Expected legitimate or suspicious, got {result.verdict} with score {result.score}"
    assert result.score <= 3, f"Expected score <= 3, got {result.score}"


def test_bug2_sample_15_stays_phishing() -> None:
    """Bug 2: Sample 15 must remain phishing."""
    config = load_config()
    sample_15_path = SAMPLES_DIR / "sample_15_phish_nested_forward.eml"
    raw_15 = sample_15_path.read_bytes()
    result_15 = analyze_email(raw_15, "sample_15", config)
    assert result_15.verdict == "phishing"


def test_bug2_prefix_no_repetitions() -> None:
    """Bug 2: Nested finding prefixes must not repeat (e.g. nested:1: nested:1:)."""
    config = load_config()
    raw = _make_nested_email(3, auth_pass=True)
    result = analyze_email(raw, "nested_3.eml", config)
    for finding in result.findings:
        assert "nested:1: nested:1:" not in finding.detail
        assert "nested:2: nested:2:" not in finding.detail

