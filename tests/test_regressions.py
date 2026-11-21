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
