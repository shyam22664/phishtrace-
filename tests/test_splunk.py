"""Tests for Splunk hunt query generation and Sigma export."""

from __future__ import annotations

import yaml

from phishtrace.config import load_config
from phishtrace.models import AnalysisResult, AttachmentInfo, Finding, IOC
from phishtrace.sigma_out import generate_rules
from phishtrace.splunk import escape_value, generate


def _result(iocs: list[IOC]) -> AnalysisResult:
    return AnalysisResult(
        source_name="sample.eml",
        iocs=iocs,
        score=9,
        verdict="phishing",
        mitre=["T1566.002"],
        attachments=[
            AttachmentInfo(
                filename="invoice.pdf.exe",
                declared_type="application/octet-stream",
                detected_type="pe",
                size=1,
                sha256="a" * 64,
                sha1="b" * 40,
                md5="c" * 32,
            )
        ],
    )


def test_escape_value():
    assert escape_value('a"b') == 'a\\"b'
    assert escape_value("a\\b") == "a\\\\b"


def test_generate_queries_for_each_type_and_defanged_comments():
    config = load_config()
    iocs = [
        IOC("domain", "bad.example", "bad[.]example", "body link"),
        IOC("ip", "203.0.113.9", "203[.]0[.]113[.]9", "header:Received"),
        IOC("ip", "10.0.0.5", "10[.]0[.]0[.]5", "header:Received"),
        IOC("sha256", "a" * 64, "a" * 64, "attachment:invoice.pdf.exe"),
        IOC("filename", "invoice.pdf.exe", "invoice[.]pdf[.]exe", "attachment"),
    ]
    data = generate(_result(iocs), config)
    assert data["domains"] == ["bad.example"]
    assert data["ips"] == ["203.0.113.9"]
    assert data["hashes"] == ["a" * 64]
    assert data["filenames"] == ["invoice.pdf.exe"]
    assert data["count"] == 4
    assert "EventCode=22" in data["queries"][0]["query"]
    assert "EventCode=3" in data["queries"][1]["query"]
    assert "EventCode=1" in data["queries"][2]["query"]
    assert "EventCode=11" in data["queries"][3]["query"]
    assert "# domain: bad[.]example" in data["text"]
    assert "Verdict: PHISHING" in data["text"]
    assert "private" not in data["text"].lower()


def test_generate_handles_empty_iocs():
    config = load_config()
    data = generate(AnalysisResult(source_name="clean.eml"), config)
    assert data["count"] == 0
    assert "# PhishTrace hunt pack" in data["text"]
    assert "Static analysis only" in data["text"]


def test_sigma_rules_are_valid_yaml_with_attack_tags():
    result = _result(
        [
            IOC("domain", "bad.example", "bad[.]example", "body link"),
            IOC("ip", "203.0.113.9", "203[.]0[.]113[.]9", "header:Received"),
            IOC("sha256", "a" * 64, "a" * 64, "attachment"),
            IOC("filename", "invoice.pdf.exe", "invoice[.]pdf[.]exe", "attachment"),
        ]
    )
    documents = generate_rules(result)
    assert len(documents) == 4
    for document in documents:
        rule = yaml.safe_load(document)
        assert rule["status"] == "experimental"
        assert rule["falsepositives"]
        assert "attack.t1566.002" in rule["tags"]
        assert rule["logsource"] == {"product": "windows", "service": "sysmon"}
        assert rule["id"]


def test_sigma_ignores_non_huntable_types():
    result = _result([IOC("email", "a@bad.example", "a[at]bad[.]example", "header:From")])
    assert generate_rules(result) == []


def test_splunk_queries_have_no_raw_private_ips():
    config = load_config()
    data = generate(_result([IOC("ip", "127.0.0.1", "127[.]0[.]0[.]1", "header:Received")]), config)
    assert data["queries"] == []
