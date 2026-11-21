"""Tests for console, JSON and Markdown report rendering."""

from __future__ import annotations

import json

from phishtrace.config import load_config
from phishtrace.models import IOC, AnalysisResult, Finding
from phishtrace.report import (
    md_escape,
    recommended_actions,
    render_console,
    render_json,
    render_markdown,
    write_report,
)


def _result() -> AnalysisResult:
    return AnalysisResult(
        source_name="sample_05.eml",
        headers_summary={
            "from": "Examplebank Support <alerts@examp1ebank-support.example>",
            "reply_to": "help@freemail.example",
            "return_path": "bounce@examp1ebank-support.example",
            "subject": "Verify now | urgent <script>",
            "date": "Mon, 1 Jan 2024 10:00:00 +0000",
            "origin_ip": "198.51.100.23",
            "received": [
                {
                    "from": "mail.bad.example",
                    "by": "mx.example.org",
                    "ip": "198.51.100.23",
                    "timestamp": "Mon, 1 Jan 2024 10:00:00 +0000",
                }
            ],
        },
        auth={"spf": "fail", "dkim": "none", "dmarc": "fail"},
        urls=[{"raw": "http://examp1ebank-login.example/login", "flags": ["raw_ip"]}],
        iocs=[
            IOC("domain", "examp1ebank-login.example", "examp1ebank-login[.]example", "body link"),
            IOC("ip", "198.51.100.23", "198[.]51[.]100[.]23", "header:Received"),
        ],
        findings=[
            Finding(
                "AUTH_SPF_FAIL",
                "SPF failed",
                "SPF result 'fail' for smtp.mailfrom=examp1ebank-support.example",
                2,
                "high",
                ["T1566.002"],
            ),
            Finding(
                "ID_LOOKALIKE_DOMAIN",
                "Look-alike domain",
                "domain resembles brand 'examplebank'",
                3,
                "high",
                ["T1566.002", "T1027"],
            ),
        ],
        score=11,
        verdict="phishing",
        mitre=["T1027", "T1566.002"],
        splunk_queries={
            "count": 2,
            "text": "# domain: examp1ebank-login[.]example\nindex=sysmon EventCode=22",
        },
        notes=["parser note | with pipe"],
    )


def test_console_report_contains_key_sections():
    text = render_console(_result(), load_config())
    assert "PhishTrace report: sample_05.eml" in text
    assert "Verdict: PHISHING" in text
    assert "Score: 10/10 (raw 11)" in text
    assert "+2  AUTH_SPF_FAIL" in text
    assert "SPF=fail" in text
    assert "198[.]51[.]100[.]23" in text
    assert "T1566.002" in text
    assert "Recommended actions:" in text


def test_json_is_stable_and_parseable():
    payload = json.loads(render_json(_result()))
    assert payload["source_name"] == "sample_05.eml"
    assert payload["score"] == 11
    assert payload["verdict"] == "phishing"
    assert payload["iocs"][0]["defanged"] == "examp1ebank-login[.]example"
    assert isinstance(payload["findings"], list)


def test_markdown_report_structure_and_escaping():
    text = render_markdown(_result(), load_config())
    assert text.startswith("# PhishTrace report: sample_05.eml")
    for heading in (
        "## Summary",
        "## Timeline",
        "## Evidence",
        "## Indicators of Compromise",
        "## MITRE ATT&CK",
        "## Splunk hunt queries",
        "## Recommended actions",
        "## Analyst notes",
        "## Limitations",
    ):
        assert heading in text
    assert "Verify now \\| urgent &lt;script&gt;" in text
    assert "| 2 |" not in text or "AUTH_SPF_FAIL" in text
    assert text.rstrip().endswith("Automated static analysis; analyst confirmation required.")


def test_md_escape_neutralises_html_and_pipes():
    escaped = md_escape("a|b<c>d`e`\nf")
    assert "\\|" in escaped
    assert "&lt;c&gt;" in escaped
    assert "\n" not in escaped
    assert "<c>" not in escaped


def test_recommended_actions_for_phishing():
    actions = recommended_actions(_result())
    joined = " ".join(actions)
    assert "domains" in joined
    assert "IP addresses" in joined
    assert "Splunk" in joined


def test_legitimate_recommendation():
    result = _result()
    result.verdict = "legitimate"
    result.score = 0
    actions = recommended_actions(result)
    assert len(actions) == 1
    assert "benign" in actions[0]


def test_write_report(tmp_path):
    config = load_config()
    path = write_report(_result(), "json", tmp_path / "report.json", config)
    assert path.exists()
    assert json.loads(path.read_text(encoding="utf-8"))["verdict"] == "phishing"
    markdown = write_report(_result(), "markdown", tmp_path / "report.md", config)
    assert "Automated static analysis" in markdown.read_text(encoding="utf-8")
