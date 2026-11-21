"""Tests for the command line interface using synthetic emails."""

from __future__ import annotations

import json
from email.message import EmailMessage

from phishtrace.cli import main


def _write_email(path, *, phishing: bool = True):
    msg = EmailMessage()
    if phishing:
        msg["From"] = '"Examplebank Support" <alerts@examp1ebank-support.example>'
        msg["Message-ID"] = "<abc123@examp1ebank-support.example>"
    else:
        msg["From"] = '"Examplebank Support" <alerts@examplebank.com>'
        msg["Message-ID"] = "<abc123@examplebank.com>"
    msg["To"] = "victim@example.org"
    msg["Subject"] = "Account verification required"
    msg["Date"] = "Mon, 1 Jan 2024 10:00:00 +0000"
    if phishing:
        msg["Reply-To"] = "help@freemail.example"
        msg["Authentication-Results"] = (
            "mx.example.org; spf=fail smtp.mailfrom=examp1ebank-support.example; "
            "dkim=none; dmarc=fail header.from=examp1ebank-support.example"
        )
        html = (
            "<html><body><p>Urgent: verify your account within 24 hours.</p>"
            '<a href="http://examp1ebank-login.example/login">https://examplebank.com/login</a>'
            "</body></html>"
        )
        msg.set_content("Urgent: verify your account within 24 hours.")
        msg.add_alternative(html, subtype="html")
    else:
        msg["Authentication-Results"] = (
            "mx.example.org; spf=pass smtp.mailfrom=examplebank.com; "
            "dkim=pass header.d=examplebank.com; dmarc=pass header.from=examplebank.com"
        )
        msg.set_content("Your statement is ready.")
    path.write_bytes(msg.as_bytes())
    return path


def test_analyze_json_output_and_exit_code(tmp_path, capsys):
    sample = _write_email(tmp_path / "phish.eml", phishing=True)
    code = main(["analyze", str(sample), "--format", "json", "--no-color"])
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert code == 2
    assert payload["verdict"] == "phishing"
    assert payload["score"] >= 6
    assert any(ioc["type"] == "url" for ioc in payload["iocs"])


def test_analyze_legitimate_exit_code(tmp_path, capsys):
    config_email = _write_email(tmp_path / "clean.eml", phishing=False)
    code = main(["analyze", str(config_email), "--format", "console", "--no-color"])
    captured = capsys.readouterr()
    assert code == 0
    assert "Verdict: LEGITIMATE" in captured.out


def test_analyze_markdown_to_output(tmp_path, capsys):
    sample = _write_email(tmp_path / "phish.eml", phishing=True)
    outdir = tmp_path / "out"
    code = main(
        ["analyze", str(sample), "--format", "markdown", "--output", str(outdir), "--no-color"]
    )
    capsys.readouterr()
    assert code == 2
    report_file = outdir / "phish.md"
    assert report_file.exists()
    assert "Automated static analysis" in report_file.read_text(encoding="utf-8")


def test_analyze_splunk_and_sigma_artifacts(tmp_path, capsys):
    sample = _write_email(tmp_path / "phish.eml", phishing=True)
    outdir = tmp_path / "artifacts"
    code = main(
        [
            "analyze",
            str(sample),
            "--output",
            str(outdir),
            "--splunk",
            "--sigma",
            "--no-color",
        ]
    )
    captured = capsys.readouterr()
    assert code == 2
    assert (outdir / "hunt_pack.spl").exists()
    assert "hunt_pack.spl" in captured.out
    assert list(outdir.glob("sigma_*.yml"))


def test_batch_mode_prints_summary(tmp_path, capsys):
    _write_email(tmp_path / "a.eml", phishing=True)
    _write_email(tmp_path / "b.eml", phishing=False)
    code = main(["analyze", str(tmp_path), "--no-color"])
    captured = capsys.readouterr()
    assert code == 2
    assert "Batch summary" in captured.out or "batch summary" in captured.out


def test_version(capsys):
    try:
        main(["--version"])
    except SystemExit as exc:
        assert exc.code == 0
    captured = capsys.readouterr()
    assert "phishtrace" in captured.out


def test_missing_file_returns_error(tmp_path):
    code = main(["analyze", str(tmp_path / "does-not-exist.eml"), "--no-color"])
    assert code == 1
