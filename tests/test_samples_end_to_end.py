"""End-to-end checks over the generated sample dataset."""

from __future__ import annotations

import json
from pathlib import Path

from phishtrace.analyzer import analyze_email
from phishtrace.config import load_config
from phishtrace.evaluate import run_evaluation

ROOT = Path(__file__).resolve().parents[1]
SAMPLES = ROOT / "samples" / "eml"
LABELS = ROOT / "samples" / "labels.json"


def test_dataset_is_complete_and_labelled():
    labels = json.loads(LABELS.read_text(encoding="utf-8"))["labels"]
    files = sorted(path.name for path in SAMPLES.glob("*.eml"))
    assert len(files) == 18
    assert all(name in labels for name in files)
    assert set(labels.values()) == {"legitimate", "suspicious", "phishing"}
    assert sum(value == "legitimate" for value in labels.values()) >= 3
    assert sum(value == "suspicious" for value in labels.values()) >= 3


def test_sample_dataset_reaches_claimed_accuracy():
    metrics = run_evaluation(SAMPLES, LABELS, output_dir=None)
    assert metrics["total"] == 18
    assert metrics["misses"] == []
    assert metrics["accuracy"] == 1.0
    for label in ("legitimate", "suspicious", "phishing"):
        assert metrics["per_class"][label]["recall"] == 1.0


def test_phishing_samples_expose_evidence():
    config = load_config()
    result = analyze_email(
        (SAMPLES / "sample_05_phish_credential_lookalike.eml").read_bytes(),
        "sample_05_phish_credential_lookalike.eml",
        config,
    )
    assert result.verdict == "phishing"
    assert result.score == 11
    rule_ids = {finding.rule_id for finding in result.findings}
    assert {
        "AUTH_SPF_FAIL",
        "AUTH_DMARC_FAIL",
        "ID_LOOKALIKE_DOMAIN",
        "URL_TEXT_MISMATCH",
    } <= rule_ids
    assert any(ioc.type == "domain" and "examp1ebank" in ioc.value for ioc in result.iocs)


def test_attachment_samples_produce_hashes():
    config = load_config()
    result = analyze_email(
        (SAMPLES / "sample_13_phish_pdf_active.eml").read_bytes(), "sample_13.eml", config
    )
    assert result.verdict == "phishing"
    attachment = result.attachments[0]
    assert len(attachment.sha256) == 64
    assert "pdf" in attachment.details
    assert any(ioc.type == "sha256" for ioc in result.iocs)


def test_nested_forward_inherits_inner_findings():
    config = load_config()
    result = analyze_email(
        (SAMPLES / "sample_15_phish_nested_forward.eml").read_bytes(), "sample_15.eml", config
    )
    assert result.verdict == "phishing"
    assert any("nested" in note.lower() for note in result.notes)
    assert any(finding.rule_id == "URL_TEXT_MISMATCH" for finding in result.findings)


def test_legitimate_samples_have_no_positive_findings():
    config = load_config()
    result = analyze_email(
        (SAMPLES / "sample_04_legit_password_reset.eml").read_bytes(), "sample_04.eml", config
    )
    assert result.verdict == "legitimate"
    assert result.score == 0
    positives = {finding.rule_id for finding in result.findings if finding.points > 0}
    assert positives <= {"BODY_URGENCY", "BODY_CREDENTIAL_REQUEST"}
