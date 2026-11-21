"""Mocked tests for optional VirusTotal hash enrichment."""

from __future__ import annotations

from phishtrace.config import load_config
from phishtrace.enrichment import VirusTotalClient, enrich_attachments
from phishtrace.models import AttachmentInfo

SHA = "a" * 64


class _Response:
    def __init__(self, status_code: int, payload=None):
        self.status_code = status_code
        self._payload = payload

    def json(self):
        if self._payload is None:
            raise ValueError("no json")
        return self._payload


class _Session:
    def __init__(self, response):
        self.response = response
        self.calls: list[tuple[str, dict]] = []

    def get(self, url, headers=None, timeout=None):
        self.calls.append((url, {"headers": headers, "timeout": timeout}))
        return self.response


def _config(tmp_path):
    config = load_config()
    config.settings["enrichment"] = {
        "requests_per_minute": 0,
        "cache_dir": str(tmp_path / "cache"),
        "virustotal_url": "https://vt.example/files",
    }
    return config


def _attachment(sha: str = SHA) -> AttachmentInfo:
    return AttachmentInfo(
        filename="scan.pdf",
        declared_type="application/pdf",
        detected_type="pdf",
        size=10,
        sha256=sha,
        sha1="b" * 40,
        md5="c" * 32,
    )


def test_no_api_key_returns_error_and_never_calls_session(tmp_path):
    session = _Session(_Response(500))
    client = VirusTotalClient(_config(tmp_path), api_key="", session=session)
    result = client.lookup_hash(SHA)
    assert result["error"] == "no_api_key"
    assert result["malicious"] is False
    assert session.calls == []


def test_known_malicious_hash_is_cached(tmp_path):
    payload = {
        "data": {
            "attributes": {
                "last_analysis_stats": {
                    "malicious": 52,
                    "suspicious": 2,
                    "undetected": 14,
                    "harmless": 0,
                }
            }
        }
    }
    session = _Session(_Response(200, payload))
    client = VirusTotalClient(_config(tmp_path), api_key="test-key", session=session)
    first = client.lookup_hash(SHA)
    second = client.lookup_hash(SHA)
    assert first["found"] and first["malicious"]
    assert "52 malicious" in first["detail"]
    assert len(session.calls) == 1
    assert second == first
    assert (tmp_path / "cache" / f"vt_{SHA}.json").exists()


def test_unknown_hash_is_cached(tmp_path):
    session = _Session(_Response(404))
    client = VirusTotalClient(_config(tmp_path), api_key="test-key", session=session)
    assert client.lookup_hash(SHA)["found"] is False
    client.lookup_hash(SHA)
    assert len(session.calls) == 1


def test_rate_limit_is_not_cached(tmp_path):
    session = _Session(_Response(429))
    client = VirusTotalClient(_config(tmp_path), api_key="test-key", session=session)
    result = client.lookup_hash(SHA)
    assert result["error"] == "rate_limited"
    assert not (tmp_path / "cache" / f"vt_{SHA}.json").exists()


def test_network_and_bad_response_errors(tmp_path):
    failing = _Session(_Response(0))
    failing.get = lambda *args, **kwargs: (_ for _ in ()).throw(OSError("offline"))
    client = VirusTotalClient(_config(tmp_path), api_key="test-key", session=failing)
    assert client.lookup_hash(SHA)["error"] == "network"

    malformed = VirusTotalClient(
        _config(tmp_path), api_key="test-key", session=_Session(_Response(200, {"data": {}}))
    )
    assert malformed.lookup_hash(SHA)["error"] == "bad_response"


def test_enrich_attachments_deduplicates_hashes(tmp_path):
    session = _Session(_Response(404))
    client = VirusTotalClient(_config(tmp_path), api_key="test-key", session=session)
    results = enrich_attachments(
        [_attachment(), _attachment(), _attachment("d" * 64)], _config(tmp_path), client
    )
    assert set(results) == {SHA, "d" * 64}
    assert len(session.calls) == 2
    assert all("found" in result for result in results.values())


def test_analyzer_without_key_reports_missing_key_honestly():
    from pathlib import Path

    from phishtrace.analyzer import analyze_email

    config = load_config()
    sample = (
        Path(__file__).resolve().parents[1] / "samples" / "eml" / "sample_13_phish_pdf_active.eml"
    )
    result = analyze_email(sample.read_bytes(), sample.name, config, enrich=True)
    assert result.verdict == "phishing"
    assert result.enrichment == {}
    assert any("VirusTotal enrichment skipped" in note for note in result.notes)
    assert not any(finding.rule_id == "ENRICH_KNOWN_MALICIOUS" for finding in result.findings)
