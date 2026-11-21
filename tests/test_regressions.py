"""Regression tests reproducing and verifying fixes for bugs identified during audit."""

from __future__ import annotations

from pathlib import Path

from phishtrace.analyzer import analyze_email
from phishtrace.config import load_config
from phishtrace.splunk import generate

SAMPLES_DIR = Path(__file__).resolve().parent.parent / "samples" / "eml"


def test_bug1_sample_09_10_ip_ioc_and_splunk() -> None:
    """Bug 1: URL IPs must be IOC type 'ip', generate EventCode 3 query, no EventCode 22."""
    config = load_config()

    # Sample 09
    sample_09_path = SAMPLES_DIR / "sample_09_phish_ip_shortener.eml"
    raw_09 = sample_09_path.read_bytes()
    result_09 = analyze_email(raw_09, "sample_09", config)

    # Assert 203.0.113.9 is in IOCs as 'ip'
    ip_iocs = [i for i in result_09.iocs if i.type == "ip"]
    domain_iocs = [i for i in result_09.iocs if i.type == "domain"]

    assert any(i.value == "203.0.113.9" for i in ip_iocs), (
        "203.0.113.9 must be present as type 'ip'"
    )
    assert not any(i.value == "203.0.113.9" for i in domain_iocs), (
        "203.0.113.9 must NOT be type 'domain'"
    )

    queries = generate(result_09, config)["queries"]
    # Check Splunk queries: 203.0.113.9 should appear in EventCode 3 and NOT in EventCode 22
    dns_queries = [q["query"] for q in queries if q["type"] == "domain"]
    ip_queries = [q["query"] for q in queries if q["type"] == "ip"]

    assert any('DestinationIp="203.0.113.9"' in q for q in ip_queries), (
        "203.0.113.9 must have EventCode 3 query"
    )
    assert not any("203.0.113.9" in q for q in dns_queries), (
        "203.0.113.9 must not appear in DNS (EventCode 22) query"
    )


def test_bug1_obfuscated_ips_canonicalized_and_private_filtered() -> None:
    """Bug 1: Obfuscated IP forms produce dotted IP; private produces no hunt query."""
    config = load_config()

    email_content = (
        b"From: test@example.com\r\n"
        b"To: victim@example.com\r\n"
        b"Subject: Test\r\n\r\n"
        b"Links: http://3232235777/x and http://0xC0A80101/x and http://0300.0250.0.1/x\r\n"
    )
    result = analyze_email(email_content, "obfuscated_ips.eml", config)

    ip_iocs = [i for i in result.iocs if i.type == "ip"]
    assert any(i.value == "192.168.1.1" for i in ip_iocs), (
        "Canonical IP 192.168.1.1 must be emitted as 'ip' IOC"
    )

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
                "mx.example.com; dkim=pass (good); "
                "spf=pass (mx.example.com: domain of sender@example.com); "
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
    assert result.verdict == "legitimate", (
        f"Expected legitimate, got {result.verdict} with score {result.score}"
    )


def test_bug2_nested_8_deep() -> None:
    """Bug 2: Benign email nested 8 deep should be <= suspicious, never phishing (score <= 3)."""
    config = load_config()
    raw = _make_nested_email(8, auth_pass=True)
    result = analyze_email(raw, "nested_8.eml", config)
    assert result.verdict != "phishing", (
        f"Expected legitimate or suspicious, got {result.verdict} with score {result.score}"
    )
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


def _make_archive_email(filename: str, payload: bytes) -> bytes:
    from email.message import EmailMessage

    msg = EmailMessage()
    msg["From"] = "sender@example.com"
    msg["To"] = "victim@example.com"
    msg["Subject"] = "Document archive"
    msg["Authentication-Results"] = (
        "mx.example.com; dkim=pass (good); "
        "spf=pass (mx.example.com: domain of sender@example.com); "
        "dmarc=pass (p=reject) header.from=example.com"
    )
    msg.set_content("Here is the requested archive.")
    msg.add_attachment(payload, maintype="application", subtype="octet-stream", filename=filename)
    return msg.as_bytes()


def test_bug3_zip_with_risky_content() -> None:
    """Bug 3: ZIP containing invoice.pdf.exe triggers ATT_ARCHIVE_RISKY_CONTENT (+3)."""
    import io
    import zipfile

    config = load_config()

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("invoice.pdf.exe", b"MZdummy_executable_content")
    zip_bytes = buf.getvalue()

    raw = _make_archive_email("invoice.zip", zip_bytes)
    result = analyze_email(raw, "invoice.eml", config)

    rule_ids = {f.rule_id for f in result.findings}
    assert "ATT_ARCHIVE_RISKY_CONTENT" in rule_ids, (
        f"Expected ATT_ARCHIVE_RISKY_CONTENT, got {rule_ids}"
    )
    assert result.verdict in {"suspicious", "phishing"}, (
        f"Expected >= suspicious, got {result.verdict}"
    )


def test_bug3_zip_bomb() -> None:
    """Bug 3: ZIP bomb with high compression ratio must trigger ATT_ARCHIVE_BOMB (+2)."""
    import io
    import zipfile

    config = load_config()

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        # High compression ratio entry
        zf.writestr("large.txt", b"A" * 2_000_000)
    zip_bytes = buf.getvalue()

    raw = _make_archive_email("bundle.zip", zip_bytes)
    result = analyze_email(raw, "bundle.eml", config)

    rule_ids = {f.rule_id for f in result.findings}
    assert "ATT_ARCHIVE_BOMB" in rule_ids, f"Expected ATT_ARCHIVE_BOMB, got {rule_ids}"
    assert result.verdict in {"suspicious", "phishing"}


def test_bug3_rar_7z_uninspectable() -> None:
    """Bug 3: RAR or 7z must trigger ATT_ARCHIVE_UNINSPECTABLE (+2) and score >= suspicious."""
    config = load_config()

    # Harmless RAR dummy bytes with RAR signature
    rar_bytes = b"Rar!\x1a\x07\x00" + b"\x00" * 64
    raw_rar = _make_archive_email("data.rar", rar_bytes)
    result_rar = analyze_email(raw_rar, "rar_email.eml", config)

    rule_ids_rar = {f.rule_id for f in result_rar.findings}
    assert "ATT_ARCHIVE_UNINSPECTABLE" in rule_ids_rar, (
        f"Expected ATT_ARCHIVE_UNINSPECTABLE, got {rule_ids_rar}"
    )
    assert result_rar.verdict in {"suspicious", "phishing"}

    # Harmless 7z dummy bytes with 7z signature
    sevenz_bytes = b"7z\xbc\xaf'\x1c" + b"\x00" * 64
    raw_7z = _make_archive_email("data.7z", sevenz_bytes)
    result_7z = analyze_email(raw_7z, "7z_email.eml", config)

    rule_ids_7z = {f.rule_id for f in result_7z.findings}
    assert "ATT_ARCHIVE_UNINSPECTABLE" in rule_ids_7z, (
        f"Expected ATT_ARCHIVE_UNINSPECTABLE, got {rule_ids_7z}"
    )
    assert result_7z.verdict in {"suspicious", "phishing"}


def test_bug3_encrypted_rar_7z() -> None:
    """Bug 3: Encrypted 7z and encrypted RAR must be detected as encrypted archive."""
    config = load_config()

    # 7z with AES coder ID bytes 06 F1 07 01
    sevenz_enc_bytes = (
        b"7z\xbc\xaf'\x1c" + b"\x00" * 10 + bytes.fromhex("06 F1 07 01") + b"\x00" * 64
    )
    raw_7z = _make_archive_email("secure.7z", sevenz_enc_bytes)
    result_7z = analyze_email(raw_7z, "secure_7z.eml", config)

    rule_ids_7z = {f.rule_id for f in result_7z.findings}
    assert "ATT_ENCRYPTED_ARCHIVE" in rule_ids_7z, (
        f"Expected ATT_ENCRYPTED_ARCHIVE, got {rule_ids_7z}"
    )


def test_bug3_nested_zip_with_risky_content() -> None:
    """Bug 3: Nested ZIP with risky executable entry triggers ATT_ARCHIVE_RISKY_CONTENT."""
    import io
    import zipfile

    config = load_config()

    inner_buf = io.BytesIO()
    with zipfile.ZipFile(inner_buf, "w", zipfile.ZIP_DEFLATED) as inner_zf:
        inner_zf.writestr("payload.exe", b"MZpayload")
    inner_bytes = inner_buf.getvalue()

    outer_buf = io.BytesIO()
    with zipfile.ZipFile(outer_buf, "w", zipfile.ZIP_DEFLATED) as outer_zf:
        outer_zf.writestr("inner.zip", inner_bytes)
    outer_bytes = outer_buf.getvalue()

    raw = _make_archive_email("outer.zip", outer_bytes)
    result = analyze_email(raw, "outer.eml", config)

    rule_ids = {f.rule_id for f in result.findings}
    assert "ATT_ARCHIVE_RISKY_CONTENT" in rule_ids, (
        f"Expected ATT_ARCHIVE_RISKY_CONTENT, got {rule_ids}"
    )


def test_bug4_mitigations_do_not_cancel_dangerous_attachments() -> None:
    """Bug 4: Dangerous attachments from DMARC-pass senders must score >= suspicious."""
    from email.message import EmailMessage

    config = load_config()

    # Case 1: Active PDF from DMARC-passing sender
    pdf_active_bytes = (
        b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog /OpenAction 2 0 R >>\nendobj\n"
        b"2 0 obj\n<< /S /JavaScript /JS (app.alert(1)) >>\nendobj\n"
        b"trailer\n<< /Root 1 0 R >>\n%%EOF"
    )
    msg1 = EmailMessage()
    msg1["From"] = "sender@example.com"
    msg1["To"] = "victim@example.com"
    msg1["Subject"] = "Active PDF"
    msg1["Authentication-Results"] = (
        "mx.example.com; dkim=pass (good); "
        "spf=pass (mx.example.com: domain of sender@example.com); "
        "dmarc=pass (p=reject) header.from=example.com"
    )
    msg1.set_content("Please see attached PDF.")
    msg1.add_attachment(
        pdf_active_bytes, maintype="application", subtype="pdf", filename="document.pdf"
    )
    res1 = analyze_email(msg1.as_bytes(), "active_pdf.eml", config)
    assert res1.verdict in {"suspicious", "phishing"}, f"Expected >= suspicious, got {res1.verdict}"

    # Case 2: ISO disguised as PDF (ATT_TYPE_MISMATCH)
    iso_bytes = b"\x00" * 0x8000 + b"CD001" + b"\x00" * 512
    msg2 = EmailMessage()
    msg2["From"] = "sender@example.com"
    msg2["To"] = "victim@example.com"
    msg2["Subject"] = "Disguised ISO"
    msg2["Authentication-Results"] = (
        "mx.example.com; dkim=pass (good); "
        "spf=pass (mx.example.com: domain of sender@example.com); "
        "dmarc=pass (p=reject) header.from=example.com"
    )
    msg2.set_content("Please see attached document.")
    msg2.add_attachment(iso_bytes, maintype="application", subtype="pdf", filename="invoice.pdf")
    res2 = analyze_email(msg2.as_bytes(), "iso_pdf.eml", config)
    assert res2.verdict in {"suspicious", "phishing"}, f"Expected >= suspicious, got {res2.verdict}"

    # Traps 02 (newsletter) and 04 (password reset) must stay legitimate
    s02 = (SAMPLES_DIR / "sample_02_legit_newsletter.eml").read_bytes()
    res02 = analyze_email(s02, "sample_02", config)
    assert res02.verdict == "legitimate", f"Trap 02 must stay legitimate, got {res02.verdict}"

    s04 = (SAMPLES_DIR / "sample_04_legit_password_reset.eml").read_bytes()
    res04 = analyze_email(s04, "sample_04", config)
    assert res04.verdict == "legitimate", f"Trap 04 must stay legitimate, got {res04.verdict}"


def test_bug5_rtlo_filename_spoof_detection() -> None:
    """Bug 5: Filenames with RTLO or zero-width chars must trigger ATT_FILENAME_SPOOF (+3)."""
    config = load_config()

    # RTLO filename: invoice\u202efdp.exe
    rtlo_filename = "invoice\u202efdp.exe"
    payload = b"dummy content"
    raw = _make_archive_email(rtlo_filename, payload)
    result = analyze_email(raw, "rtlo.eml", config)

    rule_ids = {f.rule_id for f in result.findings}
    assert "ATT_FILENAME_SPOOF" in rule_ids, f"Expected ATT_FILENAME_SPOOF, got {rule_ids}"
    assert result.verdict in {"suspicious", "phishing"}

    # Assert filename IOC shows escaped form <U+202E>
    filename_iocs = [i.value for i in result.iocs if i.type == "filename"]
    assert any("<U+202E>" in name for name in filename_iocs), (
        f"Expected <U+202E> in filename IOCs, got {filename_iocs}"
    )


def test_bug6_hunt_pack_noise_filtering() -> None:
    """Bug 6: Link text/brand domains have hunt=False; shorteners have warning."""
    config = load_config()

    # 1. Sample 05 link text domain (examplebank.com)
    s05 = (SAMPLES_DIR / "sample_05_phish_credential_lookalike.eml").read_bytes()
    res05 = analyze_email(s05, "sample_05", config)

    # In res05, examplebank.com is in IOCs, but must have hunt=False and brand note
    brand_iocs = [i for i in res05.iocs if "examplebank.com" in i.value.lower()]
    assert brand_iocs, "Expected examplebank.com in IOCs"
    for ioc in brand_iocs:
        assert ioc.hunt is False, f"Expected hunt=False for brand/link text IOC {ioc.value}"
        assert "link text / brand" in ioc.note or "brand" in ioc.note or "link text" in ioc.note

    # Splunk queries for sample 05 must NOT contain examplebank.com
    assert "examplebank.com" not in res05.splunk_queries["text"]
    assert "examplebank.com" not in res05.splunk_queries["domains"]
    for q in res05.splunk_queries["queries"]:
        assert "examplebank.com" not in q["indicator"]
        assert "examplebank.com" not in q["query"]

    # 2. Email with a shortener (e.g. bit.ly)
    from email.message import EmailMessage

    msg = EmailMessage()
    msg["From"] = "attacker@evil.example"
    msg["To"] = "victim@example.com"
    msg["Subject"] = "Check this short link"
    msg.set_content("Please click https://bit.ly/3XYZabc to claim reward.")
    res_short = analyze_email(msg.as_bytes(), "shortener.eml", config)

    shortener_iocs = [i for i in res_short.iocs if "bit.ly" in i.value.lower()]
    assert shortener_iocs, "Expected bit.ly in IOCs"
    for ioc in shortener_iocs:
        assert ioc.hunt is True, f"Shortener IOC should have hunt=True, got {ioc.hunt}"

    # Splunk query for bit.ly must include warning comment
    shortener_queries = [
        q for q in res_short.splunk_queries["queries"] if "bit.ly" in q["indicator"]
    ]
    assert shortener_queries, "Expected Splunk query for bit.ly"
    for q in shortener_queries:
        assert "LOW CONFIDENCE" in q["query"] or "URL shortener" in q["query"]
