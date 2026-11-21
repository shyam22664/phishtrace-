"""Tests for the MIME parser and intake sources."""

from __future__ import annotations

import base64
from email.message import EmailMessage

from phishtrace.config import load_config
from phishtrace.intake import FileSource
from phishtrace.parser import parse_email


def _config():
    return load_config()


def test_parse_plain_text_and_headers():
    msg = EmailMessage()
    msg["From"] = "Sender <sender@example.com>"
    msg["To"] = "analyst@example.org"
    msg["Subject"] = "Hello"
    msg.set_content("Plain body text")
    parsed = parse_email(msg.as_bytes(), _config(), "plain.eml")
    assert parsed.msg is not None
    assert "Plain body text" in parsed.text
    assert parsed.msg["Subject"] == "Hello"
    assert not parsed.attachments


def test_parse_base64_body():
    msg = EmailMessage()
    msg["From"] = "a@example.com"
    msg["Subject"] = "base64"
    msg.set_content("Phishing body", cte="base64")
    parsed = parse_email(msg.as_bytes(), _config(), "b64.eml")
    assert "Phishing body" in parsed.text


def test_parse_quoted_printable_non_utf8_charset():
    raw = (
        b"From: sender@example.com\r\n"
        b"Subject: qp\r\n"
        b"MIME-Version: 1.0\r\n"
        b'Content-Type: text/plain; charset="iso-8859-1"\r\n'
        b"Content-Transfer-Encoding: quoted-printable\r\n"
        b"\r\n"
        b"Caf=E9 au lait\r\n"
    )
    parsed = parse_email(raw, _config(), "qp.eml")
    assert "Café au lait" in parsed.text


def test_parse_html_and_attachment():
    msg = EmailMessage()
    msg["From"] = "a@example.com"
    msg["Subject"] = "multipart"
    msg.set_content("fallback text")
    msg.add_alternative("<html><body><p>Hi</p></body></html>", subtype="html")
    msg.add_attachment(b"MZ fake", maintype="application", subtype="octet-stream", filename="x.exe")
    parsed = parse_email(msg.as_bytes(), _config(), "multi.eml")
    assert "Hi" in parsed.html
    assert len(parsed.attachments) == 1
    assert parsed.attachments[0].filename == "x.exe"
    assert parsed.attachments[0].payload == b"MZ fake"


def test_parse_nested_forwarded_message():
    inner = EmailMessage()
    inner["From"] = "phish@bad.example"
    inner["Subject"] = "forwarded phish"
    inner.set_content("inner body")

    outer = EmailMessage()
    outer["From"] = "victim@example.com"
    outer["Subject"] = "fwd"
    outer.set_content("see attached")
    outer.add_attachment(inner)
    parsed = parse_email(outer.as_bytes(), _config(), "nested.eml")
    assert len(parsed.nested) == 1
    assert parsed.nested[0].msg is not None
    assert "inner body" in parsed.nested[0].text


def test_malformed_email_does_not_crash():
    parsed = parse_email(b"\x00\x01 not really an email", _config(), "bad.eml")
    assert isinstance(parsed.notes, list)
    assert parsed.msg is not None or parsed.notes


def test_invalid_base64_does_not_crash():
    raw = (
        b"From: a@example.com\r\n"
        b"MIME-Version: 1.0\r\n"
        b"Content-Type: text/plain\r\n"
        b"Content-Transfer-Encoding: base64\r\n\r\n"
        b"!!!not-base64!!!\r\n"
    )
    parsed = parse_email(raw, _config(), "badb64.eml")
    assert isinstance(parsed.text, str)


def test_size_limit_note():
    config = _config()
    config.settings["limits"]["email_max_bytes"] = 10
    parsed = parse_email(b"From: a@example.com\r\nSubject: x\r\n\r\nbody", config, "big.eml")
    assert any("larger than" in note for note in parsed.notes)


def test_attachment_inspection_limit_note():
    config = _config()
    config.settings["limits"]["attachment_inspect_max_bytes"] = 2
    msg = EmailMessage()
    msg["From"] = "a@example.com"
    msg.set_content("body")
    msg.add_attachment(
        b"MZ more bytes", maintype="application", subtype="octet-stream", filename="x.bin"
    )
    parsed = parse_email(msg.as_bytes(), config, "limit.eml")
    assert parsed.attachments[0].inspect is False
    assert any("inspection limit" in note for note in parsed.notes)


def test_depth_limit_note():
    config = _config()
    config.settings["limits"]["max_mime_depth"] = 1
    inner = EmailMessage()
    inner["From"] = "a@example.com"
    inner.set_content("deep")
    middle = EmailMessage()
    middle["From"] = "b@example.com"
    middle.set_content("middle")
    middle.add_attachment(inner)
    outer = EmailMessage()
    outer["From"] = "c@example.com"
    outer.set_content("outer")
    outer.add_attachment(middle)
    parsed = parse_email(outer.as_bytes(), config, "deep.eml")
    assert parsed.nested
    assert any("nesting limit" in note for note in parsed.nested[0].notes)


def test_file_source_single_and_directory(tmp_path):
    msg = EmailMessage()
    msg["From"] = "a@example.com"
    msg.set_content("body")
    first = tmp_path / "one.eml"
    first.write_bytes(msg.as_bytes())
    second = tmp_path / "two.eml"
    second.write_bytes(msg.as_bytes())
    (tmp_path / "ignore.txt").write_text("nope", encoding="utf-8")

    source = FileSource(tmp_path)
    names = [name for name, _ in source.fetch()]
    assert names == ["one.eml", "two.eml"]

    single = list(FileSource(first).fetch())
    assert single[0][0] == "one.eml"
    assert isinstance(single[0][1], bytes)


def test_base64_helper_is_real_base64():
    assert base64.b64decode(base64.b64encode(b"abc")) == b"abc"
