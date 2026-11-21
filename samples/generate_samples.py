"""Generate the synthetic PhishTrace sample dataset.

All messages are harmless: domains use reserved .example names, IPs are
RFC 5737 documentation addresses, executables are inert header stubs and
the PDF/Office payloads contain only markers that the static scanners look
for. Re-run from the repository root with ``python samples/generate_samples.py``.
"""

from __future__ import annotations

import io
import json
import logging
import zipfile
from email.message import EmailMessage
from pathlib import Path

LOGGER = logging.getLogger("phishtrace.samples")

SAMPLES_DIR = Path(__file__).resolve().parent
EML_DIR = SAMPLES_DIR / "eml"
LABELS_PATH = SAMPLES_DIR / "labels.json"

DATES = {
    1: "Mon, 01 Jan 2024 09:00:00 +0000",
    2: "Tue, 02 Jan 2024 09:10:00 +0000",
    3: "Wed, 03 Jan 2024 09:20:00 +0000",
    4: "Thu, 04 Jan 2024 09:30:00 +0000",
    5: "Fri, 05 Jan 2024 09:40:00 +0000",
    6: "Mon, 08 Jan 2024 09:50:00 +0000",
    7: "Tue, 09 Jan 2024 10:00:00 +0000",
    8: "Wed, 10 Jan 2024 10:10:00 +0000",
    9: "Thu, 11 Jan 2024 10:20:00 +0000",
    10: "Fri, 12 Jan 2024 10:30:00 +0000",
    11: "Mon, 15 Jan 2024 10:40:00 +0000",
    12: "Tue, 16 Jan 2024 10:50:00 +0000",
    13: "Wed, 17 Jan 2024 11:00:00 +0000",
    14: "Thu, 18 Jan 2024 11:10:00 +0000",
    15: "Fri, 19 Jan 2024 11:20:00 +0000",
    16: "Mon, 22 Jan 2024 11:30:00 +0000",
    17: "Tue, 23 Jan 2024 11:40:00 +0000",
    18: "Wed, 24 Jan 2024 11:50:00 +0000",
}


def _freeze_boundaries(part, prefix: str = "p") -> None:
    """Give every multipart node a stable boundary so output is reproducible."""
    if not part.is_multipart():
        return
    part.set_boundary(f"=_PhishTrace_{prefix}")
    for index, child in enumerate(part.iter_parts()):
        _freeze_boundaries(child, f"{prefix}_{index}")


def _email(
    *,
    number: int,
    sender: str,
    display: str,
    subject: str,
    body: str,
    html: str | None = None,
    spf: str = "pass",
    dkim: str = "pass",
    dmarc: str = "pass",
    mailfrom: str | None = None,
    dkim_domain: str | None = None,
    reply_to: str | None = None,
    message_id_domain: str | None = None,
    return_path: str | None = None,
    list_unsubscribe: bool = False,
    origin_ip: str = "198.51.100.10",
    attachments: tuple[tuple[bytes, str, str, str], ...] = (),
) -> EmailMessage:
    """Build one synthetic message with consistent headers."""
    from_domain = sender.rsplit("@", 1)[1]
    mailfrom = mailfrom or sender
    dkim_domain = dkim_domain or from_domain
    message_id_domain = message_id_domain or from_domain
    date = DATES[number]

    msg = EmailMessage()
    msg["From"] = f'"{display}" <{sender}>'
    msg["To"] = "analyst@example.org"
    msg["Subject"] = subject
    msg["Date"] = date
    msg["Message-ID"] = f"<sample{number:02d}@{message_id_domain}>"
    msg["Return-Path"] = f"<bounce@{return_path or from_domain}>"
    if reply_to:
        msg["Reply-To"] = reply_to
    msg["Authentication-Results"] = (
        f"mx.example.org; spf={spf} smtp.mailfrom={mailfrom}; "
        f"dkim={dkim} header.d={dkim_domain}; "
        f"dmarc={dmarc} header.from={from_domain}"
    )
    msg["Received"] = (
        f"from mail.{from_domain} (mail.{from_domain} [{origin_ip}]) "
        f"by mx.example.org with ESMTP; {date}"
    )
    if list_unsubscribe:
        msg["List-Unsubscribe"] = "<https://example.net/unsubscribe?u=1>"

    msg.set_content(body)
    if html is not None:
        msg.add_alternative(html, subtype="html")
    for payload, maintype, subtype, filename in attachments:
        msg.add_attachment(payload, maintype=maintype, subtype=subtype, filename=filename)
    _freeze_boundaries(msg)
    return msg


def _anchor(text: str, href: str) -> str:
    """Return a harmless HTML anchor."""
    return f'<a href="{href}">{text}</a>'


def _phish_html(headline: str, link_html: str) -> str:
    """Wrap a headline and link in a minimal HTML document."""
    return f"<html><body><h2>{headline}</h2><p>{link_html}</p></body></html>"


def _exe_stub() -> bytes:
    """Return an inert MZ header followed by zero bytes."""
    return b"MZ" + b"\x00" * 510


def _active_pdf() -> bytes:
    """Return a fake PDF containing active-content markers and a URI."""
    return (
        b"%PDF-1.7\n"
        b"1 0 obj << /Type /Catalog /OpenAction 2 0 R >> endobj\n"
        b"2 0 obj << /Type /Action /S /JavaScript /JS (app.alert('demo')) >> endobj\n"
        b"3 0 obj << /Type /Action /S /Launch /F (calc.exe) >> endobj\n"
        b"4 0 obj << /Type /Annot /Subtype /Link "
        b"/A << /S /URI /URI (https://examp1ebank-login.example/step) >> >> endobj\n"
        b"trailer << /Root 1 0 R >>\n%%EOF\n"
    )


def _uri_only_pdf() -> bytes:
    """Return a fake PDF whose only signal is an external link annotation."""
    return (
        b"%PDF-1.4\n"
        b"1 0 obj << /Type /Catalog >> endobj\n"
        b"2 0 obj << /Type /Annot /Subtype /Link "
        b"/A << /S /URI /URI (https://examplebank.example/statement) >> >> endobj\n"
        b"trailer << /Root 1 0 R >>\n%%EOF\n"
    )


def _encrypted_zip() -> bytes:
    """Return a password-protected ZIP built with pyzipper when available."""
    try:
        import pyzipper
    except ImportError:  # pragma: no cover - deterministic fallback
        return _flag_marked_zip()
    buffer = io.BytesIO()
    with pyzipper.AESZipFile(
        buffer, "w", compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES
    ) as archive:
        archive.setpassword(b"1234")
        archive.writestr("invoice.txt", "Synthetic invoice content for analysis.\n")
    return buffer.getvalue()


def _flag_marked_zip() -> bytes:
    """Mark a plain ZIP as encrypted so scanners see the flag without decryption."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_STORED) as archive:
        archive.writestr("invoice.txt", "Synthetic invoice content for analysis.\n")
    data = bytearray(buffer.getvalue())
    for signature, offset in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
        position = 0
        while True:
            index = data.find(signature, position)
            if index < 0:
                break
            flags = int.from_bytes(data[index + offset : index + offset + 2], "little") | 0x1
            data[index + offset : index + offset + 2] = flags.to_bytes(2, "little")
            position = index + 4
    return bytes(data)


def _build_samples() -> list[tuple[str, EmailMessage]]:
    """Return every sample as a (filename, message) pair."""
    samples: list[tuple[str, EmailMessage]] = [
        (
            "sample_01_legit_plain.eml",
            _email(
                number=1,
                sender="alice@example.com",
                display="Alice Example",
                subject="Dashboard access",
                body="Hi, the dashboard link is below. Thanks, Alice.",
                html=_phish_html(
                    "Dashboard",
                    _anchor("https://example.com/dashboard", "https://example.com/dashboard"),
                ),
            ),
        ),
        (
            "sample_02_legit_newsletter.eml",
            _email(
                number=2,
                sender="news@example.net",
                display="Example News",
                subject="Monthly newsletter",
                body="Your monthly newsletter is ready to read online.",
                html=_phish_html(
                    "Monthly newsletter",
                    _anchor("Read online", "https://click.example.net/track/abc"),
                ),
                list_unsubscribe=True,
            ),
        ),
        (
            "sample_03_legit_meeting.eml",
            _email(
                number=3,
                sender="calendar@example.org",
                display="Example Calendar",
                subject="Weekly sync invitation",
                body="Meeting invitation for the weekly sync.",
                html=_phish_html(
                    "Weekly sync",
                    _anchor("Join the meeting", "https://calendar.example.org/event/123"),
                ),
            ),
        ),
        (
            "sample_04_legit_password_reset.eml",
            _email(
                number=4,
                sender="security@examplebank.com",
                display="Examplebank Security",
                subject="Your password reset request",
                body=(
                    "We received a request to reset your password. "
                    "If this was not you, act immediately."
                ),
                html=_phish_html(
                    "Password reset",
                    _anchor(
                        "https://examplebank.com/reset/abc", "https://examplebank.com/reset/abc"
                    ),
                ),
            ),
        ),
        (
            "sample_05_phish_credential_lookalike.eml",
            _email(
                number=5,
                sender="alerts@examp1ebank-support.example",
                display="Account Security",
                subject="Account verification required",
                body="Urgent: review the notice below within 24 hours.",
                html=_phish_html(
                    "Account notice",
                    _anchor(
                        "https://examplebank.com/login", "http://examp1ebank-login.example/login"
                    ),
                ),
                spf="fail",
                dkim="none",
                dmarc="fail",
                origin_ip="198.51.100.23",
            ),
        ),
        (
            "sample_06_phish_replyto_mismatch.eml",
            _email(
                number=6,
                sender="alerts@examplebank.com",
                display="Examplebank Billing",
                subject="Payment confirmation needed",
                body="Please verify your account within 24 hours to avoid interruption.",
                spf="softfail",
                dkim="none",
                dmarc="none",
                reply_to="help@freemail.example",
                message_id_domain="mailer.freemail.example",
                origin_ip="203.0.113.24",
            ),
        ),
        (
            "sample_07_phish_display_name_spoof.eml",
            _email(
                number=7,
                sender="alerts@freemail.example",
                display="Examplebank Billing",
                subject="Invoice attached",
                body="Your invoice is attached for review.",
                spf="softfail",
                dkim="none",
                dmarc="none",
                reply_to="billing@otherfreemail.example",
                origin_ip="203.0.113.25",
            ),
        ),
        (
            "sample_08_phish_link_text_mismatch.eml",
            _email(
                number=8,
                sender="alerts@examplebank.com",
                display="Examplebank Team",
                subject="Secure message waiting",
                body="Please review the secure message from your account team.",
                html=_phish_html(
                    "Secure message",
                    _anchor(
                        "https://examplebank.com/login", "http://examp1ebank-login.example/login"
                    ),
                ),
                spf="fail",
                dkim="none",
                dmarc="fail",
                origin_ip="203.0.113.26",
            ),
        ),
        (
            "sample_09_phish_ip_shortener.eml",
            _email(
                number=9,
                sender="alerts@examplebank.com",
                display="Examplebank Team",
                subject="Document ready",
                body="Open the document: http://203.0.113.9/login or https://bit.ly/abc123",
                spf="fail",
                dkim="none",
                dmarc="fail",
                origin_ip="203.0.113.27",
            ),
        ),
        (
            "sample_10_phish_userinfo_trick.eml",
            _email(
                number=10,
                sender="alerts@examplebank.com",
                display="Examplebank Team",
                subject="Verify your session",
                body="Continue here: http://examplebank.com@203.0.113.9/login",
                spf="fail",
                dkim="none",
                dmarc="fail",
                origin_ip="203.0.113.28",
            ),
        ),
        (
            "sample_11_phish_double_extension.eml",
            _email(
                number=11,
                sender="billing@examplebank.com",
                display="Examplebank Billing",
                subject="Invoice copy",
                body="Please see the attached invoice copy.",
                spf="softfail",
                dkim="none",
                dmarc="none",
                origin_ip="203.0.113.29",
                attachments=((_exe_stub(), "application", "octet-stream", "invoice.pdf.exe"),),
            ),
        ),
        (
            "sample_12_phish_html_as_pdf.eml",
            _email(
                number=12,
                sender="statements@examplebank.com",
                display="Examplebank Statements",
                subject="Your statement",
                body="Your statement is attached.",
                dmarc="none",
                attachments=(
                    (
                        (
                            '<html><body><form action="https://examp1ebank-login.example/collect" '
                            'method="post"><input type="text" name="user"><input type="password" '
                            'name="pass"><button>Sign in</button></form></body></html>'
                        ).encode(),
                        "application",
                        "pdf",
                        "statement.pdf",
                    ),
                ),
            ),
        ),
        (
            "sample_13_phish_pdf_active.eml",
            _email(
                number=13,
                sender="invoices@examplebank.com",
                display="Examplebank Invoices",
                subject="Invoice requires review",
                body="The invoice requires review in the attached document.",
                spf="fail",
                dkim="none",
                dmarc="fail",
                origin_ip="203.0.113.30",
                attachments=((_active_pdf(), "application", "pdf", "scan.pdf"),),
            ),
        ),
        (
            "sample_14_phish_encrypted_zip.eml",
            _email(
                number=14,
                sender="billing@examplebank.com",
                display="Examplebank Billing",
                subject="Protected invoice archive",
                body="Archive password: 1234. Open it within 24 hours.",
                spf="softfail",
                dkim="none",
                dmarc="none",
                origin_ip="203.0.113.31",
                attachments=((_encrypted_zip(), "application", "zip", "secure_invoice.zip"),),
            ),
        ),
        (
            "sample_16_borderline_shortener_softfail.eml",
            _email(
                number=16,
                sender="news@example.com",
                display="Example News",
                subject="Spring offers",
                body="Offer expires immediately. See https://bit.ly/spring-deal",
                spf="softfail",
                dkim="none",
                dmarc="none",
                origin_ip="203.0.113.32",
            ),
        ),
        (
            "sample_17_borderline_replyto_only.eml",
            _email(
                number=17,
                sender="alerts@examplebank.com",
                display="Examplebank Billing",
                subject="Invoice follow-up",
                body="Please review the attached invoice immediately.",
                spf="pass",
                dkim="pass",
                dmarc="none",
                reply_to="help@freemail.example",
                origin_ip="203.0.113.33",
            ),
        ),
        (
            "sample_18_borderline_pdf_uri.eml",
            _email(
                number=18,
                sender="statements@examplebank.com",
                display="Examplebank Statements",
                subject="Statement follow-up",
                body="Action required: verify your account details.",
                spf="pass",
                dkim="pass",
                dmarc="none",
                origin_ip="203.0.113.34",
                attachments=((_uri_only_pdf(), "application", "pdf", "statement.pdf"),),
            ),
        ),
    ]

    inner = _email(
        number=15,
        sender="alerts@examp1ebank-support.example",
        display="Account Security",
        subject="Forwarded: account verification",
        body="Urgent: verify your account within 24 hours.",
        html=_phish_html(
            "Account notice",
            _anchor("https://examplebank.com/login", "http://examp1ebank-login.example/login"),
        ),
        spf="fail",
        dkim="none",
        dmarc="fail",
        origin_ip="198.51.100.77",
    )
    outer = _email(
        number=15,
        sender="reporter@example.org",
        display="SOC Reporter",
        subject="Forwarded message for review",
        body="Forwarding the original message for review.",
    )
    outer.add_attachment(inner)
    _freeze_boundaries(outer, "nested")
    samples.insert(14, ("sample_15_phish_nested_forward.eml", outer))
    return samples


LABELS = {
    "sample_01_legit_plain.eml": "legitimate",
    "sample_02_legit_newsletter.eml": "legitimate",
    "sample_03_legit_meeting.eml": "legitimate",
    "sample_04_legit_password_reset.eml": "legitimate",
    "sample_05_phish_credential_lookalike.eml": "phishing",
    "sample_06_phish_replyto_mismatch.eml": "phishing",
    "sample_07_phish_display_name_spoof.eml": "suspicious",
    "sample_08_phish_link_text_mismatch.eml": "phishing",
    "sample_09_phish_ip_shortener.eml": "phishing",
    "sample_10_phish_userinfo_trick.eml": "phishing",
    "sample_11_phish_double_extension.eml": "phishing",
    "sample_12_phish_html_as_pdf.eml": "phishing",
    "sample_13_phish_pdf_active.eml": "phishing",
    "sample_14_phish_encrypted_zip.eml": "phishing",
    "sample_15_phish_nested_forward.eml": "phishing",
    "sample_16_borderline_shortener_softfail.eml": "suspicious",
    "sample_17_borderline_replyto_only.eml": "suspicious",
    "sample_18_borderline_pdf_uri.eml": "suspicious",
}


def main() -> int:
    """Write all sample .eml files and labels.json."""
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    EML_DIR.mkdir(parents=True, exist_ok=True)
    samples = _build_samples()
    for filename, message in samples:
        (EML_DIR / filename).write_bytes(message.as_bytes())
    LABELS_PATH.write_text(
        json.dumps(
            {
                "description": (
                    "Synthetic PhishTrace samples; all domains are reserved .example names."
                ),
                "labels": LABELS,
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    LOGGER.info("wrote %d samples to %s", len(samples), EML_DIR)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
