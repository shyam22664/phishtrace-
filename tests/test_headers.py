"""Tests for header, authentication and sender-identity analysis."""

from __future__ import annotations

from email.message import EmailMessage

from phishtrace.config import load_config
from phishtrace.headers import (
    check_display_name_spoof,
    check_domain_alignment,
    check_lookalike_domain,
    check_reply_to_mismatch,
    check_return_path_mismatch,
    extract_misc_headers,
    likely_origin_ip,
    parse_authentication_results,
    parse_received_chain,
)


def _msg(**headers: str) -> EmailMessage:
    msg = EmailMessage()
    msg["From"] = "Sender <sender@example.com>"
    for key, value in headers.items():
        msg[key.replace("_", "-")] = value
    return msg


def test_parse_authentication_results():
    msg = _msg(
        Authentication_Results=(
            "mx.example.org; spf=fail smtp.mailfrom=bad.example; "
            "dkim=none; dmarc=fail header.from=examplebank.com"
        )
    )
    auth = parse_authentication_results(msg)
    assert auth["spf"] == "fail"
    assert auth["dkim"] == "none"
    assert auth["dmarc"] == "fail"
    assert auth["smtp_mailfrom"] == "bad.example"
    assert auth["header_from"] == "examplebank.com"


def test_parse_authentication_results_with_dkim_domain():
    msg = _msg(
        Authentication_Results="mx; spf=pass smtp.mailfrom=example.com; "
        "dkim=pass header.d=example.com; dmarc=pass header.from=example.com"
    )
    auth = parse_authentication_results(msg)
    assert auth["dkim"] == "pass"
    assert auth["dkim_d"] == "example.com"


def test_received_spf_fallback():
    msg = _msg(Received_SPF="Softfail (domain of example.com does not designate)")
    auth = parse_authentication_results(msg)
    assert auth["spf"] == "softfail"
    assert auth["dkim"] == "missing"
    assert "Received-SPF" in auth["sources"]


def test_auth_missing():
    auth = parse_authentication_results(_msg())
    assert auth["spf"] == "missing"
    assert auth["dkim"] == "missing"
    assert auth["dmarc"] == "missing"


def test_domain_alignment_relaxed():
    aligned = check_domain_alignment(
        "ExampleBank.com", "mail.examplebank.com", "bounce.examplebank.com"
    )
    assert aligned["from_registered"] == "examplebank.com"
    assert aligned["dkim_aligned"] is True
    assert aligned["spf_aligned"] is True
    assert aligned["dmarc_aligned"] is True

    misaligned = check_domain_alignment("examplebank.com", "freemail.example", "freemail.example")
    assert misaligned["dmarc_aligned"] is False


def test_reply_to_and_return_path_mismatch():
    msg = _msg(Reply_To="help@freemail.example", Return_Path="<bounce@other.example>")
    reply = check_reply_to_mismatch(msg)
    assert reply["mismatch"] is True
    assert reply["reply_to_domain"] == "freemail.example"
    return_path = check_return_path_mismatch(msg)
    assert return_path["mismatch"] is True


def test_no_reply_to_is_not_a_mismatch():
    msg = _msg()
    assert check_reply_to_mismatch(msg)["mismatch"] is False
    assert check_return_path_mismatch(msg)["mismatch"] is False


def test_display_name_spoof():
    config = load_config()
    msg = _msg()
    msg.replace_header("From", "Examplebank Billing <alerts@freemail.example>")
    result = check_display_name_spoof(msg, config.brands)
    assert result["spoofed"] is True
    assert result["brand"] == "examplebank"

    legitimate = _msg()
    legitimate.replace_header("From", "Examplebank <alerts@examplebank.com>")
    assert check_display_name_spoof(legitimate, config.brands)["spoofed"] is False


def test_lookalike_domain_character_substitution():
    config = load_config()
    result = check_lookalike_domain("examp1ebank-support.example", config.brands)
    assert result["lookalike"] is True
    assert result["brand"] == "examplebank"


def test_lookalike_domain_keyword_in_other_domain():
    config = load_config()
    result = check_lookalike_domain("examplebank.net", config.brands)
    assert result["lookalike"] is True
    assert result["method"] == "keyword in different domain"


def test_lookalike_domain_punycode():
    config = load_config()
    result = check_lookalike_domain("xn--exmplebnk-9ya.example", config.brands)
    assert result["lookalike"] is True
    assert result["method"] == "punycode"


def test_exact_brand_domain_is_not_lookalike():
    config = load_config()
    assert check_lookalike_domain("examplebank.com", config.brands)["lookalike"] is False


def test_unrelated_domain_is_not_lookalike():
    config = load_config()
    assert check_lookalike_domain("example.com", config.brands)["lookalike"] is False


def test_received_chain_and_origin():
    msg = _msg(
        Received="from mail.bad.example (mail.bad.example [198.51.100.23]) "
        "by mx.example.org; Mon, 1 Jan 2024 10:00:00 +0000",
    )
    msg["Received"] = (
        "from localhost (127.0.0.1) by mail.bad.example; Mon, 1 Jan 2024 09:59:00 +0000"
    )
    hops = parse_received_chain(msg)
    assert len(hops) == 2
    assert hops[0]["ip"] == "198.51.100.23"
    assert hops[1]["private"] is True
    assert likely_origin_ip(hops) == "198.51.100.23"


def test_received_chain_without_public_ip():
    msg = _msg(Received="from localhost (127.0.0.1) by mx.example; date")
    hops = parse_received_chain(msg)
    assert likely_origin_ip(hops) == ""


def test_extract_misc_headers_message_id_mismatch():
    msg = _msg(
        Message_ID="<abc123@other.example>",
        Date="Mon, 1 Jan 2024 10:00:00 +0000",
        X_Mailer="PhishMailer",
    )
    misc = extract_misc_headers(msg)
    assert misc["message_id_domain"] == "other.example"
    assert misc["message_id_mismatch"] is True
    assert misc["x_mailer"] == "PhishMailer"


def test_list_unsubscribe_detected():
    msg = _msg(List_Unsubscribe="<mailto:unsubscribe@example.com>")
    assert extract_misc_headers(msg)["list_unsubscribe"] is True
