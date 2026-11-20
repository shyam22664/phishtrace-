"""Tests for URL extraction, normalisation, defanging and link mismatch detection."""

from __future__ import annotations

from phishtrace.config import load_config
from phishtrace.urls import (
    analyse_urls,
    defang,
    extract_urls,
    find_link_text_mismatches,
    normalize_url,
)


def _config():
    return load_config()


def test_extract_urls_from_text_and_html():
    text = "Visit https://example.com/login. Also http://example.net/x"
    html = (
        '<html><body>'
        '<a href="https://examplebank.com/secure">click</a>'
        '<img src="https://cdn.example.org/pixel.gif">'
        '<form action="https://collect.example/steal"></form>'
        '<meta http-equiv="refresh" content="0; url=https://redirect.example/next">'
        "</body></html>"
    )
    urls = extract_urls(text, html)
    assert "https://example.com/login" in urls
    assert "http://example.net/x" in urls
    assert "https://examplebank.com/secure" in urls
    assert "https://cdn.example.org/pixel.gif" in urls
    assert "https://collect.example/steal" in urls
    assert "https://redirect.example/next" in urls


def test_extract_urls_deduplicates():
    urls = extract_urls("https://example.com/a https://example.com/a")
    assert urls == ["https://example.com/a"]


def test_normalize_normal_url():
    item = normalize_url("https://ExampleBank.com:443/login?x=1", _config())
    assert item.host == "examplebank.com"
    assert item.registered == "examplebank.com"
    assert "raw_ip" not in item.flags
    assert item.scheme == "https"


def test_normalize_raw_and_encoded_ips():
    config = _config()
    assert "raw_ip" in normalize_url("http://203.0.113.9/login", config).flags
    assert "raw_ip" in normalize_url("http://3232235777/", config).flags
    assert "raw_ip" in normalize_url("http://0xcb007109/", config).flags


def test_normalize_userinfo_trick():
    item = normalize_url("http://examplebank.com@203.0.113.9/login", _config())
    assert "userinfo" in item.flags
    assert "raw_ip" in item.flags
    assert item.userinfo == "examplebank.com"


def test_normalize_punycode():
    item = normalize_url("https://xn--exmplebnk-9ya.example/login", _config())
    assert "punycode" in item.flags


def test_normalize_shortener_suspicious_tld_and_subdomains():
    config = _config()
    assert "shortener" in normalize_url("https://bit.ly/abc", config).flags
    assert "suspicious_tld" in normalize_url("https://login.example.xyz/", config).flags
    assert "excessive_subdomains" in normalize_url("https://a.b.c.d.example.com/", config).flags


def test_normalize_redirect_param():
    item = normalize_url("https://tracker.example/out?url=https%3A%2F%2Fevil.example", _config())
    assert "redirect_param" in item.flags


def test_normalize_long_url():
    item = normalize_url("https://example.com/" + "a" * 250, _config())
    assert "long_url" in item.flags


def test_defang_url_domain_and_email():
    assert defang("https://examplebank.com/login") == "hxxps://examplebank[.]com/login"
    assert defang("user@example.com") == "user[at]example[.]com"


def test_link_text_mismatch():
    html = '<a href="http://examp1ebank-login.example/login">https://examplebank.com/login</a>'
    mismatches = find_link_text_mismatches(html)
    assert len(mismatches) == 1
    assert mismatches[0]["text_domain"] == "examplebank.com"
    assert mismatches[0]["href_domain"] == "examp1ebank-login.example"


def test_link_text_same_domain_is_not_mismatch():
    html = '<a href="https://examplebank.com/login">examplebank.com</a>'
    assert find_link_text_mismatches(html) == []


def test_analyse_urls_sender_comparison():
    config = _config()
    payload = analyse_urls(
        "see https://examplebank.com/login",
        '<a href="https://examplebank.com/login">examplebank.com</a>',
        "examplebank.com",
        config,
    )
    assert payload["all_links_sender_domain"] is True
    assert payload["domain_differs_sender"] is False

    tracking = analyse_urls(
        "news https://click.example.net/abc",
        "",
        "examplebank.com",
        config,
    )
    assert tracking["domain_differs_sender"] is True
    assert tracking["all_links_sender_domain"] is False
