"""Tests for SVG static analysis."""

from __future__ import annotations

from phishtrace.svg_scan import analyse_svg


def test_script_detected() -> None:
    svg = '<svg><script>alert("xss")</script></svg>'
    result = analyse_svg(svg)
    assert result["active"] is True
    assert result["scripts"] is True
    assert "contains <script> tag" in result["details"]


def test_event_handler_detected() -> None:
    svg = '<svg onload="alert(1)"><circle cx="50" cy="50" r="40"/></svg>'
    result = analyse_svg(svg)
    assert result["active"] is True
    assert result["event_handlers"] is True
    assert "onload" in str(result["details"])


def test_redirect_href_detected() -> None:
    svg = '<svg><a href="https://evil.example/redirect"><text>click</text></a></svg>'
    result = analyse_svg(svg)
    assert result["active"] is True
    assert "https://evil.example/redirect" in result["uris"]


def test_meta_refresh_redirect() -> None:
    svg = '<svg><meta http-equiv="refresh" content="0;url=https://evil.example/redirect"/></svg>'
    result = analyse_svg(svg)
    assert result["active"] is True
    assert "https://evil.example/redirect" in result["uris"]


def test_inactive_svg() -> None:
    svg = '<svg><circle cx="50" cy="50" r="40"/><rect x="10" y="10" width="80" height="80"/></svg>'
    result = analyse_svg(svg)
    assert result["active"] is False
    assert result["scripts"] is False
    assert result["event_handlers"] is False
    assert result["uris"] == []


def test_malformed_svg_with_script() -> None:
    svg = '<svg><script>alert(1)</svg>'  # Missing closing >
    result = analyse_svg(svg)
    # Should still detect script from raw scan
    assert result["active"] is True
    assert result["scripts"] is True