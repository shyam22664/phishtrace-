"""Static inspection of HTML bodies and HTML attachments (never rendered)."""

from __future__ import annotations

import re
from typing import Any

from bs4 import BeautifulSoup

_OBFUSCATION_TOKENS = ("eval(", "atob(", "unescape(", "document.write(", "fromCharCode")
_HIDDEN_STYLES = (
    "display:none",
    "display: none",
    "visibility:hidden",
    "visibility: hidden",
    "font-size:0",
    "font-size: 0px",
)
_B64_RE = re.compile(r"[A-Za-z0-9+/]{200,}={0,2}")


def _is_hidden(tag: Any) -> bool:
    """Return True when an element's inline style hides it."""
    style = str(tag.get("style", "")).lower().replace(" ", "")
    if any(token.replace(" ", "") in style for token in _HIDDEN_STYLES):
        return True
    color = str(tag.get("color", "")).lower()
    return color in {"#fff", "#ffffff", "white"}


def analyse_html(html: str) -> dict[str, Any]:
    """Return form, script, redirect, hidden-content and tracking-pixel signals."""
    result: dict[str, Any] = {
        "forms": 0,
        "password_form": False,
        "form_actions": [],
        "scripts": 0,
        "obfuscation": [],
        "meta_refresh": [],
        "data_uri": False,
        "hidden_text": False,
        "tracking_pixels": 0,
        "iframes": [],
    }
    if not html:
        return result

    soup = BeautifulSoup(html, "html.parser")

    forms = soup.find_all("form")
    result["forms"] = len(forms)
    for form in forms:
        password_inputs = form.find_all("input", attrs={"type": "password"})
        if password_inputs:
            result["password_form"] = True
        action = form.get("action")
        if action:
            result["form_actions"].append(str(action))

    scripts = soup.find_all("script")
    result["scripts"] = len(scripts)
    scripts_text = " ".join(script.get_text(" ", strip=True) for script in scripts)
    obfuscation = [token for token in _OBFUSCATION_TOKENS if token.lower() in scripts_text.lower()]
    if _B64_RE.search(scripts_text):
        obfuscation.append("long base64 string")
    result["obfuscation"] = obfuscation

    for meta in soup.find_all("meta"):
        if str(meta.get("http-equiv", "")).lower() == "refresh":
            content = str(meta.get("content", ""))
            match = re.search(r"(?i)url\s*=\s*['\"]?([^'\"\s;]+)", content)
            if match:
                result["meta_refresh"].append(match.group(1))

    if "data:" in html.lower():
        result["data_uri"] = True

    for tag in soup.find_all(style=True):
        if _is_hidden(tag):
            result["hidden_text"] = True
            break

    for image in soup.find_all("img"):
        width = str(image.get("width", "")).strip()
        height = str(image.get("height", "")).strip()
        if width == "1" and height == "1":
            result["tracking_pixels"] += 1

    for iframe in soup.find_all("iframe"):
        src = iframe.get("src")
        if src:
            result["iframes"].append(str(src))

    return result
