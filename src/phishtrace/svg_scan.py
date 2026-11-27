"""SVG static analysis: detect scripts, event handlers and redirects.

SVG files can contain JavaScript via <script> tags, event handlers (onload, onclick, etc.),
and animations that redirect. This module parses the SVG as XML and looks for these
indicators without executing anything.
"""

from __future__ import annotations

import re
from typing import Any
from xml.etree import ElementTree as ET


SCRIPT_EVENT_HANDLERS = {
    "onload",
    "onunload",
    "onabort",
    "onerror",
    "onresize",
    "onscroll",
    "onzoom",
    "onbegin",
    "onend",
    "onrepeat",
    "onclick",
    "onmousedown",
    "onmouseup",
    "onmouseover",
    "onmousemove",
    "onmouseout",
    "onkeydown",
    "onkeypress",
    "onkeyup",
    "onfocusin",
    "onfocusout",
    "onactivate",
    "ondeactivate",
}

REDIRECT_ATTRIBUTES = {"href", "xlink:href"}


def analyse_svg(content: str) -> dict[str, Any]:
    """Analyse SVG content for active content and extract URIs.

    Returns a dict with keys:
    - "active": bool, True if script, event handlers or redirect found
    - "uris": list of extracted URIs
    - "details": list of finding descriptions
    - "scripts": bool, True if script elements found
    - "event_handlers": bool, True if event handler attributes found
    """
    uris: list[str] = []
    details: list[str] = []
    active = False
    scripts = False
    event_handlers = False

    # 1. Quick raw scan for obvious scripts and event handlers (handles malformed XML)
    if re.search(r"<script\b", content, re.IGNORECASE):
        active = True
        scripts = True
        details.append("contains <script> tag")

    for handler in SCRIPT_EVENT_HANDLERS:
        if re.search(rf"\b{handler}\s*=", content, re.IGNORECASE):
            active = True
            event_handlers = True
            details.append(f"contains event handler {handler}")

    # 2. Parse as XML for more precise extraction
    try:
        root = ET.fromstring(content)
    except ET.ParseError:
        return {"active": active, "uris": uris, "details": details, "scripts": scripts, "event_handlers": event_handlers}

    # Namespace handling
    ns = {"svg": "http://www.w3.org/2000/svg", "xlink": "http://www.w3.org/1999/xlink"}

    # Extract URIs from href and xlink:href attributes
    for elem in root.iter():
        for attr in REDIRECT_ATTRIBUTES:
            val = elem.get(attr) or elem.get(f"{{{ns['xlink']}}}href" if attr == "xlink:href" else attr)
            if val and val.lower().startswith(("http://", "https://")):
                uris.append(val)
                active = True

        # Check for meta refresh redirect
        if elem.tag.endswith("meta") or "meta" in elem.tag:
            http_equiv = elem.get("http-equiv", "").lower()
            if http_equiv == "refresh":
                content_attr = elem.get("content", "")
                match = re.search(r"(?i)url\s*=\s*['\"]?([^'\";]+)", content_attr)
                if match:
                    url = match.group(1)
                    if url.lower().startswith(("http://", "https://")):
                        uris.append(url)
                        active = True
                        details.append("contains meta refresh redirect")

    # Check for <script> elements
    for script in root.iter("{http://www.w3.org/2000/svg}script"):
        active = True
        scripts = True
        details.append("contains <script> element")

    # Check for event handler attributes on any element
    for elem in root.iter():
        for attr_name in elem.attrib:
            local_name = attr_name.split("}")[-1] if "}" in attr_name else attr_name
            if local_name.lower() in SCRIPT_EVENT_HANDLERS:
                active = True
                event_handlers = True
                details.append(f"contains event handler {local_name}")

    # Check for animation elements that can redirect
    for anim in root.iter():
        tag = anim.tag.split("}")[-1] if "}" in anim.tag else anim.tag
        if tag in {"animate", "set", "animateTransform", "animateMotion", "animateColor"}:
            href = anim.get("href") or anim.get("{http://www.w3.org/1999/xlink}href")
            if href and href.lower().startswith(("http://", "https://")):
                uris.append(href)
                active = True
                details.append(f"contains <{tag}> with external href")

    return {"active": active, "uris": list(dict.fromkeys(uris)), "details": details, "scripts": scripts, "event_handlers": event_handlers}