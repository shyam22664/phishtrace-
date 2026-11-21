"""MIME parsing: decode text bodies and collect attachments without rendering."""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from email import policy
from email.message import EmailMessage, Message
from email.parser import BytesParser

from .config import Config

logger = logging.getLogger(__name__)


@dataclass
class RawAttachment:
    """An attachment (or named part) with its raw, never-executed bytes."""

    filename: str
    declared_type: str
    payload: bytes
    source: str
    inspect: bool = True


@dataclass
class ParsedEmail:
    """Decoded view of one email, including nested forwarded messages."""

    raw: bytes
    msg: EmailMessage | None
    text: str = ""
    html: str = ""
    attachments: list[RawAttachment] = field(default_factory=list)
    nested: list["ParsedEmail"] = field(default_factory=list)
    source_name: str = ""
    depth: int = 0
    nesting_depth_exceeded: bool = False
    notes: list[str] = field(default_factory=list)


def _decode_text(part: Message) -> str:
    """Decode a text part, replacing undecodable characters instead of failing."""
    try:
        content = part.get_content()
        if isinstance(content, bytes):
            charset = part.get_content_charset() or "utf-8"
            return content.decode(charset, errors="replace")
        return str(content)
    except (LookupError, UnicodeError, ValueError):
        payload = part.get_payload(decode=True) or b""
        charset = part.get_content_charset() or "utf-8"
        try:
            return payload.decode(charset, errors="replace")
        except (LookupError, UnicodeError):
            return payload.decode("utf-8", errors="replace")


def _payload_bytes(part: Message) -> bytes:
    """Return the decoded raw bytes of a non-multipart part."""
    payload = part.get_payload(decode=True)
    if isinstance(payload, bytes):
        return payload
    if isinstance(payload, str):
        return payload.encode("utf-8", errors="replace")
    return b""


def _walk(part: Message, config: Config, target: ParsedEmail, depth: int) -> None:
    """Recursively collect bodies, attachments and nested messages into ``target``."""
    content_type = part.get_content_type()
    max_depth = config.limit("max_mime_depth", 5)

    if content_type == "message/rfc822":
        nested_depth = depth + 1
        if nested_depth > max_depth:
            target.notes.append(f"nested:<{nested_depth}>: nesting limit reached; not parsed")
            target.nesting_depth_exceeded = True
            return
        payload = part.get_payload()
        messages = payload if isinstance(payload, list) else [payload]
        for nested_msg in messages:
            if not isinstance(nested_msg, Message):
                continue
            try:
                nested_raw = nested_msg.as_bytes(policy=policy.default)
                child = parse_email(
                    nested_raw,
                    config,
                    source_name=target.source_name,
                    depth=nested_depth,
                )
                target.nested.append(child)
            except Exception as exc:  # pragma: no cover - defensive
                target.notes.append(
                    f"nested:<{nested_depth}>: could not parse forwarded email: {exc}"
                )
        return

    if part.is_multipart():
        for sub_part in part.iter_parts():
            _walk(sub_part, config, target, depth)
        return

    filename = part.get_filename()
    disposition = part.get_content_disposition()
    if filename or disposition == "attachment":
        payload = _payload_bytes(part)
        inspect_limit = config.limit("attachment_inspect_max_bytes", 20_971_520)
        display_name = filename or f"unnamed-{content_type.replace('/', '-')}"
        target.attachments.append(
            RawAttachment(
                filename=display_name,
                declared_type=content_type,
                payload=payload,
                source=f"attachment:{display_name}",
                inspect=len(payload) <= inspect_limit,
            )
        )
        if len(payload) > inspect_limit:
            target.notes.append(
                f"attachment:{display_name}: larger than inspection limit; hashed only"
            )
        return

    if content_type == "text/plain":
        target.text += _decode_text(part) + "\n"
    elif content_type == "text/html":
        target.html += _decode_text(part) + "\n"
    elif content_type.startswith("text/"):
        target.text += _decode_text(part) + "\n"


def parse_email(
    raw: bytes,
    config: Config,
    source_name: str = "",
    depth: int = 0,
) -> ParsedEmail:
    """Parse raw RFC 822 bytes into a :class:`ParsedEmail` without raising."""
    parsed = ParsedEmail(raw=raw, msg=None, source_name=source_name, depth=depth)
    size_limit = config.limit("email_max_bytes", 26_214_400)
    if len(raw) > size_limit:
        parsed.notes.append(
            f"email larger than {size_limit} bytes; parsed with limits and attachments hashed only"
        )
    try:
        msg = BytesParser(policy=policy.default).parsebytes(raw)
    except Exception as exc:  # pragma: no cover - email parser is very tolerant
        parsed.notes.append(f"malformed email: {exc}")
        return parsed

    parsed.msg = msg
    try:
        _walk(msg, config, parsed, depth)
    except Exception as exc:  # pragma: no cover - defensive
        logger.debug("MIME walk failed", exc_info=True)
        parsed.notes.append(f"malformed MIME structure: {exc}")

    if not parsed.text.strip() and not parsed.html.strip():
        parsed.notes.append("no textual body found")
    return parsed


def describe_parts(msg: Message | None) -> list[dict[str, str]]:
    """Return a flat list describing every MIME part (used by the CLI demo)."""
    if msg is None:
        return []
    parts: list[dict[str, str]] = []
    for index, part in enumerate(msg.walk()):
        parts.append(
            {
                "index": str(index),
                "type": part.get_content_type(),
                "filename": part.get_filename() or "",
                "disposition": part.get_content_disposition() or "",
            }
        )
    return parts
