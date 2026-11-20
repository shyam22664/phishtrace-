"""The intake interface every email source must satisfy."""

from __future__ import annotations

from typing import Iterator, Protocol, runtime_checkable


@runtime_checkable
class EmailSource(Protocol):
    """A source that yields ``(name, raw_bytes)`` pairs for analysis."""

    def fetch(self) -> Iterator[tuple[str, bytes]]:
        """Yield one ``(display_name, raw_email_bytes)`` tuple per email."""
        ...
