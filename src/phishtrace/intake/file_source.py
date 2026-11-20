"""Read raw emails from a single ``.eml`` file or a directory of them."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Iterator

logger = logging.getLogger(__name__)


class FileSource:
    """Yield raw email bytes from a file or every ``.eml`` in a directory."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)

    def fetch(self) -> Iterator[tuple[str, bytes]]:
        """Yield ``(filename, raw_bytes)`` for each readable email file."""
        if self.path.is_file():
            yield self.path.name, self.path.read_bytes()
            return
        if not self.path.is_dir():
            raise FileNotFoundError(f"No such file or directory: {self.path}")
        for file_path in sorted(self.path.iterdir()):
            if file_path.is_file() and file_path.suffix.lower() == ".eml":
                try:
                    yield file_path.name, file_path.read_bytes()
                except OSError as exc:  # pragma: no cover - rare I/O failure
                    logger.warning("Could not read %s: %s", file_path, exc)
