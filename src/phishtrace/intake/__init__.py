"""Email intake sources.

Only :class:`~phishtrace.intake.file_source.FileSource` is implemented in v1.
A future Gmail source will fetch raw messages and hand the same bytes to
:func:`phishtrace.analyzer.analyze_email`.
"""

from __future__ import annotations

from .base import EmailSource
from .file_source import FileSource
from .gmail_source import GmailSource

__all__ = ["EmailSource", "FileSource", "GmailSource"]
