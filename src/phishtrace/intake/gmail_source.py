"""Gmail intake stub.

Future design (not implemented in v1):

* Authenticate with the Gmail API using OAuth credentials supplied through
  environment variables or a local token file that is never committed.
* Request the read-only scope ``https://www.googleapis.com/auth/gmail.readonly``
  against a dedicated analysis mailbox, never a personal mailbox.
* List messages with a query, then fetch each one with ``format=raw`` and hand
  the RFC 822 bytes to :func:`phishtrace.analyzer.analyze_email`.
* Add ``google-api-python-client`` and ``google-auth`` as optional dependencies
  only when this source is implemented.

No Google dependency is imported here on purpose: importing this module must
stay free of network access and third-party packages.
"""

from __future__ import annotations

from typing import Iterator


class GmailSource:
    """Placeholder for a future Gmail API intake source."""

    def __init__(self, mailbox: str = "me") -> None:
        """Store the mailbox name; no credentials are read."""
        self.mailbox = mailbox

    def fetch(self) -> Iterator[tuple[str, bytes]]:
        """Raise ``NotImplementedError`` until the Gmail source is built."""
        raise NotImplementedError(
            "Gmail intake is future work; use FileSource or python -m phishtrace analyze <path>."
        )
