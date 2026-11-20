"""Allow ``python -m phishtrace`` to behave like the ``phishtrace`` script."""

from __future__ import annotations

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
