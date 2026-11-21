"""Optional VirusTotal hash enrichment (off by default, hash lookups only)."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any

from .config import Config
from .models import AttachmentInfo

VIRUSTOTAL_ENV = "VT_API_KEY"


def has_api_key() -> bool:
    """Return True when a VirusTotal API key is available in the environment."""
    return bool(os.environ.get(VIRUSTOTAL_ENV))


class VirusTotalClient:
    """Minimal client that looks up attachment SHA-256 hashes and caches results."""

    def __init__(
        self,
        config: Config,
        api_key: str | None = None,
        session: Any = None,
        cache_dir: str | Path | None = None,
        clock: Any = None,
    ) -> None:
        self.api_key = api_key or os.environ.get(VIRUSTOTAL_ENV, "")
        self.base_url = str(
            config.settings.get("enrichment", {}).get(
                "virustotal_url", "https://www.virustotal.com/api/v3/files"
            )
        )
        self.requests_per_minute = int(
            config.settings.get("enrichment", {}).get("requests_per_minute", 4)
        )
        configured_cache = config.settings.get("enrichment", {}).get(
            "cache_dir", ".phishtrace_cache"
        )
        self.cache_dir = Path(cache_dir or configured_cache)
        self.session = session
        self.clock = clock or time.monotonic
        self._last_request = 0.0

    def _cache_path(self, sha256: str) -> Path:
        return self.cache_dir / f"vt_{sha256}.json"

    def _read_cache(self, sha256: str) -> dict[str, Any] | None:
        path = self._cache_path(sha256)
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None

    def _write_cache(self, sha256: str, data: dict[str, Any]) -> None:
        try:
            self.cache_dir.mkdir(parents=True, exist_ok=True)
            self._cache_path(sha256).write_text(json.dumps(data), encoding="utf-8")
        except OSError:
            pass

    def _throttle(self) -> None:
        """Sleep as needed to respect the configured request rate."""
        if self.requests_per_minute <= 0:
            return
        interval = 60.0 / self.requests_per_minute
        elapsed = self.clock() - self._last_request
        if elapsed < interval:
            time.sleep(interval - elapsed)
        self._last_request = self.clock()

    def lookup_hash(self, sha256: str) -> dict[str, Any]:
        """Look up one hash and return a normalised result dictionary."""
        cached = self._read_cache(sha256)
        if cached is not None:
            return cached
        if not self.api_key:
            return {
                "found": False,
                "malicious": False,
                "detail": "no API key",
                "error": "no_api_key",
            }

        self._throttle()
        if self.session is None:
            try:
                import requests
            except Exception:  # pragma: no cover - requests is a declared dependency
                return {
                    "found": False,
                    "malicious": False,
                    "detail": "requests missing",
                    "error": "no_requests",
                }
            self.session = requests

        try:
            response = self.session.get(
                f"{self.base_url}/{sha256}",
                headers={"x-apikey": self.api_key},
                timeout=15,
            )
        except Exception as exc:
            return {
                "found": False,
                "malicious": False,
                "detail": f"network error: {exc}",
                "error": "network",
            }

        status = int(getattr(response, "status_code", 0))
        if status == 404:
            result = {"found": False, "malicious": False, "detail": "unknown hash", "error": ""}
            self._write_cache(sha256, result)
            return result
        if status == 429:
            return {
                "found": False,
                "malicious": False,
                "detail": "rate limited",
                "error": "rate_limited",
            }
        if status != 200:
            return {
                "found": False,
                "malicious": False,
                "detail": f"HTTP {status}",
                "error": "http_error",
            }

        try:
            payload = response.json()
            stats = payload["data"]["attributes"]["last_analysis_stats"]
        except (ValueError, KeyError, TypeError):
            return {
                "found": True,
                "malicious": False,
                "detail": "unexpected response",
                "error": "bad_response",
            }

        malicious = int(stats.get("malicious", 0))
        suspicious = int(stats.get("suspicious", 0))
        total = sum(int(value) for value in stats.values() if isinstance(value, int))
        result = {
            "found": True,
            "malicious": malicious > 0,
            "detail": f"{malicious} malicious / {suspicious} suspicious of {total} engines",
            "stats": stats,
            "error": "",
        }
        self._write_cache(sha256, result)
        return result


def enrich_attachments(
    infos: list[AttachmentInfo],
    config: Config,
    client: VirusTotalClient | None = None,
) -> dict[str, dict[str, Any]]:
    """Look up each attachment's SHA-256 once and return results keyed by hash."""
    client = client or VirusTotalClient(config)
    results: dict[str, dict[str, Any]] = {}
    for info in infos:
        if info.sha256 in results:
            continue
        results[info.sha256] = client.lookup_hash(info.sha256)
    return results
