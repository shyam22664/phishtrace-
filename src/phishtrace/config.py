"""Configuration loading for PhishTrace.

Scoring rules and runtime settings live in YAML files under ``config/``.
The loader also ships with the same defaults embedded so the package keeps
working when installed without the repository configuration directory.
"""

from __future__ import annotations

import copy
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

RULE_IDS = [
    "AUTH_SPF_FAIL",
    "AUTH_SPF_SOFTFAIL",
    "AUTH_DKIM_FAIL",
    "AUTH_DMARC_FAIL",
    "AUTH_MISSING",
    "ID_REPLYTO_MISMATCH",
    "ID_RETURNPATH_MISMATCH",
    "ID_DISPLAY_NAME_SPOOF",
    "ID_LOOKALIKE_DOMAIN",
    "ID_MSGID_MISMATCH",
    "URL_TEXT_MISMATCH",
    "URL_IP_HOST",
    "URL_USERINFO_TRICK",
    "URL_PUNYCODE",
    "URL_SHORTENER",
    "URL_SUSPICIOUS_TLD",
    "URL_REDIRECT_PARAM",
    "URL_LOOKALIKE_DOMAIN",
    "BODY_URGENCY",
    "BODY_CREDENTIAL_REQUEST",
    "BODY_PASSWORD_FOR_ATTACHMENT",
    "ATT_DOUBLE_EXT",
    "ATT_TYPE_MISMATCH",
    "ATT_RISKY_TYPE",
    "ATT_ENCRYPTED_ARCHIVE",
    "ATT_PDF_ACTIVE",
    "ATT_PDF_URI",
    "ATT_MACRO_AUTOEXEC",
    "ATT_MACRO_PRESENT",
    "ATT_HTML_CRED_FORM",
    "ATT_HTML_OBFUSCATED_JS",
    "ENRICH_KNOWN_MALICIOUS",
    "URL_DOMAIN_DIFFERS_SENDER",
    "MIT_DMARC_ALIGNED_PASS",
    "MIT_LIST_UNSUBSCRIBE",
    "MIT_ALL_LINKS_SENDER_DOMAIN",
    "PARSE_NESTING_DEPTH",
    "ATT_ARCHIVE_RISKY_CONTENT",
    "ATT_ARCHIVE_UNINSPECTABLE",
    "ATT_ARCHIVE_BOMB",
    "ATT_FILENAME_SPOOF",
    "ATTACHMENT_TEXT_CREDENTIAL",
    "ATTACHMENT_EMBEDDED_FILE",
    "ATTACHMENT_OBFUSCATED",
    "ATTACHMENT_PARSE_ANOMALY",
    "ATT_SVG_ACTIVE",
    "ATT_SVG_SCRIPT",
    "ATT_SVG_EVENT_HANDLER",
]

_DEFAULT_POINTS = {
    "AUTH_SPF_FAIL": 2,
    "AUTH_SPF_SOFTFAIL": 1,
    "AUTH_DKIM_FAIL": 2,
    "AUTH_DMARC_FAIL": 2,
    "AUTH_MISSING": 1,
    "ID_REPLYTO_MISMATCH": 2,
    "ID_RETURNPATH_MISMATCH": 1,
    "ID_DISPLAY_NAME_SPOOF": 2,
    "ID_LOOKALIKE_DOMAIN": 3,
    "ID_MSGID_MISMATCH": 1,
    "URL_TEXT_MISMATCH": 3,
    "URL_IP_HOST": 3,
    "URL_USERINFO_TRICK": 3,
    "URL_PUNYCODE": 2,
    "URL_SHORTENER": 1,
    "URL_SUSPICIOUS_TLD": 1,
    "URL_REDIRECT_PARAM": 1,
    "URL_LOOKALIKE_DOMAIN": 3,
    "BODY_URGENCY": 1,
    "BODY_CREDENTIAL_REQUEST": 1,
    "BODY_PASSWORD_FOR_ATTACHMENT": 2,
    "ATT_DOUBLE_EXT": 3,
    "ATT_TYPE_MISMATCH": 3,
    "ATT_RISKY_TYPE": 2,
    "ATT_ENCRYPTED_ARCHIVE": 2,
    "ATT_PDF_ACTIVE": 3,
    "ATT_PDF_URI": 1,
    "ATT_MACRO_AUTOEXEC": 3,
    "ATT_MACRO_PRESENT": 2,
    "ATT_HTML_CRED_FORM": 3,
    "ATT_HTML_OBFUSCATED_JS": 2,
    "ENRICH_KNOWN_MALICIOUS": 5,
    "URL_DOMAIN_DIFFERS_SENDER": 0,
    "MIT_DMARC_ALIGNED_PASS": -1,
    "MIT_LIST_UNSUBSCRIBE": -1,
    "MIT_ALL_LINKS_SENDER_DOMAIN": -1,
    "PARSE_NESTING_DEPTH": 1,
    "ATT_ARCHIVE_RISKY_CONTENT": 3,
    "ATT_ARCHIVE_UNINSPECTABLE": 2,
    "ATT_ARCHIVE_BOMB": 2,
    "ATT_FILENAME_SPOOF": 3,
    "ATTACHMENT_TEXT_CREDENTIAL": 3,
    "ATTACHMENT_EMBEDDED_FILE": 2,
    "ATTACHMENT_OBFUSCATED": 2,
    "ATTACHMENT_PARSE_ANOMALY": 1,
    "ATT_SVG_ACTIVE": 3,
    "ATT_SVG_SCRIPT": 2,
    "ATT_SVG_EVENT_HANDLER": 2,
}

_SEVERITY = {
    "AUTH_SPF_FAIL": "high",
    "AUTH_SPF_SOFTFAIL": "medium",
    "AUTH_DKIM_FAIL": "medium",
    "AUTH_DMARC_FAIL": "high",
    "AUTH_MISSING": "low",
    "ID_REPLYTO_MISMATCH": "high",
    "ID_RETURNPATH_MISMATCH": "low",
    "ID_DISPLAY_NAME_SPOOF": "high",
    "ID_LOOKALIKE_DOMAIN": "high",
    "ID_MSGID_MISMATCH": "low",
    "URL_TEXT_MISMATCH": "high",
    "URL_IP_HOST": "high",
    "URL_USERINFO_TRICK": "high",
    "URL_PUNYCODE": "high",
    "URL_SHORTENER": "low",
    "URL_SUSPICIOUS_TLD": "low",
    "URL_REDIRECT_PARAM": "low",
    "URL_LOOKALIKE_DOMAIN": "high",
    "BODY_URGENCY": "low",
    "BODY_CREDENTIAL_REQUEST": "medium",
    "BODY_PASSWORD_FOR_ATTACHMENT": "high",
    "ATT_DOUBLE_EXT": "high",
    "ATT_TYPE_MISMATCH": "high",
    "ATT_RISKY_TYPE": "high",
    "ATT_ENCRYPTED_ARCHIVE": "medium",
    "ATT_PDF_ACTIVE": "high",
    "ATT_PDF_URI": "low",
    "ATT_MACRO_AUTOEXEC": "high",
    "ATT_MACRO_PRESENT": "medium",
    "ATT_HTML_CRED_FORM": "high",
    "ATT_HTML_OBFUSCATED_JS": "medium",
    "ENRICH_KNOWN_MALICIOUS": "high",
    "PARSE_NESTING_DEPTH": "low",
    "ATT_ARCHIVE_RISKY_CONTENT": "high",
    "ATT_ARCHIVE_UNINSPECTABLE": "medium",
    "ATT_ARCHIVE_BOMB": "medium",
    "ATT_FILENAME_SPOOF": "high",
    "ATTACHMENT_TEXT_CREDENTIAL": "high",
    "ATTACHMENT_EMBEDDED_FILE": "medium",
    "ATTACHMENT_OBFUSCATED": "medium",
    "ATTACHMENT_PARSE_ANOMALY": "low",
    "ATT_SVG_ACTIVE": "high",
    "ATT_SVG_SCRIPT": "medium",
    "ATT_SVG_EVENT_HANDLER": "medium",
}

DEFAULT_RULES: dict[str, dict[str, Any]] = {
    rule_id: {
        "points": points,
        "severity": _SEVERITY.get(rule_id, "info"),
        "mitre": [],
        "description": "",
    }
    for rule_id, points in _DEFAULT_POINTS.items()
}

DEFAULT_BRANDS = [
    {
        "name": "examplebank",
        "domains": ["examplebank.com", "examplebank.example", "examplebank.test"],
    }
]

DEFAULT_SHORTENERS = [
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "buff.ly",
    "is.gd",
    "cutt.ly",
    "rebrand.ly",
    "shorturl.at",
]

DEFAULT_SUSPICIOUS_TLDS = [
    "zip",
    "mov",
    "top",
    "xyz",
    "tk",
    "ml",
    "ga",
    "cf",
    "gq",
    "work",
    "click",
    "country",
    "stream",
    "download",
    "xin",
    "icu",
    "buzz",
    "cam",
    "rest",
    "fit",
    "monster",
    "quest",
]

DEFAULT_RISKY_EXTENSIONS = [
    ".exe",
    ".scr",
    ".com",
    ".pif",
    ".js",
    ".jse",
    ".vbs",
    ".vbe",
    ".wsf",
    ".hta",
    ".bat",
    ".cmd",
    ".ps1",
    ".lnk",
    ".iso",
    ".img",
    ".jar",
    ".msi",
    ".html",
    ".htm",
    ".one",
    ".docm",
    ".xlsm",
    ".pptm",
]

DEFAULT_DOCUMENT_EXTENSIONS = [
    ".pdf",
    ".doc",
    ".docx",
    ".xls",
    ".xlsx",
    ".ppt",
    ".pptx",
    ".txt",
    ".rtf",
    ".csv",
    ".jpg",
    ".jpeg",
    ".png",
    ".gif",
    ".html",
    ".htm",
    ".zip",
]

DEFAULT_URGENCY = [
    "within 24 hours",
    "within 48 hours",
    "immediately",
    "urgent",
    "final warning",
    "account will be suspended",
    "account will be closed",
    "verify now",
    "action required",
    "suspended within",
    "expire",
]

DEFAULT_CREDENTIAL = [
    "verify your account",
    "verify your identity",
    "confirm your password",
    "enter your password",
    "update your credentials",
    "sign in to continue",
    "login to your account",
    "log in to your account",
    "re-enter your password",
    "reset your password",
]

DEFAULT_PASSWORD_WORDS = ["password", "passcode", "pwd", "passphrase"]

DEFAULT_VERDICT_FLOOR = [
    "ATT_PDF_ACTIVE",
    "ATT_MACRO_AUTOEXEC",
    "ATT_MACRO_PRESENT",
    "ATT_DOUBLE_EXT",
    "ATT_TYPE_MISMATCH",
    "ATT_HTML_CRED_FORM",
    "ATT_ARCHIVE_RISKY_CONTENT",
    "ATT_ARCHIVE_UNINSPECTABLE",
    "ATT_ARCHIVE_BOMB",
    "ATT_ENCRYPTED_ARCHIVE",
    "URL_USERINFO_TRICK",
    "ATT_FILENAME_SPOOF",
    "ATTACHMENT_TEXT_CREDENTIAL",
    "ATTACHMENT_PARSE_ANOMALY",
    "URL_IP_HOST",
    "URL_LOOKALIKE_DOMAIN",
]

DEFAULT_SCORING: dict[str, Any] = {
    "thresholds": {"legitimate_max": 2, "suspicious_max": 5},
    "score_display_cap": 10,
    "mitigation_cap": -2,
    "verdict_floor": DEFAULT_VERDICT_FLOOR,
    "rules": DEFAULT_RULES,
    "brands": DEFAULT_BRANDS,
    "shorteners": DEFAULT_SHORTENERS,
    "suspicious_tlds": DEFAULT_SUSPICIOUS_TLDS,
    "risky_extensions": DEFAULT_RISKY_EXTENSIONS,
    "document_extensions": DEFAULT_DOCUMENT_EXTENSIONS,
    "urgency_keywords": DEFAULT_URGENCY,
    "credential_keywords": DEFAULT_CREDENTIAL,
    "password_keywords": DEFAULT_PASSWORD_WORDS,
}

DEFAULT_SETTINGS: dict[str, Any] = {
    "splunk": {
        "index": "sysmon",
        "sourcetype": "XmlWinEventLog:Microsoft-Windows-Sysmon/Operational",
    },
    "limits": {
        "email_max_bytes": 26_214_400,
        "attachment_inspect_max_bytes": 20_971_520,
        "max_mime_depth": 5,
        "max_urls": 500,
        "max_archive_entries": 1000,
        "max_archive_uncompressed_bytes": 536_870_912,
        "max_archive_ratio": 1000,
    },
    "enrichment": {
        "requests_per_minute": 4,
        "cache_dir": ".phishtrace_cache",
        "virustotal_url": "https://www.virustotal.com/api/v3/files",
    },
    "report": {"default_output_dir": "reports"},
}


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    """Recursively merge ``override`` on top of ``base`` and return a new dict."""
    merged = copy.deepcopy(base)
    for key, value in (override or {}).items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = _deep_merge(merged[key], value)
        else:
            merged[key] = value
    return merged


def _read_yaml(path: Path) -> dict[str, Any]:
    """Read a YAML mapping from ``path``; return an empty dict on failure."""
    try:
        with path.open("r", encoding="utf-8") as handle:
            data = yaml.safe_load(handle) or {}
        return data if isinstance(data, dict) else {}
    except (OSError, yaml.YAMLError):
        return {}


def _repo_config_dir() -> Path:
    """Return the repository ``config/`` directory when running from source."""
    return Path(__file__).resolve().parents[2] / "config"


def _candidate_dirs(explicit: str | os.PathLike[str] | None) -> list[Path]:
    """Build the ordered list of directories (or files) to search for config."""
    candidates: list[Path] = []
    if explicit:
        candidates.append(Path(explicit))
    env = os.environ.get("PHISHTRACE_CONFIG")
    if env:
        candidates.append(Path(env))
    candidates.append(_repo_config_dir())
    candidates.append(Path.cwd() / "config")
    return candidates


@dataclass
class Config:
    """Loaded scoring rules, detection lists and runtime settings."""

    scoring: dict[str, Any] = field(default_factory=lambda: copy.deepcopy(DEFAULT_SCORING))
    settings: dict[str, Any] = field(default_factory=lambda: copy.deepcopy(DEFAULT_SETTINGS))
    source: Path | None = None

    @property
    def rules(self) -> dict[str, dict[str, Any]]:
        """Return the mapping of rule id to rule metadata."""
        return self.scoring.get("rules", {})

    @property
    def thresholds(self) -> dict[str, int]:
        """Return verdict thresholds."""
        return self.scoring.get("thresholds", {"legitimate_max": 2, "suspicious_max": 5})

    @property
    def brands(self) -> list[dict[str, Any]]:
        """Return configured protected brands from both scoring and settings."""
        scoring_brands = self.scoring.get("brands", [])
        settings_brands = self.settings.get("brands", [])
        # Merge: settings brands have more complete info (owned_domains), scoring brands may have more
        # Create a map by name to merge
        brand_map: dict[str, dict[str, Any]] = {}
        for brand in scoring_brands:
            name = str(brand.get("name", "")).lower()
            if name:
                brand_map[name] = brand
        for brand in settings_brands:
            name = str(brand.get("name", "")).lower()
            if name:
                if name in brand_map:
                    # Merge: settings owned_domains take precedence, but keep scoring domains
                    merged = brand_map[name].copy()
                    merged.update(brand)
                    # Combine domains and owned_domains
                    merged_domains = list(dict.fromkeys(
                        list(merged.get("domains", [])) + list(brand.get("domains", []))
                    ))
                    merged_owned = list(dict.fromkeys(
                        list(merged.get("owned_domains", [])) + list(brand.get("owned_domains", []))
                    ))
                    merged["domains"] = merged_domains
                    merged["owned_domains"] = merged_owned
                    brand_map[name] = merged
                else:
                    brand_map[name] = brand
        return list(brand_map.values())

    @property
    def shorteners(self) -> set[str]:
        """Return the set of known URL shortener hosts."""
        return {s.lower() for s in self.scoring.get("shorteners", [])}

    @property
    def suspicious_tlds(self) -> set[str]:
        """Return the set of suspicious top-level domains."""
        return {t.lower().lstrip(".") for t in self.scoring.get("suspicious_tlds", [])}

    @property
    def risky_extensions(self) -> set[str]:
        """Return the set of risky attachment extensions."""
        return {e.lower() for e in self.scoring.get("risky_extensions", [])}

    @property
    def document_extensions(self) -> set[str]:
        """Return the set of document-looking extensions."""
        return {e.lower() for e in self.scoring.get("document_extensions", [])}

    @property
    def urgency_keywords(self) -> list[str]:
        """Return urgency keywords."""
        return list(self.scoring.get("urgency_keywords", []))

    @property
    def credential_keywords(self) -> list[str]:
        """Return credential-request keywords."""
        return list(self.scoring.get("credential_keywords", []))

    @property
    def password_keywords(self) -> list[str]:
        """Return password keywords used for encrypted attachments."""
        return list(self.scoring.get("password_keywords", []))

    @property
    def verdict_floor(self) -> list[str]:
        """Return the list of rule IDs that force verdict >= suspicious."""
        return list(self.scoring.get("verdict_floor", DEFAULT_VERDICT_FLOOR))

    def rule(self, rule_id: str) -> dict[str, Any]:
        """Return metadata for ``rule_id`` merged with defaults."""
        return self.rules.get(rule_id, DEFAULT_RULES.get(rule_id, {}))

    def points(self, rule_id: str) -> int:
        """Return the configured point value for ``rule_id``."""
        return int(self.rule(rule_id).get("points", 0))

    def limit(self, name: str, default: int = 0) -> int:
        """Return a limit from ``settings.yaml`` with a fallback."""
        return int(self.settings.get("limits", {}).get(name, default))

    def splunk(self, name: str, default: str = "") -> str:
        """Return a Splunk setting from ``settings.yaml``."""
        return str(self.settings.get("splunk", {}).get(name, default))


def load_config(path: str | os.PathLike[str] | None = None) -> Config:
    """Load scoring and settings YAML, falling back to embedded defaults."""
    scoring = copy.deepcopy(DEFAULT_SCORING)
    settings = copy.deepcopy(DEFAULT_SETTINGS)
    used_source: Path | None = None

    for candidate in _candidate_dirs(path):
        if candidate.is_file():
            override = _read_yaml(candidate)
            if override:
                scoring = _deep_merge(scoring, override)
                used_source = candidate
                break
        elif candidate.is_dir():
            scoring_file = candidate / "scoring_rules.yaml"
            settings_file = candidate / "settings.yaml"
            if scoring_file.exists() or settings_file.exists():
                scoring = _deep_merge(scoring, _read_yaml(scoring_file))
                settings = _deep_merge(settings, _read_yaml(settings_file))
                used_source = candidate
                break

    rules = copy.deepcopy(DEFAULT_RULES)
    rules.update(scoring.get("rules") or {})
    for rule_id, rule in rules.items():
        rule.setdefault("points", _DEFAULT_POINTS.get(rule_id, 0))
        rule.setdefault("severity", "info")
        rule.setdefault("mitre", [])
        rule.setdefault("description", "")
    scoring["rules"] = rules
    return Config(scoring=scoring, settings=settings, source=used_source)
