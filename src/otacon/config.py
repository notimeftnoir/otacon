"""Project configuration loading (``otacon.toml``) and DNS nameserver validation.

Uses Python 3.12's stdlib ``tomllib`` so configuration requires zero external
dependencies. CLI flags always take precedence over file settings.
"""

from __future__ import annotations

import ipaddress
import tomllib
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .core.types import RiskLevel
from .utils.validate import normalize_domain

DEFAULT_CONFIG_FILENAME = "otacon.toml"
_VALID_FAIL_ON = frozenset({level.value for level in RiskLevel if level != RiskLevel.SAFE})
_VALID_WEBHOOK_FORMATS = frozenset({"auto", "json", "slack", "discord", "teams"})


def parse_proxy_url(raw: str | None) -> str | None:
    """Validates an HTTP/HTTPS proxy URL, returning the stripped string or None."""
    if raw is None:
        return None
    cleaned = raw.strip()
    if not cleaned:
        return None
    if any(ch.isspace() or ord(ch) < 0x20 for ch in cleaned):
        raise ValueError("proxy URL must not contain whitespace or control characters")
    try:
        parsed = urlparse(cleaned)
        _ = parsed.port
    except ValueError as exc:
        raise ValueError(f"invalid proxy URL: {cleaned!r}") from exc
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"proxy URL must use http:// or https:// with a host: {cleaned!r}")
    return cleaned


def parse_webhook_url(raw: str | None) -> str | None:
    """Validates an HTTP/HTTPS webhook destination URL."""
    if raw is None:
        return None
    cleaned = raw.strip()
    if not cleaned:
        return None
    if any(ch.isspace() or ord(ch) < 0x20 for ch in cleaned):
        raise ValueError("webhook URL must not contain whitespace or control characters")
    try:
        parsed = urlparse(cleaned)
        _ = parsed.port
    except ValueError as exc:
        raise ValueError(f"invalid webhook URL: {cleaned!r}") from exc
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"webhook URL must use http:// or https:// with a host: {cleaned!r}")
    return cleaned


def parse_nameservers(raw: str | Iterable[str] | None) -> list[str]:
    """Validates and deduplicates IPv4/IPv6 DNS server addresses.

    Accepts either a comma-separated string (from ``--nameserver``) or an
    iterable of strings (from ``otacon.toml``). Raises ``ValueError`` if any
    entry is not a valid IP literal.
    """
    if raw is None:
        return []
    entries = raw.split(",") if isinstance(raw, str) else list(raw)
    out: list[str] = []
    seen: set[str] = set()
    for item in entries:
        cleaned = str(item).strip()
        if not cleaned:
            continue
        try:
            canonical = str(ipaddress.ip_address(cleaned))
        except ValueError as exc:
            raise ValueError(f"invalid DNS nameserver IP: {cleaned!r}") from exc
        if canonical not in seen:
            seen.add(canonical)
            out.append(canonical)
    return out


def _as_str_list(value: Any, field_name: str) -> list[str]:
    """Validates a TOML list of strings."""
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise ValueError(f"{field_name} must be a list of strings")
    return [v.strip() for v in value if v.strip()]


def _as_optional_bool(value: Any, field_name: str) -> bool | None:
    """Validates an optional boolean field."""
    if value is None:
        return None
    if not isinstance(value, bool):
        raise ValueError(f"{field_name} must be a boolean")
    return value


@dataclass(frozen=True, slots=True)
class OtaconConfig:
    """Typed representation of an ``otacon.toml`` project configuration."""

    domains: list[str] = field(default_factory=list)
    exclude: list[str] = field(default_factory=list)
    nameservers: list[str] = field(default_factory=list)
    keywords: list[str] = field(default_factory=list)
    tlds: list[str] = field(default_factory=list)
    concurrency: int | None = None
    check_http: bool | None = None
    check_whois: bool | None = None
    check_dnsbl: bool | None = None
    check_ct: bool | None = None
    check_asn: bool | None = None
    fail_on: str | None = None
    proxy: str | None = None
    webhook: str | None = None
    webhook_format: str = "auto"
    db: str | None = None
    scoring: dict[str, Any] = field(default_factory=dict)


def load_config(path: Path | None = None) -> OtaconConfig:
    """Loads ``otacon.toml`` from *path*, or from CWD if present when *path* is None.

    Raises ``FileNotFoundError`` if an explicit *path* does not exist, and
    ``ValueError`` if the TOML syntax or field types are invalid.
    """
    if path is None:
        candidate = Path(DEFAULT_CONFIG_FILENAME)
        if not candidate.is_file():
            return OtaconConfig()
        target_path = candidate
    else:
        if not path.is_file():
            raise FileNotFoundError(f"config file not found: {path}")
        target_path = path

    try:
        raw_bytes = target_path.read_bytes()
        data = tomllib.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise ValueError(f"invalid TOML in {target_path}: {exc}") from exc

    domains = [
        normalize_domain(d) for d in _as_str_list(data.get("domains"), "domains") if d.strip()
    ]
    exclude = [
        normalize_domain(d) for d in _as_str_list(data.get("exclude"), "exclude") if d.strip()
    ]
    nameservers = parse_nameservers(_as_str_list(data.get("nameservers"), "nameservers"))
    keywords = [k.lower() for k in _as_str_list(data.get("keywords"), "keywords")]
    tlds = [t.lower().lstrip(".") for t in _as_str_list(data.get("tlds"), "tlds")]

    concurrency_raw = data.get("concurrency")
    concurrency: int | None = None
    if concurrency_raw is not None:
        if isinstance(concurrency_raw, bool) or not isinstance(concurrency_raw, int):
            raise ValueError("concurrency must be an integer between 1 and 500")
        if not 1 <= concurrency_raw <= 500:
            raise ValueError("concurrency must be between 1 and 500")
        concurrency = concurrency_raw

    checks = data.get("checks", {})
    if not isinstance(checks, dict):
        raise ValueError("[checks] section must be a table")
    check_http = _as_optional_bool(checks.get("http"), "checks.http")
    check_whois = _as_optional_bool(checks.get("whois"), "checks.whois")
    check_dnsbl = _as_optional_bool(checks.get("dnsbl"), "checks.dnsbl")
    check_ct = _as_optional_bool(checks.get("ct"), "checks.ct")
    check_asn = _as_optional_bool(checks.get("asn"), "checks.asn")

    ci = data.get("ci", {})
    if not isinstance(ci, dict):
        raise ValueError("[ci] section must be a table")
    fail_on_raw = ci.get("fail_on")
    fail_on: str | None = None
    if fail_on_raw is not None:
        if not isinstance(fail_on_raw, str) or fail_on_raw.lower() not in _VALID_FAIL_ON:
            raise ValueError(
                f"ci.fail_on must be one of {sorted(_VALID_FAIL_ON)}, got {fail_on_raw!r}"
            )
        fail_on = fail_on_raw.lower()

    scoring = data.get("scoring", {})
    if not isinstance(scoring, dict):
        raise ValueError("[scoring] section must be a table")

    proxy_raw = data.get("proxy")
    if proxy_raw is not None and not isinstance(proxy_raw, str):
        raise ValueError("proxy must be a URL string")
    proxy = parse_proxy_url(proxy_raw)

    notify = data.get("notify", {})
    if not isinstance(notify, dict):
        raise ValueError("[notify] section must be a table")
    webhook_raw = notify.get("webhook")
    if webhook_raw is not None and not isinstance(webhook_raw, str):
        raise ValueError("notify.webhook must be a URL string")
    webhook = parse_webhook_url(webhook_raw)

    wf_raw = notify.get("format", "auto")
    if not isinstance(wf_raw, str) or wf_raw.lower() not in _VALID_WEBHOOK_FORMATS:
        raise ValueError(
            f"notify.format must be one of {sorted(_VALID_WEBHOOK_FORMATS)}, got {wf_raw!r}"
        )
    webhook_format = wf_raw.lower()

    db_raw = notify.get("db")
    if db_raw is not None and not isinstance(db_raw, str):
        raise ValueError("notify.db must be a path string")
    db = db_raw.strip() if isinstance(db_raw, str) and db_raw.strip() else None

    return OtaconConfig(
        domains=[d for d in domains if d],
        exclude=[d for d in exclude if d],
        nameservers=nameservers,
        keywords=keywords,
        tlds=[t for t in tlds if t],
        concurrency=concurrency,
        check_http=check_http,
        check_whois=check_whois,
        check_dnsbl=check_dnsbl,
        check_ct=check_ct,
        check_asn=check_asn,
        fail_on=fail_on,
        proxy=proxy,
        webhook=webhook,
        webhook_format=webhook_format,
        db=db,
        scoring=dict(scoring),
    )


__all__ = [
    "DEFAULT_CONFIG_FILENAME",
    "OtaconConfig",
    "load_config",
    "parse_nameservers",
    "parse_proxy_url",
    "parse_webhook_url",
]
