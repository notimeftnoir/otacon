"""RDAP (Registration Data Access Protocol) client over HTTPS (RFC 7480-7484)."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import math
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote, urljoin, urlparse

import httpx

from ..utils.validate import first_safe_ip
from .http import USER_AGENT, read_capped_bytes

_log = logging.getLogger("otacon.net.rdap")
DEFAULT_RDAP_TIMEOUT = 5.0
_MAX_RDAP_BYTES = 512 * 1024
_MAX_RDAP_REDIRECTS = 5
_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_MAX_RETRY_AFTER = 1.0


def _is_safe_rdap_url(url: str) -> bool:
    """Allows only HTTPS RDAP endpoints on standard port 443 and non-internal hosts."""
    try:
        parsed = urlparse(url)
        port = parsed.port
    except ValueError:
        return False
    if parsed.scheme != "https" or port not in (None, 443):
        return False
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host or host == "localhost" or host.endswith(".localhost"):
        return False
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return True
    return first_safe_ip([host]) is not None


def _extract_rdap_base(redirect_url: str, encoded_domain: str) -> str | None:
    """Extracts the registry RDAP base URL from a redirect ending in /domain/<name>."""
    suffix = f"/domain/{encoded_domain}"
    parsed = urlparse(redirect_url)
    if not parsed.path.lower().endswith(suffix.lower()):
        return None
    base_path = parsed.path[: -len(suffix)].rstrip("/")
    return f"{parsed.scheme}://{parsed.netloc}{base_path}"


async def _fetch_rdap_json(
    client: httpx.AsyncClient,
    start_url: str,
    headers: dict[str, str],
    *,
    encoded_domain: str = "",
    tld: str = "",
    tld_cache: dict[str, str] | None = None,
) -> tuple[Any | None, int | None]:
    """Follows bounded HTTPS-only RDAP redirects and caps the JSON response body."""
    url = start_url
    retried_429 = False
    redirects = 0
    while True:
        if not _is_safe_rdap_url(url):
            _log.debug("Refusing unsafe RDAP URL: %s", url)
            return None, None
        async with client.stream("GET", url, headers=headers, follow_redirects=False) as resp:
            if resp.status_code in _REDIRECT_STATUSES:
                if redirects >= _MAX_RDAP_REDIRECTS:
                    return None, None
                location = resp.headers.get("location")
                if not location:
                    return None, resp.status_code
                next_url = urljoin(url, location)
                if tld_cache is not None and tld and encoded_domain and _is_safe_rdap_url(next_url):
                    base = _extract_rdap_base(next_url, encoded_domain)
                    if base is not None:
                        tld_cache[tld] = base
                url = next_url
                redirects += 1
                continue
            if resp.status_code == 429 and not retried_429:
                retried_429 = True
                raw_after = resp.headers.get("retry-after", "")
                try:
                    parsed_after = float(raw_after)
                    delay = (
                        min(max(parsed_after, 0.1), _MAX_RETRY_AFTER)
                        if math.isfinite(parsed_after)
                        else 0.25
                    )
                except ValueError:
                    delay = 0.25
                await asyncio.sleep(delay)
                continue
            if resp.status_code != 200:
                return None, resp.status_code
            raw = await read_capped_bytes(resp, _MAX_RDAP_BYTES + 1)
            if len(raw) > _MAX_RDAP_BYTES:
                _log.debug("RDAP response exceeded %d-byte cap for %s", _MAX_RDAP_BYTES, url)
                return None, resp.status_code
            return json.loads(raw.decode("utf-8", "replace")), 200


async def fetch_rdap(
    domain: str,
    client: httpx.AsyncClient | None = None,
    timeout: float = DEFAULT_RDAP_TIMEOUT,
    tld_cache: dict[str, str] | None = None,
) -> datetime | None:
    """Queries RDAP over HTTPS for domain registration date.

    Follows up to 5 validated HTTPS-only redirects so rdap.org bootstrap lookups
    reach the authoritative registry without enabling arbitrary SSRF redirects.
    When *tld_cache* is provided, discovered TLD registry base URLs are reused
    to skip the extra rdap.org bootstrap round-trip on subsequent lookups.
    """
    encoded_domain = quote(domain.strip(), safe=".-")
    if not encoded_domain:
        return None
    tld = encoded_domain.rsplit(".", 1)[-1].lower() if "." in encoded_domain else ""
    bootstrap_url = f"https://rdap.org/domain/{encoded_domain}"
    cached_base = tld_cache.get(tld) if (tld_cache is not None and tld) else None
    start_url = f"{cached_base}/domain/{encoded_domain}" if cached_base else bootstrap_url
    headers = {"Accept": "application/rdap+json, application/json", "User-Agent": USER_AGENT}

    async def _run(http: httpx.AsyncClient) -> Any | None:
        if cached_base is not None:
            try:
                data, status = await _fetch_rdap_json(
                    http,
                    start_url,
                    headers,
                    encoded_domain=encoded_domain,
                    tld=tld,
                    tld_cache=tld_cache,
                )
                if data is not None or (status is not None and status < 500 and status != 429):
                    return data
            except Exception as exc:
                _log.debug("Cached RDAP lookup failed for %s, falling back: %r", domain, exc)
            if tld_cache is not None and tld:
                tld_cache.pop(tld, None)
        data, _status = await _fetch_rdap_json(
            http,
            bootstrap_url,
            headers,
            encoded_domain=encoded_domain,
            tld=tld,
            tld_cache=tld_cache,
        )
        return data

    try:
        if client is not None:
            async with asyncio.timeout(timeout):
                data = await _run(client)
        else:
            async with httpx.AsyncClient(follow_redirects=False, timeout=timeout) as c:
                async with asyncio.timeout(timeout):
                    data = await _run(c)
        if not isinstance(data, dict):
            return None
        events = data.get("events")
        if not isinstance(events, list):
            return None
        candidates: list[datetime] = []
        for ev in events:
            if isinstance(ev, dict) and ev.get("eventAction") in ("registration", "created"):
                raw_date = ev.get("eventDate")
                if isinstance(raw_date, str):
                    try:
                        clean_str = raw_date.replace("Z", "+00:00")
                        dt = datetime.fromisoformat(clean_str)
                        if dt.tzinfo is None:
                            dt = dt.replace(tzinfo=UTC)
                        candidates.append(dt)
                    except ValueError:
                        pass
        return min(candidates) if candidates else None
    except Exception as exc:
        _log.debug("RDAP lookup failed for %s: %r", domain, exc)
        return None


__all__ = ["DEFAULT_RDAP_TIMEOUT", "_extract_rdap_base", "_is_safe_rdap_url", "fetch_rdap"]
