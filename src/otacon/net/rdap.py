"""RDAP (Registration Data Access Protocol) client over HTTPS (RFC 7480-7484)."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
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


async def _fetch_rdap_json(
    client: httpx.AsyncClient,
    start_url: str,
    headers: dict[str, str],
) -> Any | None:
    """Follows bounded HTTPS-only RDAP redirects and caps the JSON response body."""
    url = start_url
    for _ in range(_MAX_RDAP_REDIRECTS + 1):
        if not _is_safe_rdap_url(url):
            _log.debug("Refusing unsafe RDAP URL: %s", url)
            return None
        async with client.stream("GET", url, headers=headers, follow_redirects=False) as resp:
            if resp.status_code in _REDIRECT_STATUSES:
                location = resp.headers.get("location")
                if not location:
                    return None
                url = urljoin(url, location)
                continue
            if resp.status_code != 200:
                return None
            raw = await read_capped_bytes(resp, _MAX_RDAP_BYTES + 1)
            if len(raw) > _MAX_RDAP_BYTES:
                _log.debug("RDAP response exceeded %d-byte cap for %s", _MAX_RDAP_BYTES, url)
                return None
            return json.loads(raw.decode("utf-8", "replace"))
    return None


async def fetch_rdap(
    domain: str, client: httpx.AsyncClient | None = None, timeout: float = DEFAULT_RDAP_TIMEOUT
) -> datetime | None:
    """Queries RDAP over HTTPS for domain registration date.

    Follows up to 5 validated HTTPS-only redirects so rdap.org bootstrap lookups
    reach the authoritative registry without enabling arbitrary SSRF redirects.
    """
    encoded_domain = quote(domain.strip(), safe=".-")
    if not encoded_domain:
        return None
    url = f"https://rdap.org/domain/{encoded_domain}"
    headers = {"Accept": "application/rdap+json, application/json", "User-Agent": USER_AGENT}
    try:
        if client is not None:
            async with asyncio.timeout(timeout):
                data = await _fetch_rdap_json(client, url, headers)
        else:
            async with httpx.AsyncClient(follow_redirects=False) as c:
                async with asyncio.timeout(timeout):
                    data = await _fetch_rdap_json(c, url, headers)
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


__all__ = ["DEFAULT_RDAP_TIMEOUT", "_is_safe_rdap_url", "fetch_rdap"]
