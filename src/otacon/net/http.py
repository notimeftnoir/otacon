"""HTTP and HTTPS racing probe client with capped streaming to prevent decompression bombs."""

from __future__ import annotations

import asyncio
import contextlib
from typing import Any
from urllib.parse import urlparse

import httpx

from .content import (
    _MAX_BODY_BYTES,
    _strip_unsafe_chars,
    analyze_html,
    shodan_favicon_hash,
)

_REDIRECT_MAX = 200
_BODY_CHUNK_SIZE = 8192
# Major only: a scan should not need a release to keep its UA honest, and
# three separate literals had drifted from the release they shipped in.
USER_AGENT = "Otacon/4 (+domain-monitoring)"
DEFAULT_HTTP_TIMEOUT = 4.0
HTTP_DEADLINE = 15.0
HTTPS_GRACE = 2.0
_PROBE_ERRORS = (httpx.HTTPError, UnicodeError, OSError, TimeoutError)


class HTTPProbeResult(tuple[Any, ...]):
    """Probe result tuple (status, server, redirect, title) with extra fingerprint attributes."""

    status: int | None
    server: str | None
    redirect: str | None
    title: str | None
    has_login_form: bool
    favicon_hash: int | None

    def __new__(
        cls,
        status: int | None,
        server: str | None,
        redirect: str | None,
        title: str | None,
        has_login_form: bool = False,
        favicon_hash: int | None = None,
    ) -> HTTPProbeResult:
        obj = super().__new__(cls, (status, server, redirect, title))
        obj.status = status
        obj.server = server
        obj.redirect = redirect
        obj.title = title
        obj.has_login_form = has_login_form
        obj.favicon_hash = favicon_hash
        return obj


_EMPTY_PROBE = HTTPProbeResult(None, None, None, None, False, None)


async def read_capped_bytes(
    resp: httpx.Response,
    limit: int = _MAX_BODY_BYTES,
    *,
    raw: bool = False,
) -> bytes:
    """Streams and bounds response bytes to *limit*, preventing decompression bombs.

    When *raw* is True, streams raw wire bytes via ``aiter_raw`` without
    decompression (paired with ``Accept-Encoding: identity`` for untrusted hosts).
    """
    body = bytearray()
    iterator = resp.aiter_raw(chunk_size=_BODY_CHUNK_SIZE) if raw else resp.aiter_bytes()
    async for chunk in iterator:
        remaining = limit - len(body)
        body.extend(chunk[:remaining])
        if len(body) >= limit:
            break
    return bytes(body)


async def read_capped_body(resp: httpx.Response) -> str:
    """Reads bounded identity-encoded text, ignoring compressed bodies to avoid bombs."""
    content_encoding = resp.headers.get("content-encoding", "identity").strip().lower()
    if content_encoding not in ("", "identity"):
        return ""
    return (await read_capped_bytes(resp, _MAX_BODY_BYTES, raw=True)).decode("utf-8", "replace")


def _safe_favicon_url(scheme: str, domain: str, fav_url: str) -> str:
    """Restricts favicon fetches to http(s), the probed host, and standard web ports."""
    fallback = f"{scheme}://{domain}/favicon.ico"
    try:
        parsed = urlparse(fav_url)
        port = parsed.port
    except ValueError:
        return fallback
    if parsed.scheme not in ("http", "https"):
        return fallback
    host = parsed.hostname.lower().rstrip(".") if parsed.hostname else ""
    if host != domain.lower().rstrip("."):
        return fallback
    if port not in (None, 80, 443):
        return fallback
    return fav_url


async def probe_http(
    domain: str,
    http_client: httpx.AsyncClient,
    deadline: float = HTTP_DEADLINE,
    grace: float = HTTPS_GRACE,
) -> HTTPProbeResult:
    """Probes HTTP and HTTPS in parallel with racing grace period and body capping."""

    async def _fetch_favicon(scheme: str, fav_url: str) -> int | None:
        with contextlib.suppress(Exception):
            safe_url = _safe_favicon_url(scheme, domain, fav_url)
            async with http_client.stream(
                "GET", safe_url, timeout=2.5, headers={"Accept-Encoding": "identity"}
            ) as fav_resp:
                content_encoding = fav_resp.headers.get("content-encoding", "identity")
                if 200 <= fav_resp.status_code < 300 and content_encoding.strip().lower() in (
                    "",
                    "identity",
                ):
                    data = await read_capped_bytes(fav_resp, _MAX_BODY_BYTES, raw=True)
                    if data:
                        return shodan_favicon_hash(data)
        return None

    async def _get(scheme: str) -> HTTPProbeResult:
        async with http_client.stream(
            "GET",
            f"{scheme}://{domain}",
            headers={"Accept-Encoding": "identity"},
        ) as resp:
            location = resp.headers.get("location")
            if location is not None:
                location = _strip_unsafe_chars(location)[:_REDIRECT_MAX]
            server = resp.headers.get("server")
            if server is not None:
                server = _strip_unsafe_chars(server)
            title: str | None = None
            has_login = False
            fav_hash: int | None = None
            if 200 <= resp.status_code < 300:
                body = await read_capped_body(resp)
                title, has_login, fav_url = analyze_html(f"{scheme}://{domain}", body)
                fav_hash = await _fetch_favicon(scheme, fav_url)
            return HTTPProbeResult(resp.status_code, server, location, title, has_login, fav_hash)

    async def _timed_get(scheme: str) -> HTTPProbeResult:
        async with asyncio.timeout(deadline):
            return await _get(scheme)

    async def _settle_fallback(task: asyncio.Task[HTTPProbeResult]) -> HTTPProbeResult:
        if not task.done():
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await task
        exc = task.exception()
        if exc is None:
            return task.result()
        if not isinstance(exc, _PROBE_ERRORS):
            raise exc
        return _EMPTY_PROBE

    https_task = asyncio.create_task(_timed_get("https"))
    http_task = asyncio.create_task(_timed_get("http"))

    try:
        done, _ = await asyncio.wait([https_task, http_task], return_when=asyncio.FIRST_COMPLETED)
        if https_task in done:
            https_exc = https_task.exception()
            if https_exc is None:
                http_task.cancel()
                with contextlib.suppress(asyncio.CancelledError, Exception):
                    await http_task
                return https_task.result()
            if not isinstance(https_exc, _PROBE_ERRORS):
                http_task.cancel()
                raise https_exc
            return await _settle_fallback(http_task)

        http_exc = http_task.exception()
        if http_exc is None:
            try:
                async with asyncio.timeout(grace):
                    return await https_task
            except _PROBE_ERRORS:
                return http_task.result()
        if not isinstance(http_exc, _PROBE_ERRORS):
            https_task.cancel()
            raise http_exc
        return await _settle_fallback(https_task)
    finally:
        for task in (https_task, http_task):
            if not task.done():
                task.cancel()
        await asyncio.gather(https_task, http_task, return_exceptions=True)


__all__ = [
    "DEFAULT_HTTP_TIMEOUT",
    "HTTPS_GRACE",
    "HTTP_DEADLINE",
    "USER_AGENT",
    "_REDIRECT_MAX",
    "HTTPProbeResult",
    "probe_http",
    "read_capped_body",
    "read_capped_bytes",
]
