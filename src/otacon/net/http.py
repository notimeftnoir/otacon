"""HTTP and HTTPS racing probe client with capped streaming and safe redirect following."""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import Awaitable, Callable
from typing import Any
from urllib.parse import urljoin, urlparse

import httpx

from ..permutations.idn import to_ace
from ..utils.validate import is_valid_domain
from .content import (
    _MAX_BODY_BYTES,
    _strip_unsafe_chars,
    analyze_page,
    shodan_favicon_hash,
)

_REDIRECT_MAX = 200
_REDIRECT_PARSE_MAX = 2048
_MAX_HTTP_REDIRECTS = 3
_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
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
    redirect_chain: list[str]
    html_simhash: int | None
    hotlinks_target: bool

    def __new__(
        cls,
        status: int | None,
        server: str | None,
        redirect: str | None,
        title: str | None,
        has_login_form: bool = False,
        favicon_hash: int | None = None,
        redirect_chain: list[str] | None = None,
        html_simhash: int | None = None,
        hotlinks_target: bool = False,
    ) -> HTTPProbeResult:
        obj = super().__new__(cls, (status, server, redirect, title))
        obj.status = status
        obj.server = server
        obj.redirect = redirect
        obj.title = title
        obj.has_login_form = has_login_form
        obj.favicon_hash = favicon_hash
        obj.redirect_chain = list(redirect_chain) if redirect_chain else []
        obj.html_simhash = html_simhash
        obj.hotlinks_target = hotlinks_target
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


def _parse_redirect_hop(current_url: str, location: str) -> tuple[str, str, str, bool] | None:
    """Validates a redirect target, returning (next_url, scheme, host_ace, is_root) or None."""
    try:
        next_url = urljoin(current_url, location)
        parsed = urlparse(next_url)
        port = parsed.port
    except ValueError:
        return None
    if parsed.scheme not in ("http", "https") or port not in (None, 80, 443):
        return None
    raw_host = (parsed.hostname or "").lower().rstrip(".")
    host_ace = to_ace(raw_host) or raw_host
    if not is_valid_domain(host_ace):
        return None
    is_root = (parsed.path or "/") == "/" and not parsed.query
    return next_url, parsed.scheme, host_ace, is_root


def _is_target_host(host: str, target_ace: str) -> bool:
    """Returns True if *host* equals *target_ace* or is a subdomain of it."""
    return bool(target_ace and (host == target_ace or host.endswith("." + target_ace)))


async def probe_http(
    domain: str,
    http_client: httpx.AsyncClient,
    deadline: float = HTTP_DEADLINE,
    grace: float = HTTPS_GRACE,
    *,
    max_redirects: int = _MAX_HTTP_REDIRECTS,
    target_domain: str = "",
    pin_host: Callable[[str], Awaitable[bool]] | None = None,
) -> HTTPProbeResult:
    """Probes HTTP and HTTPS in parallel with racing grace, bounded redirects, and body capping."""
    target_clean = target_domain.strip().lower().rstrip(".")
    target_ace = (to_ace(target_clean) or target_clean) if target_clean else ""
    initial_host = domain.lower().rstrip(".")

    async def _fetch_favicon(scheme: str, host: str, fav_url: str) -> int | None:
        with contextlib.suppress(Exception):
            safe_url = _safe_favicon_url(scheme, host, fav_url)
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
        current_url = f"{scheme}://{domain}"
        current_host = initial_host
        current_scheme = scheme
        last_redirect: str | None = None
        chain: list[str] = []
        visited: set[str] = {current_url}

        for hop in range(max_redirects + 1):
            async with http_client.stream(
                "GET",
                current_url,
                headers={"Accept-Encoding": "identity"},
            ) as resp:
                status = resp.status_code
                server = resp.headers.get("server")
                if server is not None:
                    server = _strip_unsafe_chars(server)
                raw_location = resp.headers.get("location")
                cleaned_location = (
                    _strip_unsafe_chars(raw_location)[:_REDIRECT_PARSE_MAX]
                    if raw_location is not None
                    else None
                )
                location = (
                    cleaned_location[:_REDIRECT_MAX] if cleaned_location is not None else None
                )

                if status in _REDIRECT_STATUSES and cleaned_location and location:
                    last_redirect = location
                    parsed_hop = _parse_redirect_hop(current_url, cleaned_location)
                    if parsed_hop is None or hop >= max_redirects:
                        return HTTPProbeResult(
                            status, server, last_redirect, None, False, None, redirect_chain=chain
                        )
                    next_url, next_scheme, next_host, is_root = parsed_hop
                    if next_url in visited:
                        return HTTPProbeResult(
                            status, server, last_redirect, None, False, None, redirect_chain=chain
                        )
                    # Let the concurrent HTTPS race task handle plain HTTP -> HTTPS
                    # root upgrades directly rather than duplicating the request.
                    if (
                        current_scheme == "http"
                        and next_scheme == "https"
                        and next_host == current_host
                        and is_root
                    ):
                        return HTTPProbeResult(
                            status, server, last_redirect, None, False, None, redirect_chain=chain
                        )
                    # Do not scrape the protected brand's own page when a lookalike
                    # redirects defensively to the target domain.
                    if _is_target_host(next_host, target_ace):
                        chain.append(location)
                        return HTTPProbeResult(
                            status, server, last_redirect, None, False, None, redirect_chain=chain
                        )
                    if next_host != current_host and (
                        pin_host is None or not await pin_host(next_host)
                    ):
                        return HTTPProbeResult(
                            status,
                            server,
                            last_redirect,
                            None,
                            False,
                            None,
                            redirect_chain=chain,
                        )
                    chain.append(location)
                    visited.add(next_url)
                    current_url = next_url
                    current_host = next_host
                    current_scheme = next_scheme
                    continue

                if 200 <= status < 300:
                    body = await read_capped_body(resp)
                    page = analyze_page(current_url, body, target_domain=target_ace)
                    fav_hash = await _fetch_favicon(current_scheme, current_host, page.favicon_url)
                    return HTTPProbeResult(
                        status,
                        server,
                        last_redirect,
                        page.title,
                        page.has_login_form,
                        fav_hash,
                        redirect_chain=chain,
                        html_simhash=page.simhash,
                        hotlinks_target=page.hotlinks_target,
                    )

                return HTTPProbeResult(
                    status,
                    server,
                    last_redirect or location,
                    None,
                    False,
                    None,
                    redirect_chain=chain,
                )

        return _EMPTY_PROBE

    async def _timed_get(scheme: str) -> HTTPProbeResult:
        async with asyncio.timeout(deadline):
            return await _get(scheme)

    async def _settle_fallback(task: asyncio.Task[HTTPProbeResult]) -> HTTPProbeResult:
        if not task.done():
            with contextlib.suppress(Exception):
                await task
        if task.cancelled():
            return _EMPTY_PROBE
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
                with contextlib.suppress(Exception):
                    try:
                        await http_task
                    except asyncio.CancelledError:
                        current = asyncio.current_task()
                        if current is not None and current.cancelling() > 0:
                            raise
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
    "_MAX_HTTP_REDIRECTS",
    "_REDIRECT_MAX",
    "HTTPProbeResult",
    "probe_http",
    "read_capped_body",
    "read_capped_bytes",
]
