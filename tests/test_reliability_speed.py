"""Regression tests for reliability and speed optimizations across TLS, HTTP, DNS, and CT."""

from __future__ import annotations

import asyncio
import time
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import aiodns
import pytest
from rich.console import Console

from otacon.core.models import DomainResult, Permutation
from otacon.core.types import PermutationType
from otacon.engine.scanner import run_scan
from otacon.net.content import analyze_html
from otacon.net.dnsbl import check_dnsbl
from otacon.net.http import probe_http
from otacon.net.resolver import (
    _DOUBLE_TIMEOUT_CIRCUIT,
    _EDNS_SWITCH_THRESHOLD,
    Resolver,
)
from otacon.net.tls import probe_ssl

# ---------------------------------------------------------------------------
# 1. TLS close_notify timeout guard
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_probe_ssl_bounds_hanging_wait_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    """A peer that ignores TLS close_notify must not stall probe_ssl for 30s."""
    monkeypatch.setattr("otacon.net.tls._TLS_CLOSE_TIMEOUT", 0.05)

    writer = MagicMock()
    writer.get_extra_info.return_value = None
    writer.close = MagicMock()

    async def hanging_wait_closed() -> None:
        await asyncio.sleep(30.0)

    writer.wait_closed = hanging_wait_closed

    with patch("asyncio.open_connection", new=AsyncMock(return_value=(MagicMock(), writer))):
        t0 = time.monotonic()
        ok, issuer, age, san = await probe_ssl("example.com", "93.184.216.34", timeout=1.0)
        elapsed = time.monotonic() - t0

    assert ok is True
    assert (issuer, age, san) == (None, None, None)
    assert elapsed < 0.5


# ---------------------------------------------------------------------------
# 2. HTTP probe cancels slow HTTPS task after grace expires
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_probe_http_cancels_slow_https_task_after_grace() -> None:
    cancelled = False

    class _SlowHTTPSClient:
        def stream(self, method: str, url: str, **kwargs: Any) -> Any:
            class _Ctx:
                async def __aenter__(self) -> Any:
                    nonlocal cancelled
                    if url.startswith("https://"):
                        try:
                            await asyncio.sleep(10.0)
                        except asyncio.CancelledError:
                            cancelled = True
                            raise
                    resp = MagicMock()
                    resp.status_code = 301
                    resp.headers = {"location": "https://example.com", "server": "nginx"}
                    return resp

                async def __aexit__(self, *args: object) -> None:
                    return None

            return _Ctx()

    res = await probe_http("example.com", _SlowHTTPSClient(), deadline=5.0, grace=0.05)  # type: ignore[arg-type]
    assert res.status == 301
    assert cancelled is True


# ---------------------------------------------------------------------------
# 3. Single-pass HTML analysis
# ---------------------------------------------------------------------------


def test_analyze_html_single_pass_extracts_all_signals() -> None:
    html = (
        "<html><head><title>  Secure Portal  </title>"
        '<link rel="icon" href="/img/logo.ico"></head>'
        '<body><form><input type="password" name="pw"></form></body></html>'
    )
    title, has_login, fav_url = analyze_html("https://example.com", html)
    assert title == "Secure Portal"
    assert has_login is True
    assert fav_url == "https://example.com/img/logo.ico"


# ---------------------------------------------------------------------------
# 4. Concurrent DNSBL queries
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_check_dnsbl_runs_spamhaus_and_surbl_concurrently() -> None:
    class _Rec:
        def __init__(self, host: str) -> None:
            self.host = host

    class _SlowResolver:
        async def query_dns(self, name: str, rtype: str) -> list[Any]:
            await asyncio.sleep(0.1)
            if "surbl" in name:
                return [_Rec("127.0.0.2")]
            return []

    t0 = time.monotonic()
    listed, source, refused = await check_dnsbl("evil.com", _SlowResolver(), timeout=2.0)
    elapsed = time.monotonic() - t0

    assert listed is True
    assert source == "SURBL (listed)"
    assert refused is False
    # Two sequential 0.1s queries would take >= 0.2s; concurrent takes ~0.1s.
    assert elapsed < 0.18


# ---------------------------------------------------------------------------
# 5. Adaptive EDNS fallback & dead-network circuit breaker
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_adaptive_edns_switches_to_no_edns_after_repeated_drops(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _Rec:
        host = "93.184.216.34"

    r = Resolver(check_http=False)
    calls: list[object] = []

    async def router(resolver: object, *_a: object) -> list[object]:
        calls.append(resolver)
        if resolver is r._dns:
            raise aiodns.error.DNSError(12, "Timeout")
        return [_Rec()]

    monkeypatch.setattr("otacon.net.resolver._query_dns", router)

    for _ in range(_EDNS_SWITCH_THRESHOLD):
        assert await r._query_ips("example.com", "A") == ["93.184.216.34"]
    assert r._prefer_no_edns is True

    calls.clear()
    assert await r._query_ips("example.com", "A") == ["93.184.216.34"]
    # Switched straight to plain DNS — no wasted EDNS attempt.
    assert calls == [r._dns_no_edns]


@pytest.mark.asyncio
async def test_dead_network_circuit_skips_double_timeout_retry(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    r = Resolver(check_http=False)
    calls = 0

    async def dead(*_a: object) -> list[object]:
        nonlocal calls
        calls += 1
        raise aiodns.error.DNSError(12, "Timeout")

    monkeypatch.setattr("otacon.net.resolver._query_dns", dead)

    for _ in range(_DOUBLE_TIMEOUT_CIRCUIT):
        await r._query_ips("example.com", "A")

    calls = 0
    await r._query_ips("example.com", "A")
    # Circuit open: single attempt instead of doubling the timeout.
    assert calls == 1


# ---------------------------------------------------------------------------
# 6. Concurrent CT log discovery overlapped with scanning
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_run_scan_overlaps_ct_discovery_with_permutation_checks() -> None:
    checked: list[str] = []

    class _FakeResolver:
        target_title = None
        dns_hijack_detected = False
        dns_queries = 0
        dns_failures = 0
        probe_failures = 0
        dnsbl_refused = False

        def __init__(self, **_kwargs: Any) -> None:
            pass

        async def __aenter__(self) -> _FakeResolver:
            return self

        async def __aexit__(self, *exc: object) -> None:
            return None

        async def fetch_ct_domains(self) -> set[str]:
            await asyncio.sleep(0.12)
            return {"ct-discovered.example.com"}

        async def check_one(self, perm: Permutation) -> DomainResult:
            await asyncio.sleep(0.12)
            checked.append(perm.domain)
            return DomainResult(domain=perm.domain, kind=perm.kind, resolves=True)

    perms = [Permutation(domain="examp1e.com", kind=PermutationType.TYPO)]
    with (
        patch("otacon.permutations.generate", return_value=perms),
        patch("otacon.engine.scanner.Resolver", _FakeResolver),
    ):
        t0 = time.monotonic()
        report = await run_scan(
            target="example.com",
            concurrency=10,
            check_http=False,
            console=Console(quiet=True),
            show_progress=False,
            check_ct=True,
        )
        elapsed = time.monotonic() - t0

    assert set(checked) == {"examp1e.com", "ct-discovered.example.com"}
    assert report.total_permutations == 2
    # Sequential would be 0.12 (CT) + 0.12 (perm + CT) = ~0.36s; overlapped runs
    # initial perm alongside CT so CT finishes at 0.12s and checks CT perm by ~0.24s.
    assert elapsed < 0.32
