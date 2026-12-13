"""Regression tests for reliability and speed optimizations across TLS, HTTP, DNS, and CT."""

from __future__ import annotations

import asyncio
import time
from datetime import UTC, datetime
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import aiodns
import httpx
import pytest
import respx
from rich.console import Console

from otacon.core.models import DomainResult, Permutation
from otacon.core.types import PermutationType
from otacon.engine.scanner import run_scan
from otacon.net.content import analyze_html
from otacon.net.dnsbl import check_dnsbl
from otacon.net.http import HTTPProbeResult, probe_http
from otacon.net.rdap import fetch_rdap
from otacon.net.resolver import (
    _DOUBLE_TIMEOUT_CIRCUIT,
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
# 5. Dead-network circuit breaker & recovery
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_dead_network_circuit_skips_double_timeout_retry_and_recovers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _Rec:
        host = "93.184.216.34"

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

    # Once a lookup succeeds, the circuit closes and retries resume normally.
    async def ok(*_a: object) -> list[object]:
        return [_Rec()]

    monkeypatch.setattr("otacon.net.resolver._query_dns", ok)
    assert await r._query_ips("example.com", "A") == ["93.184.216.34"]
    assert r._consecutive_double_timeouts == 0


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


# ---------------------------------------------------------------------------
# 7. RDAP TLD registry cache & 429 retry
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_fetch_rdap_caches_tld_registry_and_skips_bootstrap() -> None:
    tld_cache: dict[str, str] = {}
    with respx.mock(assert_all_called=False) as router:
        bootstrap1 = router.get("https://rdap.org/domain/first.com").mock(
            return_value=httpx.Response(
                302,
                headers={"location": "https://rdap.verisign.com/com/v1/domain/first.com"},
            )
        )
        router.get("https://rdap.verisign.com/com/v1/domain/first.com").mock(
            return_value=httpx.Response(
                200,
                json={
                    "events": [{"eventAction": "registration", "eventDate": "2021-01-01T00:00:00Z"}]
                },
            )
        )
        bootstrap2 = router.get("https://rdap.org/domain/second.com").mock(
            return_value=httpx.Response(500)
        )
        router.get("https://rdap.verisign.com/com/v1/domain/second.com").mock(
            return_value=httpx.Response(
                200,
                json={
                    "events": [{"eventAction": "registration", "eventDate": "2022-02-02T00:00:00Z"}]
                },
            )
        )

        d1 = await fetch_rdap("first.com", tld_cache=tld_cache)
        d2 = await fetch_rdap("second.com", tld_cache=tld_cache)

    assert d1 == datetime(2021, 1, 1, 0, 0, tzinfo=UTC)
    assert d2 == datetime(2022, 2, 2, 0, 0, tzinfo=UTC)
    assert bootstrap1.called
    assert not bootstrap2.called
    assert tld_cache == {"com": "https://rdap.verisign.com/com/v1"}


@pytest.mark.asyncio
async def test_fetch_rdap_retries_once_on_429() -> None:
    with respx.mock(assert_all_called=False) as router:
        router.get("https://rdap.org/domain/burst.com").mock(
            side_effect=[
                httpx.Response(429, headers={"retry-after": "0.1"}),
                httpx.Response(
                    200,
                    json={
                        "events": [
                            {"eventAction": "registration", "eventDate": "2023-03-03T00:00:00Z"}
                        ]
                    },
                ),
            ]
        )
        created = await fetch_rdap("burst.com")

    assert created == datetime(2023, 3, 3, 0, 0, tzinfo=UTC)


# ---------------------------------------------------------------------------
# 8. Parallel HTTP/TLS probe + enrichment in Resolver.check_one
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_check_one_overlaps_probe_and_enrichment() -> None:
    r = Resolver(check_http=True, check_whois=True, check_dnsbl=True, check_asn=False)

    async def fake_a(_d: str) -> list[str]:
        return ["93.184.216.34"]

    async def fake_mx(_d: str) -> list[str]:
        return []

    async def fake_wildcard() -> frozenset[str]:
        return frozenset()

    async def slow_probe(_d: str, _ips: list[str]) -> Any:
        await asyncio.sleep(0.12)
        return (True, "Let's Encrypt", 10, True), HTTPProbeResult(200, "nginx", None, "Hi")

    async def slow_enrich(_d: str, _mx: bool) -> Any:
        await asyncio.sleep(0.12)
        return (["ns1.example.com"], None, 45, False, None, False, None, False, None, False)

    r._resolve_a = fake_a  # type: ignore[method-assign]
    r._resolve_mx = fake_mx  # type: ignore[method-assign]
    r._wildcard_ips = fake_wildcard  # type: ignore[method-assign]
    r._probe = slow_probe  # type: ignore[method-assign]
    r._enrich_registered = slow_enrich  # type: ignore[method-assign]

    t0 = time.monotonic()
    res = await r.check_one(Permutation(domain="examp1e.com", kind=PermutationType.TYPO))
    elapsed = time.monotonic() - t0

    assert res.http_status == 200
    assert res.age_days == 45
    # Two sequential 0.12s phases would take >= 0.24s; overlapped takes ~0.12s.
    assert elapsed < 0.21
