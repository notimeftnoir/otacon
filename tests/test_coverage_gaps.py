"""Targeted unit tests closing branch-coverage gaps across CLI, triage, config, and net modules."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import aiodns
import httpx
import pytest
from typer.testing import CliRunner

from otacon.cli import app
from otacon.config import load_config, parse_proxy_url, parse_webhook_url
from otacon.core.models import DomainResult, ScanReport
from otacon.core.types import PermutationType, RiskLevel
from otacon.diff import DomainDiff, ReportDiff
from otacon.net.asn import _cymru_origin_query, lookup_asn, parse_org_txt, parse_origin_txt
from otacon.net.dnsbl import check_dnsbl
from otacon.net.rdap import _extract_rdap_base, _is_safe_rdap_url, fetch_rdap
from otacon.notify import _redact_webhook_url, build_webhook_payload, send_webhook
from otacon.triage.dossier import _dossier, _evidence

# ---------------------------------------------------------------------------
# 1. CLI `otacon diff` error handling, quiet JSON stdout, and unsafe paths
# ---------------------------------------------------------------------------


def test_cli_diff_missing_files_invalid_json_quiet_and_unsafe_output(tmp_path: Path) -> None:
    runner = CliRunner()
    valid_report = ScanReport(
        target="example.com",
        total_permutations=1,
        results=[
            DomainResult(
                domain="examp1e.com",
                kind=PermutationType.HOMOGLYPH,
                resolves=True,
                risk_score=70,
                risk_level=RiskLevel.HIGH,
            )
        ],
    )
    f1 = tmp_path / "r1.json"
    f2 = tmp_path / "r2.json"
    bad = tmp_path / "bad.json"
    f1.write_text(ScanReport(target="example.com", total_permutations=1).model_dump_json(), "utf-8")
    f2.write_text(valid_report.model_dump_json(), "utf-8")
    bad.write_text("{not valid json", "utf-8")

    # Missing file1
    res_m1 = runner.invoke(app, ["diff", str(tmp_path / "missing1.json"), str(f2)])
    assert res_m1.exit_code == 1
    assert "file not found" in res_m1.output

    # Missing file2
    res_m2 = runner.invoke(app, ["diff", str(f1), str(tmp_path / "missing2.json")])
    assert res_m2.exit_code == 1
    assert "file not found" in res_m2.output

    # Malformed JSON
    res_bad = runner.invoke(app, ["diff", str(bad), str(f2)])
    assert res_bad.exit_code == 1
    assert "Error parsing JSON reports" in res_bad.output

    # Quiet mode emits JSON diff to stdout when --json is omitted
    res_q = runner.invoke(app, ["-q", "diff", str(f1), str(f2)])
    assert res_q.exit_code == 0
    payload = json.loads(res_q.output)
    assert payload["new_domains"][0]["domain"] == "examp1e.com"

    # Unsafe Windows device path refused
    res_unsafe = runner.invoke(app, ["diff", str(f1), str(f2), "--json", "CON"])
    assert res_unsafe.exit_code == 1
    assert "unsafe output path" in res_unsafe.output


# ---------------------------------------------------------------------------
# 2. Triage dossier evidence rendering across all signal branches
# ---------------------------------------------------------------------------


def test_triage_dossier_renders_all_signal_branches_and_empty_fallback() -> None:
    rich_hit = DomainResult(
        domain="examp1e.com",
        kind=PermutationType.HOMOGLYPH,
        note="visually identical character",
        resolves=True,
        ip_addresses=["93.184.216.34"],
        asn="AS15169",
        asn_org="GOOGLE",
        cluster_id="cluster-1",
        has_mx=True,
        mx_records=["mx.examp1e.com"],
        is_mail_spoofable=True,
        redirects_to="https://evil.test/login",
        http_status=200,
        page_title="Example Portal",
        title_similarity=0.92,
        hotlinks_target=True,
        has_ssl=True,
        ssl_issuer="Let's Encrypt",
        ssl_cert_age_days=2,
        age_days=4,
        favicon_matches_target=True,
        favicon_hash=123456,
        has_login_form=True,
        dnsbl_listed=True,
        dnsbl_source="Spamhaus DBL (phishing)",
        risk_score=95,
        risk_level=RiskLevel.CRITICAL,
    )
    ev = dict((label, (fact, meaning)) for label, fact, meaning in _evidence(rich_hit))
    assert ev["Redirect"] == ("https://evil.test/login", "sends visitors somewhere else")
    assert ev["Website"][1] == "its page title copies yours"
    assert "Let's Encrypt, 2 days old" in ev["Certificate"][0]
    assert ev["Registered"][0] == "4d ago"
    assert "123456" in ev["Favicon"][0]
    assert ev["Login Form"][0] == "password input detected"
    assert ev["Reputation"][0] == "Spamhaus DBL (phishing)"

    panel = _dossier(rich_hit)
    assert panel.title is not None

    defensive_hit = DomainResult(
        domain="example-def.com",
        kind=PermutationType.COMBO,
        resolves=True,
        redirects_to="https://example.com/",
        is_likely_defensive=True,
    )
    ev_def = dict((label, meaning) for label, _fact, meaning in _evidence(defensive_hit))
    assert "likely yours" in ev_def["Redirect"]

    sinkhole_hit = DomainResult(
        domain="seized.com",
        kind=PermutationType.TYPO,
        resolves=True,
        is_sinkhole=True,
    )
    assert any(label == "Sinkhole" for label, _, _ in _evidence(sinkhole_hit))

    parked_hit = DomainResult(
        domain="parked.com",
        kind=PermutationType.TYPO,
        resolves=True,
        is_parked=True,
    )
    assert any(label == "Parked" for label, _, _ in _evidence(parked_hit))

    empty_hit = DomainResult(domain="null-mx.com", kind=PermutationType.TYPO, mx_records=["."])
    assert _evidence(empty_hit) == []
    empty_panel = _dossier(empty_hit)
    assert empty_panel.title is not None


# ---------------------------------------------------------------------------
# 3. ASN lookup edge cases & failure resilience
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_asn_helpers_and_failure_paths() -> None:
    assert _cymru_origin_query("127.0.0.1") is None
    assert _cymru_origin_query("not-an-ip") is None
    assert parse_origin_txt("") is None
    assert parse_origin_txt("   | 1.2.3.0/24 | US") is None
    assert parse_org_txt("15169 | US | arin") is None

    async def should_not_be_called(_q: str) -> list[str]:
        raise AssertionError("private IP must not trigger DNS")

    assert await lookup_asn("10.0.0.1", should_not_be_called) == (None, None)

    async def fail_origin(_q: str) -> list[str]:
        raise RuntimeError("dns timeout")

    assert await lookup_asn("93.184.216.34", fail_origin) == (None, None)

    async def fail_org(q: str) -> list[str]:
        if q.endswith(".origin.asn.cymru.com"):
            return ["15169 | 93.184.216.0/24 | US | arin | 2000-01-01"]
        raise RuntimeError("org lookup timeout")

    cache: dict[str, str | None] = {}
    assert await lookup_asn("93.184.216.34", fail_org, cache) == ("AS15169", None)
    assert cache["AS15169"] is None


# ---------------------------------------------------------------------------
# 4. RDAP edge cases: bad ports, redirects without Location, cache fallback,
#    non-numeric Retry-After, naive/invalid event dates
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_rdap_edge_cases_and_cache_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    async def fast_sleep(_delay: float) -> None:
        return None

    monkeypatch.setattr("otacon.net.rdap.asyncio.sleep", fast_sleep)

    assert _is_safe_rdap_url("https://rdap.org:99999/domain/example.com") is False
    assert _extract_rdap_base("https://rdap.org/entity/abc", "example.com") is None
    assert await fetch_rdap("   ") is None

    # Redirect without Location header -> returns None cleanly
    def no_location(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(302)

    async with httpx.AsyncClient(transport=httpx.MockTransport(no_location)) as client:
        assert await fetch_rdap("example.com", client=client) is None

    # Cached TLD base raises -> evicts stale cache entry & falls back to bootstrap
    # Also exercises non-numeric Retry-After, naive date, and invalid date entry
    calls: list[str] = []

    def fallback_handler(req: httpx.Request) -> httpx.Response:
        url = str(req.url)
        calls.append(url)
        if url.startswith("https://stale.registry/"):
            raise httpx.ConnectError("stale host down")
        if len(calls) == 2:
            return httpx.Response(429, headers={"Retry-After": "Wed, 21 Oct 2026 07:28:00 GMT"})
        return httpx.Response(
            200,
            json={
                "events": [
                    {"eventAction": "registration", "eventDate": "not-a-date"},
                    {"eventAction": "created", "eventDate": "2022-03-15T12:00:00"},
                ]
            },
        )

    tld_cache = {"com": "https://stale.registry"}
    async with httpx.AsyncClient(transport=httpx.MockTransport(fallback_handler)) as client:
        created = await fetch_rdap("example.com", client=client, tld_cache=tld_cache)
    assert created == datetime(2022, 3, 15, 12, 0, tzinfo=UTC)
    assert "com" not in tld_cache

    # Non-dict JSON & missing events list
    def non_dict(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=["unexpected"])

    def bad_events(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"events": "not-a-list"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(non_dict)) as client:
        assert await fetch_rdap("example.com", client=client) is None
    async with httpx.AsyncClient(transport=httpx.MockTransport(bad_events)) as client:
        assert await fetch_rdap("example.com", client=client) is None


# ---------------------------------------------------------------------------
# 5. DNSBL direct resolver callbacks & exception handling
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_dnsbl_direct_resolver_callbacks_and_errors() -> None:
    queries = 0
    failures: list[BaseException] = []

    class _FailingResolver:
        async def query(self, name: str, _rtype: str) -> list[Any]:
            if name.endswith(".dbl.spamhaus.org"):
                raise aiodns.error.DNSError(12, "timeout")
            raise RuntimeError("unexpected surbl error")

    def _inc() -> None:
        nonlocal queries
        queries += 1

    listed, source, refused = await check_dnsbl(
        "example.com",
        _FailingResolver(),
        on_query=_inc,
        on_failure=failures.append,
    )
    assert (listed, source, refused) == (False, None, False)
    assert queries == 2
    assert len(failures) == 2


# ---------------------------------------------------------------------------
# 6. Config validation error branches & Notify edge cases
# ---------------------------------------------------------------------------


def test_config_validation_error_branches(tmp_path: Path) -> None:
    assert parse_webhook_url("   ") is None
    with pytest.raises(ValueError, match="invalid proxy URL"):
        parse_proxy_url("http://proxy.local:99999")
    with pytest.raises(ValueError, match="invalid webhook URL"):
        parse_webhook_url("https://hook.local:99999/x")

    bad_configs = [
        ("checks = 123\n", r"\[checks\] section must be a table"),
        ('ci = "bad"\n', r"\[ci\] section must be a table"),
        ("scoring = 42\n", r"\[scoring\] section must be a table"),
        ("proxy = 123\n", "proxy must be a URL string"),
        ("notify = []\n", r"\[notify\] section must be a table"),
        ("[notify]\nwebhook = 123\n", r"notify\.webhook must be a URL string"),
        ('[notify]\nformat = "pagerduty"\n', r"notify\.format must be one of"),
        ("[notify]\ndb = 456\n", r"notify\.db must be a path string"),
    ]
    for idx, (toml_text, pattern) in enumerate(bad_configs):
        cfg_file = tmp_path / f"bad_{idx}.toml"
        cfg_file.write_text(toml_text, encoding="utf-8")
        with pytest.raises(ValueError, match=pattern):
            load_config(cfg_file)


@pytest.mark.asyncio
async def test_notify_ipv6_redaction_omitted_count_and_blank_url() -> None:
    assert _redact_webhook_url("http://[::1]:8080/secret?k=1") == "http://[::1]:8080/<redacted>"

    many_new = [
        DomainDiff(
            domain=f"examp{i}.com",
            status="new_threat",
            risk_level=RiskLevel.HIGH,
            risk_score=70,
        )
        for i in range(18)
    ]
    diff = ReportDiff(target="example.com", new_domains=many_new)
    slack = build_webhook_payload(diff, fmt="slack")
    assert "and 3 more change(s)" in slack["text"]
    assert await send_webhook("   ", diff) is False


# ---------------------------------------------------------------------------
# 7. CLI `otacon watch` config loading, bad params, invalid domain,
#    webhook failure warning, and interval KeyboardInterrupt
# ---------------------------------------------------------------------------


def test_cli_watch_error_paths_config_domains_and_interval_interrupt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner = CliRunner()

    # No domains provided and no otacon.toml -> exit 1
    monkeypatch.chdir(tmp_path)
    res_empty = runner.invoke(app, ["watch"])
    assert res_empty.exit_code == 1
    assert "provide at least one domain" in res_empty.output

    # Invalid nameserver -> BadParameter
    res_bad_ns = runner.invoke(app, ["watch", "example.com", "--nameserver", "not-an-ip"])
    assert res_bad_ns.exit_code != 0

    # Config-sourced domains + concurrency + invalid domain + failed webhook + interval Ctrl+C
    cfg = tmp_path / "otacon.toml"
    cfg.write_text(
        'domains = ["not-a-domain", "example.com"]\nconcurrency = 12\n',
        encoding="utf-8",
    )
    db_file = tmp_path / "watch_edge.db"
    seen_concurrency: list[int] = []

    async def fake_scan(domain: str, concurrency: int, *_a: Any, **_k: Any) -> ScanReport:
        seen_concurrency.append(concurrency)
        return ScanReport(
            target=domain,
            total_permutations=1,
            results=[
                DomainResult(
                    domain="examp1e.com",
                    kind=PermutationType.HOMOGLYPH,
                    resolves=True,
                    risk_score=85,
                    risk_level=RiskLevel.CRITICAL,
                )
            ],
        )

    async def fail_webhook(*_a: Any, **_k: Any) -> bool:
        return False

    def stop_sleep(_seconds: int) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr("otacon.cli.commands.watch._run_scan", fake_scan)
    monkeypatch.setattr("otacon.cli.commands.watch.send_webhook", fail_webhook)
    monkeypatch.setattr("otacon.cli.commands.watch.time.sleep", stop_sleep)

    res_loop = runner.invoke(
        app,
        [
            "watch",
            "--config",
            str(cfg),
            "--db",
            str(db_file),
            "--webhook",
            "https://siem.corp.local/hook",
            "--alert-on-baseline",
            "--interval",
            "60",
        ],
    )
    assert res_loop.exit_code == 0
    assert seen_concurrency == [12]
    assert "Skipping invalid domain" in res_loop.output
    assert "Webhook alert delivery failed" in res_loop.output
    assert "Watch stopped." in res_loop.output
