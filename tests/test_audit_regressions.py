"""Regression tests covering bugs and security findings from full-codebase audit."""

from __future__ import annotations

import asyncio
import logging
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest
from rich.console import Console
from typer.testing import CliRunner

from otacon import permutations
from otacon.cli import app
from otacon.core.models import DomainResult, ScanOptions, ScanReport
from otacon.core.types import PermutationType, RiskLevel
from otacon.diff import DomainDiff, ReportDiff, compute_diff
from otacon.engine.scanner import run_scan
from otacon.history import ScanHistoryStore
from otacon.net.content import _parse_title
from otacon.net.dnsbl import check_dnsbl
from otacon.net.http import probe_http
from otacon.net.rdap import fetch_rdap
from otacon.net.security import _PinnedNetworkBackend
from otacon.net.whois import fetch_domain_age
from otacon.notify import build_webhook_payload, send_webhook
from otacon.permutations.idn import idn_squats
from otacon.reporters.console import _age_cell
from otacon.reporters.html import aggregate_html
from otacon.scoring.classifiers import is_defensive, is_parked, is_sinkhole
from otacon.scoring.config import ScoringWeights
from otacon.scoring.engine import score
from otacon.triage.actions import _rescan_result
from otacon.triage.notice import build_takedown_notice
from otacon.triage.prompts import _validate_domain

# ---------------------------------------------------------------------------
# Classifiers: NS boundary matching, IP exact/prefix matching, title evasion
# ---------------------------------------------------------------------------


def test_sinkhole_ns_does_not_match_substring_domains() -> None:
    """ns1.concert.pl contains 'cert.pl' as a substring but is not a CERT.PL sinkhole."""
    result = DomainResult(
        domain="examp1e.com",
        kind=PermutationType.HOMOGLYPH,
        resolves=True,
        ip_addresses=["93.184.216.34"],
        ns_records=["ns1.concert.pl"],
        has_login_form=True,
        dnsbl_listed=True,
    )
    scored = score(result, "example.com")
    assert scored.is_sinkhole is False
    assert scored.risk_score >= 80
    assert scored.risk_level == RiskLevel.CRITICAL


def test_sinkhole_ns_matches_real_sinkhole_suffix_and_label() -> None:
    """Authoritative sinkhole NS records still classify as sinkhole."""
    r_suffix = DomainResult(
        domain="bad.com",
        kind=PermutationType.TYPO,
        resolves=True,
        ns_records=["sinkhole.cert.pl."],
    )
    r_label = DomainResult(
        domain="bad2.com",
        kind=PermutationType.TYPO,
        resolves=True,
        ns_records=["ns1.sinkhole-01.example.org"],
    )
    assert is_sinkhole(r_suffix) is True
    assert is_sinkhole(r_label) is True


def test_sinkhole_title_cannot_neutralize_active_phishing_domain() -> None:
    """An attacker putting 'sinkhole' in <title> must not zero out a live phishing site."""
    result = DomainResult(
        domain="examp1e.com",
        kind=PermutationType.HOMOGLYPH,
        resolves=True,
        ip_addresses=["93.184.216.34"],
        page_title="Bank Login - sinkhole",
        has_login_form=True,
        favicon_matches_target=True,
        dnsbl_listed=True,
    )
    scored = score(result, "example.com")
    assert scored.is_sinkhole is False
    assert scored.risk_score >= 80
    assert scored.risk_level == RiskLevel.CRITICAL


def test_sinkhole_title_still_works_without_active_threat_signals() -> None:
    """A genuine seizure banner page with no phishing/mail/DBL signals still counts."""
    result = DomainResult(
        domain="seized-example.com",
        kind=PermutationType.TYPO,
        resolves=True,
        ip_addresses=["93.184.216.34"],
        page_title="This domain has been seized",
    )
    assert is_sinkhole(result) is True


def test_parked_ns_does_not_match_substring_domains() -> None:
    """ns1.jordan.com ('dan.com') and ns1.riseabove.com ('above.com') are not parking NS."""
    r1 = DomainResult(
        domain="a.com", kind=PermutationType.TYPO, resolves=True, ns_records=["ns1.jordan.com"]
    )
    r2 = DomainResult(
        domain="b.com", kind=PermutationType.TYPO, resolves=True, ns_records=["ns1.riseabove.com"]
    )
    assert is_parked(r1) is False
    assert is_parked(r2) is False


def test_parked_ip_exact_host_does_not_match_wider_prefix() -> None:
    """52.58.78.16 is a single host and must not match 52.58.78.160."""
    exact = DomainResult(
        domain="a.com", kind=PermutationType.TYPO, resolves=True, ip_addresses=["52.58.78.16"]
    )
    other = DomainResult(
        domain="b.com", kind=PermutationType.TYPO, resolves=True, ip_addresses=["52.58.78.160"]
    )
    slash24 = DomainResult(
        domain="c.com", kind=PermutationType.TYPO, resolves=True, ip_addresses=["91.195.240.42"]
    )
    assert is_parked(exact) is True
    assert is_parked(other) is False
    assert is_parked(slash24) is True


def test_parked_title_cannot_hide_login_form_or_cloned_favicon() -> None:
    """Title-only parking keywords must not suppress credential forms or cloned favicons."""
    result = DomainResult(
        domain="examp1e.com",
        kind=PermutationType.HOMOGLYPH,
        resolves=True,
        http_status=200,
        page_title="Domain Parked",
        has_login_form=True,
    )
    scored = score(result, "example.com")
    assert scored.is_parked is False
    assert any("login form" in reason for reason in scored.risk_reasons)


def test_defensive_matches_idn_target_against_ace_redirect() -> None:
    """Redirecting to the ACE form of an IDN target is still defensive."""
    result = DomainResult(
        domain="bucher.de",
        kind=PermutationType.TYPO,
        resolves=True,
        redirects_to="https://xn--bcher-kva.de/",
    )
    assert is_defensive(result, "bücher.de") is True


# ---------------------------------------------------------------------------
# Diff engine: matching non-default ScanOptions + registered lifecycle
# ---------------------------------------------------------------------------


def test_diff_reports_score_shift_when_both_scans_share_non_default_options() -> None:
    """Two --no-http scans ran identical probes, so score shifts must be reported."""
    opts = ScanOptions(http=False)
    old = ScanReport(
        target="example.com",
        options=opts,
        results=[
            DomainResult(
                domain="examp1e.com",
                kind=PermutationType.HOMOGLYPH,
                resolves=True,
                ip_addresses=["1.2.3.4"],
                risk_score=35,
                risk_level=RiskLevel.MEDIUM,
            )
        ],
    )
    new = ScanReport(
        target="example.com",
        options=opts,
        results=[
            DomainResult(
                domain="examp1e.com",
                kind=PermutationType.HOMOGLYPH,
                resolves=True,
                ip_addresses=["1.2.3.4"],
                risk_score=80,
                risk_level=RiskLevel.CRITICAL,
            )
        ],
    )
    diff = compute_diff(old, new)
    assert diff.has_changes is True
    assert len(diff.modified_domains) == 1
    assert "Score shifted 35 → 80" in diff.modified_domains[0].changes


def test_diff_tracks_registration_and_expiration_within_full_permutation_reports() -> None:
    """Unregistered permutations stored in JSON must not mask newly registered or dropped hits."""
    old = ScanReport(
        target="example.com",
        options=ScanOptions(http=False),
        results=[
            DomainResult(domain="examp1e.com", kind=PermutationType.HOMOGLYPH, resolves=False),
            DomainResult(
                domain="expired.com",
                kind=PermutationType.TYPO,
                resolves=True,
                risk_score=25,
                risk_level=RiskLevel.LOW,
            ),
        ],
    )
    new = ScanReport(
        target="example.com",
        options=ScanOptions(http=False),
        results=[
            DomainResult(
                domain="examp1e.com",
                kind=PermutationType.HOMOGLYPH,
                mx_records=["."],  # null-MX-only registration
                risk_score=25,
                risk_level=RiskLevel.LOW,
            ),
            DomainResult(domain="expired.com", kind=PermutationType.TYPO, resolves=False),
        ],
    )
    diff = compute_diff(old, new)
    assert [d.domain for d in diff.new_domains] == ["examp1e.com"]
    assert diff.new_domains[0].status == "new_threat"
    assert [d.domain for d in diff.dropped_domains] == ["expired.com"]
    assert diff.modified_domains == []


def test_diff_formats_empty_ip_list_cleanly() -> None:
    """Transition from MX-only (no A record) to resolving IP formats 'none → IP'."""
    old = ScanReport(
        target="example.com",
        results=[
            DomainResult(
                domain="examp1e.com",
                kind=PermutationType.HOMOGLYPH,
                has_mx=True,
                mx_records=["mx.examp1e.com"],
            )
        ],
    )
    new = ScanReport(
        target="example.com",
        results=[
            DomainResult(
                domain="examp1e.com",
                kind=PermutationType.HOMOGLYPH,
                resolves=True,
                ip_addresses=["93.184.216.34"],
                has_mx=True,
                mx_records=["mx.examp1e.com"],
            )
        ],
    )
    diff = compute_diff(old, new)
    assert "IP changed: none → 93.184.216.34" in diff.modified_domains[0].changes


# ---------------------------------------------------------------------------
# IDN targets in CLI, interactive prompts, and subdomain idn_squats
# ---------------------------------------------------------------------------


def test_cli_generate_accepts_idn_target() -> None:
    """IDN targets like bücher.de must be accepted by `otacon generate`."""
    result = CliRunner().invoke(app, ["generate", "bücher.de", "--limit", "3"])
    assert result.exit_code == 0
    assert "variants for" in result.output


def test_cli_scan_accepts_idn_target(monkeypatch: pytest.MonkeyPatch) -> None:
    """IDN targets like bücher.de must not be skipped as invalid by `otacon scan`."""
    seen: list[str] = []

    async def fake_run_scan(
        domain: str,
        concurrency: int,
        check_http: bool,
        exclude: set[str] | None = None,
        quiet: bool = False,
        **kwargs: Any,
    ) -> ScanReport:
        seen.append(domain)
        return ScanReport(target=domain, total_permutations=0)

    monkeypatch.setattr("otacon.cli.commands.scan._run_scan", fake_run_scan)
    result = CliRunner().invoke(app, ["scan", "bücher.de"])
    assert result.exit_code == 0
    assert seen == ["bücher.de"]


def test_prompt_validate_domain_accepts_idn_and_rejects_malformed() -> None:
    assert _validate_domain("bücher.de") is True
    assert _validate_domain("żółć.pl") is True
    assert isinstance(_validate_domain("bücher"), str)
    assert isinstance(_validate_domain("bücher.de/path"), str)


def test_idn_squats_preserves_multilabel_subdomain_homoglyphs() -> None:
    """Non-ASCII homoglyphs in non-leftmost labels must not be dropped."""
    variants = idn_squats({"sub.ex\u0430mple"})
    assert len(variants) == 1
    ace = next(iter(variants))
    assert ace.startswith("sub.xn--")


# ---------------------------------------------------------------------------
# Network layer: WHOIS mixed tz, HTTP cancellation, SURBL refusal, RDAP 429
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_whois_handles_mixed_naive_and_aware_creation_dates(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Mixing naive and aware datetimes in asyncwhois list must not fail with TypeError."""

    async def no_rdap(*_a: Any, **_k: Any) -> datetime | None:
        return None

    async def fake_whois(_domain: str) -> tuple[str, dict[str, Any]]:
        return "", {
            "created": [
                datetime(2024, 1, 10, 0, 0),  # naive
                datetime(2023, 5, 1, 0, 0, tzinfo=UTC),  # aware
            ]
        }

    monkeypatch.setattr("otacon.net.whois._fetch_rdap", no_rdap)
    monkeypatch.setattr("otacon.net.whois.asyncwhois.aio_whois", fake_whois)

    created, age_days = await fetch_domain_age("example.com")
    assert created == datetime(2023, 5, 1, 0, 0, tzinfo=UTC)
    assert age_days is not None and age_days > 0


@pytest.mark.asyncio
async def test_probe_http_propagates_external_cancellation_during_fallback() -> None:
    """Cancelling probe_http while waiting on the fallback scheme must propagate CancelledError."""
    http_started = asyncio.Event()

    async def handler(request: httpx.Request) -> httpx.Response:
        if request.url.scheme == "https":
            raise httpx.ConnectError("refused")
        http_started.set()
        await asyncio.sleep(60)
        return httpx.Response(200, text="late")

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        task = asyncio.create_task(probe_http("example.com", client, deadline=30.0))
        await http_started.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task


@pytest.mark.asyncio
async def test_surbl_127_0_0_1_marks_query_as_refused() -> None:
    """SURBL 127.0.0.1 (blocked / over quota) must set refused=True."""

    class _Rec:
        def __init__(self, host: str) -> None:
            self.host = host

    async def fake_query(name: str, _rtype: str) -> list[Any]:
        if name.endswith(".multi.surbl.org"):
            return [_Rec("127.0.0.1")]
        return []

    listed, source, refused = await check_dnsbl("example.com", None, query=fake_query)
    assert listed is False
    assert source is None
    assert refused is True


@pytest.mark.asyncio
async def test_rdap_retries_429_even_after_max_redirects() -> None:
    """A 429 on the final hop after _MAX_RDAP_REDIRECTS must still get its retry."""
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        if calls <= 5:
            return httpx.Response(
                302,
                headers={"Location": f"https://rdap{calls}.example/domain/example.com"},
            )
        if calls == 6:
            return httpx.Response(429, headers={"Retry-After": "0.01"})
        return httpx.Response(
            200,
            json={"events": [{"eventAction": "registration", "eventDate": "2020-01-01T00:00:00Z"}]},
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        created = await fetch_rdap("example.com", client=client, timeout=5.0)
    assert created == datetime(2020, 1, 1, 0, 0, tzinfo=UTC)
    assert calls == 7


# ---------------------------------------------------------------------------
# Content parsing, notice, HTML aggregate IDs, console age thresholds, scanner
# ---------------------------------------------------------------------------


def test_parse_title_does_not_double_unescape_html_entities() -> None:
    assert _parse_title("<title>Tom &amp; Jerry</title>") == "Tom & Jerry"
    assert _parse_title("<title>&amp;lt;script&amp;gt;</title>") == "&lt;script&gt;"


def test_takedown_notice_formats_unknown_ssl_cert_age() -> None:
    result = DomainResult(
        domain="examp1e.com",
        kind=PermutationType.HOMOGLYPH,
        resolves=True,
        has_ssl=True,
        ssl_issuer="Let's Encrypt",
        ssl_cert_age_days=None,
    )
    notice = build_takedown_notice(result, "example.com")
    assert "Noned" not in notice
    assert "Cert Age: Unknown" in notice


def test_aggregate_html_filter_ids_do_not_collide_for_hyphen_and_dot_domains() -> None:
    r1 = ScanReport(
        target="a-b.com",
        total_permutations=1,
        results=[DomainResult(domain="x1.com", kind=PermutationType.TYPO, resolves=True)],
    )
    r2 = ScanReport(
        target="a.b.com",
        total_permutations=1,
        results=[DomainResult(domain="x2.com", kind=PermutationType.TYPO, resolves=True)],
    )
    out = aggregate_html({"a-b.com": r1, "a.b.com": r2})
    ids = re.findall(r'id="(f-[^"]+)"', out)
    assert len(ids) == len(set(ids))
    assert len(ids) == 10  # 5 filter radios per section


def test_console_age_cell_respects_dynamic_thresholds(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("otacon.scoring.engine.AGE_FRESH_DAYS", 20)
    monkeypatch.setattr("otacon.scoring.engine.AGE_NEW_DAYS", 45)
    assert _age_cell(15).style == "critical"
    assert _age_cell(30).style == "warn"
    assert _age_cell(60).style == "value"


@pytest.mark.asyncio
async def test_run_scan_empty_perms_preserves_scan_options(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(permutations, "generate", lambda target, exclude=None: [])
    report = await run_scan(
        "example.com",
        concurrency=10,
        check_http=False,
        console=Console(quiet=True),
        show_progress=False,
        check_whois=False,
        check_dnsbl=False,
        check_ct=False,
    )
    assert report.options == ScanOptions(http=False, whois=False, dnsbl=False, ct=False)


# ---------------------------------------------------------------------------
# Security & reliability audit round 2: notify, watch, classifiers, pinning,
# redirect handling, RDAP NaN Retry-After, config weights, triage rescan
# ---------------------------------------------------------------------------


def test_webhook_markdown_sanitizes_urls_mentions_and_backticks() -> None:
    """Attacker-controlled titles/redirects in chat alerts must be defanged and mention-safe."""
    diff = ReportDiff(
        target="example.com",
        new_domains=[],
        modified_domains=[
            DomainDiff(
                domain="examp1e.com",
                status="modified",
                risk_level=RiskLevel.CRITICAL,
                risk_score=95,
                changes=[
                    "Redirect changed: none → https://evil.test/login",
                    "Page title changed: none → @everyone <!channel> `click` http://phish.org\n# x",
                ],
            )
        ],
    )
    slack_text = build_webhook_payload(diff, fmt="slack")["text"]
    discord_text = build_webhook_payload(diff, fmt="discord")["content"]
    for text in (slack_text, discord_text):
        assert "https://evil.test" not in text
        assert "http://phish.org" not in text
        assert "hxxps://evil[.]test/login" in text
        assert "hxxp://phish[.]org" in text
        assert "@everyone" not in text
        assert "<!channel>" not in text
        assert "\n# x" not in text


@pytest.mark.asyncio
async def test_send_webhook_redacts_secret_token_in_warning_logs(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Secret tokens in Slack/Discord webhook paths must never appear in warning logs."""
    secret_url = "https://hooks.slack.com/services/T000/B000/SUPER_SECRET_TOKEN_123"
    diff = ReportDiff(
        target="example.com",
        new_domains=[
            DomainDiff(
                domain="examp1e.com",
                status="new_threat",
                risk_level=RiskLevel.HIGH,
                risk_score=80,
            )
        ],
    )

    def fail_http(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(500, text="err")

    def raise_err(_req: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused")

    with caplog.at_level(logging.WARNING, logger="otacon.notify"):
        async with httpx.AsyncClient(transport=httpx.MockTransport(fail_http)) as client:
            assert not await send_webhook(secret_url, diff, client=client)
        async with httpx.AsyncClient(transport=httpx.MockTransport(raise_err)) as client:
            assert not await send_webhook(secret_url, diff, client=client)

    combined = "\n".join(rec.getMessage() for rec in caplog.records)
    assert "SUPER_SECRET_TOKEN_123" not in combined
    assert "https://hooks.slack.com/<redacted>" in combined


def test_watch_skips_degraded_snapshot_as_baseline_and_survives_domain_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A degraded DNS-outage cycle must not cause false-positive NEW alerts on recovery."""
    db_file = tmp_path / "watch_audit.db"
    webhook_calls: list[ReportDiff] = []

    healthy_report = ScanReport(
        target="example.com",
        total_permutations=5,
        results=[
            DomainResult(
                domain="known-threat.com",
                kind=PermutationType.COMBO,
                resolves=True,
                has_mx=True,
                risk_score=85,
                risk_level=RiskLevel.CRITICAL,
            )
        ],
    )
    degraded_empty = ScanReport(
        target="example.com",
        total_permutations=5,
        dns_queries=10,
        dns_failures=8,
        results=[],
    )
    cycle_reports = [healthy_report, degraded_empty, healthy_report]

    async def fake_run_scan(domain: str, *_args: Any, **_kwargs: Any) -> ScanReport:
        if domain == "broken.example":
            raise RuntimeError("transient resolver crash")
        return cycle_reports.pop(0)

    async def fake_send_webhook(_url: str, diff: ReportDiff, **_kwargs: Any) -> bool:
        webhook_calls.append(diff)
        return True

    monkeypatch.setattr("otacon.cli.commands.watch._run_scan", fake_run_scan)
    monkeypatch.setattr("otacon.cli.commands.watch.send_webhook", fake_send_webhook)

    runner = CliRunner()
    args = [
        "watch",
        "broken.example",
        "example.com",
        "--db",
        str(db_file),
        "--webhook",
        "https://hooks.slack.com/services/T/B/X",
        "--min-risk",
        "high",
    ]
    # Cycle 1: broken.example fails, example.com records healthy baseline
    assert runner.invoke(app, args).exit_code == 0
    # Cycle 2: DNS outage returns degraded empty report
    assert runner.invoke(app, args).exit_code == 0
    # Cycle 3: DNS recovers -> compared against Cycle 1 (healthy), NOT Cycle 2 (degraded)
    assert runner.invoke(app, args).exit_code == 0
    assert webhook_calls == []

    store = ScanHistoryStore(db_file)
    assert len(store.history("example.com", limit=10)) == 3
    latest_healthy = store.latest("example.com", exclude_degraded=True)
    assert latest_healthy is not None
    assert not latest_healthy.degraded


def test_watch_explicit_webhook_format_auto_overrides_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = tmp_path / "otacon.toml"
    cfg.write_text('[notify]\nformat = "slack"\n', encoding="utf-8")
    db_file = tmp_path / "fmt.db"
    seen_formats: list[str] = []

    async def fake_run_scan(*_a: Any, **_k: Any) -> ScanReport:
        return ScanReport(
            target="example.com",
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

    async def fake_send_webhook(_url: str, _diff: ReportDiff, **kwargs: Any) -> bool:
        seen_formats.append(str(kwargs.get("fmt")))
        return True

    monkeypatch.setattr("otacon.cli.commands.watch._run_scan", fake_run_scan)
    monkeypatch.setattr("otacon.cli.commands.watch.send_webhook", fake_send_webhook)

    res = CliRunner().invoke(
        app,
        [
            "watch",
            "example.com",
            "--config",
            str(cfg),
            "--db",
            str(db_file),
            "--webhook",
            "https://siem.corp.local/hook",
            "--webhook-format",
            "auto",
            "--alert-on-baseline",
        ],
    )
    assert res.exit_code == 0
    assert seen_formats == ["auto"]


def test_classifiers_block_title_evasion_on_hotlinks_and_dnsbl() -> None:
    """Hotlinking brand assets blocks sinkhole title evasion; DNSBL blocks parking evasion."""
    hotlink_res = DomainResult(
        domain="evil-brand.com",
        kind=PermutationType.COMBO,
        resolves=True,
        hotlinks_target=True,
        page_title="CERT.PL Sinkhole",
    )
    assert is_sinkhole(hotlink_res) is False

    dnsbl_res = DomainResult(
        domain="evil-dbl.com",
        kind=PermutationType.COMBO,
        resolves=True,
        dnsbl_listed=True,
        dnsbl_source="Spamhaus DBL (phishing)",
        page_title="Domain for sale - Sedo",
        server_header="sedo",
    )
    assert is_parked(dnsbl_res) is False


def test_scoring_weights_rejects_bool_and_cli_reports_bad_toml_scoring(tmp_path: Path) -> None:
    with pytest.raises(TypeError, match="not bool"):
        ScoringWeights({"points_mx": True})

    cfg = tmp_path / "otacon.toml"
    cfg.write_text('domains = ["example.com"]\n\n[scoring]\npoints_mx = "oops"\n', encoding="utf-8")
    res = CliRunner().invoke(app, ["scan", "--config", str(cfg)])
    assert res.exit_code != 0
    assert "invalid [scoring] overrides" in res.output


@pytest.mark.asyncio
async def test_pinned_network_backend_normalizes_case_and_trailing_dot() -> None:
    captured: list[tuple[str, int]] = []

    class _FakeDelegate:
        async def connect_tcp(self, host: str, port: int, **_kwargs: Any) -> str:
            captured.append((host, port))
            return "stream"

    backend = _PinnedNetworkBackend({"example.com": "93.184.216.34"})
    backend._delegate = _FakeDelegate()  # type: ignore[assignment]
    stream = await backend.connect_tcp("EXAMPLE.COM.", 443)
    assert stream == "stream"
    assert captured == [("93.184.216.34", 443)]


@pytest.mark.asyncio
async def test_probe_http_preserves_long_redirect_url_and_query_upgrade() -> None:
    """Long redirects (>200 chars) and HTTP->HTTPS redirects with query strings must be followed."""
    long_token = "a" * 240
    target_url = f"https://evil.com/login?token={long_token}"
    html_bytes = b"<html><head><title>Verify Account</title></head><body></body></html>"

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.scheme == "http" and request.url.path in ("", "/"):
            return httpx.Response(302, headers={"Location": target_url})
        if request.url.scheme == "https" and str(request.url) == target_url:
            return httpx.Response(200, stream=httpx.ByteStream(html_bytes))
        raise httpx.ConnectError("closed")

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        res = await probe_http("evil.com", client)
    assert res.status == 200
    assert res.title == "Verify Account"
    assert res.redirect is not None and len(res.redirect) == 200


@pytest.mark.asyncio
async def test_rdap_handles_nan_retry_after_header() -> None:
    calls = 0

    def handler(_req: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        if calls == 1:
            return httpx.Response(429, headers={"Retry-After": "nan"})
        return httpx.Response(
            200,
            json={"events": [{"eventAction": "registration", "eventDate": "2021-06-01T00:00:00Z"}]},
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        created = await fetch_rdap("example.com", client=client, timeout=5.0)
    assert created == datetime(2021, 6, 1, 0, 0, tzinfo=UTC)
    assert calls == 2


def test_triage_rescan_forwards_check_asn_and_target_simhash(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    init_kwargs: dict[str, Any] = {}
    score_kwargs: dict[str, Any] = {}

    class _FakeResolver:
        def __init__(self, **kwargs: Any) -> None:
            init_kwargs.update(kwargs)
            self.target_title = "Brand Portal"
            self.target_simhash = 0x123456789ABCDEF0

        async def __aenter__(self) -> _FakeResolver:
            return self

        async def __aexit__(self, *_exc: object) -> None:
            return None

        async def check_one(self, perm: Any) -> DomainResult:
            return DomainResult(domain=perm.domain, kind=perm.kind, resolves=True)

    def fake_score(res: DomainResult, target: str, **kwargs: Any) -> DomainResult:
        score_kwargs.update(kwargs)
        return res

    monkeypatch.setattr("otacon.triage.actions.Resolver", _FakeResolver)
    monkeypatch.setattr("otacon.triage.actions.scoring.score", fake_score)

    existing = DomainResult(domain="examp1e.com", kind=PermutationType.HOMOGLYPH, resolves=True)
    _rescan_result(
        existing,
        "example.com",
        True,
        Console(quiet=True),
        ScanOptions(http=True, whois=False, dnsbl=False, ct=False, asn=False),
    )
    assert init_kwargs["check_asn"] is False
    assert score_kwargs["target_simhash"] == 0x123456789ABCDEF0


def test_diff_sorts_ip_addresses_deterministically() -> None:
    old = ScanReport(
        target="example.com",
        results=[
            DomainResult(
                domain="examp1e.com",
                kind=PermutationType.TYPO,
                resolves=True,
                ip_addresses=["203.0.113.9", "198.51.100.2"],
            )
        ],
    )
    new = ScanReport(
        target="example.com",
        results=[
            DomainResult(
                domain="examp1e.com",
                kind=PermutationType.TYPO,
                resolves=True,
                ip_addresses=["203.0.113.50", "198.51.100.1"],
            )
        ],
    )
    diff = compute_diff(old, new)
    assert (
        "IP changed: 198.51.100.2, 203.0.113.9 → 198.51.100.1, 203.0.113.50"
        in diff.modified_domains[0].changes
    )
