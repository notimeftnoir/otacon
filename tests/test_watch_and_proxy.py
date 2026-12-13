"""Tests for --proxy, SQLite scan history, webhook notifications, and `otacon watch`."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from typer.testing import CliRunner

from otacon.cli import app
from otacon.config import load_config, parse_proxy_url, parse_webhook_url
from otacon.core.models import DomainResult, ScanReport
from otacon.core.types import PermutationType, RiskLevel
from otacon.diff import DomainDiff, ReportDiff
from otacon.history import ScanHistoryStore
from otacon.net.resolver import Resolver
from otacon.net.security import _PinnedHTTPTransport
from otacon.notify import (
    build_webhook_payload,
    detect_webhook_format,
    filter_alertable_diff,
    send_webhook,
)

# ---------------------------------------------------------------------------
# 1. Proxy & Webhook URL validation + config integration
# ---------------------------------------------------------------------------


def test_parse_proxy_and_webhook_urls() -> None:
    assert parse_proxy_url("http://127.0.0.1:8080") == "http://127.0.0.1:8080"
    assert parse_proxy_url(" https://proxy.corp.local:3128 ") == "https://proxy.corp.local:3128"
    assert parse_proxy_url(None) is None
    assert parse_proxy_url("   ") is None
    for bad in ("ftp://127.0.0.1:21", "file:///etc/passwd", "http://bad host:80", "http://:80"):
        with pytest.raises(ValueError):
            parse_proxy_url(bad)
        with pytest.raises(ValueError):
            parse_webhook_url(bad)


def test_load_config_reads_proxy_and_notify_section(tmp_path: Path) -> None:
    cfg_path = tmp_path / "otacon.toml"
    cfg_path.write_text(
        """
domains = ["example.com"]
proxy = "http://127.0.0.1:8080"

[notify]
db = "state/history.db"
webhook = "https://hooks.slack.com/services/T00/B00/XXX"
format = "slack"
""",
        encoding="utf-8",
    )
    cfg = load_config(cfg_path)
    assert cfg.proxy == "http://127.0.0.1:8080"
    assert cfg.db == "state/history.db"
    assert cfg.webhook == "https://hooks.slack.com/services/T00/B00/XXX"
    assert cfg.webhook_format == "slack"


@pytest.mark.asyncio
async def test_resolver_uses_proxy_transport_when_proxy_configured() -> None:
    async with Resolver(check_http=False, proxy="http://127.0.0.1:8080") as r:
        assert r._http is not None
        assert not isinstance(r._http._transport, _PinnedHTTPTransport)
    async with Resolver(check_http=False) as r_direct:
        assert r_direct._http is not None
        assert isinstance(r_direct._http._transport, _PinnedHTTPTransport)


def test_cli_scan_forwards_proxy_and_rejects_bad_proxy(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict[str, Any] = {}

    async def fake_run_scan(domain: str, *args: Any, **kwargs: Any) -> ScanReport:
        captured["proxy"] = kwargs.get("proxy")
        return ScanReport(target=domain, total_permutations=0)

    monkeypatch.setattr("otacon.cli.commands.scan._run_scan", fake_run_scan)
    ok = CliRunner().invoke(app, ["scan", "example.com", "--proxy", "http://127.0.0.1:8080"])
    assert ok.exit_code == 0
    assert captured["proxy"] == "http://127.0.0.1:8080"

    bad = CliRunner().invoke(app, ["scan", "example.com", "--proxy", "socks4://bad"])
    assert bad.exit_code != 0


# ---------------------------------------------------------------------------
# 2. SQLite ScanHistoryStore
# ---------------------------------------------------------------------------


def test_scan_history_store_roundtrip_and_queries(tmp_path: Path) -> None:
    db = tmp_path / "nested" / "otacon.db"
    store = ScanHistoryStore(db)
    assert store.latest("example.com") is None
    assert store.list_targets() == []

    r1 = ScanReport(
        target="example.com",
        total_permutations=10,
        results=[
            DomainResult(
                domain="examp1e.com",
                kind=PermutationType.HOMOGLYPH,
                resolves=True,
                asn="AS15169",
                risk_score=40,
                risk_level=RiskLevel.MEDIUM,
            )
        ],
    )
    r2 = ScanReport(
        target="example.com",
        total_permutations=10,
        results=[
            DomainResult(
                domain="examp1e.com",
                kind=PermutationType.HOMOGLYPH,
                resolves=True,
                has_mx=True,
                risk_score=85,
                risk_level=RiskLevel.CRITICAL,
            )
        ],
    )
    id1 = store.save(r1)
    id2 = store.save(r2)
    assert id2 > id1

    latest = store.latest("WWW.Example.COM.")
    assert latest is not None
    assert latest.results[0].risk_score == 85
    assert store.list_targets() == ["example.com"]
    hist = store.history("example.com", limit=5)
    assert len(hist) == 2
    assert hist[0]["id"] == id2


def test_scan_history_store_rejects_unsafe_windows_device_name() -> None:
    with pytest.raises(ValueError, match="unsafe history database path"):
        ScanHistoryStore("CON")


# ---------------------------------------------------------------------------
# 3. Webhook notifications
# ---------------------------------------------------------------------------


def test_detect_webhook_format_and_payloads() -> None:
    assert detect_webhook_format("https://hooks.slack.com/services/A/B/C") == "slack"
    assert detect_webhook_format("https://discord.com/api/webhooks/1/tok") == "discord"
    assert detect_webhook_format("https://acme.webhook.office.com/webhookb2/x") == "teams"
    assert detect_webhook_format("https://siem.corp.local/hook") == "json"
    assert detect_webhook_format("https://siem.corp.local/hook", "slack") == "slack"

    diff = ReportDiff(
        target="example.com",
        new_domains=[
            DomainDiff(
                domain="examp1e.com",
                status="new_threat",
                risk_level=RiskLevel.CRITICAL,
                risk_score=90,
            ),
            DomainDiff(
                domain="low.com",
                status="new_threat",
                risk_level=RiskLevel.LOW,
                risk_score=20,
            ),
        ],
        modified_domains=[
            DomainDiff(
                domain="mod.com",
                status="modified",
                risk_level=RiskLevel.HIGH,
                risk_score=70,
                changes=["Mail server added"],
            )
        ],
    )
    filtered = filter_alertable_diff(diff, min_risk=RiskLevel.HIGH)
    assert [d.domain for d in filtered.new_domains] == ["examp1e.com"]
    assert [d.domain for d in filtered.modified_domains] == ["mod.com"]

    slack_payload = build_webhook_payload(filtered, fmt="slack", degraded=True)
    assert "examp1e[.]com" in slack_payload["text"]
    assert "degraded" in slack_payload["text"]

    discord_payload = build_webhook_payload(filtered, fmt="discord")
    assert "examp1e[.]com" in discord_payload["content"]

    json_payload = build_webhook_payload(filtered, fmt="json")
    assert json_payload["event"] == "otacon.watch.alert"
    assert json_payload["new_domains"][0]["defanged_domain"] == "examp1e[.]com"


@pytest.mark.asyncio
async def test_send_webhook_handles_success_and_failure() -> None:
    received: list[dict[str, Any]] = []

    def ok_handler(request: httpx.Request) -> httpx.Response:
        received.append(json.loads(request.content.decode("utf-8")))
        return httpx.Response(200, text="ok")

    def err_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, text="fail")

    diff = ReportDiff(
        target="example.com",
        new_domains=[
            DomainDiff(
                domain="examp1e.com",
                status="new_threat",
                risk_level=RiskLevel.HIGH,
                risk_score=75,
            )
        ],
    )

    async with httpx.AsyncClient(transport=httpx.MockTransport(ok_handler)) as client:
        assert await send_webhook("https://hooks.slack.com/services/a/b/c", diff, client=client)
    assert "examp1e[.]com" in received[0]["text"]

    async with httpx.AsyncClient(transport=httpx.MockTransport(err_handler)) as client:
        assert not await send_webhook("https://siem.example/hook", diff, client=client)


# ---------------------------------------------------------------------------
# 4. `otacon watch` CLI workflow
# ---------------------------------------------------------------------------


def test_cli_watch_baseline_then_alert_on_new_threat(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "watch.db"
    webhook_calls: list[tuple[str, ReportDiff]] = []

    reports = [
        # Cycle 1 (baseline): 1 existing low-risk hit
        ScanReport(
            target="example.com",
            total_permutations=5,
            results=[
                DomainResult(
                    domain="old-lookalike.com",
                    kind=PermutationType.TYPO,
                    resolves=True,
                    risk_score=20,
                    risk_level=RiskLevel.LOW,
                )
            ],
        ),
        # Cycle 2 (no changes)
        ScanReport(
            target="example.com",
            total_permutations=5,
            results=[
                DomainResult(
                    domain="old-lookalike.com",
                    kind=PermutationType.TYPO,
                    resolves=True,
                    risk_score=20,
                    risk_level=RiskLevel.LOW,
                )
            ],
        ),
        # Cycle 3 (new CRITICAL lookalike appears)
        ScanReport(
            target="example.com",
            total_permutations=5,
            results=[
                DomainResult(
                    domain="old-lookalike.com",
                    kind=PermutationType.TYPO,
                    resolves=True,
                    risk_score=20,
                    risk_level=RiskLevel.LOW,
                ),
                DomainResult(
                    domain="examp1e-login.com",
                    kind=PermutationType.COMBO,
                    resolves=True,
                    has_mx=True,
                    has_login_form=True,
                    risk_score=90,
                    risk_level=RiskLevel.CRITICAL,
                ),
            ],
        ),
    ]

    async def fake_run_scan(*_args: Any, **_kwargs: Any) -> ScanReport:
        return reports.pop(0)

    async def fake_send_webhook(url: str, diff: ReportDiff, **_kwargs: Any) -> bool:
        webhook_calls.append((url, diff))
        return True

    monkeypatch.setattr("otacon.cli.commands.watch._run_scan", fake_run_scan)
    monkeypatch.setattr("otacon.cli.commands.watch.send_webhook", fake_send_webhook)

    runner = CliRunner()
    common = [
        "watch",
        "example.com",
        "--db",
        str(db_file),
        "--webhook",
        "https://hooks.slack.com/services/T/B/X",
        "--min-risk",
        "high",
        "--fail-on-threats",
    ]

    # Cycle 1: baseline recorded silently, exit 0, no webhook
    res1 = runner.invoke(app, common)
    assert res1.exit_code == 0
    assert "Baseline recorded" in res1.output
    assert webhook_calls == []

    # Cycle 2: identical scan, exit 0, no webhook
    res2 = runner.invoke(app, common)
    assert res2.exit_code == 0
    assert webhook_calls == []

    # Cycle 3: new CRITICAL hit -> webhook delivered + exit 2
    res3 = runner.invoke(app, common)
    assert res3.exit_code == 2
    assert len(webhook_calls) == 1
    assert webhook_calls[0][1].new_domains[0].domain == "examp1e-login.com"


def test_cli_watch_quiet_and_degraded_exit_3(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "watch_deg.db"

    async def fake_degraded(*_args: Any, **_kwargs: Any) -> ScanReport:
        return ScanReport(
            target="example.com",
            total_permutations=5,
            dns_queries=10,
            dns_failures=5,
        )

    monkeypatch.setattr("otacon.cli.commands.watch._run_scan", fake_degraded)
    result = CliRunner().invoke(
        app,
        ["-q", "watch", "example.com", "--db", str(db_file), "--fail-on-threats"],
    )
    assert result.exit_code == 3
    payload = json.loads(result.output)
    assert payload["cycles"][0]["degraded"] is True
