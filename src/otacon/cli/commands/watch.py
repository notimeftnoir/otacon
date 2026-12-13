"""CLI ``watch`` subcommand: stateful SQLite monitoring with diffing and webhook alerts."""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from typing import Any

import typer
from rich.console import Console
from rich.markup import escape

from ..._asyncutils import run_async
from ...config import parse_nameservers, parse_proxy_url, parse_webhook_url
from ...core.models import ScanReport
from ...core.types import RiskLevel
from ...diff import ReportDiff, compute_diff, render_diff
from ...history import DEFAULT_HISTORY_DB, ScanHistoryStore
from ...notify import filter_alertable_diff, send_webhook
from ...permutations.idn import to_ace
from ...utils.validate import is_valid_domain
from ..state import _state
from .scan import (
    _load_domains,
    _load_exclusions,
    _load_project_config,
    _load_weights,
    _run_scan,
)


def _baseline_diff(report: ScanReport) -> ReportDiff:
    """Builds a synthetic diff treating every registered variant in *report* as new."""
    empty = ScanReport(
        target=report.target,
        started_at=report.started_at,
        options=report.options,
        results=[],
    )
    return compute_diff(empty, report)


def execute_watch(
    ctx: typer.Context,
    console: Console,
    domain: list[str] | None,
    domains_file: Path | None,
    db_path: Path | None,
    webhook: str | None,
    webhook_format: str,
    min_risk: str,
    alert_on_baseline: bool,
    interval: int,
    fail_on_threats: bool,
    no_http: bool,
    no_whois: bool,
    no_dnsbl: bool,
    no_ct: bool,
    no_asn: bool,
    nameserver: str | None,
    proxy: str | None,
    concurrency: int,
    exclude: str | None,
    exclude_file: Path | None,
    weights_file: Path | None,
    config_file: Path | None,
) -> None:
    """Runs stateful domain monitoring against SQLite history and delivers webhook alerts."""
    quiet = _state(ctx).quiet
    cfg = _load_project_config(config_file)

    domains = _load_domains(domain or [], domains_file)
    if not domains and cfg.domains:
        domains = _load_domains(cfg.domains, None)
    if not domains:
        console.print("[danger]Error: provide at least one domain to watch.[/danger]")
        raise typer.Exit(1)

    try:
        resolved_nameservers = (
            parse_nameservers(nameserver) if nameserver is not None else list(cfg.nameservers)
        )
        resolved_proxy = parse_proxy_url(proxy) if proxy is not None else cfg.proxy
        resolved_webhook = parse_webhook_url(webhook) if webhook is not None else cfg.webhook
        effective_db = db_path or Path(cfg.db or DEFAULT_HISTORY_DB)
        store = ScanHistoryStore(effective_db)
    except ValueError as exc:
        raise typer.BadParameter(str(exc)) from exc

    wf_source = ctx.get_parameter_source("webhook_format")
    resolved_format = (
        cfg.webhook_format if getattr(wf_source, "name", None) == "DEFAULT" else webhook_format
    )
    min_level = RiskLevel(min_risk)
    exclusions = set(cfg.exclude) | _load_exclusions(exclude, exclude_file)
    weights = _load_weights(weights_file, cfg.scoring or None)

    effective_concurrency = concurrency
    concurrency_source = ctx.get_parameter_source("concurrency")
    if cfg.concurrency is not None and getattr(concurrency_source, "name", None) == "DEFAULT":
        effective_concurrency = cfg.concurrency

    check_http = False if no_http else (cfg.check_http if cfg.check_http is not None else True)
    check_whois = False if no_whois else (cfg.check_whois if cfg.check_whois is not None else True)
    check_dnsbl = False if no_dnsbl else (cfg.check_dnsbl if cfg.check_dnsbl is not None else True)
    check_ct = False if no_ct else (cfg.check_ct if cfg.check_ct is not None else True)
    check_asn = False if no_asn else (cfg.check_asn if cfg.check_asn is not None else True)

    def _run_cycle() -> tuple[list[dict[str, Any]], bool, bool]:
        events: list[dict[str, Any]] = []
        any_alertable = False
        any_degraded = False

        for d in domains:
            ace = to_ace(d) or d
            if not is_valid_domain(ace):
                console.print(f"[warn]⚠ Skipping invalid domain: {escape(d)}[/warn]")
                any_degraded = True
                continue

            previous = store.latest(d, exclude_degraded=True) or store.latest(d)
            console.print(f"\n[brand]►[/brand] Watching [bold white]{escape(d)}[/bold white]")
            try:
                report = run_async(
                    _run_scan(
                        d,
                        effective_concurrency,
                        check_http=check_http,
                        exclude=exclusions,
                        quiet=quiet,
                        weights=weights,
                        check_whois=check_whois,
                        check_dnsbl=check_dnsbl,
                        check_ct=check_ct,
                        check_asn=check_asn,
                        nameservers=resolved_nameservers or None,
                        extra_keywords=cfg.keywords or None,
                        extra_tlds=cfg.tlds or None,
                        proxy=resolved_proxy,
                        console=console,
                    )
                )
            except Exception as exc:
                console.print(f"[warn]⚠ Error watching {escape(d)}: {escape(str(exc))}[/warn]")
                any_degraded = True
                events.append({"target": d, "error": str(exc), "degraded": True})
                continue
            store.save(report)
            if report.degraded:
                any_degraded = True

            is_baseline = previous is None
            full_diff = (
                _baseline_diff(report) if previous is None else compute_diff(previous, report)
            )
            alertable = filter_alertable_diff(full_diff, min_risk=min_level)

            should_alert = (
                alertable.has_changes if (not is_baseline or alert_on_baseline) else False
            )
            webhook_sent = False
            if should_alert:
                any_alertable = True
                if resolved_webhook:
                    webhook_sent = run_async(
                        send_webhook(
                            resolved_webhook,
                            alertable,
                            fmt=resolved_format,
                            degraded=report.degraded,
                            proxy=resolved_proxy,
                        )
                    )
                    if webhook_sent:
                        console.print("[ok]→ Webhook alert delivered.[/ok]")
                    else:
                        console.print("[warn]⚠ Webhook alert delivery failed.[/warn]")

            if is_baseline:
                console.print(
                    f"[ok]✓ Baseline recorded[/ok] for [value]{escape(d)}[/value] "
                    f"([muted]{len(report.registered)} registered[/muted])."
                )
            else:
                render_diff(full_diff, console)

            events.append(
                {
                    "target": d,
                    "baseline": is_baseline,
                    "degraded": report.degraded,
                    "registered": len(report.registered),
                    "alertable_new": len(alertable.new_domains),
                    "alertable_modified": len(alertable.modified_domains),
                    "webhook_sent": webhook_sent,
                    "diff": json.loads(full_diff.model_dump_json()),
                }
            )

        return events, any_alertable, any_degraded

    try:
        while True:
            events, any_alertable, any_degraded = _run_cycle()
            if quiet:
                sys.stdout.write(json.dumps({"cycles": events}, indent=2) + "\n")
                sys.stdout.flush()
            if interval <= 0:
                break
            console.print(f"[muted]Next watch cycle in {interval}s (Ctrl+C to stop)…[/muted]")
            time.sleep(interval)
    except KeyboardInterrupt:
        console.print("\n[muted]Watch stopped.[/muted]")
        return

    if fail_on_threats:
        if any_alertable:
            raise typer.Exit(2)
        if any_degraded:
            raise typer.Exit(3)


__all__ = ["execute_watch"]
