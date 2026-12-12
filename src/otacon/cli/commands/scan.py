"""CLI scan subcommand implementation."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import typer
from rich.console import Console
from rich.markup import escape
from rich.table import Table

from ..._asyncutils import run_async
from ...core.models import ScanReport
from ...core.types import RiskLevel
from ...engine.scanner import run_scan
from ...reporters import console as reporters
from ...reporters.csv import to_csv
from ...reporters.html import aggregate_html, to_html
from ...reporters.json import aggregate_json, to_json
from ...reporters.markdown import to_markdown
from ...scoring.config import ScoringWeights
from ...utils.validate import (
    is_valid_domain,
    normalize_domain,
    parse_domain_list,
)
from ..output import write_text_output
from ..state import _state


def _read_input_file(file: Path, label: str) -> str:
    """Reads a UTF-8 CLI input file and reports consistent argument errors."""
    try:
        return file.read_text(encoding="utf-8")
    except FileNotFoundError as exc:
        raise typer.BadParameter(f"{label} not found: {file}") from exc
    except UnicodeError as exc:
        raise typer.BadParameter(f"{label} must be valid UTF-8: {file}") from exc
    except OSError as exc:
        raise typer.BadParameter(f"cannot read {label}: {file}") from exc


def _load_exclusions(raw: str | None, file: Path | None) -> set[str]:
    out: set[str] = set()
    if raw:
        out.update(normalize_domain(d) for d in raw.split(",") if d.strip())
    if file:
        out.update(parse_domain_list(_read_input_file(file, "exclude-file")))
    return out


def _load_domains(raw: list[str], file: Path | None) -> list[str]:
    all_input: list[str] = list(raw)
    if file:
        content = _read_input_file(file, "domains-file")
        for line in content.splitlines():
            entry = line.strip()
            if entry and not entry.startswith("#"):
                all_input.append(entry)

    seen: set[str] = set()
    result: list[str] = []
    for raw_domain in all_input:
        normalised = normalize_domain(raw_domain)
        if normalised and normalised not in seen:
            seen.add(normalised)
            result.append(normalised)
    return result


def _load_weights(file: Path | None) -> ScoringWeights:
    if not file:
        return ScoringWeights()
    try:
        content = file.read_text(encoding="utf-8")
        data = json.loads(content)
        return ScoringWeights(data)
    except FileNotFoundError as exc:
        raise typer.BadParameter(f"weights-file not found: {file}") from exc
    except (json.JSONDecodeError, ValueError, TypeError, OSError) as exc:
        raise typer.BadParameter(f"cannot read/parse weights-file: {file}. Error: {exc}") from exc


async def _run_scan(
    target: str,
    concurrency: int,
    check_http: bool,
    exclude: set[str] | None = None,
    quiet: bool = False,
    weights: ScoringWeights | None = None,
    check_whois: bool = True,
    check_dnsbl: bool = True,
    check_ct: bool = True,
    console: Console | None = None,
) -> ScanReport:
    return await run_scan(
        target,
        concurrency=concurrency,
        check_http=check_http,
        console=console or Console(),
        exclude=exclude,
        weights=weights,
        show_progress=not quiet,
        check_whois=check_whois,
        check_dnsbl=check_dnsbl,
        check_ct=check_ct,
    )


def _print_next_steps(
    reports: dict[str, ScanReport],
    html_written: bool,
    ci_gated: bool,
    console: Console | None = None,
) -> None:
    active_console = console or Console()
    domain = escape(next(iter(reports)))
    found = any(r.registered for r in reports.values())
    dangerous = any(
        t.risk_level.rank >= RiskLevel.HIGH.rank for r in reports.values() for t in r.threats
    )
    tips: list[tuple[str, str]] = []
    if found and not html_written:
        tips.append(
            (f"otacon scan {domain} --html report.html", "a report to share with your team")
        )
    if dangerous:
        tips.append(("otacon", "guided mode: WHOIS, takedown notice, whitelist"))
    if not ci_gated:
        tips.append(
            (f"otacon -q scan {domain} --fail-on high", "automate it in CI or a nightly job")
        )

    grid = Table.grid(padding=(0, 2))
    for cmd, why in tips[:3]:
        grid.add_row("[brand]•[/brand]", f"[bold white]{cmd}[/bold white]", f"[muted]{why}[/muted]")
    active_console.print("[field]Next steps[/field]")
    active_console.print(grid)
    active_console.print()


def _safe_write_report(path: Path, content: str, label: str, console: Console) -> bool:
    """Writes a report payload after validating that the destination path is safe."""
    try:
        target_path = write_text_output(path, content)
    except OSError as exc:
        console.print(f"[danger]Error saving {label}: {escape(str(exc))}[/danger]")
        return False
    if target_path is None:
        console.print(
            f"[danger]Error: refusing to write to unsafe path: {escape(str(path))}[/danger]"
        )
        return False
    console.print(f"[ok]→ {label} saved:[/ok] [url]{escape(str(target_path))}[/url]")
    return True


def _write_reports(
    all_reports: dict[str, ScanReport],
    console: Console,
    *,
    json_out: Path | None,
    md_out: Path | None,
    csv_out: Path | None,
    html_out: Path | None,
) -> bool:
    """Writes requested JSON, Markdown, CSV, and HTML reports to disk.

    Returns True when every requested report was written cleanly, False if any
    write was refused or failed.
    """
    multi = len(all_reports) > 1
    single_rpt = next(iter(all_reports.values()))
    all_ok = True

    if json_out:
        content = aggregate_json(all_reports) if multi else to_json(single_rpt)
        all_ok = _safe_write_report(json_out, content, "JSON", console) and all_ok

    if md_out:
        if multi:
            console.print(
                "[muted]--markdown is not supported for multi-domain scans; "
                "use --json or --html.[/muted]"
            )
        else:
            all_ok = (
                _safe_write_report(md_out, to_markdown(single_rpt), "Markdown", console) and all_ok
            )

    if csv_out:
        if multi:
            console.print(
                "[muted]--csv is not supported for multi-domain scans; "
                "use --json or --html.[/muted]"
            )
        else:
            all_ok = _safe_write_report(csv_out, to_csv(single_rpt), "CSV", console) and all_ok

    if html_out:
        content = aggregate_html(all_reports) if multi else to_html(single_rpt)
        all_ok = _safe_write_report(html_out, content, "HTML", console) and all_ok

    return all_ok


def _enforce_fail_on(
    fail_on: str,
    all_reports: dict[str, ScanReport],
    scan_errors: list[str],
    console: Console,
) -> None:
    """Enforces CI gating thresholds, exiting 2 on threats or 3 on unverified scans."""
    threshold = RiskLevel(fail_on)
    if any(
        r.risk_level.rank >= threshold.rank for rep in all_reports.values() for r in rep.registered
    ):
        raise typer.Exit(2)
    # Nothing crossed the threshold — but a gate may only say so when the
    # scan could actually tell. A broken resolver, probes that raised, a
    # reputation list that refused to answer or a domain that was never
    # scanned all look like "nothing found", and exit 0 would turn them
    # into a green nightly build.
    unverified = scan_errors + [
        d for d, rep in all_reports.items() if rep.degraded or rep.dnsbl_refused
    ]
    if unverified:
        console.print(
            "[warn]⚠ --fail-on: could not verify "
            + escape(", ".join(unverified))
            + " — exiting 3 rather than reporting a clean result.[/warn]"
        )
        raise typer.Exit(3)


def execute_scan(
    ctx: typer.Context,
    console: Console,
    domain: list[str] | None,
    domains_file: Path | None,
    json_out: Path | None,
    md_out: Path | None,
    html_out: Path | None,
    csv_out: Path | None,
    no_http: bool,
    no_whois: bool,
    no_dnsbl: bool,
    no_ct: bool,
    concurrency: int,
    show_all: bool,
    exclude: str | None,
    exclude_file: Path | None,
    fail_on: str | None,
    weights_file: Path | None,
) -> None:
    """Executes domain scans, renders console output, exports reports, and applies CI gates."""
    quiet = _state(ctx).quiet
    domains = _load_domains(domain or [], domains_file)

    if not domains:
        console.print("[danger]Error: provide at least one domain to scan.[/danger]")
        raise typer.Exit(1)

    exclusions = _load_exclusions(exclude, exclude_file)
    weights = _load_weights(weights_file)

    all_reports: dict[str, ScanReport] = {}
    scan_errors: list[str] = []

    for d in domains:
        if not is_valid_domain(d):
            console.print(f"[warn]⚠ Skipping invalid domain: {escape(d)}[/warn]")
            scan_errors.append(d)
            continue

        console.print(f"\n[brand]►[/brand] Scanning [bold white]{escape(d)}[/bold white]")
        console.print(
            f"  [muted]{'DNS only' if no_http else 'DNS + HTTP/SSL'}"
            + (" · WHOIS off" if no_whois else " · WHOIS")
            + (" · DNSBL off" if no_dnsbl else " · DNSBL")
            + (" · CT off" if no_ct else " · CT")
            + f" · {concurrency} parallel checks"
            + (f" · whitelist: {len(exclusions)}" if exclusions else "")
            + "[/muted]"
        )

        try:
            report = run_async(
                _run_scan(
                    d,
                    concurrency,
                    check_http=not no_http,
                    exclude=exclusions,
                    quiet=quiet,
                    weights=weights,
                    check_whois=not no_whois,
                    check_dnsbl=not no_dnsbl,
                    check_ct=not no_ct,
                    console=console,
                )
            )
        except KeyboardInterrupt:
            console.print("\n[muted]Interrupted.[/muted]")
            raise typer.Exit(1) from None
        except Exception as exc:
            console.print(f"[warn]⚠ Error scanning {escape(d)}: {escape(str(exc))}[/warn]")
            scan_errors.append(d)
            continue

        reporters.render_table(report, console, show_safe=show_all)
        all_reports[d] = report

    if not all_reports:
        raise typer.Exit(1)

    if len(domains) > 1:
        reporters.render_aggregate_summary(all_reports, scan_errors, console)

    output_failed = not _write_reports(
        all_reports,
        console,
        json_out=json_out,
        md_out=md_out,
        csv_out=csv_out,
        html_out=html_out,
    )

    _print_next_steps(
        all_reports,
        html_written=bool(html_out),
        ci_gated=fail_on is not None,
        console=console,
    )

    if quiet:
        multi = len(all_reports) > 1
        payload = (
            aggregate_json(all_reports) if multi else to_json(next(iter(all_reports.values())))
        )
        sys.stdout.write(payload + "\n")

    if output_failed:
        raise typer.Exit(1)

    if fail_on is not None:
        _enforce_fail_on(fail_on, all_reports, scan_errors, console)


__all__ = [
    "_load_domains",
    "_load_exclusions",
    "_load_weights",
    "_print_next_steps",
    "_run_scan",
    "execute_scan",
]
