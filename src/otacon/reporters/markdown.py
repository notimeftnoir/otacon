"""Markdown report generation for tickets, GitHub issues, and documentation."""

from __future__ import annotations

from ..core.models import ScanReport
from ..core.types import RiskLevel
from ..scoring.engine import count_fresh, get_age_fresh_days
from ._summary import count_risk_levels, scan_limitations
from .console import _signals


def _md_code(value: str) -> str:
    """Formats untrusted text as a Markdown inline code span safe inside GFM tables."""
    clean = value.replace("\r", "").replace("\n", " ").replace("|", "\\|")
    fence = "`"
    while fence in clean:
        fence += "`"
    if clean.startswith("`") or clean.endswith("`"):
        return f"{fence} {clean} {fence}"
    return f"{fence}{clean}{fence}"


def _verdict_banner_md(report: ScanReport) -> str:
    """Plain-text verdict summary line for markdown documents."""
    if report.degraded:
        return "⚠ **Inconclusive — scan results may be incomplete**"

    registered = report.registered
    if not registered:
        return f"✓ **clean** — {report.total_permutations} permutations checked, none registered"

    threats = report.threats
    crit_count = count_risk_levels(threats)[RiskLevel.CRITICAL]
    mx_count = sum(1 for r in registered if r.has_mx)
    fresh_days = get_age_fresh_days()
    fresh_count = count_fresh(registered)
    icon = "⚠" if crit_count else "●"
    return (
        f"{icon} **{len(registered)} registered** · "
        f"crit: {crit_count} · mx: {mx_count} · fresh <{fresh_days}d: {fresh_count}"
    )


def to_markdown(report: ScanReport) -> str:
    """Generates a Markdown threat report ready to paste into documentation or tickets."""
    lines: list[str] = [
        "# Otacon — domain impersonation report",
        "",
        _verdict_banner_md(report),
        "",
        f"**Target:** {_md_code(report.target)}  ",
        f"**Date:** {report.started_at:%Y-%m-%d %H:%M %Z}  ",
        f"**Permutations checked:** {report.total_permutations}  ",
        f"**Registered variants:** {len(report.registered)}",
    ]
    if report.degraded:
        lines += ["", *(f"- {reason}" for reason in scan_limitations(report))]
    lines.append("")

    threats = report.threats
    if not threats:
        lines.append(
            "No suspicious registered variants were observed in completed checks."
            if report.degraded
            else "No suspicious registered variants detected."
        )
        return "\n".join(lines)

    lines += [
        "## Detected threats",
        "",
        "| Domain | Type | Risk | Signals |",
        "|---|---|---|---|",
    ]
    for r in threats:
        lines.append(
            f"| {_md_code(r.domain)} | {r.kind.value} | "
            f"{r.risk_score} ({r.risk_level.value}) | {_signals(r)} |"
        )

    return "\n".join(lines)


__all__ = ["_verdict_banner_md", "to_markdown"]
