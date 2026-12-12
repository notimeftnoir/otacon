"""Shared report summary calculations."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable

from ..core.models import DEGRADED_RATIO, DomainResult, ScanReport
from ..core.types import RiskLevel


def count_risk_levels(results: Iterable[DomainResult]) -> dict[RiskLevel, int]:
    """Counts results by risk level, including zero-count levels."""
    counts = Counter(result.risk_level for result in results)
    return {level: counts[level] for level in RiskLevel}


def scan_limitations(report: ScanReport) -> list[str]:
    """Explains which checks make a scan report incomplete."""
    limitations: list[str] = []
    if report.dnsbl_refused:
        limitations.append("Reputation-list providers refused the query; DNSBL was not verified.")
    if report.dnsbl_unavailable:
        limitations.append("A reputation-list lookup failed; DNSBL results may be incomplete.")
    if report.ct_unavailable:
        limitations.append("Certificate Transparency results may be incomplete.")
    if report.dns_queries and report.dns_failure_ratio >= DEGRADED_RATIO:
        limitations.append(
            f"{report.dns_failures} of {report.dns_queries} DNS lookups failed "
            f"({round(report.dns_failure_ratio * 100)}%); "
            "a domain shown as unregistered may simply not have been checked."
        )
    if report.results and report.probe_failure_ratio >= DEGRADED_RATIO:
        limitations.append(
            f"{report.probe_failures} of {len(report.results)} domain probes failed."
        )
    if not limitations and report.degraded:
        limitations.append("Some scan checks did not complete.")
    return limitations


__all__ = ["count_risk_levels", "scan_limitations"]
