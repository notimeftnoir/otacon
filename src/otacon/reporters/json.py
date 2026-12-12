"""JSON serialization and aggregate export formatting."""

from __future__ import annotations

import json
from datetime import UTC, datetime

from ..core.models import ScanReport
from ..core.types import RiskLevel
from ._summary import count_risk_levels


def to_json(report: ScanReport) -> str:
    """Serializes the full ScanReport to formatted JSON."""
    return report.model_dump_json(indent=2)


def aggregate_json(reports: dict[str, ScanReport]) -> str:
    """Serializes multiple scan reports into an aggregate JSON object with summary statistics."""
    registered = [result for report in reports.values() for result in report.registered]
    counts = count_risk_levels(registered)
    payload = {
        "scanned_at": datetime.now(UTC).isoformat(),
        "domains": {
            domain: json.loads(report.model_dump_json()) for domain, report in reports.items()
        },
        "summary": {
            "total_registered": len(registered),
            "critical": counts[RiskLevel.CRITICAL],
            "high": counts[RiskLevel.HIGH],
            "medium": counts[RiskLevel.MEDIUM],
            "low": counts[RiskLevel.LOW],
        },
    }
    return json.dumps(payload, indent=2)


__all__ = ["aggregate_json", "to_json"]
