"""SARIF 2.1.0 report generation for GitHub Code Scanning, CI/CD, and SIEM ingestion."""

from __future__ import annotations

import hashlib
import json
from typing import Any

from ..core.models import DomainResult, ScanReport
from ..core.types import PermutationType, RiskLevel

_SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_SARIF_VERSION = "2.1.0"
_TOOL_URI = "https://github.com/notimeftnoir/otacon"

_SARIF_LEVEL: dict[RiskLevel, str] = {
    RiskLevel.CRITICAL: "error",
    RiskLevel.HIGH: "error",
    RiskLevel.MEDIUM: "warning",
    RiskLevel.LOW: "note",
    RiskLevel.SAFE: "none",
}


def _rule_descriptor(kind: PermutationType) -> dict[str, Any]:
    """Builds a SARIF reportingDescriptor for one lookalike technique."""
    return {
        "id": f"otacon/{kind.value}",
        "name": f"DomainImpersonation_{kind.name}",
        "shortDescription": {"text": f"Lookalike domain detected via {kind.value}"},
        "helpUri": _TOOL_URI,
        "properties": {
            "tags": ["security", "domain-impersonation", "phishing", kind.value],
        },
    }


def _result_entry(target: str, res: DomainResult) -> dict[str, Any]:
    """Converts a single scored threat DomainResult into a SARIF 2.1.0 result object."""
    defanged = res.domain.replace(".", "[.]")
    fingerprint = hashlib.sha256(f"{target}:{res.domain}".encode()).hexdigest()[:32]
    extras: list[str] = []
    if res.asn:
        extras.append(f"{res.asn} ({res.asn_org})" if res.asn_org else res.asn)
    if res.cluster_id:
        extras.append(res.cluster_id)
    extra_suffix = f" [{' · '.join(extras)}]" if extras else ""
    reasons = "; ".join(res.risk_reasons[:4]) if res.risk_reasons else res.kind.value
    message = (
        f"Lookalike domain {defanged} impersonating {target.replace('.', '[.]')} "
        f"(risk {res.risk_score}/100, {res.risk_level.value}){extra_suffix}: {reasons}"
    )
    return {
        "ruleId": f"otacon/{res.kind.value}",
        "level": _SARIF_LEVEL[res.risk_level],
        "message": {"text": message},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": f"domains/{target}"},
                },
                "logicalLocations": [
                    {
                        "name": res.domain,
                        "fullyQualifiedName": res.domain,
                        "kind": "domain",
                    }
                ],
            }
        ],
        "partialFingerprints": {"primaryLocationLineHash": fingerprint},
        "properties": {
            "security-severity": f"{res.risk_score / 10:.1f}",
            "target": target,
            "domain": res.domain,
            "defangedDomain": defanged,
            "technique": res.kind.value,
            "riskScore": res.risk_score,
            "riskLevel": res.risk_level.value,
            "ipAddresses": list(res.ip_addresses),
            "mxRecords": list(res.mx_records),
            "nsRecords": list(res.ns_records),
            "asn": res.asn,
            "asnOrg": res.asn_org,
            "clusterId": res.cluster_id,
            "redirectsTo": res.redirects_to,
            "redirectChain": list(res.redirect_chain),
            "hotlinksTarget": res.hotlinks_target,
            "contentSimilarity": res.content_similarity,
            "riskReasons": list(res.risk_reasons),
        },
    }


def _build_run(reports: list[ScanReport]) -> dict[str, Any]:
    """Builds a SARIF 2.1.0 run object from one or more ScanReports."""
    from .. import __version__

    results: list[dict[str, Any]] = []
    used_kinds: set[PermutationType] = set()
    degraded_targets: list[str] = []

    for report in reports:
        if report.degraded:
            degraded_targets.append(report.target)
        for threat in report.threats:
            used_kinds.add(threat.kind)
            results.append(_result_entry(report.target, threat))

    rules = [_rule_descriptor(k) for k in PermutationType if k in used_kinds]
    return {
        "tool": {
            "driver": {
                "name": "Otacon",
                "version": __version__,
                "informationUri": _TOOL_URI,
                "rules": rules,
            }
        },
        "results": results,
        "properties": {
            "targets": [r.target for r in reports],
            "degradedTargets": degraded_targets,
            "clusters": {r.target: r.clusters for r in reports if r.clusters},
        },
    }


def to_sarif(report: ScanReport) -> str:
    """Serializes a single ScanReport to a SARIF 2.1.0 JSON string."""
    payload = {
        "$schema": _SARIF_SCHEMA,
        "version": _SARIF_VERSION,
        "runs": [_build_run([report])],
    }
    return json.dumps(payload, indent=2)


def aggregate_sarif(reports: dict[str, ScanReport]) -> str:
    """Serializes multiple ScanReports into one SARIF 2.1.0 JSON document."""
    payload = {
        "$schema": _SARIF_SCHEMA,
        "version": _SARIF_VERSION,
        "runs": [_build_run(list(reports.values()))],
    }
    return json.dumps(payload, indent=2)


__all__ = ["aggregate_sarif", "to_sarif"]
