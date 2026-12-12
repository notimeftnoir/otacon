"""Infrastructure-based campaign clustering for lookalike domains.

Groups registered, non-defensive, non-parked, non-sinkhole lookalikes that
share a public hosting IP address — a strong indicator of a coordinated
phishing or typosquatting campaign run by a single operator.
"""

from __future__ import annotations

from collections import defaultdict

from ..core.models import DomainResult
from ..utils.validate import first_safe_ip


def assign_clusters(results: list[DomainResult]) -> dict[str, list[str]]:
    """Assigns deterministic ``cluster_id`` labels to lookalikes sharing public IPs.

    Mutates ``cluster_id`` on each matching ``DomainResult`` in *results* and
    returns a mapping ``{cluster_id: [domain, ...]}`` ordered from largest
    cluster to smallest.
    """
    by_ip: dict[str, list[DomainResult]] = defaultdict(list)
    for res in results:
        res.cluster_id = None
        if not res.is_registered or res.is_sinkhole or res.is_parked or res.is_likely_defensive:
            continue
        safe_ip = first_safe_ip(res.ip_addresses)
        if safe_ip is not None:
            by_ip[safe_ip].append(res)

    groups: list[list[DomainResult]] = [
        sorted(members, key=lambda r: r.domain) for members in by_ip.values() if len(members) >= 2
    ]
    groups.sort(key=lambda members: (-len(members), members[0].domain))

    clusters: dict[str, list[str]] = {}
    for idx, members in enumerate(groups, start=1):
        cid = f"cluster-{idx}"
        domains = [m.domain for m in members]
        clusters[cid] = domains
        for member in members:
            member.cluster_id = cid
    return clusters


__all__ = ["assign_clusters"]
