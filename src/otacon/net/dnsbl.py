"""Passive DNSBL (Spamhaus DBL & SURBL) reputation lookups."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable
from typing import Any

from .dns import is_negative_answer
from .dns import query_records as _query_dns

_log = logging.getLogger("otacon.net.dnsbl")

_SPAMHAUS_CATEGORIES: dict[str, str] = {
    "127.0.1.2": "Spamhaus DBL (spam)",
    "127.0.1.4": "Spamhaus DBL (phishing)",
    "127.0.1.5": "Spamhaus DBL (malware)",
    "127.0.1.6": "Spamhaus DBL (botnet C2)",
    "127.0.1.102": "Spamhaus DBL (abused spam)",
    "127.0.1.104": "Spamhaus DBL (abused phishing)",
    "127.0.1.105": "Spamhaus DBL (abused malware)",
    "127.0.1.106": "Spamhaus DBL (abused botnet C2)",
}

# Spamhaus does not answer "not listed" when it declines to answer at all: it
# returns an address in 127.255.255.0/24 — .252 a typing error in the zone name,
# .254 a query arriving via a public resolver, .255 too many queries. Matched
# only against the 127.0.1.x listings, a refusal looked exactly like a clean
# domain, so a scan from 1.1.1.1 or 8.8.8.8 — which the hijack warning itself
# recommends — silently scored every listed lookalike as having no reputation
# hit, and the DBL is the heaviest single weight in the scoring.
_REFUSAL_PREFIX = "127.255.255."


async def _check_spamhaus(
    domain: str, query_fn: Callable[[str], Awaitable[list[Any]]]
) -> tuple[bool, str | None, bool]:
    """Queries Spamhaus DBL for *domain*."""
    dbl_query = f"{domain}.dbl.spamhaus.org"
    try:
        records = await query_fn(dbl_query)
        for r in records:
            ip = getattr(r, "host", str(r))
            if ip.startswith(_REFUSAL_PREFIX):
                _log.warning(
                    "Spamhaus DBL declined the query for %s (%s) — reputation not checked."
                    " Scan with a resolver that is not a large public one.",
                    domain,
                    ip,
                )
                return False, None, True
            if ip.startswith("127.0.1."):
                return True, _SPAMHAUS_CATEGORIES.get(ip, "Spamhaus DBL (listed)"), False
    except Exception as exc:
        _log.debug("DBL lookup failed for %s: %r", domain, exc)
    return False, None, False


async def _check_surbl(
    domain: str, query_fn: Callable[[str], Awaitable[list[Any]]]
) -> tuple[bool, str | None, bool]:
    """Queries SURBL multi-list for *domain*."""
    surbl_query = f"{domain}.multi.surbl.org"
    try:
        records = await query_fn(surbl_query)
        for r in records:
            ip = getattr(r, "host", str(r))
            # SURBL returns 127.0.0.1 (bit 1) when queries are blocked/over quota.
            if ip.startswith(_REFUSAL_PREFIX) or ip == "127.0.0.1":
                _log.warning("SURBL declined the query for %s (%s)", domain, ip)
                return False, None, True
            if ip.startswith("127.0.0.") and ip not in ("127.0.0.254", "127.0.0.255"):
                return True, "SURBL (listed)", False
    except Exception as exc:
        _log.debug("SURBL lookup failed for %s: %r", domain, exc)
    return False, None, False


async def check_dnsbl(
    domain: str,
    dns_resolver: Any,
    timeout: float = 3.0,
    on_query: Callable[[], None] | None = None,
    on_failure: Callable[[BaseException], None] | None = None,
    query: Callable[[str, str], Awaitable[list[Any]]] | None = None,
) -> tuple[bool, str | None, bool]:
    """Queries Spamhaus DBL and SURBL concurrently for *domain*.

    Returns (listed, source, refused). ``refused`` is True when a list declined
    to answer, which is not the same as the domain being clean.
    """

    async def _query(name: str) -> list[Any]:
        try:
            if query is not None:
                return await query(name, "A")
            if on_query is not None:
                on_query()
            async with asyncio.timeout(timeout):
                return await _query_dns(dns_resolver, name, "A")
        except Exception as exc:
            if on_failure is not None and not is_negative_answer(exc):
                on_failure(exc)
            raise

    (
        (dbl_listed, dbl_src, dbl_refused),
        (surbl_listed, surbl_src, surbl_refused),
    ) = await asyncio.gather(
        _check_spamhaus(domain, _query),
        _check_surbl(domain, _query),
    )
    refused = dbl_refused or surbl_refused
    if dbl_listed:
        return True, dbl_src, refused
    if surbl_listed:
        return True, surbl_src, refused
    return False, None, refused


__all__ = ["_REFUSAL_PREFIX", "check_dnsbl"]
