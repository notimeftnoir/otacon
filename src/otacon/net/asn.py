"""Passive IP-to-ASN and organization enrichment via Team Cymru DNS TXT queries.

Requires no API keys and sends only standard DNS TXT lookups for public IPs:
- IPv4 ``a.b.c.d`` -> ``d.c.b.a.origin.asn.cymru.com``
- IPv6 -> reversed nibbles + ``.origin6.asn.cymru.com``
- Organization -> ``AS<num>.asn.cymru.com``
"""

from __future__ import annotations

import ipaddress
import logging
from collections.abc import Awaitable, Callable

from ..utils.validate import first_safe_ip
from .content import _strip_unsafe_chars

_log = logging.getLogger("otacon.net.asn")


def _cymru_origin_query(ip_str: str) -> str | None:
    """Builds the Team Cymru DNS origin query name for a public IPv4 or IPv6 address."""
    if first_safe_ip([ip_str]) is None:
        return None
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv4Address):
        reversed_octets = ".".join(reversed(ip.exploded.split(".")))
        return f"{reversed_octets}.origin.asn.cymru.com"
    nibbles = ".".join(reversed(ip.exploded.replace(":", "")))
    return f"{nibbles}.origin6.asn.cymru.com"


def parse_origin_txt(txt: str) -> str | None:
    """Extracts the primary ASN (e.g. ``'AS15169'``) from a Cymru origin TXT record."""
    parts = [p.strip() for p in txt.split("|")]
    if not parts or not parts[0]:
        return None
    # Multi-origin announcements appear space-separated (e.g. "15169 36040").
    first_asn = parts[0].split()[0].upper().removeprefix("AS")
    if not first_asn.isdigit():
        return None
    return f"AS{first_asn}"


def parse_org_txt(txt: str) -> str | None:
    """Extracts the sanitized organization name from a Cymru ASN TXT record."""
    parts = [p.strip() for p in txt.split("|")]
    if len(parts) < 5 or not parts[4]:
        return None
    cleaned = _strip_unsafe_chars(parts[4])
    return cleaned[:100] if cleaned else None


async def lookup_asn(
    ip_str: str,
    resolve_txt: Callable[[str], Awaitable[list[str]]],
    org_cache: dict[str, str | None] | None = None,
) -> tuple[str | None, str | None]:
    """Resolves ``(asn, asn_org)`` for *ip_str* passively via Team Cymru DNS."""
    origin_qname = _cymru_origin_query(ip_str)
    if origin_qname is None:
        return None, None
    try:
        origin_records = await resolve_txt(origin_qname)
    except Exception as exc:
        _log.debug("ASN origin lookup failed for %s: %r", ip_str, exc)
        return None, None

    asn: str | None = None
    for txt in origin_records:
        asn = parse_origin_txt(txt)
        if asn is not None:
            break
    if asn is None:
        return None, None

    if org_cache is not None and asn in org_cache:
        return asn, org_cache[asn]

    org: str | None = None
    try:
        org_records = await resolve_txt(f"{asn}.asn.cymru.com")
        for txt in org_records:
            org = parse_org_txt(txt)
            if org is not None:
                break
    except Exception as exc:
        _log.debug("ASN org lookup failed for %s: %r", asn, exc)

    if org_cache is not None:
        org_cache[asn] = org
    return asn, org


__all__ = [
    "_cymru_origin_query",
    "lookup_asn",
    "parse_org_txt",
    "parse_origin_txt",
]
