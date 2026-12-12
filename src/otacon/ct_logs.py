"""Certificate Transparency (CT) log discovery.

Finds lookalikes the permutation rules cannot guess — ``allegro-zwroty.pl``,
``mbank-weryfikacja.com`` — by asking crt.sh for every certificate whose names
contain the brand label.

The target's *own* certificates are fetched as well, but only to exclude what
they cover. Every name sharing a certificate with the target was put there by
the target's owner, so it is their infrastructure, not an impersonation. Used
the other way round, as this module once did, it reported ``facebook.net`` and
``messenger.com`` as lookalikes of ``facebook.com`` and scored them HIGH.
"""

from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import Callable
from typing import Any

import httpx

from .net.http import USER_AGENT, read_capped_bytes
from .permutations.idn import to_ace
from .permutations.rules import split_domain
from .utils.validate import is_valid_domain, normalize_domain

_log = logging.getLogger("otacon.ct_logs")

# crt.sh answers %label% searches in seconds for most brands, but it is a free
# service under constant load; give it room before calling it unavailable.
_CRTSH_TIMEOUT = 30.0
_CRTSH_URL = "https://crt.sh/?q=%25{label}%25&output=json&exclude=expired"
_CERTSPOTTER_URL = (
    "https://api.certspotter.com/v1/issuances"
    "?domain={domain}&include_subdomains=true&expand=dns_names"
)
# %g% matches most of the internet. Below this length a label search is noise.
_MIN_LABEL = 4
# Each candidate costs a full probe; a brand with a long CT tail must not turn
# one scan into thousands of requests.
_MAX_CANDIDATES = 100
_MAX_CT_BYTES = 10 * 1024 * 1024


def _report_incomplete(on_failure: Callable[[str], None] | None, reason: str) -> None:
    if on_failure is not None:
        on_failure(reason)


def registrable(name: str) -> str:
    """Collapses a hostname to the domain someone registered (eTLD+1).

    ``login.allegro-zwroty.pl`` → ``allegro-zwroty.pl``. Multi-label suffixes
    come from the same list the permutation rules use; one that is missing
    there collapses one label too far, which only costs a missed candidate.
    """
    label, tld = split_domain(name)
    if not tld:
        return name
    return f"{label.rsplit('.', 1)[-1]}.{tld}"


def _names(raw: Any) -> set[str]:
    """Valid, normalised hostnames from one CT field (a name or a newline list)."""
    if isinstance(raw, list):
        raw = "\n".join(str(x) for x in raw)
    if not isinstance(raw, str):
        return set()
    out = set()
    for line in raw.split("\n"):
        name = normalize_domain(line.strip().lower().removeprefix("*."))
        if name and is_valid_domain(name):
            out.add(name)
    return out


def _certificate_names(
    raw: Any,
    source: str,
    on_failure: Callable[[str], None] | None,
) -> set[str]:
    """Keeps valid certificate names while reporting malformed JSON list members."""
    if not isinstance(raw, (str, list)):
        _report_incomplete(on_failure, f"{source} returned a malformed certificate entry")
        return set()
    if isinstance(raw, list):
        if any(not isinstance(name, str) for name in raw):
            _report_incomplete(on_failure, f"{source} returned a malformed certificate entry")
        raw = [name for name in raw if isinstance(name, str)]
    return _names(raw)


async def _fetch_json_capped(
    http: httpx.AsyncClient,
    url: str,
    *,
    timeout: float | None = None,
    source: str = "CT",
    on_failure: Callable[[str], None] | None = None,
) -> list[Any]:
    """Fetches a JSON list with a hard response-size cap and incomplete-scan reporting."""
    stream_fn = getattr(http, "stream", None)
    if callable(stream_fn):
        kwargs: dict[str, Any] = {"timeout": timeout} if timeout is not None else {}
        async with http.stream("GET", url, **kwargs) as resp:
            if resp.status_code != 200:
                _report_incomplete(on_failure, f"{source} returned HTTP {resp.status_code}")
                return []
            raw = await read_capped_bytes(resp, _MAX_CT_BYTES + 1)
            if len(raw) > _MAX_CT_BYTES:
                _log.debug("CT log response exceeded %d-byte cap for %s", _MAX_CT_BYTES, url)
                _report_incomplete(on_failure, f"{source} response exceeded size limit")
                return []
            data = json.loads(raw.decode("utf-8", "replace"))
    else:
        resp = await (http.get(url, timeout=timeout) if timeout is not None else http.get(url))
        if resp.status_code != 200:
            _report_incomplete(on_failure, f"{source} returned HTTP {resp.status_code}")
            return []
        data = resp.json()
    if not isinstance(data, list):
        _report_incomplete(on_failure, f"{source} returned an unexpected JSON payload")
        return []
    return data


async def _own_domains(
    http: httpx.AsyncClient, target: str, on_failure: Callable[[str], None] | None = None
) -> set[str]:
    """Registrable domains that share a certificate with *target*."""
    data = await _fetch_json_capped(
        http,
        _CERTSPOTTER_URL.format(domain=target),
        source="Certspotter",
        on_failure=on_failure,
    )
    own = {target}
    for item in data:
        names = item.get("dns_names") if isinstance(item, dict) else None
        if not isinstance(item, dict) or not isinstance(names, (str, list)):
            _report_incomplete(on_failure, "Certspotter returned a malformed certificate entry")
            continue
        own |= {registrable(n) for n in _certificate_names(names, "Certspotter", on_failure)}
    return own


async def _label_matches(
    http: httpx.AsyncClient, label: str, on_failure: Callable[[str], None] | None = None
) -> set[str]:
    """Registrable domains from every unexpired certificate naming *label*."""
    data = await _fetch_json_capped(
        http,
        _CRTSH_URL.format(label=label),
        timeout=_CRTSH_TIMEOUT,
        source="crt.sh",
        on_failure=on_failure,
    )
    found: set[str] = set()
    for item in data:
        names = item.get("name_value") if isinstance(item, dict) else None
        if not isinstance(item, dict) or not isinstance(names, (str, list)):
            _report_incomplete(on_failure, "crt.sh returned a malformed certificate entry")
            continue
        found |= {registrable(n) for n in _certificate_names(names, "crt.sh", on_failure)}
    # crt.sh matches the label anywhere, including in a subdomain of an
    # unrelated site; only a registered name carrying the brand counts.
    return {d for d in found if label in d}


async def fetch_ct_domains(
    target: str,
    timeout: float = 10.0,
    client: httpx.AsyncClient | None = None,
    on_failure: Callable[[str], None] | None = None,
    proxy: str | None = None,
) -> set[str]:
    """Lookalike domains of *target* seen in Certificate Transparency logs.

    Returns registrable domains that carry the brand label, minus the target's
    own infrastructure. Degrades to an empty set on any remote failure so a
    scan never stalls on a third-party service.
    """
    cleaned = normalize_domain(target)
    domain = to_ace(cleaned) or cleaned
    if not is_valid_domain(domain):
        return set()
    label = split_domain(domain)[0].rsplit(".", 1)[-1]
    if len(label) < _MIN_LABEL:
        _log.debug("CT discovery skipped for %s: label %r too short to search", domain, label)
        return set()

    owns_client = client is None
    http = client or httpx.AsyncClient(
        timeout=timeout,
        headers={"User-Agent": USER_AGENT},
        proxy=proxy,
    )
    operation_error: BaseException | None = None
    try:
        try:
            candidates = await _label_matches(http, label, on_failure)
        except Exception as exc:
            _log.debug("crt.sh CT lookup failed for %s: %r", label, exc)
            if on_failure is not None:
                on_failure(f"crt.sh lookup failed: {exc}")
            return set()
        if not candidates:
            return set()
        try:
            own = await _own_domains(http, domain, on_failure)
        except Exception as exc:
            # Without the exclusion list the candidates still carry the brand
            # label; the operator's allow-list covers the brand's own names.
            _log.debug("Certspotter CT lookup failed for %s: %r", domain, exc)
            if on_failure is not None:
                on_failure(f"Certspotter lookup failed: {exc}")
            own = {domain}
    except BaseException as exc:
        operation_error = exc
        raise
    finally:
        if owns_client:
            try:
                await http.aclose()
            except (Exception, asyncio.CancelledError) as close_error:
                if operation_error is None:
                    raise
                operation_error.add_note(f"CT client cleanup also failed: {close_error!r}")

    results = candidates - own
    if len(results) > _MAX_CANDIDATES:
        _report_incomplete(
            on_failure,
            f"CT candidate limit reached ({_MAX_CANDIDATES}); additional results were omitted",
        )
    return set(sorted(results)[:_MAX_CANDIDATES])


__all__ = ["fetch_ct_domains", "registrable"]
