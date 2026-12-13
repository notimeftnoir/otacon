"""Concurrent network resolver coordinating DNS, TLS, HTTP, WHOIS, and threat reputation."""

from __future__ import annotations

import asyncio
import logging
import secrets
from collections.abc import Callable
from datetime import datetime
from typing import Any, Literal

import aiodns
import httpx

from ..core.models import DomainResult, Permutation
from ..permutations.idn import to_ace
from .asn import lookup_asn
from .content import _MAX_BODY_BYTES, _strip_unsafe_chars
from .dns import NULL_MX, is_negative_answer, is_timeout
from .dns import query_records as _query_dns
from .dnsbl import check_dnsbl
from .email_sec import check_email_security
from .http import (
    _REDIRECT_MAX,
    DEFAULT_HTTP_TIMEOUT,
    HTTP_DEADLINE,
    HTTPS_GRACE,
    USER_AGENT,
    HTTPProbeResult,
    probe_http,
)
from .rdap import DEFAULT_RDAP_TIMEOUT
from .security import _PinnedHTTPTransport, first_safe_ip
from .tls import probe_ssl
from .whois import fetch_domain_age

_log = logging.getLogger("otacon.net.resolver")

DEFAULT_CONCURRENCY = 50
# RDAP runs over a shared HTTPS pool and tolerates higher concurrency than
# rate-limited port-43 WHOIS servers.
_RDAP_CONCURRENCY = 32
_WHOIS_CONCURRENCY = 8
# Dead-network circuit breaker: stop doubling timeouts with the no-EDNS retry
# after consecutive queries where both resolvers time out, until DNS recovers.
_DOUBLE_TIMEOUT_CIRCUIT = 5
# HTTP + HTTPS raced, plus one favicon fetch on a 2xx.
_CONNECTIONS_PER_PROBE = 3
_DNS_TIMEOUT = 3.0
# Home routers and VPN resolvers drop UDP queries under a burst; with a single
# try every drop became a failure (50-60% of a -c 50 scan). c-ares re-sends a
# query only on timeout, so negative answers stay one round trip.
_DNS_TRIES = 3
# Safety net over c-ares' own retries, not a per-try limit: it must outlast
# every try (c-ares doubles the timeout on each round) or the retries never run.
_DNS_DEADLINE = _DNS_TIMEOUT * (2**_DNS_TRIES - 1)
_HTTP_TIMEOUT = DEFAULT_HTTP_TIMEOUT
_HTTP_DEADLINE = HTTP_DEADLINE
_HTTPS_GRACE = HTTPS_GRACE


class Resolver:
    """Orchestrates asynchronous network checks over domain permutations."""

    def __init__(
        self,
        concurrency: int = DEFAULT_CONCURRENCY,
        check_http: bool = True,
        target: str = "",
        check_whois: bool = True,
        check_dnsbl: bool = True,
        nameservers: list[str] | None = None,
        check_asn: bool = True,
        proxy: str | None = None,
    ) -> None:
        self._concurrency = concurrency
        self._sem = asyncio.Semaphore(concurrency)
        self._http_sem = asyncio.Semaphore(concurrency)
        self._tls_sem = asyncio.Semaphore(concurrency)
        self._rdap_sem = asyncio.Semaphore(_RDAP_CONCURRENCY)
        self._whois_sem = asyncio.Semaphore(_WHOIS_CONCURRENCY)
        self._rdap_tld_cache: dict[str, str] = {}
        self._asn_ip_cache: dict[str, tuple[str | None, str | None]] = {}
        self._asn_org_cache: dict[str, str | None] = {}
        ns_kwargs: dict[str, Any] = {"nameservers": list(nameservers)} if nameservers else {}
        self._nameservers: tuple[str, ...] = tuple(nameservers) if nameservers else ()
        self._dns = aiodns.DNSResolver(timeout=_DNS_TIMEOUT, tries=_DNS_TRIES, **ns_kwargs)
        # Same resolver without EDNS0 (flags=0), asked only after a timeout.
        # Some home routers silently drop EDNS queries for certain names
        # (example.com A: 0/5 with EDNS, 5/5 without) while answering plain
        # ones, so the scan read as degraded on a network that works.
        self._dns_no_edns = aiodns.DNSResolver(
            timeout=_DNS_TIMEOUT, tries=_DNS_TRIES, flags=0, **ns_kwargs
        )
        self._consecutive_double_timeouts = 0
        self._check_http = check_http
        self._check_whois = check_whois
        self._enable_dnsbl = check_dnsbl
        self._check_asn = check_asn
        self._proxy = proxy
        self.target = target
        self._target_title: str | None = None
        self._target_favicon_hash: int | None = None
        self._target_simhash: int | None = None
        self._http: httpx.AsyncClient | None = None
        self._rdap: httpx.AsyncClient | None = None
        self._wildcard_task: asyncio.Task[frozenset[str]] | None = None
        self._ip_pins: dict[str, str] = {}
        # Health of the DNS layer itself. Every swallowed lookup error here used
        # to be indistinguishable from "this domain does not exist", which is how
        # a library break shipped as a confident all-clear.
        self.dns_queries = 0
        self.dns_failures = 0
        # Same reasoning one level up: a probe that raises returns a blank
        # result, which reads as "nothing registered here" rather than
        # "this was never answered". Counted so the report can say so.
        self.probe_failures = 0
        # True once a reputation list declined to answer rather than
        # saying the domain was clean. See net.dnsbl._REFUSAL_PREFIX.
        self.dnsbl_refused = False
        self.dnsbl_unavailable = False
        self.ct_unavailable = False

    async def _fetch_target_title(self) -> str | None:
        """Fetches page title and favicon hash of the target domain for cloned-site detection."""
        try:
            target_host = to_ace(self.target) or self.target
            ips = await self._resolve_a(target_host)
            _, http_res = await self._probe(target_host, ips)
            self._target_favicon_hash = getattr(http_res, "favicon_hash", None)
            self._target_simhash = getattr(http_res, "html_simhash", None)
            title = http_res[3]
            return str(title) if isinstance(title, str) else None
        except Exception as exc:
            _log.debug("Failed to fetch target domain '%s' title: %r", self.target, exc)
            return None

    async def __aenter__(self) -> Resolver:
        try:
            # A probe opens three connections, not one: probe_http races HTTP and
            # HTTPS, and a 2xx answer fetches the favicon as well. Sized at
            # `concurrency` the pool was a third of what the semaphore admits, so
            # probes queued for a slot — and at the pool timeout the PoolTimeout
            # read as "this host serves nothing".
            pool = self._concurrency * _CONNECTIONS_PER_PROBE
            limits = httpx.Limits(max_connections=pool, max_keepalive_connections=pool)
            transport: httpx.AsyncHTTPTransport
            if self._proxy:
                transport = httpx.AsyncHTTPTransport(
                    proxy=self._proxy,
                    verify=False,
                    limits=limits,
                )
            else:
                transport = _PinnedHTTPTransport(
                    self._ip_pins,
                    verify=False,
                    limits=limits,
                )
            self._http = httpx.AsyncClient(
                transport=transport,
                timeout=_HTTP_TIMEOUT,
                follow_redirects=False,
                headers={"User-Agent": USER_AGENT},
            )
            # One client for every RDAP lookup in the scan. Built per domain it
            # meant a fresh TLS handshake to rdap.org for each one, which is the
            # slowest part of a scan of a busy brand. Redirects are validated and
            # followed explicitly inside fetch_rdap() rather than blindly by httpx.
            self._rdap = httpx.AsyncClient(
                follow_redirects=False,
                timeout=DEFAULT_RDAP_TIMEOUT,
                headers={"User-Agent": USER_AGENT},
                proxy=self._proxy,
            )
            if self._check_http and self.target:
                self._target_title = await self._fetch_target_title()
            return self
        except BaseException as initialization_error:
            try:
                await self.__aexit__()
            except (Exception, asyncio.CancelledError) as cleanup_error:
                initialization_error.add_note(f"Resolver cleanup also failed: {cleanup_error!r}")
            raise

    async def __aexit__(self, *exc: object) -> None:
        primary_error = exc[1] if len(exc) > 1 and isinstance(exc[1], BaseException) else None
        failures: list[BaseException] = []
        if self._wildcard_task is not None:
            if not self._wildcard_task.done():
                self._wildcard_task.cancel()
            try:
                await asyncio.gather(self._wildcard_task, return_exceptions=True)
            except (Exception, asyncio.CancelledError) as close_error:
                failures.append(close_error)

        close_operations = [
            client.aclose for client in (self._http, self._rdap) if client is not None
        ]
        # A lookup abandoned by its timeout guard is still running inside
        # c-ares; left open, it answers later into a closed event loop
        # ("Exception ignored from cffi callback ... Event loop is closed").
        # Closing the channel cancels it while the loop is still alive.
        close_operations.extend((self._dns.close, self._dns_no_edns.close))
        for close in close_operations:
            try:
                await close()
            except (Exception, asyncio.CancelledError) as close_error:
                failures.append(close_error)

        if primary_error is not None:
            for failure in failures:
                primary_error.add_note(f"Resolver cleanup also failed: {failure!r}")
            return

        cancellation = next(
            (failure for failure in failures if isinstance(failure, asyncio.CancelledError)),
            None,
        )
        if cancellation is not None:
            for failure in failures:
                if failure is not cancellation:
                    cancellation.add_note(f"Resolver cleanup also failed: {failure!r}")
            raise cancellation

        if len(failures) == 1:
            raise failures[0]
        if failures:
            raise BaseExceptionGroup("Failed to close Resolver resources", failures)

    async def fetch_ct_domains(self) -> set[str]:
        """Discovers certificates and lookalike domains via Certificate Transparency logs."""
        from ..ct_logs import fetch_ct_domains

        return await fetch_ct_domains(
            self.target, on_failure=self._record_ct_failure, proxy=self._proxy
        )

    def _record_ct_failure(self, reason: str) -> None:
        """Marks incomplete Certificate Transparency results without breaking the scan."""
        self.ct_unavailable = True
        _log.debug("CT lookup incomplete: %s", reason)

    async def _query(
        self,
        domain: str,
        rtype: str,
        on_failure: Callable[[BaseException], None] | None = None,
    ) -> list[Any]:
        """Queries *rtype* for *domain*, counting the lookup and whether it answered.

        Every record type goes through here, so a resolver failing on MX, NS or
        TXT shows up in ``ScanReport.degraded`` just like one failing on A.
        """
        self.dns_queries += 1
        try:
            try:
                async with asyncio.timeout(_DNS_DEADLINE):
                    records = await _query_dns(self._dns, domain, rtype)
                self._consecutive_double_timeouts = 0
                return records
            except Exception as exc:
                if not is_timeout(exc):
                    self._consecutive_double_timeouts = 0
                    raise
                if self._consecutive_double_timeouts >= _DOUBLE_TIMEOUT_CIRCUIT:
                    raise
                _log.debug("%s lookup timed out for %s, retrying without EDNS", rtype, domain)
                try:
                    async with asyncio.timeout(_DNS_DEADLINE):
                        records = await _query_dns(self._dns_no_edns, domain, rtype)
                    self._consecutive_double_timeouts = 0
                    return records
                except Exception as retry_exc:
                    if is_timeout(retry_exc):
                        self._consecutive_double_timeouts += 1
                    else:
                        self._consecutive_double_timeouts = 0
                    raise
        except Exception as exc:
            if not is_negative_answer(exc):
                self.dns_failures += 1
                if on_failure is not None:
                    on_failure(exc)
            _log.debug("%s lookup failed for %s: %r", rtype, domain, exc)
            return []

    async def _query_ips(self, domain: str, rtype: Literal["A", "AAAA"]) -> list[str]:
        return [r.host for r in await self._query(domain, rtype)]

    async def _resolve_a(self, domain: str) -> list[str]:
        async with asyncio.TaskGroup() as tg:
            t4 = tg.create_task(self._query_ips(domain, "A"))
            t6 = tg.create_task(self._query_ips(domain, "AAAA"))
        return t4.result() + t6.result()

    async def _probe_wildcard(self) -> frozenset[str]:
        nonce = f"otacon-wildcard-{secrets.token_hex(8)}.com"
        ips = frozenset(await self._resolve_a(nonce))
        if ips:
            _log.debug("NXDOMAIN hijack detected: %s resolved to %s", nonce, sorted(ips))
        return ips

    async def _wildcard_ips(self) -> frozenset[str]:
        if self._wildcard_task is None:
            self._wildcard_task = asyncio.create_task(self._probe_wildcard())
        return await self._wildcard_task

    @property
    def target_title(self) -> str | None:
        return self._target_title

    @property
    def target_simhash(self) -> int | None:
        return self._target_simhash

    @property
    def dns_hijack_detected(self) -> bool:
        t = self._wildcard_task
        return bool(
            t is not None
            and t.done()
            and not t.cancelled()
            and t.exception() is None
            and t.result()
        )

    async def _resolve_mx(self, domain: str) -> list[str]:
        """Mail exchanges for *domain*, with a null MX spelled as it is published.

        c-ares hands back an empty exchange for RFC 7505's ``MX 0 .``; keeping
        it as ``NULL_MX`` lets the caller tell "no mail by declaration" from
        "a mail server is configured".
        """
        return [_strip_unsafe_chars(r.host) or NULL_MX for r in await self._query(domain, "MX")]

    async def _resolve_ns(self, domain: str) -> list[str]:
        return [_strip_unsafe_chars(r.host).lower() for r in await self._query(domain, "NS")]

    async def _check_dnsbl(self, domain: str) -> tuple[bool, str | None]:
        listed, source, refused = await check_dnsbl(
            domain,
            self._dns,
            query=self._query_dnsbl,
        )
        if refused:
            # Sticky for the whole scan: one refusal means the list is not
            # answering this host, so the report must not read as a clean bill.
            self.dnsbl_refused = True
        return listed, source

    async def _query_dnsbl(self, name: str, rtype: str) -> list[Any]:
        """Runs DNSBL lookups through the resolver's retry and health-accounting path."""
        return await self._query(name, rtype, on_failure=self._record_dnsbl_failure)

    def _record_dnsbl_failure(self, exc: BaseException) -> None:
        """Marks non-negative DNSBL lookup failures as unverified scan results."""
        self.dnsbl_unavailable = True
        _log.debug("DNSBL lookup failed: %r", exc)

    async def _resolve_txt(self, domain: str) -> list[str]:
        out: list[str] = []
        for r in await self._query(domain, "TXT"):
            txt = getattr(r, "text", "")
            if isinstance(txt, bytes):
                txt = txt.decode("utf-8", "replace")
            out.append(str(txt))
        return out

    async def _query_optional_txt(self, domain: str) -> list[str]:
        """Best-effort TXT query for optional enrichment without affecting DNS health counters."""
        try:
            async with asyncio.timeout(_DNS_TIMEOUT):
                records = await _query_dns(self._dns, domain, "TXT")
        except Exception:
            return []
        out: list[str] = []
        for r in records:
            txt = getattr(r, "text", "")
            if isinstance(txt, bytes):
                txt = txt.decode("utf-8", "replace")
            out.append(str(txt))
        return out

    async def _lookup_asn(self, ips: list[str]) -> tuple[str | None, str | None]:
        """Passively enriches the first public IP with ASN and organization name."""
        safe_ip = first_safe_ip(ips)
        if safe_ip is None:
            return None, None
        if safe_ip in self._asn_ip_cache:
            return self._asn_ip_cache[safe_ip]
        result = await lookup_asn(safe_ip, self._query_optional_txt, self._asn_org_cache)
        self._asn_ip_cache[safe_ip] = result
        return result

    async def _pin_redirect_host(self, host: str) -> bool:
        """Resolves and pins a cross-host HTTP redirect target if it has only safe public IPs."""
        key = host.lower().rstrip(".")
        if key in self._ip_pins:
            return True
        ips = await self._resolve_a(key)
        safe_ip = first_safe_ip(ips)
        if safe_ip is None:
            return False
        self._ip_pins[key] = safe_ip
        return True

    async def _check_email_security(
        self, domain: str
    ) -> tuple[bool, str | None, bool, str | None, bool]:
        return await check_email_security(domain, self._resolve_txt)

    async def _check_ssl(
        self, domain: str, ip: str
    ) -> tuple[bool, str | None, int | None, bool | None]:
        return await probe_ssl(domain, ip, timeout=_HTTP_TIMEOUT, tls_sem=self._tls_sem)

    async def _probe_http(self, domain: str) -> HTTPProbeResult:
        if self._http is None:
            raise RuntimeError("Resolver._probe_http called outside async context manager")
        return await probe_http(
            domain,
            self._http,
            deadline=_HTTP_DEADLINE,
            grace=_HTTPS_GRACE,
            target_domain=self.target,
            pin_host=self._pin_redirect_host,
        )

    async def _probe(
        self, domain: str, ips: list[str]
    ) -> tuple[tuple[bool, str | None, int | None, bool | None], HTTPProbeResult]:
        safe_ip = first_safe_ip(ips)
        if safe_ip is None:
            if ips:
                _log.debug(
                    "skipping HTTP/SSL probe for %s: no non-internal IP among %s",
                    domain,
                    ips,
                )
            return (False, None, None, None), HTTPProbeResult(None, None, None, None, False, None)

        self._ip_pins[domain.lower().rstrip(".")] = safe_ip
        async with asyncio.TaskGroup() as tg:
            t_ssl = tg.create_task(self._check_ssl(domain, safe_ip))
            t_http = tg.create_task(self._probe_http(domain))
        return t_ssl.result(), t_http.result()

    async def _fetch_whois(self, domain: str) -> tuple[datetime | None, int | None]:
        return await fetch_domain_age(
            domain,
            client=self._rdap,
            rdap_sem=self._rdap_sem,
            whois_sem=self._whois_sem,
            rdap_tld_cache=self._rdap_tld_cache,
        )

    async def _enrich_registered(
        self, domain: str, has_mx: bool
    ) -> tuple[
        list[str],
        datetime | None,
        int | None,
        bool,
        str | None,
        bool,
        str | None,
        bool,
        str | None,
        bool,
    ]:
        """Runs post-registration lookups (NS, WHOIS, DNSBL, email security) concurrently."""
        t_whois = None
        t_dnsbl = None
        t_email = None
        async with asyncio.TaskGroup() as tg:
            t_ns = tg.create_task(self._resolve_ns(domain))
            if self._check_whois:
                t_whois = tg.create_task(self._fetch_whois(domain))
            if self._enable_dnsbl:
                t_dnsbl = tg.create_task(self._check_dnsbl(domain))
            if has_mx:
                t_email = tg.create_task(self._check_email_security(domain))

        created_at, age_days = t_whois.result() if t_whois is not None else (None, None)
        dnsbl_listed, dnsbl_source = t_dnsbl.result() if t_dnsbl is not None else (False, None)
        if t_email is not None:
            has_spf, spf_record, has_dmarc, dmarc_policy, is_mail_spoofable = t_email.result()
        else:
            has_spf, spf_record, has_dmarc, dmarc_policy, is_mail_spoofable = (
                False,
                None,
                False,
                None,
                False,
            )
        return (
            t_ns.result(),
            created_at,
            age_days,
            dnsbl_listed,
            dnsbl_source,
            has_spf,
            spf_record,
            has_dmarc,
            dmarc_policy,
            is_mail_spoofable,
        )

    async def check_one(self, perm: Permutation) -> DomainResult:
        """Fully checks a single domain permutation variant against network signals."""
        try:
            # Phase 1: fast DNS discovery holds the primary concurrency slot and
            # releases it immediately so unregistered domains never queue behind
            # slow HTTP/TLS/WHOIS probes on registered hits.
            async with self._sem:
                async with asyncio.TaskGroup() as tg:
                    t_ips = tg.create_task(self._resolve_a(perm.domain))
                    t_mx = tg.create_task(self._resolve_mx(perm.domain))
                ips = t_ips.result()
                mx = t_mx.result()

                if ips:
                    wildcard = await self._wildcard_ips()
                    if wildcard and set(ips) <= wildcard:
                        _log.debug("ignoring hijacked answer for %s: %s", perm.domain, ips)
                        ips = []

            resolves = bool(ips)
            # A null MX proves somebody registered the name, but declares
            # it handles no mail — it must not score as a phishing mailbox.
            has_mx = any(exchange != NULL_MX for exchange in mx)
            is_registered = resolves or bool(mx)

            has_ssl = False
            ssl_issuer: str | None = None
            ssl_cert_age_days: int | None = None
            ssl_san_matches: bool | None = None
            http_status: int | None = None
            server_header: str | None = None
            redirects_to: str | None = None
            redirect_chain: list[str] = []
            page_title: str | None = None
            html_simhash: int | None = None
            hotlinks_target = False
            has_login_form = False
            favicon_hash: int | None = None
            favicon_matches_target = False
            ns_records: list[str] = []
            asn: str | None = None
            asn_org: str | None = None
            created_at: datetime | None = None
            age_days: int | None = None
            dnsbl_listed = False
            dnsbl_source: str | None = None
            has_spf = False
            spf_record: str | None = None
            has_dmarc = False
            dmarc_policy: str | None = None
            is_mail_spoofable = False

            # Phase 2: HTTP/TLS probing and post-registration enrichment are
            # independent once registration is established, so run them together
            # under their dedicated resource semaphores.
            if is_registered:
                t_probe = None
                t_asn = None

                async def _guarded_probe() -> tuple[
                    tuple[bool, str | None, int | None, bool | None], HTTPProbeResult
                ]:
                    async with self._http_sem:
                        return await self._probe(perm.domain, ips)

                async with asyncio.TaskGroup() as tg:
                    if resolves and self._check_http:
                        t_probe = tg.create_task(_guarded_probe())
                    t_enrich = tg.create_task(self._enrich_registered(perm.domain, has_mx))
                    if self._check_asn and ips:
                        t_asn = tg.create_task(self._lookup_asn(ips))

                if t_probe is not None:
                    (ssl_ok, issuer, cert_age, san_match), http_res = t_probe.result()
                    has_ssl = ssl_ok
                    ssl_issuer = issuer
                    ssl_cert_age_days = cert_age
                    ssl_san_matches = san_match
                    http_status = http_res[0]
                    server_header = http_res[1]
                    redirects_to = http_res[2]
                    page_title = http_res[3]
                    redirect_chain = list(getattr(http_res, "redirect_chain", []))
                    html_simhash = getattr(http_res, "html_simhash", None)
                    hotlinks_target = bool(getattr(http_res, "hotlinks_target", False))
                    has_login_form = getattr(http_res, "has_login_form", False)
                    favicon_hash = getattr(http_res, "favicon_hash", None)
                    if favicon_hash is not None and self._target_favicon_hash is not None:
                        favicon_matches_target = favicon_hash == self._target_favicon_hash

                (
                    ns_records,
                    created_at,
                    age_days,
                    dnsbl_listed,
                    dnsbl_source,
                    has_spf,
                    spf_record,
                    has_dmarc,
                    dmarc_policy,
                    is_mail_spoofable,
                ) = t_enrich.result()
                if t_asn is not None:
                    asn, asn_org = t_asn.result()

            return DomainResult(
                domain=perm.domain,
                kind=perm.kind,
                note=perm.note,
                resolves=resolves,
                ip_addresses=ips,
                has_mx=has_mx,
                mx_records=mx,
                has_ssl=has_ssl,
                ssl_issuer=ssl_issuer,
                ssl_cert_age_days=ssl_cert_age_days,
                ssl_san_matches=ssl_san_matches,
                http_status=http_status,
                server_header=server_header,
                redirects_to=redirects_to,
                redirect_chain=redirect_chain,
                page_title=page_title,
                html_simhash=html_simhash,
                hotlinks_target=hotlinks_target,
                ns_records=ns_records,
                asn=asn,
                asn_org=asn_org,
                created_at=created_at,
                age_days=age_days,
                dnsbl_listed=dnsbl_listed,
                dnsbl_source=dnsbl_source,
                has_spf=has_spf,
                spf_record=spf_record,
                has_dmarc=has_dmarc,
                dmarc_policy=dmarc_policy,
                is_mail_spoofable=is_mail_spoofable,
                favicon_hash=favicon_hash,
                favicon_matches_target=favicon_matches_target,
                has_login_form=has_login_form,
            )
        except Exception as exc:
            self.probe_failures += 1
            _log.debug("check_one failed for %s: %r", perm.domain, exc)
            return DomainResult(domain=perm.domain, kind=perm.kind, note=perm.note)


__all__ = [
    "DEFAULT_CONCURRENCY",
    "_DNS_TIMEOUT",
    "_HTTPS_GRACE",
    "_HTTP_DEADLINE",
    "_HTTP_TIMEOUT",
    "_MAX_BODY_BYTES",
    "_REDIRECT_MAX",
    "Resolver",
]
