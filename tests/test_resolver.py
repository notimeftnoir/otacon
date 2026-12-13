"""Tests for resolver helpers (page title parsing, WHOIS dedup)."""

from __future__ import annotations

import asyncio
import ssl
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest
import respx

from otacon.core.models import Permutation
from otacon.core.types import PermutationType
from otacon.net.content import _MAX_BODY_BYTES, _parse_title
from otacon.net.http import HTTPProbeResult, probe_http, read_capped_body
from otacon.net.resolver import Resolver
from otacon.net.tls import _san_covers_host, inspect_cert


def test_parse_title_basic():
    html = "<html><head><title>Example Domain</title></head></html>"
    assert _parse_title(html) == "Example Domain"


def test_parse_title_with_attrs():
    html = '<title lang="en">Welcome Back</title>'
    assert _parse_title(html) == "Welcome Back"


def test_parse_title_collapses_whitespace():
    html = "<title>  Hello   World  </title>"
    assert _parse_title(html) == "Hello World"


def test_parse_title_truncates_to_80():
    long_title = "A" * 100
    html = f"<title>{long_title}</title>"
    result = _parse_title(html)
    assert result is not None
    assert len(result) == 80


def test_parse_title_missing_returns_none():
    html = "<html><head></head><body>No title here</body></html>"
    assert _parse_title(html) is None


def test_parse_title_empty_tag_returns_none():
    html = "<title></title>"
    assert _parse_title(html) is None


def test_parse_title_case_insensitive():
    html = "<TITLE>Uppercase Tag</TITLE>"
    assert _parse_title(html) == "Uppercase Tag"


def test_parse_title_multiline():
    html = "<title>\n  Phishing Page\n</title>"
    assert _parse_title(html) == "Phishing Page"


def test_parse_title_unescapes_html_entities():
    assert _parse_title("<title>Tom &amp; Jerry</title>") == "Tom & Jerry"
    assert _parse_title("<title>Page &#8211; Subtitle</title>") == "Page – Subtitle"  # noqa: RUF001 — en-dash is the actual character &#8211; decodes to


# ---------------------------------------------------------------------------
# _strip_unsafe_chars — control/format/line-separator chars stripped before a
# hostile page title or redirect Location is ever echoed to a terminal/report.
# ---------------------------------------------------------------------------


def test_strip_unsafe_chars_removes_c0_and_c1_control_codes():
    from otacon.net.content import _strip_unsafe_chars

    assert _strip_unsafe_chars("evil\x1b[31mred\x1b[0m") == "evil[31mred[0m"
    assert _strip_unsafe_chars("evil\x9b31mred") == "evil31mred"


def test_strip_unsafe_chars_removes_format_and_separator_chars():
    from otacon.net.content import _strip_unsafe_chars

    assert _strip_unsafe_chars("safe\u202etext") == "safetext"
    assert _strip_unsafe_chars("line1\u2028line2\u2029") == "line1line2"


def test_strip_unsafe_chars_leaves_normal_text_untouched():
    from otacon.net.content import _strip_unsafe_chars

    assert _strip_unsafe_chars("Ordinary Title – 100% safe") == "Ordinary Title – 100% safe"  # noqa: RUF001 — en-dash is deliberate, not a stray control char


def test_strip_unsafe_chars_removes_other_bidi_overrides_and_isolates():
    from otacon.net.content import _strip_unsafe_chars

    assert _strip_unsafe_chars("safe‭text") == "safetext"  # LRO
    assert _strip_unsafe_chars("safe⁦text⁩") == "safetext"  # LRI/PDI


def test_strip_unsafe_chars_keeps_joiners_and_directional_marks():
    """Cf also contains ZWJ/ZWNJ/LRM/RLM, needed to correctly shape legitimate
    Arabic/Persian/Indic-script text — those are allowlisted even though the
    rest of Cf is stripped."""
    from otacon.net.content import _strip_unsafe_chars

    assert _strip_unsafe_chars("a‌b‍c‎d‏e") == "a‌b‍c‎d‏e"


def test_strip_unsafe_chars_removes_invisible_cf_steganography_chars():
    """Cf codepoints outside the allowlist — ZERO WIDTH SPACE, BOM, and the
    Unicode "tag" block (a known vector for hiding payloads in text) — are
    stripped, not just the named bidi overrides."""
    from otacon.net.content import _strip_unsafe_chars

    assert _strip_unsafe_chars("safe​text") == "safetext"  # ZWSP
    assert _strip_unsafe_chars("safe﻿text") == "safetext"  # BOM
    assert _strip_unsafe_chars("safe\U000e0001\U000e0041text") == "safetext"  # tag chars


def test_parse_title_strips_unsafe_chars_from_extracted_title():
    html = "<title>evil\x1b[31mtitle</title>"
    assert _parse_title(html) == "evil[31mtitle"


# ---------------------------------------------------------------------------
# Body cap — a hostile server can't OOM the scanner with a giant/bomb body
# ---------------------------------------------------------------------------


class _FakeStreamResp:
    """Minimal stand-in for httpx.Response.aiter_bytes — counts bytes produced."""

    def __init__(self, total: int, chunk_size: int = 8192) -> None:
        self._total = total
        self._chunk_size = chunk_size
        self.produced = 0
        self.headers = httpx.Headers()

    async def aiter_raw(self, chunk_size: int | None = None):
        size = chunk_size or self._chunk_size
        while self.produced < self._total:
            n = min(size, self._total - self.produced)
            self.produced += n
            yield b"a" * n


@pytest.mark.asyncio
async def test_read_capped_stops_at_limit():
    # 50 MB "body" — read_capped_body must return <= cap and stop pulling early
    # (never materialising the whole thing, as with a decompression bomb).
    resp = _FakeStreamResp(50 * 1024 * 1024)
    text = await read_capped_body(resp)
    assert len(text.encode("utf-8")) <= _MAX_BODY_BYTES
    # Generation halted shortly after the cap, not after the full 50 MB.
    assert resp.produced < _MAX_BODY_BYTES + resp._chunk_size


@pytest.mark.asyncio
async def test_read_capped_small_body_intact():
    resp = _FakeStreamResp(100)
    text = await read_capped_body(resp)
    assert text == "a" * 100


@pytest.mark.asyncio
async def test_probe_http_streams_and_caps_favicon_response():
    from otacon.net.content import shodan_favicon_hash

    class _TrackingStream(httpx.AsyncByteStream):
        def __init__(self) -> None:
            self.produced = 0

        async def __aiter__(self):
            while self.produced < 50 * 1024 * 1024:
                self.produced += 8192
                yield b"f" * 8192

        async def aclose(self) -> None:
            pass

    class _BytesStream(httpx.AsyncByteStream):
        async def __aiter__(self):
            yield b'<link rel="icon" href="/favicon.ico">'

        async def aclose(self) -> None:
            pass

    favicon_stream = _TrackingStream()

    async def handler(request: httpx.Request) -> httpx.Response:
        if request.url.scheme == "https":
            raise httpx.ConnectError("HTTPS unavailable", request=request)
        if request.url.path == "/":
            return httpx.Response(200, stream=_BytesStream())
        return httpx.Response(200, stream=favicon_stream)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await probe_http("example.com", client)

    assert result.favicon_hash == shodan_favicon_hash(b"f" * _MAX_BODY_BYTES)
    assert favicon_stream.produced == _MAX_BODY_BYTES


@pytest.mark.asyncio
async def test_read_capped_body_skips_compressed_response():
    class _CompressedResponse:
        headers = httpx.Headers({"content-encoding": "gzip"})

        async def aiter_raw(self, chunk_size: int | None = None):
            raise AssertionError("compressed content must not be read or decompressed")
            yield b""

    assert await read_capped_body(_CompressedResponse()) == ""  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# WHOIS deduplication — two concurrent check_one calls → one fetch_domain_age
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_whois_lookups_share_one_rdap_client():
    """Every RDAP lookup reuses the scan's client — one TLS session, not one per domain."""
    clients = []

    async def mock_fetch(domain: str, client=None, **_kwargs):
        clients.append(client)
        return None, None

    with patch("otacon.net.resolver.fetch_domain_age", side_effect=mock_fetch):
        async with Resolver(check_http=False) as r:
            with patch.object(r, "_resolve_a", new_callable=AsyncMock, return_value=["1.2.3.4"]):
                with patch.object(r, "_resolve_mx", new_callable=AsyncMock, return_value=[]):
                    with patch.object(
                        r, "_probe_wildcard", new_callable=AsyncMock, return_value=frozenset()
                    ):
                        for name in ("paypal.com", "paypa1.com"):
                            await r.check_one(Permutation(domain=name, kind=PermutationType.TYPO))
            shared = r._rdap

    assert len(clients) == 2
    assert shared is not None
    assert all(c is shared for c in clients)


# ---------------------------------------------------------------------------
# AAAA support — IPv6-only domains must still count as resolving
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_slow_answer_within_retries_is_not_a_failure():
    # A resolver that drops the first try answers after one c-ares timeout;
    # the outer guard once cut that off at _DNS_TIMEOUT and counted a failure.
    async def slow(resolver, domain, rtype):
        await asyncio.sleep(0.02)
        return ["1.2.3.4"]

    async with Resolver() as r:
        with (
            patch("otacon.net.resolver._DNS_TIMEOUT", 0.01),
            patch("otacon.net.resolver._DNS_DEADLINE", 1.0),
            patch("otacon.net.resolver._query_dns", side_effect=slow),
        ):
            assert await r._query("example.com", "A") == ["1.2.3.4"]
        assert r.dns_failures == 0


@pytest.mark.asyncio
async def test_resolve_a_merges_a_and_aaaa():
    async def fake_query(domain: str, rtype: str):
        return ["1.2.3.4"] if rtype == "A" else ["2001:db8::1"]

    async with Resolver() as r:
        with patch.object(r, "_query_ips", side_effect=fake_query):
            ips = await r._resolve_a("example.com")
        assert ips == ["1.2.3.4", "2001:db8::1"]


@pytest.mark.asyncio
async def test_resolve_a_ipv6_only():
    async def fake_query(domain: str, rtype: str):
        return [] if rtype == "A" else ["2001:db8::1"]

    async with Resolver() as r:
        with patch.object(r, "_query_ips", side_effect=fake_query):
            ips = await r._resolve_a("example.com")
        assert ips == ["2001:db8::1"]


# ---------------------------------------------------------------------------
# NXDOMAIN-hijack canary — hijacked answers are discarded, real ones kept
# ---------------------------------------------------------------------------


def _patch_network(r: Resolver, *, resolve_ips: list[str]):
    """Patches all network calls on *r*; returns the contextmanager stack."""
    from contextlib import ExitStack

    stack = ExitStack()
    stack.enter_context(
        patch.object(r, "_resolve_a", new_callable=AsyncMock, return_value=resolve_ips)
    )
    stack.enter_context(patch.object(r, "_resolve_mx", new_callable=AsyncMock, return_value=[]))
    stack.enter_context(
        patch.object(
            r,
            "_check_ssl",
            new_callable=AsyncMock,
            return_value=(False, None, None, None),
        )
    )
    stack.enter_context(
        patch.object(
            r,
            "_probe_http",
            new=AsyncMock(return_value=HTTPProbeResult(None, None, None, None, False, None)),
        )
    )
    stack.enter_context(
        patch("otacon.net.resolver.fetch_domain_age", new=AsyncMock(return_value=(None, None)))
    )
    stack.enter_context(patch.object(r, "_lookup_asn", new=AsyncMock(return_value=(None, None))))
    stack.enter_context(patch.object(r, "_lookup_asn", new=AsyncMock(return_value=(None, None))))
    return stack


@pytest.mark.asyncio
async def test_hijacked_answer_discarded():
    perm = Permutation(domain="paypa1.com", kind=PermutationType.HOMOGLYPH)
    async with Resolver() as r:
        with _patch_network(r, resolve_ips=["198.51.100.7"]):
            # Canary resolves to the same IP — resolver hijacks NXDOMAIN.
            with patch.object(
                r,
                "_probe_wildcard",
                new_callable=AsyncMock,
                return_value=frozenset({"198.51.100.7"}),
            ):
                result = await r.check_one(perm)
        assert result.resolves is False
        assert result.ip_addresses == []
        assert result.is_registered is False


@pytest.mark.asyncio
async def test_genuine_answer_kept_despite_hijack():
    perm = Permutation(domain="paypa1.com", kind=PermutationType.HOMOGLYPH)
    async with Resolver() as r:
        with _patch_network(r, resolve_ips=["203.0.113.9"]):
            with patch.object(
                r,
                "_probe_wildcard",
                new_callable=AsyncMock,
                return_value=frozenset({"198.51.100.7"}),
            ):
                result = await r.check_one(perm)
        assert result.resolves is True
        assert result.ip_addresses == ["203.0.113.9"]


@pytest.mark.asyncio
async def test_no_hijack_keeps_answers():
    perm = Permutation(domain="paypa1.com", kind=PermutationType.HOMOGLYPH)
    async with Resolver() as r:
        with _patch_network(r, resolve_ips=["203.0.113.9"]):
            with patch.object(
                r,
                "_probe_wildcard",
                new_callable=AsyncMock,
                return_value=frozenset(),
            ):
                result = await r.check_one(perm)
        assert result.resolves is True
        assert r.dns_hijack_detected is False


@pytest.mark.asyncio
async def test_dns_hijack_detected_property():
    async with Resolver() as r:
        with patch.object(
            r,
            "_probe_wildcard",
            new_callable=AsyncMock,
            return_value=frozenset({"198.51.100.7"}),
        ):
            assert r.dns_hijack_detected is False  # canary not fired yet
            await r._wildcard_ips()
            assert r.dns_hijack_detected is True


# ---------------------------------------------------------------------------
# inspect_cert — the TLS-cert reader feeds scoring; every branch must be safe
#
# The probe handshakes with CERT_NONE (hostile lookalikes have broken certs by
# design) and CPython returns an EMPTY dict from text-form getpeercert() for
# unvalidated certs — so the reader must use the DER form. These tests build
# real DER certificates and fake an SSLObject with exact CERT_NONE semantics.
# ---------------------------------------------------------------------------


def _make_der_cert(
    issuer_cn: str | None = "Test CA",
    not_before: datetime | None = None,
    san: tuple[str, ...] | None = ("lookalike.example.com",),
) -> bytes:
    """Builds a real self-signed certificate and returns its DER bytes."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    nb = not_before or (datetime.now(UTC) - timedelta(days=2))
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "subject.example")])
    if issuer_cn is None:
        # An issuer with no CN at all — only an organizationName.
        issuer = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "No CN Org")])
    else:
        issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer_cn)])
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(nb)
        .not_valid_after(nb + timedelta(days=90))
    )
    if san:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(name) for name in san]),
            critical=False,
        )
    cert = builder.sign(key, hashes.SHA256())
    return cert.public_bytes(serialization.Encoding.DER)


def _cert_none_ssl_obj(der: bytes | None) -> MagicMock:
    """Fakes an SSLObject under CERT_NONE: dict form is empty, DER form works."""
    obj = MagicMock(spec=ssl.SSLObject)
    obj.getpeercert.side_effect = lambda binary_form=False: der if binary_form else {}
    return obj


def test_inspect_cert_none_ssl_obj():
    assert inspect_cert(None, "example.com") == (None, None, None)


def test_inspect_cert_getpeercert_raises():
    obj = MagicMock(spec=ssl.SSLObject)
    obj.getpeercert.side_effect = ssl.SSLError("boom")
    assert inspect_cert(obj, "example.com") == (None, None, None)


def test_inspect_cert_no_peer_cert():
    """binary_form=True returns None when the peer sent no certificate."""
    assert inspect_cert(_cert_none_ssl_obj(None), "example.com") == (
        None,
        None,
        None,
    )


def test_inspect_cert_malformed_der():
    obj = _cert_none_ssl_obj(b"\x30\x03garbage-not-a-certificate")
    assert inspect_cert(obj, "example.com") == (None, None, None)


def _with_negative_serial(der: bytes) -> bytes:
    """Flips the certificate's serial number negative, keeping the DER length.

    CertificateBuilder refuses non-positive serials, but they turn up in the
    wild (sloppy or hostile self-signed certs) and cryptography parses them
    with a CryptographyDeprecationWarning.
    """
    head = b"\xa0\x03\x02\x01\x02\x02"  # [0] version v3, then INTEGER tag
    i = der.index(head) + len(head) + 1  # skip the serial's length byte
    # Always 0x80: negative, and minimal DER whatever byte follows. Setting
    # just the sign bit of the random serial's first byte produced a redundant
    # 0xFF prefix about 1 run in 130, which cryptography rejects outright.
    return der[:i] + b"\x80" + der[i + 1 :]


def test_inspect_cert_negative_serial_does_not_warn():
    """A non-positive serial must not leak a CryptographyDeprecationWarning onto
    the user's terminal mid-scan; the cert signals are still extracted."""
    import warnings

    obj = _cert_none_ssl_obj(_with_negative_serial(_make_der_cert()))
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        issuer, _, san_match = inspect_cert(obj, "lookalike.example.com")
    assert issuer == "Test CA"
    assert san_match is True


def test_inspect_cert_reads_der_under_cert_none():
    """THE regression test for the cert-signal bug: under CERT_NONE the dict form
    is empty, so the signals silently blanked in production while dict-mocking
    tests stayed green. The reader must extract everything from the DER form."""
    obj = _cert_none_ssl_obj(_make_der_cert())
    issuer, age, san_match = inspect_cert(obj, "lookalike.example.com")
    assert issuer == "Test CA"
    assert age is not None
    assert san_match is True


def test_inspect_cert_full_match():
    der = _make_der_cert(
        issuer_cn="Let's Encrypt",
        not_before=datetime.now(UTC) - timedelta(days=2),
        san=("lookalike.example.com",),
    )
    issuer, age, san_match = inspect_cert(_cert_none_ssl_obj(der), "lookalike.example.com")
    assert issuer == "Let's Encrypt"
    assert age is not None and 1 <= age <= 3
    assert san_match is True


def test_inspect_cert_san_mismatch():
    der = _make_der_cert(issuer_cn="DigiCert", san=("totally-other.example",))
    issuer, _age, san_match = inspect_cert(_cert_none_ssl_obj(der), "lookalike.example.com")
    assert issuer == "DigiCert"
    assert san_match is False


def test_inspect_cert_san_wildcard_match():
    der = _make_der_cert(issuer_cn="DigiCert", san=("*.example.com",))
    _, _, san_match = inspect_cert(_cert_none_ssl_obj(der), "sub.example.com")
    assert san_match is True


def test_inspect_cert_san_wildcard_does_not_match_deep_subdomain():
    """Regression: `*.example.com` must NOT cover `a.b.example.com`.

    A wildcard matches exactly one label (RFC 6125). The old endswith() test
    let a cert for a shallow wildcard wrongly clear the SAN-mismatch signal on
    a deeper host.
    """
    der = _make_der_cert(issuer_cn="DigiCert", san=("*.example.com",))
    _, _, san_match = inspect_cert(_cert_none_ssl_obj(der), "a.b.example.com")
    assert san_match is False


@pytest.mark.parametrize(
    ("host", "name", "expected"),
    [
        ("a.example.com", "a.example.com", True),  # exact
        ("a.example.com", "*.example.com", True),  # one-label wildcard
        ("a-b.example.com", "*.example.com", True),  # hyphenated single label
        ("a.b.example.com", "*.example.com", False),  # too many labels
        ("example.com", "*.example.com", False),  # no label for the wildcard
        (".example.com", "*.example.com", False),  # empty wildcard label
        ("evil.com", "*.example.com", False),  # different suffix
        ("notexample.com", "*.example.com", False),  # suffix not on a label boundary
        ("a.example.com", "*example.com", False),  # not a leftmost-label wildcard
    ],
)
def test_san_covers_host(host, name, expected):
    assert _san_covers_host(host, name) is expected


def test_inspect_cert_no_san_extension():
    der = _make_der_cert(san=None)
    _, _, san_match = inspect_cert(_cert_none_ssl_obj(der), "x.example.com")
    assert san_match is None


def test_inspect_cert_strips_escape_sequences_from_issuer():
    """The issuer CN of a self-signed lookalike cert is attacker-controlled."""
    der = _make_der_cert(issuer_cn="Evil[2J CA")
    issuer, _, _ = inspect_cert(_cert_none_ssl_obj(der), "lookalike.example.com")
    assert issuer == "Evil[2J CA"


def test_inspect_cert_issuer_without_cn():
    der = _make_der_cert(issuer_cn=None)
    issuer, age, _ = inspect_cert(_cert_none_ssl_obj(der), "x.example.com")
    assert issuer is None
    assert age is not None  # the other signals still come through


def test_inspect_cert_future_not_before_yields_zero_age():
    """A certificate with notBefore in the future (skew) must not yield negative age."""
    from datetime import datetime, timedelta

    der = _make_der_cert(
        not_before=datetime.now(UTC) + timedelta(days=2),
    )
    _, age, _ = inspect_cert(_cert_none_ssl_obj(der), "lookalike.example.com")
    assert age == 0


# ---------------------------------------------------------------------------
# read_capped_body — the bomb defense
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_read_capped_truncates_oversized_body():
    """A response advertising 2x the cap is read only up to the cap."""
    body = b"A" * (_MAX_BODY_BYTES * 2)
    with respx.mock(assert_all_called=False) as r:
        r.get("https://x.example.com/").mock(return_value=httpx.Response(200, content=body))
        async with httpx.AsyncClient() as client:
            async with client.stream("GET", "https://x.example.com") as resp:
                text = await read_capped_body(resp)
    assert len(text) <= _MAX_BODY_BYTES


# ---------------------------------------------------------------------------
# _probe_http — both schemes raced; first finishing wins
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_probe_http_returns_first_successful_scheme():
    async with Resolver() as r:
        with respx.mock(assert_all_called=False) as mock_router:
            mock_router.get("https://x.example.com/").mock(
                return_value=httpx.Response(
                    200,
                    content=b"<title>Hi</title>",
                    headers={"server": "nginx"},
                )
            )
            mock_router.get("http://x.example.com/").mock(
                return_value=httpx.Response(503),
            )
            status, server, _redirect, title = await r._probe_http("x.example.com")
    assert status == 200
    assert server == "nginx"
    assert title == "Hi"


@pytest.mark.asyncio
async def test_probe_http_cancels_http_when_https_succeeds_fast():
    """When HTTPS returns quickly, HTTP is cancelled immediately without blocking."""
    async with Resolver() as r:

        async def slow_http(request):
            await asyncio.sleep(5.0)
            return httpx.Response(200)

        with respx.mock(assert_all_called=False) as mock_router:
            mock_router.get("https://x.example.com/").mock(
                return_value=httpx.Response(200, content=b"<title>Fast HTTPS</title>")
            )
            mock_router.get("http://x.example.com/").mock(side_effect=slow_http)
            status, _server, _redirect, title = await r._probe_http("x.example.com")
    assert status == 200
    assert title == "Fast HTTPS"


@pytest.mark.asyncio
async def test_probe_http_cancels_both_requests_when_caller_is_cancelled():
    entered_both = asyncio.Event()
    release_requests = asyncio.Event()
    request_tasks: list[asyncio.Task] = []
    cancelled_requests = 0

    class _Response:
        def __init__(self) -> None:
            self.status_code = 404
            self.headers = {}

    class _Stream:
        async def __aenter__(self):
            nonlocal cancelled_requests
            task = asyncio.current_task()
            assert task is not None
            request_tasks.append(task)
            if len(request_tasks) == 2:
                entered_both.set()
            try:
                await release_requests.wait()
            except asyncio.CancelledError:
                cancelled_requests += 1
                raise
            return _Response()

        async def __aexit__(self, *exc):
            return False

    class _Client:
        def stream(self, *args, **kwargs):
            return _Stream()

    probe_task = asyncio.create_task(probe_http("example.com", _Client()))
    try:
        await asyncio.wait_for(entered_both.wait(), timeout=1)
        probe_task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await probe_task
        assert cancelled_requests == 2
    finally:
        release_requests.set()
        await asyncio.gather(*request_tasks, return_exceptions=True)


@pytest.mark.asyncio
async def test_probe_http_both_fail_returns_none_tuple():
    async with Resolver() as r:
        with respx.mock(assert_all_called=False) as mock_router:
            mock_router.get("https://x.example.com/").mock(
                side_effect=httpx.ConnectError("boom"),
            )
            mock_router.get("http://x.example.com/").mock(
                side_effect=httpx.ConnectError("boom"),
            )
            outcome = await r._probe_http("x.example.com")
    assert outcome == (None, None, None, None)


@pytest.mark.asyncio
async def test_probe_http_strips_unsafe_chars_from_location_header():
    """A hostile Location header can carry raw control/format chars (e.g. an
    ANSI escape or RTL override) — _probe_http must sanitize it before it
    becomes redirects_to, same as it already does for the page title.

    httpx/h11 already refuses to parse a real response whose header bytes
    are invalid, so the hostile value is injected directly at the
    ``http.stream()`` boundary instead of round-tripped through respx.
    """

    class _FakeHeaders(dict):
        def get(self, key, default=None):
            return super().get(key.lower(), default)

    class _FakeResp:
        status_code = 302
        headers = _FakeHeaders(location="https://evil\x1b[31m.example/")

    class _FakeStream:
        async def __aenter__(self):
            return _FakeResp()

        async def __aexit__(self, *exc):
            return False

    async with Resolver() as r:
        with patch.object(r._http, "stream", return_value=_FakeStream()):
            _status, _server, redirect, _title = await r._probe_http("x.example.com")
    assert redirect == "https://evil[31m.example/"


@pytest.mark.asyncio
async def test_probe_http_caps_location_header_length():
    """A hostile Location header with no unsafe chars can still be huge —
    it must be capped the same way page_title is, so a report can't be
    bloated by an arbitrarily long redirect target."""
    from otacon.net.http import _REDIRECT_MAX

    class _FakeHeaders(dict):
        def get(self, key, default=None):
            return super().get(key.lower(), default)

    huge_location = "https://evil.example/" + "a" * 1000

    class _FakeResp:
        status_code = 302
        headers = _FakeHeaders(location=huge_location)

    class _FakeStream:
        async def __aenter__(self):
            return _FakeResp()

        async def __aexit__(self, *exc):
            return False

    async with Resolver() as r:
        with patch.object(r._http, "stream", return_value=_FakeStream()):
            _status, _server, redirect, _title = await r._probe_http("x.example.com")
    assert redirect == huge_location[:_REDIRECT_MAX]
    assert len(redirect) == _REDIRECT_MAX


@pytest.mark.asyncio
async def test_probe_http_outside_context_manager_raises():
    r = Resolver()
    try:
        with pytest.raises(RuntimeError):
            await r._probe_http("x.example.com")
    finally:
        await r._dns.close()
        await r._dns_no_edns.close()


@pytest.mark.asyncio
async def test_probe_http_propagates_unexpected_exception():
    """httpx.HTTPError/UnicodeError/OSError/TimeoutError are graceful-degradation
    signals and get swallowed into a None tuple; anything else is a genuine bug
    and must surface to check_one's outer handler instead of being hidden."""
    async with Resolver() as r:
        with respx.mock(assert_all_called=False) as mock_router:
            mock_router.get("https://x.example.com/").mock(side_effect=ValueError("bug"))
            mock_router.get("http://x.example.com/").mock(side_effect=ValueError("bug"))
            with pytest.raises(ValueError, match="bug"):
                await r._probe_http("x.example.com")


@pytest.mark.asyncio
async def test_probe_http_cancels_hanging_https_on_early_http_success():
    """When HTTP succeeds, HTTPS task must be cancelled promptly without stalling."""
    async with Resolver() as r:
        with respx.mock(assert_all_called=False) as mock_router:
            mock_router.get("http://fast.example.com/").respond(200, text="OK")

            async def _hanging_https(request):
                await asyncio.sleep(10)
                return httpx.Response(200, text="HTTPS")

            mock_router.get("https://fast.example.com/").mock(side_effect=_hanging_https)
            status, _, _, _ = await asyncio.wait_for(r._probe_http("fast.example.com"), timeout=3.0)
            assert status == 200


@pytest.mark.asyncio
async def test_probe_http_prefers_https_that_answers_within_grace():
    """A fast HTTP 301 must not hide the HTTPS page (title, real status)."""
    async with Resolver() as r:
        with respx.mock(assert_all_called=False) as mock_router:
            mock_router.get("http://slow-tls.example.com/").respond(
                301, headers={"location": "https://slow-tls.example.com/"}
            )

            async def _slower_https(request):
                await asyncio.sleep(0.2)
                return httpx.Response(200, html="<title>Bank Login</title>")

            mock_router.get("https://slow-tls.example.com/").mock(side_effect=_slower_https)
            status, _, location, title = await r._probe_http("slow-tls.example.com")
    assert (status, location, title) == (200, None, "Bank Login")


# ---------------------------------------------------------------------------
# check_one — the unregistered-domain fast path (no IP, no MX): probing and
# WHOIS must both be skipped entirely.
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_check_one_unregistered_domain_skips_probe_and_whois():
    perm = Permutation(domain="doesnotexist-otacon.com", kind=PermutationType.TYPO)
    async with Resolver() as r:
        with (
            patch.object(r, "_resolve_a", new_callable=AsyncMock, return_value=[]),
            patch.object(r, "_resolve_mx", new_callable=AsyncMock, return_value=[]),
            patch.object(r, "_probe", new_callable=AsyncMock) as mock_probe,
            patch("otacon.net.resolver.fetch_domain_age", new_callable=AsyncMock) as mock_whois,
        ):
            result = await r.check_one(perm)
    assert result.resolves is False
    assert result.has_mx is False
    assert result.is_registered is False
    mock_probe.assert_not_awaited()
    mock_whois.assert_not_awaited()


@pytest.mark.asyncio
async def test_check_one_skips_whois_when_check_whois_is_false():
    """When check_whois=False, even registered domains skip WHOIS lookup."""
    perm = Permutation(domain="registered-lookalike.com", kind=PermutationType.TYPO)
    async with Resolver(check_whois=False) as r:
        with (
            _patch_network(r, resolve_ips=["203.0.113.9"]),
            patch.object(r, "_probe_wildcard", new_callable=AsyncMock, return_value=frozenset()),
            patch("otacon.net.resolver.fetch_domain_age", new_callable=AsyncMock) as mock_whois,
        ):
            result = await r.check_one(perm)
    assert result.resolves is True
    assert result.is_registered is True
    mock_whois.assert_not_awaited()
    assert result.created_at is None
    assert result.age_days is None


@pytest.mark.asyncio
async def test_check_one_outer_catch_degrades_to_blank_result_on_catastrophic_error():
    """A single variant blowing up (anything unexpected, not just network
    errors) must not crash the scan — check_one's outer handler degrades to a
    blank DomainResult instead of propagating."""
    perm = Permutation(domain="paypal.com", kind=PermutationType.TYPO)
    async with Resolver() as r:
        with (
            patch.object(
                r, "_resolve_a", new_callable=AsyncMock, side_effect=RuntimeError("catastrophic")
            ),
            patch.object(r, "_resolve_mx", new_callable=AsyncMock, return_value=[]),
        ):
            result = await r.check_one(perm)
    assert result.domain == "paypal.com"
    assert result.kind == PermutationType.TYPO
    assert result.resolves is False
    assert result.is_registered is False


# ---------------------------------------------------------------------------
# _check_ssl — exercises the success path with a faked ssl_object
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_check_ssl_open_connection_failure():
    """A connection error returns the all-None failure tuple."""
    async with Resolver() as r:
        with patch(
            "otacon.net.tls.asyncio.open_connection",
            side_effect=OSError("refused"),
        ):
            ok, issuer, age, san_match = await r._check_ssl("x.example.com", "203.0.113.9")
    assert ok is False
    assert issuer is None and age is None and san_match is None


@pytest.mark.asyncio
async def test_check_ssl_success_returns_cert_metadata():
    """Patch open_connection to deliver a writer whose ssl_object has a cert."""
    fake_ssl_obj = _cert_none_ssl_obj(
        _make_der_cert(issuer_cn="Let's Encrypt", san=("x.example.com",))
    )
    writer = MagicMock()
    writer.get_extra_info.return_value = fake_ssl_obj
    writer.close = MagicMock()

    async def fake_wait_closed():
        return None

    writer.wait_closed = fake_wait_closed
    reader = MagicMock()

    async def fake_open_connection(*args, **kwargs):
        return reader, writer

    async with Resolver() as r:
        with patch("otacon.net.tls.asyncio.open_connection", fake_open_connection):
            ok, issuer, _age, san_match = await r._check_ssl("x.example.com", "203.0.113.9")
    assert ok is True
    assert issuer == "Let's Encrypt"
    assert san_match is True
    writer.close.assert_called_once()


# ---------------------------------------------------------------------------
# SSRF guard — a lookalike resolving to an internal/metadata IP must never be
# actually dialed, even though DNS itself legitimately "resolved".
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_check_one_skips_probe_when_only_internal_ip_resolves():
    """A registered lookalike whose A record points at an internal address
    (e.g. an attacker aiming the scanner at 10.x/169.254.169.254) must be
    reported as resolving — that's real, useful signal — but never dialed."""
    perm = Permutation(domain="internal-lookalike.example", kind=PermutationType.COMBO)
    async with Resolver(check_http=True) as r:
        with _patch_network(r, resolve_ips=["10.0.0.5"]):
            with patch.object(
                r,
                "_probe_wildcard",
                new_callable=AsyncMock,
                return_value=frozenset(),
            ):
                # Undo _patch_network's _check_ssl/_probe_http mocks so we can
                # prove the *real* _probe() skip-logic is what stops the dial —
                # if it tried to connect, these unmocked calls would raise.
                with patch.object(
                    r,
                    "_check_ssl",
                    side_effect=AssertionError("must not dial an internal IP"),
                ):
                    with patch.object(
                        r,
                        "_probe_http",
                        side_effect=AssertionError("must not dial an internal IP"),
                    ):
                        result = await r.check_one(perm)
    assert result.resolves is True
    assert result.ip_addresses == ["10.0.0.5"]
    assert result.has_ssl is False
    assert result.http_status is None


@pytest.mark.asyncio
async def test_probe_returns_no_op_tuple_when_no_safe_ip():
    async with Resolver() as r:
        (ssl_ok, issuer, age, san), (status, server, redirect, title) = await r._probe(
            "internal.example", ["127.0.0.1"]
        )
    assert (ssl_ok, issuer, age, san) == (False, None, None, None)
    assert (status, server, redirect, title) == (None, None, None, None)
    assert "internal.example" not in r._ip_pins


@pytest.mark.asyncio
async def test_probe_returns_no_op_tuple_for_empty_ip_list():
    """Distinct from the no-safe-ip case above: no DNS answers at all, so the
    debug-log branch (which only fires when *ips* is non-empty) must not run."""
    async with Resolver() as r:
        (ssl_ok, issuer, age, san), (status, server, redirect, title) = await r._probe(
            "nxdomain.example", []
        )
    assert (ssl_ok, issuer, age, san) == (False, None, None, None)
    assert (status, server, redirect, title) == (None, None, None, None)


@pytest.mark.asyncio
async def test_probe_pins_and_uses_safe_ip():
    async with Resolver() as r:
        with patch.object(
            r,
            "_check_ssl",
            new_callable=AsyncMock,
            return_value=(True, None, None, None),
        ) as mock_ssl:
            with patch.object(
                r,
                "_probe_http",
                new_callable=AsyncMock,
                return_value=HTTPProbeResult(200, None, None, None, False, None),
            ):
                await r._probe("lookalike.example", ["8.8.8.8"])
    assert r._ip_pins["lookalike.example"] == "8.8.8.8"
    mock_ssl.assert_awaited_once_with("lookalike.example", "8.8.8.8")


# ---------------------------------------------------------------------------
# _PinnedNetworkBackend — the httpcore-level enforcement point for the pin
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_pinned_network_backend_refuses_unpinned_host():
    from otacon.net.security import _PinnedNetworkBackend

    backend = _PinnedNetworkBackend({})
    with pytest.raises(Exception, match="refusing unpinned connect"):
        await backend.connect_tcp("unpinned.example", 443)


@pytest.mark.asyncio
async def test_pinned_network_backend_connects_to_pinned_ip():
    from otacon.net.security import _PinnedNetworkBackend

    backend = _PinnedNetworkBackend({"lookalike.example": "203.0.113.9"})
    with patch.object(
        backend._delegate,
        "connect_tcp",
        new_callable=AsyncMock,
    ) as mock_connect:
        await backend.connect_tcp("lookalike.example", 443)
    mock_connect.assert_awaited_once_with(
        "203.0.113.9", 443, timeout=None, local_address=None, socket_options=None
    )


@pytest.mark.asyncio
async def test_pinned_network_backend_delegates_sleep():
    """httpcore's pool calls backend.sleep() for retry back-off; the base class
    raises NotImplementedError, so the pin backend must delegate it."""
    from otacon.net.security import _PinnedNetworkBackend

    backend = _PinnedNetworkBackend({})
    await backend.sleep(0)  # must not raise NotImplementedError


def test_pinned_http_transport_wires_backend_into_pool():
    """_PinnedHTTPTransport.__init__ reaches into httpx's private
    ``AsyncHTTPTransport._pool._network_backend`` attribute — httpx exposes no
    supported extension point for this. The unit tests above only exercise
    _PinnedNetworkBackend in isolation; nothing else in the suite would notice
    if a future httpx/httpcore release renamed that attribute and this
    assignment silently became a no-op, quietly disabling the SSRF pin for
    every real probe. Assert the wiring actually lands where we expect."""
    from otacon.net.security import _PinnedHTTPTransport, _PinnedNetworkBackend

    pins: dict[str, str] = {"lookalike.example": "203.0.113.9"}
    transport = _PinnedHTTPTransport(pins, verify=False)
    backend = transport._pool._network_backend
    assert isinstance(backend, _PinnedNetworkBackend)
    assert backend._pins is pins  # same dict object — live updates must be visible


# ---------------------------------------------------------------------------
# _query_ips / _resolve_mx — the raw aiodns.query() wrappers behind
# _resolve_a / _resolve_mx. Every other test mocks these away entirely; these
# exercise the actual success and exception-swallowing branches.
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_query_ips_returns_hosts_from_records():
    records = [MagicMock(host="1.2.3.4"), MagicMock(host="1.2.3.5")]
    async with Resolver() as r:
        with patch.object(r._dns, "query_dns", new_callable=AsyncMock, return_value=records):
            ips = await r._query_ips("example.com", "A")
        assert ips == ["1.2.3.4", "1.2.3.5"]


@pytest.mark.asyncio
async def test_query_ips_swallows_any_exception():
    async with Resolver() as r:
        with patch.object(
            r._dns, "query_dns", new_callable=AsyncMock, side_effect=RuntimeError("boom")
        ):
            ips = await r._query_ips("example.com", "AAAA")
        assert ips == []


@pytest.mark.asyncio
async def test_resolve_mx_returns_hosts_from_records():
    records = [MagicMock(host="mail.example.com")]
    async with Resolver() as r:
        with patch.object(r._dns, "query_dns", new_callable=AsyncMock, return_value=records):
            mx = await r._resolve_mx("example.com")
        assert mx == ["mail.example.com"]


@pytest.mark.asyncio
async def test_resolve_mx_swallows_any_exception():
    async with Resolver() as r:
        with patch.object(
            r._dns, "query_dns", new_callable=AsyncMock, side_effect=RuntimeError("boom")
        ):
            mx = await r._resolve_mx("example.com")
        assert mx == []


# ---------------------------------------------------------------------------
# _probe_wildcard — runs for real here (other tests stub it out entirely via
# patch.object(r, "_probe_wildcard", ...)), covering both the "hijacker
# detected" and "clean resolver" branches.
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_probe_wildcard_detects_hijacking_resolver():
    async with Resolver() as r:
        with patch.object(r, "_resolve_a", new_callable=AsyncMock, return_value=["203.0.113.50"]):
            ips = await r._probe_wildcard()
        assert ips == frozenset({"203.0.113.50"})


@pytest.mark.asyncio
async def test_probe_wildcard_clean_resolver_returns_empty():
    async with Resolver() as r:
        with patch.object(r, "_resolve_a", new_callable=AsyncMock, return_value=[]):
            ips = await r._probe_wildcard()
        assert ips == frozenset()


@pytest.mark.asyncio
async def test_exit_cancels_and_joins_wildcard_probe():
    resolver = Resolver(check_http=False)
    await resolver.__aenter__()
    probe_started = asyncio.Event()

    async def blocked_probe() -> frozenset[str]:
        probe_started.set()
        await asyncio.Future()
        return frozenset()

    resolver._probe_wildcard = blocked_probe  # type: ignore[method-assign]
    waiter = asyncio.create_task(resolver._wildcard_ips())
    try:
        await asyncio.wait_for(probe_started.wait(), timeout=1)
        wildcard_task = resolver._wildcard_task
        assert wildcard_task is not None

        await resolver.__aexit__()

        assert wildcard_task.cancelled()
        with pytest.raises(asyncio.CancelledError):
            await waiter
    finally:
        for task in (waiter, resolver._wildcard_task):
            if task is not None and not task.done():
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)
        await resolver._dns.close()
        await resolver._dns_no_edns.close()


# ---------------------------------------------------------------------------
# _fetch_target_title — wired up by __aenter__ when check_http and target are
# both set; covers the success path and the broad exception guard.
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_aenter_fetches_target_title_when_check_http_and_target_set():
    with patch.object(Resolver, "_resolve_a", new_callable=AsyncMock, return_value=["203.0.113.9"]):
        probe_ret = ((True, None, None, None), (200, None, None, "Example Domain"))
        with patch.object(Resolver, "_probe", new_callable=AsyncMock, return_value=probe_ret):
            async with Resolver(check_http=True, target="example.com") as r:
                pass
    assert r.target_title == "Example Domain"


@pytest.mark.asyncio
async def test_aenter_skips_target_title_without_target():
    async with Resolver(check_http=True, target="") as r:
        pass
    assert r.target_title is None


@pytest.mark.asyncio
async def test_target_title_property_is_read_only():
    """Callers (scoring, the scan loop) consume target_title but must not set it —
    the resolver owns the fetch. Async because constructing a Resolver builds an
    aiodns resolver, which needs a running loop."""
    async with Resolver(target="example.com") as r:
        with pytest.raises(AttributeError):
            r.target_title = "spoofed"  # type: ignore[misc]


@pytest.mark.asyncio
async def test_fetch_target_title_returns_none_on_exception():
    async with Resolver(target="example.com") as r:
        with patch.object(
            r, "_resolve_a", new_callable=AsyncMock, side_effect=RuntimeError("boom")
        ):
            title = await r._fetch_target_title()
        assert title is None


@pytest.mark.asyncio
async def test_aenter_closes_resources_when_target_fetch_is_cancelled():
    resolver = Resolver(check_http=True, target="example.com")
    fetch_started = asyncio.Event()

    async def blocked_fetch():
        fetch_started.set()
        await asyncio.Future()

    resolver._fetch_target_title = blocked_fetch  # type: ignore[method-assign]
    enter_task = asyncio.create_task(resolver.__aenter__())
    try:
        await asyncio.wait_for(fetch_started.wait(), timeout=1)
        assert resolver._http is not None
        assert resolver._rdap is not None

        http_close = AsyncMock(wraps=resolver._http.aclose)
        rdap_close = AsyncMock(wraps=resolver._rdap.aclose)
        dns_close = AsyncMock(wraps=resolver._dns.close)
        dns_no_edns_close = AsyncMock(wraps=resolver._dns_no_edns.close)
        resolver._http.aclose = http_close
        resolver._rdap.aclose = rdap_close
        resolver._dns.close = dns_close
        resolver._dns_no_edns.close = dns_no_edns_close

        enter_task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await enter_task

        http_close.assert_awaited_once()
        rdap_close.assert_awaited_once()
        dns_close.assert_awaited_once()
        dns_no_edns_close.assert_awaited_once()
    finally:
        if not enter_task.done():
            enter_task.cancel()
            await asyncio.gather(enter_task, return_exceptions=True)
        if resolver._http is not None and not resolver._http.is_closed:
            await resolver._http.aclose()
        if resolver._rdap is not None and not resolver._rdap.is_closed:
            await resolver._rdap.aclose()
        await resolver._dns.close()
        await resolver._dns_no_edns.close()


@pytest.mark.asyncio
async def test_aenter_preserves_initialization_error_when_cleanup_fails():
    resolver = Resolver(check_http=True, target="example.com")

    async def failed_fetch():
        raise ValueError("target fetch failed")

    resolver._fetch_target_title = failed_fetch  # type: ignore[method-assign]

    with patch("otacon.net.resolver.httpx.AsyncClient") as client_factory:
        http_client = AsyncMock()
        rdap_client = AsyncMock()
        client_factory.side_effect = [http_client, rdap_client]
        http_client.aclose.side_effect = RuntimeError("HTTP close failed")

        with pytest.raises(ValueError, match="target fetch failed") as raised:
            await resolver.__aenter__()

        http_client.aclose.assert_awaited_once()
        rdap_client.aclose.assert_awaited_once()
        assert any("HTTP close failed" in note for note in raised.value.__notes__)

    await resolver._dns.close()
    await resolver._dns_no_edns.close()


@pytest.mark.asyncio
async def test_exit_closes_the_dns_channel():
    # An open c-ares channel lets a timed-out lookup answer after the event
    # loop is gone: "Exception ignored from cffi callback ... Event loop is closed".
    async with Resolver(check_http=False) as r:
        close = AsyncMock()
        r._dns.close = close  # type: ignore[method-assign]
    close.assert_awaited_once()


@pytest.mark.asyncio
async def test_exit_closes_remaining_resources_when_a_close_fails():
    resolver = Resolver(check_http=False)
    await resolver.__aenter__()
    assert resolver._http is not None
    assert resolver._rdap is not None

    http_close_actual = resolver._http.aclose
    rdap_close_actual = resolver._rdap.aclose
    dns_close_actual = resolver._dns.close
    dns_no_edns_close_actual = resolver._dns_no_edns.close
    http_close = AsyncMock(side_effect=RuntimeError("HTTP close failed"))
    rdap_close = AsyncMock(wraps=rdap_close_actual)
    dns_close = AsyncMock(wraps=dns_close_actual)
    dns_no_edns_close = AsyncMock(wraps=dns_no_edns_close_actual)
    resolver._http.aclose = http_close
    resolver._rdap.aclose = rdap_close
    resolver._dns.close = dns_close
    resolver._dns_no_edns.close = dns_no_edns_close

    try:
        with pytest.raises(RuntimeError, match="HTTP close failed"):
            await resolver.__aexit__()

        http_close.assert_awaited_once()
        rdap_close.assert_awaited_once()
        dns_close.assert_awaited_once()
        dns_no_edns_close.assert_awaited_once()
    finally:
        if not resolver._http.is_closed:
            await http_close_actual()
        await rdap_close_actual()
        await dns_close_actual()
        await dns_no_edns_close_actual()


@pytest.mark.asyncio
async def test_exit_preserves_body_error_when_resource_close_fails():
    resolver = Resolver(check_http=False)
    await resolver.__aenter__()
    assert resolver._http is not None
    assert resolver._rdap is not None
    http_close_actual = resolver._http.aclose
    rdap_close_actual = resolver._rdap.aclose
    dns_close_actual = resolver._dns.close
    dns_no_edns_close_actual = resolver._dns_no_edns.close
    resolver._http.aclose = AsyncMock(side_effect=RuntimeError("HTTP close failed"))
    resolver._rdap.aclose = AsyncMock(wraps=rdap_close_actual)
    resolver._dns.close = AsyncMock(wraps=dns_close_actual)
    resolver._dns_no_edns.close = AsyncMock(wraps=dns_no_edns_close_actual)
    body_error = ValueError("scan failed")

    try:
        assert await resolver.__aexit__(ValueError, body_error, None) is None
        assert any("HTTP close failed" in note for note in body_error.__notes__)
        resolver._rdap.aclose.assert_awaited_once()
        resolver._dns.close.assert_awaited_once()
        resolver._dns_no_edns.close.assert_awaited_once()
    finally:
        await http_close_actual()
        await rdap_close_actual()
        await dns_close_actual()
        await dns_no_edns_close_actual()


@pytest.mark.asyncio
async def test_exit_keeps_cancellation_primary_when_another_close_fails():
    resolver = Resolver(check_http=False)
    await resolver.__aenter__()
    assert resolver._http is not None
    assert resolver._rdap is not None
    http_close_actual = resolver._http.aclose
    rdap_close_actual = resolver._rdap.aclose
    dns_close_actual = resolver._dns.close
    dns_no_edns_close_actual = resolver._dns_no_edns.close
    resolver._http.aclose = AsyncMock(side_effect=asyncio.CancelledError)
    resolver._rdap.aclose = AsyncMock(side_effect=RuntimeError("RDAP close failed"))
    resolver._dns.close = AsyncMock(wraps=dns_close_actual)
    resolver._dns_no_edns.close = AsyncMock(wraps=dns_no_edns_close_actual)

    try:
        with pytest.raises(asyncio.CancelledError) as raised:
            await resolver.__aexit__()
        assert any("RDAP close failed" in note for note in raised.value.__notes__)
        resolver._rdap.aclose.assert_awaited_once()
        resolver._dns.close.assert_awaited_once()
        resolver._dns_no_edns.close.assert_awaited_once()
    finally:
        await http_close_actual()
        await rdap_close_actual()
        await dns_close_actual()
        await dns_no_edns_close_actual()


# ---------------------------------------------------------------------------
# Live-network regression test — excluded by default (addopts: -m 'not network');
# run explicitly with `pytest -m network`. Exists because the cert-signal bug
# was invisible to every mocked test and only showed on a real handshake.
# ---------------------------------------------------------------------------


@pytest.mark.network
@pytest.mark.asyncio
async def test_live_check_ssl_extracts_real_issuer():
    from otacon.utils.validate import first_safe_ip

    async with Resolver(check_http=True) as r:
        ips = await r._resolve_a("example.com")
        safe_ip = first_safe_ip(ips)
        assert safe_ip is not None, f"example.com resolved to no safe IP: {ips}"
        ok, issuer, age, san_match = await r._check_ssl("example.com", safe_ip)

    assert ok is True
    assert issuer is not None, "issuer must come from the DER form under CERT_NONE"
    assert age is not None and age >= 0
    assert san_match is True
