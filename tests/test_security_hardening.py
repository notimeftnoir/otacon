"""Regression tests for security hardening across HTTP, RDAP, CT, Markdown, triage, and scoring."""

from __future__ import annotations

from datetime import UTC, datetime
from io import StringIO
from unittest.mock import patch

import httpx
import pytest
import respx
from rich.console import Console

from otacon.core.models import DomainResult, ScanReport
from otacon.core.types import PermutationType, RiskLevel
from otacon.ct_logs import _MAX_CT_BYTES, _fetch_json_capped
from otacon.net.content import _MAX_BODY_BYTES, shodan_favicon_hash
from otacon.net.http import _safe_favicon_url, probe_http
from otacon.net.rdap import _MAX_RDAP_BYTES, _is_safe_rdap_url, fetch_rdap
from otacon.reporters.markdown import to_markdown
from otacon.scoring.config import ScoringWeights
from otacon.triage.actions import _ActionContext, _handle_open, _suggest_defensive_whitelist
from otacon.utils.theme import OTACON_THEME
from otacon.utils.validate import safe_cli_path, safe_relative_path

# ---------------------------------------------------------------------------
# 1. Favicon URL restriction & streaming cap
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("fav_url", "expected"),
    [
        ("https://evil.com/assets/icon.png", "https://evil.com/assets/icon.png"),
        ("https://evil.com:443/icon.ico", "https://evil.com:443/icon.ico"),
        ("http://evil.com:80/icon.ico", "http://evil.com:80/icon.ico"),
        ("https://evil.com:8080/icon.ico", "https://evil.com/favicon.ico"),
        ("https://evil.com:6379/icon.ico", "https://evil.com/favicon.ico"),
        ("https://other.com/icon.ico", "https://evil.com/favicon.ico"),
        ("file:///etc/passwd", "https://evil.com/favicon.ico"),
        ("javascript:alert(1)", "https://evil.com/favicon.ico"),
    ],
)
def test_safe_favicon_url_blocks_nonstandard_ports_hosts_and_schemes(
    fav_url: str, expected: str
) -> None:
    assert _safe_favicon_url("https", "evil.com", fav_url) == expected


@pytest.mark.asyncio
async def test_probe_http_caps_oversized_favicon_stream() -> None:
    oversized = b"A" * (_MAX_BODY_BYTES + 16_384)
    html = '<html><head><title>Hi</title><link rel="icon" href="/big.ico"></head></html>'
    with respx.mock(assert_all_called=False) as router:
        router.get("https://evil.com/big.ico").mock(
            return_value=httpx.Response(200, content=oversized)
        )
        router.get("https://evil.com").mock(return_value=httpx.Response(200, text=html))
        router.get("http://evil.com").mock(side_effect=httpx.ConnectError("closed"))
        async with httpx.AsyncClient() as client:
            res = await probe_http("evil.com", client)

    assert res.status == 200
    assert res.favicon_hash == shodan_favicon_hash(oversized[:_MAX_BODY_BYTES])


# ---------------------------------------------------------------------------
# 2. RDAP HTTPS-only redirect validation, URL encoding, and size cap
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("url", "safe"),
    [
        ("https://rdap.verisign.com/com/v1/domain/example.com", True),
        ("https://rdap.org:443/domain/example.com", True),
        ("http://rdap.verisign.com/com/v1/domain/example.com", False),
        ("https://rdap.verisign.com:8443/domain/example.com", False),
        ("https://127.0.0.1/domain/example.com", False),
        ("https://169.254.169.254/latest/meta-data/", False),
        ("https://[::1]/domain/example.com", False),
        ("https://localhost/domain/example.com", False),
        ("https://sub.localhost/domain/example.com", False),
    ],
)
def test_is_safe_rdap_url(url: str, safe: bool) -> None:
    assert _is_safe_rdap_url(url) is safe


@pytest.mark.asyncio
async def test_fetch_rdap_follows_safe_https_redirect() -> None:
    with respx.mock(assert_all_called=False) as router:
        router.get("https://rdap.org/domain/example.com").mock(
            return_value=httpx.Response(
                302,
                headers={"location": "https://rdap.verisign.com/com/v1/domain/example.com"},
            )
        )
        router.get("https://rdap.verisign.com/com/v1/domain/example.com").mock(
            return_value=httpx.Response(
                200,
                json={
                    "events": [{"eventAction": "registration", "eventDate": "2022-05-01T00:00:00Z"}]
                },
            )
        )
        created = await fetch_rdap("example.com")

    assert created == datetime(2022, 5, 1, 0, 0, tzinfo=UTC)


@pytest.mark.asyncio
async def test_fetch_rdap_blocks_ssrf_and_http_downgrade_redirects() -> None:
    for bad_target in (
        "http://rdap.verisign.com/com/v1/domain/example.com",
        "https://169.254.169.254/latest/meta-data/",
        "https://127.0.0.1/admin",
    ):
        with respx.mock(assert_all_called=False) as router:
            router.get("https://rdap.org/domain/example.com").mock(
                return_value=httpx.Response(302, headers={"location": bad_target})
            )
            bad_route = router.get(bad_target).mock(
                return_value=httpx.Response(
                    200,
                    json={
                        "events": [
                            {"eventAction": "registration", "eventDate": "2022-05-01T00:00:00Z"}
                        ]
                    },
                )
            )
            assert await fetch_rdap("example.com") is None
            assert not bad_route.called


@pytest.mark.asyncio
async def test_fetch_rdap_rejects_oversized_body() -> None:
    huge_payload = b'{"events":[]}' + (b" " * (_MAX_RDAP_BYTES + 1024))
    with respx.mock(assert_all_called=False) as router:
        router.get("https://rdap.org/domain/example.com").mock(
            return_value=httpx.Response(200, content=huge_payload)
        )
        assert await fetch_rdap("example.com") is None


# ---------------------------------------------------------------------------
# 3. CT logs streaming response cap
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_ct_fetch_json_capped_rejects_oversized_response() -> None:
    huge = b"[" + (b" " * (_MAX_CT_BYTES + 1024)) + b"]"
    with respx.mock(assert_all_called=False) as router:
        router.get("https://crt.sh/?q=%25brand%25&output=json").mock(
            return_value=httpx.Response(200, content=huge)
        )
        async with httpx.AsyncClient() as client:
            data = await _fetch_json_capped(client, "https://crt.sh/?q=%25brand%25&output=json")
    assert data == []


# ---------------------------------------------------------------------------
# 4. Markdown table / code-span injection protection
# ---------------------------------------------------------------------------


def test_to_markdown_neutralises_pipes_backticks_and_newlines() -> None:
    res = DomainResult(
        domain="evil`|inject\n## Fake.com",
        kind=PermutationType.TYPO,
        resolves=True,
        risk_score=70,
        risk_level=RiskLevel.HIGH,
    )
    report = ScanReport(target="target`\n# injected.com", results=[res])
    md = to_markdown(report)
    assert "\n## Fake.com" not in md
    assert "\n# injected.com" not in md
    assert r"evil`\|inject" in md


# ---------------------------------------------------------------------------
# 5. Rich markup escaping in interactive actions
# ---------------------------------------------------------------------------


def test_handle_open_escapes_rich_markup_in_domain() -> None:
    buf = StringIO()
    console = Console(file=buf, theme=OTACON_THEME, width=120)
    res = DomainResult(
        domain="[link=https://evil.test]click[/link].com",
        kind=PermutationType.TYPO,
        resolves=True,
        risk_score=80,
        risk_level=RiskLevel.HIGH,
    )
    report = ScanReport(target="example.com", results=[res])
    ctx = _ActionContext(res, "example.com", True, report, set(), console)
    with patch("otacon.triage.actions._confirm", return_value=False):
        _handle_open(ctx)

    out = buf.getvalue()
    assert "[link=https://evil.test]click[/link]" in out


# ---------------------------------------------------------------------------
# 6. ScoringWeights strict allowlist
# ---------------------------------------------------------------------------


def test_scoring_weights_rejects_non_allowlisted_keys() -> None:
    weights = ScoringWeights({"points_mx": 42, "unknown_attr": 99, "__class__": 1})
    assert weights.points_mx == 42
    assert not hasattr(weights, "unknown_attr")


# ---------------------------------------------------------------------------
# 7. Path validation, browser open guard, and whitelist Unicode safety
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("bad_path", ["CON/report.json", "subdir/NUL.txt/out.json", "aux/a.html"])
def test_path_validators_reject_reserved_windows_names_in_parent_dirs(bad_path: str) -> None:
    assert safe_relative_path(bad_path) is None
    assert safe_cli_path(bad_path) is None


def test_handle_open_refuses_invalid_domain_without_launching_browser() -> None:
    buf = StringIO()
    console = Console(file=buf, theme=OTACON_THEME, width=120)
    res = DomainResult(
        domain="evil.com/phish@attacker.test",
        kind=PermutationType.TYPO,
        resolves=True,
        risk_score=80,
        risk_level=RiskLevel.HIGH,
    )
    report = ScanReport(target="example.com", results=[res])
    ctx = _ActionContext(res, "example.com", True, report, set(), console)
    with (
        patch("otacon.triage.actions._confirm", return_value=True),
        patch("otacon.triage.actions.webbrowser.open") as mock_open,
    ):
        _handle_open(ctx)

    mock_open.assert_not_called()
    assert "refusing to open invalid domain" in buf.getvalue()


def test_suggest_defensive_whitelist_handles_invalid_utf8(
    tmp_path: object, monkeypatch: pytest.MonkeyPatch
) -> None:
    from pathlib import Path

    root = Path(str(tmp_path))
    monkeypatch.chdir(root)
    (root / "whitelist.txt").write_bytes(b"\xff\xfeinvalid")
    res = DomainResult(
        domain="example-def.com",
        kind=PermutationType.COMBO,
        resolves=True,
        is_likely_defensive=True,
    )
    report = ScanReport(target="example.com", results=[res])
    buf = StringIO()
    console = Console(file=buf, theme=OTACON_THEME, width=120)
    with patch("otacon.triage.actions._confirm", return_value=True):
        _suggest_defensive_whitelist(report, console)

    assert "Error updating whitelist" in buf.getvalue()
