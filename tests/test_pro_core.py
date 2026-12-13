"""Tests for Pro Core features: otacon.toml, --nameserver, redirect chains, SimHash,
brand-asset hotlinking, passive Team Cymru ASN, campaign clustering, SARIF 2.1.0,
and extended diff signals.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx
from typer.testing import CliRunner

from otacon.cli import app
from otacon.config import OtaconConfig, load_config, parse_nameservers
from otacon.core.models import DomainResult, ScanOptions, ScanReport
from otacon.core.types import PermutationType, RiskLevel
from otacon.diff import compute_diff
from otacon.net.asn import _cymru_origin_query, lookup_asn, parse_org_txt, parse_origin_txt
from otacon.net.content import (
    analyze_page,
    detect_target_hotlinks,
    simhash_html,
    simhash_similarity,
)
from otacon.net.http import probe_http
from otacon.permutations.generator import generate
from otacon.reporters.console import _domain_cell as console_domain_cell
from otacon.reporters.html import _domain_cell as html_domain_cell
from otacon.reporters.sarif import aggregate_sarif, to_sarif
from otacon.scoring.classifiers import is_defensive
from otacon.scoring.clustering import assign_clusters
from otacon.scoring.engine import score
from otacon.triage.dossier import _evidence

# ---------------------------------------------------------------------------
# 1. Configuration (otacon.toml) and DNS nameserver validation
# ---------------------------------------------------------------------------


def test_parse_nameservers_validates_and_deduplicates() -> None:
    assert parse_nameservers("1.1.1.1, 9.9.9.9, 1.1.1.1, 2606:4700:4700::1111") == [
        "1.1.1.1",
        "9.9.9.9",
        "2606:4700:4700::1111",
    ]
    assert parse_nameservers([" 8.8.8.8 ", ""]) == ["8.8.8.8"]
    assert parse_nameservers(None) == []
    with pytest.raises(ValueError, match="invalid DNS nameserver IP"):
        parse_nameservers("dns.google")


def test_load_config_reads_full_toml(tmp_path: Path) -> None:
    cfg_file = tmp_path / "otacon.toml"
    cfg_file.write_text(
        """
domains = ["WWW.Example.COM.", "brand.pl"]
exclude = ["legit-example.com"]
nameservers = ["1.1.1.1", "9.9.9.9"]
keywords = ["sso", "Okta"]
tlds = [".bank", "finance"]
concurrency = 25

[checks]
http = true
whois = false
dnsbl = true
ct = false
asn = true

[ci]
fail_on = "high"

[scoring]
points_mx = 30
""",
        encoding="utf-8",
    )
    cfg = load_config(cfg_file)
    assert cfg.domains == ["example.com", "brand.pl"]
    assert cfg.exclude == ["legit-example.com"]
    assert cfg.nameservers == ["1.1.1.1", "9.9.9.9"]
    assert cfg.keywords == ["sso", "okta"]
    assert cfg.tlds == ["bank", "finance"]
    assert cfg.concurrency == 25
    assert cfg.check_http is True
    assert cfg.check_whois is False
    assert cfg.check_ct is False
    assert cfg.check_asn is True
    assert cfg.fail_on == "high"
    assert cfg.scoring == {"points_mx": 30}


def test_load_config_auto_discovers_cwd_or_returns_empty(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    assert load_config() == OtaconConfig()
    (tmp_path / "otacon.toml").write_text('domains = ["example.com"]\n', encoding="utf-8")
    assert load_config().domains == ["example.com"]


@pytest.mark.parametrize(
    "toml_body",
    [
        "concurrency = 0\n",
        "concurrency = true\n",
        'nameservers = ["not-an-ip"]\n',
        '[ci]\nfail_on = "extreme"\n',
        '[checks]\nhttp = "yes"\n',
        "domains = 'not-a-list'\n",
        "invalid toml ===\n",
    ],
)
def test_load_config_rejects_invalid_toml_and_types(tmp_path: Path, toml_body: str) -> None:
    cfg_file = tmp_path / "bad.toml"
    cfg_file.write_text(toml_body, encoding="utf-8")
    with pytest.raises(ValueError):
        load_config(cfg_file)


def test_load_config_missing_explicit_file_raises(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        load_config(tmp_path / "missing.toml")


def test_generate_supports_extra_keywords_and_tlds() -> None:
    perms = generate("example.com", extra_keywords=["okta"], extra_tlds=["bank"])
    domains = {p.domain for p in perms}
    assert "example-okta.com" in domains
    assert "okta-example.com" in domains
    assert "example.bank" in domains


def test_cli_scan_merges_config_and_cli_overrides(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg_file = tmp_path / "otacon.toml"
    cfg_file.write_text(
        """
domains = ["example.com"]
exclude = ["example-safe.com"]
nameservers = ["1.1.1.1"]
keywords = ["okta"]
tlds = ["bank"]
concurrency = 15

[checks]
whois = false
asn = false
""",
        encoding="utf-8",
    )
    captured: dict[str, Any] = {}

    async def fake_run_scan(
        domain: str,
        concurrency: int,
        check_http: bool,
        exclude: set[str] | None = None,
        quiet: bool = False,
        **kwargs: Any,
    ) -> ScanReport:
        captured["domain"] = domain
        captured["concurrency"] = concurrency
        captured["check_http"] = check_http
        captured["exclude"] = exclude
        captured.update(kwargs)
        return ScanReport(target=domain, total_permutations=0)

    monkeypatch.setattr("otacon.cli.commands.scan._run_scan", fake_run_scan)
    result = CliRunner().invoke(
        app,
        ["scan", "--config", str(cfg_file), "--nameserver", "9.9.9.9", "--no-http"],
    )
    assert result.exit_code == 0
    assert captured["domain"] == "example.com"
    assert captured["concurrency"] == 15
    assert captured["check_http"] is False
    assert captured["check_whois"] is False
    assert captured["check_asn"] is False
    assert captured["nameservers"] == ["9.9.9.9"]
    assert captured["extra_keywords"] == ["okta"]
    assert captured["extra_tlds"] == ["bank"]
    assert "example-safe.com" in (captured["exclude"] or set())


def test_cli_scan_rejects_invalid_nameserver() -> None:
    result = CliRunner().invoke(app, ["scan", "example.com", "--nameserver", "bad-ip"])
    assert result.exit_code != 0


def test_cli_generate_uses_config_keywords(tmp_path: Path) -> None:
    cfg_file = tmp_path / "otacon.toml"
    cfg_file.write_text('keywords = ["intranet"]\ntlds = ["bank"]\n', encoding="utf-8")
    result = CliRunner().invoke(app, ["-q", "generate", "example.com", "--config", str(cfg_file)])
    assert result.exit_code == 0
    domains = json.loads(result.output)
    assert "example-intranet.com" in domains
    assert "example.bank" in domains


# ---------------------------------------------------------------------------
# 2. Safe HTTP Redirect Chain
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_probe_http_follows_same_host_redirect_to_login_page() -> None:
    html = (
        "<html><head><title>Portal Sign In</title></head>"
        '<body><form><input type="password" name="pw"></form>'
        '<img src="https://cdn.example.com/logo.png"></body></html>'
    )
    with respx.mock(assert_all_called=False) as router:
        router.get("https://examp1e.com/").mock(
            return_value=httpx.Response(302, headers={"Location": "/auth/login"})
        )
        router.get("https://examp1e.com/auth/login").mock(
            return_value=httpx.Response(200, text=html)
        )
        router.get("https://examp1e.com/favicon.ico").mock(return_value=httpx.Response(404))
        router.get("http://examp1e.com/").mock(side_effect=httpx.ConnectError("closed"))
        async with httpx.AsyncClient() as client:
            res = await probe_http("examp1e.com", client, target_domain="example.com")

    assert res.status == 200
    assert res.title == "Portal Sign In"
    assert res.has_login_form is True
    assert res.hotlinks_target is True
    assert res.redirect_chain == ["/auth/login"]


@pytest.mark.asyncio
async def test_probe_http_cross_host_redirect_requires_safe_pin() -> None:
    pinned: list[str] = []

    async def allow_safe(host: str) -> bool:
        pinned.append(host)
        return host == "landing.phish.net"

    with respx.mock(assert_all_called=False) as router:
        router.get("https://examp1e.com").mock(
            return_value=httpx.Response(302, headers={"Location": "https://landing.phish.net/go"})
        )
        router.get("https://landing.phish.net/go").mock(
            return_value=httpx.Response(200, text="<title>Phish Kit</title>")
        )
        router.get("https://landing.phish.net/favicon.ico").mock(return_value=httpx.Response(404))
        router.get("http://examp1e.com").mock(side_effect=httpx.ConnectError("closed"))
        async with httpx.AsyncClient() as client:
            res = await probe_http("examp1e.com", client, pin_host=allow_safe)

    assert pinned == ["landing.phish.net"]
    assert res.status == 200
    assert res.title == "Phish Kit"
    assert res.redirect_chain == ["https://landing.phish.net/go"]


@pytest.mark.asyncio
async def test_probe_http_blocks_ssrf_and_stops_at_target_domain() -> None:
    async def deny_all(_host: str) -> bool:
        return False

    with respx.mock(assert_all_called=False) as router:
        router.get("https://ssrf.test").mock(
            return_value=httpx.Response(
                302, headers={"Location": "http://169.254.169.254/latest/meta-data/"}
            )
        )
        meta_route = router.get("http://169.254.169.254/latest/meta-data/").mock(
            return_value=httpx.Response(200, text="secret")
        )
        router.get("http://ssrf.test").mock(side_effect=httpx.ConnectError("closed"))
        async with httpx.AsyncClient() as client:
            ssrf_res = await probe_http("ssrf.test", client, pin_host=deny_all)

    assert not meta_route.called
    assert ssrf_res.status == 302

    # Multi-hop defensive redirect: examp1e.com -> www.examp1e.com -> example.com
    async def allow_www(host: str) -> bool:
        return host == "www.examp1e.com"

    with respx.mock(assert_all_called=False) as router:
        router.get("https://examp1e.com").mock(
            return_value=httpx.Response(301, headers={"Location": "https://www.examp1e.com/"})
        )
        router.get("https://www.examp1e.com/").mock(
            return_value=httpx.Response(301, headers={"Location": "https://example.com/"})
        )
        target_route = router.get("https://example.com/").mock(
            return_value=httpx.Response(200, text="<title>Real Brand</title>")
        )
        router.get("http://examp1e.com").mock(side_effect=httpx.ConnectError("closed"))
        async with httpx.AsyncClient() as client:
            def_res = await probe_http(
                "examp1e.com", client, target_domain="example.com", pin_host=allow_www
            )

    assert not target_route.called
    assert def_res.redirect == "https://example.com/"
    assert def_res.redirect_chain == ["https://www.examp1e.com/", "https://example.com/"]
    dr = DomainResult(
        domain="examp1e.com",
        kind=PermutationType.HOMOGLYPH,
        resolves=True,
        redirects_to=def_res.redirect,
    )
    assert is_defensive(dr, "example.com") is True


# ---------------------------------------------------------------------------
# 3. SimHash HTML fingerprinting & Brand-asset hotlinking
# ---------------------------------------------------------------------------


def test_simhash_detects_cloned_html_and_separates_unrelated_pages() -> None:
    target_html = """
    <html><head><title>Acme Bank Online Banking</title></head>
    <body>
      <header><nav><a href="/accounts">Accounts</a><a href="/cards">Cards</a></nav></header>
      <main><section><h1>Welcome to Acme Bank Portal</h1>
        <form action="/login"><input type="text" name="user"><input type="password" name="pass">
        <button>Sign in securely to manage your accounts and transfers</button></form>
      </section></main>
      <footer>Copyright Acme Bank Financial Group All Rights Reserved</footer>
    </body></html>
    """
    cloned_html = target_html.replace("Welcome to Acme Bank Portal", "Sign in to Acme Bank")
    unrelated_html = """
    <html><head><title>Fresh Mountain Bakery Recipes</title></head>
    <body><article><h2>Sourdough bread flour water salt fermentation schedule</h2>
    <p>Bake in dutch oven preheated to high temperature for crusty artisan loaves.</p>
    </article></body></html>
    """

    h_target = simhash_html(target_html)
    h_clone = simhash_html(cloned_html)
    h_other = simhash_html(unrelated_html)
    assert h_target is not None and h_clone is not None and h_other is not None
    assert simhash_similarity(h_target, h_clone) >= 0.85
    assert simhash_similarity(h_target, h_other) < 0.80
    assert simhash_html("<html></html>") is None


def test_detect_target_hotlinks_and_scoring() -> None:
    phish_html = (
        '<html><head><link rel="stylesheet" href="https://static.example.com/app.css"></head>'
        '<body><img src="https://example.com/logo.png"><p>Sign in to verify your account now</p>'
        "</body></html>"
    )
    page = analyze_page("https://examp1e.com", phish_html, target_domain="example.com")
    assert page.hotlinks_target is True
    assert (
        detect_target_hotlinks("https://example.com", ["https://example.com/a.png"], "example.com")
        is False
    )

    target_hash = page.simhash
    assert target_hash is not None
    dr = DomainResult(
        domain="examp1e.com",
        kind=PermutationType.HOMOGLYPH,
        resolves=True,
        http_status=200,
        html_simhash=target_hash,
        hotlinks_target=True,
        page_title="Domain Parked",  # Must NOT downgrade hotlinking clone
    )
    scored = score(dr, target="example.com", target_simhash=target_hash)
    assert scored.is_parked is False
    assert scored.content_similarity == 1.0
    assert scored.risk_level == RiskLevel.CRITICAL
    assert any("cloned page content" in r for r in scored.risk_reasons)
    assert any("hotlinks brand assets" in r for r in scored.risk_reasons)


# ---------------------------------------------------------------------------
# 4. Passive Team Cymru ASN enrichment & Campaign Clustering
# ---------------------------------------------------------------------------


def test_cymru_query_and_parsers() -> None:
    assert _cymru_origin_query("1.2.3.4") == "4.3.2.1.origin.asn.cymru.com"
    assert _cymru_origin_query("2001:db8::1") is None  # documentation range is non-global
    assert _cymru_origin_query("2606:4700:4700::1111") is not None
    assert _cymru_origin_query("2606:4700:4700::1111").endswith(".origin6.asn.cymru.com")  # type: ignore[union-attr]
    assert _cymru_origin_query("10.0.0.1") is None
    assert parse_origin_txt("15169 36040 | 8.8.8.0/24 | US | arin | 2023-12-28") == "AS15169"
    assert parse_origin_txt("not-a-number | prefix") is None
    assert parse_org_txt("15169 | US | arin | 2000-03-30 | GOOGLE, US") == "GOOGLE, US"


@pytest.mark.asyncio
async def test_lookup_asn_caches_org_lookups() -> None:
    calls: list[str] = []

    async def fake_txt(qname: str) -> list[str]:
        calls.append(qname)
        if qname.endswith(".origin.asn.cymru.com"):
            return ["13335 | 1.1.1.0/24 | AU | apnic | 2011-08-11"]
        if qname == "AS13335.asn.cymru.com":
            return ["13335 | US | arin | 2010-07-14 | CLOUDFLARENET, US"]
        return []

    org_cache: dict[str, str | None] = {}
    asn1, org1 = await lookup_asn("1.1.1.1", fake_txt, org_cache)
    asn2, org2 = await lookup_asn("1.0.0.1", fake_txt, org_cache)
    assert (asn1, org1) == ("AS13335", "CLOUDFLARENET, US")
    assert (asn2, org2) == ("AS13335", "CLOUDFLARENET, US")
    assert calls.count("AS13335.asn.cymru.com") == 1


def test_assign_clusters_groups_shared_ip_and_ignores_benign_or_private() -> None:
    a = DomainResult(
        domain="a.com", kind=PermutationType.TYPO, resolves=True, ip_addresses=["93.184.216.34"]
    )
    b = DomainResult(
        domain="b.com", kind=PermutationType.COMBO, resolves=True, ip_addresses=["93.184.216.34"]
    )
    c = DomainResult(
        domain="parked.com",
        kind=PermutationType.TYPO,
        resolves=True,
        ip_addresses=["93.184.216.34"],
        is_parked=True,
    )
    d = DomainResult(
        domain="solo.com", kind=PermutationType.TYPO, resolves=True, ip_addresses=["8.8.8.8"]
    )
    priv1 = DomainResult(
        domain="p1.com", kind=PermutationType.TYPO, resolves=True, ip_addresses=["10.0.0.1"]
    )
    priv2 = DomainResult(
        domain="p2.com", kind=PermutationType.TYPO, resolves=True, ip_addresses=["10.0.0.1"]
    )

    clusters = assign_clusters([a, b, c, d, priv1, priv2])
    assert clusters == {"cluster-1": ["a.com", "b.com"]}
    assert a.cluster_id == "cluster-1"
    assert b.cluster_id == "cluster-1"
    assert c.cluster_id is None
    assert d.cluster_id is None
    assert priv1.cluster_id is None


# ---------------------------------------------------------------------------
# 5. SARIF 2.1.0 Exporter & Extended Diff & Reporters/Dossier
# ---------------------------------------------------------------------------


def test_sarif_single_and_aggregate_output() -> None:
    threat = DomainResult(
        domain="examp1e.com",
        kind=PermutationType.HOMOGLYPH,
        resolves=True,
        ip_addresses=["93.184.216.34"],
        asn="AS15133",
        asn_org="EDGECAST, US",
        cluster_id="cluster-1",
        hotlinks_target=True,
        content_similarity=0.92,
        risk_score=85,
        risk_level=RiskLevel.CRITICAL,
        risk_reasons=["hotlinks brand assets from target domain (+25)"],
    )
    report = ScanReport(
        target="example.com",
        total_permutations=10,
        results=[threat],
        clusters={"cluster-1": ["examp1e.com", "examp1e.net"]},
    )
    parsed = json.loads(to_sarif(report))
    assert parsed["version"] == "2.1.0"
    run = parsed["runs"][0]
    assert run["tool"]["driver"]["name"] == "Otacon"
    assert len(run["tool"]["driver"]["rules"]) == 1
    assert run["tool"]["driver"]["rules"][0]["id"] == "otacon/homoglyph"
    res = run["results"][0]
    assert res["level"] == "error"
    assert res["properties"]["security-severity"] == "8.5"
    assert res["properties"]["asn"] == "AS15133"
    assert res["properties"]["clusterId"] == "cluster-1"
    assert "examp1e[.]com" in res["message"]["text"]

    agg = json.loads(aggregate_sarif({"example.com": report}))
    assert agg["runs"][0]["properties"]["targets"] == ["example.com"]


def test_cli_scan_writes_sarif_report(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    async def fake_run_scan(domain: str, *args: Any, **kwargs: Any) -> ScanReport:
        return ScanReport(
            target=domain,
            total_permutations=1,
            results=[
                DomainResult(
                    domain="examp1e.com",
                    kind=PermutationType.HOMOGLYPH,
                    resolves=True,
                    risk_score=70,
                    risk_level=RiskLevel.HIGH,
                )
            ],
        )

    monkeypatch.setattr("otacon.cli.commands.scan._run_scan", fake_run_scan)
    sarif_path = tmp_path / "results.sarif"
    result = CliRunner().invoke(app, ["scan", "example.com", "--sarif", str(sarif_path)])
    assert result.exit_code == 0
    assert sarif_path.exists()
    data = json.loads(sarif_path.read_text(encoding="utf-8"))
    assert data["version"] == "2.1.0"
    assert len(data["runs"][0]["results"]) == 1


def test_extended_diff_detects_ns_asn_http_and_hotlinks() -> None:
    old = ScanReport(
        target="example.com",
        results=[
            DomainResult(
                domain="examp1e.com",
                kind=PermutationType.HOMOGLYPH,
                resolves=True,
                ns_records=["ns1.old.net"],
                asn="AS100",
                has_ssl=True,
                ssl_issuer="OldCA",
                http_status=404,
                page_title="Not Found",
            )
        ],
    )
    new = ScanReport(
        target="example.com",
        results=[
            DomainResult(
                domain="examp1e.com",
                kind=PermutationType.HOMOGLYPH,
                resolves=True,
                ns_records=["ns1.new.net"],
                asn="AS200",
                has_ssl=True,
                ssl_issuer="Let's Encrypt",
                http_status=200,
                page_title="Acme Login",
                redirects_to="https://examp1e.com/login",
                hotlinks_target=True,
            )
        ],
    )
    diff = compute_diff(old, new)
    changes = diff.modified_domains[0].changes
    assert any("NS changed:" in c for c in changes)
    assert any("ASN changed: AS100 → AS200" in c for c in changes)
    assert any("SSL issuer changed: OldCA → Let's Encrypt" in c for c in changes)
    assert any("HTTP status changed: 404 → 200" in c for c in changes)
    assert any("Page title changed:" in c for c in changes)
    assert any("Redirect changed:" in c for c in changes)
    assert any("hotlinks assets" in c for c in changes)

    # ASN caveat when one scan disabled ASN
    no_asn = ScanReport(target="example.com", options=ScanOptions(asn=False), results=new.results)
    diff_caveat = compute_diff(old, no_asn)
    assert any("ASN" in c for c in diff_caveat.caveats)
    assert not any("ASN changed:" in c for c in diff_caveat.modified_domains[0].changes)


def test_console_html_and_dossier_surface_pro_signals() -> None:
    res = DomainResult(
        domain="examp1e.com",
        kind=PermutationType.HOMOGLYPH,
        resolves=True,
        ip_addresses=["93.184.216.34"],
        asn="AS15133",
        asn_org="EDGECAST <US>",
        cluster_id="cluster-1",
        hotlinks_target=True,
        redirect_chain=["https://examp1e.com/login"],
        http_status=200,
        content_similarity=0.94,
        risk_score=90,
        risk_level=RiskLevel.CRITICAL,
    )
    console_text = console_domain_cell(res).plain
    assert "[hotlinks-brand]" in console_text
    assert "[cluster-1]" in console_text
    assert "AS15133" in console_text

    html_cell = html_domain_cell(res)
    assert "hotlinks brand" in html_cell
    assert "cluster-1" in html_cell
    assert "EDGECAST &lt;US&gt;" in html_cell  # escaped!

    ev_labels = {label for label, _fact, _meaning in _evidence(res)}
    assert {"Hosting ASN", "Cluster", "Redirects", "Brand Assets"} <= ev_labels
