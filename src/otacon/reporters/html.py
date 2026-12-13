"""Self-contained zero-JS HTML report generator with SVG charts and CSS filtering."""

from __future__ import annotations

import html
from datetime import UTC, datetime
from urllib.parse import quote

from ..core.models import DomainResult, ScanReport
from ..core.types import RiskLevel
from ..net.whois import format_age
from ..scoring.engine import count_fresh, get_age_fresh_days, get_age_new_days
from ..utils.theme import GLYPH_DEFENSIVE, LOGO_DOTS_BOT, LOGO_DOTS_TOP
from ..utils.validate import parse_redirect
from ._summary import count_risk_levels, scan_limitations

_CSS = """
:root {
    --bg:#0d0d0d; --surface:#151515; --surface2:#1e1e1e;
    --border:#00875f; --brand:#00d7af;
    --ok:#5fd700; --info:#5fafff; --warn:#ffd700;
    --danger:#ff5f5f; --crit-fg:#fff; --crit-bg:#870000;
    --muted:#8a8a8a; --field:#afafaf; --value:#fff;
}
*{box-sizing:border-box}
body{background:var(--bg);color:var(--value);font-family:'Courier New',monospace;
     margin:0;padding:2em;line-height:1.5}
a{color:var(--info)}
.brand{color:var(--brand);font-weight:bold}
.ok{color:var(--ok)}
.info{color:var(--info)}
.warn{color:var(--warn)}
.danger{color:var(--danger)}
.critical{color:var(--crit-fg);background:var(--crit-bg);padding:.1em .3em;border-radius:2px}
.muted{color:var(--muted)}
.field{color:var(--field)}
.value{color:var(--value)}
.logo{color:var(--brand);white-space:pre;font-size:.9em;margin:0}
header{border-bottom:1px solid var(--border);padding-bottom:1em;margin-bottom:1.5em}
.meta{color:var(--muted);font-size:.9em;margin-top:.5em}
.verdict{font-size:1.05em;margin-bottom:1.5em;padding:.6em 1em;
         border-left:3px solid var(--brand);background:var(--surface)}
table{width:100%;border-collapse:collapse;font-size:.9em}
thead th{background:var(--surface2);color:var(--field);padding:.5em .75em;
         text-align:left;border-bottom:1px solid var(--border);white-space:nowrap}
tbody tr{border-bottom:1px solid #1e1e1e}
tbody tr:hover{background:var(--surface)}
td{padding:.45em .75em;vertical-align:top}
.domain-name{color:var(--value);font-weight:bold}
.technique{color:var(--muted);font-size:.85em}
.page-title{color:var(--muted);font-size:.85em;font-style:italic}
.defensive{color:var(--warn)}
.check-yes{color:var(--ok)}
.check-no{color:var(--muted)}
.http-2xx{color:var(--ok)}
.http-3xx{color:var(--info)}
.http-4xx{color:var(--muted)}
.http-5xx{color:var(--warn)}
.age-fresh{color:var(--danger)}
.age-warn{color:var(--warn)}
details summary{cursor:pointer;color:var(--muted);font-size:.8em;margin-top:.3em}
details ul{margin:.3em 0 0 1em;padding:0;font-size:.8em;color:var(--muted)}
footer{margin-top:2em;border-top:1px solid var(--border);
       padding-top:1em;color:var(--muted);font-size:.85em}
.filter-radio{display:none}
.filter-bar{margin:1em 0 .8em;display:flex;gap:.5em;align-items:center;flex-wrap:wrap}
.filter-title{color:var(--field);font-size:.85em;font-weight:bold;margin-right:.4em}
.filter-bar label{
    padding:.25em .65em;
    border:1px solid var(--border);
    border-radius:3px;
    background:var(--surface);
    color:var(--field);
    cursor:pointer;
    font-size:.82em;
    user-select:none;
}
.filter-all:checked ~ .filter-bar .lbl-all,
.filter-threats:checked ~ .filter-bar .lbl-threats,
.filter-crit:checked ~ .filter-bar .lbl-crit,
.filter-high:checked ~ .filter-bar .lbl-high,
.filter-mx:checked ~ .filter-bar .lbl-mx{
    background:var(--brand);
    color:#000;
    font-weight:bold;
    border-color:var(--brand);
}
.filter-threats:checked ~ .table-wrap table tbody tr.row-safe{display:none}
.filter-crit:checked ~ .table-wrap table tbody tr:not(.row-critical){display:none}
.filter-high:checked ~ .table-wrap table tbody tr:not(.row-high){display:none}
.filter-mx:checked ~ .table-wrap table tbody tr:not(.has-mx){display:none}
.sandbox-tag{
    font-size:.75em;
    color:var(--info);
    text-decoration:none;
    padding:.1em .4em;
    border:1px solid #2a4365;
    border-radius:2px;
    margin-left:.5em;
    vertical-align:middle;
}
.sandbox-tag:hover{background:#1a365d;color:#fff}
.badge{
    font-size:.7em;
    padding:.1em .4em;
    border-radius:2px;
    margin-left:.4em;
    text-transform:uppercase;
    font-weight:600;
    vertical-align:middle;
}
.badge.critical{background:rgba(255,0,0,0.2);color:#ff5f5f;border:1px solid #ff0000}
.badge.warn{background:rgba(255,215,0,0.2);color:#ffd700;border:1px solid #ffd700}
.badge.info{background:rgba(95,175,255,0.2);color:#5fafff;border:1px solid #5fafff}
.badge.muted{background:rgba(128,128,128,0.2);color:#888;border:1px solid #666}
.defanged-domain{font-family:'Courier New',monospace;color:var(--value)}
.risk-chart {
    width: 100%;
    height: 20px;
    border-radius: 3px;
    overflow: hidden;
    background: var(--surface2);
    margin: .6em 0 .3em;
}
.chart-legend {
    display: flex;
    gap: 1.2em;
    font-size: .8em;
    color: var(--muted);
    margin-bottom: .8em;
    flex-wrap: wrap;
}
.legend-item{display:inline-flex;align-items:center;gap:.4em}
.legend-swatch{width:10px;height:10px;border-radius:2px;display:inline-block}
"""

_CSP = (
    "default-src 'none'; "
    "style-src 'unsafe-inline'; "
    "img-src data:; "
    "base-uri 'none'; "
    "form-action 'none';"
)

_LEVEL_COLOR: dict[RiskLevel, str] = {
    RiskLevel.SAFE: "#5fd700",
    RiskLevel.LOW: "#5fafff",
    RiskLevel.MEDIUM: "#ffd700",
    RiskLevel.HIGH: "#ff5f5f",
    RiskLevel.CRITICAL: "#ff0000",
}

_LEVEL_CLASS: dict[RiskLevel, str] = {
    RiskLevel.SAFE: "ok",
    RiskLevel.LOW: "info",
    RiskLevel.MEDIUM: "warn",
    RiskLevel.HIGH: "danger",
    RiskLevel.CRITICAL: "critical",
}


def _h(text: str) -> str:
    return html.escape(text)


def _check(value: bool) -> str:
    return '<span class="check-yes">✓</span>' if value else '<span class="check-no">—</span>'


def _http_cell(status: int | None) -> str:
    if status is None:
        return '<span class="check-no">—</span>'
    if 200 <= status < 300:
        cls = "http-2xx"
    elif 300 <= status < 400:
        cls = "http-3xx"
    elif 400 <= status < 500:
        cls = "http-4xx"
    else:
        cls = "http-5xx"
    return f'<span class="{cls}">{status}</span>'


def _age_cell(age_days: int | None) -> str:
    if age_days is None:
        return '<span class="check-no">—</span>'
    label = _h(format_age(age_days))
    if age_days < get_age_fresh_days():
        cls = "age-fresh"
    elif age_days < get_age_new_days():
        cls = "age-warn"
    else:
        cls = "value"
    return f'<span class="{cls}">{label}</span>'


def _risk_cell(score: int, level: RiskLevel) -> str:
    color = _LEVEL_COLOR[level]
    cls = _LEVEL_CLASS[level]
    bar = (
        f'<div style="background:{color};width:{score}%;height:6px;border-radius:3px;'
        f'display:inline-block;vertical-align:middle;min-width:4px;max-width:120px"></div>'
    )
    return f'{bar}<span class="{cls}" style="font-weight:bold;margin-left:.4em">{score}</span>'


def _domain_cell(r: DomainResult) -> str:
    dom = _h(r.domain)
    defanged = _h(r.domain.replace(".", "[.]"))
    href = quote(r.domain, safe=".-")
    sandbox_url = f"https://urlscan.io/search/#{href}"
    sandbox_link = (
        f'<a href="{sandbox_url}" target="_blank" rel="noopener noreferrer" '
        f'class="sandbox-tag" title="Inspect safely on urlscan.io">sandbox ↗</a>'
    )
    badges: list[str] = []
    if r.is_sinkhole:
        badges.append('<span class="badge info">sinkhole</span>')
    elif r.is_parked:
        badges.append('<span class="badge muted">parked</span>')
    if r.dnsbl_listed:
        badges.append('<span class="badge critical">DBL listed</span>')
    if r.favicon_matches_target:
        badges.append('<span class="badge critical">cloned favicon</span>')
    if r.hotlinks_target:
        badges.append('<span class="badge critical">hotlinks brand</span>')
    if r.has_login_form:
        badges.append('<span class="badge warn">login form</span>')
    if r.has_mx and r.is_mail_spoofable:
        badges.append(
            '<span class="badge warn" title="No DMARC enforcement - email spoofable">'
            "spoofable mail</span>"
        )
    if r.cluster_id:
        badges.append(f'<span class="badge info">{_h(r.cluster_id)}</span>')
    badge_html = f" {' '.join(badges)}" if badges else ""

    asn_meta = ""
    if r.asn:
        asn_text = f"{r.asn} ({r.asn_org})" if r.asn_org else r.asn
        asn_meta = f' <span class="technique">· {_h(asn_text)}</span>'

    parts: list[str] = [
        f'<span class="domain-name" title="{dom}">'
        f'<code class="defanged-domain">{defanged}</code>'
        f" {sandbox_link}"
        f"{badge_html}"
        f"</span>",
        f'<br><span class="technique">{_h(r.kind.value)}</span>{asn_meta}',
    ]
    if r.is_likely_defensive and r.redirects_to:
        parsed = parse_redirect(r.redirects_to)
        host = (parsed[0] if parsed else "") or r.redirects_to
        parts.append(f'<span class="defensive"> {GLYPH_DEFENSIVE} {_h(host)}</span>')
    if r.page_title:
        parts.append(f'<br><span class="page-title">"{_h(r.page_title)}"</span>')
    if r.risk_reasons:
        items = "".join(f"<li>{_h(reason)}</li>" for reason in r.risk_reasons)
        parts.append(f"<details><summary>why?</summary><ul>{items}</ul></details>")
    return "".join(parts)


def _chart_svg(rows: list[DomainResult]) -> str:
    if not rows:
        return ""
    counts = count_risk_levels(rows)
    total = len(rows)
    svg_parts = [
        '<svg viewBox="0 0 600 20" class="risk-chart" role="img" aria-label="Risk Distribution">'
    ]
    x = 0.0
    for level, color in _LEVEL_COLOR.items():
        cnt = counts[level]
        if cnt > 0:
            width = (cnt / total) * 600.0
            svg_parts.append(
                f'<rect x="{x:.1f}" y="2" width="{width:.1f}" height="16" fill="{color}">'
                f"<title>{level.value}: {cnt} ({cnt * 100 / total:.1f}%)</title></rect>"
            )
            x += width
    svg_parts.append("</svg>")

    legend_items = []
    for level, color in _LEVEL_COLOR.items():
        cnt = counts[level]
        if cnt > 0:
            legend_items.append(
                f'<span class="legend-item">'
                f'<span class="legend-swatch" style="background:{color}"></span> '
                f"{level.value}: {cnt}</span>"
            )
    legend_html = f'<div class="chart-legend">{" ".join(legend_items)}</div>'
    return f'<div class="chart-container">{"".join(svg_parts)}{legend_html}</div>'


def _verdict_html(report: ScanReport) -> str:
    registered = report.registered
    if not report.degraded and not registered:
        verdict = (
            '<span class="ok">✓ clean</span> '
            f'<span class="muted">— {report.total_permutations} permutations checked, '
            f"none registered</span>"
        )
    elif registered:
        threats = report.threats
        crit_count = count_risk_levels(threats)[RiskLevel.CRITICAL]
        mx_count = sum(1 for r in registered if r.has_mx)

        fresh_count = count_fresh(registered)
        icon = '<span class="critical">⚠</span>' if crit_count else '<span class="warn">●</span>'
        crit_cls = "critical" if crit_count else "muted"
        mx_cls = "danger" if mx_count else "muted"
        fresh_cls = "critical" if fresh_count else "muted"
        verdict = (
            f'{icon} <span class="value">{len(registered)} registered</span>'
            f' <span class="muted">·</span>'
            f' <span class="{crit_cls}">crit: {crit_count}</span>'
            f' <span class="muted">·</span>'
            f' <span class="{mx_cls}">mx: {mx_count}</span>'
            f' <span class="muted">·</span>'
            f' <span class="{fresh_cls}">fresh &lt;{get_age_fresh_days()}d: {fresh_count}</span>'
        )
    else:
        verdict = (
            '<span class="ok">✓ clean</span> '
            f'<span class="muted">— {report.total_permutations} permutations checked, '
            f"none registered</span>"
        )

    if not report.degraded:
        return verdict

    limitations = "".join(f"<li>{_h(reason)}</li>" for reason in scan_limitations(report))
    return (
        '<strong class="warn">⚠ Inconclusive — scan results may be incomplete.</strong>'
        f"<ul>{limitations}</ul>" + (f"<p>{verdict}</p>" if registered else "")
    )


def _table_html(
    rows: list[DomainResult],
    prefix: str = "f",
    empty_message: str = "No registered variants detected.",
) -> str:
    if not rows:
        return f'<p class="muted">{_h(empty_message)}</p>'

    counts = count_risk_levels(rows)
    crit_count = counts[RiskLevel.CRITICAL]
    high_count = counts[RiskLevel.HIGH]
    threats_count = sum(1 for r in rows if r.risk_level != RiskLevel.SAFE)
    mx_count = sum(1 for r in rows if r.has_mx)

    chart = _chart_svg(rows)

    row_html = "\n".join(
        f"<tr class='row-item row-{r.risk_level.value} {'has-mx' if r.has_mx else ''}'>"
        f"<td>{_domain_cell(r)}</td>"
        f"<td>{_risk_cell(r.risk_score, r.risk_level)}</td>"
        f"<td>{_age_cell(r.age_days)}</td>"
        f"<td style='text-align:center'>{_check(r.resolves)}</td>"
        f"<td style='text-align:center'>{_check(r.has_mx)}</td>"
        f"<td style='text-align:center'>{_check(r.has_ssl)}</td>"
        f"<td style='text-align:center'>{_http_cell(r.http_status)}</td>"
        f"</tr>"
        for r in rows
    )

    filter_radios = (
        f'<input type="radio" name="{prefix}-filter" id="{prefix}-all" '
        'class="filter-radio filter-all" checked>'
        f'<input type="radio" name="{prefix}-filter" id="{prefix}-threats" '
        'class="filter-radio filter-threats">'
        f'<input type="radio" name="{prefix}-filter" id="{prefix}-crit" '
        'class="filter-radio filter-crit">'
        f'<input type="radio" name="{prefix}-filter" id="{prefix}-high" '
        'class="filter-radio filter-high">'
        f'<input type="radio" name="{prefix}-filter" id="{prefix}-mx" '
        'class="filter-radio filter-mx">'
    )

    filter_bar = (
        '<div class="filter-bar">'
        '<span class="filter-title">Filter:</span>'
        f'<label for="{prefix}-all" class="lbl-all">All ({len(rows)})</label>'
        f'<label for="{prefix}-threats" class="lbl-threats">Threats ({threats_count})</label>'
        f'<label for="{prefix}-crit" class="lbl-crit">Critical ({crit_count})</label>'
        f'<label for="{prefix}-high" class="lbl-high">High ({high_count})</label>'
        f'<label for="{prefix}-mx" class="lbl-mx">MX ({mx_count})</label>'
        "</div>"
    )

    return (
        f'<div class="report-section">'
        f"{chart}"
        f"{filter_radios}"
        f"{filter_bar}"
        f'<div class="table-wrap"><table>'
        f"<thead><tr>"
        f"<th>Domain</th><th>Risk</th><th>Age</th>"
        f"<th>DNS</th><th>MX</th><th>SSL</th><th>HTTP</th>"
        f"</tr></thead><tbody>{row_html}</tbody></table></div></div>"
    )


_HTML_LOGO = (
    f" {LOGO_DOTS_TOP}\n"
    '   OTAC<span class="brand">\u041e</span>N'
    '  <span class="muted">[0x041E] homoglyph target</span>\n'
    f' {LOGO_DOTS_BOT}  <span class="muted">domain impersonation detector</span>'
)


def _render_document(
    title: str,
    meta_line: str,
    body: str,
    *,
    extra_css: str = "",
) -> str:
    """Wraps report sections in the shared self-contained HTML shell."""
    style = f"{_CSS}\n{extra_css}" if extra_css else _CSS
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <meta http-equiv="Content-Security-Policy" content="{_CSP}">
  <meta name="referrer" content="no-referrer">
  <title>{title}</title>
  <style>{style}</style>
</head>
<body>
  <header>
    <pre class="logo">{_HTML_LOGO}</pre>
    <div class="meta">{meta_line}</div>
  </header>
{body}
</body>
</html>"""


def to_html(report: ScanReport) -> str:
    """Returns a complete self-contained HTML document for the scan report."""
    target = _h(report.target)
    started = report.started_at.astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC")

    rows = sorted(report.registered, key=lambda r: r.risk_score, reverse=True)
    threats = report.threats
    registered = report.registered
    threat_counts = count_risk_levels(threats)
    med = threat_counts[RiskLevel.MEDIUM]
    high = threat_counts[RiskLevel.HIGH]
    crit = threat_counts[RiskLevel.CRITICAL]
    defensive = sum(1 for r in registered if r.is_likely_defensive)

    sep = ' <span class="muted">·</span> '
    footer_parts = [
        f"Permutations: {report.total_permutations}",
        f"registered: {len(registered)}",
        f'<span class="warn">med: {med}</span>',
        f'<span class="danger">high: {high}</span>',
        f'<span class="critical">crit: {crit}</span>',
    ]
    if defensive:
        footer_parts.append(f'<span class="warn">{GLYPH_DEFENSIVE} {defensive} defensive</span>')

    meta_line = (
        f'<span class="field">Target:</span> <span class="value">{target}</span> &nbsp;'
        f'<span class="field">Date:</span> <span class="value">{started}</span> &nbsp;'
        f'<span class="field">Permutations:</span>'
        f' <span class="value">{report.total_permutations}</span>'
    )
    defensive_note = (
        f'&nbsp;&nbsp;<span class="warn">{GLYPH_DEFENSIVE} = likely defensive'
        " (redirects to original)</span>"
        if defensive
        else ""
    )

    empty_message = (
        "No registered variants were observed in completed checks."
        if report.degraded
        else "No registered variants detected."
    )
    body = (
        f'\n  <div class="verdict">{_verdict_html(report)}</div>\n\n'
        f"  {_table_html(rows, empty_message=empty_message)}\n\n"
        f"  <footer>\n"
        f"    {sep.join(footer_parts)}\n"
        f"    {defensive_note}\n"
        f"  </footer>"
    )
    return _render_document(f"Otacon — {target}", meta_line, body)


def aggregate_html(reports: dict[str, ScanReport]) -> str:
    """Returns a self-contained HTML document aggregating results for all scanned domains."""
    started = datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")
    total_registered = sum(len(r.registered) for r in reports.values())

    summary_rows = ""
    for domain, report in reports.items():
        registered = report.registered
        counts = count_risk_levels(report.threats)
        crit = counts[RiskLevel.CRITICAL]
        high = counts[RiskLevel.HIGH]
        med = counts[RiskLevel.MEDIUM]
        low = counts[RiskLevel.LOW]
        summary_rows += (
            f"<tr>"
            f"<td class='value'><a href='#{_h(domain)}'>{_h(domain)}</a></td>"
            f"<td>{len(registered)}</td>"
            f"<td class='critical'>{crit}</td>"
            f"<td class='danger'>{high}</td>"
            f"<td class='warn'>{med}</td>"
            f"<td class='info'>{low}</td>"
            f"</tr>"
        )

    summary_table = (
        "<h2>Summary</h2>"
        "<table>"
        "<thead><tr>"
        "<th>Domain</th><th>Registered</th>"
        "<th>Critical</th><th>High</th><th>Medium</th><th>Low</th>"
        "</tr></thead>"
        f"<tbody>{summary_rows}</tbody>"
        "</table>"
    )

    domain_sections = ""
    for idx, (domain, report) in enumerate(reports.items()):
        rows = sorted(report.registered, key=lambda r: r.risk_score, reverse=True)
        domain_sections += (
            f'<h2 id="{_h(domain)}">{_h(domain)}</h2>'
            f'<div class="verdict">{_verdict_html(report)}</div>'
            f"{
                _table_html(
                    rows,
                    prefix=f'f-{idx}',
                    empty_message=(
                        'No registered variants were observed in completed checks.'
                        if report.degraded
                        else 'No registered variants detected.'
                    ),
                )
            }"
        )

    meta_line = (
        f'<span class="field">Date:</span> <span class="value">{started}</span>'
        f' &nbsp; <span class="field">Domains:</span>'
        f' <span class="value">{len(reports)}</span>'
        f' &nbsp; <span class="field">Total registered:</span>'
        f' <span class="value">{total_registered}</span>'
    )

    h2_style = (
        "color:var(--brand);border-bottom:1px solid var(--border);"
        "padding-bottom:.3em;margin-top:2em"
    )
    body = f"  {summary_table}\n  {domain_sections}"
    return _render_document(
        "Otacon — Multi-domain Scan",
        meta_line,
        body,
        extra_css=f"h2{{{h2_style}}}",
    )


__all__ = [
    "_age_cell",
    "_chart_svg",
    "_check",
    "_domain_cell",
    "_h",
    "_http_cell",
    "_risk_cell",
    "_table_html",
    "_verdict_html",
    "aggregate_html",
    "to_html",
]
