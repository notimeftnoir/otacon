"""Webhook notification formatting and delivery for SOC / Slack / Discord / Teams."""

from __future__ import annotations

import logging
import re
from typing import Any
from urllib.parse import urlparse

import httpx

from .config import parse_webhook_url
from .core.types import RiskLevel
from .diff import DomainDiff, ReportDiff
from .net.content import _strip_unsafe_chars
from .net.http import USER_AGENT

_log = logging.getLogger("otacon.notify")
_DISCORD_MAX_CHARS = 1950
_CHANGE_DETAIL_MAX = 220
_SCHEME_RE = re.compile(r"\bhttp(s?)://", re.IGNORECASE)
_DOMAIN_DOT_RE = re.compile(r"(?<=[A-Za-z0-9])\.(?=[A-Za-z])")
_MENTION_RE = re.compile(r"@(everyone|here)\b", re.IGNORECASE)
_SLACK_MENTION_RE = re.compile(r"<!([^>]+)>")


def _defang(domain: str) -> str:
    """Defangs dots in a domain so chat clients do not render clickable phishing links."""
    return domain.replace(".", "[.]")


def _redact_webhook_url(url: str) -> str:
    """Returns scheme and host only so secret webhook path tokens are never logged."""
    parsed = urlparse(url)
    host = parsed.hostname or ""
    if ":" in host:
        host = f"[{host}]"
    port = f":{parsed.port}" if parsed.port is not None else ""
    return f"{parsed.scheme}://{host}{port}/<redacted>"


def _sanitize_alert_text(text: str) -> str:
    """Defangs URLs/domains and neutralises chat mention or Markdown injection."""
    cleaned = _strip_unsafe_chars(text.replace("\r", " ").replace("\n", " "))
    cleaned = " ".join(cleaned.split()).replace("`", "'")
    cleaned = _SCHEME_RE.sub(lambda m: f"hxxp{m.group(1).lower()}://", cleaned)
    cleaned = _DOMAIN_DOT_RE.sub("[.]", cleaned)
    cleaned = _MENTION_RE.sub(r"@ \1", cleaned)
    cleaned = _SLACK_MENTION_RE.sub(r"< !\1>", cleaned)
    return cleaned[:_CHANGE_DETAIL_MAX]


def detect_webhook_format(url: str, explicit: str = "auto") -> str:
    """Selects payload format (``json``, ``slack``, ``discord``, or ``teams``) for *url*."""
    if explicit != "auto":
        return explicit.lower()
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    path = parsed.path.lower()
    if host == "hooks.slack.com" or host.endswith(".slack.com"):
        return "slack"
    if (host in ("discord.com", "discordapp.com") or host.endswith(".discord.com")) and (
        "/api/webhooks/" in path
    ):
        return "discord"
    if host.endswith(".webhook.office.com") or host.endswith(".logic.azure.com"):
        return "teams"
    return "json"


def filter_alertable_diff(diff: ReportDiff, min_risk: RiskLevel = RiskLevel.LOW) -> ReportDiff:
    """Returns a copy of *diff* retaining only new/modified items at or above *min_risk*."""
    new_items = [d for d in diff.new_domains if d.risk_level.rank >= min_risk.rank]
    mod_items = [d for d in diff.modified_domains if d.risk_level.rank >= min_risk.rank]
    return ReportDiff(
        target=diff.target,
        old_date=diff.old_date,
        new_date=diff.new_date,
        new_domains=new_items,
        dropped_domains=[],
        modified_domains=mod_items,
        caveats=list(diff.caveats),
    )


def _format_domain_line(item: DomainDiff, prefix: str) -> str:
    safe_changes = [_sanitize_alert_text(c) for c in item.changes]
    details = f" — {'; '.join(safe_changes)}" if safe_changes else ""
    return (
        f"- [{prefix}] `{_defang(item.domain)}` "
        f"({item.risk_level.value.upper()} {item.risk_score}/100){details}"
    )


def _format_markdown_alert(diff: ReportDiff, *, degraded: bool = False) -> str:
    """Builds a concise, defanged alert message for Slack, Discord, or Teams."""
    header = f"**Otacon Alert** — target `{_defang(diff.target)}`"
    if degraded:
        header += " *(scan degraded)*"
    lines = [header]
    for item in diff.new_domains[:15]:
        lines.append(_format_domain_line(item, "NEW"))
    for item in diff.modified_domains[:15]:
        lines.append(_format_domain_line(item, "CHANGED"))
    omitted = max(0, len(diff.new_domains) - 15) + max(0, len(diff.modified_domains) - 15)
    if omitted:
        lines.append(f"- … and {omitted} more change(s)")
    return "\n".join(lines)


def build_webhook_payload(
    diff: ReportDiff,
    *,
    fmt: str = "json",
    degraded: bool = False,
) -> dict[str, Any]:
    """Builds a structured JSON or chat-client webhook payload for *diff*."""
    if fmt == "discord":
        text = _format_markdown_alert(diff, degraded=degraded)
        return {"content": text[:_DISCORD_MAX_CHARS]}
    if fmt in ("slack", "teams"):
        return {"text": _format_markdown_alert(diff, degraded=degraded)}
    return {
        "event": "otacon.watch.alert",
        "target": diff.target,
        "defanged_target": _defang(diff.target),
        "old_date": diff.old_date.isoformat() if diff.old_date else None,
        "new_date": diff.new_date.isoformat() if diff.new_date else None,
        "degraded": degraded,
        "has_critical_threat": diff.has_critical_threat,
        "new_domains": [
            {
                "domain": d.domain,
                "defanged_domain": _defang(d.domain),
                "status": d.status,
                "risk_level": d.risk_level.value,
                "risk_score": d.risk_score,
            }
            for d in diff.new_domains
        ],
        "modified_domains": [
            {
                "domain": d.domain,
                "defanged_domain": _defang(d.domain),
                "risk_level": d.risk_level.value,
                "risk_score": d.risk_score,
                "changes": list(d.changes),
            }
            for d in diff.modified_domains
        ],
        "caveats": list(diff.caveats),
    }


async def send_webhook(
    url: str,
    diff: ReportDiff,
    *,
    fmt: str = "auto",
    degraded: bool = False,
    timeout: float = 10.0,
    proxy: str | None = None,
    client: httpx.AsyncClient | None = None,
) -> bool:
    """Delivers an alert webhook for *diff*, returning True on HTTP 2xx."""
    safe_url = parse_webhook_url(url)
    if safe_url is None:
        return False
    resolved_fmt = detect_webhook_format(safe_url, fmt)
    payload = build_webhook_payload(diff, fmt=resolved_fmt, degraded=degraded)
    headers = {"User-Agent": USER_AGENT, "Content-Type": "application/json"}
    try:
        if client is not None:
            resp = await client.post(safe_url, json=payload, headers=headers, timeout=timeout)
        else:
            async with httpx.AsyncClient(
                timeout=timeout,
                proxy=proxy,
                follow_redirects=False,
            ) as http:
                resp = await http.post(safe_url, json=payload, headers=headers)
        if 200 <= resp.status_code < 300:
            return True
        _log.warning("Webhook %s returned HTTP %d", _redact_webhook_url(safe_url), resp.status_code)
        return False
    except Exception as exc:
        _log.warning("Webhook delivery to %s failed: %r", _redact_webhook_url(safe_url), exc)
        return False


__all__ = [
    "build_webhook_payload",
    "detect_webhook_format",
    "filter_alertable_diff",
    "send_webhook",
]
