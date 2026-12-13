"""Scoring weights configuration for risk calculations."""

from __future__ import annotations

import logging
from typing import Any

from ..core.types import PermutationType

_log = logging.getLogger("otacon.scoring.config")

_ALLOWED_WEIGHT_KEYS: frozenset[str] = frozenset(
    {
        "points_resolves",
        "points_http_2xx",
        "points_http_3xx",
        "points_http_4xx",
        "points_http_5xx",
        "points_mx",
        "points_ssl",
        "points_ssl_fresh",
        "points_ssl_san_mismatch",
        "points_redirect",
        "points_age_fresh",
        "points_age_new",
        "points_age_recent",
        "points_age_established",
        "points_age_veteran",
        "points_cloned_title",
        "points_cloned_favicon",
        "points_cloned_content",
        "points_hotlinked_assets",
        "points_login_form",
        "points_dnsbl",
        "points_mail_spoofable",
        "infra_cap",
    }
)


class ScoringWeights:
    """Configurable scoring weights for risk calculation."""

    def __init__(self, overrides: dict[str, Any] | None = None) -> None:
        if overrides is not None and not isinstance(overrides, dict):
            raise TypeError("overrides must be a dict")

        self.points_resolves = 10
        self.points_http_2xx = 15
        self.points_http_3xx = 10
        self.points_http_4xx = 5
        self.points_http_5xx = 3
        self.points_mx = 25
        self.points_ssl = 15
        self.points_ssl_fresh = 10
        self.points_ssl_san_mismatch = 5
        self.points_redirect = 5
        self.points_age_fresh = 20
        self.points_age_new = 12
        self.points_age_recent = 5
        self.points_age_established = -15
        self.points_age_veteran = -30
        self.points_cloned_title = 25
        self.points_cloned_favicon = 35
        self.points_cloned_content = 30
        self.points_hotlinked_assets = 25
        self.points_login_form = 20
        self.points_dnsbl = 50
        self.points_mail_spoofable = 15

        # Resolving, answering HTTP, having MX and holding a certificate are what
        # every working website looks like; summed raw they reached ~85 points and
        # made any live domain critical on their own. Capped, they establish "this
        # is live and usable for an attack" while leaving the decisive range to the
        # impersonation evidence (cloned title/favicon, login form, DNSBL, age).
        self.infra_cap = 35

        self.kind_base: dict[PermutationType, int] = {
            PermutationType.HOMOGLYPH: 25,
            PermutationType.IDN: 25,
            PermutationType.SUBDOMAIN: 22,
            PermutationType.WWW_MERGE: 20,
            PermutationType.COMBO: 20,
            PermutationType.CT_LOG: 20,
            PermutationType.TYPO: 18,
            PermutationType.SOUNDSQUAT: 16,
            PermutationType.BITSQUAT: 15,
            PermutationType.HYPHEN: 12,
            PermutationType.VOWEL_SWAP: 14,
            PermutationType.PLURAL: 10,
            PermutationType.TLD_SWAP: 10,
        }

        if overrides:
            self._apply_overrides(overrides)

    @staticmethod
    def _coerce_int(value: Any, key: str) -> int:
        if isinstance(value, bool):
            raise TypeError(f"scoring weight {key!r} must be an integer, not bool")
        return int(value)

    def _apply_overrides(self, overrides: dict[str, Any]) -> None:
        for k, v in overrides.items():
            if k == "kind_base" and isinstance(v, dict):
                for p_name, val in v.items():
                    try:
                        p_type = PermutationType(p_name)
                        self.kind_base[p_type] = self._coerce_int(val, f"kind_base.{p_name}")
                    except (ValueError, TypeError):
                        _log.debug("ignoring kind_base override %r=%r", p_name, val)
            elif k == "kind_base":
                continue
            elif k in _ALLOWED_WEIGHT_KEYS:
                setattr(self, k, self._coerce_int(v, k))
            else:
                _log.debug("ignoring unknown scoring weight override %r=%r", k, v)


__all__ = ["ScoringWeights"]
