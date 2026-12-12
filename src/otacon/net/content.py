"""Web content analysis, sanitization, and fingerprinting utilities.

Provides ReDoS-free HTML parsing, credential form heuristics, 64-bit SimHash
content fingerprinting, target brand-asset hotlink detection, and MurmurHash3
favicon hashing.
"""

from __future__ import annotations

import base64
import hashlib
import re
import unicodedata
from dataclasses import dataclass
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

from ..permutations.idn import to_ace

_TITLE_MAX = 80
_MAX_BODY_BYTES = 65536
_MIN_SIMHASH_FEATURES = 4
_MAX_SIMHASH_FEATURES = 1024
_WORD_RE = re.compile(r"[a-z0-9]{2,}", re.ASCII)

_UNSAFE_CATEGORIES = frozenset({"Cc", "Cf", "Zl", "Zp"})
_CF_ALLOWED = frozenset("\u200c\u200d\u200e\u200f")
_IGNORED_TEXT_TAGS = frozenset({"script", "style", "noscript", "template"})
_ASSET_ATTRS: dict[str, str] = {
    "img": "src",
    "script": "src",
    "iframe": "src",
    "link": "href",
    "form": "action",
}
_CREDENTIAL_FIELD_NAMES = frozenset(
    {
        "pass",
        "pwd",
        "password",
        "passwd",
        "user_password",
        "auth_pass",
        "access_token",
        "secret",
    }
)


@dataclass(frozen=True, slots=True)
class PageAnalysis:
    """Structured result of single-pass HTML content inspection."""

    title: str | None
    has_login_form: bool
    favicon_url: str
    simhash: int | None
    hotlinks_target: bool


def _strip_unsafe_chars(text: str) -> str:
    """Strips control, format, and line separator characters preventing terminal injection."""
    return "".join(
        ch for ch in text if ch in _CF_ALLOWED or unicodedata.category(ch) not in _UNSAFE_CATEGORIES
    )


class _SafeHeadParser(HTMLParser):
    """Streaming, linear-time HTML parser for title, favicon, forms, assets, and DOM tokens."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.in_title: bool = False
        self.ignored_depth: int = 0
        self.title_parts: list[str] = []
        self.favicon_url: str | None = None
        self.has_login_form: bool = False
        self.asset_urls: list[str] = []
        self.dom_tags: list[str] = []
        self.text_words: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_lower = tag.lower()
        attr_dict = {k.lower(): (v or "") for k, v in attrs}

        if len(self.dom_tags) < _MAX_SIMHASH_FEATURES:
            self.dom_tags.append(tag_lower)

        if tag_lower in _IGNORED_TEXT_TAGS:
            self.ignored_depth += 1

        if tag_lower == "title":
            self.in_title = True
        elif tag_lower == "link":
            rel_str = attr_dict.get("rel", "").lower()
            rel_tokens = rel_str.split()
            href = attr_dict.get("href", "").strip()
            if (
                ("icon" in rel_tokens or "shortcut icon" in rel_str)
                and href
                and not self.favicon_url
            ):
                self.favicon_url = href
            if href and any(tok in rel_tokens for tok in ("stylesheet", "icon", "preload")):
                self.asset_urls.append(href)
        elif tag_lower == "input":
            input_type = attr_dict.get("type", "").lower().strip()
            input_name = attr_dict.get("name", "").lower().strip()
            if input_type == "password" or input_name in _CREDENTIAL_FIELD_NAMES:
                self.has_login_form = True
        else:
            asset_attr = _ASSET_ATTRS.get(tag_lower)
            if asset_attr is not None:
                ref = attr_dict.get(asset_attr, "").strip()
                if ref:
                    self.asset_urls.append(ref)

    def handle_endtag(self, tag: str) -> None:
        tag_lower = tag.lower()
        if tag_lower == "title":
            self.in_title = False
        if tag_lower in _IGNORED_TEXT_TAGS and self.ignored_depth > 0:
            self.ignored_depth -= 1

    def handle_data(self, data: str) -> None:
        if self.in_title:
            self.title_parts.append(data)
        if self.ignored_depth == 0 and len(self.text_words) < _MAX_SIMHASH_FEATURES:
            remaining = _MAX_SIMHASH_FEATURES - len(self.text_words)
            self.text_words.extend(_WORD_RE.findall(data.lower())[:remaining])


def _simhash_from_features(features: list[str]) -> int | None:
    """Computes a deterministic 64-bit SimHash over *features* using BLAKE2b."""
    if len(features) < _MIN_SIMHASH_FEATURES:
        return None
    weights = [0] * 64
    for feature in features[:_MAX_SIMHASH_FEATURES]:
        digest = hashlib.blake2b(feature.encode("utf-8"), digest_size=8).digest()
        val = int.from_bytes(digest, "big")
        for bit in range(64):
            if (val >> bit) & 1:
                weights[bit] += 1
            else:
                weights[bit] -= 1
    out = 0
    for bit, weight in enumerate(weights):
        if weight > 0:
            out |= 1 << bit
    return out


def simhash_html(html_body: str) -> int | None:
    """Computes a 64-bit structural + textual SimHash for an HTML document."""
    if not html_body:
        return None
    parser = _SafeHeadParser()
    try:
        parser.feed(html_body[:_MAX_BODY_BYTES])
    except Exception:
        return None
    return _parser_simhash(parser)


def _parser_simhash(parser: _SafeHeadParser) -> int | None:
    """Builds a 64-bit SimHash from tokens already collected by *_SafeHeadParser*."""
    features: list[str] = []
    words = parser.text_words
    features.extend(f"w:{w}" for w in words)
    features.extend(f"b:{words[i]}_{words[i + 1]}" for i in range(len(words) - 1))
    tags = parser.dom_tags
    features.extend(f"t:{tags[i]}>{tags[i + 1]}" for i in range(len(tags) - 1))
    return _simhash_from_features(features)


def simhash_similarity(h1: int, h2: int) -> float:
    """Returns normalized 64-bit SimHash similarity in [0.0, 1.0]."""
    distance = ((h1 ^ h2) & ((1 << 64) - 1)).bit_count()
    return round(1.0 - distance / 64.0, 2)


def detect_target_hotlinks(base_url: str, asset_urls: list[str], target_domain: str) -> bool:
    """Returns True if any asset or form URL on *base_url* references *target_domain*."""
    if not target_domain or not asset_urls:
        return False
    target_clean = target_domain.strip().lower().rstrip(".")
    target_ace = to_ace(target_clean) or target_clean
    if not target_ace:
        return False

    try:
        base_host_raw = (urlparse(base_url).hostname or "").lower().rstrip(".")
    except ValueError:
        base_host_raw = ""
    base_host = to_ace(base_host_raw) or base_host_raw
    if base_host == target_ace or base_host.endswith("." + target_ace):
        return False

    for ref in asset_urls:
        try:
            resolved = urljoin(base_url, ref)
            parsed = urlparse(resolved)
        except ValueError:
            continue
        if parsed.scheme not in ("http", "https"):
            continue
        host_raw = (parsed.hostname or "").lower().rstrip(".")
        host = to_ace(host_raw) or host_raw
        if host == target_ace or host.endswith("." + target_ace):
            return True
    return False


def analyze_page(base_url: str, html_body: str, target_domain: str = "") -> PageAnalysis:
    """Parses HTML once to extract title, forms, favicon URL, SimHash, and target hotlinks."""
    default_favicon = str(urljoin(base_url, "/favicon.ico"))
    if not html_body:
        return PageAnalysis(None, False, default_favicon, None, False)
    parser = _SafeHeadParser()
    try:
        parser.feed(html_body[:_MAX_BODY_BYTES])
    except Exception:
        return PageAnalysis(None, False, default_favicon, None, False)

    raw_title = "".join(parser.title_parts).strip()
    title: str | None = None
    if raw_title:
        cleaned = _strip_unsafe_chars(" ".join(raw_title.split()))
        title = cleaned[:_TITLE_MAX] if cleaned else None
    fav_url = str(urljoin(base_url, parser.favicon_url)) if parser.favicon_url else default_favicon
    simhash = _parser_simhash(parser)
    hotlinks = detect_target_hotlinks(base_url, parser.asset_urls, target_domain)
    return PageAnalysis(title, parser.has_login_form, fav_url, simhash, hotlinks)


def analyze_html(base_url: str, html_body: str) -> tuple[str | None, bool, str]:
    """Parses HTML once to extract (page_title, has_login_form, favicon_url)."""
    page = analyze_page(base_url, html_body)
    return page.title, page.has_login_form, page.favicon_url


def _parse_title(body: str) -> str | None:
    """Extracts, cleans, and bounds <title> text from an HTML snippet."""
    return analyze_html("https://example.invalid", body)[0]


def detect_login_form(body: str) -> bool:
    """Returns True if the HTML body contains an input field for credentials or passwords."""
    return analyze_html("https://example.invalid", body)[1]


def extract_favicon_url(base_url: str, html_body: str) -> str:
    """Extracts the favicon URL from HTML <link> tag or returns default /favicon.ico."""
    return analyze_html(base_url, html_body)[2]


def mmh3_32(data: bytes, seed: int = 0) -> int:
    """MurmurHash3_x86_32 pure-Python implementation returning signed 32-bit int."""
    length = len(data)
    nblocks = length // 4
    h1 = seed
    c1 = 0xCC9E2D51
    c2 = 0x1B873593

    for i in range(0, nblocks * 4, 4):
        k1 = data[i] | (data[i + 1] << 8) | (data[i + 2] << 16) | (data[i + 3] << 24)
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF

        h1 ^= k1
        h1 = ((h1 << 13) | (h1 >> 19)) & 0xFFFFFFFF
        h1 = ((h1 * 5) + 0xE6546B64) & 0xFFFFFFFF

    tail = data[nblocks * 4 :]
    k1 = 0
    tlen = len(tail)
    if tlen >= 3:
        k1 ^= tail[2] << 16
    if tlen >= 2:
        k1 ^= tail[1] << 8
    if tlen >= 1:
        k1 ^= tail[0]
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1

    h1 ^= length
    h1 ^= h1 >> 16
    h1 = (h1 * 0x85EBCA6B) & 0xFFFFFFFF
    h1 ^= h1 >> 13
    h1 = (h1 * 0xC2B2AE35) & 0xFFFFFFFF
    h1 ^= h1 >> 16

    if h1 >= 0x80000000:
        return h1 - 0x100000000
    return h1


def shodan_favicon_hash(raw_bytes: bytes) -> int:
    """Computes the standard Shodan MurmurHash3 favicon hash with RFC 2045 base64 encoding."""
    if not raw_bytes:
        return 0
    b64 = base64.encodebytes(raw_bytes)
    return mmh3_32(b64)


__all__ = [
    "_MAX_BODY_BYTES",
    "_TITLE_MAX",
    "PageAnalysis",
    "_SafeHeadParser",
    "_parse_title",
    "_strip_unsafe_chars",
    "analyze_html",
    "analyze_page",
    "detect_login_form",
    "detect_target_hotlinks",
    "extract_favicon_url",
    "mmh3_32",
    "shodan_favicon_hash",
    "simhash_html",
    "simhash_similarity",
]
