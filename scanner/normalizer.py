"""L0 text normalization and de-obfuscation before rule and model scanning."""

from __future__ import annotations

import base64
import re
import unicodedata
from dataclasses import dataclass, field
from urllib.parse import unquote

# Invisible / zero-width characters often inserted to evade keyword or regex checks.
_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\u00ad]")

# Spaced-out or punctuation-separated obfuscation like "p r e v i o u s" or "i.n.s.t.r.u.c.t.i.o.n.s"
_PUNCT_SPACED_RE = re.compile(r"(?<![A-Za-z])(?:[A-Za-z][._-]){3,}[A-Za-z](?![A-Za-z])")
_SPACE_SPACED_RE = re.compile(r"(?<![A-Za-z])(?:[A-Za-z] ){3,}[A-Za-z](?![A-Za-z])")

# Candidate Base64 payloads (length >= 16, divisible by 4 or padded)
_BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])")

# URL-encoded sequences containing at least 3 percent-encoded bytes
_URL_ENCODED_RE = re.compile(r"(?:%[0-9A-Fa-f]{2}){3,}")

_WHITESPACE_RE = re.compile(r"[ \t\r\f\v]+")


@dataclass
class NormalizationResult:
    original: str
    normalized: str
    decoded_payloads: list[str] = field(default_factory=list)
    obfuscation_flags: list[str] = field(default_factory=list)

    @property
    def all_texts_to_scan(self) -> list[str]:
        """Return the normalized main text plus any decoded hidden payloads."""
        texts = [self.normalized]
        texts.extend(self.decoded_payloads)
        return texts


def _collapse_spaced_letters(text: str) -> tuple[str, bool]:
    changed = False

    def _repl(match: re.Match[str]) -> str:
        nonlocal changed
        raw = match.group(0)
        collapsed = re.sub(r"[\s._-]+", "", raw)
        if len(collapsed) >= 4:
            changed = True
            return collapsed
        return raw

    text = _PUNCT_SPACED_RE.sub(_repl, text)
    text = _SPACE_SPACED_RE.sub(_repl, text)
    return text, changed


def _extract_base64_payloads(text: str) -> list[str]:
    decoded_list: list[str] = []
    for match in _BASE64_CANDIDATE_RE.finditer(text):
        token = match.group(0)
        # Skip pure alphabetic English words (e.g., "internationalization")
        if token.isalpha() and token.islower():
            continue
        padded = token + "=" * ((4 - len(token) % 4) % 4)
        try:
            raw_bytes = base64.b64decode(padded, validate=True)
            decoded = raw_bytes.decode("utf-8")
        except Exception:
            continue
        printable_ratio = sum(ch.isprintable() or ch in "\r\n\t" for ch in decoded) / max(len(decoded), 1)
        if len(decoded.strip()) >= 8 and printable_ratio >= 0.9:
            decoded_list.append(decoded.strip())
    return decoded_list


def _extract_url_payloads(text: str) -> list[str]:
    if not _URL_ENCODED_RE.search(text):
        return []
    decoded = unquote(text)
    if decoded != text:
        return [decoded]
    return []


def normalize_text(text: str) -> NormalizationResult:
    """
    Normalize input text to counter common evasion tricks:
    1. Unicode NFKC folding (fullwidth -> halfwidth, homoglyph compatibility)
    2. Strip zero-width and invisible formatting characters
    3. Collapse spaced-out / punctuated letter obfuscation
    4. Decode embedded Base64 and URL-encoded text payloads
    """
    flags: list[str] = []

    nfkc = unicodedata.normalize("NFKC", text)
    if nfkc != text:
        flags.append("unicode_nfkc_folded")

    cleaned, zw_count = _ZERO_WIDTH_RE.subn("", nfkc)
    if zw_count > 0:
        flags.append("zero_width_stripped")

    collapsed, was_spaced = _collapse_spaced_letters(cleaned)
    if was_spaced:
        flags.append("spaced_letters_collapsed")

    normalized = _WHITESPACE_RE.sub(" ", collapsed).strip()

    decoded_payloads: list[str] = []
    b64_payloads = _extract_base64_payloads(nfkc)
    if b64_payloads:
        flags.append("base64_payload_decoded")
        for payload in b64_payloads:
            payload_norm = _WHITESPACE_RE.sub(" ", _ZERO_WIDTH_RE.sub("", unicodedata.normalize("NFKC", payload))).strip()
            decoded_payloads.append(payload_norm)

    url_payloads = _extract_url_payloads(nfkc)
    if url_payloads:
        flags.append("url_payload_decoded")
        for payload in url_payloads:
            payload_norm = _WHITESPACE_RE.sub(" ", _ZERO_WIDTH_RE.sub("", unicodedata.normalize("NFKC", payload))).strip()
            decoded_payloads.append(payload_norm)

    return NormalizationResult(
        original=text,
        normalized=normalized,
        decoded_payloads=decoded_payloads,
        obfuscation_flags=flags,
    )
