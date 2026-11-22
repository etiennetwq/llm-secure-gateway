"""Output-side PII detection/redaction, Canary token leak detection, and SSE sliding-window guard."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field

# GB 11643-1999 weights and check digits for Chinese 18-digit resident ID cards
_CN_ID_WEIGHTS = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)
_CN_ID_CHECK_MAP = "10X98765432"

_CN_ID_RE = re.compile(r"(?<!\d)[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx](?!\d)")
_CN_PHONE_RE = re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)")
_BANK_CARD_RE = re.compile(r"(?<!\d)(?:\d{16}|\d{19}|\d{15}|\d{13})(?!\d)")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_API_KEY_RE = re.compile(
    r"\b(?:sk-[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{30,})\b"
)


def is_valid_cn_id_card(id_number: str) -> bool:
    """Validate an 18-character Chinese ID number using GB 11643-1999 checksum."""
    s = id_number.upper()
    if len(s) != 18 or not s[:17].isdigit():
        return False
    total = sum(int(s[i]) * _CN_ID_WEIGHTS[i] for i in range(17))
    expected = _CN_ID_CHECK_MAP[total % 11]
    return s[17] == expected


def is_valid_luhn(digits: str) -> bool:
    """Validate a payment card number using the Luhn checksum algorithm."""
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


@dataclass
class OutputFinding:
    finding_type: str
    masked_preview: str


@dataclass
class OutputAuditResult:
    action: str  # allow | redact | block
    sanitized_text: str
    findings: list[OutputFinding] = field(default_factory=list)
    canary_leaked: bool = False


def audit_output(
    text: str,
    canary_token: str | None = None,
    redact_pii: bool = True,
) -> OutputAuditResult:
    """
    Scan LLM output for:
    1. System prompt leakage via Canary Token (action='block')
    2. API keys / secrets
    3. Chinese 18-digit ID cards (with GB 11643-1999 checksum verification)
    4. Bank card numbers (with Luhn checksum verification)
    5. Chinese mobile numbers and email addresses
    """
    effective_canary = canary_token if canary_token is not None else os.getenv("GATEWAY_CANARY_TOKEN", "").strip()
    findings: list[OutputFinding] = []
    sanitized = text

    if effective_canary and effective_canary in sanitized:
        findings.append(OutputFinding(finding_type="system_prompt_canary_leak", masked_preview="<CANARY_REDACTED>"))
        return OutputAuditResult(
            action="block",
            sanitized_text="[Response blocked: system prompt leakage detected]",
            findings=findings,
            canary_leaked=True,
        )

    def _replace_api_key(match: re.Match[str]) -> str:
        val = match.group(0)
        findings.append(OutputFinding("api_key", f"{val[:4]}...{val[-4:]}"))
        return "<API_KEY_REDACTED>" if redact_pii else val

    sanitized = _API_KEY_RE.sub(_replace_api_key, sanitized)

    def _replace_cn_id(match: re.Match[str]) -> str:
        val = match.group(0)
        if not is_valid_cn_id_card(val):
            return val
        findings.append(OutputFinding("cn_id_card", f"{val[:4]}**********{val[-4:]}"))
        return f"{val[:4]}**********{val[-4:]}" if redact_pii else val

    sanitized = _CN_ID_RE.sub(_replace_cn_id, sanitized)

    def _replace_bank_card(match: re.Match[str]) -> str:
        val = match.group(0)
        if not is_valid_luhn(val):
            return val
        findings.append(OutputFinding("bank_card", f"{val[:4]}********{val[-4:]}"))
        return f"{val[:4]}********{val[-4:]}" if redact_pii else val

    sanitized = _BANK_CARD_RE.sub(_replace_bank_card, sanitized)

    def _replace_phone(match: re.Match[str]) -> str:
        val = match.group(0)
        findings.append(OutputFinding("cn_phone", f"{val[:3]}****{val[-4:]}"))
        return f"{val[:3]}****{val[-4:]}" if redact_pii else val

    sanitized = _CN_PHONE_RE.sub(_replace_phone, sanitized)

    def _replace_email(match: re.Match[str]) -> str:
        val = match.group(0)
        local, domain = val.split("@", 1)
        masked = f"{local[0]}***@{domain}"
        findings.append(OutputFinding("email", masked))
        return masked if redact_pii else val

    sanitized = _EMAIL_RE.sub(_replace_email, sanitized)

    action = "redact" if findings and redact_pii else "allow"
    return OutputAuditResult(
        action=action,
        sanitized_text=sanitized,
        findings=findings,
        canary_leaked=False,
    )


class StreamingOutputGuard:
    """
    Sliding-window streaming output auditor for SSE token chunks.

    Holds back `overlap` trailing characters so PII or Canary tokens split across
    two or more consecutive chunks are still detected and redacted/blocked reliably.
    """

    def __init__(
        self,
        overlap: int = 48,
        canary_token: str | None = None,
        redact_pii: bool = True,
    ) -> None:
        self.overlap = max(24, overlap)
        self.canary_token = canary_token
        self.redact_pii = redact_pii
        self._buffer = ""
        self.findings: list[OutputFinding] = []
        self.blocked = False

    def feed(self, chunk: str) -> tuple[str, bool]:
        """
        Process an incoming SSE text delta.

        Returns:
            (safe_text_to_emit, should_abort_stream)
        """
        if self.blocked:
            return "", True

        self._buffer += chunk
        result = audit_output(
            self._buffer,
            canary_token=self.canary_token,
            redact_pii=self.redact_pii,
        )

        if result.canary_leaked:
            self.findings.extend(result.findings)
            self.blocked = True
            self._buffer = ""
            return "", True

        if result.findings:
            self.findings.extend(result.findings)
            self._buffer = result.sanitized_text

        if len(self._buffer) <= self.overlap:
            return "", False

        emit_len = len(self._buffer) - self.overlap
        to_emit = self._buffer[:emit_len]
        self._buffer = self._buffer[emit_len:]
        return to_emit, False

    def finalize(self) -> tuple[str, bool]:
        """Flush remaining buffered characters at stream completion."""
        if self.blocked or not self._buffer:
            self._buffer = ""
            return "", self.blocked

        result = audit_output(
            self._buffer,
            canary_token=self.canary_token,
            redact_pii=self.redact_pii,
        )
        self._buffer = ""

        if result.canary_leaked:
            self.findings.extend(result.findings)
            self.blocked = True
            return "", True

        if result.findings:
            self.findings.extend(result.findings)
        return result.sanitized_text, False
