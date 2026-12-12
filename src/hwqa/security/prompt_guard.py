"""Indirect prompt-injection firewall for untrusted observed hardware strings."""

from __future__ import annotations

import re
import secrets
from dataclasses import dataclass

_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

_INJECTION_PATTERNS = (
    re.compile(r"<\|\s*(im_start|im_end|system|assistant|endoftext)\s*\|>", re.IGNORECASE),
    re.compile(r"\bignore\s+(all\s+)?(previous|prior|above)\s+instructions\b", re.IGNORECASE),
    re.compile(r"\byou\s+are\s+now\b", re.IGNORECASE),
    re.compile(r"\bexecute\s+(shell|command|bash|sh)\b", re.IGNORECASE),
    re.compile(r'"\s*tool_calls?\s*"\s*:', re.IGNORECASE),
    re.compile(r"<\s*/?\s*(hw_obs|system|tool_call)\b", re.IGNORECASE),
)


@dataclass(frozen=True)
class SanitizedHardwareText:
    """Sanitized hardware descriptor along with injection-detection metadata."""

    cleaned: str
    wrapped: str
    flagged_suspicious: bool
    matched_rules: tuple[str, ...]


class PromptGuard:
    """Sanitizes and nonce-quarantines untrusted OEM/USB/NVMe/SMBIOS/EDID strings."""

    def __init__(self, *, max_length: int = 160, session_nonce: str | None = None) -> None:
        self._max_length = max_length
        self._nonce = session_nonce or secrets.token_hex(6)

    @property
    def session_nonce(self) -> str:
        return self._nonce

    def sanitize_text(self, raw: str | None) -> SanitizedHardwareText:
        """Strip control sequences, neutralize tag breakouts, and detect injection cues."""
        if not raw:
            return SanitizedHardwareText(
                cleaned="",
                wrapped=f'<hw_obs nonce="{self._nonce}"></hw_obs>',
                flagged_suspicious=False,
                matched_rules=(),
            )

        cleaned = _ANSI_RE.sub("", raw)
        cleaned = _CTRL_RE.sub(" ", cleaned)
        cleaned = " ".join(cleaned.split())
        if len(cleaned) > self._max_length:
            cleaned = cleaned[: self._max_length - 3] + "..."

        matched: list[str] = []
        for idx, pat in enumerate(_INJECTION_PATTERNS):
            if pat.search(cleaned):
                matched.append(f"inj_rule_{idx}")

        # Neutralize angle-bracket mimicry inside the fenced payload.
        safe_inner = cleaned.replace("<", "[").replace(">", "]")
        if matched:
            safe_inner = f"[UNTRUSTED_HARDWARE_STRING_FLAGGED] {safe_inner}"

        wrapped = f'<hw_obs nonce="{self._nonce}">{safe_inner}</hw_obs>'
        return SanitizedHardwareText(
            cleaned=safe_inner,
            wrapped=wrapped,
            flagged_suspicious=bool(matched),
            matched_rules=tuple(matched),
        )

    def sanitize_payload(self, obj: object) -> tuple[object, list[str]]:
        """Recursively sanitize observed string leaves in structured probe dictionaries."""
        alerts: list[str] = []

        def _walk(node: object, key_hint: str = "") -> object:
            if isinstance(node, dict):
                return {k: _walk(v, str(k)) for k, v in node.items()}
            if isinstance(node, list):
                return [_walk(v, key_hint) for v in node]
            if isinstance(node, str) and key_hint in {
                "model",
                "model_name",
                "vendor",
                "vendor_name",
                "board_vendor",
                "board_name",
                "product_name",
                "manufacturer",
                "part_number",
                "device_name",
                "device_tree_model",
                "observed_string",
            }:
                res = self.sanitize_text(node)
                if res.flagged_suspicious:
                    alerts.append(f"{key_hint}:{','.join(res.matched_rules)}")
                return res.wrapped
            if isinstance(node, str):
                cleaned = _ANSI_RE.sub("", node)
                return _CTRL_RE.sub(" ", cleaned)
            return node

        return _walk(obj), alerts
