"""Two-mode hardware identifier masking and telemetry redaction."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from hwqa.config import PrivacyMode

_MAC_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\b")
_UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_HOME_PATH_RE = re.compile(r"(/home/)([A-Za-z0-9._-]+)")


@dataclass
class RedactionEntry:
    """Audit record for redacted hardware identifiers or PII."""

    token: str
    kind: str
    redacted_at_mode: str


@dataclass
class PrivacyRedactor:
    """Masks sensitive identifiers in LLM context and scrubs outbound remote payloads."""

    mode: PrivacyMode = PrivacyMode.LOCAL_STRICT
    _token_to_secret: dict[str, str] = field(default_factory=dict)
    _secret_to_token: dict[str, str] = field(default_factory=dict)
    _counters: dict[str, int] = field(default_factory=dict)
    audit_log: list[RedactionEntry] = field(default_factory=list)

    def mask_identifier(self, value: str | None, kind: str) -> str | None:
        """Replace a sensitive identifier (serial, MAC, UUID, host) with a stable token."""
        if not value:
            return value
        normalized = value.strip()
        if not normalized or normalized.lower() in {"unknown", "none", "not specified", "to be filled by o.e.m."}:
            return value

        cache_key = f"{kind}:{normalized}"
        if cache_key in self._secret_to_token:
            return self._secret_to_token[cache_key]

        idx = self._counters.get(kind, 0)
        self._counters[kind] = idx + 1
        token = f"[REDACTED_{kind.upper()}_{idx}]"
        self._secret_to_token[cache_key] = token
        self._token_to_secret[token] = normalized
        self.audit_log.append(
            RedactionEntry(token=token, kind=kind, redacted_at_mode=self.mode.value)
        )
        return token

    def scrub_text(self, text: str) -> str:
        """Scrub patterns (MACs, UUIDs, IPs, /home/<user>) from free text."""
        out = _MAC_RE.sub(lambda m: self.mask_identifier(m.group(0), "mac") or "[REDACTED_MAC]", text)
        out = _UUID_RE.sub(lambda m: self.mask_identifier(m.group(0), "uuid") or "[REDACTED_UUID]", out)
        out = _HOME_PATH_RE.sub(r"\1[REDACTED_USER]", out)
        if self.mode == PrivacyMode.REMOTE_REDACTED:
            out = _IP_RE.sub("[REDACTED_IP]", out)
        return out

    def redact_dict(self, payload: object, *, sensitive_keys: frozenset[str] | None = None) -> object:
        """Recursively mask sensitive fields inside structured payloads before sending to LLM."""
        keys = sensitive_keys or frozenset(
            {"serial", "serial_number", "mac_address", "uuid", "product_uuid", "board_serial", "hostname"}
        )

        def _walk(node: object, key_hint: str = "") -> object:
            if isinstance(node, dict):
                return {k: _walk(v, str(k)) for k, v in node.items()}
            if isinstance(node, list):
                return [_walk(v, key_hint) for v in node]
            if isinstance(node, str):
                if key_hint in keys:
                    kind = key_hint.replace("_number", "").replace("_address", "")
                    return self.mask_identifier(node, kind)
                return self.scrub_text(node)
            return node

        return _walk(payload)

    def restore_local_tokens(self, text: str, *, allow_restore: bool) -> str:
        """Restore masked tokens ONLY in local_strict mode when user explicitly asked for IDs."""
        if not allow_restore or self.mode != PrivacyMode.LOCAL_STRICT:
            return text
        out = text
        for token, secret in self._token_to_secret.items():
            if token in out:
                out = out.replace(token, secret)
        return out
