"""Multi-turn conversation state, entity/focus tracking, and temporal cue detection."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from hwqa.types.facts import EvidenceBundle, FactRecord

_REFRESH_RE = re.compile(
    r"\b(right\s+now|currently|again|refresh|re-check|recheck|after\s+(?:the\s+)?(?:stress|build|update)|at\s+the\s+moment)\b",
    re.IGNORECASE,
)

_IDENTIFIER_REQUEST_RE = re.compile(
    r"\b(mac\s+address|serial(?:\s+number)?|uuid|part\s+number|hostname)\b",
    re.IGNORECASE,
)

_SUBSYSTEM_KEYWORDS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("memory", ("ram", "memory", "dimm", "sodimm", "slot", "lpddr", "ddr", "swap")),
    ("cpu", ("cpu", "processor", "core", "thread", "cache", "avx", "frequency", "ghz", "mhz")),
    ("storage", ("ssd", "nvme", "hdd", "disk", "drive", "storage", "partition", "luks", "smart")),
    ("pci_gpu", ("gpu", "graphics", "vram", "nvidia", "amd", "radeon", "intel", "pci", "pcie")),
    ("power_thermal", ("battery", "charge", "wear", "cycle", "temp", "temperature", "hot", "thermal", "fan", "watt")),
    ("network", ("wifi", "wi-fi", "ethernet", "nic", "network", "mac", "wlan")),
    ("platform", ("motherboard", "board", "bios", "uefi", "tpm", "firmware", "laptop", "model", "virtual")),
)


@dataclass
class HardwareSessionState:
    """Tracks multi-turn hardware context, device focus, and collected evidence ledger."""

    history: list[dict[str, str]] = field(default_factory=list)
    focused_subsystem: str | None = None
    focused_devices: list[str] = field(default_factory=list)
    evidence_ledger: dict[str, FactRecord] = field(default_factory=dict)
    bundles_by_subsystem: dict[str, EvidenceBundle] = field(default_factory=dict)

    def should_force_refresh(self, user_query: str) -> bool:
        """Detect temporal phrases indicating stale telemetry should be bypassed."""
        return bool(_REFRESH_RE.search(user_query))

    def user_explicitly_requested_identifier(self, user_query: str) -> bool:
        """Return True when the user explicitly asks for serial/MAC/UUID locally."""
        return bool(_IDENTIFIER_REQUEST_RE.search(user_query))

    def update_focus_from_query_and_bundles(
        self,
        user_query: str,
        bundles: list[EvidenceBundle],
    ) -> None:
        """Update active subsystem and device focus for follow-up pronoun resolution."""
        low = user_query.lower()
        for subsystem, words in _SUBSYSTEM_KEYWORDS:
            if any(w in low for w in words):
                self.focused_subsystem = subsystem
                break

        for bundle in bundles:
            self.bundles_by_subsystem[bundle.subsystem] = bundle
            for fact in bundle.facts:
                self.evidence_ledger[fact.fact_id] = fact
            if bundle.subsystem != "capabilities":
                self.focused_subsystem = bundle.subsystem

            # Track specific device names mentioned or discovered.
            if bundle.subsystem == "storage":
                disks = [
                    d.get("name")
                    for d in bundle.structured_data.get("devices", [])
                    if d.get("node_type") == "disk" and d.get("name")
                ]
                if disks:
                    self.focused_devices = [str(d) for d in disks[:4]]
            elif bundle.subsystem == "pci_gpu":
                gpus = [
                    g.get("bdf")
                    for g in bundle.structured_data.get("gpus", [])
                    if g.get("bdf")
                ]
                if gpus:
                    self.focused_devices = [str(g) for g in gpus[:3]]

    def append_turn(self, user_text: str, assistant_text: str, *, max_history_messages: int = 12) -> None:
        """Record turn and compact older dialogue to stay within 8K local model limits."""
        self.history.append({"role": "user", "content": user_text})
        self.history.append({"role": "assistant", "content": assistant_text})
        if len(self.history) > max_history_messages:
            self.history = self.history[-max_history_messages:]

    def build_context_header(self) -> str:
        """Compact summary of focused hardware state for follow-up disambiguation."""
        parts: list[str] = []
        if self.focused_subsystem:
            parts.append(f"active_subsystem={self.focused_subsystem}")
        if self.focused_devices:
            parts.append(f"focused_devices={','.join(self.focused_devices)}")
        if self.bundles_by_subsystem:
            parts.append(f"cached_subsystems={','.join(sorted(self.bundles_by_subsystem))}")
        return "; ".join(parts) if parts else "fresh_session"
