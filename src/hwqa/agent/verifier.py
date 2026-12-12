"""Symbolic post-generation unit-algebraic, slot-math, and unobservability verifier."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from hwqa.probes.common import format_gib_and_gb
from hwqa.types.facts import EvidenceBundle

_SIZE_CLAIM_RE = re.compile(
    r"\b([0-9]+(?:\.[0-9]+)?)\s*(TiB|TB|GiB|GB|MiB|MB)\b",
    re.IGNORECASE,
)
_SLOT_ADD_RE = re.compile(
    r"\b(?:add|install|upgrade\s+with)\s+(?:a\s+)?(?:stick\s+of\s+)?(?:up\s+to\s+)?([0-9]+(?:\.[0-9]+)?)\s*(GiB|GB|MiB|MB)\b",
    re.IGNORECASE,
)
_SLOT_COUNT_RE = re.compile(r"\b([0-9]+)\s+(?:of\s+([0-9]+)\s+)?(?:memory\s+|dimm\s+|ram\s+|free\s+)?slots?\b", re.IGNORECASE)
_CORE_COUNT_RE = re.compile(r"\b([0-9]+)\s+(?:physical\s+)?cores?\b", re.IGNORECASE)
_THREAD_COUNT_RE = re.compile(r"\b([0-9]+)\s+(?:logical\s+)?threads?\b", re.IGNORECASE)

_UNOBSERVABLE_QUERY_RE = re.compile(
    r"\b(2230|2280|double[-\s]?sided|physical\s+clearance|pcb\s+pad|xmp|expo)\b",
    re.IGNORECASE,
)
_CAVEAT_ACK_RE = re.compile(
    r"\b(cannot\s+verify|can't\s+verify|not\s+exposed|cannot\s+observe|manual|unobservable|unknown)\b",
    re.IGNORECASE,
)

_MULT_BIN = {"mib": 1024**2, "gib": 1024**3, "tib": 1024**4}
_MULT_DEC = {"mb": 1000**2, "gb": 1000**3, "tb": 1000**4}


@dataclass
class VerificationResult:
    """Outcome of symbolic verification against collected EvidenceBundles."""

    passed: bool
    issues: list[str] = field(default_factory=list)
    repair_hint: str | None = None
    grounded_fallback: str | None = None


class SymbolicVerifier:
    """Validates numeric quantities, memory slot arithmetic, and epistemic abstentions."""

    @staticmethod
    def _collect_grounded_bytes(bundles: list[EvidenceBundle]) -> set[int]:
        valid_bytes: set[int] = set()
        for b in bundles:
            for f in b.facts:
                if f.unit == "bytes" and isinstance(f.value, (int, float)) and f.value > 0:
                    valid_bytes.add(int(f.value))
            d = b.structured_data
            if b.subsystem == "memory":
                for key in (
                    "os_usable_bytes",
                    "os_available_bytes",
                    "os_active_bytes",
                    "os_wired_bytes",
                    "os_compressed_bytes",
                    "swap_total_bytes",
                    "swap_used_bytes",
                    "physical_installed_bytes",
                    "reserved_hardware_bytes",
                    "board_max_capacity_bytes",
                    "per_slot_max_bytes",
                    "recommended_max_addition_bytes",
                ):
                    val = d.get(key)
                    if isinstance(val, int) and val > 0:
                        valid_bytes.add(val)
                # Also permit total remaining board headroom (max - installed).
                max_b = d.get("board_max_capacity_bytes")
                phys_b = d.get("physical_installed_bytes")
                if isinstance(max_b, int) and isinstance(phys_b, int) and max_b > phys_b:
                    valid_bytes.add(max_b - phys_b)
                for slot in d.get("slots", []):
                    sb = slot.get("size_bytes")
                    if isinstance(sb, int) and sb > 0:
                        valid_bytes.add(sb)
            elif b.subsystem == "cpu":
                for key in ("l1d_bytes", "l1i_bytes", "l2_bytes", "l3_bytes"):
                    val = d.get(key)
                    if isinstance(val, int) and val > 0:
                        valid_bytes.add(val)
            elif b.subsystem == "storage":
                for dev in d.get("devices", []):
                    sb = dev.get("size_bytes")
                    if isinstance(sb, int) and sb > 0:
                        valid_bytes.add(sb)
            elif b.subsystem == "pci_gpu":
                for gpu in d.get("gpus", []):
                    for key in ("vram_total_bytes", "vram_used_bytes", "gtt_shared_bytes"):
                        val = gpu.get(key)
                        if isinstance(val, int) and val > 0:
                            valid_bytes.add(val)
        return valid_bytes

    @staticmethod
    def _matches_any_byte_value(num: float, unit_raw: str, grounded_bytes: set[int]) -> bool:
        u = unit_raw.lower()
        candidates: list[float] = []
        if u in _MULT_BIN:
            candidates.append(num * _MULT_BIN[u])
        if u in _MULT_DEC:
            # Allow either decimal SI or colloquially written binary GiB ("16 GB" for 16 GiB).
            candidates.append(num * _MULT_DEC[u])
            alt = {"mb": "mib", "gb": "gib", "tb": "tib"}[u]
            candidates.append(num * _MULT_BIN[alt])
        for cand in candidates:
            for g in grounded_bytes:
                if abs(cand - g) <= max(g * 0.075, 16 * 1024 * 1024):
                    return True
        return False

    def verify(
        self,
        *,
        user_query: str,
        draft_answer: str,
        bundles: list[EvidenceBundle],
    ) -> VerificationResult:
        issues: list[str] = []

        # 1. Check unobservable physical/BIOS constraint handling.
        if _UNOBSERVABLE_QUERY_RE.search(user_query) and not _CAVEAT_ACK_RE.search(draft_answer):
            issues.append(
                "User asked about a physically/BIOS unobservable specification (e.g. M.2 2230/2280 clearance, PCB pads, or XMP lock) without stating software unobservability."
            )

        grounded_bytes = self._collect_grounded_bytes(bundles)
        mem_bundle = next((b for b in bundles if b.subsystem == "memory"), None)
        cpu_bundle = next((b for b in bundles if b.subsystem == "cpu"), None)

        # 2. Check numeric size claims against grounded bytes.
        if grounded_bytes:
            for m in _SIZE_CLAIM_RE.finditer(draft_answer):
                val = float(m.group(1))
                unit = m.group(2)
                if not self._matches_any_byte_value(val, unit, grounded_bytes):
                    issues.append(
                        f"Asserted size '{m.group(0)}' does not match any verified hardware byte metric in session evidence."
                    )

        # 3. Check memory upgradability & slot-math invariants.
        if mem_bundle is not None:
            md = mem_bundle.structured_data
            upg = md.get("upgradability")
            total_slots = md.get("total_slots")
            used_slots = md.get("used_slots")
            free_slots = md.get("free_slots")
            rec_add = md.get("recommended_max_addition_bytes")

            for m in _SLOT_ADD_RE.finditer(draft_answer):
                add_val = float(m.group(1))
                add_unit = m.group(2).lower()
                add_bytes = add_val * _MULT_BIN.get(add_unit, _MULT_BIN.get({"gb": "gib", "mb": "mib"}.get(add_unit, "gib"), 1024**3))
                if upg == "soldered_not_upgradable":
                    issues.append("Draft suggests adding RAM, but detected memory is soldered (Row of chips / LPDDR).")
                elif upg == "unknown_needs_privilege":
                    issues.append("Draft suggests adding RAM without verified SMBIOS slot topology (privilege required).")
                elif upg == "full_slots_replace_only":
                    issues.append("Draft suggests adding a stick even though 0 free slots remain.")
                elif isinstance(rec_add, int) and add_bytes > rec_add * 1.05:
                    issues.append(
                        f"Slot-math contradiction: draft suggests adding {m.group(0)}, exceeding per-slot/board limit ({format_gib_and_gb(rec_add)})."
                    )

            valid_slot_nums = {
                n for n in (total_slots, used_slots, free_slots) if isinstance(n, int)
            }
            if valid_slot_nums:
                for m in _SLOT_COUNT_RE.finditer(draft_answer):
                    n1 = int(m.group(1))
                    if n1 not in valid_slot_nums:
                        issues.append(f"Slot count '{n1}' does not match verified slots ({sorted(valid_slot_nums)}).")
                    if m.group(2):
                        n2 = int(m.group(2))
                        if n2 not in valid_slot_nums:
                            issues.append(f"Total slot count '{n2}' does not match verified slots ({sorted(valid_slot_nums)}).")
            elif _SLOT_COUNT_RE.search(draft_answer) and upg == "unknown_needs_privilege":
                issues.append("Draft cites concrete slot counts even though SMBIOS Type 16/17 access was unavailable.")

        # 4. Check CPU core/thread invariants.
        if cpu_bundle is not None:
            cd = cpu_bundle.structured_data
            valid_cores = {
                v
                for v in (
                    cd.get("physical_cores"),
                    cd.get("p_cores"),
                    cd.get("e_cores"),
                    cd.get("lp_e_cores"),
                    cd.get("cgroup_cpu_quota_cores"),
                )
                if isinstance(v, (int, float))
            }
            if valid_cores:
                for m in _CORE_COUNT_RE.finditer(draft_answer):
                    c = int(m.group(1))
                    if c not in valid_cores:
                        issues.append(f"CPU core count '{c}' contradicts verified counts ({sorted(valid_cores)}).")
            t_val = cd.get("logical_threads")
            if isinstance(t_val, int):
                for m in _THREAD_COUNT_RE.finditer(draft_answer):
                    t = int(m.group(1))
                    if t != t_val:
                        issues.append(f"CPU thread count '{t}' contradicts verified thread count ({t_val}).")

        if not issues:
            return VerificationResult(passed=True)

        fallback = self._build_deterministic_fallback(bundles, issues)
        repair_hint = (
            "Your draft answer failed symbolic evidence verification due to the following discrepancies:\n- "
            + "\n- ".join(issues)
            + "\nRewrite your answer using ONLY verified numbers and caveats from the tool outputs. Do not extrapolate or omit blocked-access caveats."
        )
        return VerificationResult(
            passed=False,
            issues=issues,
            repair_hint=repair_hint,
            grounded_fallback=fallback,
        )

    @staticmethod
    def _build_deterministic_fallback(bundles: list[EvidenceBundle], issues: list[str]) -> str:
        lines = ["Verified hardware facts from system probes (auto-corrected after verification check):"]
        for b in bundles:
            for f in b.facts:
                val_str = format_gib_and_gb(f.value) if f.unit == "bytes" and isinstance(f.value, int) else f"{f.value} {f.unit or ''}".strip()
                lines.append(f"- {f.label}: {val_str} [source: {f.source}]")
            for elev in b.elevation_needs:
                lines.append(f"- Unverified ({', '.join(elev.blocked_fields)}): {elev.reason}")
            for w in b.warnings:
                lines.append(f"- Note: {w}")
        lines.append(f"Verification guardrail triggered: {'; '.join(issues)}")
        return "\n".join(lines)
