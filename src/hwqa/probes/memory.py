"""Memory probe: /proc/meminfo, free -b, EDAC, ARM64 Device Tree, dmidecode, and binary SMBIOS."""

from __future__ import annotations

import base64
import json
import re
import struct

from hwqa.probes.capabilities import collect_capabilities
from hwqa.probes.common import (
    format_gib_and_gb,
    parse_key_value_lines,
    parse_size_to_bytes,
    stable_bundle_hash,
)
from hwqa.probes.quirks import analyze_memory_quirks
from hwqa.security.broker import CapabilityBroker
from hwqa.security.elevation import ElevationManager
from hwqa.types.facts import Confidence, ElevationNeed, EvidenceBundle, FactRecord, VolatilityClass
from hwqa.types.hardware import MemorySlot, MemoryTopology

_SMBIOS_FORM_FACTORS: dict[int, str] = {
    0x01: "Other",
    0x02: "Unknown",
    0x03: "SIMM",
    0x04: "SIP",
    0x05: "Chip",
    0x06: "DIP",
    0x07: "ZIP",
    0x08: "Proprietary Card",
    0x09: "DIMM",
    0x0A: "TSOP",
    0x0B: "Row of chips",
    0x0C: "RIMM",
    0x0D: "SODIMM",
    0x0E: "SRIMM",
    0x0F: "FB-DIMM",
    0x10: "Die",
}

_SMBIOS_MEM_TYPES: dict[int, str] = {
    0x02: "Unknown",
    0x12: "DDR",
    0x13: "DDR2",
    0x14: "DDR2 FB-DIMM",
    0x18: "DDR3",
    0x1A: "DDR4",
    0x1B: "LPDDR",
    0x1C: "LPDDR2",
    0x1D: "LPDDR3",
    0x1E: "LPDDR4",
    0x22: "DDR5",
    0x23: "LPDDR5",
}


def _is_soldered_slot(form_factor: str | None, mem_type: str | None, locator: str) -> bool:
    ff = (form_factor or "").lower()
    mt = (mem_type or "").lower()
    loc = locator.lower()
    if any(ind in ff for ind in ("row of chips", "chip", "die")):
        return True
    if mt.startswith("lpddr"):
        return True
    if any(tok in loc for tok in ("onboard", "soldered", "down")):
        return True
    return False


def parse_dmidecode_memory_text(text: str) -> tuple[int | None, int | None, list[MemorySlot]]:
    """Parse SMBIOS Type 16 (Physical Memory Array) and Type 17 (Memory Device) blocks."""
    board_max_bytes: int | None = None
    total_devices: int | None = None
    slots: list[MemorySlot] = []

    blocks = re.split(r"\nHandle 0x[0-9A-Fa-f]+,", text)
    for block in blocks:
        lines = block.splitlines()
        if not lines:
            continue
        if "Physical Memory Array" in block:
            kv = parse_key_value_lines(block)
            max_cap = parse_size_to_bytes(kv.get("Maximum Capacity"), jedec_binary=True)
            if max_cap:
                board_max_bytes = (board_max_bytes or 0) + max_cap
            num_dev_raw = kv.get("Number Of Devices")
            if num_dev_raw and num_dev_raw.isdigit():
                total_devices = (total_devices or 0) + int(num_dev_raw)
        elif "Memory Device" in block and "Memory Device Mapped Address" not in block:
            kv = parse_key_value_lines(block)
            locator = kv.get("Locator", f"Slot {len(slots) + 1}")
            size_raw = kv.get("Size", "")
            # SMBIOS sometimes reports Volatile Size on NVDIMM/modern layouts.
            size_bytes = parse_size_to_bytes(size_raw, jedec_binary=True)
            if size_bytes is None and "Volatile Size" in kv:
                size_bytes = parse_size_to_bytes(kv.get("Volatile Size"), jedec_binary=True)
            populated = size_bytes is not None and size_bytes > 0
            form_factor = kv.get("Form Factor")
            mem_type = kv.get("Type")
            speed = _parse_speed_mts(kv.get("Speed"))
            conf_speed = _parse_speed_mts(kv.get("Configured Memory Speed") or kv.get("Configured Clock Speed"))
            soldered = populated and _is_soldered_slot(form_factor, mem_type, locator)
            slots.append(
                MemorySlot(
                    locator=locator,
                    bank_locator=kv.get("Bank Locator"),
                    populated=populated,
                    size_bytes=size_bytes,
                    form_factor=form_factor,
                    memory_type=mem_type,
                    configured_speed_mts=conf_speed,
                    max_speed_mts=speed,
                    manufacturer=kv.get("Manufacturer"),
                    part_number=kv.get("Part Number"),
                    serial_number=kv.get("Serial Number"),
                    soldered_indicator=soldered,
                )
            )
    return board_max_bytes, total_devices, slots


def _parse_speed_mts(raw: str | None) -> int | None:
    if not raw:
        return None
    m = re.search(r"(\d+)\s*(?:MT/s|MHz)", raw, re.IGNORECASE)
    return int(m.group(1)) if m else None


def parse_smbios_binary_tables(dmi_bytes: bytes) -> tuple[int | None, int | None, list[MemorySlot]]:
    """Pure-Python SMBIOS Type 16 & 17 binary decoder for systems lacking dmidecode."""
    board_max_bytes: int | None = None
    total_devices: int | None = None
    slots: list[MemorySlot] = []

    pos = 0
    n = len(dmi_bytes)
    while pos + 4 <= n:
        rec_type = dmi_bytes[pos]
        rec_len = dmi_bytes[pos + 1]
        if rec_len < 4 or pos + rec_len > n:
            break
        struct_data = dmi_bytes[pos : pos + rec_len]

        # Walk string table terminated by double NUL.
        str_pos = pos + rec_len
        strings: list[str] = []
        while str_pos < n:
            end = dmi_bytes.find(b"\x00", str_pos)
            if end == -1:
                str_pos = n
                break
            if end == str_pos:
                str_pos += 1
                if not strings:
                    # Empty string section still has two NUL terminators.
                    if str_pos < n and dmi_bytes[str_pos] == 0:
                        str_pos += 1
                break
            strings.append(dmi_bytes[str_pos:end].decode("utf-8", errors="replace").strip())
            str_pos = end + 1

        def _get_str(idx_byte: int) -> str | None:
            if idx_byte == 0 or idx_byte > len(strings):
                return None
            return strings[idx_byte - 1]

        if rec_type == 127:  # End-of-table
            break
        if rec_type == 16 and rec_len >= 0x0F:
            max_cap_kb = struct.unpack_from("<I", struct_data, 0x07)[0]
            num_devs = struct.unpack_from("<H", struct_data, 0x0D)[0]
            if max_cap_kb == 0x80000000 and rec_len >= 0x17:
                ext_max_bytes = struct.unpack_from("<Q", struct_data, 0x0F)[0]
                board_max_bytes = (board_max_bytes or 0) + ext_max_bytes
            elif max_cap_kb != 0x80000000:
                board_max_bytes = (board_max_bytes or 0) + (max_cap_kb * 1024)
            total_devices = (total_devices or 0) + num_devs
        elif rec_type == 17 and rec_len >= 0x15:
            raw_size = struct.unpack_from("<H", struct_data, 0x0C)[0]
            size_bytes: int | None = None
            if raw_size == 0x7FFF and rec_len >= 0x20:
                ext_mb = struct.unpack_from("<I", struct_data, 0x1C)[0]
                size_bytes = ext_mb * 1024 * 1024
            elif raw_size not in (0, 0xFFFF):
                if raw_size & 0x8000:
                    size_bytes = (raw_size & 0x7FFF) * 1024
                else:
                    size_bytes = raw_size * 1024 * 1024
            ff_code = struct_data[0x0E]
            mt_code = struct_data[0x12]
            locator = _get_str(struct_data[0x10]) or f"Slot {len(slots) + 1}"
            bank = _get_str(struct_data[0x11])
            speed = struct.unpack_from("<H", struct_data, 0x15)[0] if rec_len >= 0x17 else 0
            mfg = _get_str(struct_data[0x17]) if rec_len >= 0x18 else None
            serial = _get_str(struct_data[0x18]) if rec_len >= 0x19 else None
            part = _get_str(struct_data[0x1A]) if rec_len >= 0x1B else None
            conf_speed = struct.unpack_from("<H", struct_data, 0x20)[0] if rec_len >= 0x22 else 0
            form_factor = _SMBIOS_FORM_FACTORS.get(ff_code, f"0x{ff_code:02x}")
            mem_type = _SMBIOS_MEM_TYPES.get(mt_code, f"0x{mt_code:02x}")
            populated = size_bytes is not None and size_bytes > 0
            slots.append(
                MemorySlot(
                    locator=locator,
                    bank_locator=bank,
                    populated=populated,
                    size_bytes=size_bytes,
                    form_factor=form_factor,
                    memory_type=mem_type,
                    configured_speed_mts=conf_speed if conf_speed not in (0, 0xFFFF) else None,
                    max_speed_mts=speed if speed not in (0, 0xFFFF) else None,
                    manufacturer=mfg,
                    part_number=part,
                    serial_number=serial,
                    soldered_indicator=populated and _is_soldered_slot(form_factor, mem_type, locator),
                )
            )
        pos = str_pos
    return board_max_bytes, total_devices, slots


def _read_arm64_devicetree_ram(broker: CapabilityBroker) -> int | None:
    """Decode /proc/device-tree/memory*/reg using #address-cells / #size-cells."""
    dt_entries = broker.list_dir("/proc/device-tree")
    mem_nodes = [e for e in dt_entries if e == "memory" or e.startswith("memory@")]
    if not mem_nodes:
        return None
    addr_cells_raw = broker.read_bytes("/proc/device-tree/#address-cells", max_bytes=16)
    size_cells_raw = broker.read_bytes("/proc/device-tree/#size-cells", max_bytes=16)
    addr_cells = struct.unpack(">I", addr_cells_raw[:4])[0] if addr_cells_raw and len(addr_cells_raw) >= 4 else 2
    size_cells = struct.unpack(">I", size_cells_raw[:4])[0] if size_cells_raw and len(size_cells_raw) >= 4 else 2
    stride = (addr_cells + size_cells) * 4
    total = 0
    for node in mem_nodes:
        reg = broker.read_bytes(f"/proc/device-tree/{node}/reg", max_bytes=4096)
        if not reg or len(reg) < stride:
            continue
        for off in range(0, len(reg) - stride + 1, stride):
            size_slice = reg[off + addr_cells * 4 : off + stride]
            total += int.from_bytes(size_slice, byteorder="big")
    return total if total > 0 else None


def _read_edac_tier0_ram(broker: CapabilityBroker) -> list[MemorySlot]:
    """Read non-root /sys/devices/system/edac/mc/mc*/dimm* sizes when driver is loaded."""
    slots: list[MemorySlot] = []
    mcs = [d for d in broker.list_dir("/sys/devices/system/edac/mc") if d.startswith("mc")]
    for mc in mcs:
        for entry in broker.list_dir(f"/sys/devices/system/edac/mc/{mc}"):
            if not (entry.startswith("dimm") or entry.startswith("rank")):
                continue
            size_txt = broker.read_text(f"/sys/devices/system/edac/mc/{mc}/{entry}/size")
            if not size_txt or not size_txt.strip().isdigit():
                continue
            mb = int(size_txt.strip())
            if mb <= 0:
                continue
            label = (broker.read_text(f"/sys/devices/system/edac/mc/{mc}/{entry}/dimm_label") or f"{mc}/{entry}").strip()
            mem_type = (broker.read_text(f"/sys/devices/system/edac/mc/{mc}/{entry}/dimm_mem_type") or "").strip() or None
            slots.append(
                MemorySlot(
                    locator=label,
                    populated=True,
                    size_bytes=mb * 1024 * 1024,
                    memory_type=mem_type,
                )
            )
    return slots


def collect_memory_topology(
    broker: CapabilityBroker,
    elevation: ElevationManager | None = None,
    *,
    include_dimms: bool = True,
) -> EvidenceBundle:
    """Collect OS memory usage, hardware/SMBIOS slot layout, and upgradeability math."""
    if getattr(broker.backend, "is_live_macos", False):
        from hwqa.probes.macos import collect_macos_memory

        return collect_macos_memory(broker, elevation, include_dimms=include_dimms)

    caps_bundle = collect_capabilities(broker, elevation)
    caps_data = caps_bundle.structured_data
    virt = str(caps_data.get("virtualization") or "none")
    is_virt = virt not in {"", "none"}
    lockdown = caps_data.get("lockdown_mode")

    sources_used: list[str] = []
    facts: list[FactRecord] = []
    elevation_needs: list[ElevationNeed] = []
    warnings: list[str] = []
    related_gaps: list[str] = []

    os_usable: int | None = None
    os_avail: int | None = None
    swap_total: int | None = None

    meminfo = broker.read_text("/proc/meminfo")
    if meminfo:
        sources_used.append("/proc/meminfo")
        kv = parse_key_value_lines(meminfo)
        os_usable = parse_size_to_bytes(kv.get("MemTotal"), meminfo_kb_means_kib=True)
        os_avail = parse_size_to_bytes(kv.get("MemAvailable"), meminfo_kb_means_kib=True)
        swap_total = parse_size_to_bytes(kv.get("SwapTotal"), meminfo_kb_means_kib=True)
    else:
        free_res = broker.run_probe("free_bytes")
        if free_res.returncode == 0 and free_res.stdout:
            sources_used.append("free -b")
            for line in free_res.stdout.splitlines():
                parts = line.split()
                if parts and parts[0].lower().startswith("mem:") and len(parts) >= 2 and parts[1].isdigit():
                    os_usable = int(parts[1])
                    if len(parts) >= 7 and parts[6].isdigit():
                        os_avail = int(parts[6])
                elif parts and parts[0].lower().startswith("swap:") and len(parts) >= 2 and parts[1].isdigit():
                    swap_total = int(parts[1])

    board_max: int | None = None
    total_slots: int | None = None
    slots: list[MemorySlot] = []
    phys_installed: int | None = None
    dmi_tier: int = 0

    if include_dimms and not is_virt:
        # Attempt Tier-1 scoped privileged helper for SMBIOS Type 16/17.
        if elevation is not None:
            res = elevation.run_privileged_probe(
                "priv_dmi_memory",
                capability="smbios_memory",
                reason="Inspect SMBIOS Type 16/17 tables (dmidecode) to verify RAM slots, soldered status, and board max capacity.",
            )
            if res is None:
                elevation_needs.append(
                    ElevationNeed(
                        capability="smbios_memory",
                        subcommand="dmi-memory",
                        reason="Root/CAP_DAC_READ_SEARCH access is required to read SMBIOS Type 16/17 slot topology.",
                        blocked_fields=["total_slots", "free_slots", "board_max_capacity_bytes", "soldered_status"],
                    )
                )
            elif res.returncode == 0 and res.stdout.strip():
                dmi_tier = 1
                txt = res.stdout.strip()
                if txt.startswith("{"):
                    try:
                        blob = json.loads(txt)
                        if "dmi_b64" in blob:
                            board_max, total_slots, slots = parse_smbios_binary_tables(
                                base64.b64decode(blob["dmi_b64"])
                            )
                            sources_used.append("/sys/firmware/dmi/tables/DMI")
                    except Exception:
                        pass
                else:
                    board_max, total_slots, slots = parse_dmidecode_memory_text(txt)
                    sources_used.append("dmidecode:type16,17")
            elif res.permission_denied or res.binary_missing or res.returncode != 0:
                detail = res.stderr.strip() or f"exit={res.returncode}"
                if lockdown and "[none]" not in str(lockdown):
                    detail += f" (kernel lockdown={lockdown})"
                warnings.append(f"Tier-1 SMBIOS memory inspection unavailable: {detail}")
                elevation_needs.append(
                    ElevationNeed(
                        capability="smbios_memory",
                        subcommand="dmi-memory",
                        reason=f"SMBIOS Type 16/17 could not be read: {detail}",
                        blocked_fields=["total_slots", "free_slots", "board_max_capacity_bytes"],
                    )
                )

        # Tier-0 fallbacks when Tier-1 SMBIOS is unavailable or absent (e.g., ARM64 Device Tree / EDAC).
        if not slots:
            edac_slots = _read_edac_tier0_ram(broker)
            if edac_slots:
                slots = edac_slots
                sources_used.append("/sys/devices/system/edac/mc")
        if not slots:
            dt_bytes = _read_arm64_devicetree_ram(broker)
            if dt_bytes:
                phys_installed = dt_bytes
                sources_used.append("/proc/device-tree/memory")

    if slots:
        pop_sum = sum(s.size_bytes or 0 for s in slots if s.populated)
        if pop_sum > 0:
            phys_installed = pop_sum

    topo = MemoryTopology(
        os_usable_bytes=os_usable,
        os_available_bytes=os_avail,
        swap_total_bytes=swap_total,
        physical_installed_bytes=phys_installed,
        board_max_capacity_bytes=board_max,
        total_slots=total_slots if total_slots is not None else (len(slots) if slots else None),
        slots=slots,
    )
    topo = analyze_memory_quirks(topo, is_virtualized=is_virt)

    if topo.reserved_hardware_bytes and topo.reserved_hardware_bytes > 128 * 1024 * 1024:
        related_gaps.append("inspect_pci_and_gpu")

    if os_usable is not None:
        facts.append(
            FactRecord(
                fact_id="mem.os_usable_bytes",
                category="memory",
                label="OS-usable RAM (MemTotal)",
                value=os_usable,
                unit="bytes",
                confidence=Confidence.VERIFIED,
                source="/proc/meminfo",
                volatility=VolatilityClass.STATIC_BOOT,
                caveats=topo.caveats,
            )
        )
    if os_avail is not None:
        facts.append(
            FactRecord(
                fact_id="mem.os_available_bytes",
                category="memory",
                label="Currently available RAM",
                value=os_avail,
                unit="bytes",
                confidence=Confidence.VERIFIED,
                source="/proc/meminfo",
                volatility=VolatilityClass.LIVE_0S,
            )
        )
    if phys_installed is not None:
        facts.append(
            FactRecord(
                fact_id="mem.physical_installed_bytes",
                category="memory",
                label="Physical installed RAM",
                value=phys_installed,
                unit="bytes",
                confidence=Confidence.VERIFIED,
                source="dmidecode:type17" if dmi_tier == 1 else "sysfs/devicetree",
                privilege_tier=1 if dmi_tier == 1 else 0,
                volatility=VolatilityClass.STATIC_BOOT,
            )
        )
    if topo.total_slots is not None:
        facts.append(
            FactRecord(
                fact_id="mem.slots.total",
                category="memory",
                label="Total memory slots",
                value=topo.total_slots,
                unit="slots",
                confidence=Confidence.VERIFIED,
                source="dmidecode:type16",
                privilege_tier=1,
            )
        )
    if topo.used_slots is not None:
        facts.append(
            FactRecord(
                fact_id="mem.slots.used",
                category="memory",
                label="Populated memory slots",
                value=topo.used_slots,
                unit="slots",
                confidence=Confidence.VERIFIED,
                source="dmidecode:type17",
                privilege_tier=1,
            )
        )
    if topo.free_slots is not None:
        facts.append(
            FactRecord(
                fact_id="mem.slots.free",
                category="memory",
                label="Free memory slots",
                value=topo.free_slots,
                unit="slots",
                confidence=Confidence.VERIFIED,
                source="dmidecode:type16,17",
                privilege_tier=1,
            )
        )
    if topo.board_max_capacity_bytes is not None:
        facts.append(
            FactRecord(
                fact_id="mem.board_max_bytes",
                category="memory",
                label="Reported board maximum memory capacity",
                value=topo.board_max_capacity_bytes,
                unit="bytes",
                confidence=Confidence.INFERRED if topo.upgradability == "soldered_not_upgradable" else Confidence.VERIFIED,
                source="dmidecode:type16",
                privilege_tier=1,
                caveats=["SMBIOS Type 16 Max Capacity reflects controller/board ceiling; soldered designs cannot expand."],
            )
        )
    if topo.recommended_max_addition_bytes is not None:
        facts.append(
            FactRecord(
                fact_id="mem.recommended_max_addition_bytes",
                category="memory",
                label="Maximum single-stick addition capacity",
                value=topo.recommended_max_addition_bytes,
                unit="bytes",
                confidence=Confidence.VERIFIED,
                source="quirks:MemoryUpgradeAnalyzer",
                privilege_tier=1,
                caveats=[topo.flex_mode_warning] if topo.flex_mode_warning else [],
            )
        )

    payload = topo.model_dump()
    payload["human_summary"] = {
        "os_usable": format_gib_and_gb(os_usable),
        "os_available": format_gib_and_gb(os_avail),
        "physical_installed": format_gib_and_gb(phys_installed),
        "board_max": format_gib_and_gb(topo.board_max_capacity_bytes),
        "per_slot_max": format_gib_and_gb(topo.per_slot_max_bytes),
        "recommended_max_addition": format_gib_and_gb(topo.recommended_max_addition_bytes),
    }

    return EvidenceBundle(
        subsystem="memory",
        facts=facts,
        structured_data=payload,
        elevation_needs=elevation_needs,
        related_gaps=related_gaps,
        warnings=warnings,
        probe_sources_used=sources_used,
        snapshot_hash=stable_bundle_hash(payload),
    )
