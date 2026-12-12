"""Native macOS (Darwin) hardware collectors built strictly on allowlisted read-only probes."""

from __future__ import annotations

import json
import plistlib
import re
import time
from typing import Any, Literal

from hwqa.probes.common import format_gib_and_gb, parse_size_to_bytes, stable_bundle_hash
from hwqa.probes.quirks import analyze_memory_quirks
from hwqa.security.broker import CapabilityBroker
from hwqa.security.elevation import ElevationManager
from hwqa.types.facts import Confidence, EvidenceBundle, FactRecord, VolatilityClass
from hwqa.types.hardware import (
    BatteryInfo,
    BlockDeviceNode,
    BlockLineageGraph,
    CpuTopology,
    GpuDevice,
    MemorySlot,
    MemoryTopology,
    NetworkAdapter,
    PciDevice,
    PlatformInfo,
    SystemCapabilities,
    ThermalReading,
)

_UNKNOWN_SP_VALUES = frozenset({"", "unknown", "unavailable", "none", "null"})


def _clean_sp(val: Any) -> str | None:
    if val is None:
        return None
    s = str(val).strip()
    if s.lower() in _UNKNOWN_SP_VALUES:
        return None
    return s


def _read_sysctl(broker: CapabilityBroker) -> tuple[dict[str, str], bool]:
    res = broker.run_probe("macos_sysctl")
    out: dict[str, str] = {}
    if res.returncode != 0 or not res.stdout.strip():
        return out, False
    for line in res.stdout.splitlines():
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        key = k.strip()
        val = v.strip()
        if key and val:
            out[key] = val
    return out, bool(out)


def _sys_int(sysctl: dict[str, str], key: str) -> int | None:
    raw = sysctl.get(key)
    if not raw:
        return None
    try:
        return int(raw.strip())
    except ValueError:
        return None


def _read_sw_vers(broker: CapabilityBroker) -> tuple[dict[str, str], bool]:
    res = broker.run_probe("macos_sw_vers")
    out: dict[str, str] = {}
    if res.returncode != 0 or not res.stdout.strip():
        return out, False
    for line in res.stdout.splitlines():
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        out[k.strip()] = v.strip()
    return out, bool(out)


def _read_system_profiler(broker: CapabilityBroker) -> tuple[dict[str, Any], bool]:
    res = broker.run_probe("macos_system_profiler")
    if res.returncode != 0 or not res.stdout.strip():
        return {}, False
    try:
        data = json.loads(res.stdout)
        return (data if isinstance(data, dict) else {}), True
    except json.JSONDecodeError:
        return {}, False


def _parse_load_avg(raw: str | None) -> tuple[float | None, float | None, float | None]:
    if not raw:
        return None, None, None
    nums = re.findall(r"[0-9]+(?:\.[0-9]+)?", raw)
    if len(nums) >= 3:
        return float(nums[0]), float(nums[1]), float(nums[2])
    return None, None, None


def _parse_swap_usage(raw: str | None) -> tuple[int | None, int | None]:
    if not raw:
        return None, None
    total_m = re.search(r"total\s*=\s*([0-9]+(?:\.[0-9]+)?)\s*([KMGT]?)", raw, re.IGNORECASE)
    used_m = re.search(r"used\s*=\s*([0-9]+(?:\.[0-9]+)?)\s*([KMGT]?)", raw, re.IGNORECASE)

    def _to_bytes(m: re.Match[str] | None) -> int | None:
        if not m:
            return None
        val = float(m.group(1))
        unit = m.group(2).upper()
        mult = {"": 1, "K": 1024, "M": 1024**2, "G": 1024**3, "T": 1024**4}.get(unit, 1)
        return int(val * mult)

    return _to_bytes(total_m), _to_bytes(used_m)


def _parse_vm_stat(broker: CapabilityBroker, default_page_size: int = 16384) -> tuple[dict[str, int], bool]:
    res = broker.run_probe("macos_vm_stat")
    if res.returncode != 0 or not res.stdout.strip():
        return {}, False

    text = res.stdout
    ps_match = re.search(r"page size of (\d+) bytes", text, re.IGNORECASE)
    page_size = int(ps_match.group(1)) if ps_match else default_page_size
    pages: dict[str, int] = {}
    for line in text.splitlines():
        if ":" not in line:
            continue
        label, val_raw = line.split(":", 1)
        m = re.search(r"(\d+)", val_raw)
        if m:
            pages[label.strip().lower()] = int(m.group(1))

    free_p = pages.get("pages free", 0)
    active_p = pages.get("pages active", 0)
    inactive_p = pages.get("pages inactive", 0)
    spec_p = pages.get("pages speculative", 0)
    wired_p = pages.get("pages wired down", 0)
    purge_p = pages.get("pages purgeable", 0)
    comp_p = pages.get("pages occupied by compressor", 0)

    available_p = free_p + inactive_p + spec_p + purge_p
    return {
        "page_size": page_size,
        "free_bytes": free_p * page_size,
        "active_bytes": active_p * page_size,
        "inactive_bytes": inactive_p * page_size,
        "wired_bytes": wired_p * page_size,
        "compressed_bytes": comp_p * page_size,
        "available_bytes": available_p * page_size,
    }, True


def collect_macos_capabilities(
    broker: CapabilityBroker,
    elevation: ElevationManager | None = None,
) -> EvidenceBundle:
    """Collect OS, Darwin kernel, architecture, virtualization, and tool availability on macOS."""
    sources: list[str] = []
    sysctl, sysctl_ok = _read_sysctl(broker)
    if sysctl_ok:
        sources.append("sysctl")
    sw_vers, sw_ok = _read_sw_vers(broker)
    if sw_ok:
        sources.append("sw_vers")

    os_name_raw = sw_vers.get("ProductName") or "macOS"
    os_ver = sw_vers.get("ProductVersion") or ""
    build = sw_vers.get("BuildVersion") or ""
    os_name = f"{os_name_raw} {os_ver}".strip()
    if build:
        os_name = f"{os_name} ({build})"

    kernel_release = sysctl.get("kern.osrelease")
    arch = sysctl.get("hw.machine")
    hw_model = sysctl.get("hw.model") or ""
    virt = "none"
    if any(tok in hw_model.lower() for tok in ("vmware", "parallels", "qemu", "virtual")):
        virt = "vm"

    probe_bins = (
        "sysctl",
        "sw_vers",
        "vm_stat",
        "system_profiler",
        "diskutil",
        "fdesetup",
        "pmset",
        "ioreg",
        "ifconfig",
        "networksetup",
        "df",
    )
    bins = {b: broker.binary_available(b) is not None for b in probe_bins}

    caps = SystemCapabilities(
        os_name=os_name,
        kernel_release=kernel_release,
        architecture=arch,
        virtualization=virt,
        is_container=False,
        lockdown_mode=None,
        available_binaries=bins,
        priv_helper_available=False,
        priv_elevation_method=None,
        is_live_linux=False,
    )

    facts = [
        FactRecord(
            fact_id="system.os",
            category="capabilities",
            label="Operating system",
            value=os_name,
            confidence=Confidence.VERIFIED if sw_ok else Confidence.INFERRED,
            source="sw_vers" if sw_ok else "sysctl",
            volatility=VolatilityClass.STATIC_BOOT,
        ),
        FactRecord(
            fact_id="system.kernel",
            category="capabilities",
            label="Darwin kernel release",
            value=kernel_release or "Unknown",
            confidence=Confidence.VERIFIED if kernel_release else Confidence.UNAVAILABLE,
            source="sysctl:kern.osrelease",
            volatility=VolatilityClass.STATIC_BOOT,
        ),
        FactRecord(
            fact_id="system.arch",
            category="capabilities",
            label="Architecture",
            value=arch or "Unknown",
            confidence=Confidence.VERIFIED if arch else Confidence.UNAVAILABLE,
            source="sysctl:hw.machine",
            volatility=VolatilityClass.STATIC_BOOT,
        ),
        FactRecord(
            fact_id="system.virtualization",
            category="capabilities",
            label="Virtualization",
            value=virt,
            confidence=Confidence.VERIFIED,
            source="sysctl:hw.model",
            volatility=VolatilityClass.STATIC_BOOT,
        ),
    ]

    payload = caps.model_dump()
    return EvidenceBundle(
        subsystem="capabilities",
        facts=facts,
        structured_data=payload,
        probe_sources_used=sources,
        snapshot_hash=stable_bundle_hash(payload),
    )


def collect_macos_platform(
    broker: CapabilityBroker,
    elevation: ElevationManager | None = None,
) -> EvidenceBundle:
    """Collect Mac hardware model, board ID, boot ROM, and architecture boot mode."""
    sources: list[str] = []
    sysctl, sysctl_ok = _read_sysctl(broker)
    if sysctl_ok:
        sources.append("sysctl")
    sp, sp_ok = _read_system_profiler(broker)
    sp_hw = (sp.get("SPHardwareDataType") or [{}])[0] if sp_ok else {}
    if sp_ok and sp_hw:
        sources.append("system_profiler:SPHardwareDataType")

    hw_model = sysctl.get("hw.model")
    hw_target = sysctl.get("hw.target")
    arch = sysctl.get("hw.machine") or ""
    machine_name = _clean_sp(sp_hw.get("machine_name"))
    model_number = _clean_sp(sp_hw.get("model_number"))
    boot_rom = _clean_sp(sp_hw.get("boot_rom_version")) or _clean_sp(sp_hw.get("os_loader_version"))

    if machine_name and hw_model:
        product_name = f"{machine_name} ({hw_model})"
    else:
        product_name = machine_name or hw_model or "Mac"

    board_vendor = "Apple" if (hw_model and "mac" in hw_model.lower()) or machine_name else None
    boot_mode = "device_tree" if arch == "arm64" else "uefi"
    virt = "none"
    is_virt = False
    if hw_model and any(tok in hw_model.lower() for tok in ("virtual", "vmware", "qemu")):
        virt = "vm"
        is_virt = True

    info = PlatformInfo(
        board_vendor=board_vendor,
        board_name=hw_target or hw_model,
        product_name=product_name,
        bios_version=f"iBoot {boot_rom}" if boot_rom else None,
        bios_date=None,
        boot_mode=boot_mode,  # type: ignore[arg-type]
        chassis_type="Laptop" if machine_name and "book" in machine_name.lower() else None,
        virtualization=virt,
        is_virtualized=is_virt,
        tpm_present=False,
        tpm_version=None,
        kernel_lockdown=None,
        device_tree_model=hw_target,
    )

    facts: list[FactRecord] = [
        FactRecord(
            fact_id="platform.model",
            category="platform",
            label="System / Mac model",
            value=f"{board_vendor or ''} {product_name}".strip(),
            confidence=Confidence.VERIFIED,
            source=sources[0] if sources else "sysctl",
            observed_strings=[product_name],
        ),
        FactRecord(
            fact_id="platform.boot_mode",
            category="platform",
            label="Firmware boot mode",
            value=boot_mode,
            confidence=Confidence.VERIFIED,
            source="sysctl:hw.machine",
        ),
    ]
    if boot_rom:
        facts.append(
            FactRecord(
                fact_id="platform.boot_rom",
                category="platform",
                label="Boot ROM / iBoot version",
                value=boot_rom,
                confidence=Confidence.VERIFIED,
                source="system_profiler:SPHardwareDataType",
            )
        )
    if model_number:
        facts.append(
            FactRecord(
                fact_id="platform.part_number",
                category="platform",
                label="Apple model identifier",
                value=model_number,
                confidence=Confidence.VERIFIED,
                source="system_profiler:SPHardwareDataType",
            )
        )

    boot_raw = sysctl.get("kern.boottime") or ""
    m_boot = re.search(r"sec\s*=\s*(\d+)", boot_raw)
    if m_boot:
        uptime_s = max(0, int(time.time()) - int(m_boot.group(1)))
        hrs, rem = divmod(uptime_s, 3600)
        mins = rem // 60
        facts.append(
            FactRecord(
                fact_id="platform.uptime",
                category="platform",
                label="System uptime",
                value=f"{hrs}h {mins}m",
                confidence=Confidence.VERIFIED,
                source="sysctl:kern.boottime",
                volatility=VolatilityClass.LIVE_0S,
            )
        )

    payload = info.model_dump()
    return EvidenceBundle(
        subsystem="platform",
        facts=facts,
        structured_data=payload,
        probe_sources_used=sources,
        snapshot_hash=stable_bundle_hash(payload),
    )


def collect_macos_cpu(
    broker: CapabilityBroker,
    *,
    include_per_core_freq: bool = False,
) -> EvidenceBundle:
    """Collect Apple Silicon / Intel Mac CPU topology, P/E-core split, caches, and load average."""
    sources: list[str] = []
    sysctl, sysctl_ok = _read_sysctl(broker)
    if sysctl_ok:
        sources.append("sysctl")

    sp, sp_ok = _read_system_profiler(broker)
    sp_hw = (sp.get("SPHardwareDataType") or [{}])[0] if sp_ok else {}
    if sp_ok and sp_hw:
        sources.append("system_profiler:SPHardwareDataType")

    model_name = sysctl.get("machdep.cpu.brand_string") or _clean_sp(sp_hw.get("chip_type")) or "Apple Silicon"
    vendor = "Apple" if "apple" in model_name.lower() else (sysctl.get("machdep.cpu.vendor") or "Unknown")
    arch = sysctl.get("hw.machine") or "arm64"
    phys_cores = _sys_int(sysctl, "hw.physicalcpu") or _sys_int(sysctl, "hw.ncpu")
    logical_threads = _sys_int(sysctl, "hw.logicalcpu") or phys_cores
    p_cores = _sys_int(sysctl, "hw.perflevel0.physicalcpu")
    e_cores = _sys_int(sysctl, "hw.perflevel1.physicalcpu")

    l1d = _sys_int(sysctl, "hw.l1dcachesize")
    l1i = _sys_int(sysctl, "hw.l1icachesize")
    l2 = _sys_int(sysctl, "hw.perflevel0.l2cachesize") or _sys_int(sysctl, "hw.l2cachesize")
    l3 = _sys_int(sysctl, "hw.l3cachesize")
    e_l2 = _sys_int(sysctl, "hw.perflevel1.l2cachesize")

    load1, load5, load15 = _parse_load_avg(sysctl.get("vm.loadavg"))

    topo = CpuTopology(
        vendor=vendor,
        model_name=model_name,
        architecture=arch,
        physical_cores=phys_cores,
        logical_threads=logical_threads,
        sockets=1,
        p_cores=p_cores,
        e_cores=e_cores,
        l1d_bytes=l1d,
        l1i_bytes=l1i,
        l2_bytes=l2,
        l3_bytes=l3,
        load_avg_1m=load1,
        load_avg_5m=load5,
        load_avg_15m=load15,
    )

    facts: list[FactRecord] = [
        FactRecord(
            fact_id="cpu.model",
            category="cpu",
            label="CPU model",
            value=model_name,
            confidence=Confidence.VERIFIED,
            source="sysctl:machdep.cpu.brand_string",
            observed_strings=[model_name],
        )
    ]
    if phys_cores is not None:
        facts.append(
            FactRecord(
                fact_id="cpu.physical_cores",
                category="cpu",
                label="Physical CPU cores",
                value=phys_cores,
                unit="cores",
                confidence=Confidence.VERIFIED,
                source="sysctl:hw.physicalcpu",
            )
        )
    if logical_threads is not None:
        facts.append(
            FactRecord(
                fact_id="cpu.logical_threads",
                category="cpu",
                label="Logical CPU threads",
                value=logical_threads,
                unit="threads",
                confidence=Confidence.VERIFIED,
                source="sysctl:hw.logicalcpu",
            )
        )
    if p_cores is not None or e_cores is not None:
        facts.append(
            FactRecord(
                fact_id="cpu.hybrid_cores",
                category="cpu",
                label="Performance / Efficiency cores",
                value=f"{p_cores or 0}P / {e_cores or 0}E",
                confidence=Confidence.VERIFIED,
                source="sysctl:hw.perflevel*",
            )
        )
    for fid, lbl, val in (
        ("cpu.l1d_cache", "L1 data cache", l1d),
        ("cpu.l1i_cache", "L1 instruction cache", l1i),
        ("cpu.l2_cache", "P-cluster L2 cache", l2),
        ("cpu.e_l2_cache", "E-cluster L2 cache", e_l2),
        ("cpu.l3_cache", "L3 cache", l3),
    ):
        if val:
            facts.append(
                FactRecord(
                    fact_id=fid,
                    category="cpu",
                    label=lbl,
                    value=val,
                    unit="bytes",
                    confidence=Confidence.VERIFIED,
                    source="sysctl",
                )
            )
    if load1 is not None:
        facts.append(
            FactRecord(
                fact_id="cpu.load_avg",
                category="cpu",
                label="Load average (1m / 5m / 15m)",
                value=f"{load1:.2f} / {load5:.2f} / {load15:.2f}",
                confidence=Confidence.VERIFIED,
                source="sysctl:vm.loadavg",
                volatility=VolatilityClass.LIVE_0S,
            )
        )

    payload = topo.model_dump()
    return EvidenceBundle(
        subsystem="cpu",
        facts=facts,
        structured_data=payload,
        probe_sources_used=sources,
        snapshot_hash=stable_bundle_hash(payload),
    )


def collect_macos_memory(
    broker: CapabilityBroker,
    elevation: ElevationManager | None = None,
    *,
    include_dimms: bool = True,
) -> EvidenceBundle:
    """Collect physical unified/DIMM RAM, live vm_stat pressure, swap, and upgradability."""
    sources: list[str] = []
    warnings: list[str] = []
    sysctl, sysctl_ok = _read_sysctl(broker)
    if sysctl_ok:
        sources.append("sysctl:hw.memsize")

    phys_bytes = _sys_int(sysctl, "hw.memsize")
    page_size = _sys_int(sysctl, "hw.pagesize") or 16384
    vm, vm_ok = _parse_vm_stat(broker, default_page_size=page_size)
    if vm_ok:
        sources.append("vm_stat")

    swap_total, swap_used = _parse_swap_usage(sysctl.get("vm.swapusage"))
    arch = sysctl.get("hw.machine") or ""
    hw_model = sysctl.get("hw.model") or ""
    is_virt = any(tok in hw_model.lower() for tok in ("vmware", "parallels", "qemu", "virtual"))

    sp, sp_ok = _read_system_profiler(broker)
    sp_mem_list = sp.get("SPMemoryDataType") or [] if sp_ok else []
    if sp_ok and sp_mem_list:
        sources.append("system_profiler:SPMemoryDataType")

    slots: list[MemorySlot] = []
    if include_dimms:
        for entry in sp_mem_list:
            if not isinstance(entry, dict):
                continue
            sub_items = entry.get("_items")
            if isinstance(sub_items, list) and sub_items:
                for idx, item in enumerate(sub_items):
                    if not isinstance(item, dict):
                        continue
                    sz = parse_size_to_bytes(str(item.get("dimm_size") or ""), jedec_binary=True)
                    pop = sz is not None and sz > 0 and str(item.get("dimm_status") or "").lower() != "empty"
                    mtype = _clean_sp(item.get("dimm_type"))
                    loc = _clean_sp(item.get("_name")) or f"DIMM {idx + 1}"
                    soldered = pop and (arch == "arm64" or (mtype or "").lower().startswith("lpddr"))
                    slots.append(
                        MemorySlot(
                            locator=loc,
                            populated=pop,
                            size_bytes=sz,
                            form_factor="Unified On-Package" if soldered else "SO-DIMM",
                            memory_type=mtype,
                            manufacturer=_clean_sp(item.get("dimm_manufacturer")),
                            part_number=_clean_sp(item.get("dimm_part_number")),
                            soldered_indicator=soldered,
                        )
                    )
            else:
                mtype = _clean_sp(entry.get("dimm_type")) or ("LPDDR5" if arch == "arm64" else None)
                mfg = _clean_sp(entry.get("dimm_manufacturer"))
                sz = phys_bytes or parse_size_to_bytes(str(entry.get("SPMemoryDataType") or ""), jedec_binary=True)
                soldered = arch == "arm64" or (mtype or "").lower().startswith("lpddr")
                if sz:
                    slots.append(
                        MemorySlot(
                            locator="Unified Package (SoC)" if arch == "arm64" else "Onboard Memory",
                            populated=True,
                            size_bytes=sz,
                            form_factor="Unified On-Package" if arch == "arm64" else "Row of chips",
                            memory_type=mtype,
                            manufacturer=mfg,
                            soldered_indicator=soldered,
                        )
                    )

    if not slots and phys_bytes and arch == "arm64":
        slots.append(
            MemorySlot(
                locator="Unified Package (SoC)",
                populated=True,
                size_bytes=phys_bytes,
                form_factor="Unified On-Package",
                memory_type="LPDDR5",
                soldered_indicator=True,
            )
        )

    topo = MemoryTopology(
        os_usable_bytes=phys_bytes,
        os_available_bytes=vm.get("available_bytes"),
        os_active_bytes=vm.get("active_bytes"),
        os_wired_bytes=vm.get("wired_bytes"),
        os_compressed_bytes=vm.get("compressed_bytes"),
        swap_total_bytes=swap_total,
        swap_used_bytes=swap_used,
        physical_installed_bytes=phys_bytes,
        slots=slots,
        total_slots=len(slots) if slots else None,
        used_slots=sum(1 for s in slots if s.populated) if slots else None,
        free_slots=sum(1 for s in slots if not s.populated) if slots else None,
    )
    topo = analyze_memory_quirks(topo, is_virtualized=is_virt)
    if arch == "arm64" and topo.upgradability == "soldered_not_upgradable":
        topo.caveats = [
            "Apple Silicon unified memory is integrated directly on the SoC package and cannot be upgraded after purchase."
        ]

    facts: list[FactRecord] = []
    if phys_bytes:
        facts.append(
            FactRecord(
                fact_id="memory.physical_installed",
                category="memory",
                label="Physical installed RAM",
                value=phys_bytes,
                unit="bytes",
                confidence=Confidence.VERIFIED,
                source="sysctl:hw.memsize",
            )
        )
    if vm.get("available_bytes") is not None:
        facts.append(
            FactRecord(
                fact_id="memory.os_available",
                category="memory",
                label="Available memory (free + inactive + purgeable)",
                value=vm["available_bytes"],
                unit="bytes",
                confidence=Confidence.VERIFIED,
                source="vm_stat",
                volatility=VolatilityClass.LIVE_0S,
            )
        )
    for fid, lbl, key in (
        ("memory.active", "Active memory", "active_bytes"),
        ("memory.wired", "Wired memory", "wired_bytes"),
        ("memory.compressed", "Compressed memory", "compressed_bytes"),
    ):
        if vm.get(key) is not None:
            facts.append(
                FactRecord(
                    fact_id=fid,
                    category="memory",
                    label=lbl,
                    value=vm[key],
                    unit="bytes",
                    confidence=Confidence.VERIFIED,
                    source="vm_stat",
                    volatility=VolatilityClass.LIVE_0S,
                )
            )
    if swap_total is not None:
        facts.append(
            FactRecord(
                fact_id="memory.swap_total",
                category="memory",
                label="Swap space configured",
                value=swap_total,
                unit="bytes",
                confidence=Confidence.VERIFIED,
                source="sysctl:vm.swapusage",
                volatility=VolatilityClass.LIVE_0S,
            )
        )
    if slots:
        slot0 = slots[0]
        if slot0.memory_type or slot0.manufacturer:
            desc = " ".join(x for x in (slot0.manufacturer, slot0.memory_type) if x)
            facts.append(
                FactRecord(
                    fact_id="memory.module_spec",
                    category="memory",
                    label="Memory technology / vendor",
                    value=desc,
                    confidence=Confidence.VERIFIED,
                    source="system_profiler:SPMemoryDataType",
                )
            )
    facts.append(
        FactRecord(
            fact_id="memory.upgradability",
            category="memory",
            label="Memory upgradability",
            value=topo.upgradability,
            confidence=Confidence.VERIFIED if slots else Confidence.INFERRED,
            source=sources[-1] if sources else "sysctl",
            caveats=topo.caveats,
        )
    )

    payload = topo.model_dump()
    return EvidenceBundle(
        subsystem="memory",
        facts=facts,
        structured_data=payload,
        probe_sources_used=sources,
        warnings=warnings,
        snapshot_hash=stable_bundle_hash(payload),
    )


def collect_macos_storage(
    broker: CapabilityBroker,
    elevation: ElevationManager | None = None,
    *,
    device_filter: str | None = None,
    include_health: bool = False,
) -> EvidenceBundle:
    """Collect Apple NVMe SSDs, APFS root mount lineage, FileVault status, and SMART state."""
    sources: list[str] = []
    devices: list[BlockDeviceNode] = []
    lineage: list[str] = []
    root_encrypted: bool | None = None
    root_media: str | None = None

    sp, sp_ok = _read_system_profiler(broker)
    nvme_groups = sp.get("SPNVMeDataType") or [] if sp_ok else []
    if sp_ok and nvme_groups:
        sources.append("system_profiler:SPNVMeDataType")

    diskutil_res = broker.run_probe("macos_diskutil_root")
    du: dict[str, Any] = {}
    if diskutil_res.returncode == 0 and diskutil_res.stdout.strip():
        try:
            du = plistlib.loads(diskutil_res.stdout.encode("utf-8", errors="replace"))
            sources.append("diskutil:info:/")
        except Exception:
            du = {}

    fde_res = broker.run_probe("macos_fdesetup_status")
    if fde_res.returncode == 0 and fde_res.stdout.strip():
        sources.append("fdesetup:status")
        low_fde = fde_res.stdout.lower()
        if "filevault is on" in low_fde:
            root_encrypted = True
        elif "filevault is off" in low_fde:
            root_encrypted = False

    if du:
        if du.get("FileVault") is True or du.get("Encryption") is True:
            root_encrypted = True
        elif du.get("FileVault") is False and root_encrypted is None:
            root_encrypted = False

    for grp in nvme_groups:
        if not isinstance(grp, dict):
            continue
        for item in grp.get("_items") or []:
            if not isinstance(item, dict):
                continue
            bsd_raw = _clean_sp(item.get("bsd_name"))
            model = _clean_sp(item.get("device_model")) or _clean_sp(item.get("_name"))
            size_bytes = item.get("size_in_bytes")
            if not isinstance(size_bytes, int):
                size_bytes = parse_size_to_bytes(str(item.get("size") or ""))
            if not bsd_raw and not model and not size_bytes:
                continue
            bsd_name = bsd_raw or "disk0"
            if device_filter and device_filter != bsd_name:
                continue
            smart_status = _clean_sp(item.get("smart_status"))
            serial = _clean_sp(item.get("device_serial"))
            trim = _clean_sp(item.get("spnvme_trim_support"))
            node = BlockDeviceNode(
                name=bsd_name,
                kname=bsd_name,
                node_type="disk",
                size_bytes=size_bytes,
                transport="nvme" if not du else (du.get("BusProtocol") or "nvme"),
                media_kind="nvme",
                rotational=False,
                model=model,
                serial=serial,
                smart_health=smart_status,
                pcie_max_link=f"TRIM {trim}" if trim else None,
            )
            devices.append(node)

            for vol in item.get("volumes") or []:
                if not isinstance(vol, dict):
                    continue
                v_name = _clean_sp(vol.get("bsd_name"))
                if not v_name:
                    continue
                v_size = vol.get("size_in_bytes") if isinstance(vol.get("size_in_bytes"), int) else None
                part_node = BlockDeviceNode(
                    name=v_name,
                    kname=v_name,
                    node_type="part",
                    size_bytes=v_size,
                    media_kind="logical",
                    fstype=_clean_sp(vol.get("iocontent")),
                    parents=[bsd_name],
                )
                devices.append(part_node)
                node.children.append(v_name)

    # Fallback using df -k / when system_profiler and diskutil are sandbox-restricted.
    df_res = broker.run_probe("macos_df_root")
    df_total_bytes: int | None = None
    df_used_bytes: int | None = None
    df_avail_bytes: int | None = None
    df_dev_name: str | None = None
    if df_res.returncode == 0 and df_res.stdout.strip():
        lines = df_res.stdout.strip().splitlines()
        if len(lines) >= 2:
            parts = lines[-1].split()
            if len(parts) >= 4:
                df_dev_name = parts[0].removeprefix("/dev/")
                if parts[1].isdigit() and parts[2].isdigit() and parts[3].isdigit():
                    df_total_bytes = int(parts[1]) * 1024
                    df_used_bytes = int(parts[2]) * 1024
                    df_avail_bytes = int(parts[3]) * 1024
                    sources.append("df:-k:/")

    root_id = str(du.get("DeviceIdentifier") or df_dev_name or "disk3s1s1")
    parent_whole = str(du.get("ParentWholeDisk") or "")
    phys_stores = [
        str(entry.get("APFSPhysicalStore"))
        for entry in (du.get("APFSPhysicalStores") or [])
        if isinstance(entry, dict) and entry.get("APFSPhysicalStore")
    ]

    if not devices and df_total_bytes:
        devices.append(
            BlockDeviceNode(
                name=parent_whole or root_id,
                kname=parent_whole or root_id,
                node_type="disk",
                size_bytes=du.get("TotalSize") if isinstance(du.get("TotalSize"), int) else df_total_bytes,
                transport=str(du.get("BusProtocol") or "Apple Fabric"),
                media_kind="nvme",
                rotational=False,
                model=str(du.get("MediaName") or "Apple Internal SSD"),
                fstype="apfs",
                mountpoint="/",
                smart_health=_clean_sp(du.get("SMARTStatus")),
            )
        )

    # Build APFS root mount lineage: root volume -> APFS container -> physical store -> disk0.
    lineage.append(f"{root_id} (apfs /)")
    if parent_whole and parent_whole != root_id:
        lineage.append(f"{parent_whole} (apfs container)")
    for ps in phys_stores:
        lineage.append(ps)
        for d in devices:
            if d.node_type == "disk" and ps.startswith(d.name):
                lbl = f"{d.name} ({d.model})" if d.model else d.name
                lineage.append(lbl)
                root_media = d.media_kind
                break
    if not root_media and devices:
        root_media = devices[0].media_kind

    graph = BlockLineageGraph(
        devices=devices,
        root_mount_lineage=lineage,
        root_is_encrypted=root_encrypted,
        root_physical_media=root_media,
    )

    facts: list[FactRecord] = []
    for d in devices:
        if d.node_type != "disk":
            continue
        if d.size_bytes:
            facts.append(
                FactRecord(
                    fact_id=f"storage.{d.name}.size",
                    category="storage",
                    label=f"Disk {d.name} ({d.model or d.media_kind}) capacity",
                    value=d.size_bytes,
                    unit="bytes",
                    confidence=Confidence.VERIFIED,
                    source=sources[0] if sources else "system_profiler",
                    observed_strings=[x for x in (d.model,) if x],
                )
            )
        if d.smart_health:
            facts.append(
                FactRecord(
                    fact_id=f"storage.{d.name}.smart",
                    category="storage",
                    label=f"Disk {d.name} SMART status",
                    value=d.smart_health,
                    confidence=Confidence.VERIFIED,
                    source="system_profiler:SPNVMeDataType",
                )
            )
        if d.serial:
            facts.append(
                FactRecord(
                    fact_id=f"storage.{d.name}.serial",
                    category="storage",
                    label=f"Disk {d.name} serial",
                    value=d.serial,
                    confidence=Confidence.VERIFIED,
                    source="system_profiler:SPNVMeDataType",
                    sensitive=True,
                )
            )
    if df_avail_bytes is not None:
        facts.append(
            FactRecord(
                fact_id="storage.root.free_bytes",
                category="storage",
                label="Root volume free space",
                value=df_avail_bytes,
                unit="bytes",
                confidence=Confidence.VERIFIED,
                source="df:-k:/",
                volatility=VolatilityClass.LIVE_0S,
            )
        )
    if df_used_bytes is not None:
        facts.append(
            FactRecord(
                fact_id="storage.root.used_bytes",
                category="storage",
                label="Root volume used space",
                value=df_used_bytes,
                unit="bytes",
                confidence=Confidence.VERIFIED,
                source="df:-k:/",
                volatility=VolatilityClass.LIVE_0S,
            )
        )
    if root_encrypted is not None:
        facts.append(
            FactRecord(
                fact_id="storage.root.encryption",
                category="storage",
                label="Root FileVault encryption",
                value="Enabled (FileVault)" if root_encrypted else "Disabled",
                confidence=Confidence.VERIFIED,
                source="diskutil/fdesetup",
            )
        )

    payload = graph.model_dump()
    return EvidenceBundle(
        subsystem="storage",
        facts=facts,
        structured_data=payload,
        probe_sources_used=sources,
        snapshot_hash=stable_bundle_hash(payload),
    )


def collect_macos_pci_gpu(
    broker: CapabilityBroker,
    *,
    device_class: Literal["all", "gpu", "network", "storage", "usb"] = "all",
    wake_sleeping_dgpu: bool = False,
) -> EvidenceBundle:
    """Collect integrated/discrete GPUs, Metal family, GPU cores, and shared memory on macOS."""
    sources: list[str] = []
    sysctl, sysctl_ok = _read_sysctl(broker)
    if sysctl_ok:
        sources.append("sysctl")

    sp, sp_ok = _read_system_profiler(broker)
    displays = sp.get("SPDisplaysDataType") or [] if sp_ok else []
    if sp_ok and displays:
        sources.append("system_profiler:SPDisplaysDataType")

    memsize = _sys_int(sysctl, "hw.memsize")
    arch = sysctl.get("hw.machine") or ""
    chip = sysctl.get("machdep.cpu.brand_string")
    gpus: list[GpuDevice] = []
    pci_devices: list[PciDevice] = []
    facts: list[FactRecord] = []

    if device_class in {"all", "gpu"}:
        for idx, item in enumerate(displays):
            if not isinstance(item, dict):
                continue
            model = _clean_sp(item.get("sppci_model")) or _clean_sp(item.get("_name"))
            if model and model.lower().startswith("spdisplays_"):
                model = None
            model = model or chip or "Integrated GPU"
            raw_vendor = _clean_sp(item.get("spdisplays_vendor")) or ""
            vendor = "Apple" if ("apple" in raw_vendor.lower() or "apple" in model.lower()) else raw_vendor or None
            bus = _clean_sp(item.get("sppci_bus")) or ""
            role: Literal["integrated", "discrete", "virtual", "unknown"] = (
                "integrated" if ("builtin" in bus.lower() or arch == "arm64") else "discrete"
            )
            gpu_cores = _clean_sp(item.get("sppci_cores"))
            metal = _clean_sp(item.get("spdisplays_mtlgpufamilysupport"))
            if metal and metal.startswith("spdisplays_"):
                metal = metal.removeprefix("spdisplays_").replace("metal", "Metal ").strip()

            vram = parse_size_to_bytes(str(item.get("spdisplays_vram") or ""), jedec_binary=True)
            gtt = memsize if (role == "integrated" and not vram) else None
            drv_parts = [p for p in (metal, f"{gpu_cores}-core GPU" if gpu_cores else None) if p]
            drv = " · ".join(drv_parts) if drv_parts else "Apple GPU"

            gpus.append(
                GpuDevice(
                    bdf=f"builtin-{idx}" if bus == "spdisplays_builtin" else f"gpu-{idx}",
                    vendor_name=vendor,
                    model_name=model,
                    role=role,
                    driver=drv,
                    vram_total_bytes=vram,
                    gtt_shared_bytes=gtt,
                )
            )
            facts.append(
                FactRecord(
                    fact_id=f"gpu.{idx}.model",
                    category="pci_gpu",
                    label="GPU device",
                    value=f"{vendor or ''} {model} ({role}, {drv})".strip(),
                    confidence=Confidence.VERIFIED,
                    source="system_profiler:SPDisplaysDataType" if sp_ok else "sysctl",
                    observed_strings=[model],
                )
            )
            if gtt:
                facts.append(
                    FactRecord(
                        fact_id=f"gpu.{idx}.shared_memory",
                        category="pci_gpu",
                        label="Shared unified memory pool",
                        value=gtt,
                        unit="bytes",
                        confidence=Confidence.VERIFIED,
                        source="sysctl:hw.memsize",
                    )
                )

            for d_idx, ndrv in enumerate(item.get("spdisplays_ndrvs") or []):
                if not isinstance(ndrv, dict):
                    continue
                d_name = _clean_sp(ndrv.get("_name")) or "Display"
                pixels = _clean_sp(ndrv.get("_spdisplays_pixels"))
                res_str = _clean_sp(ndrv.get("_spdisplays_resolution"))
                if pixels or res_str:
                    facts.append(
                        FactRecord(
                            fact_id=f"gpu.{idx}.display.{d_idx}",
                            category="pci_gpu",
                            label=f"Display {d_name}",
                            value=f"{pixels or ''} ({res_str or ''})".strip(" ()"),
                            confidence=Confidence.VERIFIED,
                            source="system_profiler:SPDisplaysDataType",
                        )
                    )

        if not gpus and chip:
            gpus.append(
                GpuDevice(
                    bdf="builtin-0",
                    vendor_name="Apple" if "apple" in chip.lower() else None,
                    model_name=chip,
                    role="integrated",
                    driver="Apple Metal GPU",
                    gtt_shared_bytes=memsize,
                )
            )
            facts.append(
                FactRecord(
                    fact_id="gpu.0.model",
                    category="pci_gpu",
                    label="GPU device",
                    value=f"{chip} (integrated)",
                    confidence=Confidence.INFERRED,
                    source="sysctl:machdep.cpu.brand_string",
                )
            )

    payload = {
        "pci_devices": [p.model_dump() for p in pci_devices],
        "gpus": [g.model_dump() for g in gpus],
    }
    return EvidenceBundle(
        subsystem="pci_gpu",
        facts=facts,
        structured_data=payload,
        probe_sources_used=sources,
        snapshot_hash=stable_bundle_hash(payload),
    )


def _parse_pmset_batt(stdout: str) -> tuple[bool | None, float | None, str | None, int | None]:
    ac_online: bool | None = None
    low = stdout.lower()
    if "ac power" in low:
        ac_online = True
    elif "battery power" in low:
        ac_online = False

    charge_pct: float | None = None
    status: str | None = None
    rem_min: int | None = None

    m_pct = re.search(r"(\d+)%", stdout)
    if m_pct:
        charge_pct = float(m_pct.group(1))
    if "discharging" in low:
        status = "Discharging"
    elif "finishing charge" in low:
        status = "Finishing Charge"
    elif "charged" in low:
        status = "Full"
    elif "charging" in low:
        status = "Charging"
    elif "ac attached; not charging" in low:
        status = "Not Charging"

    m_rem = re.search(r"(\d+):(\d+)\s+remaining", low)
    if m_rem:
        rem_min = int(m_rem.group(1)) * 60 + int(m_rem.group(2))
    return ac_online, charge_pct, status, rem_min


def collect_macos_power_thermal(broker: CapabilityBroker) -> EvidenceBundle:
    """Collect battery charge, health %, cycles, wattage, AC status, and thermal caveats on macOS."""
    sources: list[str] = []
    warnings: list[str] = []
    batteries: list[BatteryInfo] = []
    thermals: list[ThermalReading] = []

    pm_res = broker.run_probe("macos_pmset_batt")
    ac_online: bool | None = None
    charge_pct: float | None = None
    status: str | None = None
    rem_min: int | None = None
    if pm_res.returncode == 0 and pm_res.stdout.strip():
        sources.append("pmset:-g:batt")
        ac_online, charge_pct, status, rem_min = _parse_pmset_batt(pm_res.stdout)

    sp, sp_ok = _read_system_profiler(broker)
    sp_power = sp.get("SPPowerDataType") or [] if sp_ok else []
    sp_bat: dict[str, Any] = {}
    sp_ac: dict[str, Any] = {}
    for entry in sp_power:
        if not isinstance(entry, dict):
            continue
        if entry.get("_name") == "spbattery_information":
            sp_bat = entry
        elif entry.get("_name") == "sppower_ac_charger_information":
            sp_ac = entry
    if sp_bat:
        sources.append("system_profiler:SPPowerDataType")

    io_res = broker.run_probe("macos_ioreg_battery")
    io_bat: dict[str, Any] = {}
    if io_res.returncode == 0 and io_res.stdout.strip():
        try:
            plist_items = plistlib.loads(io_res.stdout.encode("utf-8", errors="replace"))
            if isinstance(plist_items, list) and plist_items and isinstance(plist_items[0], dict):
                io_bat = plist_items[0]
                sources.append("ioreg:AppleSmartBattery")
        except Exception:
            io_bat = {}

    charge_info = sp_bat.get("sppower_battery_charge_info") or {}
    health_info = sp_bat.get("sppower_battery_health_info") or {}
    model_info = sp_bat.get("sppower_battery_model_info") or {}

    if charge_pct is None and isinstance(charge_info.get("sppower_battery_state_of_charge"), (int, float)):
        charge_pct = float(charge_info["sppower_battery_state_of_charge"])
    elif charge_pct is None and isinstance(io_bat.get("CurrentCapacity"), (int, float)):
        charge_pct = float(io_bat["CurrentCapacity"])

    if ac_online is None:
        if sp_ac.get("sppower_battery_charger_connected") == "TRUE" or io_bat.get("ExternalConnected") is True:
            ac_online = True
        elif sp_ac.get("sppower_battery_charger_connected") == "FALSE" or io_bat.get("ExternalConnected") is False:
            ac_online = False

    if not status:
        if charge_info.get("sppower_battery_fully_charged") == "TRUE":
            status = "Full"
        elif charge_info.get("sppower_battery_is_charging") == "TRUE" or io_bat.get("IsCharging") is True:
            status = "Charging"
        elif ac_online is False:
            status = "Discharging"
        elif ac_online is True:
            status = "Not Charging"

    health_pct: float | None = None
    max_cap_str = _clean_sp(health_info.get("sppower_battery_health_maximum_capacity"))
    if max_cap_str:
        m_h = re.search(r"([0-9]+(?:\.[0-9]+)?)", max_cap_str)
        if m_h:
            health_pct = float(m_h.group(1))

    cycles = health_info.get("sppower_battery_cycle_count")
    if not isinstance(cycles, int) and isinstance(io_bat.get("CycleCount"), int):
        cycles = io_bat["CycleCount"]

    bat_data = io_bat.get("BatteryData") or {}
    design_mah = bat_data.get("DesignCapacity") if isinstance(bat_data, dict) else None
    full_mah = (
        bat_data.get("FullChargeCapacity") or bat_data.get("AppleRawMaxCapacity")
        if isinstance(bat_data, dict)
        else None
    )
    nom_mah = bat_data.get("NominalChargeCapacity") if isinstance(bat_data, dict) else None
    voltage_mv = io_bat.get("Voltage") if isinstance(io_bat.get("Voltage"), int) else None
    amp_ma = io_bat.get("Amperage") if isinstance(io_bat.get("Amperage"), int) else None

    if health_pct is None and isinstance(design_mah, int) and design_mah > 0:
        ref = nom_mah if isinstance(nom_mah, int) else full_mah
        if isinstance(ref, int):
            health_pct = round(min(100.0, (ref / design_mah) * 100.0), 1)

    design_uwh = (design_mah * voltage_mv) if (isinstance(design_mah, int) and voltage_mv) else None
    full_uwh = (full_mah * voltage_mv) if (isinstance(full_mah, int) and voltage_mv) else None
    power_uw = abs(voltage_mv * amp_ma) if (voltage_mv is not None and amp_ma is not None) else None

    if rem_min is None and isinstance(io_bat.get("TimeRemaining"), int) and 0 < io_bat["TimeRemaining"] < 2000:
        rem_min = io_bat["TimeRemaining"]

    raw_temp = io_bat.get("Temperature") or io_bat.get("VirtualTemperature")
    if isinstance(raw_temp, (int, float)):
        # AppleSmartBattery reports Temperature in deciKelvin (~2980 = 24.85 C) or centi-Celsius.
        temp_c = (raw_temp / 10.0) - 273.15 if raw_temp > 2000 else raw_temp / 100.0
        if -10.0 <= temp_c <= 120.0:
            thermals.append(
                ThermalReading(
                    sensor="AppleSmartBattery",
                    label="Battery Pack",
                    temp_celsius=round(temp_c, 1),
                )
            )

    if not thermals:
        warnings.append(
            "Apple Silicon SoC die temperatures require elevated powermetrics; unprivileged macOS sensors did not expose thermal zones."
        )

    bat_name = _clean_sp(model_info.get("sppower_battery_device_name")) or "BAT0"
    if charge_pct is not None or health_pct is not None or cycles is not None:
        batteries.append(
            BatteryInfo(
                name=bat_name,
                status=status,
                design_capacity_uwh=design_uwh,
                full_charge_capacity_uwh=full_uwh,
                health_pct=health_pct,
                charge_pct=charge_pct,
                cycle_count=cycles if isinstance(cycles, int) else None,
                power_now_uw=power_uw,
                time_remaining_min=rem_min,
            )
        )

    facts: list[FactRecord] = []
    for bat in batteries:
        if bat.charge_pct is not None:
            facts.append(
                FactRecord(
                    fact_id=f"power.battery.{bat.name}.charge_pct",
                    category="power_thermal",
                    label=f"Battery {bat.name} charge",
                    value=bat.charge_pct,
                    unit="%",
                    confidence=Confidence.VERIFIED,
                    source="pmset/system_profiler",
                    volatility=VolatilityClass.LIVE_0S,
                )
            )
        if bat.health_pct is not None:
            facts.append(
                FactRecord(
                    fact_id=f"power.battery.{bat.name}.health_pct",
                    category="power_thermal",
                    label=f"Battery {bat.name} health",
                    value=bat.health_pct,
                    unit="%",
                    confidence=Confidence.VERIFIED,
                    source="system_profiler:SPPowerDataType",
                    volatility=VolatilityClass.HOTPLUG_5S,
                )
            )
        if bat.cycle_count is not None:
            facts.append(
                FactRecord(
                    fact_id=f"power.battery.{bat.name}.cycles",
                    category="power_thermal",
                    label=f"Battery {bat.name} cycle count",
                    value=bat.cycle_count,
                    unit="cycles",
                    confidence=Confidence.VERIFIED,
                    source="system_profiler:SPPowerDataType",
                )
            )
        if bat.power_now_uw is not None:
            facts.append(
                FactRecord(
                    fact_id=f"power.battery.{bat.name}.power_w",
                    category="power_thermal",
                    label=f"Battery {bat.name} power draw",
                    value=round(bat.power_now_uw / 1_000_000, 2),
                    unit="W",
                    confidence=Confidence.VERIFIED,
                    source="ioreg:AppleSmartBattery",
                    volatility=VolatilityClass.LIVE_0S,
                )
            )
    for t in thermals:
        facts.append(
            FactRecord(
                fact_id=f"thermal.{t.sensor}.{t.label}",
                category="power_thermal",
                label=f"{t.sensor} {t.label} temperature",
                value=t.temp_celsius,
                unit="C",
                confidence=Confidence.VERIFIED,
                source="ioreg:AppleSmartBattery",
                volatility=VolatilityClass.LIVE_0S,
            )
        )

    payload = {
        "ac_online": ac_online,
        "batteries": [b.model_dump() for b in batteries],
        "thermals": [t.model_dump() for t in thermals],
    }
    return EvidenceBundle(
        subsystem="power_thermal",
        facts=facts,
        structured_data=payload,
        probe_sources_used=sources,
        warnings=warnings,
        snapshot_hash=stable_bundle_hash(payload),
    )


def collect_macos_network(broker: CapabilityBroker) -> EvidenceBundle:
    """Collect physical Wi-Fi, Thunderbolt/Ethernet, and bridge interfaces on macOS."""
    sources: list[str] = []
    ports_by_dev: dict[str, tuple[str, str | None]] = {}

    ns_res = broker.run_probe("macos_networksetup_ports")
    if ns_res.returncode == 0 and ns_res.stdout.strip():
        sources.append("networksetup:-listallhardwareports")
        cur_port: str | None = None
        cur_dev: str | None = None
        cur_mac: str | None = None
        for line in ns_res.stdout.splitlines():
            line_s = line.strip()
            if line_s.startswith("Hardware Port:"):
                cur_port = line_s.split(":", 1)[1].strip()
                cur_dev = None
                cur_mac = None
            elif line_s.startswith("Device:"):
                cur_dev = line_s.split(":", 1)[1].strip()
            elif line_s.startswith("Ethernet Address:"):
                cur_mac = line_s.split(":", 1)[1].strip()
                if cur_dev and cur_port:
                    ports_by_dev[cur_dev] = (cur_port, cur_mac)
            elif not line_s and cur_dev and cur_port:
                ports_by_dev[cur_dev] = (cur_port, cur_mac)
                cur_port = cur_dev = cur_mac = None
        if cur_dev and cur_port and cur_dev not in ports_by_dev:
            ports_by_dev[cur_dev] = (cur_port, cur_mac)

    if_res = broker.run_probe("macos_ifconfig")
    if_info: dict[str, dict[str, str | None]] = {}
    if if_res.returncode == 0 and if_res.stdout.strip():
        sources.append("ifconfig:-a")
        cur_iface: str | None = None
        for line in if_res.stdout.splitlines():
            if line and not line[0].isspace() and ":" in line:
                cur_iface = line.split(":", 1)[0].strip()
                if_info[cur_iface] = {"status": None, "mac": None}
            elif cur_iface:
                s = line.strip()
                if s.startswith("ether "):
                    if_info[cur_iface]["mac"] = s.split()[1]
                elif s.startswith("status:"):
                    raw_st = s.split(":", 1)[1].strip().lower()
                    if_info[cur_iface]["status"] = "up" if raw_st == "active" else "down"

    adapters: list[NetworkAdapter] = []
    # Prefer hardware-port-mapped devices first, plus en0 if networksetup was sandbox-blocked.
    target_ifaces = list(ports_by_dev.keys())
    if not target_ifaces:
        target_ifaces = [
            name for name in if_info.keys() if name.startswith("en") or name == "bridge0"
        ]

    for iface in target_ifaces:
        port_label, port_mac = ports_by_dev.get(iface, ("", None))
        info = if_info.get(iface, {})
        mac = info.get("mac") or port_mac
        state = info.get("status")
        low_port = port_label.lower()
        if "wi-fi" in low_port or "airport" in low_port or (not port_label and iface == "en0"):
            kind: Literal["wifi", "ethernet", "virtual", "unknown"] = "wifi"
        elif "bridge" in low_port or iface.startswith("bridge"):
            kind = "virtual"
        elif "ethernet" in low_port or "thunderbolt" in low_port or iface.startswith("en"):
            kind = "ethernet"
        else:
            kind = "unknown"

        adapters.append(
            NetworkAdapter(
                interface=iface,
                kind=kind,
                driver=port_label or "macOS IOKit",
                operstate=state or "down",
                mac_address=mac,
            )
        )

    facts: list[FactRecord] = []
    for ad in adapters:
        facts.append(
            FactRecord(
                fact_id=f"net.{ad.interface}.kind",
                category="network",
                label=f"Network interface {ad.interface} ({ad.kind})",
                value=f"{ad.kind} (port={ad.driver or 'unknown'}, state={ad.operstate or 'unknown'})",
                confidence=Confidence.VERIFIED,
                source=sources[0] if sources else "ifconfig",
                volatility=VolatilityClass.HOTPLUG_5S,
            )
        )
        if ad.mac_address:
            facts.append(
                FactRecord(
                    fact_id=f"net.{ad.interface}.mac_address",
                    category="network",
                    label=f"Interface {ad.interface} MAC address",
                    value=ad.mac_address,
                    confidence=Confidence.VERIFIED,
                    source="ifconfig/networksetup",
                    sensitive=True,
                )
            )

    payload = {"adapters": [a.model_dump() for a in adapters]}
    return EvidenceBundle(
        subsystem="network",
        facts=facts,
        structured_data=payload,
        probe_sources_used=sources,
        snapshot_hash=stable_bundle_hash(payload),
    )
