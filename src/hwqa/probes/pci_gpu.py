"""PCI & GPU probe: lspci + /sys/bus/pci + /sys/class/drm with D3cold wake protection."""

from __future__ import annotations

import posixpath
import re
from typing import Literal

from hwqa.probes.common import format_gib_and_gb, format_pcie_link, parse_key_value_lines, stable_bundle_hash
from hwqa.security.broker import CapabilityBroker
from hwqa.types.facts import Confidence, EvidenceBundle, FactRecord, VolatilityClass
from hwqa.types.hardware import GpuDevice, PciDevice

_CLASS_PREFIX_FILTER: dict[str, tuple[str, ...]] = {
    "gpu": ("0x03", "VGA", "3D", "Display"),
    "network": ("0x02", "Network", "Ethernet"),
    "storage": ("0x01", "Non-Volatile memory", "SATA", "RAID", "Mass storage"),
    "usb": ("0x0c03", "USB controller"),
}

_KNOWN_PCI_VENDORS: dict[str, str] = {
    "0x8086": "Intel Corporation",
    "0x1002": "AMD / ATI",
    "0x1022": "AMD",
    "0x10de": "NVIDIA Corporation",
    "0x144d": "Samsung Electronics",
    "0x15b7": "SanDisk / WD",
    "0x1cc1": "ADATA",
    "0x1af4": "Red Hat / Virtio",
}


def _parse_lspci_vmm(stdout: str) -> list[dict[str, str]]:
    records: list[dict[str, str]] = []
    for block in stdout.strip().split("\n\n"):
        kv = parse_key_value_lines(block)
        if kv:
            records.append(kv)
    return records


def _extract_pci_ids(raw: str | None) -> tuple[str | None, str | None]:
    if not raw:
        return None, None
    m = re.search(r"\[([0-9a-fA-F]{4})\]\s*$", raw.strip())
    if m:
        name = raw[: m.start()].strip()
        return name, f"0x{m.group(1).lower()}"
    return raw.strip(), None


def _matches_class_filter(class_str: str, device_class: str) -> bool:
    if device_class == "all":
        return True
    tokens = _CLASS_PREFIX_FILTER.get(device_class, ())
    low = class_str.lower()
    return any(tok.lower() in low for tok in tokens)


def collect_pci_and_gpu(
    broker: CapabilityBroker,
    *,
    device_class: Literal["all", "gpu", "network", "storage", "usb"] = "all",
    wake_sleeping_dgpu: bool = False,
) -> EvidenceBundle:
    """Collect PCIe devices and GPUs, pairing current/max link speeds and preserving D3cold."""
    if getattr(broker.backend, "is_live_macos", False):
        from hwqa.probes.macos import collect_macos_pci_gpu

        return collect_macos_pci_gpu(
            broker, device_class=device_class, wake_sleeping_dgpu=wake_sleeping_dgpu
        )

    sources: list[str] = []
    warnings: list[str] = []
    pci_devices: list[PciDevice] = []
    gpus: list[GpuDevice] = []

    lspci_vmm = broker.run_probe("lspci_vmm")
    vmm_by_bdf: dict[str, dict[str, str]] = {}
    if lspci_vmm.returncode == 0 and lspci_vmm.stdout.strip():
        sources.append("lspci -vmm -nn")
        for rec in _parse_lspci_vmm(lspci_vmm.stdout):
            slot = rec.get("Slot")
            if slot:
                bdf = slot if slot.count(":") == 2 else f"0000:{slot}"
                vmm_by_bdf[bdf] = rec

    sys_pci_bdfs = broker.list_dir("/sys/bus/pci/devices")
    if sys_pci_bdfs:
        sources.append("/sys/bus/pci/devices")

    all_bdfs = sorted(set(vmm_by_bdf.keys()) | set(sys_pci_bdfs))

    # Map PCI BDF -> DRM card directories (/sys/class/drm/card*).
    drm_by_bdf: dict[str, str] = {}
    for entry in broker.list_dir("/sys/class/drm"):
        if re.fullmatch(r"card\d+", entry):
            target = broker.symlink_target(f"/sys/class/drm/{entry}/device")
            if target:
                drm_by_bdf[posixpath.basename(target)] = f"/sys/class/drm/{entry}/device"
            elif broker.exists(f"/sys/class/drm/{entry}/device/vendor"):
                # Snapshot profiles without explicit symlinks may encode uevent PCI_SLOT_NAME.
                uevent = broker.read_text(f"/sys/class/drm/{entry}/device/uevent") or ""
                for line in uevent.splitlines():
                    if line.startswith("PCI_SLOT_NAME="):
                        drm_by_bdf[line.split("=", 1)[1].strip()] = f"/sys/class/drm/{entry}/device"

    sleeping_nvidia_bdfs: list[str] = []

    for bdf in all_bdfs:
        vmm = vmm_by_bdf.get(bdf, {})
        sys_dev = f"/sys/bus/pci/devices/{bdf}"
        pci_class_hex = (broker.read_text(f"{sys_dev}/class") or "").strip()
        cls_name, _ = _extract_pci_ids(vmm.get("Class"))
        class_str = cls_name or pci_class_hex or "Unknown"

        if not _matches_class_filter(class_str, device_class) and not _matches_class_filter(pci_class_hex, device_class):
            continue

        vend_hex = (broker.read_text(f"{sys_dev}/vendor") or "").strip().lower() or None
        dev_hex = (broker.read_text(f"{sys_dev}/device") or "").strip().lower() or None
        vend_name, vmm_vid = _extract_pci_ids(vmm.get("Vendor"))
        dev_name, vmm_did = _extract_pci_ids(vmm.get("Device"))
        vend_hex = vend_hex or vmm_vid
        dev_hex = dev_hex or vmm_did
        vend_name = vend_name or (_KNOWN_PCI_VENDORS.get(vend_hex or "") if vend_hex else None)

        drv_target = broker.symlink_target(f"{sys_dev}/driver")
        driver = posixpath.basename(drv_target) if drv_target else vmm.get("Driver")

        cur_link = format_pcie_link(
            broker.read_text(f"{sys_dev}/current_link_speed"),
            broker.read_text(f"{sys_dev}/current_link_width"),
        )
        max_link = format_pcie_link(
            broker.read_text(f"{sys_dev}/max_link_speed"),
            broker.read_text(f"{sys_dev}/max_link_width"),
        )

        pci_devices.append(
            PciDevice(
                bdf=bdf,
                device_class=class_str,
                vendor_name=vend_name,
                device_name=dev_name,
                driver=driver,
                pcie_current_link=cur_link,
                pcie_max_link=max_link,
            )
        )

        is_gpu = pci_class_hex.startswith("0x03") or _matches_class_filter(class_str, "gpu")
        if is_gpu:
            pm_status = (broker.read_text(f"{sys_dev}/power/runtime_status") or "").strip().lower() or None
            drm_path = drm_by_bdf.get(bdf)
            vram_total: int | None = None
            vram_used: int | None = None
            gtt_total: int | None = None
            if drm_path:
                for p_cand in (f"{drm_path}/mem_info_vram_total", f"{sys_dev}/mem_info_vram_total"):
                    raw = (broker.read_text(p_cand) or "").strip()
                    if raw.isdigit():
                        vram_total = int(raw)
                        break
                for p_cand in (f"{drm_path}/mem_info_vram_used", f"{sys_dev}/mem_info_vram_used"):
                    raw = (broker.read_text(p_cand) or "").strip()
                    if raw.isdigit():
                        vram_used = int(raw)
                        break
                for p_cand in (f"{drm_path}/mem_info_gtt_total", f"{sys_dev}/mem_info_gtt_total"):
                    raw = (broker.read_text(p_cand) or "").strip()
                    if raw.isdigit():
                        gtt_total = int(raw)
                        break

            role: Literal["integrated", "discrete", "virtual", "unknown"] = "unknown"
            mdl_low = f"{vend_name or ''} {dev_name or ''}".lower()
            if any(v in mdl_low for v in ("virtio", "qxl", "bochs", "vmware", "hyper-v")):
                role = "virtual"
            elif vend_hex == "0x10de" or "radeon rx" in mdl_low or "arc" in mdl_low:
                role = "discrete"
            elif vend_hex in {"0x8086", "0x1002", "0x1022"}:
                role = "integrated" if bdf.startswith("0000:00:") else "discrete"

            if vend_hex == "0x10de" and pm_status == "suspended" and not wake_sleeping_dgpu:
                sleeping_nvidia_bdfs.append(bdf)

            gpus.append(
                GpuDevice(
                    bdf=bdf,
                    vendor_id=vend_hex,
                    device_id=dev_hex,
                    vendor_name=vend_name,
                    model_name=dev_name,
                    role=role,
                    driver=driver,
                    vram_total_bytes=vram_total,
                    vram_used_bytes=vram_used,
                    gtt_shared_bytes=gtt_total,
                    pcie_current_link=cur_link,
                    pcie_max_link=max_link,
                    runtime_pm_status=pm_status,
                )
            )

    # Query nvidia-smi ONLY if an NVIDIA GPU is present and not sleeping in D3cold (unless explicitly woken).
    nvidia_gpus = [g for g in gpus if g.vendor_id == "0x10de"]
    if nvidia_gpus:
        if len(sleeping_nvidia_bdfs) == len(nvidia_gpus) and not wake_sleeping_dgpu:
            warnings.append(
                "Discrete NVIDIA GPU is currently in runtime D3cold (suspended); skipped nvidia-smi to avoid waking dGPU and draining battery."
            )
        else:
            nsmi = broker.run_probe("nvidia_smi")
            if nsmi.returncode == 0 and nsmi.stdout.strip():
                sources.append("nvidia-smi")
                for line in nsmi.stdout.splitlines():
                    parts = [p.strip() for p in line.split(",")]
                    if len(parts) >= 4:
                        bus_id = parts[0].lower()
                        # Normalize 00000000:01:00.0 -> 0000:01:00.0
                        if bus_id.startswith("00000000:"):
                            bus_id = bus_id[4:]
                        for g in gpus:
                            if g.bdf.lower() == bus_id or bus_id.endswith(g.bdf.lower()):
                                g.model_name = parts[1] or g.model_name
                                if parts[2].isdigit():
                                    g.vram_total_bytes = int(parts[2]) * 1024 * 1024
                                if parts[3].isdigit():
                                    g.vram_used_bytes = int(parts[3]) * 1024 * 1024

    facts: list[FactRecord] = []
    for idx, gpu in enumerate(gpus):
        label_name = f"{gpu.vendor_name or ''} {gpu.model_name or gpu.bdf}".strip()
        facts.append(
            FactRecord(
                fact_id=f"gpu.{idx}.model",
                category="gpu",
                label=f"GPU {idx} ({gpu.role})",
                value=label_name,
                confidence=Confidence.VERIFIED,
                source=sources[0] if sources else "/sys/bus/pci/devices",
                observed_strings=[label_name],
                caveats=[f"Runtime PM: {gpu.runtime_pm_status}"] if gpu.runtime_pm_status else [],
            )
        )
        if gpu.vram_total_bytes is not None:
            facts.append(
                FactRecord(
                    fact_id=f"gpu.{idx}.vram_total_bytes",
                    category="gpu",
                    label=f"GPU {idx} dedicated VRAM",
                    value=gpu.vram_total_bytes,
                    unit="bytes",
                    confidence=Confidence.VERIFIED,
                    source="drm/nvidia-smi",
                    caveats=[f"VRAM: {format_gib_and_gb(gpu.vram_total_bytes)}"],
                )
            )
        if gpu.gtt_shared_bytes is not None:
            facts.append(
                FactRecord(
                    fact_id=f"gpu.{idx}.gtt_shared_bytes",
                    category="gpu",
                    label=f"GPU {idx} shared GTT/UMA memory",
                    value=gpu.gtt_shared_bytes,
                    unit="bytes",
                    confidence=Confidence.VERIFIED,
                    source="/sys/class/drm",
                )
            )

    payload = {
        "gpus": [g.model_dump() for g in gpus],
        "pci_devices": [d.model_dump() for d in pci_devices],
    }
    return EvidenceBundle(
        subsystem="pci_gpu",
        facts=facts,
        structured_data=payload,
        warnings=warnings,
        probe_sources_used=sources,
        snapshot_hash=stable_bundle_hash(payload),
    )
