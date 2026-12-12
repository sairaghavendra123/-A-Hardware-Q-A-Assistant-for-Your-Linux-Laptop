"""Platform & firmware probe: DMI sysfs, UEFI/TPM, ARM64 Device Tree, and lockdown."""

from __future__ import annotations

from hwqa.probes.capabilities import collect_capabilities
from hwqa.probes.common import parse_key_value_lines, stable_bundle_hash
from hwqa.security.broker import CapabilityBroker
from hwqa.security.elevation import ElevationManager
from hwqa.types.facts import Confidence, EvidenceBundle, FactRecord
from hwqa.types.hardware import PlatformInfo


def collect_platform_and_firmware(
    broker: CapabilityBroker,
    elevation: ElevationManager | None = None,
) -> EvidenceBundle:
    """Collect motherboard, BIOS/UEFI, TPM, chassis, Device Tree, and virtualization state."""
    if getattr(broker.backend, "is_live_macos", False):
        from hwqa.probes.macos import collect_macos_platform

        return collect_macos_platform(broker, elevation)

    caps = collect_capabilities(broker, elevation).structured_data
    virt = caps.get("virtualization")
    is_virt = bool(virt and virt != "none")
    lockdown = caps.get("lockdown_mode")

    sources: list[str] = []

    def _dmi(name: str) -> str | None:
        val = (broker.read_text(f"/sys/class/dmi/id/{name}") or "").strip()
        if val:
            if "/sys/class/dmi/id" not in sources:
                sources.append("/sys/class/dmi/id")
            return val
        return None

    board_vendor = _dmi("board_vendor") or _dmi("sys_vendor")
    board_name = _dmi("board_name")
    product_name = _dmi("product_name")
    bios_version = _dmi("bios_version")
    bios_date = _dmi("bios_date")
    chassis_type = _dmi("chassis_type")

    dt_model = (broker.read_text("/proc/device-tree/model") or "").rstrip("\x00").strip() or None
    if dt_model:
        sources.append("/proc/device-tree/model")

    # Optional Tier-1 fallback when /sys/class/dmi/id is empty on restricted systems.
    if not board_name and not dt_model and elevation is not None:
        res = elevation.run_privileged_probe(
            "priv_dmi_system",
            capability="smbios_system",
            reason="Inspect SMBIOS Type 0/1/2/3 tables for motherboard and BIOS details.",
        )
        if res and res.returncode == 0 and res.stdout.strip():
            sources.append("dmidecode:type0-3")
            kv = parse_key_value_lines(res.stdout)
            board_vendor = board_vendor or kv.get("Manufacturer")
            board_name = board_name or kv.get("Product Name")
            bios_version = bios_version or kv.get("Version")

    if broker.exists("/sys/firmware/efi"):
        boot_mode = "uefi"
        sources.append("/sys/firmware/efi")
    elif dt_model:
        boot_mode = "device_tree"
    elif board_vendor or bios_version:
        boot_mode = "legacy_bios"
    else:
        boot_mode = "unknown"

    tpm_entries = [e for e in broker.list_dir("/sys/class/tpm") if e.startswith("tpm")]
    tpm_present = bool(tpm_entries)
    tpm_version: str | None = None
    if tpm_entries:
        sources.append("/sys/class/tpm")
        major = (broker.read_text(f"/sys/class/tpm/{tpm_entries[0]}/tpm_version_major") or "").strip()
        if major:
            tpm_version = "2.0" if major == "2" else major

    info = PlatformInfo(
        board_vendor=board_vendor,
        board_name=board_name,
        product_name=product_name,
        bios_version=bios_version,
        bios_date=bios_date,
        boot_mode=boot_mode,  # type: ignore[arg-type]
        chassis_type=chassis_type,
        virtualization=virt,
        is_virtualized=is_virt,
        tpm_present=tpm_present,
        tpm_version=tpm_version,
        kernel_lockdown=lockdown,
        device_tree_model=dt_model,
    )

    facts: list[FactRecord] = []
    display_model = product_name or board_name or dt_model
    if display_model:
        facts.append(
            FactRecord(
                fact_id="platform.model",
                category="platform",
                label="System / board model",
                value=f"{board_vendor or ''} {display_model}".strip(),
                confidence=Confidence.VERIFIED,
                source=sources[0] if sources else "dmi",
                observed_strings=[display_model],
            )
        )
    if bios_version:
        facts.append(
            FactRecord(
                fact_id="platform.bios_version",
                category="platform",
                label="BIOS/UEFI version",
                value=bios_version,
                confidence=Confidence.VERIFIED,
                source="/sys/class/dmi/id/bios_version",
            )
        )
    facts.append(
        FactRecord(
            fact_id="platform.boot_mode",
            category="platform",
            label="Firmware boot mode",
            value=boot_mode,
            confidence=Confidence.VERIFIED if boot_mode != "unknown" else Confidence.UNAVAILABLE,
            source=sources[0] if sources else "sysfs",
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
