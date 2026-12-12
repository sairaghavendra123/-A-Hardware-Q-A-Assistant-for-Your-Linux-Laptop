"""Hardware quirk analyzers, memory upgrade math, media classification, and unobservability rules."""

from __future__ import annotations

from hwqa.types.hardware import MemoryTopology

UNOBSERVABLE_HARDWARE_CONSTRAINTS: tuple[dict[str, str], ...] = (
    {
        "topic": "m2_physical_clearance",
        "description": "Physical M.2 slot length (2230 vs 2280) and single-sided vs double-sided NAND clearance cannot be verified from Linux sysfs/SMBIOS.",
    },
    {
        "topic": "unpopulated_pcb_pads",
        "description": "Whether an OEM motherboard physically soldered a secondary M.2 connector or left empty PCB pads on a SKU cannot be inferred purely from chipset PCIe lanes.",
    },
    {
        "topic": "bios_xmp_expo_lock",
        "description": "Whether OEM firmware locks memory speeds to JEDEC defaults or exposes XMP/EXPO overclocking profiles is not reliably exposed in standard Linux sysfs.",
    },
    {
        "topic": "usb_c_charger_wattage_unnegotiated",
        "description": "If a USB-C PD controller does not expose power_supply/ucsi attributes, maximum charger wattage beyond negotiated PDO cannot be measured in software.",
    },
)


def classify_media_kind(
    *,
    name: str,
    transport: str | None,
    rotational: bool | None,
    model: str | None = None,
    is_virtual_guest: bool = False,
    node_type: str = "disk",
) -> str:
    """Disambiguate NVMe, SATA SSD, HDD, eMMC, USB flash, virtual, and logical block nodes."""
    if node_type in {"crypt", "lvm", "dm", "raid", "part"}:
        return "logical"
    tran = (transport or "").strip().lower()
    nm = name.lower()
    mdl = (model or "").lower()

    if tran == "nvme" or nm.startswith("nvme"):
        return "nvme"
    if nm.startswith(("vd", "xvd")) or any(v in mdl for v in ("qemu", "vmware", "vbox", "virtual disk")):
        return "virtual"
    if is_virtual_guest and tran in {"", "virtio"} and not nm.startswith("nvme"):
        return "virtual"
    if nm.startswith("mmcblk") or tran == "mmc":
        return "emmc"
    if tran == "usb":
        return "usb_flash"
    if rotational is True:
        return "hdd"
    if rotational is False and tran in {"sata", "ata", "sas"}:
        return "sata_ssd"
    if rotational is False:
        return "sata_ssd"
    return "unknown"


def analyze_memory_quirks(topo: MemoryTopology, *, is_virtualized: bool) -> MemoryTopology:
    """Analyze installed vs usable RAM, UMA carve-outs, soldered traps, and Flex Mode."""
    caveats = list(topo.caveats)

    if is_virtualized:
        topo.upgradability = "virtualized_guest"
        caveats.append(
            "Running inside a virtualized guest/container; reported memory reflects guest allocation, not physical motherboard DIMM limits."
        )
        topo.caveats = caveats
        return topo

    if topo.physical_installed_bytes and topo.os_usable_bytes:
        diff = topo.physical_installed_bytes - topo.os_usable_bytes
        # Over 128 MiB difference typically indicates iGPU UMA or firmware/ACPI carve-out.
        if diff > 128 * 1024 * 1024:
            topo.reserved_hardware_bytes = diff
            diff_gib = diff / (1024**3)
            caveats.append(
                f"Hardware/iGPU UMA reserves {diff_gib:.2f} GiB between physical DIMMs and OS-usable MemTotal."
            )

    if not topo.slots and topo.total_slots is None:
        topo.upgradability = "unknown_needs_privilege"
        topo.caveats = caveats
        return topo

    populated_slots = [s for s in topo.slots if s.populated]
    empty_slots = [s for s in topo.slots if not s.populated]
    soldered_slots = [s for s in populated_slots if s.soldered_indicator]
    modular_slots = [s for s in populated_slots if not s.soldered_indicator]

    if topo.total_slots is None and topo.slots:
        topo.total_slots = len(topo.slots)
    if topo.used_slots is None:
        topo.used_slots = len(populated_slots)
    if topo.free_slots is None and topo.total_slots is not None:
        topo.free_slots = max(0, topo.total_slots - topo.used_slots)

    if topo.board_max_capacity_bytes and topo.total_slots and topo.total_slots > 0:
        topo.per_slot_max_bytes = topo.board_max_capacity_bytes // topo.total_slots

    # Detect soldered-only vs hybrid (soldered + SO-DIMM) vs fully modular SO-DIMM.
    if soldered_slots and not empty_slots and not modular_slots:
        topo.upgradability = "soldered_not_upgradable"
        topo.recommended_max_addition_bytes = 0
        caveats.append(
            "Memory modules report soldered form factor (e.g., Row of chips / LPDDR); SMBIOS Max Capacity often reflects SoC theoretical limit rather than user-upgradable RAM."
        )
    elif soldered_slots and empty_slots:
        topo.upgradability = "hybrid_soldered_plus_slot"
        soldered_bytes = sum(s.size_bytes or 0 for s in soldered_slots)
        if topo.per_slot_max_bytes and topo.board_max_capacity_bytes and topo.physical_installed_bytes:
            headroom = max(0, topo.board_max_capacity_bytes - topo.physical_installed_bytes)
            topo.recommended_max_addition_bytes = min(topo.per_slot_max_bytes, headroom)
            if soldered_bytes and topo.recommended_max_addition_bytes > soldered_bytes:
                matched_gb = int(round(soldered_bytes / (1024**3)))
                topo.flex_mode_warning = (
                    f"Hybrid layout ({matched_gb} GiB soldered + 1 free slot): adding > {matched_gb} GiB "
                    "triggers asymmetric Flex Mode, reducing memory/iGPU bandwidth past the matched region."
                )
        caveats.append("Hybrid layout detected: soldered base RAM paired with empty expansion slot.")
    elif topo.free_slots is not None and topo.free_slots > 0:
        topo.upgradability = "upgradable"
        if topo.per_slot_max_bytes and topo.board_max_capacity_bytes and topo.physical_installed_bytes is not None:
            headroom = max(0, topo.board_max_capacity_bytes - topo.physical_installed_bytes)
            topo.recommended_max_addition_bytes = min(topo.per_slot_max_bytes, headroom)
            if len(populated_slots) == 1 and populated_slots[0].size_bytes:
                existing_gb = int(round(populated_slots[0].size_bytes / (1024**3)))
                if topo.recommended_max_addition_bytes > populated_slots[0].size_bytes:
                    topo.flex_mode_warning = (
                        f"Adding a stick larger than {existing_gb} GiB runs excess capacity in single-channel Flex Mode; "
                        f"matching {existing_gb} GiB maximizes dual-channel bandwidth."
                    )
    elif topo.free_slots == 0:
        topo.upgradability = "full_slots_replace_only"
        topo.recommended_max_addition_bytes = 0
        caveats.append("All reported slots are occupied; upgrading requires replacing existing stick(s).")

    topo.caveats = caveats
    return topo
