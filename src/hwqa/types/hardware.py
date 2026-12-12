"""Typed normalized hardware domain models."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field


class MemorySlot(BaseModel):
    """Physical or reported SMBIOS memory slot/module entry."""

    locator: str
    bank_locator: str | None = None
    populated: bool
    size_bytes: int | None = None
    form_factor: str | None = None
    memory_type: str | None = None
    configured_speed_mts: int | None = None
    max_speed_mts: int | None = None
    manufacturer: str | None = None
    part_number: str | None = None
    serial_number: str | None = None
    soldered_indicator: bool = False


class MemoryTopology(BaseModel):
    """Normalized RAM and upgradeability model reconciling SMBIOS and kernel view."""

    os_usable_bytes: int | None = None
    os_available_bytes: int | None = None
    os_active_bytes: int | None = None
    os_wired_bytes: int | None = None
    os_compressed_bytes: int | None = None
    swap_total_bytes: int | None = None
    swap_used_bytes: int | None = None
    physical_installed_bytes: int | None = None
    reserved_hardware_bytes: int | None = None
    board_max_capacity_bytes: int | None = None
    total_slots: int | None = None
    used_slots: int | None = None
    free_slots: int | None = None
    per_slot_max_bytes: int | None = None
    recommended_max_addition_bytes: int | None = None
    slots: list[MemorySlot] = Field(default_factory=list)
    upgradability: Literal[
        "upgradable",
        "hybrid_soldered_plus_slot",
        "soldered_not_upgradable",
        "full_slots_replace_only",
        "unknown_needs_privilege",
        "virtualized_guest",
    ] = "unknown_needs_privilege"
    flex_mode_warning: str | None = None
    caveats: list[str] = Field(default_factory=list)


class CpuTopology(BaseModel):
    """Normalized CPU, cache, heterogeneous core, and cgroup quota model."""

    vendor: str | None = None
    model_name: str | None = None
    architecture: str | None = None
    physical_cores: int | None = None
    logical_threads: int | None = None
    sockets: int | None = None
    p_cores: int | None = None
    e_cores: int | None = None
    lp_e_cores: int | None = None
    offline_cpus: str | None = None
    base_mhz: float | None = None
    max_mhz: float | None = None
    current_mhz_avg: float | None = None
    l1d_bytes: int | None = None
    l1i_bytes: int | None = None
    l2_bytes: int | None = None
    l3_bytes: int | None = None
    flags: list[str] = Field(default_factory=list)
    cgroup_cpu_quota_cores: float | None = None
    load_avg_1m: float | None = None
    load_avg_5m: float | None = None
    load_avg_15m: float | None = None
    vulnerabilities: dict[str, str] = Field(default_factory=dict)


class BlockDeviceNode(BaseModel):
    """Single node in the Linux block-device lineage DAG."""

    name: str
    kname: str | None = None
    node_type: str
    size_bytes: int | None = None
    transport: str | None = None
    media_kind: Literal["nvme", "sata_ssd", "hdd", "emmc", "usb_flash", "virtual", "logical", "unknown"] = "unknown"
    rotational: bool | None = None
    model: str | None = None
    serial: str | None = None
    fstype: str | None = None
    mountpoint: str | None = None
    pcie_current_link: str | None = None
    pcie_max_link: str | None = None
    parents: list[str] = Field(default_factory=list)
    children: list[str] = Field(default_factory=list)
    smart_health: str | None = None
    nvme_wear_pct: int | None = None


class BlockLineageGraph(BaseModel):
    """Storage topology including mountpoint -> dm-crypt/LVM -> physical NVMe lineage."""

    devices: list[BlockDeviceNode] = Field(default_factory=list)
    root_mount_lineage: list[str] = Field(default_factory=list)
    root_is_encrypted: bool | None = None
    root_physical_media: str | None = None


class GpuDevice(BaseModel):
    """Normalized GPU and PCIe power/link topology."""

    bdf: str
    vendor_id: str | None = None
    device_id: str | None = None
    vendor_name: str | None = None
    model_name: str | None = None
    role: Literal["integrated", "discrete", "virtual", "unknown"] = "unknown"
    driver: str | None = None
    vram_total_bytes: int | None = None
    vram_used_bytes: int | None = None
    gtt_shared_bytes: int | None = None
    pcie_current_link: str | None = None
    pcie_max_link: str | None = None
    runtime_pm_status: str | None = None


class PciDevice(BaseModel):
    """Normalized PCIe device record."""

    bdf: str
    device_class: str
    vendor_name: str | None = None
    device_name: str | None = None
    driver: str | None = None
    pcie_current_link: str | None = None
    pcie_max_link: str | None = None


class PlatformInfo(BaseModel):
    """Board, firmware, chassis, virtualization, and lockdown state."""

    board_vendor: str | None = None
    board_name: str | None = None
    product_name: str | None = None
    bios_version: str | None = None
    bios_date: str | None = None
    boot_mode: Literal["uefi", "legacy_bios", "device_tree", "unknown"] = "unknown"
    chassis_type: str | None = None
    virtualization: str | None = None
    is_virtualized: bool = False
    tpm_present: bool = False
    tpm_version: str | None = None
    kernel_lockdown: str | None = None
    device_tree_model: str | None = None


class BatteryInfo(BaseModel):
    """Battery capacity, wear, and cycle telemetry."""

    name: str
    status: str | None = None
    design_capacity_uwh: int | None = None
    full_charge_capacity_uwh: int | None = None
    health_pct: float | None = None
    charge_pct: float | None = None
    cycle_count: int | None = None
    power_now_uw: int | None = None
    time_remaining_min: int | None = None


class ThermalReading(BaseModel):
    """Hardware sensor or thermal zone reading."""

    sensor: str
    label: str
    temp_celsius: float


class NetworkAdapter(BaseModel):
    """Physical/virtual NIC summary."""

    interface: str
    kind: Literal["wifi", "ethernet", "virtual", "unknown"] = "unknown"
    driver: str | None = None
    operstate: str | None = None
    link_speed_mbps: int | None = None
    mac_address: str | None = None
    pci_bdf: str | None = None
    wifi_standards: list[str] = Field(default_factory=list)


class SystemCapabilities(BaseModel):
    """Environment capability discovery summary."""

    os_name: str | None = None
    kernel_release: str | None = None
    architecture: str | None = None
    virtualization: str | None = None
    is_container: bool = False
    lockdown_mode: str | None = None
    available_binaries: dict[str, bool] = Field(default_factory=dict)
    priv_helper_available: bool = False
    priv_elevation_method: str | None = None
    is_live_linux: bool = False
