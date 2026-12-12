"""Typed hardware and epistemic evidence models."""

from hwqa.types.facts import (
    Confidence,
    ElevationNeed,
    EvidenceBundle,
    FactRecord,
    VolatilityClass,
)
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

__all__ = [
    "BatteryInfo",
    "BlockDeviceNode",
    "BlockLineageGraph",
    "Confidence",
    "CpuTopology",
    "ElevationNeed",
    "EvidenceBundle",
    "FactRecord",
    "GpuDevice",
    "MemorySlot",
    "MemoryTopology",
    "NetworkAdapter",
    "PciDevice",
    "PlatformInfo",
    "SystemCapabilities",
    "ThermalReading",
    "VolatilityClass",
]
