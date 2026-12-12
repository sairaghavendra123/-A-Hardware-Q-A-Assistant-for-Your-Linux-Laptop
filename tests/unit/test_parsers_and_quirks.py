"""Unit tests for parsers, SMBIOS binary decoding, lineage DAG, and hardware quirks."""

from __future__ import annotations

import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from hwqa.backend.snapshot import SnapshotReplayBackend
from hwqa.config import ElevationPolicy
from hwqa.probes.common import parse_size_to_bytes
from hwqa.probes.cpu import collect_cpu_and_cache
from hwqa.probes.memory import (
    collect_memory_topology,
    parse_dmidecode_memory_text,
    parse_smbios_binary_tables,
)
from hwqa.probes.pci_gpu import collect_pci_and_gpu
from hwqa.probes.power_thermal import collect_power_and_thermals
from hwqa.probes.storage import collect_storage_devices
from hwqa.security.broker import CapabilityBroker
from hwqa.security.elevation import ElevationManager

PROFILES = ROOT / "tests" / "fixtures" / "profiles"


def _build_synthetic_smbios_dmi() -> bytes:
    """Construct raw SMBIOS Type 16 (2 devices, 64 GiB max) + Type 17 (16 GiB SODIMM + empty)."""
    # Type 16: length=0x17, handle=0x0010, max_cap_kb=64*1024*1024 (0x04000000), num_devs=2
    t16 = bytearray(0x17)
    t16[0] = 16
    t16[1] = 0x17
    struct.pack_into("<H", t16, 2, 0x0010)
    struct.pack_into("<I", t16, 7, 64 * 1024 * 1024)
    struct.pack_into("<H", t16, 13, 2)
    t16_blob = bytes(t16) + b"\x00\x00"

    # Type 17 populated: 16384 MB (16 GiB), form=0x0D (SODIMM), type=0x22 (DDR5), locator str 1, mfg str 2
    t17_a = bytearray(0x22)
    t17_a[0] = 17
    t17_a[1] = 0x22
    struct.pack_into("<H", t17_a, 2, 0x0011)
    struct.pack_into("<H", t17_a, 0x0C, 16384)
    t17_a[0x0E] = 0x0D  # SODIMM
    t17_a[0x10] = 1  # Locator string index
    t17_a[0x12] = 0x22  # DDR5
    struct.pack_into("<H", t17_a, 0x15, 4800)
    t17_a[0x17] = 2  # Manufacturer string index
    struct.pack_into("<H", t17_a, 0x20, 4800)
    t17_a_blob = bytes(t17_a) + b"DIMM_A0\x00Micron\x00\x00"

    # Type 17 empty: size=0, form=0x0D, locator str 1
    t17_b = bytearray(0x22)
    t17_b[0] = 17
    t17_b[1] = 0x22
    struct.pack_into("<H", t17_b, 2, 0x0012)
    struct.pack_into("<H", t17_b, 0x0C, 0)
    t17_b[0x0E] = 0x0D
    t17_b[0x10] = 1
    t17_b_blob = bytes(t17_b) + b"DIMM_B0\x00\x00"

    # Type 127 End-of-table
    t127 = b"\x7f\x04\xff\xff\x00\x00"
    return t16_blob + t17_a_blob + t17_b_blob + t127


class TestParsersAndQuirks(unittest.TestCase):
    def test_size_conversions(self) -> None:
        self.assertEqual(parse_size_to_bytes("16 GiB"), 16 * 1024**3)
        self.assertEqual(parse_size_to_bytes("16 GB"), 16 * 1000**3)
        self.assertEqual(parse_size_to_bytes("1024 kB", meminfo_kb_means_kib=True), 1024 * 1024)
        self.assertIsNone(parse_size_to_bytes("No Module Installed"))

    def test_smbios_binary_decoder_matches_text_semantics(self) -> None:
        max_b, n_dev, slots = parse_smbios_binary_tables(_build_synthetic_smbios_dmi())
        self.assertEqual(max_b, 64 * 1024**3)
        self.assertEqual(n_dev, 2)
        self.assertEqual(len(slots), 2)
        self.assertTrue(slots[0].populated)
        self.assertEqual(slots[0].size_bytes, 16 * 1024**3)
        self.assertEqual(slots[0].form_factor, "SODIMM")
        self.assertEqual(slots[0].memory_type, "DDR5")
        self.assertFalse(slots[0].soldered_indicator)
        self.assertFalse(slots[1].populated)

    def test_thinkpad_ram_uma_and_luks_nvme_lineage(self) -> None:
        backend = SnapshotReplayBackend(PROFILES / "thinkpad_dual_sodimm")
        broker = CapabilityBroker(backend)
        elev = ElevationManager(broker, policy=ElevationPolicy.AUTO)

        mem = collect_memory_topology(broker, elev)
        md = mem.structured_data
        self.assertEqual(md["total_slots"], 2)
        self.assertEqual(md["used_slots"], 1)
        self.assertEqual(md["free_slots"], 1)
        self.assertEqual(md["recommended_max_addition_bytes"], 32 * 1024**3)
        self.assertEqual(md["upgradability"], "upgradable")
        self.assertGreater(md["reserved_hardware_bytes"], 128 * 1024**2)
        self.assertIn("inspect_pci_and_gpu", mem.related_gaps)

        stor = collect_storage_devices(broker, elev)
        sd = stor.structured_data
        self.assertEqual(sd["root_mount_lineage"], ["vg0-root", "luks-root", "nvme0n1p2", "nvme0n1"])
        self.assertTrue(sd["root_is_encrypted"])
        self.assertEqual(sd["root_physical_media"], "nvme")
        nvme_disk = next(d for d in sd["devices"] if d["name"] == "nvme0n1")
        self.assertEqual(nvme_disk["pcie_max_link"], "16.0 GT/s PCIe x4")

    def test_soldered_lpddr5_blocks_false_upgrade(self) -> None:
        backend = SnapshotReplayBackend(PROFILES / "ultrabook_soldered_lpddr5")
        broker = CapabilityBroker(backend)
        elev = ElevationManager(broker, policy=ElevationPolicy.AUTO)
        mem = collect_memory_topology(broker, elev).structured_data
        self.assertEqual(mem["upgradability"], "soldered_not_upgradable")
        self.assertEqual(mem["recommended_max_addition_bytes"], 0)

    def test_optimus_hybrid_flex_mode_and_d3cold(self) -> None:
        backend = SnapshotReplayBackend(PROFILES / "optimus_dual_gpu")
        broker = CapabilityBroker(backend)
        elev = ElevationManager(broker, policy=ElevationPolicy.AUTO)

        mem = collect_memory_topology(broker, elev).structured_data
        self.assertEqual(mem["upgradability"], "hybrid_soldered_plus_slot")
        self.assertIn("Flex Mode", mem["flex_mode_warning"])

        gpu_bundle = collect_pci_and_gpu(broker, device_class="gpu", wake_sleeping_dgpu=False)
        self.assertTrue(any("D3cold" in w for w in gpu_bundle.warnings))
        self.assertNotIn("nvidia-smi", gpu_bundle.probe_sources_used)

    def test_arm64_devicetree_and_alpine_sysfs_fallbacks(self) -> None:
        arm_backend = SnapshotReplayBackend(PROFILES / "arm64_devicetree")
        arm_broker = CapabilityBroker(arm_backend)
        arm_elev = ElevationManager(arm_broker, policy=ElevationPolicy.NEVER)
        arm_mem = collect_memory_topology(arm_broker, arm_elev).structured_data
        self.assertEqual(arm_mem["physical_installed_bytes"], 16 * 1024**3)
        arm_cpu = collect_cpu_and_cache(arm_broker).structured_data
        self.assertEqual(arm_cpu["p_cores"], 2)
        self.assertEqual(arm_cpu["e_cores"], 2)

        alp_backend = SnapshotReplayBackend(PROFILES / "minimal_alpine_container")
        alp_broker = CapabilityBroker(alp_backend)
        alp_cpu = collect_cpu_and_cache(alp_broker).structured_data
        self.assertEqual(alp_cpu["cgroup_cpu_quota_cores"], 2.0)
        alp_stor = collect_storage_devices(alp_broker).structured_data
        self.assertEqual(alp_stor["devices"][0]["media_kind"], "virtual")

    def test_battery_and_thermal_sensors(self) -> None:
        backend = SnapshotReplayBackend(PROFILES / "thinkpad_dual_sodimm")
        broker = CapabilityBroker(backend)
        pwr = collect_power_and_thermals(broker).structured_data
        self.assertEqual(pwr["batteries"][0]["health_pct"], 88.0)
        self.assertEqual(pwr["batteries"][0]["cycle_count"], 87)
        self.assertEqual(pwr["thermals"][0]["temp_celsius"], 48.0)

    def test_dmidecode_volatile_size_parsing(self) -> None:
        sample = (
            "Handle 0x0010, DMI type 16, 23 bytes\nPhysical Memory Array\n"
            "\tMaximum Capacity: 32 GiB\n\tNumber Of Devices: 1\n"
            "Handle 0x0011, DMI type 17, 92 bytes\nMemory Device\n"
            "\tSize: Unknown\n\tVolatile Size: 16 GiB\n\tForm Factor: SODIMM\n\tLocator: DIMM 0\n"
        )
        max_b, n_dev, slots = parse_dmidecode_memory_text(sample)
        self.assertEqual(max_b, 32 * 1024**3)
        self.assertEqual(n_dev, 1)
        self.assertTrue(slots[0].populated)
        self.assertEqual(slots[0].size_bytes, 16 * 1024**3)


if __name__ == "__main__":
    unittest.main()
