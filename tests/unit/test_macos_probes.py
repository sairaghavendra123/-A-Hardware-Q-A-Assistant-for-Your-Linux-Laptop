"""Unit tests for LiveMacOSBackend, Darwin probe parsers, and sandbox fallback behavior."""

from __future__ import annotations

import json
import plistlib
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from hwqa.agent.llm_client import LocalAnalyzerClient
from hwqa.agent.loop import HardwareAgent
from hwqa.agent.session import HardwareSessionState
from hwqa.agent.tools import HardwareToolRegistry
from hwqa.backend.live_macos import LiveMacOSBackend
from hwqa.backend.protocol import CommandResult, SecurityBoundaryError
from hwqa.config import ElevationPolicy, LLMConfig, PrivacyMode, RuntimeConfig
from hwqa.eval.harness import run_live_host_checks
from hwqa.probes.macos import (
    collect_macos_capabilities,
    collect_macos_cpu,
    collect_macos_memory,
    collect_macos_network,
    collect_macos_pci_gpu,
    collect_macos_platform,
    collect_macos_power_thermal,
    collect_macos_storage,
)
from hwqa.security.broker import CapabilityBroker
from hwqa.security.elevation import ElevationManager
from hwqa.security.prompt_guard import PromptGuard
from hwqa.security.redactor import PrivacyRedactor


class _FakeMacOSBackend:
    """In-memory mock SystemBackend simulating a real Apple Silicon MacBook."""

    def __init__(self, responses: dict[str, CommandResult]) -> None:
        self._responses = responses

    @property
    def backend_name(self) -> str:
        return "live-macos"

    @property
    def is_live_linux(self) -> bool:
        return False

    @property
    def is_live_macos(self) -> bool:
        return True

    def read_virtual_file(self, virtual_path: str, max_bytes: int = 524_288) -> str | None:
        return None

    def read_virtual_bytes(self, virtual_path: str, max_bytes: int = 524_288) -> bytes | None:
        return None

    def list_virtual_dir(self, virtual_path: str) -> list[str]:
        return []

    def virtual_path_exists(self, virtual_path: str) -> bool:
        return False

    def virtual_symlink_target(self, virtual_path: str) -> str | None:
        return None

    def binary_available(self, binary_name: str) -> str | None:
        return f"/usr/sbin/{binary_name}"

    def run_allowlisted_command(
        self,
        probe_id: str,
        argv_template: tuple[str, ...],
        timeout_s: float = 3.0,
        max_stdout_bytes: int = 2_097_152,
        use_privileged_helper: bool = False,
        elevation_runner: tuple[str, ...] | None = None,
    ) -> CommandResult:
        return self._responses.get(
            probe_id,
            CommandResult(probe_id=probe_id, argv=argv_template, returncode=1, stdout="", stderr="unavailable"),
        )


def _sample_mac_responses(*, sandbox_restricted: bool = False) -> dict[str, CommandResult]:
    sysctl_out = "\n".join(
        [
            "hw.model: Mac16,12",
            "hw.target: J713AP",
            "hw.machine: arm64",
            "hw.ncpu: 10",
            "hw.physicalcpu: 10",
            "hw.logicalcpu: 10",
            "hw.memsize: 17179869184",
            "hw.pagesize: 16384",
            "hw.l1icachesize: 131072",
            "hw.l1dcachesize: 65536",
            "hw.l2cachesize: 4194304",
            "hw.perflevel0.physicalcpu: 4",
            "hw.perflevel1.physicalcpu: 6",
            "hw.perflevel0.l2cachesize: 16777216",
            "hw.perflevel1.l2cachesize: 4194304",
            "kern.osrelease: 27.2.0",
            "kern.boottime: { sec = 1796818162, usec = 39313 } Wed Dec  9 17:39:22 2026",
            "vm.loadavg: { 1.79 2.39 2.54 }",
            "vm.swapusage: total = 0.00M  used = 0.00M  free = 0.00M  (encrypted)",
            "machdep.cpu.brand_string: Apple M4",
        ]
    )
    vm_stat_out = "\n".join(
        [
            "Mach Virtual Memory Statistics: (page size of 16384 bytes)",
            "Pages free:                                    70000.",
            "Pages active:                                 310000.",
            "Pages inactive:                               300000.",
            "Pages speculative:                              2000.",
            "Pages wired down:                             140000.",
            "Pages purgeable:                               20000.",
            "Pages occupied by compressor:                 200000.",
        ]
    )
    sp_payload = (
        {
            "SPHardwareDataType": [
                {"machine_model": "Unknown", "machine_name": "Unknown", "chip_type": "Unknown"}
            ],
            "SPMemoryDataType": [
                {"dimm_manufacturer": "unknown", "dimm_type": "unknown", "SPMemoryDataType": "16 GB"}
            ],
            "SPNVMeDataType": [{"_items": [{"_name": "unknown", "detachable_drive": "no"}]}],
            "SPDisplaysDataType": [{"_name": "spdisplays_display", "sppci_device_type": "spdisplays_gpu"}],
        }
        if sandbox_restricted
        else {
            "SPHardwareDataType": [
                {
                    "machine_model": "Mac16,12",
                    "machine_name": "MacBook Air",
                    "chip_type": "Apple M4",
                    "boot_rom_version": "20457.41.3",
                    "model_number": "MC6T4HN/A",
                }
            ],
            "SPMemoryDataType": [
                {"dimm_manufacturer": "Micron", "dimm_type": "LPDDR5", "SPMemoryDataType": "16 GB"}
            ],
            "SPNVMeDataType": [
                {
                    "_items": [
                        {
                            "_name": "APPLE SSD AP0256Z",
                            "bsd_name": "disk0",
                            "device_model": "APPLE SSD AP0256Z",
                            "size_in_bytes": 251000193024,
                            "smart_status": "Verified",
                            "spnvme_trim_support": "Yes",
                            "volumes": [{"_name": "Macintosh HD", "bsd_name": "disk0s2", "iocontent": "Apple_APFS"}],
                        }
                    ]
                }
            ],
            "SPDisplaysDataType": [
                {
                    "_name": "Apple M4",
                    "sppci_model": "Apple M4",
                    "spdisplays_vendor": "sppci_vendor_Apple",
                    "sppci_bus": "spdisplays_builtin",
                    "sppci_cores": "8",
                    "spdisplays_mtlgpufamilysupport": "spdisplays_metal4",
                    "spdisplays_ndrvs": [
                        {"_name": "Color LCD", "_spdisplays_pixels": "2940 x 1912"}
                    ],
                }
            ],
            "SPPowerDataType": [
                {
                    "_name": "spbattery_information",
                    "sppower_battery_charge_info": {
                        "sppower_battery_state_of_charge": 32,
                        "sppower_battery_is_charging": "FALSE",
                    },
                    "sppower_battery_health_info": {
                        "sppower_battery_cycle_count": 145,
                        "sppower_battery_health_maximum_capacity": "98%",
                    },
                    "sppower_battery_model_info": {"sppower_battery_device_name": "bq40z651"},
                },
                {
                    "_name": "sppower_ac_charger_information",
                    "sppower_battery_charger_connected": "FALSE",
                },
            ],
        }
    )

    out = {
        "macos_sysctl": CommandResult("macos_sysctl", ("sysctl",), 0, sysctl_out, ""),
        "macos_sw_vers": CommandResult(
            "macos_sw_vers",
            ("sw_vers",),
            0,
            "ProductName:\t\tmacOS\nProductVersion:\t\t27.2.1\nBuildVersion:\t\t26B131\n",
            "",
        ),
        "macos_vm_stat": CommandResult("macos_vm_stat", ("vm_stat",), 0, vm_stat_out, ""),
        "macos_system_profiler": CommandResult(
            "macos_system_profiler", ("system_profiler",), 0, json.dumps(sp_payload), ""
        ),
        "macos_df_root": CommandResult(
            "macos_df_root",
            ("df", "-k", "/"),
            0,
            "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/disk3s1s1 239362496 13400000 54000000 20% /\n",
            "",
        ),
        "macos_pmset_batt": CommandResult(
            "macos_pmset_batt",
            ("pmset", "-g", "batt"),
            0,
            "Now drawing from 'Battery Power'\n -InternalBattery-0 (id=1)\t32%; discharging; 3:43 remaining\n",
            "",
        ),
        "macos_ifconfig": CommandResult(
            "macos_ifconfig",
            ("ifconfig", "-a"),
            0,
            "en0: flags=8863<UP>\n\tether d6:b1:ad:cd:5a:bb\n\tstatus: active\n",
            "",
        ),
    }
    if not sandbox_restricted:
        du_bytes = plistlib.dumps(
            {
                "DeviceIdentifier": "disk3s1s1",
                "ParentWholeDisk": "disk3",
                "APFSPhysicalStores": [{"APFSPhysicalStore": "disk0s2"}],
                "FileVault": True,
                "Encryption": True,
                "BusProtocol": "Apple Fabric",
                "TotalSize": 245107195904,
            }
        ).decode("utf-8")
        io_bytes = plistlib.dumps(
            [
                {
                    "CycleCount": 145,
                    "Voltage": 11283,
                    "Amperage": -359,
                    "IsCharging": False,
                    "ExternalConnected": False,
                    "TimeRemaining": 223,
                    "CurrentCapacity": 32,
                    "BatteryData": {"DesignCapacity": 4629, "FullChargeCapacity": 4347},
                }
            ]
        ).decode("utf-8")
        out["macos_diskutil_root"] = CommandResult("macos_diskutil_root", ("diskutil",), 0, du_bytes, "")
        out["macos_fdesetup_status"] = CommandResult("macos_fdesetup_status", ("fdesetup",), 0, "FileVault is On.\n", "")
        out["macos_ioreg_battery"] = CommandResult("macos_ioreg_battery", ("ioreg",), 0, io_bytes, "")
        out["macos_networksetup_ports"] = CommandResult(
            "macos_networksetup_ports",
            ("networksetup",),
            0,
            "Hardware Port: Wi-Fi\nDevice: en0\nEthernet Address: d6:b1:ad:cd:5a:bb\n",
            "",
        )
    return out


class TestMacOSProbes(unittest.TestCase):
    def test_full_macos_host_probes_and_agent_verification(self) -> None:
        backend = _FakeMacOSBackend(_sample_mac_responses(sandbox_restricted=False))
        broker = CapabilityBroker(backend)
        elev = ElevationManager(broker, policy=ElevationPolicy.AUTO)

        caps = collect_macos_capabilities(broker, elev).structured_data
        self.assertEqual(caps["architecture"], "arm64")
        self.assertIn("macOS 27.2.1", caps["os_name"])

        plat = collect_macos_platform(broker, elev).structured_data
        self.assertEqual(plat["board_vendor"], "Apple")
        self.assertIn("MacBook Air", plat["product_name"])
        self.assertEqual(plat["boot_mode"], "device_tree")

        cpu = collect_macos_cpu(broker).structured_data
        self.assertEqual(cpu["model_name"], "Apple M4")
        self.assertEqual(cpu["physical_cores"], 10)
        self.assertEqual(cpu["p_cores"], 4)
        self.assertEqual(cpu["e_cores"], 6)
        self.assertAlmostEqual(cpu["load_avg_1m"], 1.79)

        mem = collect_macos_memory(broker, elev).structured_data
        self.assertEqual(mem["physical_installed_bytes"], 17179869184)
        self.assertEqual(mem["upgradability"], "soldered_not_upgradable")
        self.assertEqual(mem["slots"][0]["manufacturer"], "Micron")
        self.assertEqual(mem["slots"][0]["memory_type"], "LPDDR5")

        stor = collect_macos_storage(broker, elev).structured_data
        self.assertTrue(stor["root_is_encrypted"])
        self.assertEqual(stor["devices"][0]["model"], "APPLE SSD AP0256Z")
        self.assertIn("disk0 (APPLE SSD AP0256Z)", stor["root_mount_lineage"])

        gpu = collect_macos_pci_gpu(broker).structured_data
        self.assertEqual(gpu["gpus"][0]["model_name"], "Apple M4")
        self.assertIn("8-core GPU", gpu["gpus"][0]["driver"])

        pwr = collect_macos_power_thermal(broker).structured_data
        self.assertFalse(pwr["ac_online"])
        self.assertEqual(pwr["batteries"][0]["cycle_count"], 145)
        self.assertEqual(pwr["batteries"][0]["health_pct"], 98.0)
        self.assertEqual(pwr["batteries"][0]["charge_pct"], 32.0)

        net = collect_macos_network(broker).structured_data
        self.assertEqual(net["adapters"][0]["interface"], "en0")
        self.assertEqual(net["adapters"][0]["kind"], "wifi")
        self.assertEqual(net["adapters"][0]["operstate"], "up")

        # End-to-end agent turn verification with LocalAnalyzerClient.
        tools = HardwareToolRegistry(broker, elev, PromptGuard(), PrivacyRedactor())
        agent = HardwareAgent(
            config=RuntimeConfig(elevation_policy=ElevationPolicy.AUTO, llm=LLMConfig(provider="local_analyzer")),
            llm_client=LocalAnalyzerClient(),
            tool_registry=tools,
            session=HardwareSessionState(),
            prompt_guard=PromptGuard(),
            redactor=PrivacyRedactor(),
        )
        turn = agent.run_turn("Give me a full overview of my machine")
        self.assertTrue(turn.verification.passed, msg=str(turn.verification.issues))
        self.assertIn("Apple M4", turn.answer)
        self.assertIn("FileVault", turn.answer)

        turn_pwr_net = agent.run_turn("Check battery health, power draw, and network interfaces right now.")
        self.assertTrue(turn_pwr_net.verification.passed, msg=str(turn_pwr_net.verification.issues))
        self.assertIn("en0", turn_pwr_net.answer)
        self.assertIn("98.0%", turn_pwr_net.answer)

        live_report = run_live_host_checks(backend=backend)
        self.assertTrue(live_report["supported"])
        self.assertEqual(live_report["passed"], live_report["total"], msg=str(live_report))

    def test_macos_sandbox_restricted_fallback(self) -> None:
        backend = _FakeMacOSBackend(_sample_mac_responses(sandbox_restricted=True))
        broker = CapabilityBroker(backend)
        stor = collect_macos_storage(broker).structured_data
        disks = [d for d in stor["devices"] if d["node_type"] == "disk"]
        self.assertEqual(len(disks), 1)
        self.assertEqual(disks[0]["size_bytes"], 239362496 * 1024)
        self.assertEqual(disks[0]["model"], "Apple Internal SSD")

    def test_live_macos_backend_security_boundaries(self) -> None:
        live = LiveMacOSBackend()
        with self.assertRaises(SecurityBoundaryError):
            live.read_virtual_file("/etc/passwd")
        with self.assertRaises(SecurityBoundaryError):
            live.binary_available("../bin/sh")


if __name__ == "__main__":
    unittest.main()
