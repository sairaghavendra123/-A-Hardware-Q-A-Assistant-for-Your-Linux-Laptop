"""Typed capability tool registry with 3-tier volatility caching and sanitization."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from typing import Any, Callable, Literal

from pydantic import BaseModel, Field

from hwqa.probes.capabilities import collect_capabilities
from hwqa.probes.cpu import collect_cpu_and_cache
from hwqa.probes.memory import collect_memory_topology
from hwqa.probes.network import collect_network_hardware
from hwqa.probes.pci_gpu import collect_pci_and_gpu
from hwqa.probes.platform import collect_platform_and_firmware
from hwqa.probes.power_thermal import collect_power_and_thermals
from hwqa.probes.quirks import UNOBSERVABLE_HARDWARE_CONSTRAINTS
from hwqa.probes.storage import collect_storage_devices
from hwqa.security.broker import CapabilityBroker
from hwqa.security.elevation import ElevationManager
from hwqa.security.prompt_guard import PromptGuard
from hwqa.security.redactor import PrivacyRedactor
from hwqa.types.facts import EvidenceBundle, VolatilityClass


class EmptyArgs(BaseModel):
    """Empty parameter schema for zero-argument tools."""


class MemoryArgs(BaseModel):
    include_dimms: bool = Field(default=True, description="Include SMBIOS DIMM slots and board max capacity.")


class CpuArgs(BaseModel):
    include_per_core_freq: bool = Field(default=False, description="Include live CPU frequency averages.")


class StorageArgs(BaseModel):
    device_filter: str | None = Field(default=None, description="Optional device name filter, e.g. 'nvme0n1'.")
    include_health: bool = Field(default=False, description="Include SMART/NVMe wear health (may require elevation).")


class PciGpuArgs(BaseModel):
    device_class: Literal["all", "gpu", "network", "storage", "usb"] = Field(
        default="all", description="Filter PCIe devices by hardware class."
    )
    wake_sleeping_dgpu: bool = Field(
        default=False,
        description="Set True only if user explicitly requests live clocks/VRAM of a sleeping D3cold dGPU.",
    )


@dataclass
class _CacheEntry:
    bundle: EvidenceBundle
    stored_monotonic: float
    volatility: VolatilityClass


@dataclass(frozen=True)
class ToolDefinition:
    name: str
    description: str
    args_model: type[BaseModel]
    volatility: VolatilityClass
    handler: Callable[[BaseModel], EvidenceBundle]


class HardwareToolRegistry:
    """Semantic, read-only tool catalog backed by CapabilityBroker and volatility cache."""

    def __init__(
        self,
        broker: CapabilityBroker,
        elevation: ElevationManager,
        prompt_guard: PromptGuard,
        redactor: PrivacyRedactor,
    ) -> None:
        self._broker = broker
        self._elevation = elevation
        self._prompt_guard = prompt_guard
        self._redactor = redactor
        self._cache: dict[str, _CacheEntry] = {}
        self._tools: dict[str, ToolDefinition] = self._build_registry()

    def _build_registry(self) -> dict[str, ToolDefinition]:
        return {
            "get_system_capabilities": ToolDefinition(
                name="get_system_capabilities",
                description="Inspect OS distro, kernel release, architecture, virtualization/container status, lockdown state, and available probe tools.",
                args_model=EmptyArgs,
                volatility=VolatilityClass.STATIC_BOOT,
                handler=lambda _a: collect_capabilities(self._broker, self._elevation),
            ),
            "inspect_memory_topology": ToolDefinition(
                name="inspect_memory_topology",
                description="Inspect installed RAM, OS-usable RAM, iGPU UMA reservation, DIMM slots (used/free), soldered LPDDR indicators, board max capacity, and Flex-Mode upgrade math.",
                args_model=MemoryArgs,
                volatility=VolatilityClass.HOTPLUG_5S,
                handler=lambda a: collect_memory_topology(
                    self._broker, self._elevation, include_dimms=a.include_dimms  # type: ignore[attr-defined]
                ),
            ),
            "inspect_cpu_and_cache": ToolDefinition(
                name="inspect_cpu_and_cache",
                description="Inspect CPU vendor/model, architecture, physical cores, logical threads, P/E-core breakdown, L1/L2/L3 caches, ISA flags, cgroup CPU caps, and mitigations.",
                args_model=CpuArgs,
                volatility=VolatilityClass.HOTPLUG_5S,
                handler=lambda a: collect_cpu_and_cache(
                    self._broker, include_per_core_freq=a.include_per_core_freq  # type: ignore[attr-defined]
                ),
            ),
            "inspect_storage_devices": ToolDefinition(
                name="inspect_storage_devices",
                description="Inspect SSDs/NVMe/HDDs/eMMC, capacities, PCIe current/max link speeds, LUKS/LVM/RAID mount lineage for '/', and optional SMART wear health.",
                args_model=StorageArgs,
                volatility=VolatilityClass.HOTPLUG_5S,
                handler=lambda a: collect_storage_devices(
                    self._broker,
                    self._elevation,
                    device_filter=a.device_filter,  # type: ignore[attr-defined]
                    include_health=a.include_health,  # type: ignore[attr-defined]
                ),
            ),
            "inspect_pci_and_gpu": ToolDefinition(
                name="inspect_pci_and_gpu",
                description="Inspect integrated/discrete GPUs and PCIe devices, dedicated VRAM vs shared GTT/UMA memory, drivers, current/max PCIe links, and D3cold power state.",
                args_model=PciGpuArgs,
                volatility=VolatilityClass.HOTPLUG_5S,
                handler=lambda a: collect_pci_and_gpu(
                    self._broker,
                    device_class=a.device_class,  # type: ignore[attr-defined]
                    wake_sleeping_dgpu=a.wake_sleeping_dgpu,  # type: ignore[attr-defined]
                ),
            ),
            "inspect_platform_and_firmware": ToolDefinition(
                name="inspect_platform_and_firmware",
                description="Inspect motherboard vendor/model, BIOS/UEFI version, boot mode, TPM 2.0, ARM64 Device Tree model, and kernel lockdown status.",
                args_model=EmptyArgs,
                volatility=VolatilityClass.STATIC_BOOT,
                handler=lambda _a: collect_platform_and_firmware(self._broker, self._elevation),
            ),
            "inspect_power_and_thermals": ToolDefinition(
                name="inspect_power_and_thermals",
                description="Inspect battery design vs full-charge capacity, wear %, cycle count, AC status, and live thermal sensor temperatures.",
                args_model=EmptyArgs,
                volatility=VolatilityClass.LIVE_0S,
                handler=lambda _a: collect_power_and_thermals(self._broker),
            ),
            "inspect_network_hardware": ToolDefinition(
                name="inspect_network_hardware",
                description="Inspect Wi-Fi and Ethernet interfaces, kernel drivers, link speeds, and operational states.",
                args_model=EmptyArgs,
                volatility=VolatilityClass.HOTPLUG_5S,
                handler=lambda _a: collect_network_hardware(self._broker),
            ),
            "list_unobservable_constraints": ToolDefinition(
                name="list_unobservable_constraints",
                description="Retrieve hardware properties that Linux software cannot reliably verify (e.g., physical M.2 2230/2280 clearance, unpopulated PCB pads, BIOS XMP locks).",
                args_model=EmptyArgs,
                volatility=VolatilityClass.STATIC_BOOT,
                handler=lambda _a: EvidenceBundle(
                    subsystem="unobservable_constraints",
                    structured_data={"unobservable": list(UNOBSERVABLE_HARDWARE_CONSTRAINTS)},
                    probe_sources_used=["policy:unobservability_registry"],
                ),
            ),
        }

    def clear_cache(self) -> None:
        self._cache.clear()
        clear_fn = getattr(self._broker.backend, "clear_probe_cache", None)
        if callable(clear_fn):
            clear_fn()

    def openai_tool_schemas(self) -> list[dict[str, Any]]:
        """Export OpenAI/Ollama-compatible tool JSON schemas."""
        schemas: list[dict[str, Any]] = []
        for tool in self._tools.values():
            raw_schema = tool.args_model.model_json_schema()
            raw_schema.pop("title", None)
            schemas.append(
                {
                    "type": "function",
                    "function": {
                        "name": tool.name,
                        "description": tool.description,
                        "parameters": raw_schema,
                    },
                }
            )
        return schemas

    def tool_names(self) -> tuple[str, ...]:
        return tuple(self._tools.keys())

    def invoke(
        self,
        tool_name: str,
        raw_arguments: dict[str, Any] | str | None = None,
        *,
        force_refresh: bool = False,
    ) -> tuple[EvidenceBundle, dict[str, Any], list[str]]:
        """Validate arguments, invoke cached/fresh probe, and return redacted+guarded JSON for LLM."""
        tool = self._tools.get(tool_name)
        if tool is None:
            raise ValueError(f"Unknown tool {tool_name!r}. Valid tools: {', '.join(self._tools)}")

        if isinstance(raw_arguments, str):
            parsed_args = json.loads(raw_arguments) if raw_arguments.strip() else {}
        else:
            parsed_args = raw_arguments or {}
        if not isinstance(parsed_args, dict):
            raise ValueError("Tool arguments must be a JSON object")

        validated_args = tool.args_model.model_validate(parsed_args)
        cache_key = f"{tool_name}:{validated_args.model_dump_json()}"

        now = time.monotonic()
        cached = self._cache.get(cache_key)
        bundle: EvidenceBundle | None = None
        if cached is not None and not force_refresh:
            age = now - cached.stored_monotonic
            # If Tier-1 elevation was previously denied/needed, do not serve stale block if policy changed;
            # otherwise respect explicit volatility tier TTLs.
            if cached.volatility == VolatilityClass.STATIC_BOOT and not cached.bundle.elevation_needs:
                bundle = cached.bundle
            elif cached.volatility == VolatilityClass.HOTPLUG_5S and age < 5.0 and not cached.bundle.elevation_needs:
                bundle = cached.bundle

        if bundle is None:
            bundle = tool.handler(validated_args)
            eff_vol = tool.volatility
            if tool_name == "inspect_cpu_and_cache" and getattr(validated_args, "include_per_core_freq", False):
                eff_vol = VolatilityClass.LIVE_0S
            self._cache[cache_key] = _CacheEntry(bundle=bundle, stored_monotonic=now, volatility=eff_vol)

        # Redact identifiers and quarantine untrusted hardware strings before LLM sees them.
        llm_view = self._build_compact_llm_payload(bundle)
        redacted_view = self._redactor.redact_dict(llm_view)
        guarded_view, inj_alerts = self._prompt_guard.sanitize_payload(redacted_view)
        assert isinstance(guarded_view, dict)
        return bundle, guarded_view, inj_alerts

    @staticmethod
    def _build_compact_llm_payload(bundle: EvidenceBundle) -> dict[str, Any]:
        """Compact tool output so 8K-context local models stay focused on verified evidence."""
        facts_compact = [
            {
                "id": f.fact_id,
                "label": f.label,
                "value": f.value,
                "unit": f.unit,
                "confidence": f.confidence.value,
                "source": f.source,
                "tier": f.privilege_tier,
                "caveats": f.caveats,
            }
            for f in bundle.facts
        ]
        # Trim noisy raw lists (e.g., 64 CPU ISA flags or dozens of PCI bridges) while keeping key summary.
        struct_compact = dict(bundle.structured_data)
        if "pci_devices" in struct_compact and isinstance(struct_compact["pci_devices"], list):
            struct_compact["pci_devices"] = struct_compact["pci_devices"][:20]
        if "flags" in struct_compact and isinstance(struct_compact["flags"], list):
            struct_compact["flags"] = struct_compact["flags"][:24]

        return {
            "subsystem": bundle.subsystem,
            "facts": facts_compact,
            "details": struct_compact,
            "elevation_needs": [e.model_dump() for e in bundle.elevation_needs],
            "related_gaps": bundle.related_gaps,
            "warnings": bundle.warnings,
            "sources": bundle.probe_sources_used,
        }

    def collect_full_snapshot(self) -> dict[str, Any]:
        """Collect all subsystems deterministically for --inspect-json / diagnostics."""
        out: dict[str, Any] = {}
        for name in (
            "get_system_capabilities",
            "inspect_platform_and_firmware",
            "inspect_cpu_and_cache",
            "inspect_memory_topology",
            "inspect_storage_devices",
            "inspect_pci_and_gpu",
            "inspect_power_and_thermals",
            "inspect_network_hardware",
        ):
            bundle, _, _ = self.invoke(name, {}, force_refresh=True)
            out[name] = bundle.model_dump()
        return out
