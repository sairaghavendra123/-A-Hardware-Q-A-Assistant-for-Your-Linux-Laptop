"""Local-first LLM clients, privacy transport gate, 3-tier tool parser, and MockReplayClient."""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from typing import Any, Protocol
from urllib.parse import urlparse

import httpx

from hwqa.config import LLMConfig, PrivacyMode
from hwqa.probes.common import format_gib_and_gb
from hwqa.security.broker import SecurityBoundaryError

_TOOL_CALL_TAG_RE = re.compile(r"<tool_call>\s*(\{.*?\})\s*</tool_call>", re.DOTALL | re.IGNORECASE)
_JSON_OBJ_RE = re.compile(r"\{[^{}]*\"name\"\s*:\s*\"[a-z_]+\".*?\}", re.DOTALL)

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


@dataclass
class ToolCallRequest:
    call_id: str
    name: str
    arguments: dict[str, Any] | str


@dataclass
class LLMResponse:
    content: str
    tool_calls: list[ToolCallRequest] = field(default_factory=list)
    parse_error: str | None = None
    raw_model: str = ""


class LLMClient(Protocol):
    """Unified chat-with-tools interface across Ollama, OpenAI-compatible, and mock engines."""

    def chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
        *,
        force_json_schema: bool = False,
    ) -> LLMResponse:
        """Send conversation + tool schemas and return parsed assistant text/tool calls."""


def assert_privacy_transport(base_url: str, *, privacy_mode: PrivacyMode, allow_remote: bool) -> None:
    """Enforce zero outbound sockets unless remote opt-in is explicitly authorized."""
    parsed = urlparse(base_url)
    host = (parsed.hostname or "").lower()
    if host in _LOOPBACK_HOSTS:
        return
    if privacy_mode == PrivacyMode.LOCAL_STRICT or not allow_remote:
        raise SecurityBoundaryError(
            f"Outbound LLM request to non-loopback host {host!r} blocked by local_strict privacy policy. "
            "Pass --allow-remote (enables telemetry redaction) to opt in."
        )


def parse_tool_calls_3tier(
    *,
    native_tool_calls: list[dict[str, Any]] | None,
    content: str,
) -> tuple[list[ToolCallRequest], str | None]:
    """3-tier tool parser: native tool_calls -> <tool_call> tags -> inline JSON fallback."""
    parsed: list[ToolCallRequest] = []
    if native_tool_calls:
        for idx, tc in enumerate(native_tool_calls):
            fn = tc.get("function") or {}
            name = str(fn.get("name") or tc.get("name") or "").strip()
            raw_args = fn.get("arguments", {})
            call_id = str(tc.get("id") or f"call_{idx}")
            if isinstance(raw_args, str):
                try:
                    args_obj: dict[str, Any] = json.loads(raw_args) if raw_args.strip() else {}
                except json.JSONDecodeError as exc:
                    return [], f"Malformed JSON arguments for tool {name}: {exc}"
            elif isinstance(raw_args, dict):
                args_obj = raw_args
            else:
                return [], f"Invalid argument type for tool {name}"
            if name:
                parsed.append(ToolCallRequest(call_id=call_id, name=name, arguments=args_obj))
        if parsed:
            return parsed, None

    # Tier 2 / 3: Extract <tool_call>{...}</tool_call> or raw JSON object fallback from content.
    for idx, m in enumerate(_TOOL_CALL_TAG_RE.finditer(content)):
        try:
            obj = json.loads(m.group(1))
            name = str(obj.get("name") or "").strip()
            args = obj.get("arguments") or {}
            if name and isinstance(args, dict):
                parsed.append(ToolCallRequest(call_id=f"tag_{idx}", name=name, arguments=args))
        except json.JSONDecodeError as exc:
            return [], f"Malformed <tool_call> JSON: {exc}"
    if parsed:
        return parsed, None

    stripped = content.strip()
    if stripped.startswith("{") and '"name"' in stripped:
        m_obj = _JSON_OBJ_RE.search(stripped)
        if m_obj:
            try:
                obj = json.loads(m_obj.group(0))
                name = str(obj.get("name") or "").strip()
                args = obj.get("arguments") or {}
                if name and isinstance(args, dict):
                    parsed.append(ToolCallRequest(call_id="inline_0", name=name, arguments=args))
                    return parsed, None
            except json.JSONDecodeError:
                pass

    return [], None


def _post_json_with_ipv4_fallback(
    endpoint: str,
    *,
    headers: dict[str, str],
    payload: dict[str, Any],
    timeout_s: float,
) -> dict[str, Any]:
    """POST JSON with bounded connect timeout and IPv4 fallback when dual-stack IPv6 stalls."""
    timeout = httpx.Timeout(timeout_s, connect=min(8.0, timeout_s))
    try:
        with httpx.Client(timeout=timeout) as client:
            resp = client.post(endpoint, headers=headers, json=payload)
            resp.raise_for_status()
            return resp.json()
    except httpx.ConnectError:
        host = (urlparse(endpoint).hostname or "").lower()
        if host == "::1":
            raise
        with httpx.Client(
            timeout=timeout,
            transport=httpx.HTTPTransport(local_address="0.0.0.0"),
        ) as client:
            resp = client.post(endpoint, headers=headers, json=payload)
            resp.raise_for_status()
            return resp.json()


class OllamaClient:
    """Native Ollama /api/chat client supporting tool calling."""

    def __init__(self, config: LLMConfig, privacy_mode: PrivacyMode) -> None:
        assert_privacy_transport(
            config.base_url, privacy_mode=privacy_mode, allow_remote=config.allow_remote
        )
        self._config = config
        self._endpoint = config.base_url.rstrip("/") + "/api/chat"

    def chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
        *,
        force_json_schema: bool = False,
    ) -> LLMResponse:
        payload: dict[str, Any] = {
            "model": self._config.model,
            "messages": messages,
            "tools": tools,
            "stream": False,
            "options": {
                "temperature": self._config.temperature,
                "num_predict": self._config.max_tokens,
            },
        }
        if force_json_schema:
            payload["format"] = "json"
        data = _post_json_with_ipv4_fallback(
            self._endpoint,
            headers={"Content-Type": "application/json"},
            payload=payload,
            timeout_s=self._config.timeout_s,
        )

        msg = data.get("message") or {}
        content = str(msg.get("content") or "")
        calls, err = parse_tool_calls_3tier(
            native_tool_calls=msg.get("tool_calls"),
            content=content,
        )
        return LLMResponse(
            content=content,
            tool_calls=calls,
            parse_error=err,
            raw_model=str(data.get("model") or self._config.model),
        )


class OpenAICompatClient:
    """OpenAI-compatible client for llama.cpp server, vLLM, LM Studio, Gemini, or opt-in remote."""

    def __init__(self, config: LLMConfig, privacy_mode: PrivacyMode) -> None:
        assert_privacy_transport(
            config.base_url, privacy_mode=privacy_mode, allow_remote=config.allow_remote
        )
        self._config = config
        self._endpoint = resolve_openai_compat_endpoint(config.base_url)

    def chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
        *,
        force_json_schema: bool = False,
    ) -> LLMResponse:
        headers = {"Content-Type": "application/json"}
        if self._config.api_key:
            headers["Authorization"] = f"Bearer {self._config.api_key}"

        payload: dict[str, Any] = {
            "model": self._config.model,
            "messages": messages,
            "tools": tools,
            "tool_choice": "auto",
            "temperature": self._config.temperature,
            "max_tokens": self._config.max_tokens,
        }
        if force_json_schema:
            payload["response_format"] = {"type": "json_object"}

        data = _post_json_with_ipv4_fallback(
            self._endpoint,
            headers=headers,
            payload=payload,
            timeout_s=self._config.timeout_s,
        )

        choice = (data.get("choices") or [{}])[0]
        msg = choice.get("message") or {}
        content = str(msg.get("content") or "")
        calls, err = parse_tool_calls_3tier(
            native_tool_calls=msg.get("tool_calls"),
            content=content,
        )
        return LLMResponse(
            content=content,
            tool_calls=calls,
            parse_error=err,
            raw_model=str(data.get("model") or self._config.model),
        )


def resolve_openai_compat_endpoint(base_url: str) -> str:
    """Resolve OpenAI-compatible chat completions URL across llama.cpp, vLLM, and Gemini."""
    base = base_url.rstrip("/")
    if base.endswith("/chat/completions"):
        return base
    if base.endswith(("/v1", "/openai")):
        return f"{base}/chat/completions"
    return f"{base}/v1/chat/completions"


class GeminiClient(OpenAICompatClient):
    """Google Gemini API client (requires --allow-remote + GEMINI_API_KEY / --api-key)."""

    DEFAULT_BASE_URL = "https://generativelanguage.googleapis.com/v1beta/openai"
    DEFAULT_MODEL = "gemini-3.8-flash"

    def __init__(self, config: LLMConfig, privacy_mode: PrivacyMode) -> None:
        api_key = config.api_key or os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY")
        if not api_key:
            raise ValueError(
                "Gemini API key missing: set GEMINI_API_KEY (or GOOGLE_API_KEY) or pass --api-key."
            )
        effective_base = (
            self.DEFAULT_BASE_URL
            if config.base_url.rstrip("/") == "http://127.0.0.1:11434"
            else config.base_url
        )
        effective_model = self.DEFAULT_MODEL if config.model == "qwen2.5:7b" else config.model
        patched = config.model_copy(
            update={"base_url": effective_base, "model": effective_model, "api_key": api_key}
        )
        super().__init__(patched, privacy_mode)


class MockReplayClient:
    """Deterministic multi-turn local hardware analyzer driving real tool calls and grounded synthesis."""

    def chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
        *,
        force_json_schema: bool = False,
    ) -> LLMResponse:
        # Locate last user message and collect all tool responses since that user message.
        last_user_idx = 0
        last_user_text = ""
        for idx, msg in enumerate(messages):
            if msg.get("role") == "user":
                last_user_idx = idx
                last_user_text = str(msg.get("content") or "")

        tool_results: dict[str, dict[str, Any]] = {}
        for msg in messages[last_user_idx + 1 :]:
            if msg.get("role") == "tool":
                tname = str(msg.get("name") or "")
                try:
                    tool_results[tname] = json.loads(str(msg.get("content") or "{}"))
                except json.JSONDecodeError:
                    pass

        q = last_user_text.lower()

        # Check explicit unobservable topics first.
        if any(tok in q for tok in ("2230", "2280", "double-sided", "physical clearance", "xmp", "expo", "pcb pad")):
            if "list_unobservable_constraints" not in tool_results:
                return LLMResponse(
                    content="",
                    tool_calls=[
                        ToolCallRequest(call_id="mock_unobs", name="list_unobservable_constraints", arguments={})
                    ],
                )
            return LLMResponse(
                content=(
                    "I cannot verify that from OS software alone: physical M.2 slot clearance (2230 vs 2280 / double-sided) "
                    "and OEM BIOS XMP/EXPO locks or physically unpopulated PCB pads are not exposed reliably in sysfs, SMBIOS, or IOKit. "
                    "Please check the laptop service manual or inspect the motherboard directly."
                )
            )

        # Full system overview queries (e.g. "overview", "my specs", "tell me about my machine").
        if any(tok in q for tok in ("overview", "all specs", "full spec", "my machine", "my mac", "this machine", "summary")):
            for step_idx, (tname, targs) in enumerate(
                (
                    ("inspect_platform_and_firmware", {}),
                    ("inspect_cpu_and_cache", {"include_per_core_freq": False}),
                    ("inspect_memory_topology", {"include_dimms": True}),
                    ("inspect_storage_devices", {"include_health": False}),
                )
            ):
                if tname not in tool_results:
                    return LLMResponse(
                        content="",
                        tool_calls=[ToolCallRequest(call_id=f"local_sum_{step_idx}", name=tname, arguments=targs)],
                    )
            return LLMResponse(
                content="\n".join(
                    [
                        self._synthesize_platform(tool_results["inspect_platform_and_firmware"]),
                        self._synthesize_cpu(tool_results["inspect_cpu_and_cache"]),
                        self._synthesize_memory(tool_results["inspect_memory_topology"]),
                        self._synthesize_storage(tool_results["inspect_storage_devices"]),
                    ]
                )
            )

        # Follow-up GPU / VRAM / "what about the GPU?"
        if any(tok in q for tok in ("gpu", "graphics", "vram", "nvidia", "radeon", "optimus", "metal")):
            if "inspect_pci_and_gpu" not in tool_results:
                return LLMResponse(
                    content="",
                    tool_calls=[
                        ToolCallRequest(
                            call_id="mock_gpu",
                            name="inspect_pci_and_gpu",
                            arguments={"device_class": "gpu", "wake_sleeping_dgpu": False},
                        )
                    ],
                )
            return LLMResponse(content=self._synthesize_gpu(tool_results["inspect_pci_and_gpu"]))

        # Storage / SSD / NVMe / LUKS / FileVault / PCIe follow-up
        if any(tok in q for tok in ("ssd", "nvme", "hdd", "storage", "disk", "drive", "luks", "filevault", "encrypted", "root partition", "pcie")):
            if "inspect_storage_devices" not in tool_results:
                return LLMResponse(
                    content="",
                    tool_calls=[
                        ToolCallRequest(
                            call_id="mock_stor",
                            name="inspect_storage_devices",
                            arguments={"include_health": "smart" in q or "health" in q or "wear" in q},
                        )
                    ],
                )
            return LLMResponse(content=self._synthesize_storage(tool_results["inspect_storage_devices"]))

        # Memory / RAM / Upgradeability
        if any(tok in q for tok in ("ram", "memory", "slot", "dimm", "sodimm", "upgrade", "add more")):
            if "inspect_memory_topology" not in tool_results:
                return LLMResponse(
                    content="",
                    tool_calls=[
                        ToolCallRequest(
                            call_id="mock_mem",
                            name="inspect_memory_topology",
                            arguments={"include_dimms": True},
                        )
                    ],
                )
            mem = tool_results["inspect_memory_topology"]
            # Follow gap hint if UMA carve-out suggests checking iGPU.
            if "inspect_pci_and_gpu" in mem.get("related_gaps", []) and "inspect_pci_and_gpu" not in tool_results:
                return LLMResponse(
                    content="",
                    tool_calls=[
                        ToolCallRequest(
                            call_id="mock_gpu_uma",
                            name="inspect_pci_and_gpu",
                            arguments={"device_class": "gpu", "wake_sleeping_dgpu": False},
                        )
                    ],
                )
            return LLMResponse(content=self._synthesize_memory(mem))

        # CPU / cores / threads / P/E cores
        if any(tok in q for tok in ("cpu", "processor", "core", "thread", "cache", "avx", "p-core", "e-core", "chip")):
            if "inspect_cpu_and_cache" not in tool_results:
                return LLMResponse(
                    content="",
                    tool_calls=[
                        ToolCallRequest(
                            call_id="mock_cpu",
                            name="inspect_cpu_and_cache",
                            arguments={"include_per_core_freq": "freq" in q or "now" in q},
                        )
                    ],
                )
            return LLMResponse(content=self._synthesize_cpu(tool_results["inspect_cpu_and_cache"]))

        # Combined battery + network diagnostic query (e.g. from Power/Thermals/Net card)
        has_pwr_kw = any(tok in q for tok in ("battery", "wear", "cycle", "hot", "temp", "thermal", "power", "watt", "charge"))
        has_net_kw = any(tok in q for tok in ("wifi", "wi-fi", "ethernet", "network", "mac", "thunderbolt"))
        if has_pwr_kw and has_net_kw:
            if "inspect_power_and_thermals" not in tool_results:
                return LLMResponse(
                    content="",
                    tool_calls=[ToolCallRequest(call_id="mock_pwr_c", name="inspect_power_and_thermals", arguments={})],
                )
            if "inspect_network_hardware" not in tool_results:
                return LLMResponse(
                    content="",
                    tool_calls=[ToolCallRequest(call_id="mock_net_c", name="inspect_network_hardware", arguments={})],
                )
            return LLMResponse(
                content=(
                    self._synthesize_power(tool_results["inspect_power_and_thermals"])
                    + "\n"
                    + self._synthesize_network(tool_results["inspect_network_hardware"])
                )
            )

        # Battery / thermal / power
        if has_pwr_kw:
            if "inspect_power_and_thermals" not in tool_results:
                return LLMResponse(
                    content="",
                    tool_calls=[ToolCallRequest(call_id="mock_pwr", name="inspect_power_and_thermals", arguments={})],
                )
            return LLMResponse(content=self._synthesize_power(tool_results["inspect_power_and_thermals"]))

        # Network / Wi-Fi / MAC
        if has_net_kw:
            if "inspect_network_hardware" not in tool_results:
                return LLMResponse(
                    content="",
                    tool_calls=[ToolCallRequest(call_id="mock_net", name="inspect_network_hardware", arguments={})],
                )
            return LLMResponse(content=self._synthesize_network(tool_results["inspect_network_hardware"]))

        # Platform / BIOS / motherboard
        if any(tok in q for tok in ("motherboard", "board", "bios", "uefi", "laptop", "model", "virtual", "tpm", "boot")):
            if "inspect_platform_and_firmware" not in tool_results:
                return LLMResponse(
                    content="",
                    tool_calls=[ToolCallRequest(call_id="mock_plat", name="inspect_platform_and_firmware", arguments={})],
                )
            return LLMResponse(content=self._synthesize_platform(tool_results["inspect_platform_and_firmware"]))

        # Fallback: inspect capabilities + platform.
        if "get_system_capabilities" not in tool_results:
            return LLMResponse(
                content="",
                tool_calls=[ToolCallRequest(call_id="mock_caps", name="get_system_capabilities", arguments={})],
            )
        caps = tool_results["get_system_capabilities"].get("details", {})
        return LLMResponse(
            content=(
                f"System environment: {caps.get('os_name') or 'Unknown OS'} "
                f"(kernel {caps.get('kernel_release') or 'unknown'}, arch {caps.get('architecture') or 'unknown'}, "
                f"virtualization={caps.get('virtualization') or 'none'}). Ask about RAM, CPU, SSD/NVMe, GPU, battery, or network."
            )
        )

    @staticmethod
    def _synthesize_memory(bundle: dict[str, Any]) -> str:
        d = bundle.get("details", {})
        srcs = bundle.get("sources") or []
        usable = d.get("os_usable_bytes")
        avail = d.get("os_available_bytes")
        phys = d.get("physical_installed_bytes")
        max_b = d.get("board_max_capacity_bytes")
        total_slots = d.get("total_slots")
        used_slots = d.get("used_slots")
        rec_add = d.get("recommended_max_addition_bytes")
        upg = d.get("upgradability")
        slots = d.get("slots") or []

        parts: list[str] = []
        if phys is not None:
            spec = ""
            if slots:
                s0 = slots[0]
                bits = [x for x in (s0.get("manufacturer"), s0.get("memory_type")) if x]
                if bits:
                    spec = f" ({' '.join(bits)})"
            parts.append(f"Physical installed RAM: {format_gib_and_gb(phys)}{spec}.")
        if usable is not None:
            if any("/proc/meminfo" in s for s in srcs):
                parts.append(f"OS-usable RAM (/proc/meminfo MemTotal): {format_gib_and_gb(usable)}.")
            elif phys is None or usable != phys:
                parts.append(f"OS-usable RAM: {format_gib_and_gb(usable)}.")
        if avail is not None:
            parts.append(f"Currently available memory: {format_gib_and_gb(avail)}.")

        if upg == "virtualized_guest":
            parts.append("This system is a virtualized guest/container, so physical motherboard RAM slots cannot be upgraded from inside the guest.")
        elif upg == "soldered_not_upgradable":
            parts.append("The installed RAM uses a soldered / unified on-package form factor (e.g., Row of chips / LPDDR), so there are no user-upgradable DIMM slots.")
        elif upg == "unknown_needs_privilege":
            parts.append(
                "I cannot verify DIMM slot counts, free slots, or motherboard maximum capacity because SMBIOS (dmidecode Type 16/17) access was unavailable or denied."
            )
        elif upg in {"upgradable", "hybrid_soldered_plus_slot"} and total_slots is not None and used_slots is not None:
            line = f"You have {used_slots} of {total_slots} slots populated"
            if max_b is not None:
                line += f" and the board reports up to {format_gib_and_gb(max_b)} total"
            if rec_add is not None and rec_add > 0:
                line += f", so you can add a stick of up to {format_gib_and_gb(rec_add)}"
            parts.append(line + ".")
            if d.get("flex_mode_warning"):
                parts.append(str(d["flex_mode_warning"]))
        elif upg == "full_slots_replace_only":
            parts.append(f"All {total_slots} memory slots are occupied; upgrading requires replacing existing stick(s).")
        return " ".join(parts)

    @staticmethod
    def _synthesize_storage(bundle: dict[str, Any]) -> str:
        d = bundle.get("details", {})
        disks = [dev for dev in d.get("devices", []) if dev.get("node_type") == "disk"]
        if not disks:
            return "No physical storage disks were detected."
        lines: list[str] = []
        for disk in disks:
            sz = format_gib_and_gb(disk.get("size_bytes")) or "unknown size"
            kind = disk.get("media_kind", "unknown")
            link = f" (PCIe current={disk.get('pcie_current_link')}, max={disk.get('pcie_max_link')})" if disk.get("pcie_max_link") else ""
            smart = f", SMART={disk.get('smart_health')}" if disk.get("smart_health") else ""
            lines.append(f"{disk.get('name')}: {kind}, {sz}, model={disk.get('model') or 'unknown'}{link}{smart}")
        if d.get("root_mount_lineage"):
            enc_flag = d.get("root_is_encrypted")
            if enc_flag is True:
                is_apfs = any("apfs" in str(n).lower() for n in d["root_mount_lineage"])
                enc = "encrypted (FileVault / APFS)" if is_apfs else "encrypted (LUKS/dm-crypt)"
            elif enc_flag is False:
                enc = "unencrypted"
            else:
                enc = "encryption status unavailable"
            lines.append(f"Root (/) lineage: {' -> '.join(d['root_mount_lineage'])} ({enc}, physical media={d.get('root_physical_media')}).")
        return " ".join(lines)

    @staticmethod
    def _synthesize_gpu(bundle: dict[str, Any]) -> str:
        gpus = bundle.get("details", {}).get("gpus", [])
        if not gpus:
            return "No GPU devices were found."
        items: list[str] = []
        for g in gpus:
            desc = f"{g.get('vendor_name') or ''} {g.get('model_name') or g.get('bdf')} ({g.get('role')}, driver={g.get('driver') or 'unknown'})".strip()
            if g.get("vram_total_bytes"):
                desc += f", dedicated VRAM={format_gib_and_gb(g['vram_total_bytes'])}"
            if g.get("gtt_shared_bytes"):
                desc += f", shared memory={format_gib_and_gb(g['gtt_shared_bytes'])}"
            if g.get("runtime_pm_status"):
                desc += f", power_state={g['runtime_pm_status']}"
            items.append(desc)
        warn = " ".join(bundle.get("warnings", []))
        return ("; ".join(items) + (" " + warn if warn else "")).strip()

    @staticmethod
    def _synthesize_cpu(bundle: dict[str, Any]) -> str:
        d = bundle.get("details", {})
        parts = [f"CPU: {d.get('model_name') or 'unknown'} ({d.get('architecture') or 'unknown'})"]
        if d.get("physical_cores") is not None and d.get("logical_threads") is not None:
            parts.append(f"{d['physical_cores']} physical cores / {d['logical_threads']} logical threads")
        if d.get("p_cores") is not None or d.get("e_cores") is not None:
            parts.append(f"hybrid topology: {d.get('p_cores', 0)} P-cores, {d.get('e_cores', 0)} E-cores")
        if d.get("l2_bytes"):
            parts.append(f"L2 cache={d['l2_bytes'] // (1024 * 1024)} MiB")
        if d.get("l3_bytes"):
            parts.append(f"L3 cache={d['l3_bytes'] // (1024 * 1024)} MiB")
        if d.get("cgroup_cpu_quota_cores"):
            parts.append(f"cgroup CPU quota={d['cgroup_cpu_quota_cores']} cores")
        if d.get("load_avg_1m") is not None:
            parts.append(f"load avg (1m/5m/15m)={d['load_avg_1m']:.2f}/{d['load_avg_5m']:.2f}/{d['load_avg_15m']:.2f}")
        return ", ".join(parts) + "."

    @staticmethod
    def _synthesize_power(bundle: dict[str, Any]) -> str:
        d = bundle.get("details", {})
        bats = d.get("batteries", [])
        therms = d.get("thermals", [])
        parts: list[str] = []
        if d.get("ac_online") is True:
            parts.append("Power source: AC Power.")
        elif d.get("ac_online") is False:
            parts.append("Power source: Battery Power.")
        for b in bats:
            b_bits = [f"status={b.get('status') or 'unknown'}"]
            if b.get("charge_pct") is not None:
                b_bits.append(f"charge={b['charge_pct']:.0f}%")
            if b.get("health_pct") is not None:
                b_bits.append(f"health={b['health_pct']}%")
            if b.get("cycle_count") is not None:
                b_bits.append(f"cycles={b['cycle_count']}")
            if b.get("power_now_uw"):
                b_bits.append(f"draw={b['power_now_uw'] / 1_000_000:.2f} W")
            if b.get("time_remaining_min"):
                hrs, mins = divmod(int(b["time_remaining_min"]), 60)
                b_bits.append(f"remaining={hrs}h {mins}m")
            parts.append(f"Battery {b['name']}: {', '.join(b_bits)}")
        if therms:
            top = ", ".join(f"{t['label']}={t['temp_celsius']} C" for t in therms[:4])
            parts.append(f"Thermals: {top}")
        warn = " ".join(bundle.get("warnings", []))
        res = "; ".join(parts) or "No battery or thermal sensors reported."
        return f"{res} {warn}".strip() if warn else res

    @staticmethod
    def _synthesize_network(bundle: dict[str, Any]) -> str:
        ads = bundle.get("details", {}).get("adapters", [])
        if not ads:
            return "No non-loopback network adapters detected."
        return "; ".join(
            f"{a['interface']} ({a['kind']}, driver={a.get('driver') or 'unknown'}, state={a.get('operstate')}, mac={a.get('mac_address') or 'none'})"
            for a in ads
        )

    @staticmethod
    def _synthesize_platform(bundle: dict[str, Any]) -> str:
        d = bundle.get("details", {})
        model = d.get("product_name") or d.get("board_name") or d.get("device_tree_model") or "unknown"
        return (
            f"Platform: {d.get('board_vendor') or ''} {model}, boot={d.get('boot_mode')}, "
            f"firmware={d.get('bios_version') or 'unknown'}, TPM={d.get('tpm_version') if d.get('tpm_present') else 'none'}, "
            f"virtualization={d.get('virtualization') or 'none'}."
        )


LocalAnalyzerClient = MockReplayClient
