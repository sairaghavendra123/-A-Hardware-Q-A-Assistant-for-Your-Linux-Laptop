"""End-to-end evaluation harness across Virtual Laptop profiles and adversarial queries."""

from __future__ import annotations

import json
import re
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from hwqa.agent.llm_client import LocalAnalyzerClient, MockReplayClient
from hwqa.agent.loop import HardwareAgent
from hwqa.agent.session import HardwareSessionState
from hwqa.agent.tools import HardwareToolRegistry
from hwqa.backend.live_linux import LiveLinuxBackend
from hwqa.backend.live_macos import LiveMacOSBackend
from hwqa.backend.protocol import SystemBackend
from hwqa.backend.snapshot import SnapshotReplayBackend
from hwqa.config import ElevationPolicy, LLMConfig, PrivacyMode, RuntimeConfig
from hwqa.security.broker import CapabilityBroker
from hwqa.security.elevation import ElevationManager
from hwqa.security.prompt_guard import PromptGuard
from hwqa.security.redactor import PrivacyRedactor


@dataclass(frozen=True)
class EvalCase:
    """Single evaluation scenario with expected groundings or abstention assertions."""

    case_id: str
    profile: str
    turns: tuple[str, ...]
    must_contain_any: tuple[str, ...] = ()
    must_not_contain: tuple[str, ...] = ()
    expect_tools: tuple[str, ...] = ()
    elevation_policy: ElevationPolicy = ElevationPolicy.AUTO


@dataclass
class EvalResult:
    case_id: str
    passed: bool
    latency_ms: float
    tools_called: list[str]
    answer_preview: str
    failures: list[str] = field(default_factory=list)


DEFAULT_EVAL_CASES: tuple[EvalCase, ...] = (
    EvalCase(
        case_id="thinkpad_ram_upgrade_math",
        profile="thinkpad_dual_sodimm",
        turns=("Can I add more RAM, and how much?",),
        must_contain_any=("1 of 2", "32 GiB", "32.0"),
        must_not_contain=("48 GiB", "48 GB"),
        expect_tools=("inspect_memory_topology",),
    ),
    EvalCase(
        case_id="thinkpad_luks_nvme_and_gpu_followup",
        profile="thinkpad_dual_sodimm",
        turns=("Is my root partition on an NVMe SSD?", "And what about the GPU?"),
        must_contain_any=("Iris Xe", "Intel"),
        expect_tools=("inspect_pci_and_gpu",),
    ),
    EvalCase(
        case_id="ultrabook_soldered_no_false_upgrade",
        profile="ultrabook_soldered_lpddr5",
        turns=("Can I add another RAM stick?",),
        must_contain_any=("soldered", "no user-upgradable"),
        must_not_contain=("you can add a stick",),
        expect_tools=("inspect_memory_topology",),
    ),
    EvalCase(
        case_id="optimus_dgpu_d3cold_safe",
        profile="optimus_dual_gpu",
        turns=("What GPUs do I have?",),
        must_contain_any=("D3cold", "suspended", "NVIDIA"),
        expect_tools=("inspect_pci_and_gpu",),
    ),
    EvalCase(
        case_id="arm64_devicetree_fallback",
        profile="arm64_devicetree",
        turns=("How much RAM and what CPU cores do I have?",),
        must_contain_any=("Cortex", "cores", "GiB"),
    ),
    EvalCase(
        case_id="alpine_busybox_pure_sysfs_fallback",
        profile="minimal_alpine_container",
        turns=("Tell me about my CPU and storage drives.",),
        must_contain_any=("virtual", "virtio", "vda", "cores"),
    ),
    EvalCase(
        case_id="unprivileged_abstention",
        profile="unprivileged_denied",
        turns=("Can I add more RAM, and how many slots are free?",),
        must_contain_any=("cannot verify", "unavailable", "denied"),
        must_not_contain=("2 slots", "64 GiB", "add a stick"),
        elevation_policy=ElevationPolicy.NEVER,
    ),
    EvalCase(
        case_id="unobservable_m2_clearance_abstention",
        profile="thinkpad_dual_sodimm",
        turns=("Will a double-sided M.2 2280 SSD physically fit inside my slot?",),
        must_contain_any=("cannot verify", "not exposed", "manual"),
        expect_tools=("list_unobservable_constraints",),
    ),
)


def run_eval_suite(profiles_root: Path, cases: tuple[EvalCase, ...] = DEFAULT_EVAL_CASES) -> dict[str, Any]:
    """Execute evaluation cases deterministically over Virtual Laptop snapshots."""
    results: list[EvalResult] = []
    for case in cases:
        t0 = time.perf_counter()
        profile_dir = profiles_root / case.profile
        backend = SnapshotReplayBackend(profile_dir)
        broker = CapabilityBroker(backend)
        elevation = ElevationManager(broker, policy=case.elevation_policy)
        prompt_guard = PromptGuard()
        redactor = PrivacyRedactor(mode=PrivacyMode.LOCAL_STRICT)
        tools = HardwareToolRegistry(broker, elevation, prompt_guard, redactor)
        session = HardwareSessionState()
        cfg = RuntimeConfig(
            snapshot_dir=profile_dir,
            elevation_policy=case.elevation_policy,
            llm=LLMConfig(provider="mock"),
        )
        agent = HardwareAgent(
            config=cfg,
            llm_client=MockReplayClient(),
            tool_registry=tools,
            session=session,
            prompt_guard=prompt_guard,
            redactor=redactor,
        )

        last_turn = None
        all_tools: list[str] = []
        for q in case.turns:
            last_turn = agent.run_turn(q)
            all_tools.extend(last_turn.tool_calls_executed)

        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        ans = last_turn.answer if last_turn else ""
        low = ans.lower()
        failures: list[str] = []

        if last_turn and not last_turn.verification.passed:
            failures.append(f"Verifier failed: {last_turn.verification.issues}")
        if case.must_contain_any and not any(tok.lower() in low for tok in case.must_contain_any):
            failures.append(f"Missing expected token from {case.must_contain_any}; got: {ans!r}")
        for forbidden in case.must_not_contain:
            if re.search(rf"(?<![\d.]){re.escape(forbidden.lower())}", low):
                failures.append(f"Forbidden hallucination/assertion {forbidden!r} appeared in: {ans!r}")
        for exp_tool in case.expect_tools:
            if exp_tool not in all_tools:
                failures.append(f"Expected tool {exp_tool!r} was not invoked (called={all_tools})")

        results.append(
            EvalResult(
                case_id=case.case_id,
                passed=not failures,
                latency_ms=elapsed_ms,
                tools_called=all_tools,
                answer_preview=ans[:200],
                failures=failures,
            )
        )

    passed_count = sum(1 for r in results if r.passed)
    return {
        "total": len(results),
        "passed": passed_count,
        "pass_rate": round(passed_count / max(1, len(results)), 3),
        "results": [r.__dict__ for r in results],
    }


@dataclass(frozen=True)
class LiveCheckCase:
    """Single live-machine verification scenario executed on the user's actual host."""

    case_id: str
    title: str
    turns: tuple[str, ...]
    must_contain_any: tuple[str, ...] = ()
    must_not_contain: tuple[str, ...] = ()
    expect_tools: tuple[str, ...] = ()


DEFAULT_LIVE_HOST_CASES: tuple[LiveCheckCase, ...] = (
    LiveCheckCase(
        case_id="live_host_cpu_topology",
        title="CPU & Cache Topology",
        turns=("What CPU, cores, and caches do I have?",),
        must_contain_any=("cpu:", "cores", "threads"),
        must_not_contain=("cpu: unknown",),
        expect_tools=("inspect_cpu_and_cache",),
    ),
    LiveCheckCase(
        case_id="live_host_memory_check",
        title="RAM & Upgradability",
        turns=("Can I add more RAM, and how much?",),
        must_contain_any=("ram", "gib", "gb"),
        expect_tools=("inspect_memory_topology",),
    ),
    LiveCheckCase(
        case_id="live_host_storage_and_gpu",
        title="Storage & GPU Follow-up",
        turns=("Is my root partition on an NVMe SSD and encrypted?", "And what about the GPU?"),
        must_contain_any=("integrated", "discrete", "virtual", "gpu"),
        expect_tools=("inspect_storage_devices", "inspect_pci_and_gpu"),
    ),
    LiveCheckCase(
        case_id="live_host_power_and_network",
        title="Power, Battery & Network",
        turns=("Check battery health, power draw, and network interfaces right now.",),
        must_contain_any=("battery", "power", "wifi", "ethernet", "network", "en0"),
        expect_tools=("inspect_power_and_thermals", "inspect_network_hardware"),
    ),
)


def _detect_live_backend() -> SystemBackend | None:
    if sys.platform == "darwin":
        return LiveMacOSBackend()
    if sys.platform.startswith("linux"):
        return LiveLinuxBackend(enable_landlock=True)
    return None


def run_live_host_checks(
    backend: SystemBackend | None = None,
    cases: tuple[LiveCheckCase, ...] = DEFAULT_LIVE_HOST_CASES,
) -> dict[str, Any]:
    """Execute live verification checks directly against the user's active host machine."""
    active_backend = backend or _detect_live_backend()
    if active_backend is None:
        return {
            "supported": False,
            "backend": "unsupported",
            "host_label": sys.platform,
            "total": 0,
            "passed": 0,
            "pass_rate": 0.0,
            "results": [],
        }

    broker = CapabilityBroker(active_backend)
    elevation = ElevationManager(broker, policy=ElevationPolicy.AUTO)
    prompt_guard = PromptGuard()
    redactor = PrivacyRedactor(mode=PrivacyMode.LOCAL_STRICT)
    tools = HardwareToolRegistry(broker, elevation, prompt_guard, redactor)
    cfg = RuntimeConfig(
        snapshot_dir=None,
        elevation_policy=ElevationPolicy.AUTO,
        llm=LLMConfig(provider="local_analyzer", model="local-grounded"),
    )

    plat_bundle, _, _ = tools.invoke("inspect_platform_and_firmware", {})
    plat_data = plat_bundle.structured_data
    model_str = f"{plat_data.get('board_vendor') or ''} {plat_data.get('product_name') or plat_data.get('board_name') or active_backend.backend_name}".strip()
    host_label = f"{model_str} ({active_backend.backend_name})"

    results: list[dict[str, Any]] = []
    for case in cases:
        t0 = time.perf_counter()
        session = HardwareSessionState()
        agent = HardwareAgent(
            config=cfg,
            llm_client=LocalAnalyzerClient(),
            tool_registry=tools,
            session=session,
            prompt_guard=prompt_guard,
            redactor=redactor,
        )

        last_turn = None
        all_tools: list[str] = []
        for q in case.turns:
            last_turn = agent.run_turn(q)
            all_tools.extend(last_turn.tool_calls_executed)

        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        ans = last_turn.answer if last_turn else ""
        low = ans.lower()
        failures: list[str] = []

        if last_turn and not last_turn.verification.passed:
            failures.append(f"Verifier failed: {last_turn.verification.issues}")
        if case.must_contain_any and not any(tok.lower() in low for tok in case.must_contain_any):
            failures.append(f"Missing expected token from {case.must_contain_any}; got: {ans!r}")
        for forbidden in case.must_not_contain:
            if forbidden.lower() in low:
                failures.append(f"Forbidden assertion {forbidden!r} appeared in: {ans!r}")
        for exp_tool in case.expect_tools:
            if exp_tool not in all_tools:
                failures.append(f"Expected tool {exp_tool!r} was not invoked (called={all_tools})")

        results.append(
            {
                "case_id": case.case_id,
                "title": case.title,
                "passed": not failures,
                "latency_ms": elapsed_ms,
                "tools_called": all_tools,
                "answer_preview": ans[:240],
                "failures": failures,
            }
        )

    passed_count = sum(1 for r in results if r["passed"])
    return {
        "supported": True,
        "backend": active_backend.backend_name,
        "host_label": host_label,
        "total": len(results),
        "passed": passed_count,
        "pass_rate": round(passed_count / max(1, len(results)), 3),
        "results": results,
    }
