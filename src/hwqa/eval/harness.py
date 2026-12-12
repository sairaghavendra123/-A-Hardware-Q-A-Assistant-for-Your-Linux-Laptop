"""End-to-end evaluation harness across Virtual Laptop profiles and adversarial queries."""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from hwqa.agent.llm_client import MockReplayClient
from hwqa.agent.loop import HardwareAgent
from hwqa.agent.session import HardwareSessionState
from hwqa.agent.tools import HardwareToolRegistry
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
