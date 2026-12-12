"""Integration tests for 3-tier tool parser, verifier repair, multi-turn cache, CLI, and eval suite."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from hwqa import cli
from hwqa.agent.llm_client import LLMResponse, ToolCallRequest, parse_tool_calls_3tier
from hwqa.agent.loop import HardwareAgent
from hwqa.agent.session import HardwareSessionState
from hwqa.agent.tools import HardwareToolRegistry
from hwqa.agent.verifier import SymbolicVerifier
from hwqa.backend.snapshot import SnapshotReplayBackend
from hwqa.config import ElevationPolicy, LLMConfig, PrivacyMode, RuntimeConfig
from hwqa.eval.harness import run_eval_suite
from hwqa.security.broker import CapabilityBroker
from hwqa.security.elevation import ElevationManager
from hwqa.security.prompt_guard import PromptGuard
from hwqa.security.redactor import PrivacyRedactor

PROFILES = ROOT / "tests" / "fixtures" / "profiles"


class _HallucinatingThenRepairingLLM:
    """Test double that initially hallucinates 48 GB slot math, then fixes after repair prompt."""

    def __init__(self) -> None:
        self.calls = 0

    def chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
        *,
        force_json_schema: bool = False,
    ) -> LLMResponse:
        self.calls += 1
        if self.calls == 1:
            return LLMResponse(
                content="",
                tool_calls=[ToolCallRequest(call_id="c1", name="inspect_memory_topology", arguments={})],
            )
        if self.calls == 2:
            # Intentional slot-math hallucination: 64 - 16 = 48 GB in 1 remaining slot!
            return LLMResponse(
                content="You have 16 GiB in 1 of 2 slots. The board supports 64 GiB, so you can add a stick of 48 GB."
            )
        return LLMResponse(
            content="You have 16 GiB in 1 of 2 slots. The board supports up to 64 GiB total (32 GiB per slot), so you can add a stick of up to 32 GiB."
        )


class TestAgentVerifierAndEval(unittest.TestCase):
    def test_3tier_tool_parser(self) -> None:
        c1, e1 = parse_tool_calls_3tier(
            native_tool_calls=[{"id": "1", "function": {"name": "inspect_cpu_and_cache", "arguments": '{"include_per_core_freq": false}'}}],
            content="",
        )
        self.assertIsNone(e1)
        self.assertEqual(c1[0].name, "inspect_cpu_and_cache")

        c2, e2 = parse_tool_calls_3tier(
            native_tool_calls=None,
            content='<tool_call>{"name": "inspect_pci_and_gpu", "arguments": {"device_class": "gpu"}}</tool_call>',
        )
        self.assertIsNone(e2)
        self.assertEqual(c2[0].arguments["device_class"], "gpu")

        c3, e3 = parse_tool_calls_3tier(
            native_tool_calls=[{"id": "1", "function": {"name": "inspect_memory_topology", "arguments": "{bad json"}}],
            content="",
        )
        self.assertEqual(c3, [])
        self.assertIsNotNone(e3)

    def test_verifier_repair_pass_fixes_slot_math_hallucination(self) -> None:
        profile_dir = PROFILES / "thinkpad_dual_sodimm"
        backend = SnapshotReplayBackend(profile_dir)
        broker = CapabilityBroker(backend)
        elev = ElevationManager(broker, policy=ElevationPolicy.AUTO)
        guard = PromptGuard()
        redactor = PrivacyRedactor(mode=PrivacyMode.LOCAL_STRICT)
        tools = HardwareToolRegistry(broker, elev, guard, redactor)
        session = HardwareSessionState()
        agent = HardwareAgent(
            config=RuntimeConfig(snapshot_dir=profile_dir, elevation_policy=ElevationPolicy.AUTO, llm=LLMConfig(provider="mock")),
            llm_client=_HallucinatingThenRepairingLLM(),
            tool_registry=tools,
            session=session,
            prompt_guard=guard,
            redactor=redactor,
            verifier=SymbolicVerifier(),
        )
        turn = agent.run_turn("Can I add more RAM, and how much?")
        self.assertTrue(turn.repair_attempted)
        self.assertTrue(turn.verification.passed)
        self.assertIn("32 GiB", turn.answer)
        self.assertNotIn("48 GB", turn.answer)

    def test_volatility_cache_and_temporal_bypass(self) -> None:
        backend = SnapshotReplayBackend(PROFILES / "thinkpad_dual_sodimm")
        broker = CapabilityBroker(backend)
        elev = ElevationManager(broker, policy=ElevationPolicy.AUTO)
        tools = HardwareToolRegistry(broker, elev, PromptGuard(), PrivacyRedactor())

        b1, _, _ = tools.invoke("inspect_platform_and_firmware", {})
        b2, _, _ = tools.invoke("inspect_platform_and_firmware", {})
        self.assertIs(b1, b2)  # STATIC_BOOT cached

        t1, _, _ = tools.invoke("inspect_power_and_thermals", {})
        t2, _, _ = tools.invoke("inspect_power_and_thermals", {})
        self.assertIsNot(t1, t2)  # LIVE_0S never cached

        session = HardwareSessionState()
        self.assertTrue(session.should_force_refresh("Check CPU temperature right now"))
        self.assertFalse(session.should_force_refresh("What is my CPU model?"))

    def test_full_virtual_laptop_eval_suite(self) -> None:
        report = run_eval_suite(PROFILES)
        self.assertEqual(report["passed"], report["total"], msg=json.dumps(report, indent=2))

    def test_cli_once_json_and_inspect_json(self) -> None:
        import contextlib
        import io

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cli.main(
                [
                    "--snapshot",
                    str(PROFILES / "thinkpad_dual_sodimm"),
                    "--llm",
                    "mock",
                    "--auto-elevate",
                    "--once",
                    "Can I add more RAM?",
                    "--json",
                ]
            )
        self.assertEqual(rc, 0)
        parsed = json.loads(buf.getvalue())
        self.assertTrue(parsed["verification_passed"])
        self.assertIn("32 GiB", parsed["answer"])

        buf2 = io.StringIO()
        with contextlib.redirect_stdout(buf2):
            rc2 = cli.main(
                ["--snapshot", str(PROFILES / "minimal_alpine_container"), "--inspect-json"]
            )
        self.assertEqual(rc2, 0)
        snap = json.loads(buf2.getvalue())
        self.assertIn("inspect_cpu_and_cache", snap)
        self.assertIn("inspect_storage_devices", snap)


if __name__ == "__main__":
    unittest.main()
