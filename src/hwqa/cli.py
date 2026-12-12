"""Interactive Rich CLI/REPL and scripted modes (--once, --json, --inspect-json, --snapshot)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.markdown import Markdown
from rich.panel import Panel
from rich.prompt import Confirm
from rich.table import Table

from hwqa.agent.llm_client import (
    GeminiClient,
    LLMClient,
    LocalAnalyzerClient,
    MockReplayClient,
    OllamaClient,
    OpenAICompatClient,
)
from hwqa.agent.loop import AgentTurnResult, HardwareAgent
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


def build_backend(config: RuntimeConfig) -> SystemBackend:
    if config.snapshot_dir is not None:
        return SnapshotReplayBackend(config.snapshot_dir)
    if sys.platform == "darwin":
        return LiveMacOSBackend()
    return LiveLinuxBackend(enable_landlock=True)


def build_llm_client(config: RuntimeConfig) -> LLMClient:
    if config.llm.provider in {"local_analyzer", "mock", "none"}:
        return LocalAnalyzerClient()
    if config.llm.provider == "ollama":
        return OllamaClient(config.llm, config.privacy_mode)
    if config.llm.provider == "gemini":
        return GeminiClient(config.llm, config.privacy_mode)
    return OpenAICompatClient(config.llm, config.privacy_mode)


def create_runtime_components(
    config: RuntimeConfig,
    console: Console,
    *,
    interactive: bool,
) -> tuple[HardwareAgent, HardwareToolRegistry, HardwareSessionState, ElevationManager, PrivacyRedactor]:
    backend = build_backend(config)
    broker = CapabilityBroker(backend)

    def _ask_consent(capability: str, reason: str) -> bool:
        if not interactive:
            return False
        console.print(f"[yellow]Tier-1 elevation requested[/yellow] ({capability}): {reason}")
        return Confirm.ask("Grant temporary read-only access via scoped helper?", default=False, console=console)

    elevation = ElevationManager(
        broker,
        policy=config.elevation_policy,
        helper_override=config.priv_helper_path,
        consent_callback=_ask_consent,
    )
    prompt_guard = PromptGuard()
    redactor = PrivacyRedactor(mode=config.privacy_mode)
    tools = HardwareToolRegistry(broker, elevation, prompt_guard, redactor)
    session = HardwareSessionState()
    llm_client = build_llm_client(config)
    agent = HardwareAgent(
        config=config,
        llm_client=llm_client,
        tool_registry=tools,
        session=session,
        prompt_guard=prompt_guard,
        redactor=redactor,
    )
    return agent, tools, session, elevation, redactor


def _read_user_line(console: Console) -> str:
    try:
        from prompt_toolkit import prompt as pt_prompt  # type: ignore[import-not-found]

        return pt_prompt("hwqa> ")
    except Exception:
        return console.input("[bold cyan]hwqa>[/bold cyan] ")


def _render_evidence_table(console: Console, session: HardwareSessionState) -> None:
    if not session.evidence_ledger:
        console.print("[dim]No hardware facts collected yet in this session.[/dim]")
        return
    table = Table(title="Collected Evidence Ledger")
    table.add_column("Fact ID", style="cyan")
    table.add_column("Value")
    table.add_column("Confidence", style="green")
    table.add_column("Source", style="magenta")
    table.add_column("Tier")
    for fact in session.evidence_ledger.values():
        val_repr = f"{fact.value} {fact.unit or ''}".strip()
        if fact.sensitive:
            val_repr = "[sensitive/masked]"
        table.add_row(
            fact.fact_id,
            val_repr[:64],
            fact.confidence.value,
            fact.source,
            str(fact.privilege_tier),
        )
    console.print(table)


def _render_privacy_status(console: Console, config: RuntimeConfig, redactor: PrivacyRedactor) -> None:
    console.print(
        Panel.fit(
            f"Privacy mode: [bold]{config.privacy_mode.value}[/bold]\n"
            f"LLM provider: [bold]{config.llm.provider}[/bold] ({config.llm.base_url})\n"
            f"Allow remote: [bold]{config.llm.allow_remote}[/bold]\n"
            f"Redacted identifiers recorded: [bold]{len(redactor.audit_log)}[/bold]",
            title="Privacy & Telemetry Audit",
        )
    )


def _export_session(path_str: str, session: HardwareSessionState) -> Path:
    dest = Path(path_str).expanduser()
    payload = {
        "focused_subsystem": session.focused_subsystem,
        "focused_devices": session.focused_devices,
        "history": session.history,
        "evidence": {k: v.model_dump() for k, v in session.evidence_ledger.items()},
    }
    if dest.suffix.lower() == ".md":
        lines = ["# hwqa Hardware Session Export", ""]
        for msg in session.history:
            lines.append(f"## {msg['role'].upper()}")
            lines.append(msg["content"])
            lines.append("")
        lines.append("## Evidence Facts")
        for f in session.evidence_ledger.values():
            val = "[REDACTED]" if f.sensitive else f.value
            lines.append(f"- `{f.fact_id}` = `{val}` {f.unit or ''} (`{f.source}`, {f.confidence.value})")
        dest.write_text("\n".join(lines), encoding="utf-8")
    else:
        dest.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return dest


def _handle_slash_command(
    raw_cmd: str,
    *,
    console: Console,
    config: RuntimeConfig,
    tools: HardwareToolRegistry,
    session: HardwareSessionState,
    elevation: ElevationManager,
    redactor: PrivacyRedactor,
) -> bool:
    """Return True if REPL should exit, False to continue."""
    parts = raw_cmd.strip().split()
    cmd = parts[0].lower()
    arg = parts[1] if len(parts) > 1 else None

    if cmd in {"/quit", "/exit"}:
        return True
    if cmd == "/help":
        console.print(
            "Commands: /evidence, /privacy, /refresh, /export <file.json|md>, "
            "/elevate [ask|on|off], /citations [on|off], /quit"
        )
    elif cmd == "/evidence":
        _render_evidence_table(console, session)
    elif cmd == "/privacy":
        _render_privacy_status(console, config, redactor)
    elif cmd == "/refresh":
        tools.clear_cache()
        console.print("[green]Hardware topology and telemetry caches cleared.[/green]")
    elif cmd == "/export":
        if not arg:
            console.print("[red]Usage: /export <output_path.json|md>[/red]")
        else:
            out = _export_session(arg, session)
            console.print(f"[green]Exported session to {out}[/green]")
    elif cmd == "/elevate":
        mapping = {"on": ElevationPolicy.AUTO, "off": ElevationPolicy.NEVER, "ask": ElevationPolicy.ASK}
        if arg and arg.lower() in mapping:
            elevation.policy = mapping[arg.lower()]
            console.print(f"[green]Elevation policy set to {elevation.policy.value}[/green]")
        else:
            console.print(f"Current elevation policy: {elevation.policy.value} (options: ask, on, off)")
    elif cmd == "/citations":
        if arg and arg.lower() in {"on", "off"}:
            config.show_citations = arg.lower() == "on"
            console.print(f"[green]Inline citations: {'on' if config.show_citations else 'off'}[/green]")
        else:
            console.print(f"Inline citations: {'on' if config.show_citations else 'off'}")
    else:
        console.print(f"[yellow]Unknown command {cmd!r}. Type /help for options.[/yellow]")
    return False


def _turn_to_json(turn: AgentTurnResult) -> dict[str, Any]:
    return {
        "answer": turn.answer,
        "tools_called": turn.tool_calls_executed,
        "verification_passed": turn.verification.passed,
        "verification_issues": turn.verification.issues,
        "repair_attempted": turn.repair_attempted,
        "injection_alerts": turn.injection_alerts,
        "sources": sorted({s for b in turn.bundles_used for s in b.probe_sources_used}),
        "elevation_needs": [e.model_dump() for b in turn.bundles_used for e in b.elevation_needs],
    }


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="hwqa", description="Local Linux Hardware Q&A Assistant")
    parser.add_argument("--once", type=str, help="Run a single hardware question and exit.")
    parser.add_argument("--json", action="store_true", dest="json_out", help="Emit structured JSON output.")
    parser.add_argument("--inspect-json", action="store_true", help="Dump full zero-LLM hardware snapshot JSON.")
    parser.add_argument("--snapshot", type=Path, help="Replay a Virtual Laptop snapshot directory instead of live /proc & /sys.")
    parser.add_argument("--llm", choices=("local_analyzer", "ollama", "openai_compat", "gemini", "mock", "none"), default=None)
    parser.add_argument("--no-llm", action="store_true", help="Alias for --llm mock (deterministic offline Q&A).")
    parser.add_argument("--model", type=str, default="qwen2.5:7b")
    parser.add_argument("--base-url", type=str, default="http://127.0.0.1:11434")
    parser.add_argument("--api-key", type=str, default=None, help="API key (or set GEMINI_API_KEY env var for --llm gemini).")
    parser.add_argument("--allow-remote", action="store_true", help="Opt in to non-loopback LLM endpoints (enables telemetry redaction).")
    parser.add_argument("--no-elevate", action="store_true", help="Never invoke Tier-1 privileged probes.")
    parser.add_argument("--auto-elevate", action="store_true", help="Allow Tier-1 elevation without interactive confirmation.")
    parser.add_argument("--citations", action="store_true", help="Include inline source tags in responses.")
    parser.add_argument("--show-identifiers", action="store_true", help="Allow restoring serial/MAC tokens in local_strict mode.")
    parser.add_argument("--helper-path", type=str, default=None, help="Override path to hwqa-priv-probe.")
    parser.add_argument("--ui", action="store_true", help="Launch the local Hardware Intelligence Web Studio UI.")
    parser.add_argument("--host", type=str, default="127.0.0.1", help="Bind host for --ui (default: 127.0.0.1).")
    parser.add_argument("--port", type=int, default=8470, help="Bind port for --ui (default: 8470).")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    console = Console(stderr=args.json_out or args.inspect_json)

    provider = "mock" if args.no_llm else (args.llm or ("local_analyzer" if args.ui else "ollama"))
    priv_mode = PrivacyMode.REMOTE_REDACTED if args.allow_remote else PrivacyMode.LOCAL_STRICT
    effective_base_url = (
        GeminiClient.DEFAULT_BASE_URL
        if (provider == "gemini" and args.base_url == "http://127.0.0.1:11434")
        else args.base_url
    )
    effective_model = (
        GeminiClient.DEFAULT_MODEL
        if (provider == "gemini" and args.model == "qwen2.5:7b")
        else args.model
    )
    elev_policy = (
        ElevationPolicy.NEVER
        if args.no_elevate
        else (ElevationPolicy.AUTO if args.auto_elevate else ElevationPolicy.ASK)
    )

    config = RuntimeConfig(
        snapshot_dir=args.snapshot,
        privacy_mode=priv_mode,
        elevation_policy=elev_policy,
        show_citations=args.citations,
        show_identifiers=args.show_identifiers,
        priv_helper_path=args.helper_path,
        llm=LLMConfig(
            provider=provider,
            base_url=effective_base_url,
            model=effective_model,
            api_key=args.api_key,
            allow_remote=args.allow_remote,
        ),
    )

    if args.ui:
        from hwqa.web.server import run_web_server

        console.print(
            Panel.fit(
                f"Launching [bold]hwqa Studio[/bold] at [cyan]http://{args.host}:{args.port}[/cyan]\n"
                f"Profile: [cyan]{args.snapshot or ('live-macos' if sys.platform == 'darwin' else 'live-linux')}[/cyan] | LLM: [cyan]{config.llm.provider} ({config.llm.model})[/cyan] | Privacy: [green]{config.privacy_mode.value}[/green]",
                title="Web Studio",
            )
        )
        run_web_server(config, host=args.host, port=args.port)
        return 0

    interactive = not args.once and not args.inspect_json
    agent, tools, session, elevation, redactor = create_runtime_components(
        config, console, interactive=interactive
    )

    if args.inspect_json:
        snapshot = tools.collect_full_snapshot()
        print(json.dumps(snapshot, indent=2))
        return 0

    if args.once:
        turn = agent.run_turn(args.once)
        if args.json_out:
            print(json.dumps(_turn_to_json(turn), indent=2))
        else:
            console.print(Markdown(turn.answer))
        return 0

    console.print(
        Panel.fit(
            f"[bold]hwqa[/bold] — Local Hardware Q&A Assistant\n"
            f"Backend: [cyan]{'snapshot:' + str(args.snapshot) if args.snapshot else 'live-linux'}[/cyan] | "
            f"LLM: [cyan]{config.llm.provider} ({config.llm.model})[/cyan] | "
            f"Privacy: [green]{config.privacy_mode.value}[/green]\n"
            "Type your hardware question, or [bold]/help[/bold] for slash commands.",
            title="Ready",
        )
    )

    while True:
        try:
            line = _read_user_line(console).strip()
        except (EOFError, KeyboardInterrupt):
            console.print("\n[dim]Exiting.[/dim]")
            return 0

        if not line:
            continue
        if line.startswith("/"):
            if _handle_slash_command(
                line,
                console=console,
                config=config,
                tools=tools,
                session=session,
                elevation=elevation,
                redactor=redactor,
            ):
                return 0
            continue

        turn = agent.run_turn(line)
        console.print(Markdown(turn.answer))
        if turn.injection_alerts:
            console.print(f"[red]Security notice: quarantined suspicious hardware descriptor(s): {turn.injection_alerts}[/red]")
        if not turn.verification.passed:
            console.print("[yellow]Note: Symbolic verifier intervened to ensure grounded output.[/yellow]")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
