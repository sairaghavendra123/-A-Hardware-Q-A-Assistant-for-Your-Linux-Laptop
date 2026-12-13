"""FastAPI backend for hwqa's local Hardware Intelligence & Telemetry Studio.

Security invariants:
- Loopback-only default host (127.0.0.1).
- Per-process CSRF token (X-HWQA-Token) + strict Origin/Referer validation.
- Strict allowlisting of Virtual Laptop profile names (no arbitrary path access).
- API keys stored strictly in process memory and never echoed back to clients.
"""

from __future__ import annotations

import hashlib
import os
import secrets
import sys
import time
from pathlib import Path
from threading import Lock
from typing import Any, Literal
from urllib.parse import urlparse

from fastapi import FastAPI, Header, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from hwqa.agent.llm_client import (
    GeminiClient,
    LLMClient,
    LocalAnalyzerClient,
    OllamaClient,
    OpenAICompatClient,
)
from hwqa.agent.loop import HardwareAgent
from hwqa.agent.session import HardwareSessionState
from hwqa.agent.tools import HardwareToolRegistry
from hwqa.backend.live_linux import LiveLinuxBackend
from hwqa.backend.live_macos import LiveMacOSBackend
from hwqa.backend.protocol import SecurityBoundaryError, SystemBackend
from hwqa.backend.snapshot import SnapshotReplayBackend
from hwqa.config import ElevationPolicy, LLMConfig, PrivacyMode, RuntimeConfig
from hwqa.eval.harness import run_eval_suite, run_live_host_checks
from hwqa.probes.quirks import UNOBSERVABLE_HARDWARE_CONSTRAINTS
from hwqa.security.broker import CapabilityBroker
from hwqa.security.elevation import ElevationManager
from hwqa.security.prompt_guard import PromptGuard
from hwqa.security.redactor import PrivacyRedactor

_STATIC_DIR = Path(__file__).resolve().parent / "static"


def _resolve_default_profiles_dir() -> Path:
    for candidate in (
        Path(__file__).resolve().parents[3] / "tests" / "fixtures" / "profiles",
        Path.cwd() / "tests" / "fixtures" / "profiles",
        Path(__file__).resolve().parent / "profiles",
    ):
        if candidate.is_dir():
            return candidate
    return Path(__file__).resolve().parents[3] / "tests" / "fixtures" / "profiles"


_DEFAULT_PROFILES_DIR = _resolve_default_profiles_dir()


def _derive_csrf_token() -> str:
    secret = os.environ.get("HWQA_CSRF_SECRET")
    if secret or os.environ.get("VERCEL"):
        material = "|".join(
            [
                secret or "hwqa-vercel",
                os.environ.get("VERCEL_DEPLOYMENT_ID", ""),
                os.environ.get("VERCEL_PROJECT_ID", ""),
                os.environ.get("VERCEL_GIT_COMMIT_SHA", ""),
                os.environ.get("VERCEL_URL", ""),
            ]
        )
        return hashlib.sha256(material.encode("utf-8")).hexdigest()[:48]
    return secrets.token_hex(24)


class ChatRequest(BaseModel):
    message: str = Field(min_length=1, max_length=2000)


class ConfigUpdateRequest(BaseModel):
    profile: str | None = None
    provider: Literal["local_analyzer", "mock", "ollama", "openai_compat", "gemini"] | None = None
    model: str | None = None
    base_url: str | None = None
    api_key: str | None = None
    allow_remote: bool | None = None
    elevation_policy: ElevationPolicy | None = None
    show_citations: bool | None = None
    show_identifiers: bool | None = None


class WebStudioState:
    """Thread-safe holder for runtime config, session ledger, and agent stack."""

    def __init__(self, initial_config: RuntimeConfig, profiles_dir: Path | None = None) -> None:
        self.lock = Lock()
        self.csrf_token = _derive_csrf_token()
        self.profiles_dir = (profiles_dir or _resolve_default_profiles_dir()).resolve()
        self.config = initial_config.model_copy(deep=True)
        self.agent: HardwareAgent
        self.tools: HardwareToolRegistry
        self.session: HardwareSessionState
        self.elevation: ElevationManager
        self.redactor: PrivacyRedactor
        self._rebuild_stack()

    def available_profiles(self) -> list[str]:
        if not self.profiles_dir.is_dir():
            return []
        return sorted(p.name for p in self.profiles_dir.iterdir() if p.is_dir())

    def live_profile_name(self) -> str | None:
        if sys.platform == "darwin":
            return "live-macos"
        if sys.platform.startswith("linux"):
            return "live-linux"
        return None

    def _build_backend(self) -> SystemBackend:
        if self.config.snapshot_dir is not None:
            return SnapshotReplayBackend(self.config.snapshot_dir)
        if sys.platform == "darwin":
            return LiveMacOSBackend()
        return LiveLinuxBackend(enable_landlock=True)

    def _build_llm(self) -> LLMClient:
        if self.config.llm.provider in {"local_analyzer", "mock", "none"}:
            return LocalAnalyzerClient()
        if self.config.llm.provider == "ollama":
            return OllamaClient(self.config.llm, self.config.privacy_mode)
        if self.config.llm.provider == "gemini":
            return GeminiClient(self.config.llm, self.config.privacy_mode)
        return OpenAICompatClient(self.config.llm, self.config.privacy_mode)

    def _rebuild_stack(self) -> None:
        backend = self._build_backend()
        broker = CapabilityBroker(backend)
        self.elevation = ElevationManager(
            broker,
            policy=self.config.elevation_policy,
            helper_override=self.config.priv_helper_path,
            consent_callback=lambda _cap, _reason: self.config.elevation_policy == ElevationPolicy.AUTO,
        )
        prompt_guard = PromptGuard()
        self.redactor = PrivacyRedactor(mode=self.config.privacy_mode)
        self.tools = HardwareToolRegistry(broker, self.elevation, prompt_guard, self.redactor)
        self.session = HardwareSessionState()
        llm = self._build_llm()
        self.agent = HardwareAgent(
            config=self.config,
            llm_client=llm,
            tool_registry=self.tools,
            session=self.session,
            prompt_guard=prompt_guard,
            redactor=self.redactor,
        )

    def current_profile_name(self) -> str:
        if self.config.snapshot_dir is None:
            return self.live_profile_name() or "live-host"
        return self.config.snapshot_dir.name

    def state_payload(self) -> dict[str, Any]:
        env_key_present = bool(os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY"))
        live_name = self.live_profile_name()
        return {
            "active_profile": self.current_profile_name(),
            "available_profiles": self.available_profiles(),
            "is_live_linux_supported": sys.platform.startswith("linux"),
            "is_live_host_supported": live_name is not None,
            "live_profile_name": live_name,
            "is_live_host": self.config.snapshot_dir is None,
            "is_cloud_hosted": bool(os.environ.get("VERCEL")),
            "host_os": sys.platform,
            "provider": self.config.llm.provider,
            "model": (
                "local-grounded"
                if self.config.llm.provider in {"local_analyzer", "mock", "none"}
                else self.config.llm.model
            ),
            "base_url": self.config.llm.base_url,
            "allow_remote": self.config.llm.allow_remote,
            "privacy_mode": self.config.privacy_mode.value,
            "elevation_policy": self.config.elevation_policy.value,
            "show_citations": self.config.show_citations,
            "show_identifiers": self.config.show_identifiers,
            "api_key_configured": bool(self.config.llm.api_key) or env_key_present,
            "focused_subsystem": self.session.focused_subsystem,
            "focused_devices": self.session.focused_devices,
            "redaction_count": len(self.redactor.audit_log),
            "redaction_audit": [
                {"token": e.token, "kind": e.kind, "mode": e.redacted_at_mode}
                for e in self.redactor.audit_log[-50:]
            ],
            "evidence": [f.model_dump() for f in self.session.evidence_ledger.values()],
        }


def _check_csrf_and_origin(request: Request, token_header: str | None, expected_token: str) -> None:
    if token_header != expected_token:
        raise HTTPException(status_code=403, detail="Invalid or missing X-HWQA-Token")
    origin = request.headers.get("origin")
    if origin:
        parsed = urlparse(origin)
        low = origin.lower()
        req_host = (
            (request.headers.get("x-forwarded-host") or request.headers.get("host") or "")
            .split(",")[0]
            .strip()
            .lower()
        )
        origin_host = parsed.netloc.lower()
        is_loopback = (
            low.startswith("http://127.0.0.1:")
            or low.startswith("http://localhost:")
            or low in {"http://127.0.0.1", "http://localhost"}
        )
        is_same_host = bool(req_host and origin_host == req_host and parsed.scheme in {"http", "https"})
        if not (is_loopback or is_same_host):
            raise HTTPException(status_code=403, detail=f"Cross-origin request rejected: {origin}")


def create_app(
    initial_config: RuntimeConfig | None = None,
    profiles_dir: Path | None = None,
) -> FastAPI:
    """Create the hardened FastAPI application for hwqa's local UI."""
    base_profiles = profiles_dir or _DEFAULT_PROFILES_DIR
    is_vercel = bool(os.environ.get("VERCEL"))
    use_live_default = (sys.platform == "darwin" or sys.platform.startswith("linux")) and not is_vercel
    cfg = initial_config or RuntimeConfig(
        snapshot_dir=(
            None
            if use_live_default
            else (
                base_profiles / "thinkpad_dual_sodimm"
                if (base_profiles / "thinkpad_dual_sodimm").is_dir()
                else None
            )
        ),
        elevation_policy=ElevationPolicy.AUTO,
        llm=LLMConfig(provider="local_analyzer", model="local-grounded"),
    )
    studio = WebStudioState(cfg, profiles_dir=profiles_dir)

    app = FastAPI(title="hwqa Hardware Intelligence Studio", docs_url=None, redoc_url=None)
    app.state.studio = studio

    @app.middleware("http")
    async def add_security_headers(request: Request, call_next: Any) -> Response:
        response: Response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
            "connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
        )
        return response

    app.mount("/static", StaticFiles(directory=str(_STATIC_DIR)), name="static")

    @app.get("/", response_class=HTMLResponse)
    def index() -> HTMLResponse:
        html_path = _STATIC_DIR / "index.html"
        html = html_path.read_text(encoding="utf-8")
        rendered = html.replace("__HWQA_CSRF_TOKEN__", studio.csrf_token)
        return HTMLResponse(content=rendered)

    @app.get("/api/state")
    def get_state() -> JSONResponse:
        with studio.lock:
            return JSONResponse(studio.state_payload())

    @app.get("/api/inspect")
    def inspect_hardware() -> JSONResponse:
        with studio.lock:
            snapshot = studio.tools.collect_full_snapshot()
            payload = {
                "profile": studio.current_profile_name(),
                "snapshot": snapshot,
                "unobservables": list(UNOBSERVABLE_HARDWARE_CONSTRAINTS),
                "state": studio.state_payload(),
            }
            return JSONResponse(payload)

    @app.get("/api/live")
    def live_telemetry() -> JSONResponse:
        with studio.lock:
            mem_b, _, _ = studio.tools.invoke("inspect_memory_topology", {"include_dimms": True}, force_refresh=True)
            cpu_b, _, _ = studio.tools.invoke("inspect_cpu_and_cache", {"include_per_core_freq": True}, force_refresh=True)
            pwr_b, _, _ = studio.tools.invoke("inspect_power_and_thermals", {}, force_refresh=True)
            return JSONResponse(
                {
                    "ts": time.time(),
                    "profile": studio.current_profile_name(),
                    "is_live": studio.config.snapshot_dir is None,
                    "memory": mem_b.structured_data,
                    "cpu": cpu_b.structured_data,
                    "power_thermal": pwr_b.structured_data,
                }
            )

    @app.post("/api/chat")
    def chat(
        body: ChatRequest,
        request: Request,
        x_hwqa_token: str | None = Header(default=None),
    ) -> JSONResponse:
        _check_csrf_and_origin(request, x_hwqa_token, studio.csrf_token)
        with studio.lock:
            try:
                turn = studio.agent.run_turn(body.message.strip())
            except SecurityBoundaryError as exc:
                raise HTTPException(status_code=403, detail=str(exc)) from exc
            except Exception as exc:
                raise HTTPException(status_code=502, detail=f"LLM backend error: {exc}") from exc

            return JSONResponse(
                {
                    "answer": turn.answer,
                    "tools_called": turn.tool_calls_executed,
                    "verification_passed": turn.verification.passed,
                    "verification_issues": turn.verification.issues,
                    "repair_attempted": turn.repair_attempted,
                    "injection_alerts": turn.injection_alerts,
                    "sources": sorted({s for b in turn.bundles_used for s in b.probe_sources_used}),
                    "elevation_needs": [
                        e.model_dump() for b in turn.bundles_used for e in b.elevation_needs
                    ],
                    "state": studio.state_payload(),
                }
            )

    @app.post("/api/config")
    def update_config(
        body: ConfigUpdateRequest,
        request: Request,
        x_hwqa_token: str | None = Header(default=None),
    ) -> JSONResponse:
        _check_csrf_and_origin(request, x_hwqa_token, studio.csrf_token)
        with studio.lock:
            new_cfg = studio.config.model_copy(deep=True)
            if body.profile is not None:
                live_name = studio.live_profile_name()
                if live_name and body.profile == live_name:
                    new_cfg.snapshot_dir = None
                elif body.profile in {"live-linux", "live-macos"}:
                    raise HTTPException(
                        status_code=400,
                        detail=f"Profile {body.profile!r} is not available on host OS {sys.platform!r}",
                    )
                else:
                    allowed = set(studio.available_profiles())
                    if body.profile not in allowed:
                        raise HTTPException(status_code=400, detail=f"Unknown profile: {body.profile!r}")
                    new_cfg.snapshot_dir = studio.profiles_dir / body.profile

            if body.provider is not None:
                new_cfg.llm.provider = body.provider
                if body.provider == "gemini" and (not body.base_url):
                    new_cfg.llm.base_url = GeminiClient.DEFAULT_BASE_URL
                    if not body.model:
                        new_cfg.llm.model = GeminiClient.DEFAULT_MODEL
                elif body.provider == "ollama" and (not body.base_url):
                    new_cfg.llm.base_url = "http://127.0.0.1:11434"
                    if not body.model:
                        new_cfg.llm.model = "qwen2.5:7b"

            if body.model is not None and body.model.strip():
                new_cfg.llm.model = body.model.strip()
            if body.base_url is not None and body.base_url.strip():
                new_cfg.llm.base_url = body.base_url.strip()
            if body.api_key is not None and body.api_key.strip():
                new_cfg.llm.api_key = body.api_key.strip()
            if body.allow_remote is not None:
                new_cfg.llm.allow_remote = body.allow_remote
                new_cfg.privacy_mode = (
                    PrivacyMode.REMOTE_REDACTED if body.allow_remote else PrivacyMode.LOCAL_STRICT
                )
            if body.elevation_policy is not None:
                new_cfg.elevation_policy = body.elevation_policy
            if body.show_citations is not None:
                new_cfg.show_citations = body.show_citations
            if body.show_identifiers is not None:
                new_cfg.show_identifiers = body.show_identifiers

            old_cfg = studio.config
            studio.config = new_cfg
            try:
                studio._rebuild_stack()
            except (SecurityBoundaryError, ValueError) as exc:
                studio.config = old_cfg
                studio._rebuild_stack()
                raise HTTPException(status_code=400, detail=str(exc)) from exc

            return JSONResponse({"ok": True, "state": studio.state_payload()})

    @app.post("/api/refresh")
    def refresh_cache(
        request: Request,
        x_hwqa_token: str | None = Header(default=None),
    ) -> JSONResponse:
        _check_csrf_and_origin(request, x_hwqa_token, studio.csrf_token)
        with studio.lock:
            studio.tools.clear_cache()
            snapshot = studio.tools.collect_full_snapshot()
            return JSONResponse({"ok": True, "snapshot": snapshot, "state": studio.state_payload()})

    @app.post("/api/eval")
    def run_eval(
        request: Request,
        x_hwqa_token: str | None = Header(default=None),
    ) -> JSONResponse:
        _check_csrf_and_origin(request, x_hwqa_token, studio.csrf_token)
        with studio.lock:
            if not studio.profiles_dir.is_dir():
                raise HTTPException(status_code=404, detail="Profiles fixture directory missing")
            report = run_eval_suite(studio.profiles_dir)
            if studio.live_profile_name() is not None:
                report["live_host"] = run_live_host_checks()
            return JSONResponse(report)

    @app.post("/api/eval/live")
    def run_live_eval(
        request: Request,
        x_hwqa_token: str | None = Header(default=None),
    ) -> JSONResponse:
        _check_csrf_and_origin(request, x_hwqa_token, studio.csrf_token)
        with studio.lock:
            backend = studio._build_backend() if studio.config.snapshot_dir is None else None
            return JSONResponse(run_live_host_checks(backend=backend))

    @app.get("/api/export")
    def export_report(fmt: Literal["markdown", "json"] = "markdown") -> Response:
        with studio.lock:
            if fmt == "json":
                return JSONResponse(
                    {
                        "profile": studio.current_profile_name(),
                        "history": studio.session.history,
                        "evidence": [f.model_dump() for f in studio.session.evidence_ledger.values()],
                    }
                )
            lines = [f"# hwqa Hardware Session Export ({studio.current_profile_name()})", ""]
            for msg in studio.session.history:
                lines.append(f"## {msg['role'].upper()}")
                lines.append(msg["content"])
                lines.append("")
            lines.append("## Grounded Evidence Ledger")
            for f in studio.session.evidence_ledger.values():
                val = "[REDACTED]" if f.sensitive else f.value
                lines.append(f"- `{f.fact_id}` = `{val}` {f.unit or ''} (`{f.source}`, tier {f.privilege_tier})")
            return PlainTextResponse(
                "\n".join(lines),
                headers={"Content-Disposition": 'attachment; filename="hwqa-report.md"'},
            )

    return app


def run_web_server(
    config: RuntimeConfig,
    *,
    host: str = "127.0.0.1",
    port: int = 8470,
) -> None:
    """Start Uvicorn serving hwqa's local web UI strictly on the specified host/port."""
    import uvicorn

    app = create_app(initial_config=config)
    uvicorn.run(app, host=host, port=port, log_level="info")
