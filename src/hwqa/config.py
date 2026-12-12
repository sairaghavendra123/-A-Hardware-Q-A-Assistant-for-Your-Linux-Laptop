"""Runtime configuration models for hwqa."""

from __future__ import annotations

from enum import Enum
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field


class PrivacyMode(str, Enum):
    """Controls outbound network isolation and hardware identifier masking."""

    LOCAL_STRICT = "local_strict"
    REMOTE_REDACTED = "remote_redacted"


class ElevationPolicy(str, Enum):
    """Controls Tier-1 privileged helper invocation policy."""

    ASK = "ask"
    AUTO = "auto"
    NEVER = "never"


class LLMConfig(BaseModel):
    """Configuration for the inference backend."""

    provider: Literal["ollama", "openai_compat", "gemini", "local_analyzer", "mock", "none"] = "ollama"
    base_url: str = "http://127.0.0.1:11434"
    model: str = "qwen2.5:7b"
    api_key: str | None = None
    allow_remote: bool = False
    timeout_s: float = 45.0
    max_tokens: int = 1200
    temperature: float = 0.0
    context_budget_chars: int = 18000


class RuntimeConfig(BaseModel):
    """Top-level configuration controlling execution, safety, and UI behavior."""

    snapshot_dir: Path | None = None
    privacy_mode: PrivacyMode = PrivacyMode.LOCAL_STRICT
    elevation_policy: ElevationPolicy = ElevationPolicy.ASK
    show_citations: bool = False
    show_identifiers: bool = False
    max_tool_iterations: int = Field(default=6, ge=1, le=12)
    priv_helper_path: str | None = None
    llm: LLMConfig = Field(default_factory=LLMConfig)
