"""Core epistemic fact, provenance, and volatility schemas."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, Field


class Confidence(str, Enum):
    """Epistemic certainty level of a normalized hardware fact."""

    VERIFIED = "verified"
    INFERRED = "inferred"
    PARTIAL = "partial"
    UNAVAILABLE = "unavailable"


class VolatilityClass(str, Enum):
    """Cache lifetime classification matching hardware mutation speed."""

    STATIC_BOOT = "static_boot"
    HOTPLUG_5S = "hotplug_5s"
    LIVE_0S = "live_0s"


class ElevationNeed(BaseModel):
    """Represents a Tier-1 privilege gap preventing complete verification."""

    capability: str
    subcommand: str
    reason: str
    blocked_fields: list[str] = Field(default_factory=list)


class FactRecord(BaseModel):
    """Canonical unit of grounded hardware evidence with provenance."""

    fact_id: str
    category: str
    label: str
    value: Any
    unit: str | None = None
    confidence: Confidence = Confidence.VERIFIED
    source: str
    privilege_tier: Literal[0, 1] = 0
    volatility: VolatilityClass = VolatilityClass.STATIC_BOOT
    timestamp_utc: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    caveats: list[str] = Field(default_factory=list)
    observed_strings: list[str] = Field(default_factory=list)
    sensitive: bool = False


class EvidenceBundle(BaseModel):
    """Normalized output returned by a capability probe to the agent and verifier."""

    subsystem: str
    facts: list[FactRecord] = Field(default_factory=list)
    structured_data: dict[str, Any] = Field(default_factory=dict)
    elevation_needs: list[ElevationNeed] = Field(default_factory=list)
    related_gaps: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    probe_sources_used: list[str] = Field(default_factory=list)
    snapshot_hash: str = ""
