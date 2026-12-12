"""Shared parsing, unit-normalization, and PCIe link formatting helpers."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

_SIZE_RE = re.compile(r"^\s*([0-9]+(?:\.[0-9]+)?)\s*([A-Za-z]+)?\s*$")

_UNIT_MULTIPLIERS: dict[str, int] = {
    "": 1,
    "b": 1,
    "bytes": 1,
    "k": 1024,
    "kb": 1000,
    "kib": 1024,
    "m": 1024**2,
    "mb": 1000**2,
    "mib": 1024**2,
    "g": 1024**3,
    "gb": 1000**3,
    "gib": 1024**3,
    "t": 1024**4,
    "tb": 1000**4,
    "tib": 1024**4,
}


def parse_size_to_bytes(
    raw: str | int | float | None,
    *,
    meminfo_kb_means_kib: bool = False,
    jedec_binary: bool = False,
) -> int | None:
    """Convert CLI or procfs size string into exact integer bytes."""
    if raw is None:
        return None
    if isinstance(raw, (int, float)):
        return int(raw)
    text = str(raw).strip()
    if not text or text.lower() in {"unknown", "none", "no module installed", "not specified"}:
        return None
    match = _SIZE_RE.match(text)
    if not match:
        return None
    val = float(match.group(1))
    unit = (match.group(2) or "").lower()
    if meminfo_kb_means_kib and unit == "kb":
        unit = "kib"
    if jedec_binary and unit in {"kb", "mb", "gb", "tb"}:
        unit = unit[0] + "ib"
    mult = _UNIT_MULTIPLIERS.get(unit)
    if mult is None:
        return None
    return int(round(val * mult))


def format_gib_and_gb(num_bytes: int | None) -> str | None:
    """Render both exact binary GiB and decimal GB for clear hardware explanations."""
    if num_bytes is None:
        return None
    gib = num_bytes / (1024**3)
    gb = num_bytes / (1000**3)
    if abs(gib - round(gib)) < 0.05:
        return f"{int(round(gib))} GiB ({gb:.1f} GB)"
    return f"{gib:.2f} GiB ({gb:.2f} GB)"


def parse_key_value_lines(text: str, separator: str = ":") -> dict[str, str]:
    """Parse Linux procfs/lscpu key:value lines cleanly."""
    out: dict[str, str] = {}
    for line in text.splitlines():
        if separator not in line:
            continue
        k, v = line.split(separator, 1)
        key = k.strip()
        if key:
            out[key] = v.strip()
    return out


def format_pcie_link(speed: str | None, width: str | None) -> str | None:
    """Normalize sysfs PCIe link speed/width into e.g. '16.0 GT/s PCIe x4'."""
    s = (speed or "").strip()
    w = (width or "").strip()
    if not s or s.lower() in {"unknown", "255"}:
        return None
    if w and w not in {"0", "255", "unknown"}:
        return f"{s} x{w}"
    return s


def stable_bundle_hash(data: Any) -> str:
    """Compute a deterministic digest of normalized bundle data for auditing."""
    encoded = json.dumps(data, sort_keys=True, default=str).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()[:16]
