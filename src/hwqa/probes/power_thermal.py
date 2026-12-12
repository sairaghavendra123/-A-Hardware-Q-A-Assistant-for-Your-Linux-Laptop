"""Power supply (battery wear/cycles) and thermal sensor probe via /sys/class."""

from __future__ import annotations

from hwqa.probes.common import stable_bundle_hash
from hwqa.security.broker import CapabilityBroker
from hwqa.types.facts import Confidence, EvidenceBundle, FactRecord, VolatilityClass
from hwqa.types.hardware import BatteryInfo, ThermalReading


def _read_int(broker: CapabilityBroker, path: str) -> int | None:
    txt = (broker.read_text(path) or "").strip()
    if not txt:
        return None
    try:
        return int(txt)
    except ValueError:
        return None


def collect_power_and_thermals(broker: CapabilityBroker) -> EvidenceBundle:
    """Read battery design vs full-charge health, cycle count, and hwmon/thermal temperatures."""
    if getattr(broker.backend, "is_live_macos", False):
        from hwqa.probes.macos import collect_macos_power_thermal

        return collect_macos_power_thermal(broker)

    sources: list[str] = []
    batteries: list[BatteryInfo] = []
    thermals: list[ThermalReading] = []
    ac_online: bool | None = None

    ps_entries = broker.list_dir("/sys/class/power_supply")
    if ps_entries:
        sources.append("/sys/class/power_supply")
    for name in ps_entries:
        base = f"/sys/class/power_supply/{name}"
        ps_type = (broker.read_text(f"{base}/type") or "").strip().lower()
        if ps_type == "mains" or name.startswith(("AC", "ADP")):
            online = _read_int(broker, f"{base}/online")
            if online is not None:
                ac_online = online == 1
        elif ps_type == "battery" or name.startswith("BAT"):
            status = (broker.read_text(f"{base}/status") or "").strip() or None
            design = _read_int(broker, f"{base}/energy_full_design")
            full = _read_int(broker, f"{base}/energy_full")
            # Some batteries report charge_full* in uAh alongside voltage_min_design in uV.
            if design is None or full is None:
                c_design = _read_int(broker, f"{base}/charge_full_design")
                c_full = _read_int(broker, f"{base}/charge_full")
                volt = _read_int(broker, f"{base}/voltage_min_design") or _read_int(broker, f"{base}/voltage_now")
                if c_design and c_full and volt:
                    design = (c_design * volt) // 1_000_000
                    full = (c_full * volt) // 1_000_000
                elif c_design and c_full:
                    design = c_design
                    full = c_full
            health = round((full / design) * 100.0, 1) if (design and full and design > 0) else None
            cycles = _read_int(broker, f"{base}/cycle_count")
            power_now = _read_int(broker, f"{base}/power_now")
            batteries.append(
                BatteryInfo(
                    name=name,
                    status=status,
                    design_capacity_uwh=design,
                    full_charge_capacity_uwh=full,
                    health_pct=health,
                    cycle_count=cycles if (cycles is not None and cycles >= 0) else None,
                    power_now_uw=power_now,
                )
            )

    hwmon_entries = broker.list_dir("/sys/class/hwmon")
    if hwmon_entries:
        sources.append("/sys/class/hwmon")
    for hw in hwmon_entries:
        base = f"/sys/class/hwmon/{hw}"
        sensor_name = (broker.read_text(f"{base}/name") or hw).strip()
        for entry in broker.list_dir(base):
            if entry.startswith("temp") and entry.endswith("_input"):
                mdeg = _read_int(broker, f"{base}/{entry}")
                if mdeg is None:
                    continue
                prefix = entry[: -len("_input")]
                lbl = (broker.read_text(f"{base}/{prefix}_label") or prefix).strip()
                thermals.append(
                    ThermalReading(
                        sensor=sensor_name,
                        label=lbl,
                        temp_celsius=round(mdeg / 1000.0, 1),
                    )
                )

    if not thermals:
        tz_entries = [z for z in broker.list_dir("/sys/class/thermal") if z.startswith("thermal_zone")]
        if tz_entries:
            sources.append("/sys/class/thermal")
        for tz in tz_entries:
            mdeg = _read_int(broker, f"/sys/class/thermal/{tz}/temp")
            if mdeg is None:
                continue
            tz_type = (broker.read_text(f"/sys/class/thermal/{tz}/type") or tz).strip()
            thermals.append(
                ThermalReading(
                    sensor="acpi_thermal",
                    label=tz_type,
                    temp_celsius=round(mdeg / 1000.0, 1),
                )
            )

    facts: list[FactRecord] = []
    for bat in batteries:
        if bat.health_pct is not None:
            facts.append(
                FactRecord(
                    fact_id=f"power.battery.{bat.name}.health_pct",
                    category="power_thermal",
                    label=f"Battery {bat.name} health",
                    value=bat.health_pct,
                    unit="%",
                    confidence=Confidence.VERIFIED,
                    source="/sys/class/power_supply",
                    volatility=VolatilityClass.HOTPLUG_5S,
                )
            )
        if bat.cycle_count is not None:
            facts.append(
                FactRecord(
                    fact_id=f"power.battery.{bat.name}.cycles",
                    category="power_thermal",
                    label=f"Battery {bat.name} cycle count",
                    value=bat.cycle_count,
                    unit="cycles",
                    confidence=Confidence.VERIFIED,
                    source="/sys/class/power_supply",
                )
            )
    for t in thermals[:12]:
        facts.append(
            FactRecord(
                fact_id=f"thermal.{t.sensor}.{t.label}",
                category="power_thermal",
                label=f"{t.sensor} {t.label} temperature",
                value=t.temp_celsius,
                unit="C",
                confidence=Confidence.VERIFIED,
                source="/sys/class/hwmon",
                volatility=VolatilityClass.LIVE_0S,
            )
        )

    payload = {
        "ac_online": ac_online,
        "batteries": [b.model_dump() for b in batteries],
        "thermals": [t.model_dump() for t in thermals],
    }
    return EvidenceBundle(
        subsystem="power_thermal",
        facts=facts,
        structured_data=payload,
        probe_sources_used=sources,
        snapshot_hash=stable_bundle_hash(payload),
    )
