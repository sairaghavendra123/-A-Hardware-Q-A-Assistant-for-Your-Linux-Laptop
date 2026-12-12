"""CPU probe: lscpu JSON/text with /proc/cpuinfo + /sys/devices/system/cpu + cgroup fallback."""

from __future__ import annotations

import json
import re

from hwqa.probes.common import parse_key_value_lines, parse_size_to_bytes, stable_bundle_hash
from hwqa.security.broker import CapabilityBroker
from hwqa.types.facts import Confidence, EvidenceBundle, FactRecord, VolatilityClass
from hwqa.types.hardware import CpuTopology


def _parse_lscpu_json(stdout: str) -> CpuTopology | None:
    try:
        raw = json.loads(stdout)
    except json.JSONDecodeError:
        return None
    rows = raw.get("lscpu", [])
    kv = {str(item.get("field", "")).rstrip(":"): str(item.get("data", "")).strip() for item in rows}
    if not kv:
        return None

    threads = int(kv["CPU(s)"]) if kv.get("CPU(s)", "").isdigit() else None
    sockets = int(kv["Socket(s)"]) if kv.get("Socket(s)", "").isdigit() else 1
    cores_per_socket = int(kv["Core(s) per socket"]) if kv.get("Core(s) per socket", "").isdigit() else None
    phys = (cores_per_socket * sockets) if cores_per_socket else None

    flags_raw = kv.get("Flags", "")
    flags = [f for f in flags_raw.split() if f]

    return CpuTopology(
        vendor=kv.get("Vendor ID"),
        model_name=kv.get("Model name"),
        architecture=kv.get("Architecture"),
        physical_cores=phys,
        logical_threads=threads,
        sockets=sockets,
        max_mhz=_safe_float(kv.get("CPU max MHz")),
        base_mhz=_safe_float(kv.get("CPU min MHz")),
        l1d_bytes=parse_size_to_bytes(kv.get("L1d cache")),
        l1i_bytes=parse_size_to_bytes(kv.get("L1i cache")),
        l2_bytes=parse_size_to_bytes(kv.get("L2 cache")),
        l3_bytes=parse_size_to_bytes(kv.get("L3 cache")),
        flags=flags[:64],
    )


def _safe_float(val: str | None) -> float | None:
    if not val:
        return None
    m = re.search(r"([0-9]+(?:\.[0-9]+)?)", val)
    return float(m.group(1)) if m else None


def _parse_proc_cpuinfo_and_sysfs(broker: CapabilityBroker) -> tuple[CpuTopology, list[str]]:
    sources: list[str] = []
    cpuinfo = broker.read_text("/proc/cpuinfo") or ""
    vendor: str | None = None
    model_name: str | None = None
    flags: list[str] = []
    mhz_samples: list[float] = []
    core_pairs: set[tuple[str, str]] = set()
    processors = 0

    if cpuinfo:
        sources.append("/proc/cpuinfo")
        cur_phys_id = "0"
        cur_core_id: str | None = None
        for block in cpuinfo.strip().split("\n\n"):
            kv = parse_key_value_lines(block)
            if not kv:
                continue
            if "processor" in kv:
                processors += 1
            vendor = vendor or kv.get("vendor_id") or kv.get("CPU implementer")
            model_name = model_name or kv.get("model name") or kv.get("Model")
            if not flags:
                raw_flags = kv.get("flags") or kv.get("Features") or ""
                flags = [f for f in raw_flags.split() if f]
            if "cpu MHz" in kv:
                f = _safe_float(kv["cpu MHz"])
                if f:
                    mhz_samples.append(f)
            cur_phys_id = kv.get("physical id", cur_phys_id)
            cur_core_id = kv.get("core id")
            if cur_core_id is not None:
                core_pairs.add((cur_phys_id, cur_core_id))

    # Inspect /sys/devices/system/cpu for topology, heterogeneous P/E cores, freq, caches.
    cpu_dir_entries = broker.list_dir("/sys/devices/system/cpu")
    cpu_ids = [e for e in cpu_dir_entries if re.fullmatch(r"cpu\d+", e)]
    if cpu_ids:
        sources.append("/sys/devices/system/cpu")

    core_types: dict[str, int] = {}
    capacities: list[int] = []
    max_freqs: list[float] = []
    cur_freqs: list[float] = []
    sys_core_siblings: set[str] = set()

    for cid in cpu_ids:
        base = f"/sys/devices/system/cpu/{cid}"
        ctype = (broker.read_text(f"{base}/topology/core_type") or "").strip().lower()
        if ctype:
            core_types[ctype] = core_types.get(ctype, 0) + 1
        cap_txt = (broker.read_text(f"{base}/cpu_capacity") or "").strip()
        if cap_txt.isdigit():
            capacities.append(int(cap_txt))
        sibs = (broker.read_text(f"{base}/topology/core_cpus_list") or broker.read_text(f"{base}/topology/thread_siblings_list") or "").strip()
        pkg = (broker.read_text(f"{base}/topology/physical_package_id") or "0").strip()
        if sibs:
            sys_core_siblings.add(f"{pkg}:{sibs}")
        max_khz = (broker.read_text(f"{base}/cpufreq/cpuinfo_max_freq") or broker.read_text(f"{base}/cpufreq/scaling_max_freq") or "").strip()
        if max_khz.isdigit():
            max_freqs.append(int(max_khz) / 1000.0)
        cur_khz = (broker.read_text(f"{base}/cpufreq/scaling_cur_freq") or "").strip()
        if cur_khz.isdigit():
            cur_freqs.append(int(cur_khz) / 1000.0)

    logical_threads = processors or (len(cpu_ids) if cpu_ids else None)
    physical_cores = len(sys_core_siblings) if sys_core_siblings else (len(core_pairs) if core_pairs else logical_threads)

    p_cores: int | None = None
    e_cores: int | None = None
    if core_types:
        # Intel exposes core_type ('Core' / 'Atom') per logical CPU; approximate or count siblings.
        p_cores = core_types.get("core")
        e_cores = core_types.get("atom")
    elif len(set(capacities)) > 1 and capacities:
        top_cap = max(capacities)
        p_cores = sum(1 for c in capacities if c == top_cap)
        e_cores = sum(1 for c in capacities if c < top_cap)

    arch = (broker.read_text("/proc/sys/kernel/arch") or "").strip() or None
    if not arch and "aarch64" in (broker.read_text("/proc/cpuinfo") or "").lower():
        arch = "aarch64"

    return (
        CpuTopology(
            vendor=vendor,
            model_name=model_name,
            architecture=arch,
            physical_cores=physical_cores,
            logical_threads=logical_threads,
            p_cores=p_cores,
            e_cores=e_cores,
            max_mhz=max(max_freqs) if max_freqs else None,
            current_mhz_avg=(sum(cur_freqs) / len(cur_freqs)) if cur_freqs else ((sum(mhz_samples) / len(mhz_samples)) if mhz_samples else None),
            flags=flags[:64],
        ),
        sources,
    )


def _enrich_sysfs_cpu_details(broker: CapabilityBroker, topo: CpuTopology, sources: list[str]) -> CpuTopology:
    """Enrich offline CPUs, cgroup CPU quota, heterogeneous P/E counts, and vulnerabilities."""
    offline = (broker.read_text("/sys/devices/system/cpu/offline") or "").strip()
    if offline:
        topo.offline_cpus = offline

    # Cgroup v2 CPU quota: e.g. '200000 100000' -> 2.0 cores.
    cpu_max = (broker.read_text("/sys/fs/cgroup/cpu.max") or "").strip()
    if cpu_max and not cpu_max.startswith("max"):
        parts = cpu_max.split()
        if len(parts) == 2 and parts[0].isdigit() and parts[1].isdigit() and int(parts[1]) > 0:
            topo.cgroup_cpu_quota_cores = round(int(parts[0]) / int(parts[1]), 2)
            sources.append("/sys/fs/cgroup/cpu.max")

    # CPU vulnerabilities summary (/sys/devices/system/cpu/vulnerabilities/*).
    vuln_dir = "/sys/devices/system/cpu/vulnerabilities"
    vulns: dict[str, str] = {}
    for name in broker.list_dir(vuln_dir):
        val = (broker.read_text(f"{vuln_dir}/{name}") or "").strip()
        if val:
            vulns[name] = val
    if vulns:
        topo.vulnerabilities = vulns
        sources.append(vuln_dir)

    # Enrich live average frequency if missing.
    if topo.current_mhz_avg is None:
        cpu_ids = [e for e in broker.list_dir("/sys/devices/system/cpu") if re.fullmatch(r"cpu\d+", e)]
        cur_vals: list[float] = []
        for cid in cpu_ids[:32]:
            txt = (broker.read_text(f"/sys/devices/system/cpu/{cid}/cpufreq/scaling_cur_freq") or "").strip()
            if txt.isdigit():
                cur_vals.append(int(txt) / 1000.0)
        if cur_vals:
            topo.current_mhz_avg = round(sum(cur_vals) / len(cur_vals), 1)
            if "/sys/devices/system/cpu" not in sources:
                sources.append("/sys/devices/system/cpu")

    # Enrich P-core / E-core counts if lscpu didn't capture them.
    if topo.p_cores is None and topo.e_cores is None:
        cpu_ids = [e for e in broker.list_dir("/sys/devices/system/cpu") if re.fullmatch(r"cpu\d+", e)]
        caps: list[int] = []
        for cid in cpu_ids:
            txt = (broker.read_text(f"/sys/devices/system/cpu/{cid}/cpu_capacity") or "").strip()
            if txt.isdigit():
                caps.append(int(txt))
        if len(set(caps)) > 1:
            top = max(caps)
            topo.p_cores = sum(1 for c in caps if c == top)
            topo.e_cores = sum(1 for c in caps if c < top)

    return topo


def collect_cpu_and_cache(broker: CapabilityBroker, *, include_per_core_freq: bool = False) -> EvidenceBundle:
    """Probe CPU architecture, cores, caches, heterogeneous topology, and cgroup quotas."""
    if getattr(broker.backend, "is_live_macos", False):
        from hwqa.probes.macos import collect_macos_cpu

        return collect_macos_cpu(broker, include_per_core_freq=include_per_core_freq)

    sources: list[str] = []
    topo: CpuTopology | None = None

    res_json = broker.run_probe("lscpu_json")
    if res_json.returncode == 0 and res_json.stdout.strip():
        topo = _parse_lscpu_json(res_json.stdout)
        if topo:
            sources.append("lscpu --json --bytes")

    if topo is None:
        res_txt = broker.run_probe("lscpu_text")
        if res_txt.returncode == 0 and res_txt.stdout.strip():
            kv = {k.rstrip(":"): v for k, v in parse_key_value_lines(res_txt.stdout).items()}
            if kv:
                threads = int(kv["CPU(s)"]) if kv.get("CPU(s)", "").isdigit() else None
                sockets = int(kv["Socket(s)"]) if kv.get("Socket(s)", "").isdigit() else 1
                cps = int(kv["Core(s) per socket"]) if kv.get("Core(s) per socket", "").isdigit() else None
                topo = CpuTopology(
                    vendor=kv.get("Vendor ID"),
                    model_name=kv.get("Model name"),
                    architecture=kv.get("Architecture"),
                    physical_cores=(cps * sockets) if cps else None,
                    logical_threads=threads,
                    sockets=sockets,
                    max_mhz=_safe_float(kv.get("CPU max MHz")),
                    l1d_bytes=parse_size_to_bytes(kv.get("L1d cache")),
                    l2_bytes=parse_size_to_bytes(kv.get("L2 cache")),
                    l3_bytes=parse_size_to_bytes(kv.get("L3 cache")),
                )
                sources.append("lscpu")

    if topo is None:
        topo, fb_sources = _parse_proc_cpuinfo_and_sysfs(broker)
        sources.extend(fb_sources)

    topo = _enrich_sysfs_cpu_details(broker, topo, sources)

    facts: list[FactRecord] = []
    if topo.model_name:
        facts.append(
            FactRecord(
                fact_id="cpu.model_name",
                category="cpu",
                label="CPU model",
                value=topo.model_name,
                confidence=Confidence.VERIFIED,
                source=sources[0] if sources else "/proc/cpuinfo",
                observed_strings=[topo.model_name],
            )
        )
    if topo.physical_cores is not None:
        facts.append(
            FactRecord(
                fact_id="cpu.physical_cores",
                category="cpu",
                label="Physical CPU cores",
                value=topo.physical_cores,
                unit="cores",
                confidence=Confidence.VERIFIED,
                source=sources[0] if sources else "/proc/cpuinfo",
            )
        )
    if topo.logical_threads is not None:
        facts.append(
            FactRecord(
                fact_id="cpu.logical_threads",
                category="cpu",
                label="Logical CPU threads",
                value=topo.logical_threads,
                unit="threads",
                confidence=Confidence.VERIFIED,
                source=sources[0] if sources else "/proc/cpuinfo",
            )
        )
    if topo.l3_bytes is not None:
        facts.append(
            FactRecord(
                fact_id="cpu.cache.l3_bytes",
                category="cpu",
                label="L3 cache size",
                value=topo.l3_bytes,
                unit="bytes",
                confidence=Confidence.VERIFIED,
                source=sources[0] if sources else "/sys/devices/system/cpu",
            )
        )
    if topo.current_mhz_avg is not None and include_per_core_freq:
        facts.append(
            FactRecord(
                fact_id="cpu.current_mhz_avg",
                category="cpu",
                label="Current average CPU frequency",
                value=topo.current_mhz_avg,
                unit="MHz",
                confidence=Confidence.VERIFIED,
                source="/sys/devices/system/cpu/cpufreq",
                volatility=VolatilityClass.LIVE_0S,
            )
        )
    if topo.cgroup_cpu_quota_cores is not None:
        facts.append(
            FactRecord(
                fact_id="cpu.cgroup_quota_cores",
                category="cpu",
                label="Container cgroup CPU quota",
                value=topo.cgroup_cpu_quota_cores,
                unit="cores",
                confidence=Confidence.VERIFIED,
                source="/sys/fs/cgroup/cpu.max",
            )
        )

    payload = topo.model_dump()
    return EvidenceBundle(
        subsystem="cpu",
        facts=facts,
        structured_data=payload,
        probe_sources_used=sources,
        snapshot_hash=stable_bundle_hash(payload),
    )
