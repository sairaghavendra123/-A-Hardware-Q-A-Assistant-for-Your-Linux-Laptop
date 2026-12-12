"""Environment capability, virtualization, binary, and lockdown discovery probe."""

from __future__ import annotations

from hwqa.probes.common import parse_key_value_lines, stable_bundle_hash
from hwqa.security.broker import CapabilityBroker
from hwqa.security.elevation import ElevationManager
from hwqa.types.facts import Confidence, EvidenceBundle, FactRecord, VolatilityClass
from hwqa.types.hardware import SystemCapabilities

_PROBE_BINARIES = (
    "lscpu",
    "lsblk",
    "lspci",
    "free",
    "dmidecode",
    "smartctl",
    "nvidia-smi",
    "systemd-detect-virt",
    "iw",
    "pkexec",
    "sudo",
)


def _detect_os_name(broker: CapabilityBroker) -> str | None:
    os_release = broker.read_text("/etc/os-release")
    if os_release:
        kv = parse_key_value_lines(os_release, "=")
        pretty = kv.get("PRETTY_NAME", "").strip('"')
        if pretty:
            return pretty
        name = kv.get("NAME", "").strip('"')
        ver = kv.get("VERSION_ID", "").strip('"')
        if name:
            return f"{name} {ver}".strip()
    alpine = broker.read_text("/etc/alpine-release")
    if alpine:
        return f"Alpine Linux {alpine.strip()}"
    return None


def _detect_virtualization(broker: CapabilityBroker) -> tuple[str | None, bool, str]:
    res = broker.run_probe("systemd_detect_virt")
    if not res.binary_missing and res.stdout.strip():
        val = res.stdout.strip().lower()
        if res.returncode == 0 and val != "none":
            is_cont = val in {"docker", "podman", "lxc", "systemd-nspawn", "container-other", "wsl"}
            return val, is_cont, "systemd-detect-virt"
        if val == "none":
            return "none", False, "systemd-detect-virt"

    # Kernel virtual-fs fallback without systemd-detect-virt.
    cgroup = broker.read_text("/proc/1/cgroup") or ""
    if any(tok in cgroup.lower() for tok in ("docker", "containerd", "kubepods", "lxc", "podman")):
        return "container", True, "/proc/1/cgroup"

    proc_ver = (broker.read_text("/proc/version") or "").lower()
    if "microsoft" in proc_ver or "wsl" in proc_ver:
        return "wsl", True, "/proc/version"

    dmi_vendor = (broker.read_text("/sys/class/dmi/id/sys_vendor") or "").strip().lower()
    for hv, label in (
        ("qemu", "kvm"),
        ("bochs", "kvm"),
        ("vmware", "vmware"),
        ("innotek", "virtualbox"),
        ("microsoft corporation", "hyperv"),
        ("xen", "xen"),
    ):
        if hv in dmi_vendor:
            return label, False, "/sys/class/dmi/id/sys_vendor"

    return "none", False, "/sys/class/dmi/id/sys_vendor"


def collect_capabilities(
    broker: CapabilityBroker,
    elevation: ElevationManager | None = None,
) -> EvidenceBundle:
    """Probe OS distro, kernel release, architecture, virtualization, lockdown, and tools."""
    if getattr(broker.backend, "is_live_macos", False):
        from hwqa.probes.macos import collect_macos_capabilities

        return collect_macos_capabilities(broker, elevation)

    os_name = _detect_os_name(broker)
    kernel_release = (broker.read_text("/proc/sys/kernel/osrelease") or "").strip() or None
    arch = (broker.read_text("/proc/sys/kernel/arch") or "").strip() or None

    # Fallback architecture detection via lscpu or /proc/cpuinfo if /proc/sys/kernel/arch absent.
    if not arch:
        cpuinfo = broker.read_text("/proc/cpuinfo") or ""
        if "aarch64" in cpuinfo or "CPU architecture: 8" in cpuinfo:
            arch = "aarch64"
        elif "lm" in cpuinfo or "x86_64" in cpuinfo:
            arch = "x86_64"

    virt, is_container, virt_src = _detect_virtualization(broker)
    lockdown = (broker.read_text("/sys/kernel/security/lockdown") or "").strip() or None
    bins = {b: broker.binary_available(b) is not None for b in _PROBE_BINARIES}

    helper_ok = elevation.resolve_helper_path() is not None if elevation else False
    elev_method = elevation.detect_runner_label() if elevation else None

    caps = SystemCapabilities(
        os_name=os_name,
        kernel_release=kernel_release,
        architecture=arch,
        virtualization=virt,
        is_container=is_container,
        lockdown_mode=lockdown,
        available_binaries=bins,
        priv_helper_available=helper_ok,
        priv_elevation_method=elev_method,
        is_live_linux=broker.backend.is_live_linux,
    )

    facts = [
        FactRecord(
            fact_id="system.os",
            category="capabilities",
            label="Operating system",
            value=os_name or "Unknown",
            confidence=Confidence.VERIFIED if os_name else Confidence.UNAVAILABLE,
            source="/etc/os-release",
            volatility=VolatilityClass.STATIC_BOOT,
        ),
        FactRecord(
            fact_id="system.kernel",
            category="capabilities",
            label="Kernel release",
            value=kernel_release or "Unknown",
            confidence=Confidence.VERIFIED if kernel_release else Confidence.UNAVAILABLE,
            source="/proc/sys/kernel/osrelease",
            volatility=VolatilityClass.STATIC_BOOT,
        ),
        FactRecord(
            fact_id="system.virtualization",
            category="capabilities",
            label="Virtualization / container environment",
            value=virt or "none",
            confidence=Confidence.VERIFIED,
            source=virt_src,
            volatility=VolatilityClass.STATIC_BOOT,
        ),
    ]
    if lockdown:
        facts.append(
            FactRecord(
                fact_id="system.lockdown",
                category="capabilities",
                label="Kernel lockdown status",
                value=lockdown,
                confidence=Confidence.VERIFIED,
                source="/sys/kernel/security/lockdown",
                volatility=VolatilityClass.STATIC_BOOT,
            )
        )

    payload = caps.model_dump()
    return EvidenceBundle(
        subsystem="capabilities",
        facts=facts,
        structured_data=payload,
        probe_sources_used=["/etc/os-release", "/proc/sys/kernel/osrelease", virt_src],
        snapshot_hash=stable_bundle_hash(payload),
    )
