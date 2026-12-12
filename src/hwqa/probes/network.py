"""Network hardware probe: /sys/class/net + PCI driver + iw Wi-Fi capabilities."""

from __future__ import annotations

import posixpath

from hwqa.probes.common import stable_bundle_hash
from hwqa.security.broker import CapabilityBroker
from hwqa.types.facts import Confidence, EvidenceBundle, FactRecord, VolatilityClass
from hwqa.types.hardware import NetworkAdapter


def collect_network_hardware(broker: CapabilityBroker) -> EvidenceBundle:
    """Collect Ethernet and Wi-Fi adapters with MAC addresses tagged sensitive."""
    if getattr(broker.backend, "is_live_macos", False):
        from hwqa.probes.macos import collect_macos_network

        return collect_macos_network(broker)

    sources: list[str] = []
    adapters: list[NetworkAdapter] = []

    ifaces = broker.list_dir("/sys/class/net")
    if ifaces:
        sources.append("/sys/class/net")

    iw_res = broker.run_probe("iw_dev")
    iw_ifaces: set[str] = set()
    if iw_res.returncode == 0 and iw_res.stdout:
        sources.append("iw dev")
        for line in iw_res.stdout.splitlines():
            stripped = line.strip()
            if stripped.startswith("Interface "):
                iw_ifaces.add(stripped.split(" ", 1)[1].strip())

    for iface in ifaces:
        if iface == "lo":
            continue
        base = f"/sys/class/net/{iface}"
        operstate = (broker.read_text(f"{base}/operstate") or "").strip() or None
        mac = (broker.read_text(f"{base}/address") or "").strip() or None
        speed_txt = (broker.read_text(f"{base}/speed") or "").strip()
        speed_mbps = int(speed_txt) if speed_txt.isdigit() and int(speed_txt) > 0 else None

        drv_target = broker.symlink_target(f"{base}/device/driver")
        driver = posixpath.basename(drv_target) if drv_target else None
        uevent = broker.read_text(f"{base}/device/uevent") or ""
        pci_bdf: str | None = None
        for line in uevent.splitlines():
            if line.startswith("PCI_SLOT_NAME="):
                pci_bdf = line.split("=", 1)[1].strip()
            elif line.startswith("DRIVER=") and not driver:
                driver = line.split("=", 1)[1].strip()

        is_wifi = iface in iw_ifaces or broker.exists(f"{base}/wireless") or broker.exists(f"{base}/phy80211")
        is_virtual = not broker.exists(f"{base}/device")
        kind = "wifi" if is_wifi else ("virtual" if is_virtual else "ethernet")

        adapters.append(
            NetworkAdapter(
                interface=iface,
                kind=kind,  # type: ignore[arg-type]
                driver=driver,
                operstate=operstate,
                link_speed_mbps=speed_mbps,
                mac_address=mac,
                pci_bdf=pci_bdf,
            )
        )

    facts: list[FactRecord] = []
    for ad in adapters:
        facts.append(
            FactRecord(
                fact_id=f"net.{ad.interface}.kind",
                category="network",
                label=f"Network interface {ad.interface} ({ad.kind})",
                value=f"{ad.kind} (driver={ad.driver or 'unknown'}, state={ad.operstate or 'unknown'})",
                confidence=Confidence.VERIFIED,
                source="/sys/class/net",
                volatility=VolatilityClass.HOTPLUG_5S,
            )
        )
        if ad.mac_address:
            facts.append(
                FactRecord(
                    fact_id=f"net.{ad.interface}.mac_address",
                    category="network",
                    label=f"Interface {ad.interface} MAC address",
                    value=ad.mac_address,
                    confidence=Confidence.VERIFIED,
                    source="/sys/class/net",
                    sensitive=True,
                )
            )

    payload = {"adapters": [a.model_dump() for a in adapters]}
    return EvidenceBundle(
        subsystem="network",
        facts=facts,
        structured_data=payload,
        probe_sources_used=sources,
        snapshot_hash=stable_bundle_hash(payload),
    )
