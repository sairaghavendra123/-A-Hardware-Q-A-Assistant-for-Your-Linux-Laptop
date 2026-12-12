"""Storage probe: lsblk JSON/pairs + /sys/block lineage DAG (LUKS/LVM/RAID) + NVMe PCIe."""

from __future__ import annotations

import json
import shlex

from hwqa.probes.capabilities import collect_capabilities
from hwqa.probes.common import format_gib_and_gb, format_pcie_link, stable_bundle_hash
from hwqa.probes.quirks import classify_media_kind
from hwqa.security.broker import CapabilityBroker
from hwqa.security.elevation import ElevationManager
from hwqa.types.facts import Confidence, ElevationNeed, EvidenceBundle, FactRecord, VolatilityClass
from hwqa.types.hardware import BlockDeviceNode, BlockLineageGraph


def _read_pci_link_for_block(broker: CapabilityBroker, block_name: str) -> tuple[str | None, str | None]:
    """Read current and max PCIe link speed/width for an NVMe/PCI block controller."""
    # Check both /sys/block/<name>/device (NVMe namespaces point to nvmeX) and .../device/device (PCI device).
    for candidate in (
        f"/sys/block/{block_name}/device/device",
        f"/sys/block/{block_name}/device",
        f"/sys/class/nvme/{block_name.split('n')[0]}/device" if block_name.startswith("nvme") else "",
    ):
        if not candidate:
            continue
        cur_spd = broker.read_text(f"{candidate}/current_link_speed")
        cur_w = broker.read_text(f"{candidate}/current_link_width")
        max_spd = broker.read_text(f"{candidate}/max_link_speed")
        max_w = broker.read_text(f"{candidate}/max_link_width")
        if cur_spd or max_spd:
            return format_pcie_link(cur_spd, cur_w), format_pcie_link(max_spd, max_w)
    return None, None


def _parse_lsblk_json(
    stdout: str,
    broker: CapabilityBroker,
    *,
    is_virt: bool,
) -> list[BlockDeviceNode]:
    try:
        raw = json.loads(stdout)
    except json.JSONDecodeError:
        return []

    nodes_by_name: dict[str, BlockDeviceNode] = {}

    def _walk(item: dict[str, object], parent_name: str | None = None) -> None:
        name = str(item.get("name") or "")
        if not name:
            return
        kname = str(item.get("kname") or name)
        node_type = str(item.get("type") or "disk").lower()
        size_raw = item.get("size")
        size_bytes = int(size_raw) if isinstance(size_raw, (int, float)) or (isinstance(size_raw, str) and size_raw.isdigit()) else None
        tran = str(item.get("tran") or "") or None
        rota_raw = item.get("rota")
        rota = bool(rota_raw) if isinstance(rota_raw, bool) else (str(rota_raw) in {"1", "true", "True"} if rota_raw is not None else None)
        model = str(item.get("model") or "").strip() or None
        serial = str(item.get("serial") or "").strip() or None
        fstype = str(item.get("fstype") or "").strip() or None
        mountpoint = str(item.get("mountpoint") or "").strip() or None
        pkname = str(item.get("pkname") or parent_name or "").strip()

        cur_link: str | None = None
        max_link: str | None = None
        if node_type == "disk":
            cur_link, max_link = _read_pci_link_for_block(broker, kname)

        media = classify_media_kind(
            name=name,
            transport=tran,
            rotational=rota,
            model=model,
            is_virtual_guest=is_virt,
            node_type=node_type,
        )

        existing = nodes_by_name.get(name)
        if existing is None:
            existing = BlockDeviceNode(
                name=name,
                kname=kname,
                node_type=node_type,
                size_bytes=size_bytes,
                transport=tran,
                media_kind=media,  # type: ignore[arg-type]
                rotational=rota,
                model=model,
                serial=serial,
                fstype=fstype,
                mountpoint=mountpoint,
                pcie_current_link=cur_link,
                pcie_max_link=max_link,
                parents=[pkname] if pkname else [],
            )
            nodes_by_name[name] = existing
        elif pkname and pkname not in existing.parents:
            existing.parents.append(pkname)

        for child in item.get("children") or []:
            if isinstance(child, dict):
                child_name = str(child.get("name") or "")
                if child_name and child_name not in existing.children:
                    existing.children.append(child_name)
                _walk(child, name)

    for dev in raw.get("blockdevices", []):
        if isinstance(dev, dict):
            _walk(dev, None)

    return list(nodes_by_name.values())


def _parse_sysfs_storage_fallback(broker: CapabilityBroker, *, is_virt: bool) -> tuple[list[BlockDeviceNode], list[str]]:
    """Pure /sys/block + /proc/mounts lineage fallback when lsblk is unavailable (e.g., Alpine)."""
    sources: list[str] = []
    block_names = broker.list_dir("/sys/block")
    if not block_names:
        return [], sources
    sources.append("/sys/block")

    mounts: dict[str, tuple[str, str]] = {}
    proc_mounts = broker.read_text("/proc/mounts")
    if proc_mounts:
        sources.append("/proc/mounts")
        for line in proc_mounts.splitlines():
            parts = line.split()
            if len(parts) >= 3 and parts[0].startswith("/dev/"):
                dev_base = parts[0].rsplit("/", 1)[-1]
                mounts[dev_base] = (parts[1], parts[2])

    nodes: list[BlockDeviceNode] = []
    for name in block_names:
        if name.startswith(("loop", "ram")):
            continue
        base = f"/sys/block/{name}"
        sectors_txt = (broker.read_text(f"{base}/size") or "").strip()
        size_bytes = int(sectors_txt) * 512 if sectors_txt.isdigit() else None
        rota_txt = (broker.read_text(f"{base}/queue/rotational") or "").strip()
        rotational = (rota_txt == "1") if rota_txt in {"0", "1"} else None
        tran = (broker.read_text(f"{base}/device/transport") or "").strip() or None
        if not tran and name.startswith("nvme"):
            tran = "nvme"
        model = (broker.read_text(f"{base}/device/model") or "").strip() or None
        slaves = broker.list_dir(f"{base}/slaves")
        holders = broker.list_dir(f"{base}/holders")
        dm_name = (broker.read_text(f"{base}/dm/name") or "").strip()
        node_type = "dm" if dm_name else "disk"
        cur_link, max_link = _read_pci_link_for_block(broker, name)
        mnt, fstype = mounts.get(dm_name or name, (None, None))
        media = classify_media_kind(
            name=name,
            transport=tran,
            rotational=rotational,
            model=model,
            is_virtual_guest=is_virt,
            node_type=node_type,
        )
        nodes.append(
            BlockDeviceNode(
                name=dm_name or name,
                kname=name,
                node_type=node_type,
                size_bytes=size_bytes,
                transport=tran,
                media_kind=media,  # type: ignore[arg-type]
                rotational=rotational,
                model=model,
                fstype=fstype,
                mountpoint=mnt,
                pcie_current_link=cur_link,
                pcie_max_link=max_link,
                parents=slaves,
                children=holders,
            )
        )
    return nodes, sources


def _enrich_sysfs_slaves_and_lineage(
    broker: CapabilityBroker,
    nodes: list[BlockDeviceNode],
) -> tuple[list[str], bool | None, str | None]:
    """Augment parent edges from /sys/block/*/slaves and trace '/' mount lineage."""
    by_name = {n.name: n for n in nodes}
    by_kname = {n.kname: n for n in nodes if n.kname}

    # Merge any slave edges exposed in sysfs (useful for LUKS / LVM).
    for node in nodes:
        k = node.kname or node.name
        for slave in broker.list_dir(f"/sys/block/{k}/slaves"):
            mapped = by_kname.get(slave)
            target_name = mapped.name if mapped else slave
            if target_name not in node.parents:
                node.parents.append(target_name)

    root_node = next((n for n in nodes if n.mountpoint == "/"), None)
    if root_node is None:
        return [], None, None

    lineage: list[str] = []
    encrypted = False
    physical_media: str | None = None
    seen: set[str] = set()
    cur: BlockDeviceNode | None = root_node

    while cur is not None and cur.name not in seen:
        seen.add(cur.name)
        lineage.append(cur.name)
        if cur.node_type == "crypt" or cur.fstype == "crypto_LUKS" or "luks" in cur.name.lower():
            encrypted = True
        if cur.node_type == "disk" and cur.media_kind != "logical":
            physical_media = cur.media_kind
            break
        if not cur.parents:
            break
        parent_key = cur.parents[0]
        # Partition names (nvme0n1p2) -> strip partition suffix if parent node missing.
        cur = by_name.get(parent_key) or by_kname.get(parent_key)

    return lineage, encrypted, physical_media


def collect_storage_devices(
    broker: CapabilityBroker,
    elevation: ElevationManager | None = None,
    *,
    device_filter: str | None = None,
    include_health: bool = False,
) -> EvidenceBundle:
    """Collect block devices, NVMe/SATA media classification, PCIe link speeds, and mount lineage."""
    if getattr(broker.backend, "is_live_macos", False):
        from hwqa.probes.macos import collect_macos_storage

        return collect_macos_storage(
            broker, elevation, device_filter=device_filter, include_health=include_health
        )

    caps_data = collect_capabilities(broker, elevation).structured_data
    is_virt = str(caps_data.get("virtualization") or "none") not in {"", "none"}

    sources: list[str] = []
    warnings: list[str] = []
    elevation_needs: list[ElevationNeed] = []
    nodes: list[BlockDeviceNode] = []

    res_json = broker.run_probe("lsblk_json")
    if res_json.returncode == 0 and res_json.stdout.strip():
        nodes = _parse_lsblk_json(res_json.stdout, broker, is_virt=is_virt)
        if nodes:
            sources.append("lsblk --json --bytes")

    if not nodes:
        res_pairs = broker.run_probe("lsblk_pairs")
        if res_pairs.returncode == 0 and res_pairs.stdout.strip():
            sources.append("lsblk -b -P")
            for line in res_pairs.stdout.splitlines():
                tokens = shlex.split(line)
                kv = dict(tok.split("=", 1) for tok in tokens if "=" in tok)
                name = kv.get("NAME")
                if not name:
                    continue
                kname = kv.get("KNAME") or name
                ntype = kv.get("TYPE", "disk").lower()
                sz = int(kv["SIZE"]) if kv.get("SIZE", "").isdigit() else None
                tran = kv.get("TRAN") or None
                rota = kv.get("ROTA") == "1" if kv.get("ROTA") in {"0", "1"} else None
                model = kv.get("MODEL") or None
                cur_link, max_link = _read_pci_link_for_block(broker, kname) if ntype == "disk" else (None, None)
                nodes.append(
                    BlockDeviceNode(
                        name=name,
                        kname=kname,
                        node_type=ntype,
                        size_bytes=sz,
                        transport=tran,
                        media_kind=classify_media_kind(  # type: ignore[arg-type]
                            name=name,
                            transport=tran,
                            rotational=rota,
                            model=model,
                            is_virtual_guest=is_virt,
                            node_type=ntype,
                        ),
                        rotational=rota,
                        model=model,
                        fstype=kv.get("FSTYPE") or None,
                        mountpoint=kv.get("MOUNTPOINT") or None,
                        pcie_current_link=cur_link,
                        pcie_max_link=max_link,
                        parents=[kv["PKNAME"]] if kv.get("PKNAME") else [],
                    )
                )

    if not nodes:
        nodes, fb_sources = _parse_sysfs_storage_fallback(broker, is_virt=is_virt)
        sources.extend(fb_sources)

    if device_filter:
        df_low = device_filter.lower()
        nodes = [n for n in nodes if df_low in n.name.lower() or (n.kname and df_low in n.kname.lower())]

    if include_health and elevation is not None:
        for node in nodes:
            if node.node_type == "disk" and node.media_kind in {"nvme", "sata_ssd", "hdd"}:
                dev_token = node.kname or node.name
                res = elevation.run_privileged_probe(
                    "priv_nvme_smart",
                    capability=f"smart_health_{dev_token}",
                    reason=f"Read SMART/NVMe health counters for /dev/{dev_token}.",
                    block_device=dev_token,
                )
                if res is None:
                    elevation_needs.append(
                        ElevationNeed(
                            capability=f"smart_health_{dev_token}",
                            subcommand=f"nvme-smart {dev_token}",
                            reason=f"Root/CAP_SYS_RAWIO access required to query SMART health on /dev/{dev_token}.",
                            blocked_fields=["smart_health", "nvme_wear_pct"],
                        )
                    )
                elif res.returncode == 0 and res.stdout.strip():
                    sources.append(f"smartctl:{dev_token}")
                    try:
                        sdata = json.loads(res.stdout)
                        passed = sdata.get("smart_status", {}).get("passed")
                        if passed is not None:
                            node.smart_health = "PASSED" if passed else "FAILED"
                        wear = sdata.get("nvme_smart_health_information_log", {}).get("percentage_used")
                        if isinstance(wear, int):
                            node.nvme_wear_pct = wear
                    except json.JSONDecodeError:
                        pass

    root_lineage, root_enc, root_media = _enrich_sysfs_slaves_and_lineage(broker, nodes)
    graph = BlockLineageGraph(
        devices=nodes,
        root_mount_lineage=root_lineage,
        root_is_encrypted=root_enc,
        root_physical_media=root_media,
    )

    facts: list[FactRecord] = []
    phys_disks = [d for d in nodes if d.node_type == "disk"]
    for idx, disk in enumerate(phys_disks):
        facts.append(
            FactRecord(
                fact_id=f"storage.disk.{disk.name}.media_kind",
                category="storage",
                label=f"Disk {disk.name} media type",
                value=disk.media_kind,
                confidence=Confidence.VERIFIED,
                source=sources[0] if sources else "/sys/block",
                volatility=VolatilityClass.HOTPLUG_5S,
                observed_strings=[disk.model] if disk.model else [],
            )
        )
        if disk.size_bytes is not None:
            facts.append(
                FactRecord(
                    fact_id=f"storage.disk.{disk.name}.size_bytes",
                    category="storage",
                    label=f"Disk {disk.name} capacity",
                    value=disk.size_bytes,
                    unit="bytes",
                    confidence=Confidence.VERIFIED,
                    source=sources[0] if sources else "/sys/block",
                    volatility=VolatilityClass.HOTPLUG_5S,
                    caveats=[f"Human size: {format_gib_and_gb(disk.size_bytes)}"],
                )
            )
        if disk.pcie_max_link:
            facts.append(
                FactRecord(
                    fact_id=f"storage.disk.{disk.name}.pcie_link",
                    category="storage",
                    label=f"Disk {disk.name} PCIe link (current / max)",
                    value=f"{disk.pcie_current_link or 'unknown'} / {disk.pcie_max_link}",
                    confidence=Confidence.VERIFIED,
                    source="/sys/bus/pci",
                )
            )
        if idx > 16:
            break

    if root_lineage:
        facts.append(
            FactRecord(
                fact_id="storage.root.lineage",
                category="storage",
                label="Root (/) mount block lineage",
                value=" -> ".join(root_lineage),
                confidence=Confidence.VERIFIED,
                source="/sys/block/slaves",
            )
        )
    if root_media:
        facts.append(
            FactRecord(
                fact_id="storage.root.physical_media",
                category="storage",
                label="Root (/) underlying physical media",
                value=root_media,
                confidence=Confidence.VERIFIED,
                source="/sys/block/slaves",
            )
        )

    payload = graph.model_dump()
    return EvidenceBundle(
        subsystem="storage",
        facts=facts,
        structured_data=payload,
        elevation_needs=elevation_needs,
        warnings=warnings,
        probe_sources_used=sources,
        snapshot_hash=stable_bundle_hash(payload),
    )
