"""Zero-shell CapabilityBroker and static allowlisted ProbeRegistry."""

from __future__ import annotations

import re
from dataclasses import dataclass

from hwqa.backend.protocol import CommandResult, SecurityBoundaryError, SystemBackend

_BLOCK_DEV_RE = re.compile(r"^[a-z0-9]{1,16}$")


@dataclass(frozen=True)
class ProbeSpec:
    """Immutable allowlisted command specification."""

    probe_id: str
    argv_template: tuple[str, ...]
    timeout_s: float = 3.0
    max_stdout_bytes: int = 2_097_152
    privileged_subcommand: str | None = None
    requires_block_device_arg: bool = False


PROBE_REGISTRY: dict[str, ProbeSpec] = {
    "lscpu_json": ProbeSpec(
        probe_id="lscpu_json",
        argv_template=("lscpu", "--json", "--bytes"),
    ),
    "lscpu_text": ProbeSpec(
        probe_id="lscpu_text",
        argv_template=("lscpu",),
    ),
    "free_bytes": ProbeSpec(
        probe_id="free_bytes",
        argv_template=("free", "-b"),
    ),
    "lsblk_json": ProbeSpec(
        probe_id="lsblk_json",
        argv_template=(
            "lsblk",
            "--json",
            "--bytes",
            "-o",
            "NAME,KNAME,PKNAME,TYPE,SIZE,TRAN,ROTA,MODEL,SERIAL,FSTYPE,MOUNTPOINT,SUBSYSTEMS",
        ),
    ),
    "lsblk_pairs": ProbeSpec(
        probe_id="lsblk_pairs",
        argv_template=("lsblk", "-b", "-P", "-o", "NAME,KNAME,PKNAME,TYPE,SIZE,TRAN,ROTA,MODEL,FSTYPE,MOUNTPOINT"),
    ),
    "lspci_vmm": ProbeSpec(
        probe_id="lspci_vmm",
        argv_template=("lspci", "-vmm", "-nn"),
    ),
    "lspci_nn": ProbeSpec(
        probe_id="lspci_nn",
        argv_template=("lspci", "-nn"),
    ),
    "systemd_detect_virt": ProbeSpec(
        probe_id="systemd_detect_virt",
        argv_template=("systemd-detect-virt",),
        timeout_s=1.5,
    ),
    "nvidia_smi": ProbeSpec(
        probe_id="nvidia_smi",
        argv_template=(
            "nvidia-smi",
            "--query-gpu=pci.bus_id,name,memory.total,memory.used,driver_version",
            "--format=csv,noheader,nounits",
        ),
        timeout_s=3.0,
    ),
    "iw_dev": ProbeSpec(
        probe_id="iw_dev",
        argv_template=("iw", "dev"),
        timeout_s=2.0,
    ),
    "priv_dmi_memory": ProbeSpec(
        probe_id="priv_dmi_memory",
        argv_template=("dmi-memory",),
        privileged_subcommand="dmi-memory",
        timeout_s=3.0,
    ),
    "priv_dmi_system": ProbeSpec(
        probe_id="priv_dmi_system",
        argv_template=("dmi-system",),
        privileged_subcommand="dmi-system",
        timeout_s=3.0,
    ),
    "priv_nvme_smart": ProbeSpec(
        probe_id="priv_nvme_smart",
        argv_template=("nvme-smart",),
        privileged_subcommand="nvme-smart",
        requires_block_device_arg=True,
        timeout_s=4.0,
    ),
}


class CapabilityBroker:
    """Single audited gateway between hardware probes and the underlying SystemBackend."""

    def __init__(self, backend: SystemBackend) -> None:
        self._backend = backend

    @property
    def backend(self) -> SystemBackend:
        return self._backend

    def validate_block_device(self, device_name: str) -> str:
        """Strictly validate block device token against regex and live /sys/block index."""
        if not _BLOCK_DEV_RE.fullmatch(device_name):
            raise SecurityBoundaryError(f"Rejected unsafe block device identifier: {device_name!r}")
        known_blocks = set(self._backend.list_virtual_dir("/sys/block"))
        if device_name not in known_blocks:
            raise SecurityBoundaryError(f"Unknown block device in /sys/block: {device_name!r}")
        return device_name

    def read_text(self, virtual_path: str, max_bytes: int = 524_288) -> str | None:
        return self._backend.read_virtual_file(virtual_path, max_bytes=max_bytes)

    def read_bytes(self, virtual_path: str, max_bytes: int = 524_288) -> bytes | None:
        return self._backend.read_virtual_bytes(virtual_path, max_bytes=max_bytes)

    def list_dir(self, virtual_path: str) -> list[str]:
        return self._backend.list_virtual_dir(virtual_path)

    def exists(self, virtual_path: str) -> bool:
        return self._backend.virtual_path_exists(virtual_path)

    def symlink_target(self, virtual_path: str) -> str | None:
        return self._backend.virtual_symlink_target(virtual_path)

    def binary_available(self, binary_name: str) -> str | None:
        return self._backend.binary_available(binary_name)

    def run_probe(
        self,
        probe_id: str,
        *,
        block_device: str | None = None,
        helper_path: str | None = None,
        elevation_runner: tuple[str, ...] | None = None,
    ) -> CommandResult:
        """Execute an allowlisted probe by ID; arbitrary commands or flags are impossible."""
        spec = PROBE_REGISTRY.get(probe_id)
        if spec is None:
            raise SecurityBoundaryError(f"Probe ID is not allowlisted: {probe_id!r}")

        if spec.requires_block_device_arg:
            if not block_device:
                raise SecurityBoundaryError(f"Probe {probe_id} requires validated block_device")
            safe_dev = self.validate_block_device(block_device)
        else:
            safe_dev = None
            if block_device is not None:
                raise SecurityBoundaryError(f"Probe {probe_id} does not accept device arguments")

        if spec.privileged_subcommand is not None:
            if not self._backend.is_live_linux:
                # Snapshot replay tests match probe_id directly.
                argv = spec.argv_template + ((safe_dev,) if safe_dev else ())
            else:
                if not helper_path:
                    raise SecurityBoundaryError("Missing privileged helper path")
                argv = (helper_path, spec.privileged_subcommand) + ((safe_dev,) if safe_dev else ())
            return self._backend.run_allowlisted_command(
                probe_id=spec.probe_id,
                argv_template=argv,
                timeout_s=spec.timeout_s,
                max_stdout_bytes=spec.max_stdout_bytes,
                use_privileged_helper=True,
                elevation_runner=elevation_runner,
            )

        return self._backend.run_allowlisted_command(
            probe_id=spec.probe_id,
            argv_template=spec.argv_template,
            timeout_s=spec.timeout_s,
            max_stdout_bytes=spec.max_stdout_bytes,
            use_privileged_helper=False,
        )
