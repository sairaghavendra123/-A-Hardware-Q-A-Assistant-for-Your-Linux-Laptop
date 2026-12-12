"""Consent-gated Tier-1 privilege escalation manager for hwqa-priv-probe."""

from __future__ import annotations

import os
import shutil
from pathlib import Path
from typing import Callable

from hwqa.backend.protocol import CommandResult, SystemBackend
from hwqa.config import ElevationPolicy
from hwqa.security.broker import CapabilityBroker

ConsentCallback = Callable[[str, str], bool]


class ElevationManager:
    """Manages scoped Tier-1 helper discovery, user consent, and graceful denial."""

    _DEFAULT_HELPER_LOCATIONS = (
        "/usr/local/libexec/hwqa-priv-probe",
        "/usr/libexec/hwqa-priv-probe",
        "/usr/local/bin/hwqa-priv-probe",
    )

    def __init__(
        self,
        broker: CapabilityBroker,
        *,
        policy: ElevationPolicy = ElevationPolicy.ASK,
        helper_override: str | None = None,
        consent_callback: ConsentCallback | None = None,
    ) -> None:
        self._broker = broker
        self._policy = policy
        self._helper_override = helper_override
        self._consent_callback = consent_callback
        self._session_grants: dict[str, bool] = {}

    @property
    def policy(self) -> ElevationPolicy:
        return self._policy

    @policy.setter
    def policy(self, value: ElevationPolicy) -> None:
        self._policy = value

    def resolve_helper_path(self) -> str | None:
        """Locate the trusted fixed-subcommand helper executable."""
        backend: SystemBackend = self._broker.backend
        if not backend.is_live_linux:
            return "snapshot-priv-helper"

        candidates = list(self._DEFAULT_HELPER_LOCATIONS)
        local_bin = Path(__file__).resolve().parents[3] / "bin" / "hwqa-priv-probe"
        if local_bin.is_file():
            candidates.append(str(local_bin))
        if self._helper_override:
            candidates.insert(0, self._helper_override)

        for candidate in candidates:
            p = Path(candidate)
            if p.is_file() and os.access(p, os.X_OK):
                return str(p)
        return None

    def available_elevation_runner(self) -> tuple[str, ...] | None:
        """Pick the least-intrusive elevation runner available on Linux."""
        backend = self._broker.backend
        if not backend.is_live_linux:
            return ()
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            return ()

        # Check passwordless sudo first so narrow sudoers configs avoid GUI prompts.
        sudo_path = self._broker.binary_available("sudo")
        if sudo_path:
            helper = self.resolve_helper_path()
            if helper:
                return (sudo_path, "-n") if self._can_sudo_nopasswd(sudo_path, helper) else None

        pkexec_path = self._broker.binary_available("pkexec")
        if pkexec_path:
            return (pkexec_path,)
        if sudo_path:
            return (sudo_path,)
        return None

    @staticmethod
    def _can_sudo_nopasswd(sudo_path: str, helper_path: str) -> bool:
        import subprocess

        try:
            res = subprocess.run(
                [sudo_path, "-n", "-l", helper_path],
                shell=False,
                capture_output=True,
                timeout=1.5,
                check=False,
            )
            return res.returncode == 0
        except Exception:
            return False

    def detect_runner_label(self) -> str | None:
        if not self._broker.backend.is_live_linux:
            return "snapshot-helper"
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            return "root"
        if self._broker.binary_available("pkexec"):
            return "pkexec"
        if self._broker.binary_available("sudo"):
            return "sudo"
        if shutil.which("doas"):
            return "doas"
        return None

    def run_privileged_probe(
        self,
        probe_id: str,
        *,
        capability: str,
        reason: str,
        block_device: str | None = None,
    ) -> CommandResult | None:
        """Execute a Tier-1 probe if permitted by policy and user consent."""
        if self._policy == ElevationPolicy.NEVER:
            return None

        if capability in self._session_grants:
            if not self._session_grants[capability]:
                return None
        elif self._policy == ElevationPolicy.ASK:
            if self._consent_callback is None:
                return None
            granted = self._consent_callback(capability, reason)
            self._session_grants[capability] = granted
            if not granted:
                return None

        helper_path = self.resolve_helper_path()
        if not helper_path:
            return CommandResult(
                probe_id=probe_id,
                argv=(probe_id,),
                returncode=127,
                stdout="",
                stderr="hwqa-priv-probe helper not installed",
                binary_missing=True,
            )

        runner: tuple[str, ...] | None = ()
        if self._broker.backend.is_live_linux and hasattr(os, "geteuid") and os.geteuid() != 0:
            pkexec_path = self._broker.binary_available("pkexec")
            sudo_path = self._broker.binary_available("sudo")
            if sudo_path and self._can_sudo_nopasswd(sudo_path, helper_path):
                runner = (sudo_path, "-n")
            elif pkexec_path and (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
                runner = (pkexec_path,)
            elif sudo_path:
                runner = (sudo_path,)
            elif pkexec_path:
                runner = (pkexec_path,)
            else:
                return CommandResult(
                    probe_id=probe_id,
                    argv=(probe_id,),
                    returncode=126,
                    stdout="",
                    stderr="Neither pkexec nor sudo is available for Tier-1 elevation",
                    permission_denied=True,
                )

        return self._broker.run_probe(
            probe_id,
            block_device=block_device,
            helper_path=helper_path,
            elevation_runner=runner,
        )
