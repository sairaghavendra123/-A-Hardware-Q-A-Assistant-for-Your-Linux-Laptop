"""Live macOS (Darwin) SystemBackend executing strictly allowlisted read-only host probes."""

from __future__ import annotations

import os
import subprocess
import sys
import time
from threading import Lock

from hwqa.backend.live_linux import LiveLinuxBackend
from hwqa.backend.protocol import CommandResult, SecurityBoundaryError
from hwqa.security.sandbox import build_sanitized_env

_TRUSTED_BIN_DIRS = (
    "/usr/sbin",
    "/usr/bin",
    "/sbin",
    "/bin",
)

# system_profiler aggregates multiple subsystems and takes ~1.5s; memoize briefly across snapshot calls.
_MEMOIZED_PROBE_TTLS: dict[str, float] = {
    "macos_system_profiler": 10.0,
    "macos_networksetup_ports": 10.0,
    "macos_diskutil_root": 5.0,
    "macos_fdesetup_status": 5.0,
}


class LiveMacOSBackend:
    """Production macOS backend executing allowlisted read-only Darwin utilities without a shell."""

    def __init__(self) -> None:
        self._memo_lock = Lock()
        self._memo: dict[str, tuple[float, CommandResult]] = {}

    @property
    def backend_name(self) -> str:
        return "live-macos"

    @property
    def is_live_linux(self) -> bool:
        return False

    @property
    def is_live_macos(self) -> bool:
        return sys.platform == "darwin"

    def clear_probe_cache(self) -> None:
        with self._memo_lock:
            self._memo.clear()

    def read_virtual_file(self, virtual_path: str, max_bytes: int = 524_288) -> str | None:
        LiveLinuxBackend._validate_virtual_path(virtual_path)
        return None

    def read_virtual_bytes(self, virtual_path: str, max_bytes: int = 524_288) -> bytes | None:
        LiveLinuxBackend._validate_virtual_path(virtual_path)
        return None

    def list_virtual_dir(self, virtual_path: str) -> list[str]:
        LiveLinuxBackend._validate_virtual_path(virtual_path)
        return []

    def virtual_path_exists(self, virtual_path: str) -> bool:
        LiveLinuxBackend._validate_virtual_path(virtual_path)
        return False

    def virtual_symlink_target(self, virtual_path: str) -> str | None:
        LiveLinuxBackend._validate_virtual_path(virtual_path)
        return None

    def binary_available(self, binary_name: str) -> str | None:
        if "/" in binary_name or "\x00" in binary_name:
            raise SecurityBoundaryError(f"Invalid binary name: {binary_name!r}")
        for d in _TRUSTED_BIN_DIRS:
            candidate = os.path.join(d, binary_name)
            if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
                return candidate
        return None

    def run_allowlisted_command(
        self,
        probe_id: str,
        argv_template: tuple[str, ...],
        timeout_s: float = 3.0,
        max_stdout_bytes: int = 2_097_152,
        use_privileged_helper: bool = False,
        elevation_runner: tuple[str, ...] | None = None,
    ) -> CommandResult:
        if use_privileged_helper:
            return CommandResult(
                probe_id=probe_id,
                argv=argv_template,
                returncode=1,
                stdout="",
                stderr="Linux privileged helper is not used on macOS.",
                permission_denied=True,
            )

        ttl = _MEMOIZED_PROBE_TTLS.get(probe_id)
        if ttl is not None:
            now = time.monotonic()
            with self._memo_lock:
                cached = self._memo.get(probe_id)
                if cached is not None and (now - cached[0]) <= ttl:
                    return cached[1]

        resolved_bin = self.binary_available(argv_template[0])
        if not resolved_bin:
            return CommandResult(
                probe_id=probe_id,
                argv=argv_template,
                returncode=127,
                stdout="",
                stderr=f"Binary not found in trusted paths: {argv_template[0]}",
                binary_missing=True,
            )

        full_argv = (resolved_bin,) + argv_template[1:]
        env = build_sanitized_env()

        try:
            proc = subprocess.run(
                list(full_argv),
                shell=False,
                capture_output=True,
                env=env,
                timeout=timeout_s,
                cwd="/",
                check=False,
            )
            raw_out = proc.stdout or b""
            raw_err = proc.stderr or b""
            truncated = len(raw_out) > max_stdout_bytes
            stdout = raw_out[:max_stdout_bytes].decode("utf-8", errors="replace")
            stderr = raw_err[:65536].decode("utf-8", errors="replace")
            perm_denied = proc.returncode in (1, 126) and (
                "permission denied" in stderr.lower()
                or "not authorized" in stderr.lower()
                or "operation not permitted" in stderr.lower()
                or "authorizationcreate() failed" in stderr.lower()
            )
            result = CommandResult(
                probe_id=probe_id,
                argv=full_argv,
                returncode=proc.returncode,
                stdout=stdout,
                stderr=stderr,
                truncated=truncated,
                permission_denied=perm_denied,
            )
        except subprocess.TimeoutExpired:
            result = CommandResult(
                probe_id=probe_id,
                argv=full_argv,
                returncode=124,
                stdout="",
                stderr=f"Probe timed out after {timeout_s}s",
                timed_out=True,
            )
        except OSError as exc:
            result = CommandResult(
                probe_id=probe_id,
                argv=full_argv,
                returncode=126,
                stdout="",
                stderr=str(exc),
                error=str(exc),
            )

        if ttl is not None and result.returncode == 0:
            with self._memo_lock:
                self._memo[probe_id] = (time.monotonic(), result)
        return result
