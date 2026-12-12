"""Abstract SystemBackend protocol separating OS primitives from reasoning."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol, runtime_checkable


class SecurityBoundaryError(RuntimeError):
    """Raised when a path traversal, symlink escape, or forbidden command occurs."""


@dataclass(frozen=True)
class CommandResult:
    """Result of executing an allowlisted, zero-shell system probe."""

    probe_id: str
    argv: tuple[str, ...]
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False
    truncated: bool = False
    permission_denied: bool = False
    binary_missing: bool = False
    error: str | None = None
    metadata: dict[str, str] = field(default_factory=dict)


@runtime_checkable
class SystemBackend(Protocol):
    """Dependency-injection interface for live Linux or snapshot replay."""

    @property
    def backend_name(self) -> str:
        """Human-readable identifier for this backend."""

    @property
    def is_live_linux(self) -> bool:
        """True only when executing on a real Linux host."""

    def read_virtual_file(self, virtual_path: str, max_bytes: int = 524_288) -> str | None:
        """Read a UTF-8 virtual file under /proc, /sys, or allowlisted /etc metadata."""

    def read_virtual_bytes(self, virtual_path: str, max_bytes: int = 524_288) -> bytes | None:
        """Read raw bytes from a virtual file under /proc or /sys (e.g., Device Tree)."""

    def list_virtual_dir(self, virtual_path: str) -> list[str]:
        """List entry names inside a virtual directory."""

    def virtual_path_exists(self, virtual_path: str) -> bool:
        """Return True when a virtual path exists within allowed prefixes."""

    def virtual_symlink_target(self, virtual_path: str) -> str | None:
        """Return immediate symlink target basename/path without escaping allowed roots."""

    def binary_available(self, binary_name: str) -> str | None:
        """Return resolved trusted path of an allowlisted binary, or None."""

    def run_allowlisted_command(
        self,
        probe_id: str,
        argv_template: tuple[str, ...],
        timeout_s: float = 3.0,
        max_stdout_bytes: int = 2_097_152,
        use_privileged_helper: bool = False,
        elevation_runner: tuple[str, ...] | None = None,
    ) -> CommandResult:
        """Execute a strictly allowlisted command without invoking a shell."""
