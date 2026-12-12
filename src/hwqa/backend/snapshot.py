"""Cross-platform SnapshotReplayBackend for Virtual Laptop profiles and security tests."""

from __future__ import annotations

import json
import os
import posixpath
from pathlib import Path
from typing import Any

from hwqa.backend.protocol import CommandResult, SecurityBoundaryError

_ALLOWED_ROOTS = ("/sys", "/proc", "/etc/os-release", "/etc/lsb-release", "/etc/alpine-release")
_MAX_SYMLINK_HOPS = 6


class SnapshotReplayBackend:
    """Replays recorded /proc, /sys, and command outputs on Windows or Linux."""

    def __init__(self, profile_dir: Path | str) -> None:
        self._profile_dir = Path(profile_dir).resolve()
        self._fs_root = (self._profile_dir / "fs").resolve()
        self._cmd_root = (self._profile_dir / "commands").resolve()
        self._meta: dict[str, Any] = {}
        meta_path = self._profile_dir / "meta.json"
        if meta_path.is_file():
            self._meta = json.loads(meta_path.read_text(encoding="utf-8"))

    @property
    def backend_name(self) -> str:
        return f"snapshot:{self._profile_dir.name}"

    @property
    def is_live_linux(self) -> bool:
        return False

    @property
    def profile_meta(self) -> dict[str, Any]:
        return dict(self._meta)

    @staticmethod
    def _validate_virtual_path(virtual_path: str) -> str:
        if "\x00" in virtual_path:
            raise SecurityBoundaryError("Null byte in virtual path")
        if "\\" in virtual_path:
            raise SecurityBoundaryError(f"Backslash disallowed in virtual path: {virtual_path!r}")
        raw_parts = [p for p in virtual_path.split("/") if p]
        if ".." in raw_parts:
            raise SecurityBoundaryError(f"Parent traversal disallowed: {virtual_path!r}")
        norm = posixpath.normpath(virtual_path)
        if not norm.startswith("/"):
            raise SecurityBoundaryError(f"Virtual path must be absolute: {virtual_path!r}")
        if any(norm == root or norm.startswith(root + "/") for root in _ALLOWED_ROOTS):
            return norm
        raise SecurityBoundaryError(f"Virtual path outside allowed kernel roots: {virtual_path!r}")

    def _resolve_confined(self, virtual_path: str, *, follow_sys_symlinks: bool = True) -> Path | None:
        """Resolve a virtual path inside fs_root, rejecting symlink escapes."""
        norm = self._validate_virtual_path(virtual_path)
        rel_parts = [p for p in norm.lstrip("/").split("/") if p and p != "."]

        current = self._fs_root
        if not current.exists():
            return None

        virtual_symlinks: dict[str, str] = self._meta.get("symlinks", {})

        for hop in range(_MAX_SYMLINK_HOPS + 1):
            cur = current
            cur_vpath = ""
            restarted = False
            for idx, part in enumerate(rel_parts):
                cur_vpath = f"{cur_vpath}/{part}"
                # Support simulated symlinks in meta.json so Windows tests run without admin symlink perms.
                if cur_vpath in virtual_symlinks:
                    if not follow_sys_symlinks:
                        return None
                    target = virtual_symlinks[cur_vpath]
                    resolved_v = self._resolve_virtual_symlink_target(
                        posixpath.dirname(cur_vpath), target, norm
                    )
                    remaining = rel_parts[idx + 1 :]
                    next_norm = posixpath.join(resolved_v, *remaining)
                    self._validate_virtual_path(next_norm)
                    rel_parts = [p for p in next_norm.lstrip("/").split("/") if p and p != "."]
                    restarted = True
                    break

                candidate = cur / part
                if not candidate.exists() and ":" in part:
                    encoded_candidate = cur / part.replace(":", "%3A")
                    if encoded_candidate.exists() or encoded_candidate.is_symlink():
                        candidate = encoded_candidate
                if candidate.is_symlink():
                    if not follow_sys_symlinks:
                        return None
                    raw_target = os.readlink(candidate)
                    if Path(raw_target).is_absolute():
                        raise SecurityBoundaryError(
                            f"Absolute OS symlink escape rejected: {raw_target!r}"
                        )
                    target_resolved = candidate.resolve()
                    if not target_resolved.is_relative_to(self._fs_root):
                        raise SecurityBoundaryError(
                            f"Symlink escaped snapshot fs root: {candidate} -> {target_resolved}"
                        )
                    candidate = target_resolved

                cur = candidate

            if restarted:
                continue

            resolved = cur.resolve()
            if not resolved.is_relative_to(self._fs_root):
                raise SecurityBoundaryError(f"Resolved path escaped snapshot root: {resolved}")
            return resolved

        raise SecurityBoundaryError(f"Exceeded max symlink hops ({_MAX_SYMLINK_HOPS}): {virtual_path!r}")

    @staticmethod
    def _resolve_virtual_symlink_target(parent_vdir: str, target: str, original: str) -> str:
        if target.startswith("/"):
            resolved = posixpath.normpath(target)
        else:
            resolved = posixpath.normpath(posixpath.join(parent_vdir, target))
        if not (resolved == "/sys" or resolved.startswith("/sys/")):
            raise SecurityBoundaryError(
                f"Simulated symlink escaped /sys root ({original!r} -> {resolved!r})"
            )
        return resolved

    def read_virtual_bytes(self, virtual_path: str, max_bytes: int = 524_288) -> bytes | None:
        resolved = self._resolve_confined(virtual_path)
        if resolved is None or not resolved.is_file():
            return None
        return resolved.read_bytes()[:max_bytes]

    def read_virtual_file(self, virtual_path: str, max_bytes: int = 524_288) -> str | None:
        raw = self.read_virtual_bytes(virtual_path, max_bytes=max_bytes)
        if raw is None:
            return None
        return raw.decode("utf-8", errors="replace")

    def list_virtual_dir(self, virtual_path: str) -> list[str]:
        resolved = self._resolve_confined(virtual_path)
        names: set[str] = set()
        if resolved is not None and resolved.is_dir():
            names.update(entry.name.replace("%3A", ":") for entry in resolved.iterdir())
        norm = self._validate_virtual_path(virtual_path).rstrip("/")
        for vpath in self._meta.get("symlinks", {}):
            if posixpath.dirname(vpath) == norm:
                names.add(posixpath.basename(vpath))
        return sorted(names)

    def virtual_path_exists(self, virtual_path: str) -> bool:
        resolved = self._resolve_confined(virtual_path)
        if resolved is not None and resolved.exists():
            return True
        norm = self._validate_virtual_path(virtual_path)
        return norm in self._meta.get("symlinks", {})

    def virtual_symlink_target(self, virtual_path: str) -> str | None:
        norm = self._validate_virtual_path(virtual_path)
        virtual_symlinks: dict[str, str] = self._meta.get("symlinks", {})
        if norm in virtual_symlinks:
            return virtual_symlinks[norm]
        resolved = self._resolve_confined(norm, follow_sys_symlinks=False)
        if resolved is not None and resolved.is_symlink():
            return os.readlink(resolved)
        return None

    def binary_available(self, binary_name: str) -> str | None:
        if "/" in binary_name or "\x00" in binary_name:
            raise SecurityBoundaryError(f"Invalid binary name: {binary_name!r}")
        bins: dict[str, bool] = self._meta.get("available_binaries", {})
        if binary_name in bins:
            return f"/usr/bin/{binary_name}" if bins[binary_name] else None
        # Also infer availability if command fixture exists.
        if (self._cmd_root / f"{binary_name}.json").is_file() or (
            self._cmd_root / f"{binary_name}.txt"
        ).is_file():
            return f"/usr/bin/{binary_name}"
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
        if use_privileged_helper and self._meta.get("deny_elevation", False):
            return CommandResult(
                probe_id=probe_id,
                argv=argv_template,
                returncode=1,
                stdout="",
                stderr="Permission denied (simulated unprivileged profile)",
                permission_denied=True,
            )

        json_fixture = self._cmd_root / f"{probe_id}.json"
        txt_fixture = self._cmd_root / f"{probe_id}.txt"
        if json_fixture.is_file():
            data = json.loads(json_fixture.read_text(encoding="utf-8"))
            stdout = str(data.get("stdout", ""))[:max_stdout_bytes]
            return CommandResult(
                probe_id=probe_id,
                argv=argv_template,
                returncode=int(data.get("returncode", 0)),
                stdout=stdout,
                stderr=str(data.get("stderr", "")),
                permission_denied=bool(data.get("permission_denied", False)),
                binary_missing=bool(data.get("binary_missing", False)),
            )
        if txt_fixture.is_file():
            stdout = txt_fixture.read_text(encoding="utf-8")[:max_stdout_bytes]
            return CommandResult(
                probe_id=probe_id,
                argv=argv_template,
                returncode=0,
                stdout=stdout,
                stderr="",
            )
        return CommandResult(
            probe_id=probe_id,
            argv=argv_template,
            returncode=127,
            stdout="",
            stderr=f"Binary or snapshot fixture missing for {probe_id}",
            binary_missing=True,
        )
