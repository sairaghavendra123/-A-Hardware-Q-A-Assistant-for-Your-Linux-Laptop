"""Live Linux SystemBackend with dirfd-anchored openat traversal and zero-shell execve."""

from __future__ import annotations

import errno
import os
import posixpath
import stat
import subprocess
import sys

from hwqa.backend.protocol import CommandResult, SecurityBoundaryError
from hwqa.security.sandbox import apply_child_isolation, build_sanitized_env

_TRUSTED_BIN_DIRS = (
    "/usr/sbin",
    "/usr/bin",
    "/sbin",
    "/bin",
    "/run/current-system/sw/bin",
)

_ALLOWED_VIRTUAL_PREFIXES = ("/sys", "/proc")
_ALLOWED_ETC_FILES = frozenset({"/etc/os-release", "/etc/lsb-release", "/etc/alpine-release"})
_MAX_SYMLINK_HOPS = 6


class LiveLinuxBackend:
    """Production Linux backend executing allowlisted binaries and pinned sysfs/procfs reads."""

    def __init__(self, *, enable_landlock: bool = True) -> None:
        self._enable_landlock = enable_landlock

    @property
    def backend_name(self) -> str:
        return "live-linux"

    @property
    def is_live_linux(self) -> bool:
        return sys.platform.startswith("linux")

    @staticmethod
    def _validate_virtual_path(virtual_path: str) -> str:
        if "\x00" in virtual_path:
            raise SecurityBoundaryError("Null byte in virtual path")
        norm = posixpath.normpath(virtual_path)
        if not norm.startswith("/"):
            raise SecurityBoundaryError(f"Virtual path must be absolute: {virtual_path!r}")
        if norm in _ALLOWED_ETC_FILES:
            return norm
        for prefix in _ALLOWED_VIRTUAL_PREFIXES:
            if norm == prefix or norm.startswith(prefix + "/"):
                return norm
        raise SecurityBoundaryError(f"Virtual path outside allowed kernel roots: {virtual_path!r}")

    def _open_pinned_fd(self, virtual_path: str, *, want_dir: bool = False) -> int | None:
        """Traverse path from pinned root dirfd using O_NOFOLLOW to prevent TOCTOU escapes.

        Legitimate relative symlinks inside /sys (e.g. /sys/block/nvme0n1/device) are resolved
        in-memory strictly within /sys up to _MAX_SYMLINK_HOPS before continuing traversal.
        """
        norm = self._validate_virtual_path(virtual_path)
        if norm in _ALLOWED_ETC_FILES:
            root = "/etc"
            rel = norm[len("/etc/") :]
        elif norm == "/sys" or norm.startswith("/sys/"):
            root = "/sys"
            rel = norm[len("/sys") :].lstrip("/")
        else:
            root = "/proc"
            rel = norm[len("/proc") :].lstrip("/")

        o_nofollow = getattr(os, "O_NOFOLLOW", 0)
        o_directory = getattr(os, "O_DIRECTORY", 0)
        o_cloexec = getattr(os, "O_CLOEXEC", 0)

        current_rel = rel
        for _hop in range(_MAX_SYMLINK_HOPS + 1):
            try:
                cur_fd = os.open(root, os.O_RDONLY | o_directory | o_cloexec)
            except OSError:
                return None

            if not current_rel:
                if want_dir:
                    return cur_fd
                os.close(cur_fd)
                return None

            parts = [p for p in current_rel.split("/") if p and p != "."]
            restarted = False
            traversed: list[str] = []

            try:
                for idx, part in enumerate(parts):
                    if part == "..":
                        raise SecurityBoundaryError(f"Parent traversal disallowed: {virtual_path!r}")
                    is_last = idx == len(parts) - 1
                    flags = os.O_RDONLY | o_nofollow | o_cloexec
                    if not is_last or want_dir:
                        flags |= o_directory

                    try:
                        next_fd = os.open(part, flags, dir_fd=cur_fd)
                    except OSError as exc:
                        # ELOOP occurs when a segment is a symlink; allow confined /sys hops.
                        if exc.errno in (errno.ELOOP, errno.ENOTDIR) and root == "/sys":
                            try:
                                target = os.readlink(part, dir_fd=cur_fd)
                            except OSError:
                                return None
                            cur_virtual_dir = posixpath.join(root, *traversed)
                            resolved = posixpath.normpath(
                                target if target.startswith("/") else posixpath.join(cur_virtual_dir, target)
                            )
                            if not (resolved == "/sys" or resolved.startswith("/sys/")):
                                raise SecurityBoundaryError(
                                    f"Symlink target escaped /sys root: {target!r} -> {resolved!r}"
                                ) from exc
                            remaining = parts[idx + 1 :]
                            new_norm = posixpath.join(resolved, *remaining)
                            current_rel = new_norm[len("/sys") :].lstrip("/")
                            restarted = True
                            break
                        return None

                    os.close(cur_fd)
                    cur_fd = next_fd
                    traversed.append(part)

                if restarted:
                    continue

                st = os.fstat(cur_fd)
                if want_dir:
                    if not stat.S_ISDIR(st.st_mode):
                        os.close(cur_fd)
                        return None
                    return cur_fd
                if not stat.S_ISREG(st.st_mode):
                    os.close(cur_fd)
                    return None
                return cur_fd
            except BaseException:
                try:
                    os.close(cur_fd)
                except OSError:
                    pass
                raise

        raise SecurityBoundaryError(f"Exceeded max symlink hops ({_MAX_SYMLINK_HOPS}): {virtual_path!r}")

    def read_virtual_bytes(self, virtual_path: str, max_bytes: int = 524_288) -> bytes | None:
        fd = self._open_pinned_fd(virtual_path, want_dir=False)
        if fd is None:
            return None
        try:
            chunks: list[bytes] = []
            remaining = max_bytes
            while remaining > 0:
                chunk = os.read(fd, min(65536, remaining))
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            return b"".join(chunks)
        except OSError:
            return None
        finally:
            os.close(fd)

    def read_virtual_file(self, virtual_path: str, max_bytes: int = 524_288) -> str | None:
        raw = self.read_virtual_bytes(virtual_path, max_bytes=max_bytes)
        if raw is None:
            return None
        return raw.decode("utf-8", errors="replace")

    def list_virtual_dir(self, virtual_path: str) -> list[str]:
        fd = self._open_pinned_fd(virtual_path, want_dir=True)
        if fd is None:
            return []
        try:
            # Duplicate FD before os.listdir/scandir closes its argument on Python.
            dup_fd = os.dup(fd)
            return sorted(os.listdir(dup_fd))
        except OSError:
            return []
        finally:
            os.close(fd)

    def virtual_path_exists(self, virtual_path: str) -> bool:
        norm = self._validate_virtual_path(virtual_path)
        fd = self._open_pinned_fd(norm, want_dir=False)
        if fd is not None:
            os.close(fd)
            return True
        dfd = self._open_pinned_fd(norm, want_dir=True)
        if dfd is not None:
            os.close(dfd)
            return True
        return False

    def virtual_symlink_target(self, virtual_path: str) -> str | None:
        norm = self._validate_virtual_path(virtual_path)
        parent = posixpath.dirname(norm)
        name = posixpath.basename(norm)
        dfd = self._open_pinned_fd(parent, want_dir=True)
        if dfd is None:
            return None
        try:
            target = os.readlink(name, dir_fd=dfd)
            return target
        except OSError:
            return None
        finally:
            os.close(dfd)

    def binary_available(self, binary_name: str) -> str | None:
        if "/" in binary_name or "\x00" in binary_name:
            raise SecurityBoundaryError(f"Invalid binary name: {binary_name!r}")
        for directory in _TRUSTED_BIN_DIRS:
            candidate = posixpath.join(directory, binary_name)
            try:
                st = os.stat(candidate)
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            # Reject world-writable binaries in trusted paths.
            if st.st_mode & stat.S_IWOTH:
                continue
            if os.access(candidate, os.X_OK):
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
        if not argv_template:
            raise SecurityBoundaryError("Empty argv template")

        if use_privileged_helper:
            helper_path = argv_template[0]
            if not helper_path.startswith("/") or not os.path.exists(helper_path):
                return CommandResult(
                    probe_id=probe_id,
                    argv=argv_template,
                    returncode=127,
                    stdout="",
                    stderr="Privileged probe helper not installed",
                    binary_missing=True,
                    error="hwqa-priv-probe not found",
                )
            full_argv = tuple(elevation_runner or ()) + argv_template
        else:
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

        extra_env = None
        if use_privileged_helper:
            extra_env = {
                k: os.environ[k]
                for k in ("DISPLAY", "XAUTHORITY", "DBUS_SESSION_BUS_ADDRESS", "TERM")
                if k in os.environ
            }
        env = build_sanitized_env(extra_safe=extra_env)

        preexec = None
        if sys.platform.startswith("linux") and not use_privileged_helper:
            enable_ll = self._enable_landlock

            def _isolate() -> None:
                apply_child_isolation(enable_landlock=enable_ll)

            preexec = _isolate

        try:
            proc = subprocess.run(
                list(full_argv),
                shell=False,
                capture_output=True,
                env=env,
                timeout=timeout_s,
                cwd="/",
                preexec_fn=preexec,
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
                or "authentication" in stderr.lower()
                or "/dev/mem" in stderr.lower()
            )
            return CommandResult(
                probe_id=probe_id,
                argv=full_argv,
                returncode=proc.returncode,
                stdout=stdout,
                stderr=stderr,
                truncated=truncated,
                permission_denied=perm_denied,
            )
        except subprocess.TimeoutExpired:
            return CommandResult(
                probe_id=probe_id,
                argv=full_argv,
                returncode=124,
                stdout="",
                stderr=f"Probe timed out after {timeout_s}s",
                timed_out=True,
            )
        except OSError as exc:
            return CommandResult(
                probe_id=probe_id,
                argv=full_argv,
                returncode=126,
                stdout="",
                stderr=str(exc),
                error=str(exc),
            )
