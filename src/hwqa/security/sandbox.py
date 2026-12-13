"""Child-process environment scrubbing, RLIMITs, PR_SET_NO_NEW_PRIVS, and Landlock LSM."""

from __future__ import annotations

import ctypes
import ctypes.util
import os
import platform
import sys

# Linux x86_64/aarch64 syscall numbers for Landlock (Linux >= 5.13).
_LANDLOCK_SYSCALLS: dict[str, tuple[int, int, int]] = {
    "x86_64": (444, 445, 446),
    "aarch64": (444, 445, 446),
}

_PR_SET_NO_NEW_PRIVS = 38
_LANDLOCK_CREATE_RULESET_VERSION = 1 << 0
_LANDLOCK_RULE_PATH_BENEATH = 1

# Read-only filesystem rights: EXECUTE | READ_FILE | READ_DIR.
_LANDLOCK_ACCESS_FS_RO = (1 << 0) | (1 << 2) | (1 << 3)
_LANDLOCK_ACCESS_FS_ALL_V1 = (1 << 13) - 1

_ALLOWED_RO_ROOTS = (
    "/sys",
    "/proc",
    "/usr",
    "/bin",
    "/sbin",
    "/lib",
    "/lib64",
    "/etc",
    "/run/current-system/sw",
    "/dev/null",
)


class _LandlockRulesetAttr(ctypes.Structure):
    _fields_ = [("handled_access_fs", ctypes.c_uint64)]


class _LandlockPathBeneathAttr(ctypes.Structure):
    _fields_ = [
        ("allowed_access", ctypes.c_uint64),
        ("parent_fd", ctypes.c_int32),
    ]


def build_sanitized_env(extra_safe: dict[str, str] | None = None) -> dict[str, str]:
    """Return a minimal scrubbed environment blocking LD_* / locale hijacking."""
    env = {
        "PATH": "/usr/sbin:/usr/bin:/sbin:/bin:/run/current-system/sw/bin",
        "LC_ALL": "C.UTF-8",
        "LANG": "C.UTF-8",
        "HOME": "/nonexistent",
    }
    if extra_safe:
        for key, value in extra_safe.items():
            if key in {"DISPLAY", "XAUTHORITY", "DBUS_SESSION_BUS_ADDRESS", "TERM"}:
                env[key] = value
    return env


def _try_enable_landlock() -> bool:
    """Attempt unprivileged read-only Landlock confinement on Linux >= 5.13."""
    if not sys.platform.startswith("linux"):
        return False
    arch = platform.machine().lower()
    syscalls = _LANDLOCK_SYSCALLS.get(arch)
    if not syscalls:
        return False

    libc_name = ctypes.util.find_library("c")
    if not libc_name:
        return False
    try:
        libc = ctypes.CDLL(libc_name, use_errno=True)
        # Ensure PR_SET_NO_NEW_PRIVS before landlock_restrict_self.
        if libc.prctl(_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
            return False

        nr_create, nr_add, nr_restrict = syscalls
        abi = libc.syscall(nr_create, 0, 0, _LANDLOCK_CREATE_RULESET_VERSION)
        if abi < 1:
            return False

        attr = _LandlockRulesetAttr(handled_access_fs=_LANDLOCK_ACCESS_FS_ALL_V1)
        ruleset_fd = libc.syscall(nr_create, ctypes.byref(attr), ctypes.sizeof(attr), 0)
        if ruleset_fd < 0:
            return False

        try:
            o_path = getattr(os, "O_PATH", os.O_RDONLY)
            for root_path in _ALLOWED_RO_ROOTS:
                if not os.path.exists(root_path):
                    continue
                try:
                    fd = os.open(root_path, o_path | os.O_CLOEXEC)
                except OSError:
                    continue
                try:
                    rule = _LandlockPathBeneathAttr(
                        allowed_access=_LANDLOCK_ACCESS_FS_RO,
                        parent_fd=fd,
                    )
                    libc.syscall(
                        nr_add,
                        ruleset_fd,
                        _LANDLOCK_RULE_PATH_BENEATH,
                        ctypes.byref(rule),
                        0,
                    )
                finally:
                    os.close(fd)

            res = libc.syscall(nr_restrict, ruleset_fd, 0)
            return res == 0
        finally:
            os.close(ruleset_fd)
    except Exception:
        return False


def apply_child_isolation(
    *,
    enable_landlock: bool = True,
    mem_limit_bytes: int = 256 * 1024 * 1024,
    cpu_seconds: int = 4,
    allow_file_writes: bool = False,
) -> None:
    """Apply POSIX RLIMITs, PR_SET_NO_NEW_PRIVS, and optional Landlock in child process."""
    if not sys.platform.startswith("linux"):
        return

    import resource

    def _safe_setrlimit(limit_id: int, target: int) -> None:
        try:
            _, hard = resource.getrlimit(limit_id)
            eff = target if hard == resource.RLIM_INFINITY else min(target, hard)
            resource.setrlimit(limit_id, (eff, eff))
        except (ValueError, OSError):
            pass

    _safe_setrlimit(resource.RLIMIT_CPU, cpu_seconds)
    # Some binaries (e.g., JVM/glibc locales) reserve virtual address space aggressively;
    # keep cap generous enough not to break lscpu/lsblk while blocking runaway leaks.
    _safe_setrlimit(resource.RLIMIT_AS, mem_limit_bytes)
    if not allow_file_writes:
        _safe_setrlimit(resource.RLIMIT_FSIZE, 0)

    if enable_landlock:
        _try_enable_landlock()
    else:
        libc_name = ctypes.util.find_library("c")
        if libc_name:
            try:
                libc = ctypes.CDLL(libc_name, use_errno=True)
                libc.prctl(_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
            except Exception:
                pass
