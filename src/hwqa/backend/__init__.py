"""OS and fixture-replay system backends."""

from hwqa.backend.live_linux import LiveLinuxBackend
from hwqa.backend.protocol import CommandResult, SecurityBoundaryError, SystemBackend
from hwqa.backend.snapshot import SnapshotReplayBackend

__all__ = [
    "CommandResult",
    "LiveLinuxBackend",
    "SecurityBoundaryError",
    "SnapshotReplayBackend",
    "SystemBackend",
]
