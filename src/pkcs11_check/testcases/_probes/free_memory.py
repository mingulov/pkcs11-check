"""How much memory this process can still take before the system ends a process."""

from __future__ import annotations

from pathlib import Path

_PROC = Path("/proc")
_GROUPS = Path("/sys/fs/cgroup")


def free_memory() -> int | None:
    """Bytes that the computer and each limit above this process leave, or None if not known.

    Only Linux tells it: the available memory, and the limits of control groups (version 2),
    which a container or a service has.
    """
    try:
        lines = (_PROC / "meminfo").read_text(encoding="utf-8").splitlines()
        (free,) = [int(line.split()[1]) * 1024 for line in lines if line.startswith("MemAvailable")]
    except (OSError, ValueError):
        return None
    return max(0, min([free, *_left_in_groups()]))


def _left_in_groups() -> list[int]:
    """What the limit of each group leaves, where there is one."""
    try:
        lines = (_PROC / "self/cgroup").read_text(encoding="utf-8").splitlines()
    except OSError:
        return []
    names = [line.removeprefix("0::/") for line in lines if line.startswith("0::/")]
    left = []
    for name in names:
        group = _GROUPS / name
        for each in (group, *group.parents):
            if each.is_relative_to(_GROUPS):
                left += _left_in(each)
    return left


def _left_in(group: Path) -> list[int]:
    try:
        most = int((group / "memory.max").read_text(encoding="utf-8"))
        used = int((group / "memory.current").read_text(encoding="utf-8"))
        stat = (group / "memory.stat").read_text(encoding="utf-8").splitlines()
        # The system gives the cache of files back before it ends a process.
        cache = sum(
            int(n) for k, n in map(str.split, stat) if k in ("inactive_file", "active_file")
        )
    except (OSError, ValueError):  # no such file, or "max" for no limit
        return []
    return [most - used + cache]
