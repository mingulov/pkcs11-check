"""How much memory this process uses at the moment, without another package.

The current amount, not the highest one: a test compares two readings to find a leak, and
the highest amount (``resource.getrusage``) hides it behind an earlier peak.
"""

from __future__ import annotations

import ctypes
import mmap
import os
import subprocess
import sys
from pathlib import Path

_STATM = Path("/proc/self/statm")


def resident_bytes() -> int | None:
    """The bytes that are in physical memory now, or None if the system does not tell.

    A system that has the number and then gives no valid one is an error (OSError, ValueError
    or CalledProcessError), so that a failed reading never looks like "no leak".
    """
    if sys.platform == "win32":
        return _from_windows()
    if _STATM.exists():
        return _from_proc()
    try:
        return _from_ps()
    except FileNotFoundError:
        return None


def _from_proc() -> int:
    """Linux: the second number, in pages."""
    return int(_STATM.read_text(encoding="ascii").split()[1]) * mmap.PAGESIZE


def _from_ps() -> int:
    """macOS, BSD and other systems with ps, which counts in 1024 bytes."""
    command = ["ps", "-o", "rss=", "-p", str(os.getpid())]
    answer = subprocess.run(command, capture_output=True, encoding="ascii", check=True)
    return int(answer.stdout) * 1024


class _Counters(ctypes.Structure):
    """PROCESS_MEMORY_COUNTERS"""

    _fields_ = [
        ("cb", ctypes.c_uint32),
        ("page_fault_count", ctypes.c_uint32),
        ("peak_working_set_size", ctypes.c_size_t),
        ("working_set_size", ctypes.c_size_t),
        ("quota_peak_paged_pool_usage", ctypes.c_size_t),
        ("quota_paged_pool_usage", ctypes.c_size_t),
        ("quota_peak_non_paged_pool_usage", ctypes.c_size_t),
        ("quota_non_paged_pool_usage", ctypes.c_size_t),
        ("pagefile_usage", ctypes.c_size_t),
        ("peak_pagefile_usage", ctypes.c_size_t),
    ]


def _from_windows() -> int:
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]
    kernel32.GetCurrentProcess.restype = ctypes.c_void_p
    ask = kernel32.K32GetProcessMemoryInfo
    ask.argtypes = [ctypes.c_void_p, ctypes.POINTER(_Counters), ctypes.c_uint32]
    ask.restype = ctypes.c_int
    counters = _Counters(cb=ctypes.sizeof(_Counters))
    if not ask(kernel32.GetCurrentProcess(), ctypes.byref(counters), counters.cb):
        raise ctypes.WinError(ctypes.get_last_error())  # type: ignore[attr-defined]
    return int(counters.working_set_size)
