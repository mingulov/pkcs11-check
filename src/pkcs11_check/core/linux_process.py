"""What only Linux can do for a process, by functions of the system that Python does not have."""

from __future__ import annotations

import ctypes
import os
import sys
from functools import cache
from typing import Any

PARENT_DEATH_SIGNAL = 1
CHILD_SUBREAPER = 36
#: For `os.waitpid`: also a child of `fork_unseen` (``__WALL``).
WAIT_ALSO_FOR_UNSEEN = 0x40000000

#: The number of the system call ``clone`` on this kind of computer.
_CLONE = {"x86_64": 56, "aarch64": 220}


@cache
def _prctl() -> Any:
    return ctypes.CDLL(None).prctl


def set_option(option: int, value: int) -> None:
    _prctl()(option, ctypes.c_ulong(value), 0, 0, 0)


def fork_unseen() -> int:
    """`os.fork`, but ``wait`` does not return the child, and its end sends no ``SIGCHLD``.

    So a library in this process cannot wait for a child that it did not start. -1 if it is not
    possible here. Neither Python nor the C library knows of this fork: this process may have only
    one thread, and the child may do little more than fork as usual.
    """
    number = _CLONE.get(os.uname().machine) if sys.maxsize > 1 << 32 else None
    if number is None:
        return -1
    nothing = [ctypes.c_long(0)] * 5  # no flags, and no signal at the end
    return int(ctypes.PyDLL(None).syscall(ctypes.c_long(number), *nothing))
