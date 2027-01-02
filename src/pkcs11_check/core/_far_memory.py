"""A file as a part of the memory of this process, at a place that a faulty module does not reach.

A module that writes behind the end of a buffer, or through a pointer to memory that it gave back,
changes whatever lies there now. What ``mmap`` gives lies beside the large blocks of ``malloc``, and
it can have the address of one that was freed. So this memory is far away from all other, and around
it is a range that is closed: a write that runs towards it ends the process before it gets here.

Only a pointer with a wrong value can still lead here.
"""

from __future__ import annotations

import ctypes
import mmap
import os
import random
import sys
import weakref
from contextlib import suppress
from functools import cache
from typing import Any

#: So many bytes are closed on each side. They cost no memory.
_CLOSED = 1 << 24
_NO_ACCESS = 0
_AT_THIS_ADDRESS = 0x10  # MAP_FIXED. The same number on Linux and on macOS.
#: Nobody puts anything here by himself: programs, heaps and libraries are far above.
_FIRST, _LAST = 1 << 45, 1 << 46


def far_memory(file: int, size: int) -> memoryview:
    """The first ``size`` bytes of a file. Who changes them changes the file, as with ``mmap``.

    Without a closed range it is what ``mmap`` gives: on Windows, which has no way to ask for one,
    and where the addresses of a process are limited. Raises :class:`OSError` if the system does
    not give that either.
    """
    if sys.platform != "win32":
        with suppress(OSError):
            return _between_closed_ranges(file, size)
    return memoryview(mmap.mmap(file, size))


def _between_closed_ranges(file: int, size: int) -> memoryview:
    whole = size + 2 * _CLOSED
    # The system takes another place if this one is not free or if it has no such address.
    wish = None
    if sys.maxsize > 1 << 32:
        wish = random.SystemRandom().randrange(_FIRST, _LAST, mmap.PAGESIZE * 16)
    flags = mmap.MAP_PRIVATE | mmap.MAP_ANON | getattr(mmap, "MAP_NORESERVE", 0)
    start = _map(wish, whole, _NO_ACCESS, flags, -1)
    access, flags = mmap.PROT_READ | mmap.PROT_WRITE, mmap.MAP_SHARED | _AT_THIS_ADDRESS
    try:
        here = _map(start + _CLOSED, size, access, flags, file)
    except OSError:
        _system().munmap(start, whole)
        raise
    memory = (ctypes.c_ubyte * size).from_address(here)
    # As with `mmap`, it goes when nobody has a part of it any more. The system does the rest.
    weakref.finalize(memory, _system().munmap, start, whole).atexit = False
    return memoryview(memory).cast("B")


def _map(address: int | None, size: int, access: int, flags: int, file: int) -> int:
    got = _system().mmap(address, size, access, flags, file, 0)
    if got is None or got == ctypes.c_void_p(-1).value:
        number = ctypes.get_errno()
        raise OSError(number, os.strerror(number))
    return int(got)


@cache
def _system() -> Any:
    """The C library, with the types of ``mmap`` and ``munmap``."""
    library = ctypes.CDLL(None, use_errno=True)
    library.mmap.restype = ctypes.c_void_p
    library.mmap.argtypes = [
        ctypes.c_void_p,
        ctypes.c_size_t,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_long,
    ]
    library.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
    return library
