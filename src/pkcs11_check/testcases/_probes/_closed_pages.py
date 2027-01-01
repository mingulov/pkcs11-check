"""Mapped memory for the data of a call, with pages beside it that end the process when touched.

A program can hand a mapped file to a module. Then there may be no memory behind the data, and a
module that reads on gets a signal. Here the system makes such pages: `mprotect` takes the access
away on Linux, macOS and the BSDs, and `VirtualProtect` on Windows, where the fault is an
exception in the call. Only for a process that may end, so for probes.

`raw/forbidden_pages.py` is for the other tests: there nothing ends, and the kernel tells
afterwards what was touched. That exists on Linux only.

A region has a few pages and no more: on some machines another process reads large ones.
"""

from __future__ import annotations

import ctypes
import mmap
import sys
import tempfile
from ctypes import addressof, c_ubyte
from typing import Any

PAGE = mmap.PAGESIZE

#: Where the data is: directly in front of a closed page, directly behind one, or at an odd
#: address in the middle.
PAGE_BEHIND, PAGE_BEFORE, ODD_ADDRESS = "page-behind", "page-before", "odd-address"


class PagesRefusedError(Exception):
    """The system does not make such pages. It says nothing about the module."""


def _protect(address: int, size: int, *, readable: bool) -> None:
    """Take the right to write to these pages away, and without ``readable`` every right.

    Raises OSError if the system does not do that.
    """
    if sys.platform == "win32":
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        before = ctypes.c_uint32()
        change = kernel32.VirtualProtect
        change.argtypes = [
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_uint32),
        ]
        page_noaccess, page_readonly = 0x01, 0x02
        rights = page_readonly if readable else page_noaccess
        if not change(address, size, rights, ctypes.byref(before)):
            raise ctypes.WinError(ctypes.get_last_error())
        return
    change = ctypes.CDLL(None, use_errno=True).mprotect
    change.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
    if change(address, size, mmap.PROT_READ if readable else 0) != 0:
        raise OSError(ctypes.get_errno(), "mprotect failed")


class ClosedPages:
    """Makes the regions, and keeps them until the process ends: a module may come back later."""

    def __init__(self) -> None:
        self._kept: list[mmap.mmap] = []

    def _start_of(self, mapping: mmap.mmap) -> int:
        self._kept.append(mapping)
        return addressof(c_ubyte.from_buffer(mapping))

    def place(self, where: str, size: int, data: bytes = b"", *, read_only: bool = False) -> Any:
        """An array of ``size`` bytes at ``where``, which begins with ``data``.

        It is made from an address, so the call layer gives the module this memory and no copy.
        """
        try:
            return self._place(where, size, data, read_only=read_only)
        except OSError as error:
            raise PagesRefusedError(str(error)) from error

    def _place(self, where: str, size: int, data: bytes, *, read_only: bool) -> Any:
        # One byte more, for the odd address; no mapping is empty.
        inner = -(-(size + 1) // PAGE) * PAGE
        first = self._start_of(mmap.mmap(-1, inner + 2 * PAGE)) + PAGE
        behind = first + inner
        start = {PAGE_BEHIND: behind - size, PAGE_BEFORE: first, ODD_ADDRESS: first + 1}[where]
        ctypes.memmove(start, data, len(data))
        _protect(first - PAGE, PAGE, readable=False)
        _protect(behind, PAGE, readable=False)
        if read_only:
            _protect(first, inner, readable=True)
        return (c_ubyte * size).from_address(start)

    def twice(self, size: int) -> tuple[Any, Any]:
        """Two arrays at different addresses that are the same memory."""
        try:
            with tempfile.TemporaryFile() as file:
                file.write(bytes(size))
                file.flush()
                pair = [self._start_of(mmap.mmap(file.fileno(), size)) for _ in range(2)]
        except OSError as error:
            raise PagesRefusedError(str(error)) from error
        first, second = ((c_ubyte * size).from_address(start) for start in pair)
        return first, second
