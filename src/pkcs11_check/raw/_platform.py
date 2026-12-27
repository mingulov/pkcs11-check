"""Platform helpers for the raw ctypes layer (Windows DLL search path, unloading)."""

from __future__ import annotations

import _ctypes
import ctypes
import os
import sys
from typing import Any


def windows_dll_directory(lib_path: str) -> str | None:
    """Directory to add to the Windows DLL search path so a module's dependent DLLs resolve.

    A provider .dll often ships bundled dependencies (e.g. its own OpenSSL) alongside it; on
    Windows (py3.8+) ``ctypes.CDLL`` no longer searches the module's own directory for those,
    so the caller must ``os.add_dll_directory`` it first. Returns ``None`` when not applicable:
    on POSIX (``ctypes.CDLL`` resolves dependents itself) or where ``os.add_dll_directory`` is
    absent, or if the resolved directory does not exist.
    """
    if sys.platform != "win32" or not hasattr(os, "add_dll_directory"):
        return None
    directory = os.path.dirname(os.path.abspath(lib_path))
    return directory if directory and os.path.isdir(directory) else None


def close_library(handle: int) -> None:
    """Give back one reference to a library that ``ctypes.CDLL`` took."""
    if sys.platform == "win32":
        _free_library(handle)
    else:
        _ctypes.dlclose(handle)


def _free_library(handle: int) -> None:
    """Close a library on Windows. A fault of the library then ends the process.

    The loader of Windows hides such a fault and the process goes on, with a library that did not
    finish its work. On other systems, and without the loader, the process ends with it.
    """
    if sys.platform != "win32":
        return
    faults: list[int] = []

    # EXCEPTION_POINTERS begins with a pointer to EXCEPTION_RECORD, and that with the code.
    def note(exception: Any) -> int:
        code = exception[0][0]
        if code >> 28 == 0xC:  # an error of the system, not an exception of C++ or a debug text
            faults.append(code)
        return 0  # go on with the search for a handler

    handler_type = ctypes.WINFUNCTYPE(
        ctypes.c_long, ctypes.POINTER(ctypes.POINTER(ctypes.c_uint32))
    )
    handler = handler_type(note)  # has to live until it is removed
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.AddVectoredExceptionHandler.argtypes = [ctypes.c_ulong, handler_type]
    kernel32.AddVectoredExceptionHandler.restype = ctypes.c_void_p
    kernel32.RemoveVectoredExceptionHandler.argtypes = [ctypes.c_void_p]
    kernel32.GetCurrentProcess.restype = ctypes.c_void_p
    kernel32.TerminateProcess.argtypes = [ctypes.c_void_p, ctypes.c_uint]
    added = kernel32.AddVectoredExceptionHandler(1, handler)
    try:
        _ctypes.FreeLibrary(handle)
    finally:
        kernel32.RemoveVectoredExceptionHandler(added)
    if faults:
        kernel32.TerminateProcess(kernel32.GetCurrentProcess(), faults[0])


def is_library_loaded(path: str) -> bool:
    """Whether the library at ``path`` is in this process. Does not load it."""
    if sys.platform == "win32":
        find = ctypes.WinDLL("kernel32", use_last_error=True).GetModuleHandleW
        find.argtypes, find.restype = [ctypes.c_wchar_p], ctypes.c_void_p
        return bool(find(path))
    try:
        handle = _ctypes.dlopen(path, os.RTLD_NOW | os.RTLD_NOLOAD)
    except OSError:
        return False
    _ctypes.dlclose(handle)
    return True
