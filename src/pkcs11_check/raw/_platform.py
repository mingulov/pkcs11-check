"""Platform helpers for the raw ctypes layer (Windows DLL search path, unloading, threads)."""

from __future__ import annotations

import _ctypes
import ctypes
import os
import sys
import threading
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
        return
    # _ctypes.dlclose would keep all other threads of Python waiting, also the one that ends a
    # process whose module does not come back.
    dlclose = ctypes.CDLL(None).dlclose
    dlclose.argtypes = [ctypes.c_void_p]
    if dlclose(handle):
        raise OSError("dlclose failed")


def is_system_fault(code: int) -> bool:
    """Whether an exception code of Windows is an error that the system itself found.

    Others belong to a program: 0xC06D007E of the loader for libraries on demand, 0xE06D7363 of
    C++, or a text for a debugger. A library may raise and catch these while it works well.
    """
    return code >> 16 == 0xC000


def _free_library(handle: int) -> None:
    """Close a library on Windows. A fault of the library then ends the process.

    The loader of Windows hides such a fault and the process goes on, with a library that did not
    finish its work. On other systems, and without the loader, the process ends with it.
    """
    if sys.platform != "win32":
        return
    faults: list[int] = []
    unloads = threading.get_ident()

    # EXCEPTION_POINTERS begins with a pointer to EXCEPTION_RECORD, and that with the code.
    def note(exception: Any) -> int:
        code = exception[0][0]
        # A fault of another thread ends the process without help, if nobody deals with it.
        if threading.get_ident() == unloads and is_system_fault(code):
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


def count_native_threads() -> int | None:
    """How many threads of this process the system sees. None if it does not say."""
    if sys.platform == "win32":
        return _threads_on_windows()
    if sys.platform == "darwin":
        return _threads_on_macos()
    try:
        return len(os.listdir("/proc/self/task"))
    except OSError:
        return None


def _threads_on_macos() -> int | None:
    # struct proc_taskinfo of sys/proc_info.h: 96 bytes, and pti_threadnum is the int at byte 84.
    proc_pidtaskinfo, pti_threadnum = 4, 84 // 4
    info = (ctypes.c_int32 * 24)()
    size = ctypes.sizeof(info)
    ask = ctypes.CDLL(None).proc_pidinfo
    ask.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_int]
    answered = ask(os.getpid(), proc_pidtaskinfo, 0, info, size) == size
    return info[pti_threadnum] if answered else None


def _threads_on_windows() -> int | None:
    """Count them without the workers of the thread pool: the loader starts some in each process."""
    if sys.platform != "win32":
        return None
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    look, next_one = kernel32.Thread32First, kernel32.Thread32Next
    look.argtypes = next_one.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    kernel32.CreateToolhelp32Snapshot.restype = ctypes.c_void_p
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    th32cs_snapthread, size = 4, 28
    entry = (ctypes.c_uint32 * (size // 4))(size)  # THREADENTRY32: size, usage, thread, process, ..
    snapshot = kernel32.CreateToolhelp32Snapshot(th32cs_snapthread, 0)
    own = []
    while look(snapshot, entry):
        if entry[3] == os.getpid():
            own.append(entry[2])
        entry[0], look = size, next_one
    kernel32.CloseHandle(snapshot)
    return sum(not _is_pool_worker(thread) for thread in own) if own else None


def _is_pool_worker(thread: int) -> bool:
    """Whether a thread of this process began in the library of Windows that has the pool."""
    if sys.platform != "win32":
        return False
    kernel32, ntdll = ctypes.WinDLL("kernel32", use_last_error=True), ctypes.WinDLL("ntdll")
    kernel32.OpenThread.restype = ctypes.c_void_p
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    ask = ntdll.NtQueryInformationThread
    ask.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_ulong, ctypes.c_void_p]
    library_at = kernel32.GetModuleHandleExW
    library_at.argtypes = [ctypes.c_uint32, ctypes.c_void_p, ctypes.c_void_p]
    thread_query_information, start_address, by_address_only = 0x40, 9, 0x4 | 0x2
    begun, library = ctypes.c_void_p(), ctypes.c_void_p()
    handle = kernel32.OpenThread(thread_query_information, False, thread)
    ask(handle, start_address, ctypes.byref(begun), ctypes.sizeof(begun), None)
    kernel32.CloseHandle(handle)
    library_at(by_address_only, begun, ctypes.byref(library))
    return library.value == ntdll._handle
