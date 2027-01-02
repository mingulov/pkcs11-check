"""Each place under src/ that loads a library with ctypes, and why no call is lost there."""

from __future__ import annotations

COUNTED_LOAD_SITES: dict[tuple[str, str], tuple[int, str]] = {
    # (relpath, enclosing scope) -> (expected CDLL-call count, justification)
    ("core/_far_memory.py", "_system"): (1, "the C library's mmap; no PKCS#11 module"),
    ("core/linux_process.py", "_prctl"): (1, "the C library's prctl; no PKCS#11 module"),
    ("core/interface_comparison.py", "Exports.__init__"): (
        1,
        "`info --compare-interfaces`: Exports._call records every exported function as a pair",
    ),
    ("core/replaced_libraries.py", "_files_with"): (
        1,
        "loads the module to list the files of the process; calls no PKCS#11 function",
    ),
    ("raw/_platform.py", "close_library"): (1, "the C library's dlclose; no PKCS#11 function"),
    ("raw/_platform.py", "_threads_on_macos"): (1, "the system's proc_pidinfo; no PKCS#11 module"),
    ("raw/api.py", "RawPKCS11._load_from_lib"): (
        1,
        "loader: C_GetInterface/C_GetFunctionList recorded as pairs at the call site",
    ),
    ("raw/forbidden_pages.py", "_libc"): (
        1,
        "the C library's mincore and munlock; no PKCS#11 module",
    ),
    ("testcases/_probes/_closed_pages.py", "_protect"): (
        1,
        "the C library's mprotect; no PKCS#11 module",
    ),
    ("testcases/_probes/honeypot.py", "_repeat_memory"): (
        1,
        "the C library's mmap; no PKCS#11 module",
    ),
    ("testcases/_probes/large_output_buffer.py", "_pages_in_memory"): (
        1,
        "the C library's mincore; no PKCS#11 module",
    ),
    ("testcases/_probes/signal_handlers.py", "_handlers"): (
        1,
        "the C library's sigaction; no PKCS#11 module",
    ),
    ("testcases/_probes/raw_session.py", "_load_cdll"): (
        1,
        "the caller wraps: probe_main_raw applies _CountingCDLL",
    ),
}
