"""Shared, platform-aware classification of a subprocess exit code as a crash.

A crashing child terminates with a negative POSIX signal on Unix, or a large
positive NTSTATUS exception code (top two bits set, e.g. 0xC0000005 access
violation) on Windows. A POSIX exit code can never have the top two bits set,
so recognizing NTSTATUS crash codes unconditionally is sound on every host and
lets any detector classify a recorded returncode correctly.
"""

from __future__ import annotations

CTYPES_ACCESS_VIOLATION = 0xC0000005
_CTYPES_ACCESS_VIOLATION_TRACEBACK_PREFIX = "oserror: exception: access violation"

CRASH_SIGNALS: dict[int, str] = {
    -11: "SIGSEGV",
    -6: "SIGABRT",
    -5: "SIGTRAP",
    -4: "SIGILL",
    -8: "SIGFPE",
    -7: "SIGBUS",
}

#: Signals that a fault of a module never raises: something else sent them. The system
#: sends SIGKILL when memory runs out; an operator, a CI system or a memory guard sends
#: SIGTERM first. The numbers are the same on every POSIX system, and Windows has no
#: negative exit codes, so that a report can be read on another system.
EXTERNAL_KILL_SIGNALS: dict[int, str] = {9: "SIGKILL", 15: "SIGTERM"}

_KILL_CAUSES = {
    9: "usually memory ran out, and the call that was running may have asked for that memory",
    15: "usually an operator, a CI system or a guard against low memory sends it",
}

# Windows NTSTATUS exception codes (the process exit code when a child dies on an
# unhandled exception); the Windows-ABI counterpart of CRASH_SIGNALS.
WINDOWS_EXCEPTION_NAMES: dict[int, str] = {
    CTYPES_ACCESS_VIOLATION: "EXCEPTION_ACCESS_VIOLATION",
    0xC00000FD: "EXCEPTION_STACK_OVERFLOW",
    0xC000001D: "EXCEPTION_ILLEGAL_INSTRUCTION",
    0xC0000094: "EXCEPTION_INT_DIVIDE_BY_ZERO",
    0xC0000409: "STATUS_STACK_BUFFER_OVERRUN",
    0xC0000374: "STATUS_HEAP_CORRUPTION",
    0xC0000025: "EXCEPTION_NONCONTINUABLE_EXCEPTION",
}


def ctypes_access_violation_code(exc: BaseException | None) -> int | None:
    """Return the Windows access-violation code for ctypes' translated OSError."""
    if not isinstance(exc, OSError):
        return None
    if str(exc).casefold().startswith("exception: access violation"):
        return CTYPES_ACCESS_VIOLATION
    return None


def ctypes_access_violation_from_stderr(stderr: str | None) -> int | None:
    """Return the Windows access-violation code from a ctypes traceback line."""
    if not isinstance(stderr, str):
        return None
    for line in stderr.splitlines():
        if line.strip().casefold().startswith(_CTYPES_ACCESS_VIOLATION_TRACEBACK_PREFIX):
            return CTYPES_ACCESS_VIOLATION
    return None


def is_windows_crash_code(returncode: int) -> bool:
    """True for an NTSTATUS exit code with error severity (top two bits set), e.g.
    0xC0000005 (access violation). On Windows an unhandled exception terminates the
    process with such a code instead of a negative POSIX signal."""
    return (returncode & 0xFFFFFFFF) & 0xC0000000 == 0xC0000000


def is_crash_returncode(returncode: int | None) -> bool:
    """True if a subprocess exit code denotes a crash (POSIX signal or Windows NTSTATUS).

    Recognizes NTSTATUS crash codes on any host: a legitimate POSIX exit code is 0..255
    and can never have the top two bits set, so there is no ambiguity to gate on
    sys.platform.
    """
    if returncode is None:
        return False
    if returncode < 0:
        return True
    return is_windows_crash_code(returncode)


def is_external_kill(returncode: int | None) -> bool:
    """True if the exit code says that something else ended the process (POSIX only).

    Such a process died like a crashed one, so :func:`is_crash_returncode` is true as well.
    A kill of our own after a timeout has the same code: ask only when there was none.
    """
    return returncode is not None and -returncode in EXTERNAL_KILL_SIGNALS


def external_kill_text(returncode: int | None) -> str:
    """What a process was: killed from outside, and with which signal."""
    number = -returncode if returncode is not None else 0
    name = EXTERNAL_KILL_SIGNALS.get(number)
    return f"killed from outside with signal {number} ({name})" if name else "killed from outside"


def external_kill_cause(returncode: int | None) -> str:
    """What usually sends the signal: a hint, nothing that the exit code proves."""
    number = -returncode if returncode is not None else 0
    return _KILL_CAUSES.get(number, "for example because memory ran out, or by an operator")


def death_text(returncode: int | None) -> str:
    """How a process with a crash exit code ended, for ``the process ...``."""
    if is_external_kill(returncode):
        return f"was {external_kill_text(returncode)}: {external_kill_cause(returncode)}"
    return f"crashed ({crash_detail_name(returncode)})"


def text_of_end(returncode: int, where: str, stderr: str = "") -> str:
    """What a module did in the step ``where``, after it had given all its answers."""
    if not is_crash_returncode(returncode):
        translated = ctypes_access_violation_from_stderr(stderr)
        if translated is None:
            return f"called exit with code {returncode} {where}"
        returncode = translated
    return f"{death_text(returncode)} {where}"


def note_on_end(died: str) -> str:
    """What to say of a module that died after all answers, before the tests run."""
    return (
        f"the module {died}, after it had answered everything. The tests run; a test process "
        "that ends in the same way is reported as a crash"
    )


#: The step after everything that a process of ours does itself.
AT_THE_END = "while the process ended"


def crash_detail_name(returncode: int | None) -> str:
    """Name a crash exit code: POSIX signal (negative) or Windows NTSTATUS (positive)."""
    if returncode is None:
        return "unknown"
    if returncode < 0:
        return CRASH_SIGNALS.get(returncode, f"signal{abs(returncode)}")
    if is_windows_crash_code(returncode):
        u = returncode & 0xFFFFFFFF
        return WINDOWS_EXCEPTION_NAMES.get(u, f"0x{u:08X}")
    return f"exit{returncode}"
