"""Child probe: does the module change what the signals of the program do?

Before the module is loaded, the child installs a handler for each signal that a program may
handle. Then it reads with `sigaction` who gets each signal: after C_Initialize, after some
ordinary calls, and after C_Finalize. `signal.getsignal` would not do, because Python only knows
what it has set itself. For each of these it prints

  SIGNALS:<json>  -- ``when``, and ``changed``: the name of a signal and who has it now

If a handler of somebody else is left, the library is unloaded, and there is a last line.

Only the handler counts. Flags may change: the Go runtime adds SA_ONSTACK to the handlers of the
program, which goes on getting its signals.
"""

from __future__ import annotations

import ctypes
import json
import signal
from pathlib import Path
from typing import Any

from pkcs11_check.raw.api import unload_all
from pkcs11_check.raw.bootstrap import (
    close_session_quietly,
    get_slot_ids,
    open_session,
    resolve_slot_id,
    usual_flags,
)
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases._probes.session import Level, ProbeContext, probe_main

AFTER_INITIALIZE, AFTER_CALLS = "C_Initialize", "ordinary calls"
AFTER_FINALIZE, AFTER_UNLOAD = "C_Finalize", "C_Finalize and the unload"
DEFAULT, IGNORED, OTHER = "the default", "nobody", "another handler"
GONE = "a handler that is no longer in memory"

#: They tell of a fault in the process. The child only looks at them.
FAULTS = ("SIGABRT", "SIGBUS", "SIGFPE", "SIGILL", "SIGSEGV", "SIGSYS", "SIGTRAP")
_NEVER_HANDLED = ("SIGKILL", "SIGSTOP", "SIGRTMIN", "SIGRTMAX")
#: Larger than `struct sigaction` of any system. It begins with the address of the handler.
_ROOM = 64


def _names() -> list[str]:
    named = {each.name for each in signal.valid_signals() if isinstance(each, signal.Signals)}
    return sorted(named.difference(_NEVER_HANDLED))


def _end(number: int, _frame: Any) -> None:
    """The handler of this program. Nobody sends a signal here, except to end the process."""
    if number in (signal.SIGINT, signal.SIGTERM):
        raise SystemExit(128 + number)


def _handlers() -> dict[str, int]:
    """Who gets each signal now: 0 for the default, 1 for nobody, or the address of a handler."""
    sigaction = ctypes.CDLL(None, use_errno=True).sigaction
    sigaction.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p]
    found = {}
    for name in _names():
        place = (ctypes.c_size_t * _ROOM)()
        if sigaction(signal.Signals[name], None, place) == 0:
            found[name] = int(place[0])
    return found


def _is_mapped(address: int) -> bool:
    """Whether there is memory at ``address``. Yes, if the system does not tell."""
    try:
        lines = Path("/proc/self/maps").read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return True
    ranges = [line.partition(" ")[0].split("-") for line in lines]
    return any(int(start, 16) <= address < int(end, 16) for start, end in ranges)


def _word(address: int) -> str:
    if address in (0, 1):
        return (DEFAULT, IGNORED)[address]
    return OTHER if _is_mapped(address) else GONE


def _tell(when: str, before: dict[str, int]) -> dict[str, str]:
    now = _handlers()
    changed = {name: _word(now[name]) for name in before if now.get(name) != before[name]}
    print(f"SIGNALS:{json.dumps({'when': when, 'changed': changed})}", flush=True)
    return changed


def _ordinary_calls(ctx: ProbeContext) -> None:
    """Other tests judge what these calls return."""
    raw = ctx.raw
    try:
        slot_id = resolve_slot_id(get_slot_ids(raw), ctx.slot_id)
        session = open_session(raw, slot_id, usual_flags(slot_id))
    except (CkrAssertionError, IndexError, ValueError):
        return
    numbers = (ctypes.c_ubyte * 32)()
    raw.C_GenerateRandom(session, numbers, len(numbers))
    close_session_quietly(raw, session)


def main() -> None:
    for name in _names():
        if name not in FAULTS:
            signal.signal(signal.Signals[name], _end)
    before = _handlers()

    def look(ctx: ProbeContext, _extra: dict[str, Any]) -> None:
        _tell(AFTER_INITIALIZE, before)
        _ordinary_calls(ctx)
        _tell(AFTER_CALLS, before)
        ctx.cleanup()  # C_Finalize
        if OTHER in _tell(AFTER_FINALIZE, before).values() and unload_all():
            _tell(AFTER_UNLOAD, before)

    probe_main(look, level=Level.INIT, bad_arguments=False)


if __name__ == "__main__":
    main()
