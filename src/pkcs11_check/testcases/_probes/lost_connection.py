"""Child probe: the calls of an application whose module loses its other side.

Some calls that work are made, a command from the settings stops the other side, and the same
calls are made twice: the first write to a closed connection can still succeed. SIGPIPE has its
usual effect here, as in a C program; Python alone would ignore it. A module that handles the
signal itself does so in C_Initialize, which comes later.

Lines: ``STOPPING``, ``STOPPED``, ``CALL:<function>`` and ``AFTER:<function>:<CK_RV>:<ms>`` for
each call, and ``DONE``. ``UNWRITTEN:<function>`` names a call that returned CKR_OK and
gave no output.
"""

from __future__ import annotations

import ctypes
import signal
from collections.abc import Callable
from ctypes import byref
from time import monotonic
from typing import Any

from pkcs11_check.core.operator_command import run_operator_command
from pkcs11_check.raw.bootstrap import session_handle_output, usual_flags
from pkcs11_check.raw.types_std import (
    CK_NOTIFY,
    CK_SESSION_INFO,
    CK_TOKEN_INFO,
    CKR_OK,
)
from pkcs11_check.testcases._probes._emit import emit_harness_error, note_probe_phase
from pkcs11_check.testcases._probes.session import Level, ProbeContext, probe_main

_PATTERN = b"\xa5" * 32


def _calls(ctx: ProbeContext) -> dict[str, Callable[[], int]]:
    raw, sh = ctx.raw, ctx.sh

    def session_info() -> int:
        return int(raw.C_GetSessionInfo(sh, byref(CK_SESSION_INFO())))

    def token_info() -> int:
        return int(raw.C_GetTokenInfo(ctx.slot_id, byref(CK_TOKEN_INFO())))

    def random() -> int:
        out = (ctypes.c_ubyte * len(_PATTERN))(*_PATTERN)
        rv = int(raw.C_GenerateRandom(sh, out, len(out)))
        if rv == CKR_OK and bytes(out) == _PATTERN:
            print("UNWRITTEN:C_GenerateRandom", flush=True)
        return rv

    def search() -> int:
        rv = int(raw.C_FindObjectsInit(sh, None, 0))
        if rv == CKR_OK:
            raw.C_FindObjectsFinal(sh)
        return rv

    def open_session() -> int:
        opened = session_handle_output()
        assert ctx.slot_id is not None
        flags = usual_flags(ctx.slot_id)
        rv = int(raw.C_OpenSession(ctx.slot_id, flags, None, CK_NOTIFY(), byref(opened)))
        if rv == CKR_OK:
            raw.C_CloseSession(opened.value)
        return rv

    return {
        "C_GetSessionInfo": session_info,
        "C_GenerateRandom": random,
        "C_FindObjectsInit": search,
        "C_GetTokenInfo": token_info,
        "C_OpenSession": open_session,
    }


def _run_case(ctx: ProbeContext, extra: dict[str, Any]) -> None:
    begun, offered = monotonic(), ctx.raw.available_function_names()
    # What does not work before says nothing after.
    calls = {n: call for n, call in _calls(ctx).items() if n in offered and call() == CKR_OK}
    print("STOPPING", flush=True)
    note_probe_phase("setup")  # the command is no call of the module
    problem = run_operator_command(extra["command"])
    if problem is not None:
        emit_harness_error(RuntimeError(problem), phase="lost_connection_cmd")
        raise SystemExit(1)
    note_probe_phase("call")
    print("STOPPED", flush=True)
    # A call that begins later could not show a hang before the time of the probe is over.
    last_begin = begun + float(extra["seconds"]) / 3
    for _ in range(2):
        for name, call in calls.items():
            started = monotonic()
            if started > last_begin:
                break
            print(f"CALL:{name}", flush=True)
            rv = call()
            print(f"AFTER:{name}:0x{rv:08x}:{(monotonic() - started) * 1000:.0f}", flush=True)
    print("DONE", flush=True)


def main() -> None:
    if hasattr(signal, "SIGPIPE"):
        signal.signal(signal.SIGPIPE, signal.SIG_DFL)
    probe_main(_run_case, level=Level.LOGIN, bad_arguments=False)


if __name__ == "__main__":
    main()
