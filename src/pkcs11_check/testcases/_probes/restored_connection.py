"""Child probe: start the other side of a module again, and wait until a session opens.

A command that fails is a mistake in the settings, so it is no finding about the module. The
child prints ``BACK`` when a session opened, and otherwise ``NOT_BACK:<reason>``.
"""

from __future__ import annotations

from time import monotonic, sleep
from typing import Any

from pkcs11_check.core.operator_command import run_operator_command
from pkcs11_check.core.time_factor import stretched
from pkcs11_check.raw.bootstrap import (
    close_session_quietly,
    get_slot_ids,
    open_session,
    resolve_slot_id,
    usual_flags,
)
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name, expect_rv
from pkcs11_check.raw.types_std import CKR_CRYPTOKI_ALREADY_INITIALIZED, CKR_OK
from pkcs11_check.testcases._probes._emit import emit_harness_error, note_probe_phase
from pkcs11_check.testcases._probes.session import Level, ProbeContext, probe_main

_PAUSE_SECONDS = stretched(1.0)


def _try(ctx: ProbeContext) -> str:
    """Nothing if a session opened, and otherwise why not."""
    raw = ctx.raw
    try:
        expect_rv(raw.C_Initialize(None), CKR_OK, CKR_CRYPTOKI_ALREADY_INITIALIZED)
        try:
            slots = get_slot_ids(raw)
            slot_id = resolve_slot_id(slots, ctx.slot_id)
            close_session_quietly(raw, open_session(raw, slot_id, usual_flags(slot_id)))
        finally:
            raw.C_Finalize(None)
    except CkrAssertionError as exc:
        return ckr_name(exc.rv)
    except (ValueError, IndexError):
        return "the slot has no token"
    return ""


def _run_case(ctx: ProbeContext, extra: dict[str, Any]) -> None:
    if command := extra.get("command"):
        note_probe_phase("setup")  # the command is no call of the module
        if (problem := run_operator_command(command)) is not None:
            emit_harness_error(RuntimeError(problem), phase="restore_connection_cmd")
            raise SystemExit(1)
        note_probe_phase("call")
    end = monotonic() + float(extra["seconds"])
    while problem := _try(ctx):
        if monotonic() + _PAUSE_SECONDS > end:
            print(f"NOT_BACK:{problem}", flush=True)
            return
        sleep(_PAUSE_SECONDS)
    print("BACK", flush=True)


def main() -> None:
    probe_main(_run_case, level=Level.LOAD)


if __name__ == "__main__":
    main()
