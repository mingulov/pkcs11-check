"""Child probe: a process forks while it uses the module, and the new one calls C_Initialize.

PKCS#11 Usage Guide v3.2, "Applications and processes": the new process is an application of its
own and has to make its own C_Initialize call. Nothing else is called there before that. A module
may answer CKR_CRYPTOKI_ALREADY_INITIALIZED, and then C_Finalize comes before the next try. It
prints a line ``CHILD:{...}`` before each step, and the first process one line, ``RESULT:{...}``.
"""

from __future__ import annotations

import hashlib
import json
import os
from ctypes import byref
from typing import Any

from pkcs11_check.raw import known_state
from pkcs11_check.raw.bootstrap import get_slot_ids, login_user, open_session, resolve_slot_id
from pkcs11_check.raw.recipes import digest_single, get_session_info
from pkcs11_check.raw.rv import CkrAssertionError, expect_rv
from pkcs11_check.raw.types_std import (
    CK_INTERFACE,
    CK_ULONG,
    CKF_INTERFACE_FORK_SAFE,
    CKF_RW_SESSION,
    CKF_SERIAL_SESSION,
    CKM_SHA256,
    CKM_SHA_1,
    CKR_CRYPTOKI_ALREADY_INITIALIZED,
    CKR_OK,
    CKU_USER,
)
from pkcs11_check.testcases._probes.session import (
    Level,
    ProbeContext,
    mechanism_advertised,
    probe_main,
)
from pkcs11_check.testcases._probes.subprocess_safety import run_in_fork

_DATA = b"a digest before and after fork()"


def _open(ctx: ProbeContext, slot: int | None) -> int:
    ctx.slot_id = resolve_slot_id(get_slot_ids(ctx.raw), slot)
    return open_session(ctx.raw, ctx.slot_id, int(CKF_SERIAL_SESSION | CKF_RW_SESSION))


def _is_fork_safe(raw: Any) -> bool:
    """Whether the module sets CKF_INTERFACE_FORK_SAFE: a new process then keeps the login."""
    if "C_GetInterfaceList" not in raw.available_function_names():
        return False
    count = CK_ULONG(0)
    if raw.C_GetInterfaceList(None, byref(count)) != CKR_OK or not 0 < count.value < 100:
        return False
    rows = (CK_INTERFACE * count.value)()
    if raw.C_GetInterfaceList(rows, byref(count)) != CKR_OK:
        return False
    return any(each.flags & CKF_INTERFACE_FORK_SAFE for each in rows[: count.value])


def _look(ctx: ProbeContext, sh: int) -> dict[str, Any]:
    """The state of the session, and whether a digest is right, or None without a mechanism."""
    seen: dict[str, Any] = {"state": get_session_info(ctx.raw, sh)["state"], "digest": None}
    for mechanism, name in ((CKM_SHA256, "sha256"), (CKM_SHA_1, "sha1")):
        if mechanism_advertised(ctx, int(mechanism)):
            right = hashlib.new(name, _DATA).digest()
            seen["digest"] = digest_single(ctx.raw, sh, mechanism, _DATA) == right
            break
    return seen


def _refused(exc: CkrAssertionError) -> dict[str, Any]:
    return {"function": exc.operation or exc.called or "a call", "rv": exc.rv}


def _run_case(ctx: ProbeContext, _extra: dict[str, Any]) -> None:
    raw, slot = ctx.raw, ctx.slot_id
    done: dict[str, Any] = {}

    def child() -> int:
        known_state.forget_everything()  # it knows the sessions of the first process
        seen: dict[str, Any] = {}

        def go_on(step: str) -> None:
            seen["step"] = step
            print("CHILD:" + json.dumps(seen), flush=True)

        try:
            go_on("C_Initialize")
            rv = raw.C_Initialize(None)
            if rv == CKR_CRYPTOKI_ALREADY_INITIALIZED:
                seen["already"] = True  # it has the memory of the first process, which was
                go_on("C_Finalize of the first process")
                expect_rv(raw.C_Finalize(None), CKR_OK, operation="C_Finalize")
                go_on("C_Initialize")
                rv = raw.C_Initialize(None)
            expect_rv(rv, CKR_OK, operation="C_Initialize")
            go_on("use")
            seen.update(_look(ctx, _open(ctx, slot)))
            go_on("C_Finalize")
            raw.C_Finalize(None)
            go_on("end")
        except CkrAssertionError as exc:
            seen.update(_refused(exc))
            go_on(seen["step"])
        return 0

    try:
        expect_rv(raw.C_Initialize(None), CKR_OK, operation="C_Initialize")
        done["fork_safe"] = _is_fork_safe(raw)
        sh = _open(ctx, slot)
        if pin := os.environ.get("_P11CHECK_PIN"):
            login_user(raw, sh, CKU_USER, pin.encode())
        done["before"] = _look(ctx, sh)
        done["child"] = run_in_fork(raw, child)
        try:
            done["after"] = _look(ctx, sh)
        except CkrAssertionError as exc:
            done["after"] = _refused(exc)
    except CkrAssertionError as exc:
        done |= _refused(exc)
    print("RESULT:" + json.dumps(done), flush=True)  # a crash in C_Finalize must not lose it
    raw.C_Finalize(None)


def main() -> None:
    probe_main(_run_case, level=Level.LOAD)


if __name__ == "__main__":
    main()
