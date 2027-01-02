"""Child probe: whether token objects are still there when the module starts again.

With ``make`` it makes a key and two other objects on the token, changes the label of one and
destroys the other, looks at them, calls C_Finalize and C_Initialize, and looks again. Without it
only looks, for the process that comes after. It prints one line, ``RESULT:{...}``. A refusal is
printed with its function; the parent judges it.
"""

from __future__ import annotations

import json
import os
from typing import Any

from pkcs11_check.raw.bootstrap import get_slot_ids, login_user, open_session, resolve_slot_id
from pkcs11_check.raw.recipes import destroy_object, destroy_quietly, set_attributes
from pkcs11_check.raw.rv import CkrAssertionError, expect_rv
from pkcs11_check.raw.types_std import (
    CKA_LABEL,
    CKF_RW_SESSION,
    CKF_SERIAL_SESSION,
    CKR_OK,
    CKU_USER,
)
from pkcs11_check.testcases._own_objects import DATA, SECRET, Own, OwnObjects, named
from pkcs11_check.testcases._probes.session import (
    Level,
    ProbeContext,
    as_session,
    probe_main,
)

#: The end of each label. The parent chooses the beginning.
KEY, OLD, NEW, GONE = "key", "old", "new", "gone"
NAMES = KEY, OLD, NEW, GONE


def start(ctx: ProbeContext, slot: int | None) -> int:
    """C_Initialize, a session and the login."""
    raw = ctx.raw
    expect_rv(raw.C_Initialize(None), CKR_OK, operation="C_Initialize")
    ctx.slot_id = resolve_slot_id(get_slot_ids(raw), slot)
    sh = open_session(raw, ctx.slot_id, int(CKF_SERIAL_SESSION | CKF_RW_SESSION))
    if pin := os.environ.get("_P11CHECK_PIN"):
        login_user(raw, sh, CKU_USER, pin.encode())
    return sh


def make(rs: Any, tag: bytes, done: dict[str, Any]) -> None:
    """The three objects. ``done`` tells how many of each name there have to be from now on."""

    def made_as(kind: str, *names: str) -> list[Own]:
        labels = iter([tag + each.encode() for each in names])
        objects = OwnObjects(rs, token=True, labels=labels)
        made = objects.make([kind] * len(names))
        refused.extend(
            [kind, each.operation or each.called, each.rv] for each in objects.refused.values()
        )
        return made

    refused: list[list[Any]] = []
    expected = dict.fromkeys(NAMES, 0)
    done |= {"refused": refused, "expected": expected}
    expected[KEY] = len(made_as(SECRET, KEY))
    made = made_as(DATA, OLD, GONE) or made_as(SECRET, OLD, GONE)
    if len(made) != 2:
        return
    renamed, destroyed = made
    expected |= {OLD: 1, GONE: 1}
    try:
        set_attributes(rs.raw, rs.sh, renamed.handle, {CKA_LABEL: tag + NEW.encode()})
        expected |= {OLD: 0, NEW: 1}
    except CkrAssertionError as exc:
        refused.append(["new label", exc.operation or exc.called, exc.rv])
    try:
        destroy_object(rs.raw, rs.sh, destroyed.handle)
        expected[GONE] = 0
    except CkrAssertionError as exc:
        refused.append(["end of an object", exc.operation or exc.called, exc.rv])


def look(rs: Any, tag: bytes) -> dict[str, Any]:
    """How many objects there are of each name, and a result of the key."""
    raw, sh = rs.raw, rs.sh
    found = {each: named(raw, sh, tag + each.encode()) for each in NAMES}
    seen: dict[str, Any] = {"found": {each: len(handles) for each, handles in found.items()}}
    work = OwnObjects(rs, token=True).work
    if work and len(found[KEY]) == 1:
        rv, out = work.start(raw, sh, found[KEY][0]), b""
        if rv == CKR_OK:
            rv, out = work.finish(raw, sh)
        seen["result"] = [f"C_{work.name}", rv, out.hex()]
    return seen


def _run_case(ctx: ProbeContext, extra: dict[str, Any]) -> None:
    done: dict[str, Any] = {}
    tag, slot = str(extra["tag"]).encode(), ctx.slot_id
    assert len(tag) > 10  # an empty one is that of every object
    try:
        rs = as_session(ctx, start(ctx, slot))
        if extra["make"]:
            make(rs, tag, done)
            done["before"] = look(rs, tag)
            expect_rv(ctx.raw.C_Finalize(None), CKR_OK, operation="C_Finalize")
            rs = as_session(ctx, start(ctx, slot))
        done["after"] = look(rs, tag)
        if extra["clean"]:
            left = [named(rs.raw, rs.sh, tag + each.encode()) for each in NAMES]
            done["clean"] = all(
                destroy_quietly(rs.raw, rs.sh, each) == CKR_OK for group in left for each in group
            )
    except CkrAssertionError as refused:
        done |= {"function": refused.operation or refused.called, "rv": refused.rv}
    print("RESULT:" + json.dumps(done), flush=True)  # a crash in C_Finalize must not lose it
    ctx.raw.C_Finalize(None)


def main() -> None:
    probe_main(_run_case, level=Level.LOAD)


if __name__ == "__main__":
    main()
