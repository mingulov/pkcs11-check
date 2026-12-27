"""Child probe: what another process reads of the token objects of the parent.

It finds each object by its label, reads the attributes that the parent names, and prints one
line, ``RESULT:{...}``. A refusal is printed with its function; the parent judges it.
"""

from __future__ import annotations

import json
import os
from typing import Any

from pkcs11_check.raw.bootstrap import get_slot_ids, login_user, open_session, resolve_slot_id
from pkcs11_check.raw.rv import CkrAssertionError, expect_rv
from pkcs11_check.raw.same_object import read_with_code
from pkcs11_check.raw.types_std import CKF_SERIAL_SESSION, CKR_OK, CKU_USER
from pkcs11_check.testcases._own_objects import named
from pkcs11_check.testcases._probes.session import Level, ProbeContext, probe_main

#: For each object, by its label: attribute -> code of the call and value.
Seen = dict[str, dict[str, tuple[int, str | None]]]


def look(raw: Any, session: int, objects: dict[str, list[int]]) -> Seen:
    """Read the attributes of each object that a search finds once."""
    seen: Seen = {}
    for label, attributes in objects.items():
        found = named(raw, session, bytes.fromhex(label))
        if len(found) != 1:
            continue
        seen[label] = {}
        for attribute in attributes:
            rv, value = read_with_code(raw, session, found[0], attribute)
            seen[label][str(attribute)] = rv, None if value is None else value.hex()
    return seen


def _run_case(ctx: ProbeContext, extra: dict[str, Any]) -> None:
    raw = ctx.raw
    done: dict[str, Any] = {}
    try:
        expect_rv(raw.C_Initialize(None), CKR_OK, operation="C_Initialize")
        slot_id = resolve_slot_id(get_slot_ids(raw), ctx.slot_id)
        session = open_session(raw, slot_id, int(CKF_SERIAL_SESSION))
        if pin := os.environ.get("_P11CHECK_PIN"):
            login_user(raw, session, CKU_USER, pin.encode())
        done["objects"] = look(raw, session, extra["objects"])
    except CkrAssertionError as refused:
        done |= {"function": refused.operation or refused.called, "rv": refused.rv}
    print("RESULT:" + json.dumps(done), flush=True)  # a crash in C_Finalize must not lose it
    raw.C_Finalize(None)


def main() -> None:
    probe_main(_run_case, level=Level.LOAD)


if __name__ == "__main__":
    main()
