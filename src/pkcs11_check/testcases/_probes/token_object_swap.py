"""Child probe: another process destroys a token object and makes others in its place.

The parent holds a handle of the object. The child finds it by its label, destroys it, makes new
objects with the labels that the parent chose, and prints one line, ``RESULT:{...}``. A refusal
is printed with its function; the parent judges it.
"""

from __future__ import annotations

import json
import os
from types import SimpleNamespace
from typing import Any

from pkcs11_check.raw import types_std
from pkcs11_check.raw.bootstrap import get_slot_ids, login_user, open_session, resolve_slot_id
from pkcs11_check.raw.pack import attr_bytes, template
from pkcs11_check.raw.recipes import destroy_object, find_objects
from pkcs11_check.raw.rv import CkrAssertionError, expect_rv
from pkcs11_check.raw.types_std import (
    CKA_LABEL,
    CKF_RW_SESSION,
    CKF_SERIAL_SESSION,
    CKR_OK,
    CKU_USER,
)
from pkcs11_check.testcases._own_objects import OwnObjects
from pkcs11_check.testcases._probes.session import (
    Level,
    ProbeContext,
    mechanism_advertised,
    mechanism_can,
    probe_main,
)


def _swap(ctx: ProbeContext, extra: dict[str, Any], done: dict[str, Any]) -> None:
    raw = ctx.raw
    done["step"] = "start"
    expect_rv(raw.C_Initialize(None), CKR_OK, operation="C_Initialize")
    slot_id = resolve_slot_id(get_slot_ids(raw), ctx.slot_id)
    ctx.slot_id = slot_id
    sh = open_session(raw, slot_id, int(CKF_SERIAL_SESSION | CKF_RW_SESSION))
    if pin := os.environ.get("_P11CHECK_PIN"):
        login_user(raw, sh, CKU_USER, pin.encode())
    done["step"] = "destroy"
    found = find_objects(raw, sh, template(attr_bytes(CKA_LABEL, bytes.fromhex(extra["old"]))))
    done["found"] = len(found)
    if len(found) == 1:  # a search that ignores its template finds the objects of the user too
        destroy_object(raw, sh, found[0])
        done["step"] = "create"

        def number(name: str) -> int:
            return int(getattr(types_std, f"CKM_{name}"))

        session = SimpleNamespace(
            raw=raw,
            sh=sh,
            slot_id=slot_id,
            has_mechanism=lambda name: mechanism_advertised(ctx, number(name)),
            has_mechanism_flag=lambda name, flag: mechanism_can(ctx, number(name), flag),
        )
        labels = [bytes.fromhex(each) for each in extra["new"]]
        objects = OwnObjects(session, token=True, labels=iter(labels))
        done["made"] = sum(len(objects.make([extra["kind"]])) for _ in labels)
    done["step"] = "done"
    print("RESULT:" + json.dumps(done), flush=True)  # a crash in C_Finalize must not lose it
    raw.C_Finalize(None)


def _run_case(ctx: ProbeContext, extra: dict[str, Any]) -> None:
    done: dict[str, Any] = {}
    try:
        _swap(ctx, extra, done)
    except CkrAssertionError as refused:
        done |= {"function": refused.operation or refused.called, "rv": refused.rv}
        print("RESULT:" + json.dumps(done), flush=True)


def main() -> None:
    probe_main(_run_case, level=Level.LOAD)


if __name__ == "__main__":
    main()
