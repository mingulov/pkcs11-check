"""Probe: attribute templates nested several levels deep.

``CKA_WRAP_TEMPLATE`` is an array of attributes, so it can hold another
``CKA_WRAP_TEMPLATE``. Every pointer and length here is valid and there are no cycles.

Output protocol:
  BEGIN:<name>        -- the next call reads the nested template
  CALL:...:0x%08x     -- its return values
  AFTER_RV:0x%08x     -- first failing return value of an ordinary search, else CKR_OK

Required extra key: ``depth`` (int), the number of array attributes inside each other.
"""

from __future__ import annotations

import ctypes
from typing import Any

from pkcs11_check.raw.recipes import destroy_quietly
from pkcs11_check.raw.types_std import (
    CK_ATTRIBUTE,
    CK_OBJECT_HANDLE,
    CK_ULONG,
    CKA_CLASS,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_TOKEN,
    CKA_VALUE,
    CKA_WRAP,
    CKA_WRAP_TEMPLATE,
    CKK_AES,
    CKO_DATA,
    CKO_SECRET_KEY,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_OK,
)
from pkcs11_check.testcases._probes.session import Level, ProbeContext, probe_main


def _attribute(kind: int, value: Any) -> CK_ATTRIBUTE:
    pointer = ctypes.cast(ctypes.pointer(value), ctypes.c_void_p)
    return CK_ATTRIBUTE(kind, pointer, ctypes.sizeof(value))


def nested_attribute(depth: int, keep: list[Any]) -> CK_ATTRIBUTE:
    """A CKA_WRAP_TEMPLATE attribute nested *depth* levels; *keep* holds the buffers."""
    inner = _attribute(CKA_EXTRACTABLE, ctypes.c_ubyte(1))
    for _ in range(depth):
        array = (CK_ATTRIBUTE * 1)(inner)
        keep.append(array)
        inner = _attribute(CKA_WRAP_TEMPLATE, array)
    return inner


def _search(raw: Any, sh: int, template: Any, count: int) -> tuple[int, int, int]:
    """Run one search; return the Init, FindObjects and Final return values."""
    rv = int(raw.C_FindObjectsInit(sh, template, count))
    if rv != CKR_OK:
        return rv, int(CKR_OK), int(CKR_OK)
    found = CK_OBJECT_HANDLE(0)
    number = CK_ULONG(0)
    step = int(raw.C_FindObjects(sh, ctypes.byref(found), 1, ctypes.byref(number)))
    return rv, step, int(raw.C_FindObjectsFinal(sh))


def _main(ctx: ProbeContext, extra: dict[str, Any]) -> None:
    raw, sh = ctx.raw, ctx.sh
    assert sh is not None, "probe requires a session (Level.LOGIN)"
    keep: list[Any] = []
    nested = nested_attribute(int(extra["depth"]), keep)
    search = (CK_ATTRIBUTE * 1)(nested)
    key_template = (CK_ATTRIBUTE * 6)(
        _attribute(CKA_CLASS, CK_ULONG(CKO_SECRET_KEY)),
        _attribute(CKA_KEY_TYPE, CK_ULONG(CKK_AES)),
        _attribute(CKA_VALUE, (ctypes.c_ubyte * 16)(*range(16))),
        _attribute(CKA_TOKEN, ctypes.c_ubyte(0)),
        _attribute(CKA_WRAP, ctypes.c_ubyte(1)),
        nested,
    )

    def find(name: str) -> None:
        print(f"BEGIN:{name}", flush=True)
        for step, rv in zip(("Init", "Find", "Final"), _search(raw, sh, search, 1), strict=True):
            print(f"CALL:{name}:{step}:0x{rv:08x}", flush=True)

    key = CK_OBJECT_HANDLE(0)
    find("C_FindObjectsInit")
    print("BEGIN:C_CreateObject", flush=True)
    rv = int(raw.C_CreateObject(sh, key_template, len(key_template), ctypes.byref(key)))
    print(f"CALL:C_CreateObject:0x{rv:08x}", flush=True)
    try:
        if rv == CKR_OK:
            # The new object carries the nested template, so this search has to compare it.
            find("C_FindObjectsInit with the object")
    finally:
        if rv == CKR_OK:
            destroy_quietly(raw, sh, key.value)

    failed = [step for step in _search(raw, sh, None, 0) if step != CKR_OK]
    print(f"AFTER_RV:0x{failed[0] if failed else int(CKR_OK):08x}", flush=True)
    if failed and failed[0] == CKR_FUNCTION_NOT_SUPPORTED:
        # A search that other tests make too: the parent knows whether that one worked.
        data = (CK_ATTRIBUTE * 1)(_attribute(CKA_CLASS, CK_ULONG(CKO_DATA)))
        failed = [step for step in _search(raw, sh, data, 1) if step != CKR_OK]
        print(f"AFTER_DATA_RV:0x{failed[0] if failed else int(CKR_OK):08x}", flush=True)


if __name__ == "__main__":
    probe_main(_main, level=Level.LOGIN)
