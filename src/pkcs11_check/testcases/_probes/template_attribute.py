"""Probe: reading back a template that is the value of an attribute.

A key gets such a template with a boolean, a number and a byte string. It is read as the standard
describes it: first the length, then an array for the lengths inside, then the buffers. After
that some buffers are too small. The parent judges what this probe prints.

Output protocol:
  REFUSED:<function>:0x<rv>  -- there is no key with the template
  AT:<step>                  -- the next call belongs to this step
  STEP:<json>                -- its result: rv, length, and for each attribute inside
                                [type, length, pointer unchanged, guard unchanged, value]

Required extra key: ``attribute`` (int), the attribute with the template.
"""

from __future__ import annotations

import ctypes
import json
from ctypes import byref
from typing import Any

from pkcs11_check.raw.draft33 import CKA_DECAPSULATE_TEMPLATE_33, CKA_ENCAPSULATE_TEMPLATE_33
from pkcs11_check.raw.pack import (
    attr_bool,
    attr_template,
    attr_ulong,
    mech_simple,
    template,
)
from pkcs11_check.raw.recipes import destroy_quietly, pack_attrs
from pkcs11_check.raw.types_std import (
    CK_ATTRIBUTE,
    CK_OBJECT_HANDLE,
    CK_UNAVAILABLE_INFORMATION,
    CKA_DECAPSULATE,
    CKA_DECAPSULATE_TEMPLATE,
    CKA_DERIVE,
    CKA_DERIVE_TEMPLATE,
    CKA_ENCAPSULATE,
    CKA_ENCAPSULATE_TEMPLATE,
    CKA_EXTRACTABLE,
    CKA_ID,
    CKA_KEY_TYPE,
    CKA_PARAMETER_SET,
    CKA_TOKEN,
    CKA_UNWRAP,
    CKA_UNWRAP_TEMPLATE,
    CKA_VALUE_LEN,
    CKA_WRAP,
    CKA_WRAP_TEMPLATE,
    CKK_AES,
    CKM_AES_KEY_GEN,
    CKM_ML_KEM_KEY_PAIR_GEN,
    CKP_ML_KEM_768,
    CKR_OK,
)
from pkcs11_check.testcases._probes.session import Level, ProbeContext, probe_main

#: The template in the attribute, and the attribute that allows the use of the key for it.
INNER: dict[int, Any] = {CKA_EXTRACTABLE: True, CKA_KEY_TYPE: CKK_AES, CKA_ID: bytes(range(1, 21))}
SECRET_KEY_USE = {
    int(CKA_WRAP_TEMPLATE): CKA_WRAP,
    int(CKA_UNWRAP_TEMPLATE): CKA_UNWRAP,
    int(CKA_DERIVE_TEMPLATE): CKA_DERIVE,
}
KEM_USE = {
    int(CKA_ENCAPSULATE_TEMPLATE): CKA_ENCAPSULATE,
    int(CKA_DECAPSULATE_TEMPLATE): CKA_DECAPSULATE,
    int(CKA_ENCAPSULATE_TEMPLATE_33): CKA_ENCAPSULATE,
    int(CKA_DECAPSULATE_TEMPLATE_33): CKA_DECAPSULATE,
}
UNKNOWN = int(CK_UNAVAILABLE_INFORMATION)
_ENTRY = ctypes.sizeof(CK_ATTRIBUTE)
_GUARD, _FILL = 32, 0xB6
#: The room for the byte string in the step with a buffer that is too small.
SMALL_ROOM = 4
#: The type of an entry and the room behind its pointer. None: no pointer.
Entry = tuple[int, int | None]


def _make_key(ctx: ProbeContext, attribute: int) -> list[int]:
    """The key with the template, and the other key of its pair; empty if it is refused."""
    raw, sh = ctx.raw, ctx.sh
    nested = attr_template(attribute, template(*pack_attrs(INNER)))
    session_object = attr_bool(CKA_TOKEN, False)
    first, second = CK_OBJECT_HANDLE(0), CK_OBJECT_HANDLE(0)
    if attribute in SECRET_KEY_USE:
        mechanism = mech_simple(CKM_AES_KEY_GEN)
        use = attr_bool(SECRET_KEY_USE[attribute], True)
        key = template(attr_ulong(CKA_VALUE_LEN, 32), session_object, use, nested)
        function = "C_GenerateKey"
        rv = raw.C_GenerateKey(sh, mechanism.byref(), key.ptr, key.count, byref(first))
    else:
        mechanism = mech_simple(CKM_ML_KEM_KEY_PAIR_GEN)
        on_public = KEM_USE[attribute] == CKA_ENCAPSULATE
        public = template(
            attr_ulong(CKA_PARAMETER_SET, CKP_ML_KEM_768),
            session_object,
            attr_bool(CKA_ENCAPSULATE, True),
            *([nested] if on_public else []),
        )
        private = template(
            session_object,
            attr_bool(CKA_DECAPSULATE, True),
            *([] if on_public else [nested]),
        )
        function = "C_GenerateKeyPair"
        handles = (first, second) if on_public else (second, first)
        rv = raw.C_GenerateKeyPair(
            sh,
            mechanism.byref(),
            public.ptr,
            public.count,
            private.ptr,
            private.count,
            byref(handles[0]),
            byref(handles[1]),
        )
    if rv != CKR_OK:
        print(f"REFUSED:{function}:0x{rv:08x}", flush=True)
        return []
    return [first.value, second.value]


def _read(ctx: ProbeContext, key: int, attribute: int, step: str, entries: list[Entry]) -> Any:
    """Read the template into an array with these entries; the guard entry comes behind them."""
    print(f"AT:{step}", flush=True)
    array = (CK_ATTRIBUTE * (len(entries) + len(INNER)))()
    buffers: list[Any] = []
    for entry, (kind, room) in zip(array, entries, strict=False):
        # Each buffer has room for all values, so that a wrong length does not end the probe.
        buffer = (ctypes.c_ubyte * (64 + _GUARD))(*[_FILL] * (64 + _GUARD))
        buffers.append(buffer)
        entry.type = kind
        entry.pValue = None if room is None else ctypes.addressof(buffer)
        entry.ulValueLen = room or 0
    given = [entry.pValue for entry in array]
    behind = bytes(array)[len(entries) * _ENTRY :]
    asked = CK_ATTRIBUTE()
    asked.type = attribute
    if entries:
        asked.pValue = ctypes.addressof(array)
        asked.ulValueLen = len(entries) * _ENTRY
    rv = int(ctx.raw.C_GetAttributeValue(ctx.sh, key, ctypes.pointer(asked), 1))
    inside = []
    for entry, before, buffer, (_, room) in zip(array, given, buffers, entries, strict=False):
        written = bytes(buffer)[room or 0 :] != bytes([_FILL]) * (len(buffer) - (room or 0))
        fits = room is not None and entry.ulValueLen <= room
        value = bytes(buffer)[: entry.ulValueLen].hex() if fits else ""
        same = entry.pValue == before
        inside.append([int(entry.type), int(entry.ulValueLen), same, not written, value])
    whole = bytes(array)[len(entries) * _ENTRY :] == behind
    told = {
        "step": step,
        "rv": rv,
        "length": int(asked.ulValueLen),
        "entry": _ENTRY,
        "behind": whole,
        "inside": inside,
    }
    print(f"STEP:{json.dumps(told)}", flush=True)
    return told


def _main(ctx: ProbeContext, extra: dict[str, Any]) -> None:
    attribute = int(extra["attribute"])
    keys = _make_key(ctx, attribute)
    if not keys:
        return
    key = keys[0]
    try:
        if _read(ctx, key, attribute, "length", [])["rv"] != CKR_OK:
            return
        first_look: list[Entry] = [(UNKNOWN, None)] * len(INNER)
        lengths = _read(ctx, key, attribute, "lengths", first_look)
        kinds = {kind: length for kind, length, *_ in lengths["inside"]}
        if lengths["rv"] != CKR_OK or set(kinds) != {int(kind) for kind in INNER}:
            return
        if any(length > 64 for length in kinds.values()):
            return
        fitting: list[Entry] = list(kinds.items())
        _read(ctx, key, attribute, "values", fitting)
        name = int(CKA_ID)
        small = SMALL_ROOM
        _read(ctx, key, attribute, "small", [(k, small if k == name else n) for k, n in fitting])
        _read(ctx, key, attribute, "null", [(k, None if k == name else n) for k, n in fitting])
        _read(ctx, key, attribute, "fewer", fitting[:-1])
    finally:
        for handle in keys:
            if handle:
                destroy_quietly(ctx.raw, ctx.sh or 0, handle)


if __name__ == "__main__":
    probe_main(_main, level=Level.LOGIN)
