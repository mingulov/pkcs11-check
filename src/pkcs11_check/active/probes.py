"""Only six public digest KATs. No keys, objects, logins, init-token or RW sessions."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from ctypes import Structure, byref, c_char_p, c_ulong, c_void_p

from pkcs11_check.raw.api import RawPKCS11
from pkcs11_check.raw.types_std import (
    CK_BYTE,
    CK_FLAGS,
    CK_MECHANISM,
    CK_MECHANISM_TYPE,
    CK_NOTIFY,
    CK_SESSION_HANDLE,
    CK_SLOT_ID,
    CK_ULONG,
    CKF_SERIAL_SESSION,
)

from .catalog import FIXTURES, Case, plan
from .schema import Emit, Strategy


def numeric_list(
    function: Callable[..., int], prefix: tuple[int, ...], typ: type[c_ulong], ceiling: int
) -> tuple[list[int] | None, list[int]]:
    n = CK_ULONG()
    first = int(function(*prefix, None, byref(n)))
    if first != 0 or n.value > ceiling:
        return None, [first]
    if n.value == 0:
        return [], [first]
    arr = (typ * n.value)()
    second = int(function(*prefix, arr, byref(n)))
    if second != 0 or n.value > len(arr):
        return None, [first, second]
    return [int(i) for i in arr[: n.value]], [first, second]


def operation(raw: RawPKCS11, slot_id: int, case: Case, emit: Emit) -> None:
    """Emit intent before each call and return after it; a missing return stays missing."""
    n = 0

    def call(fn: str, *args: object) -> int:
        nonlocal n
        i = n
        n += 1
        emit(["enter", i, fn])
        rv = int(getattr(raw, fn)(*args))
        emit(["return", i, rv])
        return rv

    session = CK_SESSION_HANDLE()
    if call("C_OpenSession", slot_id, CKF_SERIAL_SESSION, None, CK_NOTIFY(), byref(session)) != 0:
        return
    try:
        mech = CK_MECHANISM(case.mechanism, None, 0)
        if call("C_DigestInit", session, byref(mech)) != 0:
            return
        expected = bytes.fromhex(FIXTURES[case.alg][1])
        out = (CK_BYTE * len(expected))()
        length = CK_ULONG(len(out))
        if case.shape == "single":
            data = (CK_BYTE * 3).from_buffer_copy(b"abc")
            rv = call("C_Digest", session, data, len(data), out, byref(length))
        else:
            for msg in (b"a", b"bc"):
                data = (CK_BYTE * len(msg)).from_buffer_copy(msg)
                if call("C_DigestUpdate", session, data, len(data)) != 0:
                    return
            rv = call("C_DigestFinal", session, out, byref(length))
        if rv == 0:
            emit(["oracle", length.value == len(expected) and bytes(out) == expected])
    finally:
        call("C_CloseSession", session)


class _NSSInit(Structure):
    # Mozilla NSS module spec: four optional callbacks, flags, LibraryParameters,
    # reserved NULL. The vendor string occupies the position reserved in the base ABI.
    _fields_ = [
        ("create", c_void_p),
        ("destroy", c_void_p),
        ("lock", c_void_p),
        ("unlock", c_void_p),
        ("flags", CK_FLAGS),
        ("library_parameters", c_char_p),
        ("reserved", c_void_p),
    ]


def collect(
    raw: RawPKCS11,
    *,
    slot_index: int,
    active: bool,
    ceiling: int,
    strategy: Strategy,
    fixture: str,
    emit: Emit,
    prior: Mapping[str, str] | None = None,
    info_limit: int = 0,
    info_targets: tuple[int, ...] | None = None,
) -> None:
    if info_targets is not None:
        from .metadata_schedule import valid_limit

        valid_limit(info_limit, info_targets)
        if active:
            raise ValueError("Named metadata requires passive mode.")
    if fixture == "nss-nodb":
        params = _NSSInit()
        params.flags = 2  # CKF_OS_LOCKING_OK, no custom lock callbacks
        params.library_parameters = b"flags=noCertDB,noKeyDB,noModDB,readOnly"
        init = int(raw.C_Initialize(byref(params)))
    elif fixture == "standard":
        init = int(raw.C_Initialize(None))
    else:
        raise ValueError("unrecognized fixture")

    emit(["init", init])
    if init != 0:
        return
    try:
        slots, rvs = numeric_list(raw.C_GetSlotList, (1,), CK_SLOT_ID, 32)
        emit(["slots", None if slots is None else len(slots), rvs])
        if slots is None or slot_index >= len(slots):
            return
        # Scope one resolved present-token slot, never switch to a different token as a retry.
        mechanisms, rvs = numeric_list(
            raw.C_GetMechanismList, (slots[slot_index],), CK_MECHANISM_TYPE, 4096
        )
        emit(["inventory", mechanisms, rvs])
        chosen, _ = plan(mechanisms, active=active, ceiling=ceiling, strategy=strategy, prior=prior)
        for i, case in enumerate(chosen, 1):
            emit(["begin", i, case.case_id])
            adverse = False

            def record(event: list[object]) -> None:
                nonlocal adverse
                if event[0] == "return" and event[2] != 0:
                    adverse = True
                if event[0] == "oracle" and not event[1]:
                    adverse = True
                emit(event)

            operation(raw, slots[slot_index], case, record)
            emit(["finish", i])
            if adverse:
                emit(["halt", "adverse-observation"])
                return
        if info_limit and mechanisms:
            from .info import extract

            extract(
                raw.C_GetMechanismInfo,
                slots[slot_index],
                mechanisms,
                info_limit,
                emit,
                targets=info_targets,
            )
    finally:
        emit(["finalize", int(raw.C_Finalize(None))])
