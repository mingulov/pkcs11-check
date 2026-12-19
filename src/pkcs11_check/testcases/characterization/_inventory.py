"""The selected slot's public membership, metadata and prerequisite checks."""

from ctypes import byref
from typing import Any

import pytest

from pkcs11_check.core.characterization.inventory import failure_kind
from pkcs11_check.fixtures import RawSession
from pkcs11_check.raw.rv import CkrAssertionError, expect_rv
from pkcs11_check.raw.types_std import (
    CK_MECHANISM_INFO,
    CK_MECHANISM_TYPE,
    CK_ULONG,
    CK_UNAVAILABLE_INFORMATION,
    CKM,
    CKR_OK,
)
from pkcs11_check.testcases.characterization._measure import (
    RecordProperty,
    not_attempted,
    record_error,
)

# Bound one untrusted announced count before allocating for it.
_MAX_INVENTORY = 100_000
# Prefill sentinels: below CKM_VENDOR_DEFINED (0x80000000) and assigned by no table in
# this repository, so a conformant list for the supported specification versions cannot
# contain them. An entry that still holds a sentinel after a fill was never written.
# Two distinct values make an unwritten position differ between the fills; rejecting a
# reported sentinel is what stops two partial fills that cross-write each other's
# sentinel from agreeing as multisets.
_UNWRITTEN_A = 0x7FFFFFF1
_UNWRITTEN_B = 0x7FFFFFF2


def read_inventory(session: RawSession) -> list[int] | None:
    """Read the slot's mechanism list into two differently prefilled buffers.

    A refused call (including ``CKR_BUFFER_TOO_SMALL``) raises the exact CKR; a missing
    slot identity or a reply that cannot be a list (absurd announcement, more entries
    than the announced capacity) raises. Each buffer holds one guard element beyond the
    announced capacity; a guard that changed means the module wrote outside the declared
    capacity and raises. The list is proven only when no reported entry still holds a
    sentinel, both fills report the announced count and the entries are the same
    multiset (PKCS #11 does not promise an order). Anything else is ``unproven`` and says
    nothing about presence or absence.
    """
    slot_id = getattr(session, "slot_id", None)
    if type(slot_id) is not int:
        raise AssertionError("mechanism inventory needs the selected slot identity")
    raw = session.raw
    count = CK_ULONG(_UNWRITTEN_A)
    expect_rv(raw.C_GetMechanismList(slot_id, None, byref(count)), CKR_OK)
    announced = count.value
    if announced > _MAX_INVENTORY:
        raise AssertionError(f"mechanism inventory announced an implausible count ({announced})")
    reads: list[tuple[int, list[int]]] = []
    for sentinel in (_UNWRITTEN_A, _UNWRITTEN_B):
        # announced + 1: the last element is a guard outside the declared capacity.
        buffer = (CK_MECHANISM_TYPE * (announced + 1))(*([sentinel] * (announced + 1)))
        count = CK_ULONG(announced)
        expect_rv(raw.C_GetMechanismList(slot_id, buffer, byref(count)), CKR_OK)
        if buffer[announced] != sentinel:
            raise AssertionError("mechanism inventory write outside the declared capacity")
        if count.value > announced:
            raise AssertionError(
                f"mechanism inventory returned {count.value} entries, "
                f"more than the {announced} announced"
            )
        reads.append((count.value, sorted(int(buffer[i]) for i in range(count.value))))
    (first_count, first), (second_count, second) = reads
    if first_count != announced or second_count != announced or first != second:
        return None
    if _UNWRITTEN_A in first or _UNWRITTEN_B in first:
        return None
    return first


def read_metadata(session: RawSession, mechanism: int) -> dict[str, Any]:
    """Only report fields stable across two differently initialized outputs."""
    reads = []
    ckrs: list[int] = []
    row: dict[str, Any] = {"id": mechanism, "ckrs": ckrs}
    for fill in (0, int(CK_UNAVAILABLE_INFORMATION)):
        info = CK_MECHANISM_INFO(fill, fill, fill)
        rv = int(session.raw.C_GetMechanismInfo(session.slot_id, mechanism, byref(info)))
        ckrs.append(rv)
        if rv != CKR_OK:
            return {**row, "status": failure_kind(rv, info=True)}
        reads.append(
            {
                "min_key_size": int(info.ulMinKeySize),
                "max_key_size": int(info.ulMaxKeySize),
                "flags": int(info.flags),
            }
        )
    first, second = reads
    row.update({name: value for name, value in first.items() if value == second[name]})
    row["status"] = "returned" if first == second else "unproven"
    return row


def require_advertisement(
    session: RawSession,
    record_property: RecordProperty,
    operation: str,
    primary: CKM,
    shape: str,
    mechanism: CKM,
) -> None:
    """Confirm absence with two filled lists before attributing a missing capability."""
    name = str(mechanism)
    if session.has_mechanism(name):
        return
    ids = getattr(session, "_mechanism_ids", None)
    if isinstance(ids, frozenset) and int(mechanism) in ids:
        return
    if type(getattr(session, "slot_id", None)) is not int or not hasattr(
        session.raw, "C_GetMechanismList"
    ):
        pytest.skip("Mechanism inventory unavailable. Operation not attempted.")
    try:
        proven = read_inventory(session)
    except CkrAssertionError as exc:
        record_error(record_property, "C_GetMechanismList", "C_GetMechanismList", None, int(exc.rv))
        raise
    if proven is None:
        pytest.skip("Mechanism inventory unproven. Operation not attempted.")
    if int(mechanism) not in proven:
        reason = (
            "mechanism_not_advertised" if mechanism == primary else "prerequisite_not_advertised"
        )
        not_attempted(record_property, operation, primary, shape, reason, name)
