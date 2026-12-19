"""Coverage building blocks for safe, public digest measurements."""

from collections.abc import Callable
from ctypes import byref
from typing import Literal

import pytest

from pkcs11_check.core.characterization.admission import REASON_NOT_ADVERTISED, record_admission
from pkcs11_check.fixtures import RawSession
from pkcs11_check.raw.rv import CkrAssertionError, expect_rv
from pkcs11_check.raw.types_std import (
    CK_MECHANISM_TYPE,
    CK_ULONG,
    CKM,
    CKR_DATA_LEN_RANGE,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OK,
)
from pkcs11_check.testcases.characterization._measure import (
    EXPLICIT_REFUSALS,
    Behavior,
    PublicFields,
    RecordProperty,
    emit,
)

_EXPLICIT_REJECTIONS = frozenset(
    (int(CKR_MECHANISM_INVALID), int(CKR_MECHANISM_PARAM_INVALID), int(CKR_DATA_LEN_RANGE))
)


type DigestOperation = Literal["C_Digest", "C_DigestFinal", "C_DigestKey"]


type Inventory = Literal["present", "absent", "unproven"]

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


def _strict_inventory(session: RawSession, mechanism: CKM) -> Inventory:
    ids = read_inventory(session)
    if ids is None:
        return "unproven"
    return "present" if int(mechanism) in ids else "absent"


def _require_digest_mechanism(
    session: RawSession,
    mechanism: CKM,
    *,
    record_property: RecordProperty,
    operation: DigestOperation,
) -> None:
    """Skip when the slot's inventory lacks the mechanism, recording why first.

    The cached inventory settles the advertised path with no further provider call.
    Only when it lacks the mechanism does one strict read decide: a refusal or an
    impossible reply raises, an unproven list skips without claiming anything, a
    proven list holding the mechanism proceeds to the attempt, and a proven list
    without it records absence before the skip.
    """
    name = str(mechanism)
    if session.has_mechanism(name):
        return
    ids = getattr(session, "_mechanism_ids", None)
    if isinstance(ids, frozenset) and int(mechanism) in ids:
        return  # advertised by id under a name no table resolves; never claim absence
    state = _strict_inventory(session, mechanism)
    if state == "unproven":
        pytest.skip(
            f"{name}: mechanism inventory unproven (the reads did not show one complete, "
            "consistent list); neither absence nor presence established; operation not attempted"
        )
    if state == "present":
        return
    record_admission(
        record_property,
        operation=operation,
        mechanism=name,
        reason=REASON_NOT_ADVERTISED,
    )
    pytest.skip(f"{name} not advertised for this slot; operation not attempted")


def observe_digest(
    session: RawSession,
    record_property: RecordProperty,
    *,
    mechanism: CKM,
    chunks: tuple[bytes, ...],
    shape: Literal["single", "multipart"],
    profile: Literal["common", "extended"],
    oracle_id: str,
    expected: bytes,
    run_digest: Callable[[], bytes],
) -> None:
    """Record match, mismatch, or an exact received CKR; never change pytest's verdict."""
    operation: DigestOperation = "C_Digest" if shape == "single" else "C_DigestFinal"
    _require_digest_mechanism(
        session, mechanism, record_property=record_property, operation=operation
    )

    stages: tuple[str, ...] = ("C_DigestInit", operation)
    if shape == "multipart":
        stages = ("C_DigestInit", "C_DigestUpdate", operation)
    params: PublicFields = {
        "message_length": sum(map(len, chunks)),
        "chunk_lengths": list(map(len, chunks)),
        "output_buffer": "query_then_allocate",
    }
    context: PublicFields = {
        "profile": profile,
        "fixture": "public_serial_session",
        "call_shape": shape,
        "advertised": True,
    }
    before = dict(session.raw.call_log)
    try:
        actual = run_digest()
    except CkrAssertionError as exc:
        rv = int(exc.rv)
        behavior: Behavior
        if rv in EXPLICIT_REFUSALS:
            behavior = "refused"
        elif rv in _EXPLICIT_REJECTIONS:
            behavior = "rejected"
        else:
            # E.g. device/session loss. The intended operation is inconclusive,
            # and the unmodified native hook preserves its error.
            raise
        if exc.operation is not None and exc.operation in stages:
            stage = exc.operation
        else:
            # recipes annotate output errors, but not every Init/Update error.
            # Only a C function executed inside this experiment can be its stage.
            after = session.raw.call_log
            attempted = [s for s in stages if after.get(s, 0) > before.get(s, 0)]
            if not attempted:
                raise
            stage = attempted[-1]
        context["returned_stage"] = stage
        emit(
            record_property,
            operation=operation,
            mechanism=mechanism,
            parameters=params,
            context=context,
            ckr=rv,
            behavior=behavior,
            oracle_id=oracle_id,
        )
        return

    emit(
        record_property,
        operation=operation,
        mechanism=mechanism,
        parameters=params,
        context={**context, "returned_stage": operation},
        ckr=int(CKR_OK),
        behavior="returned",
        oracle_id=oracle_id,
        comparison="match" if actual == expected else "mismatch",
    )
