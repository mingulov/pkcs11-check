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
# A second prefill that differs from any queried mechanism, so an entry the module
# never wrote shows up as a difference between the two reads.
_OTHER_PREFILL = 0xFFFFFFF1


def _strict_inventory(session: RawSession, mechanism: CKM) -> Inventory:
    """Read the slot's mechanism list into two differently prefilled buffers.

    A refused call (including ``CKR_BUFFER_TOO_SMALL``) raises the exact CKR; a missing
    slot identity or a reply that cannot be a list (absurd announcement, more entries
    than the announced capacity) raises. The list is proven only when both fills report
    the announced count and hold the same entries: identical entries under different
    prefills mean the module wrote every one of them. Entries are compared as multisets
    because PKCS #11 does not promise an order. A zero announcement is read into a real
    one-element buffer and must report zero both times. Anything else is ``unproven``
    and says nothing about presence or absence.
    """
    slot_id = getattr(session, "slot_id", None)
    if type(slot_id) is not int:
        raise AssertionError("mechanism inventory needs the selected slot identity")
    raw = session.raw
    count = CK_ULONG(0)
    expect_rv(raw.C_GetMechanismList(slot_id, None, byref(count)), CKR_OK)
    announced = count.value
    if announced > _MAX_INVENTORY:
        raise AssertionError(f"mechanism inventory announced an implausible count ({announced})")
    capacity = max(announced, 1)  # never hand the module a NULL buffer after a query
    reads: list[tuple[int, list[int]]] = []
    for prefill in (int(mechanism), _OTHER_PREFILL):
        buffer = (CK_MECHANISM_TYPE * capacity)(*([prefill] * capacity))
        count = CK_ULONG(announced)
        expect_rv(raw.C_GetMechanismList(slot_id, buffer, byref(count)), CKR_OK)
        if count.value > announced:
            raise AssertionError(
                f"mechanism inventory returned {count.value} entries, "
                f"more than the {announced} announced"
            )
        reads.append((count.value, sorted(int(buffer[i]) for i in range(count.value))))
    (first_count, first), (second_count, second) = reads
    if first_count != announced or second_count != announced or first != second:
        return "unproven"
    return "present" if int(mechanism) in first else "absent"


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
            f"{name}: mechanism inventory unproven (size or contents differed between "
            "reads); neither absence nor presence established; operation not attempted"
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
    name = str(mechanism)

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
            mechanism=name,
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
        mechanism=name,
        parameters=params,
        context={**context, "returned_stage": operation},
        ckr=int(CKR_OK),
        behavior="returned",
        oracle_id=oracle_id,
        comparison="match" if actual == expected else "mismatch",
    )
