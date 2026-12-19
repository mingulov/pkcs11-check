"""Coverage building blocks for safe, public digest measurements."""

from collections.abc import Callable
from ctypes import byref
from typing import Literal, NamedTuple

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


class Inventory(NamedTuple):
    """What one strict list read shows: the mechanism listed, and the size stayed the same."""

    present: bool
    stable: bool


# Bound one untrusted announced count before allocating for it.
_MAX_INVENTORY = 100_000


def _strict_inventory(session: RawSession, mechanism: CKM) -> Inventory:
    """Read the slot's mechanism list once, strictly, and say what it proves.

    A refused call raises the exact CKR; a missing slot identity or a reply that
    cannot be a list (absurd announcement, more entries than announced) raises.
    Absence is proven only by the same count in both calls, zero included. A smaller
    count on the second call is legal (a length query may over-report), so it is
    reported as not stable and proves nothing.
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
    if announced == 0:
        return Inventory(present=False, stable=True)
    listing = (CK_MECHANISM_TYPE * announced)()
    expect_rv(raw.C_GetMechanismList(slot_id, listing, byref(count)), CKR_OK)
    if count.value > announced:
        raise AssertionError(
            f"mechanism inventory returned {count.value} entries, "
            f"more than the {announced} announced"
        )
    listed = any(int(listing[i]) == int(mechanism) for i in range(count.value))
    return Inventory(present=listed, stable=count.value == announced)


def confirm_inventory(session: RawSession, mechanism: CKM) -> Inventory:
    """One strict list read, for callers that already consulted the cached inventory."""
    return _strict_inventory(session, mechanism)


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
    impossible reply raises, a fresh proof of presence proceeds to the attempt, a
    list whose size changed between calls skips without claiming anything, and a
    stable complete list without the mechanism records absence before the skip.
    """
    name = str(mechanism)
    if session.has_mechanism(name):
        return
    ids = getattr(session, "_mechanism_ids", None)
    if isinstance(ids, frozenset) and int(mechanism) in ids:
        return  # advertised by id under a name no table resolves; never claim absence
    state = confirm_inventory(session, mechanism)
    if state.present:
        return
    if not state.stable:
        pytest.skip(
            f"{name} not found in an inventory whose size changed between calls; "
            "absence unconfirmed; operation not attempted"
        )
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
