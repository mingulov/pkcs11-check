"""Coverage building blocks for safe, public digest measurements."""

from collections.abc import Callable
from typing import Literal

import pytest

from pkcs11_check.core.characterization.admission import REASON_NOT_ADVERTISED, record_admission
from pkcs11_check.fixtures import RawSession
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKM,
    CKR_DATA_LEN_RANGE,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OK,
)
from pkcs11_check.testcases.characterization._inventory import read_inventory
from pkcs11_check.testcases.characterization._measure import (
    EXPLICIT_REFUSALS,
    Behavior,
    PublicFields,
    RecordProperty,
    emit,
    record_error,
)

_EXPLICIT_REJECTIONS = frozenset(
    (int(CKR_MECHANISM_INVALID), int(CKR_MECHANISM_PARAM_INVALID), int(CKR_DATA_LEN_RANGE))
)


type DigestOperation = Literal["C_Digest", "C_DigestFinal", "C_DigestKey"]


type Inventory = Literal["present", "absent", "unproven"]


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
    try:
        state = _strict_inventory(session, mechanism)
    except CkrAssertionError as exc:
        record_error(record_property, "C_GetMechanismList", "C_GetMechanismList", None, int(exc.rv))
        raise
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
    check_method: Literal["known_answer", "independent_implementation"] = "known_answer",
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
        "check_method": check_method,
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
            record_error(
                record_property,
                operation,
                exc.operation if exc.operation in stages else None,
                mechanism,
                rv,
            )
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
