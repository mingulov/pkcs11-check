"""Coverage building blocks for safe, public digest measurements."""

from collections.abc import Callable
from typing import Literal

import pytest

from pkcs11_check.fixtures import RawSession
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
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


def _require_digest_mechanism(session: RawSession, mechanism: CKM) -> None:
    name = str(mechanism)
    if not session.has_mechanism(name):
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
    _require_digest_mechanism(session, mechanism)
    name = str(mechanism)

    operation = "C_Digest" if shape == "single" else "C_DigestFinal"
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
