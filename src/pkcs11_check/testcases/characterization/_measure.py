"""At-source observations for dedicated tests, not conformance verdicts."""

from collections.abc import Callable
from typing import Any, Literal, Never

import pytest

from pkcs11_check.core.characterization.admission import (
    ERROR_PROPERTY,
    PREREQUISITE_PROPERTY,
    PRODUCER_DIAGNOSTIC_PROPERTY,
    prerequisite_record,
    valid_error,
    valid_prerequisite,
)
from pkcs11_check.core.characterization.inventory import CHECKPOINT, INVENTORY_PROPERTY
from pkcs11_check.core.characterization.profile_auth import profile_user_authenticated
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name
from pkcs11_check.raw.types_std import (
    CKM,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_FUNCTION_REJECTED,
    CKR_OPERATION_NOT_VALIDATED,
)

OBSERVATION_PROPERTY = "pkcs11_characterization_v2"
type RecordProperty = Callable[[str, object], None]
type Behavior = Literal["returned", "refused", "rejected"]
type Comparison = Literal["match", "mismatch", "not_applicable"]
type PublicFields = dict[str, str | int | bool | list[int]]

# These are explicit returned refusals, not an inference about availability.
EXPLICIT_REFUSALS = frozenset(
    (int(CKR_FUNCTION_NOT_SUPPORTED), int(CKR_FUNCTION_REJECTED), int(CKR_OPERATION_NOT_VALIDATED))
)


def emit(
    record_property: RecordProperty,
    *,
    operation: str,
    mechanism: CKM | None,
    parameters: PublicFields,
    context: PublicFields,
    ckr: int,
    behavior: Behavior,
    oracle_id: str | None,
    comparison: Comparison = "not_applicable",
) -> None:
    """Attach the public measurement fact to the native pytest call report."""
    if mechanism is not None:
        context = {**context, "mechanism_id": int(mechanism)}
    if profile_user_authenticated():
        context = {**context, "user_authenticated": True}
        if context.get("fixture") == "public_serial_session":
            context["fixture"] = "user_ro_serial_session"
    record_property(
        OBSERVATION_PROPERTY,
        {
            "operation": operation,
            "mechanism": str(mechanism) if mechanism is not None else None,
            "parameters": parameters,
            "context": context,
            "ckr": ckr,
            "behavior": behavior,
            "oracle": None if oracle_id is None else {"id": oracle_id, "comparison": comparison},
        },
    )


def inventory_checkpoint(request: pytest.FixtureRequest, value: dict[str, Any]) -> None:
    """Flush before the next provider call, as for the native timeout records."""
    plugin = getattr(request.config, "_report_log_plugin", None)
    if plugin is not None:
        plugin._write_json_data(
            {
                "$report_type": CHECKPOINT,
                "nodeid": request.node.nodeid,
                INVENTORY_PROPERTY: value,
            }
        )


def record_error(
    record_property: RecordProperty,
    operation: str,
    stage: str | None,
    mechanism: int | None,
    rv: int,
    *,
    context: PublicFields | None = None,
) -> None:
    """Retain the literal return for a failed collection. The caller still raises."""
    evidence = {
        "operation": operation,
        "stage": stage,
        "mechanism_id": int(mechanism) if mechanism is not None else None,
        "ckr": int(rv),
        **({"context": context} if context is not None else {}),
    }
    if valid_error(evidence):
        record_property(ERROR_PROPERTY, evidence)
    else:
        # Keep a closed-vocabulary harness diagnostic without serializing an
        # unexpected stage/name or arbitrary context. The caller still raises
        # the original failure instead of replacing its CKR with this diagnostic.
        record_property(
            PRODUCER_DIAGNOSTIC_PROPERTY,
            {
                "reason": "invalid_error_receipt",
                "ckr": int(rv) if 0 <= int(rv) < 2**64 else None,
            },
        )


def unexpected_return(stage: str, rv: int) -> CkrAssertionError:
    """Preserve the stage on the native exception as well as in Profile."""
    return CkrAssertionError(f"{stage} returned unexpected {ckr_name(rv)}", int(rv), stage)


def fail_measurement(
    record_property: RecordProperty,
    stage: str,
    rv: int,
    mechanism: int | None = None,
) -> Never:
    """Record an unexpected direct return before failing the measurement."""
    record_error(record_property, stage, stage, mechanism, rv)
    raise unexpected_return(stage, rv)


def not_attempted(
    record_property: RecordProperty,
    operation: str,
    mechanism: CKM | None,
    shape: str,
    reason: str,
    prerequisite: str | None = None,
) -> Never:
    value = prerequisite_record(operation, mechanism, shape, reason, prerequisite)
    if not valid_prerequisite(value):
        raise ValueError("Invalid Profile prerequisite")
    record_property(PREREQUISITE_PROPERTY, value)
    pytest.skip(f"{operation} not attempted ({reason})")


def public_vector_or_skip[T](
    load: Callable[[], T],
    record_property: RecordProperty,
    operation: str,
    mechanism: CKM | None,
    shape: str = "single",
) -> T:
    """A missing packaged vector can stop a recipe before its exact CKM is known."""
    try:
        return load()
    except pytest.skip.Exception:
        not_attempted(record_property, operation, mechanism, shape, "vector_unavailable")
