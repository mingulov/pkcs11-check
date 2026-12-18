"""At-source observations for dedicated tests, not conformance verdicts."""

from collections.abc import Callable
from typing import Literal

from pkcs11_check.core.characterization.profile_auth import profile_user_authenticated
from pkcs11_check.raw.types_std import (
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
    mechanism: str | None,
    parameters: PublicFields,
    context: PublicFields,
    ckr: int,
    behavior: Behavior,
    oracle_id: str | None,
    comparison: Comparison = "not_applicable",
) -> None:
    """Attach the public measurement fact to the native pytest call report."""
    if profile_user_authenticated():
        context = {**context, "user_authenticated": True}
        if context.get("fixture") == "public_serial_session":
            context["fixture"] = "user_ro_serial_session"
    record_property(
        OBSERVATION_PROPERTY,
        {
            "operation": operation,
            "mechanism": mechanism,
            "parameters": parameters,
            "context": context,
            "ckr": ckr,
            "behavior": behavior,
            "oracle": None if oracle_id is None else {"id": oracle_id, "comparison": comparison},
        },
    )
