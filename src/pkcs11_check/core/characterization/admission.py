"""Public, versioned record of why a planned operation was never attempted.

A dedicated measurement that is skipped because the selected slot's completed
mechanism inventory lacks its mechanism (or because the module has no entry
point for the function) attaches one closed-vocabulary record before the native
skip. The record is a producer claim: it names facts only, never a slot, device,
path, provider or free text, and it is kept apart from the observation property
so it can never count as a measurement, a match or a refusal.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from typing import Any

from pkcs11_check.core.characterization.mechanisms import OPERATIONS, mechanism_id
from pkcs11_check.core.characterization.observation import valid_error_progress
from pkcs11_check.raw.metadata_std import FUNCTION_SIGNATURES

ADMISSION_PROPERTY = "pkcs11_admission_v1"

REASON_NOT_ADVERTISED = "mechanism_not_advertised"
REASON_ENTRY_POINT = "function_entry_point_unavailable"

_MECHANISM = re.compile(r"CKM_[A-Z0-9_]{1,79}")
_OPERATIONS = frozenset({"C_Digest", "C_DigestFinal", "C_DigestKey"})
# reason -> the advertisement fact that must accompany it.
_REASONS = {REASON_NOT_ADVERTISED: "not_advertised", REASON_ENTRY_POINT: "advertised"}
_KEYS = frozenset(
    {
        "operation",
        "mechanism",
        "inventory_check",
        "advertisement",
        "operation_attempted",
        "reason",
    }
)


def admission_record(*, operation: str, mechanism: str, reason: str) -> dict[str, Any]:
    """Build the record a producer attaches immediately before its native skip."""
    return {
        "operation": operation,
        "mechanism": mechanism,
        "inventory_check": "completed",
        "advertisement": _REASONS[reason],
        "operation_attempted": False,
        "reason": reason,
    }


def record_admission(
    record_property: Callable[[str, object], None],
    *,
    operation: str,
    mechanism: str,
    reason: str,
) -> None:
    """Attach the record to the native call report, immediately before the skip.

    Call only after the mechanism inventory returned normally (a failed query raises
    instead) or after the module's function table was read.
    """
    record_property(
        ADMISSION_PROPERTY,
        admission_record(operation=operation, mechanism=mechanism, reason=reason),
    )


def valid_admission(value: object) -> bool:
    """Strict closed-set syntax and internal consistency; never interprets prose."""
    if not isinstance(value, dict) or set(value) != _KEYS:
        return False
    operation, mechanism = value["operation"], value["mechanism"]
    reason, advertisement = value["reason"], value["advertisement"]
    return bool(
        isinstance(operation, str)
        and operation in _OPERATIONS
        and isinstance(mechanism, str)
        and _MECHANISM.fullmatch(mechanism)
        and value["inventory_check"] == "completed"
        and value["operation_attempted"] is False
        and isinstance(reason, str)
        and isinstance(advertisement, str)
        and _REASONS.get(reason) == advertisement
    )


def contradicts_inventory(value: Mapping[str, Any], advertised: set[str] | None) -> bool:
    """True when the report's own recorded inventory disproves the producer's claim."""
    if advertised is None:
        return False
    if "source" in value:
        if value["source"] != "mechanism_list":
            return False
        missing = value["prerequisite"]
        return any(
            mechanism_id(n if n.startswith("CKM_") else "CKM_" + n) == mechanism_id(missing)
            for n in advertised
        )
    name = value["mechanism"]
    present = name in advertised or name.removeprefix("CKM_") in advertised
    return present if value["advertisement"] == "not_advertised" else not present


PREREQUISITE_PROPERTY = "pkcs11_admission_v2"
ERROR_PROPERTY = "pkcs11_profile_error_v1"

PRODUCER_DIAGNOSTIC_PROPERTY = "pkcs11_profile_producer_diagnostic_v1"


def valid_producer_diagnostic(value: object) -> bool:
    """A malformed producer record must not smuggle in its untrusted fields."""
    return bool(
        isinstance(value, dict)
        and set(value) == {"reason", "ckr"}
        and value["reason"] == "invalid_error_receipt"
        and (value["ckr"] is None or (type(value["ckr"]) is int and 0 <= value["ckr"] < 2**64))
    )


_SOURCES = {
    REASON_NOT_ADVERTISED: "mechanism_list",
    "prerequisite_not_advertised": "mechanism_list",
    REASON_ENTRY_POINT: "function_table",
    "mechanism_flag_not_advertised": "mechanism_info",
    "token_flag_not_advertised": "token_info",
    "token_flag_unproven": "token_info",
    "vector_unavailable": "package",
    "host_oracle_unavailable": "host",
    "parameter_abi_unconfirmed": "function_table",
    "slot_selection_unproven": "slot_list",
    "mechanism_inventory_unproven": "inventory_evidence",
}
_SHAPES = {"single", "sequence", "multipart", "message", "message_multipart", "query"}
_COPY_WORKFLOW_ENTRIES = frozenset(
    {
        "C_CreateObject",
        "C_GetObjectSize",
        "C_CopyObject",
        "C_GetAttributeValue",
        "C_SetAttributeValue",
        "C_DestroyObject",
    }
)


def mechanism_prerequisite_flags(operation: str, shape: str) -> tuple[str, ...]:
    """Return the advertised bits required by the operation and call form."""
    flag = OPERATIONS[operation]
    if shape == "message_multipart" and operation in {
        "C_EncryptMessage",
        "C_DecryptMessage",
        "C_SignMessage",
        "C_VerifyMessage",
    }:
        return (flag, "CKF_MULTI_MESSAGE")
    return (flag,)


def prerequisite_record(
    operation: str,
    mechanism: int | None,
    shape: str,
    reason: str,
    prerequisite: str | None,
) -> dict[str, Any]:
    """Describe what blocked this recipe without claiming a CK_RV or attempted operation."""
    return {
        "operation": operation,
        "operation_attempted": False,
        "mechanism": None if mechanism is None else str(mechanism),
        "mechanism_id": None if mechanism is None else int(mechanism),
        "call_shape": shape,
        "reason": reason,
        "source": _SOURCES[reason],
        "prerequisite": prerequisite,
    }


def valid_prerequisite(value: object) -> bool:
    if not isinstance(value, dict) or set(value) != {
        "operation",
        "operation_attempted",
        "mechanism",
        "mechanism_id",
        "call_shape",
        "reason",
        "source",
        "prerequisite",
    }:
        return False
    operation, reason, shape = value["operation"], value["reason"], value["call_shape"]
    if (
        value["operation_attempted"] is not False
        or not isinstance(operation, str)
        or operation not in FUNCTION_SIGNATURES
        or not isinstance(reason, str)
        or reason not in _SOURCES
        or value["source"] != _SOURCES[reason]
        or not isinstance(shape, str)
        or shape not in _SHAPES
    ):
        return False
    name, mid = value["mechanism"], value["mechanism_id"]
    if name is None:
        if mid is not None:
            return False
        if reason == "slot_selection_unproven":
            return bool(
                operation in {"C_GetSlotInfo", "C_GetTokenInfo", "C_GetMechanismList"}
                and shape == "single"
                and value["prerequisite"] is None
            )
        if reason == "token_flag_not_advertised":
            return bool(operation == "C_GenerateRandom" and value["prerequisite"] == "CKF_RNG")
        if reason == "token_flag_unproven":
            return bool(
                operation == "C_GenerateRandom"
                and shape == "single"
                and value["prerequisite"] == "CKF_RNG"
            )
        if reason == REASON_ENTRY_POINT:
            prerequisite = value["prerequisite"]
            return bool(
                (
                    operation in {"C_GetFunctionStatus", "C_GetSessionInfo"}
                    and prerequisite == operation
                )
                or (
                    operation == "C_GenerateRandom"
                    and shape == "single"
                    and prerequisite == operation
                )
                or (
                    operation == "C_CopyObject"
                    and shape == "sequence"
                    and isinstance(prerequisite, str)
                    and prerequisite in _COPY_WORKFLOW_ENTRIES
                )
            )
        if reason != "vector_unavailable":
            return False
    elif (
        not isinstance(name, str)
        or not _MECHANISM.fullmatch(name)
        or type(mid) is not int
        or mechanism_id(name) != mid
    ):
        return False
    if name is not None and operation == "C_GetMechanismInfo" and shape == "single":
        if reason in {"slot_selection_unproven", "mechanism_inventory_unproven"}:
            return value["prerequisite"] is None
        if reason == REASON_ENTRY_POINT:
            return bool(value["prerequisite"] in (operation, "C_GetMechanismList"))
    item = value["prerequisite"]
    if reason == "parameter_abi_unconfirmed":
        return shape == "sequence" and (
            (
                operation == "C_GenerateKey"
                and name == "CKM_PKCS5_PBKD2"
                and item == "CK_PKCS5_PBKD2_PARAMS2"
            )
            or (
                operation in {"C_WrapKeyAuthenticated", "C_UnwrapKeyAuthenticated"}
                and (name, item)
                in (
                    ("CKM_AES_GCM", "CK_GCM_MESSAGE_PARAMS"),
                    ("CKM_AES_CCM", "CK_CCM_MESSAGE_PARAMS"),
                )
            )
            or (
                operation in {"C_WrapKey", "C_UnwrapKey"}
                and (name, item)
                in (
                    ("CKM_AES_GCM", "CK_GCM_WRAP_PARAMS"),
                    ("CKM_AES_CCM", "CK_CCM_WRAP_PARAMS"),
                )
            )
        )
    if reason in ("vector_unavailable", "host_oracle_unavailable"):
        return item is None
    if not isinstance(item, str):
        return False
    if reason == REASON_ENTRY_POINT:
        return item in FUNCTION_SIGNATURES
    if reason in ("token_flag_not_advertised", "token_flag_unproven"):
        return False
    if reason == "mechanism_flag_not_advertised":
        return operation in OPERATIONS and item in mechanism_prerequisite_flags(operation, shape)
    if not _MECHANISM.fullmatch(item) or mechanism_id(item) is None:
        return False
    return bool((mechanism_id(item) == mid) == (reason == REASON_NOT_ADVERTISED))


def valid_error(value: object) -> bool:
    """A literal unclassified error has no behavior verdict or comparison."""
    required = {"operation", "stage", "mechanism_id", "ckr"}
    if not isinstance(value, dict) or not required <= value.keys() <= required | {"context"}:
        return False
    operation, stage, mid, rv = (value[k] for k in ("operation", "stage", "mechanism_id", "ckr"))
    return (
        isinstance(operation, str)
        and operation in FUNCTION_SIGNATURES
        and (stage is None or (isinstance(stage, str) and stage in FUNCTION_SIGNATURES))
        and (mid is None or (type(mid) is int and 0 <= mid < 2**64))
        and (stage != "C_CreateObject" or (operation == stage and mid is None))
        and type(rv) is int
        and 0 < rv < 2**64
        and ("context" not in value or valid_error_progress(value["context"], operation, stage, rv))
    )
