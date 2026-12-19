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
    name = value["mechanism"]
    present = name in advertised or name.removeprefix("CKM_") in advertised
    return present if value["advertisement"] == "not_advertised" else not present
