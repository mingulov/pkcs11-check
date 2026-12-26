"""What a module reports about validations: indicators of a call, and validation objects.

A record is attached beside the ordinary observation of the same case. It never changes the
result of the operation. An indicator says that the module considers a service consistent with a
validation. It is no certificate, and a mask alone does not say which validation is meant.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping
from typing import Any

from pkcs11_check.raw.metadata_std import FUNCTION_SIGNATURES, MECHANISM_NAMES
from pkcs11_check.raw.types_std import (
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_OK,
    CKV_AUTHORITY_TYPE_COMMON_CRITERIA,
    CKV_AUTHORITY_TYPE_NIST_CMVP,
    CKV_AUTHORITY_TYPE_UNSPECIFIED,
    CKV_TYPE_FIRMWARE,
    CKV_TYPE_HARDWARE,
    CKV_TYPE_HYBRID,
    CKV_TYPE_SOFTWARE,
    CKV_TYPE_UNSPECIFIED,
)

VALIDATION_PROPERTY = "pkcs11_validation_v1"

# source -> what it describes. The two paths have different semantics and stay separate.
SOURCES = {
    "session_flags": "last operation, C_GetSessionValidationFlags",
    "object_flags": "object, CKA_OBJECT_VALIDATION_FLAGS",
    "nss_session_status": "last operation, NSS FIPS interface",
    "nss_object_status": "object, NSS FIPS interface",
}
_MASKS = frozenset({"session_flags", "object_flags"})
_NSS_STATUS = {0: "not-indicated", 1: "indicated"}
_INDICATOR_FIELDS = {"source", "ckr", "written", "value"}
_RECORD_FIELDS = {
    "step",
    "operation",
    "mechanism_id",
    "operation_ckr",
    "indicators",
    "validations",
}
NUMBER_FIELDS = ("flag", "type", "authority_type", "level")
TEXT_FIELDS = (
    "module_id",
    "country",
    "certificate_identifier",
    "certificate_uri",
    "vendor_uri",
    "profile",
)
MAX_OBJECTS = 64
MAX_TEXT = 512
_TYPES = {
    int(CKV_TYPE_UNSPECIFIED): "unspecified",
    int(CKV_TYPE_SOFTWARE): "software",
    int(CKV_TYPE_HARDWARE): "hardware",
    int(CKV_TYPE_FIRMWARE): "firmware",
    int(CKV_TYPE_HYBRID): "hybrid",
}
_AUTHORITIES = {
    int(CKV_AUTHORITY_TYPE_UNSPECIFIED): "unspecified",
    int(CKV_AUTHORITY_TYPE_NIST_CMVP): "NIST CMVP",
    int(CKV_AUTHORITY_TYPE_COMMON_CRITERIA): "Common Criteria",
}


def _word(value: object) -> bool:
    return type(value) is int and 0 <= value < 2**64


def _valid_indicator(value: object) -> bool:
    if not isinstance(value, dict) or set(value) != _INDICATOR_FIELDS:
        return False
    source, ckr, written, number = (value[k] for k in ("source", "ckr", "written", "value"))
    if not isinstance(source, str) or source not in SOURCES:
        return False
    if ckr is None or ckr != 0:
        return (ckr is None or _word(ckr)) and written is None and number is None
    return _word(ckr) and type(written) is bool and (_word(number) if written else number is None)


def _valid_object(value: object) -> bool:
    if not isinstance(value, dict) or set(value) != {*NUMBER_FIELDS, *TEXT_FIELDS, "version"}:
        return False
    version = value["version"]
    return bool(
        all(value[k] is None or _word(value[k]) for k in NUMBER_FIELDS)
        and all(
            value[k] is None or (isinstance(value[k], str) and len(value[k]) <= MAX_TEXT)
            for k in TEXT_FIELDS
        )
        and (
            version is None
            or (
                isinstance(version, list)
                and len(version) == 2
                and all(type(part) is int and 0 <= part < 256 for part in version)
            )
        )
    )


def _valid_validations(value: object) -> bool:
    if value is None:
        return True
    if not isinstance(value, dict) or set(value) != {"ckr", "objects"}:
        return False
    ckr, objects = value["ckr"], value["objects"]
    if not isinstance(objects, list) or not _word(ckr) or (ckr != 0 and objects):
        return False
    return len(objects) <= MAX_OBJECTS and all(map(_valid_object, objects))


def valid_validation(value: object) -> bool:
    """Closed vocabulary; the texts of a validation object are the only free values."""
    if not isinstance(value, dict) or set(value) != _RECORD_FIELDS:
        return False
    operation, mechanism, ckr = (value[k] for k in ("operation", "mechanism_id", "operation_ckr"))
    indicators = value["indicators"]
    if (
        type(value["step"]) is not int
        or not 1 <= value["step"] <= 64
        or not isinstance(indicators, list)
        or not all(map(_valid_indicator, indicators))
        or len({item["source"] for item in indicators}) != len(indicators)
        or not _valid_validations(value["validations"])
    ):
        return False
    if operation is None:
        return (
            mechanism is None
            and ckr is None
            and not indicators
            and value["validations"] is not None
        )
    return (
        isinstance(operation, str)
        and operation in FUNCTION_SIGNATURES
        and (mechanism is None or _word(mechanism))
        and _word(ckr)
        # The indicator of an earlier call must never stand beside a failed one.
        and (ckr == 0 or not indicators)
    )


def _state(indicator: Mapping[str, Any]) -> str:
    """Tell a missing path, a failed query and an unwritten answer apart."""
    ckr = indicator["ckr"]
    if ckr is None or ckr == CKR_FUNCTION_NOT_SUPPORTED:
        return "unsupported"
    if indicator["source"] == "object_flags" and ckr == CKR_ATTRIBUTE_TYPE_INVALID:
        return "unsupported"
    if ckr != CKR_OK:
        return "query-error"
    if not indicator["written"]:
        return "unknown"
    if indicator["source"] in _MASKS:
        return "reported"
    return _NSS_STATUS.get(indicator["value"], "unknown")


def _decode_mask(mask: int, validations: Mapping[str, Any] | None) -> dict[str, Any]:
    """Give each validation its own status; keep bits that no validation or several name."""
    complete = validations is not None and validations["ckr"] == CKR_OK
    objects = validations["objects"] if validations is not None else []
    flags = [item["flag"] for item in objects]
    named = 0
    users: Counter[int] = Counter()
    for flag in flags:
        named |= flag or 0
        users.update(1 << bit for bit in range(64) if (flag or 0) >> bit & 1)
    shared = sum(bit for bit, uses in users.items() if uses > 1)
    status = []
    for flag in flags:
        if not flag:  # Not told, or no bit at all: nothing in a mask can mean this validation.
            status.append("unknown")
        elif mask & flag == flag:
            status.append("ambiguous" if flag & shared else "indicated")
        else:
            status.append("ambiguous" if mask & flag else "not-indicated")
    return {
        "validations": status,
        "unmapped_bits": mask & ~named,
        # A full list can be a cut one.
        "mapping_complete": complete and all(flags) and len(flags) < MAX_OBJECTS,
    }


def describe_validation(record: Mapping[str, Any]) -> dict[str, Any]:
    """Add the decoded view to a valid record; the raw values stay."""
    rows = []
    for indicator in record["indicators"]:
        row = {**indicator, "state": _state(indicator)}
        if row["state"] == "reported":
            row.update(_decode_mask(indicator["value"], record["validations"]))
        rows.append(row)
    values = {row["source"]: row for row in rows}
    comparison = {}
    for subject, mask, status in (
        ("last_operation", "session_flags", "nss_session_status"),
        ("object", "object_flags", "nss_object_status"),
    ):
        first, second = values.get(mask), values.get(status)
        if (
            first is not None
            and second is not None
            and first["state"] == "reported"
            and second["state"] in _NSS_STATUS.values()
        ):
            same = bool(first["value"]) == (second["state"] == "indicated")
            comparison[subject] = "same" if same else "different"
    return {**record, "indicators": rows, "path_comparison": comparison}


def object_text(item: Mapping[str, Any]) -> dict[str, Any]:
    """Name the standard numbers of a validation object; keep other numbers as they are."""
    kind, authority = item["type"], item["authority_type"]
    return {
        "type": _TYPES.get(kind, kind),
        "authority": _AUTHORITIES.get(authority, authority),
    }


def mechanism_text(number: int | None) -> str:
    return "" if number is None else MECHANISM_NAMES.get(number, hex(number))
