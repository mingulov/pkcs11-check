"""Allowlisted public metadata receipts. No provider is loaded on the reader path."""

from __future__ import annotations

import sys
from collections.abc import Callable
from ctypes import Structure, sizeof
from dataclasses import dataclass
from typing import Any, Literal

from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.struct_evidence import observe_structure

FIELD_PROPERTY = "pkcs11_profile_fields_v1"
type Value = int | bool | list[int] | str


@dataclass(frozen=True)
class Field:
    member: str
    kind: Literal["uint", "version", "clock", "boolean", "omitted"] = "uint"
    transient: bool = False
    sentinel: Literal["unavailable", "session_max"] | None = None
    unit: str | None = None


FIELDS: dict[str, dict[str, Field]] = {
    "C_GetInfo": {
        "cryptoki_version": Field("cryptokiVersion", "version"),
        "manufacturer": Field("manufacturerID", "omitted"),
        "library_flags": Field("flags"),
        "library_description": Field("libraryDescription", "omitted"),
        "library_version": Field("libraryVersion", "version"),
    },
    "C_GetSlotInfo": {
        "slot_description": Field("slotDescription", "omitted"),
        "manufacturer": Field("manufacturerID", "omitted"),
        "slot_flags": Field("flags", transient=True),
        "hardware_version": Field("hardwareVersion", "version"),
        "firmware_version": Field("firmwareVersion", "version"),
    },
    "C_GetTokenInfo": {
        "token_label": Field("label", "omitted"),
        "manufacturer": Field("manufacturerID", "omitted"),
        "model": Field("model", "omitted"),
        "serial_number": Field("serialNumber", "omitted"),
        "token_flags": Field("flags", transient=True),
        "max_session_count": Field("ulMaxSessionCount", sentinel="session_max"),
        "session_count": Field("ulSessionCount", transient=True, sentinel="unavailable"),
        "max_rw_session_count": Field("ulMaxRwSessionCount", sentinel="session_max"),
        "rw_session_count": Field("ulRwSessionCount", transient=True, sentinel="unavailable"),
        "max_pin_length": Field("ulMaxPinLen", unit="bytes"),
        "min_pin_length": Field("ulMinPinLen", unit="bytes"),
        "total_public_memory": Field("ulTotalPublicMemory", sentinel="unavailable", unit="bytes"),
        "free_public_memory": Field(
            "ulFreePublicMemory", transient=True, sentinel="unavailable", unit="bytes"
        ),
        "total_private_memory": Field("ulTotalPrivateMemory", sentinel="unavailable", unit="bytes"),
        "free_private_memory": Field(
            "ulFreePrivateMemory", transient=True, sentinel="unavailable", unit="bytes"
        ),
        "hardware_version": Field("hardwareVersion", "version"),
        "firmware_version": Field("firmwareVersion", "version"),
        "clock_format": Field("utcTime", "clock", transient=True),
    },
    "C_GetSessionInfo": {
        "slot_consistent": Field("slotID", "boolean"),
        "session_state": Field("state", transient=True),
        "session_flags": Field("flags"),
        "device_error": Field("ulDeviceError", transient=True),
    },
    "C_GetMechanismInfo": {
        "min_key_size": Field("ulMinKeySize"),
        "max_key_size": Field("ulMaxKeySize"),
        "flags": Field("flags"),
    },
}
_FLAG_NAMES = {
    # CK_INFO.flags is reserved. Preserve every set bit as unknown.
    "library_flags": (),
    "slot_flags": ("CKF_TOKEN_PRESENT", "CKF_REMOVABLE_DEVICE", "CKF_HW_SLOT"),
    "session_flags": ("CKF_RW_SESSION", "CKF_SERIAL_SESSION", "CKF_ASYNC_SESSION"),
    "token_flags": (
        "CKF_RNG",
        "CKF_WRITE_PROTECTED",
        "CKF_LOGIN_REQUIRED",
        "CKF_USER_PIN_INITIALIZED",
        "CKF_RESTORE_KEY_NOT_NEEDED",
        "CKF_CLOCK_ON_TOKEN",
        "CKF_PROTECTED_AUTHENTICATION_PATH",
        "CKF_DUAL_CRYPTO_OPERATIONS",
        "CKF_TOKEN_INITIALIZED",
        "CKF_SECONDARY_AUTHENTICATION",
        "CKF_USER_PIN_COUNT_LOW",
        "CKF_USER_PIN_FINAL_TRY",
        "CKF_USER_PIN_LOCKED",
        "CKF_USER_PIN_TO_BE_CHANGED",
        "CKF_SO_PIN_COUNT_LOW",
        "CKF_SO_PIN_FINAL_TRY",
        "CKF_SO_PIN_LOCKED",
        "CKF_SO_PIN_TO_BE_CHANGED",
        "CKF_ERROR_STATE",
        "CKF_SEED_RANDOM_REQUIRED",
        "CKF_ASYNC_SESSION_SUPPORTED",
    ),
}


def _flags(field: str, values: list[int]) -> list[dict[str, Any]]:
    names = {name: int(getattr(ck, name)) for name in _FLAG_NAMES[field]}
    mask = sum(names.values())
    return [
        {
            "known_flags": [name for name, bit in names.items() if value & bit],
            "unknown_flags": value & ~mask,
        }
        for value in values
    ]


DIGEST_METADATA_MECHANISMS = (
    ck.CKM_SHA224,
    ck.CKM_SHA256,
    ck.CKM_SHA384,
    ck.CKM_SHA512,
    ck.CKM_SHA3_224,
    ck.CKM_SHA3_256,
    ck.CKM_SHA3_384,
    ck.CKM_SHA3_512,
)


_NODES = {
    "C_GetInfo": "probe_public_platform.py::test_library_version",
    "C_GetSlotInfo": "probe_public_platform.py::test_slot_metadata",
    "C_GetTokenInfo": "probe_public_platform.py::test_token_metadata",
    "C_GetSessionInfo": "probe_public_session.py::test_public_session_info",
    "C_GetMechanismInfo": "probe_mechanism_metadata.py::test_advertised_digest_metadata",
}


def field_node(node: str, operation: str) -> bool:
    """Bind the allowlisted operation to its dedicated producer, not an arbitrary report row."""
    from pkcs11_check.core.nodeids import testcases_tail

    case = testcases_tail(node).removeprefix("testcases/").split("[", 1)[0]
    return case == f"characterization/{_NODES.get(operation)}"


def _uint(value: object, max_value: int) -> bool:
    return type(value) is int and 0 <= value <= max_value


def _valid_value(value: object, spec: Field, maximum: int) -> bool:
    if spec.kind == "version":
        return isinstance(value, list) and len(value) == 2 and all(_uint(v, 255) for v in value)
    if spec.kind == "clock":
        return value in ("clock_not_advertised", "valid_format", "invalid_format")
    if spec.kind == "boolean":
        return type(value) is bool
    return spec.kind == "uint" and _uint(value, maximum)


def valid_fields(value: object) -> bool:
    """Validate a bounded reading sequence and its exact structure and ABI."""
    if not isinstance(value, dict) or set(value) != {"operation", "word_bits", "samples"}:
        return False
    op, width, samples = value["operation"], value["word_bits"], value["samples"]
    if (
        not isinstance(op, str)
        or op not in FIELDS
        or type(width) is not int
        or width not in (32, 64)
        or not isinstance(samples, list)
        or not 1 <= len(samples) <= 2
    ):
        return False
    if len(samples) == 2 and (not isinstance(samples[0], dict) or samples[0].get("ckr") != 0):
        return False
    max_value = (1 << width) - 1
    fields = FIELDS[op]
    for sample in samples:
        if not isinstance(sample, dict) or set(sample) != {"ckr", "fields"}:
            return False
        rv, members = sample["ckr"], sample["fields"]
        if not _uint(rv, max_value) or not isinstance(members, dict) or (rv and members):
            return False
        if not all(
            name in fields and _valid_value(v, fields[name], max_value)
            for name, v in members.items()
        ):
            return False
        if "clock_format" in members:
            flags = members.get("token_flags")
            if type(flags) is not int or (
                members["clock_format"] == "clock_not_advertised"
            ) == bool(flags & ck.CKF_CLOCK_ON_TOKEN):
                return False
    return True


def stable_fields(receipt: dict[str, Any]) -> dict[str, Value]:
    """Only agreed whole-field observations are eligible for the legacy projection."""
    first, *later = receipt["samples"]
    return {
        name: value
        for name, value in first["fields"].items()
        if later and name in later[0]["fields"] and later[0]["fields"][name] == value
    }


def describe_fields(receipt: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Explain field availability without interpreting provider variation as absence."""
    descriptions: dict[str, dict[str, Any]] = {}
    samples = receipt["samples"]
    for name, spec in FIELDS[receipt["operation"]].items():
        values = [sample["fields"][name] for sample in samples if name in sample["fields"]]
        if spec.kind == "omitted":
            status = "omitted_by_policy"
        elif not values:
            status = "unproven" if any(not sample["ckr"] for sample in samples) else "unavailable"
        elif len(values) == 1:
            status = "single_sample"
        elif values[0] == values[1]:
            status = "confirmed"
        else:
            status = "variable" if spec.transient else "contradicted"
        meanings = []
        for value in values:
            if spec.sentinel and value == (1 << receipt["word_bits"]) - 1:
                meanings.append("unavailable_information")
            elif spec.sentinel == "session_max" and value == 0:
                meanings.append("effectively_infinite")
            else:
                meanings.append("value")
        descriptions[name] = {
            "status": status,
            "values": values,
            "meanings": meanings,
            "unit": spec.unit,
        }
        if name in _FLAG_NAMES and values:
            descriptions[name]["decoded_flags"] = _flags(name, values)
    return descriptions


def _clock_format(raw: bytes) -> str:
    # Field is exactly 16 ASCII digits, the final two reserved zero.
    return "valid_format" if raw.isdigit() and raw[-2:] == b"00" else "invalid_format"


def read_fields(
    operation: str,
    struct: type[Structure],
    invoke: Callable[[Any], int],
) -> dict[str, Any]:
    """Collect at most two read-only samples; omit identifying fields before decoding."""
    specs = {
        spec.member: (name, spec)
        for name, spec in FIELDS[operation].items()
        if spec.kind != "omitted"
    }
    raw = observe_structure(struct, invoke, specs)
    samples = []
    for rv, sample in zip(raw.ckrs, raw.samples, strict=True):
        fields = {specs[name][0]: _decode(value, specs[name][1]) for name, value in sample.items()}
        if operation == "C_GetTokenInfo":
            flags = fields.get("token_flags")
            if not isinstance(flags, int):
                fields.pop("clock_format", None)
            elif not flags & ck.CKF_CLOCK_ON_TOKEN:
                fields["clock_format"] = "clock_not_advertised"
        samples.append({"ckr": rv, "fields": fields})
    return {"operation": operation, "word_bits": sizeof(ck.CK_ULONG) * 8, "samples": samples}


def _decode(raw: bytes, spec: Field) -> Value:
    if spec.kind == "version":
        return list(raw)
    if spec.kind == "clock":
        return _clock_format(raw)
    return int.from_bytes(raw, sys.byteorder)
