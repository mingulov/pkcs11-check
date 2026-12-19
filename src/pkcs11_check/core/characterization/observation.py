"""Public, versioned observation property used by dedicated native measurements.

The producer emits only fixed public test context and exact return codes. A property
reports what the producer recorded; it does not authenticate a run or independently
replay an oracle comparison.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from pkcs11_check.raw import types_std

OBSERVATION_PROPERTY = "pkcs11_characterization_v2"

_OPERATION = re.compile(r"C_[A-Za-z][A-Za-z0-9_]{0,79}")
_MECHANISM = re.compile(r"CKM_[A-Z0-9_]{1,79}|0x[0-9a-f]{1,16}")
_SYMBOL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,95}")
_BEHAVIORS = {"returned", "refused", "rejected"}
_COMPARISONS = {"match", "mismatch", "not_applicable"}

# The allowed keys describe measurement shapes, never returned bytes, PINs, key
# material, handles, native pointers, paths, provider names or arbitrary prose.
_INTEGER_FIELDS = {
    "message_length",
    "context_length",
    "signature_length",
    "salt_length",
    "requested_bytes",
    "output_length",
    "key_bits",
    "target_key_bits",
    "iv_length",
    "tag_bits",
    "aad_length",
    "session_state",
}
_KEY_READBACK_UINT64_FIELDS = {"observed_key_bits", "observed_key_type"}
_KEY_READBACK_BOOL_FIELDS = {"observed_token", "observed_sensitive", "observed_extractable"}
_BOOLEAN_FIELDS = {
    *_KEY_READBACK_BOOL_FIELDS,
    "advertised",
    "requested_serial",
    "requested_rw",
    "observed_serial",
    "observed_rw",
    "slot_consistent",
    "user_authenticated",
}
_SYMBOL_FIELDS = {
    "profile",
    "fixture",
    "call_shape",
    "output_buffer",
    "hash",
    "mgf",
    "key_type",
    "mode",
    "returned_stage",
    "digest_name",
    "mgf_hash",
    "input_form",
    "curve",
    "point_encoding",
    "parameter_set",
    "key_usage",
    "key_encoding",
    "effect",
}
_LENGTH_LIST_FIELDS = {"chunk_lengths", "tag_lengths", "cts_lengths"}
_CTS_MASK_FIELDS = {"cts_aligned_mask", "cts_unaligned_mask"}
_CTS_VARIANTS = {"CS1", "CS2", "CS3", "unknown"}
_UINT64_FIELDS = {
    *_KEY_READBACK_UINT64_FIELDS,
    "mechanism_id",
    "mechanism_count",
    "flags",
    "min_key_size",
    "max_key_size",
    "cryptoki_major",
    "cryptoki_minor",
    "library_major",
    "library_minor",
    "hardware_major",
    "hardware_minor",
    "firmware_major",
    "firmware_minor",
    "slot_flags",
    "token_flags",
    "max_session_count",
    "session_count",
    "max_rw_session_count",
    "rw_session_count",
    "device_error",
    "mac_match_mask",
}
OBSERVED_CONTEXT_FIELDS = frozenset(
    {
        "advertised",
        "returned_stage",
        "observed_serial",
        "observed_rw",
        "slot_consistent",
        "session_state",
        "cts_variant",
        "completed_steps",
        *_CTS_MASK_FIELDS,
        *_KEY_READBACK_BOOL_FIELDS,
        *_UINT64_FIELDS,
    }
)


def _token(value: object, pattern: re.Pattern[str]) -> bool:
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _integer(value: object, maximum: int) -> bool:
    return type(value) is int and 0 <= value <= maximum


def _public_metadata(value: object) -> bool:
    if not isinstance(value, dict) or len(value) > 24:
        return False
    for key, item in value.items():
        if key == "mechanism_parameters" and item in ("null", "explicit"):
            continue
        if key in _CTS_MASK_FIELDS and _integer(item, 7):
            continue
        if key == "cts_variant" and isinstance(item, str) and item in _CTS_VARIANTS:
            continue
        if key == "completed_steps" and _integer(item, 64):
            continue
        if key in _UINT64_FIELDS and _integer(item, 2**64 - 1):
            continue
        if key in _INTEGER_FIELDS and _integer(item, 2**53 - 1):
            continue
        if key in _BOOLEAN_FIELDS and type(item) is bool:
            continue
        if key in _SYMBOL_FIELDS and _token(item, _SYMBOL):
            continue
        if (
            key in _LENGTH_LIST_FIELDS
            and isinstance(item, list)
            and len(item) <= 64
            and all(_integer(v, 2**53 - 1) for v in item)
        ):
            continue
        return False
    return True


def valid_observation(value: object) -> bool:
    """Check only the v2 syntax/consistency, without interpreting a PKCS#11 CKR."""
    if not isinstance(value, dict) or set(value) != {
        "operation",
        "mechanism",
        "parameters",
        "ckr",
        "behavior",
        "oracle",
        "context",
    }:
        return False
    if not _token(value["operation"], _OPERATION):
        return False
    mechanism, behavior, ckr, oracle = (
        value["mechanism"],
        value["behavior"],
        value["ckr"],
        value["oracle"],
    )
    if mechanism is not None and not _token(mechanism, _MECHANISM):
        return False
    if not isinstance(behavior, str) or behavior not in _BEHAVIORS or not _integer(ckr, 2**64 - 1):
        return False
    if not _public_metadata(value["parameters"]) or not _public_metadata(value["context"]):
        return False
    observed_only = _KEY_READBACK_UINT64_FIELDS | _KEY_READBACK_BOOL_FIELDS | {"mechanism_id"}
    if observed_only.intersection(value["parameters"]):
        return False
    if "mechanism_id" in value["context"]:
        if mechanism is None:
            return False
        expected = (
            int(mechanism, 16)
            if mechanism.startswith("0x")
            else getattr(types_std, mechanism, None)
        )
        if expected != value["context"]["mechanism_id"]:
            return False
    if behavior != "returned" and ckr == 0:
        return False
    if oracle is None:
        return True
    if not isinstance(oracle, dict) or set(oracle) != {"id", "comparison"}:
        return False
    comparison = oracle["comparison"]
    return (
        _token(oracle["id"], _SYMBOL)
        and isinstance(comparison, str)
        and comparison in _COMPARISONS
        and (ckr == 0 or comparison == "not_applicable")
    )


def observed_label(value: Mapping[str, Any]) -> str:
    """Short factual label for an already validated receipt, never conformance."""
    oracle = value["oracle"]
    if oracle is not None and oracle["comparison"] != "not_applicable":
        return str(oracle["comparison"])
    return str(value["behavior"])
