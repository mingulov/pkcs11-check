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
_DATA_STAGES = {"C_SignMessage", "C_SignMessageNext", "C_VerifyMessage", "C_VerifyMessageNext"}
_FINAL_BY_MESSAGE = {
    "C_SignMessage": "C_MessageSignFinal",
    "C_VerifyMessage": "C_MessageVerifyFinal",
}
_SIGNATURE_OPERATIONS = {
    *_FINAL_BY_MESSAGE,
    "C_Sign",
    "C_Verify",
    "C_VerifySignature",
    "C_VerifySignatureFinal",
}
_CANCEL_STATES = {"succeeded", "failed", "unavailable", "interrupted"}
_DATA_FIELDS = {"data_stage", "data_ckr", "data_comparison"}
_FINAL_FIELDS = {"final_stage", "final_ckr"}
_AEAD_FINAL_BY_MESSAGE = {
    "C_EncryptMessage": "C_MessageEncryptFinal",
    "C_DecryptMessage": "C_MessageDecryptFinal",
}
_AEAD_DATA_STAGES = {*_AEAD_FINAL_BY_MESSAGE, *(op + "Next" for op in _AEAD_FINAL_BY_MESSAGE)}
_AEAD_DATA_FIELDS = {"aead_data_stage", "aead_data_ckr", "aead_data_comparison", "aead_data_length"}
_AEAD_FINAL_FIELDS = {"aead_final_ckr", "aead_final_stage"}
_AEAD_RECEIPT_FIELDS = _AEAD_DATA_FIELDS | _AEAD_FINAL_FIELDS
_SIGNATURE_FIELDS = _DATA_FIELDS | _FINAL_FIELDS | {"cleanup_cancel_status"}
_PROGRESS_FIELDS = _SIGNATURE_FIELDS | {
    "call_shape",
    "completed_steps",
    "init_ckr",
    "returned_length",
    "cleanup_stage",
    "cleanup_cancel_ckr",
    "cleanup_deferred_to_session_close",
}
_CIPHER_PROGRESS_FIELDS = {
    "call_shape",
    "completed_steps",
    "init_ckr",
    "reported_length",
    "returned_length",
    "effect",
    "cleanup_stage",
    "cleanup_cancel_ckr",
    "cleanup_deferred_to_session_close",
}
_AEAD_PROGRESS_FIELDS = (
    _CIPHER_PROGRESS_FIELDS
    | _AEAD_RECEIPT_FIELDS
    | {
        "aead_next_index",
        "aead_required_length",
        "iv_pointer_same",
        "iv_changed_at_init",
        "iv_changed_after_data",
        "iv_changed_on_data",
        "iv_length_after_data",
        "iv_bits_after_data",
        "iv_check",
    }
)
_DUAL_CIPHER_BY_OPERATION = {
    "C_DigestEncryptUpdate": "Encrypt",
    "C_DecryptDigestUpdate": "Decrypt",
    "C_SignEncryptUpdate": "Encrypt",
    "C_DecryptVerifyUpdate": "Decrypt",
}
_DUAL_COMPANION_STAGES = {
    f"C_{action}{stage}"
    for action in ("Digest", "Sign", "Verify")
    for stage in ("Init", "Update", "Final")
}
_DUAL_PROGRESS_FIELDS = {
    "call_shape",
    "init_ckr",
    "dual_update_ckr",
    "dual_peer_init_ckr",
    "dual_cipher_length",
    "dual_tail_length",
    "dual_required_length",
    "effect",
    "reported_length",
    "returned_length",
    "cleanup_stage",
    "cleanup_cancel_ckr",
    "cleanup_deferred_to_session_close",
}
_MESSAGE_LENGTH_FACTS = {
    "aead_next_index",
    "dual_update_ckr",
    "dual_peer_init_ckr",
    "dual_cipher_length",
    "dual_tail_length",
    "dual_required_length",
}
CHECK_METHODS = frozenset(
    {"known_answer", "independent_implementation", "same_provider_round_trip", "public_invariant"}
)

# The allowed keys describe measurement shapes, never returned bytes, PINs, key
# material, handles, native pointers, paths, provider names or arbitrary prose.
_INTEGER_FIELDS = {
    "unlabelled_ckr",
    "message_length",
    "context_length",
    "signature_length",
    "salt_length",
    "requested_bytes",
    "output_length",
    "key_bits",
    "target_key_bits",
    "iv_length",
    "iv_capacity",
    "iv_bits",
    "input_length",
    "output_capacity",
    "tag_bits",
    "aad_length",
    "label_length",
    "session_state",
    "expected_session_state",
}
_KEY_READBACK_UINT64_FIELDS = {"observed_key_bits", "observed_key_type"}
_KEY_READBACK_BOOL_FIELDS = {"observed_token", "observed_sensitive", "observed_extractable"}
_BUFFER_BOOL_FIELDS = {
    "cleanup_deferred_to_session_close",
    "iv_changed_at_init",
    "iv_changed_at_query",
    "iv_changed_on_data",
    "iv_changed_after_data",
    "iv_pointer_same",
    "output_pointer_present",
}
_BUFFER_UINT_FIELDS = {
    "cleanup_cancel_ckr",
    "cleanup_capacity",
    "cleanup_ckr",
    "cleanup_length",
    "init_ckr",
    "query_ckr",
    "query_length",
    "returned_length",
    "reported_length",
    "aead_required_length",
    "iv_length_at_init",
    "iv_bits_at_init",
    "iv_length_at_query",
    "iv_bits_at_query",
    "iv_length_after_data",
    "iv_bits_after_data",
}
_BOOLEAN_FIELDS = {
    *_BUFFER_BOOL_FIELDS,
    "iv_pointer_present",
    "aad_pointer_present",
    "label_pointer_present",
    *_KEY_READBACK_BOOL_FIELDS,
    "advertised",
    "requested_serial",
    "requested_rw",
    "observed_serial",
    "observed_rw",
    "slot_consistent",
    "session_handle_confirmed",
    "user_authenticated",
}
_SYMBOL_FIELDS = {
    "iv_form",
    "tag_layout",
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
WRAP_STRUCTURES = ("CK_GCM_WRAP_PARAMS", "CK_CCM_WRAP_PARAMS")
OLDER_WRAP_STRUCTURES = ("CK_GCM_PARAMS", "CK_CCM_PARAMS")
_CTS_VARIANTS = {"CS1", "CS2", "CS3", "unknown"}
_UINT64_FIELDS = {
    *_BUFFER_UINT_FIELDS,
    *_KEY_READBACK_UINT64_FIELDS,
    "data_ckr",
    "final_ckr",
    "aead_data_ckr",
    "aead_data_length",
    "aead_final_ckr",
    *_MESSAGE_LENGTH_FACTS,
    "other_parameters_ckr",
    "mechanism_id",
    "effect_mechanism_id",  # Of the call in returned_stage, if it is not the one of the record.
    "mechanism_count",
    "metadata_confirmation_ckr",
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
    "library_flags",
    "max_pin_length",
    "min_pin_length",
    "total_public_memory",
    "free_public_memory",
    "total_private_memory",
    "free_private_memory",
    "session_flags",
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
        "cleanup_stage",
        *_SIGNATURE_FIELDS,
        *_AEAD_RECEIPT_FIELDS,
        # A requested effect belongs in parameters; the context value records
        # what actually blocked or qualified the planned consuming operation.
        "effect",
        "observed_serial",
        "observed_rw",
        "unlabelled_ckr",
        "slot_consistent",
        "session_handle_confirmed",
        "session_state",  # Preserve the legacy 53-bit enum bound alongside uint64 flag bitmasks.
        "expected_session_state",
        "cts_variant",
        "wrap_padding",
        "wrap_parameters",
        "completed_steps",
        *_CTS_MASK_FIELDS,
        *_BUFFER_BOOL_FIELDS,
        "iv_check",
        *_KEY_READBACK_BOOL_FIELDS,
        *_UINT64_FIELDS,
    }
)


def _token(value: object, pattern: re.Pattern[str]) -> bool:
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _integer(value: object, maximum: int) -> bool:
    return type(value) is int and 0 <= value <= maximum


def _public_metadata(value: object, *, limit: int) -> bool:
    if not isinstance(value, dict) or len(value) > limit:
        return False
    for key, item in value.items():
        if key == "check_method" and isinstance(item, str) and item in CHECK_METHODS:
            continue
        if key == "mechanism_parameters" and item in ("null", "explicit"):
            continue
        if key in _CTS_MASK_FIELDS and _integer(item, 7):
            continue
        if key == "iv_check" and item in ("unresolved", "changed_buffer", "unchanged_buffer"):
            continue
        if key == "cts_variant" and isinstance(item, str) and item in _CTS_VARIANTS:
            continue
        if key == "wrap_padding" and item in ("pkcs7", "pkcs7-16", "rfc5649"):
            continue
        if key == "wrap_parameters" and item in (*WRAP_STRUCTURES, *OLDER_WRAP_STRUCTURES):
            continue
        if key == "cleanup_stage" and _token(item, _OPERATION):
            continue
        if key == "data_stage" and isinstance(item, str) and item in _DATA_STAGES:
            continue
        if key == "final_stage" and item in _FINAL_BY_MESSAGE.values():
            continue
        if key == "data_comparison" and isinstance(item, str) and item in _COMPARISONS:
            continue
        if key == "aead_data_stage" and isinstance(item, str) and item in _AEAD_DATA_STAGES:
            continue
        if key == "aead_final_stage" and item in _AEAD_FINAL_BY_MESSAGE.values():
            continue
        if key == "aead_data_comparison" and isinstance(item, str) and item in _COMPARISONS:
            continue
        if key == "cleanup_cancel_status" and isinstance(item, str) and item in _CANCEL_STATES:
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
    if "reported_length" in value and "returned_length" in value:
        return bool(value["returned_length"] <= value["reported_length"])
    return True


def _consistent_signature_progress(
    context: dict[str, Any], operation: str, stage: str | None, primary_ckr: int
) -> bool:
    if _DATA_FIELDS.intersection(context):
        shape = context.get("call_shape")
        if (
            not _DATA_FIELDS <= context.keys()
            or operation not in _FINAL_BY_MESSAGE
            or shape not in ("message", "message_multipart")
            or context["data_stage"]
            != (operation + "Next" if shape == "message_multipart" else operation)
        ):
            return False
        rv = context["data_ckr"]
        if rv != 0 and not (
            context["data_stage"].startswith("C_Verify")
            and rv in (types_std.CKR_SIGNATURE_INVALID, types_std.CKR_SIGNATURE_LEN_RANGE)
            and context["data_comparison"] == "not_applicable"
        ):
            return False
    if _FINAL_FIELDS.intersection(context):
        if not (_DATA_FIELDS | _FINAL_FIELDS) <= context.keys():
            return False
        if context["final_stage"] != _FINAL_BY_MESSAGE.get(operation):
            return False
        final_ckr = context["final_ckr"]
        if final_ckr != 0 or context["data_ckr"] == 0:
            if stage != context["final_stage"] or primary_ckr != final_ckr:
                return False
        # A successful Final still leaves a rejected signature as the primary result.
        elif stage != context["data_stage"] or primary_ckr != context["data_ckr"]:
            return False
    status = context.get("cleanup_cancel_status")
    if status is None:
        return True
    if operation not in _SIGNATURE_OPERATIONS:
        return False
    stage, rv = context.get("cleanup_stage"), context.get("cleanup_cancel_ckr")
    deferred = context.get("cleanup_deferred_to_session_close", False)
    if status == "succeeded":
        return stage == "C_SessionCancel" and rv == 0 and not deferred
    if not deferred:
        return False
    if status == "unavailable":
        return stage is None and rv is None
    return stage == "C_SessionCancel" and (rv is None if status == "interrupted" else bool(rv))


def aead_data_comparison(
    context: Mapping[str, Any],
    operation: str,
    stage: str | None,
    ckr: int,
    parameters: Mapping[str, Any] | None = None,
) -> str | None:
    """Read a coherent AEAD message data receipt bound to its later Final."""
    shape = context.get("call_shape")
    if not (
        _AEAD_RECEIPT_FIELDS <= context.keys()
        and shape in ("message", "message_multipart")
        and operation in _AEAD_FINAL_BY_MESSAGE
        and stage == context["aead_final_stage"] == _AEAD_FINAL_BY_MESSAGE[operation]
        and ckr == context["aead_final_ckr"]
        and context["aead_data_stage"]
        == (operation + "Next" if shape == "message_multipart" else operation)
        and context["aead_data_ckr"] == 0
    ):
        return None

    comparison = context["aead_data_comparison"]
    established = context["aead_data_length"]
    reported = context.get("reported_length")
    if not (
        isinstance(comparison, str)
        and comparison in _COMPARISONS
        and _integer(established, 2**64 - 1)
        and established == context.get("returned_length")
        and (reported is None or (_integer(reported, 2**64 - 1) and established <= reported))
    ):
        return None
    if comparison == "match":
        if (
            established != reported
            or "aead_required_length" in context
            or context.get("effect")
            in ("no-output", "incomplete-output", "output-delivery-unproven")
            or context.get("iv_check") == "unresolved"
            or context.get("iv_pointer_same") is False
        ):
            return None
        if parameters is not None:
            capacity = parameters.get("output_capacity", established)
            if (
                established != parameters.get("message_length", established)
                or not _integer(capacity, 2**64 - 1)
                or established > capacity
            ):
                return None

            # The probe allocates exactly the nonce length. A supplied receipt
            # can describe spare capacity, but the declared IV must fit.
            iv_capacity = parameters.get("iv_capacity")
            if iv_capacity is not None and (
                ("iv_length" in parameters and parameters["iv_length"] > iv_capacity)
                or ("iv_bits" in parameters and parameters["iv_bits"] > 8 * iv_capacity)
            ):
                return None

            # The probe checks geometry at Begin and at each data call. It reads
            # the final nonce after the last geometry check without another
            # provider call. Thus a match retains the declared lengths and the
            # final nonce is unchanged for caller input or changed for generation.
            for field in ("iv_length", "iv_bits"):
                observed = f"{field}_after_data"
                if (
                    field in parameters
                    and observed in context
                    and context[observed] != parameters[field]
                ):
                    return None
            # All IV facts describe one nonce, so each pair must satisfy bits == 8 * bytes.
            byte_facts = [
                fields[key]
                for fields, key in ((parameters, "iv_length"), (context, "iv_length_after_data"))
                if key in fields
            ]
            bit_facts = [
                fields[key]
                for fields, key in ((parameters, "iv_bits"), (context, "iv_bits_after_data"))
                if key in fields
            ]
            if any(bits != 8 * length for length in byte_facts for bits in bit_facts):
                return None

            nonce_form = parameters.get("iv_form")
            nonce_changed = context.get("iv_changed_after_data")
            if (nonce_form == "caller" and nonce_changed is True) or (
                nonce_form == "generated" and nonce_changed is False
            ):
                return None
    return comparison


def dual_cipher_direction(operation: str, stage: str | None) -> str | None:
    """Bind the literal dual update or its cipher component to a same-direction stage."""
    if action := _DUAL_CIPHER_BY_OPERATION.get(operation):
        if stage in (operation, f"C_{action}Init", f"C_{action}Final"):
            return action
    elif operation in ("C_Encrypt", "C_Decrypt"):
        action = operation.removeprefix("C_")
        if stage in (operation + "Init", operation + "Final") or (
            stage is not None and _DUAL_CIPHER_BY_OPERATION.get(stage) == action
        ):
            return action
    return None


def valid_error_progress(value: object, operation: str, stage: str | None, ckr: int) -> bool:
    """Optional closed-vocabulary progress on a stage-bound measurement error."""
    if not isinstance(value, dict) or stage is None:
        return False

    shape = value.get("call_shape")
    if operation in _AEAD_FINAL_BY_MESSAGE:
        final = _AEAD_FINAL_BY_MESSAGE[operation]
        allowed = {final, final.removesuffix("Final") + "Init", operation}
        if shape == "message_multipart":
            allowed.update({operation + "Begin", operation + "Next"})
        return bool(
            shape in ("message", "message_multipart")
            and stage in allowed
            and value.keys() <= _AEAD_PROGRESS_FIELDS
            and _public_metadata(value, limit=len(_AEAD_PROGRESS_FIELDS))
            and (
                _AEAD_RECEIPT_FIELDS.isdisjoint(value)
                or aead_data_comparison(value, operation, stage, ckr) is not None
            )
            and ("aead_next_index" not in value or shape == "message_multipart")
        )
    if shape == "multipart" and (operation, stage) in {
        (f"C_{action}", f"C_{action}{step}")
        for action in ("Encrypt", "Decrypt")
        for step in ("Init", "Update", "Final")
    }:
        return value.keys() <= _CIPHER_PROGRESS_FIELDS and _public_metadata(
            value, limit=len(_CIPHER_PROGRESS_FIELDS)
        )

    if shape == "sequence":
        cipher = dual_cipher_direction(operation, stage)
        companion = operation in _DUAL_COMPANION_STAGES and stage == operation
        return (
            (cipher is not None or companion)
            and value.keys() <= _DUAL_PROGRESS_FIELDS
            and _public_metadata(value, limit=len(_DUAL_PROGRESS_FIELDS))
        )
    return (
        operation in _SIGNATURE_OPERATIONS
        and stage is not None
        and isinstance(value, dict)
        and {"call_shape", "init_ckr", "completed_steps"} <= value.keys() <= _PROGRESS_FIELDS
        and value["call_shape"] in ("single", "multipart", "message", "message_multipart")
        and _public_metadata(value, limit=len(_PROGRESS_FIELDS))
        and _consistent_signature_progress(value, operation, stage, ckr)
    )


def signature_cancel_status(value: Mapping[str, Any]) -> str | None:
    """Interpret both the explicit status and the equivalent older driver facts."""
    if value["operation"] not in _SIGNATURE_OPERATIONS:
        return None
    context = value["context"]
    if status := context.get("cleanup_cancel_status"):
        return str(status)
    if {"init_ckr", "completed_steps"} <= context.keys() and context.get(
        "cleanup_deferred_to_session_close"
    ):
        stage = context.get("cleanup_stage")
        if stage == "C_SessionCancel":
            return "failed" if "cleanup_cancel_ckr" in context else "interrupted"
        if stage is None:
            return "unavailable"
    return None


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
    # An authenticated GCM query, refusal, retry, and deferred cancellation use 28 fields.
    if not _public_metadata(value["parameters"], limit=24) or not _public_metadata(
        value["context"], limit=28
    ):
        return False
    observed_only = (
        _KEY_READBACK_UINT64_FIELDS
        | _KEY_READBACK_BOOL_FIELDS
        | {"mechanism_id", "effect_mechanism_id", "iv_check", "cleanup_stage", "session_flags"}
        | _BUFFER_BOOL_FIELDS
        | _BUFFER_UINT_FIELDS
        | _SIGNATURE_FIELDS
        | _AEAD_RECEIPT_FIELDS
        | _MESSAGE_LENGTH_FACTS
    )
    if observed_only.intersection(value["parameters"]):
        return False
    if not _consistent_signature_progress(
        value["context"], value["operation"], value["context"].get("returned_stage"), ckr
    ):
        return False
    if (
        not _AEAD_RECEIPT_FIELDS.isdisjoint(value["context"])
        and aead_data_comparison(
            value["context"],
            value["operation"],
            value["context"].get("returned_stage"),
            ckr,
            value["parameters"],
        )
        is None
    ):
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
    if "check_method" in value["context"] or (
        "check_method" in value["parameters"] and oracle is None
    ):
        return False
    if behavior != "returned" and ckr == 0:
        return False
    context = value["context"]
    if oracle is None:
        return "data_ckr" not in context and "aead_data_ckr" not in context
    if not isinstance(oracle, dict) or set(oracle) != {"id", "comparison"}:
        return False
    comparison = oracle["comparison"]
    if not (
        _token(oracle["id"], _SYMBOL)
        and isinstance(comparison, str)
        and comparison in _COMPARISONS
        and (ckr == 0 or comparison == "not_applicable")
    ):
        return False
    if "aead_data_ckr" in context:
        return bool(
            comparison == (context["aead_data_comparison"] if ckr == 0 else "not_applicable")
        )
    if "data_ckr" not in context:
        return True
    if "final_ckr" not in context:
        return False
    if ckr == 0:
        data_comparison: str = context["data_comparison"]
        return comparison == data_comparison
    final_ckr: int = context["final_ckr"]
    return behavior == "rejected" or (behavior == "refused" and final_ckr != 0)


#: The start of a function name, and its answers that say the input itself is not valid.
_CALLED_INVALID = {
    "C_Verify": {types_std.CKR_SIGNATURE_INVALID},
    "C_Decrypt": {types_std.CKR_ENCRYPTED_DATA_INVALID, types_std.CKR_AEAD_DECRYPT_FAILED},
    "C_Unwrap": {types_std.CKR_WRAPPED_KEY_INVALID, types_std.CKR_AEAD_DECRYPT_FAILED},
}


def _calls_correct_input_invalid(value: Mapping[str, Any]) -> bool:
    """Whether the module turned down a correct signature, ciphertext or wrapped key.

    The profile has no other ones. A length that the module does not take is a limit and not in
    the list. Where the standard permits two forms of the input or of an Edwards key, the module
    may know only the other one, so its answer does not show a wrong result. A pair that the
    module made itself has only its own form.
    """
    stage = str(value["context"].get("returned_stage") or value["operation"])
    return (
        any(stage.startswith(name) and value["ckr"] in c for name, c in _CALLED_INVALID.items())
        and value["mechanism"] != "CKM_AES_KEY_WRAP_PAD"
        and (
            not str(value["parameters"].get("curve", "")).startswith("Ed")
            or value["parameters"].get("check_method") == "same_provider_round_trip"
        )
    )


def comparison_of(value: Mapping[str, Any]) -> str | None:
    """How the result compares with the right one; None if the record has no comparison."""
    if (oracle := value["oracle"]) is None:
        return None
    return "mismatch" if _calls_correct_input_invalid(value) else str(oracle["comparison"])


def observed_label(value: Mapping[str, Any]) -> str:
    """Short factual label for an already validated receipt, never conformance."""
    comparison = comparison_of(value)
    return str(value["behavior"]) if comparison in (None, "not_applicable") else str(comparison)
