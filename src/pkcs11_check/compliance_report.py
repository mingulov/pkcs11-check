"""Machine-readable PKCS#11 compliance report generator.

Produces a JSON compliance matrix covering mechanism support, function
test coverage, CKR spec coverage, and compliance notes.
"""

from __future__ import annotations

import dataclasses
import errno
import functools
import json
import math
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pkcs11_check.compliance import ComplianceNote, get_notes
from pkcs11_check.core._report_records import run_ids_of_a_log
from pkcs11_check.core.loader import MechValue
from pkcs11_check.core.report_log import (
    iter_report_log_records,
    logical_test_vote,
    map_report_outcome,
    map_report_record_outcome,
    marker_attempt_scope,
)
from pkcs11_check.core.report_log import (
    outcome_is_higher as _trace_outcome_is_higher,
)
from pkcs11_check.core.run_metrics import RESULT_OUTCOME_KEYS as _OUTCOME_KEYS
from pkcs11_check.core.run_metrics import (
    coverage_gap,
    run_is_incomplete,
    unit_has_no_test,
    unit_is_evidence_only,
)
from pkcs11_check.provenance import same_runs
from pkcs11_check.raw.bootstrap import resolve_slot_id

# _OUTCOME_KEYS is the single canonical outcome vocabulary (core.run_metrics); importing it
# here (rather than re-listing it) keeps the compliance counts in lockstep with the metrics
# and report layers if a new outcome status is ever added.

_COMPLIANCE_NOTE_FIELDS: tuple[str, ...] = (
    "description",
    "level",
    "reference",
    "test_id",
    "nodeid",
)


#: The outcomes that a row of the function table has.
_OUTCOME_COLUMNS = (
    "passed",
    "failed",
    "skipped",
    "xfailed",
    "xpassed",
    "error",
    "crashed",
    "timeout",
)


def _empty_test_counts() -> dict[str, int]:
    counts = {key: 0 for key in _OUTCOME_KEYS}
    counts["tests"] = 0
    return counts


def _count_value(value: Any) -> int:
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return max(value, 0)
    return 0


def _counts_for_base(counts: dict[str, dict[str, int]], base: str) -> dict[str, int]:
    if base not in counts:
        counts[base] = _empty_test_counts()
    return counts[base]


def _outcome_from_status(status: str) -> str:
    if status in _OUTCOME_KEYS:
        return status
    if status == "crash":
        return "crashed"
    if status in {"errored", "error"}:
        return "error"
    return "error"


def _outcome_from_pytest_report(outcome: str, wasxfail: Any) -> str:
    # Shared marker translation, then this consumer's own status conversion.
    return _outcome_from_status(map_report_outcome(outcome, wasxfail))


def _harness_error_rows(unit: Mapping[str, Any]) -> int:
    """Count ``tests[]`` rows that are harness diagnostics, not provider tests."""
    tests = unit.get("tests")
    if not isinstance(tests, list):
        return 0
    return sum(
        1 for row in tests if isinstance(row, Mapping) and row.get("evidence_type") == "harness"
    )


def _is_proved_zero_file_skip(unit: Mapping[str, Any]) -> bool:
    """Whether unit evidence proves zero runnable tests were skipped over.

    The writer retains ``file_skip`` plus a zero-valued ``skip_reasons``
    entry for a proved-zero static skip (zero runnable, none invented).
    A positive reason count is a counted skip and keeps its credit.
    """
    if unit.get("file_skip") is not True:
        return False
    reasons = unit.get("skip_reasons")
    if not isinstance(reasons, Mapping) or not reasons:
        return False
    return all(_count_value(value) == 0 for value in reasons.values())


def _has_explicit_test_rows(unit: Mapping[str, Any]) -> bool:
    tests = unit.get("tests")
    return isinstance(tests, list) and len(tests) > 0


def _is_harness_only_unit(unit: Mapping[str, Any]) -> bool:
    """Whether every explicit row is a harness diagnostic (no provider test)."""
    if unit.get("harness_error") is not True:
        return False
    tests = unit.get("tests")
    if not isinstance(tests, list) or not tests:
        return False
    return all(isinstance(row, Mapping) and row.get("evidence_type") == "harness" for row in tests)


def _add_outcome(counts: dict[str, int], outcome: str, amount: int = 1) -> None:
    normalized = _outcome_from_status(outcome)
    clean_amount = max(amount, 0)
    counts[normalized] += clean_amount
    counts["tests"] += clean_amount


def _status_from_counts(totals: Mapping[str, int]) -> str:
    total_tests = sum(int(totals.get(key, 0)) for key in _OUTCOME_KEYS)
    if total_tests == 0:
        return "NOT_TESTED"
    if totals.get("timeout", 0) > 0:
        return "TIMEOUT"
    if totals.get("crashed", 0) > 0:
        return "CRASHED"
    if totals.get("error", 0) > 0:
        return "ERROR"
    if totals.get("failed", 0) > 0:
        return "FAIL"
    if totals.get("xfailed", 0) > 0:
        return "XFAIL"
    if totals.get("xpassed", 0) > 0:
        return "XPASS"
    if totals.get("passed", 0) > 0:
        return "PASS"
    return "SKIP"


# ---------------------------------------------------------------------------
# Standard PKCS#11 mechanism names (representative subset)
# ---------------------------------------------------------------------------

STANDARD_MECHANISMS: list[str] = [
    # RSA
    "RSA_PKCS_KEY_PAIR_GEN",
    "RSA_PKCS",
    "RSA_PKCS_OAEP",
    "RSA_PKCS_PSS",
    "SHA1_RSA_PKCS",
    "SHA256_RSA_PKCS",
    "SHA384_RSA_PKCS",
    "SHA512_RSA_PKCS",
    "SHA256_RSA_PKCS_PSS",
    "SHA384_RSA_PKCS_PSS",
    "SHA512_RSA_PKCS_PSS",
    # AES
    "AES_KEY_GEN",
    "AES_CBC",
    "AES_CBC_PAD",
    "AES_GCM",
    "AES_CTR",
    "AES_ECB",
    "AES_KEY_WRAP",
    "AES_KEY_WRAP_PAD",
    # EC
    "EC_KEY_PAIR_GEN",
    "ECDSA",
    "ECDSA_SHA256",
    "ECDSA_SHA384",
    "ECDSA_SHA512",
    "ECDH1_DERIVE",
    # EdDSA / Edwards
    "EC_EDWARDS_KEY_PAIR_GEN",
    "EDDSA",
    # Digest
    "SHA_1",
    "SHA256",
    "SHA384",
    "SHA512",
    "SHA224",
    "SHA3_256",
    "SHA3_384",
    "SHA3_512",
    # HMAC
    "SHA256_HMAC",
    "SHA384_HMAC",
    "SHA512_HMAC",
    "SHA_1_HMAC",
    # Key derivation
    "GENERIC_SECRET_KEY_GEN",
    "HKDF_DERIVE",
    "HKDF_DATA",
    # PQC (v3.2)
    "ML_KEM_KEY_PAIR_GEN",
    "ML_KEM",
    "ML_DSA_KEY_PAIR_GEN",
    "ML_DSA",
    "SLH_DSA_KEY_PAIR_GEN",
    "SLH_DSA",
    # DES/3DES (legacy)
    "DES3_KEY_GEN",
    "DES3_CBC",
    "DES3_ECB",
    "DES3_MAC",
    "DES3_CMAC",
    # DH
    "DH_PKCS_KEY_PAIR_GEN",
    "DH_PKCS_DERIVE",
    "DH_PKCS_PARAMETER_GEN",
    "X9_42_DH_KEY_PAIR_GEN",
    "X9_42_DH_DERIVE",
    # DSA
    "DSA_KEY_PAIR_GEN",
    "DSA",
    "DSA_SHA256",
    "DSA_SHA384",
    "DSA_SHA512",
    "DSA_PARAMETER_GEN",
    # Additional AES
    "AES_CCM",
    "AES_CMAC",
    "AES_GMAC",
    "AES_XTS",
    "AES_CTS",
    "AES_CFB128",
    "AES_OFB",
    "AES_MAC",
    # Additional RSA
    "RSA_X_509",
    "RSA_AES_KEY_WRAP",
    "SHA224_RSA_PKCS",
    "SHA224_RSA_PKCS_PSS",
    "SHA1_RSA_PKCS_PSS",
    "SHA3_256_RSA_PKCS",
    "SHA3_256_RSA_PKCS_PSS",
    # Additional EC
    "ECDSA_SHA1",
    "ECDSA_SHA224",
    "ECDSA_SHA3_256",
    "ECDSA_SHA3_384",
    "ECDSA_SHA3_512",
    "EC_MONTGOMERY_KEY_PAIR_GEN",
    "ECDH1_COFACTOR_DERIVE",
    # Additional hash/HMAC
    "SHA3_224",
    "SHA224_HMAC",
    "SHA3_224_HMAC",
    "SHA3_256_HMAC",
    "SHA3_384_HMAC",
    "SHA3_512_HMAC",
    "SHA512_224_HMAC",
    "SHA512_256_HMAC",
    # KDF
    "SP800_108_COUNTER_KDF",
    "SP800_108_FEEDBACK_KDF",
    "PKCS5_PBKD2",
    "HKDF_KEY_GEN",
    # PQC extended
    "HASH_ML_DSA",
    "HASH_SLH_DSA",
    "HSS_KEY_PAIR_GEN",
    "HSS",
    "XMSS_KEY_PAIR_GEN",
    "XMSS",
    # Stream ciphers
    "CHACHA20_POLY1305",
    # Regional ciphers
    "CAMELLIA_KEY_GEN",
    "CAMELLIA_ECB",
    "CAMELLIA_CBC",
    "ARIA_KEY_GEN",
    "ARIA_ECB",
    "ARIA_CBC",
    "SEED_KEY_GEN",
    "SEED_ECB",
    "SEED_CBC",
    "BLOWFISH_KEY_GEN",
    "BLOWFISH_CBC",
    "TWOFISH_KEY_GEN",
    "TWOFISH_CBC",
    # Protocol
    "TLS12_MASTER_KEY_DERIVE",
    "TLS12_KEY_AND_MAC_DERIVE",
    "SSL3_PRE_MASTER_KEY_GEN",
    "SSL3_MASTER_KEY_DERIVE",
]

# ---------------------------------------------------------------------------
# Standard PKCS#11 C_* functions
# ---------------------------------------------------------------------------

# The full declared standard set: every name in
# ``raw.metadata_std.FUNCTION_INDICES`` (104 names, OASIS v3.2 header),
# so a directly observed standard call is never dropped by the legacy
# 79-name projection table. Keep this list in sync with the generated
# metadata; a test pins the set equality. Names without keyword
# mappings below simply receive no filename-fallback credit.
STANDARD_FUNCTIONS: list[str] = [
    # General-purpose
    "C_Initialize",
    "C_Finalize",
    "C_GetInfo",
    "C_GetFunctionList",
    "C_GetFunctionStatus",
    # Slot and token management
    "C_GetSlotList",
    "C_GetSlotInfo",
    "C_GetTokenInfo",
    "C_GetMechanismList",
    "C_GetMechanismInfo",
    "C_InitToken",
    "C_InitPIN",
    "C_SetPIN",
    # Session management
    "C_OpenSession",
    "C_CloseSession",
    "C_CloseAllSessions",
    "C_GetSessionInfo",
    "C_GetSessionValidationFlags",
    "C_GetOperationState",
    "C_SetOperationState",
    "C_Login",
    "C_Logout",
    # Object management
    "C_CreateObject",
    "C_CopyObject",
    "C_DestroyObject",
    "C_GetObjectSize",
    "C_GetAttributeValue",
    "C_SetAttributeValue",
    "C_FindObjectsInit",
    "C_FindObjects",
    "C_FindObjectsFinal",
    # Encryption
    "C_EncryptInit",
    "C_Encrypt",
    "C_EncryptUpdate",
    "C_EncryptFinal",
    # Decryption
    "C_DecryptInit",
    "C_Decrypt",
    "C_DecryptUpdate",
    "C_DecryptFinal",
    # Digest
    "C_DigestInit",
    "C_Digest",
    "C_DigestUpdate",
    "C_DigestFinal",
    # Signing
    "C_SignInit",
    "C_Sign",
    "C_SignUpdate",
    "C_SignFinal",
    # Verification
    "C_VerifyInit",
    "C_Verify",
    "C_VerifyUpdate",
    "C_VerifyFinal",
    "C_VerifySignatureInit",
    "C_VerifySignature",
    "C_VerifySignatureUpdate",
    "C_VerifySignatureFinal",
    # Key management
    "C_GenerateKey",
    "C_GenerateKeyPair",
    "C_WrapKey",
    "C_UnwrapKey",
    "C_WrapKeyAuthenticated",
    "C_UnwrapKeyAuthenticated",
    "C_DeriveKey",
    # Random
    "C_SeedRandom",
    "C_GenerateRandom",
    # Misc
    "C_WaitForSlotEvent",
    # Async
    "C_CancelFunction",
    "C_AsyncComplete",
    "C_AsyncGetID",
    "C_AsyncJoin",
    # v3.0+
    "C_LoginUser",
    "C_SessionCancel",
    "C_GetInterfaceList",
    "C_GetInterface",
    # v3.0 message-based
    "C_MessageEncryptInit",
    "C_EncryptMessage",
    "C_EncryptMessageBegin",
    "C_EncryptMessageNext",
    "C_MessageEncryptFinal",
    "C_MessageDecryptInit",
    "C_DecryptMessage",
    "C_DecryptMessageBegin",
    "C_DecryptMessageNext",
    "C_MessageDecryptFinal",
    "C_MessageSignInit",
    "C_SignMessage",
    "C_SignMessageBegin",
    "C_SignMessageNext",
    "C_MessageSignFinal",
    "C_MessageVerifyInit",
    "C_VerifyMessage",
    "C_VerifyMessageBegin",
    "C_VerifyMessageNext",
    "C_MessageVerifyFinal",
    # v3.2 KEM
    "C_EncapsulateKey",
    "C_DecapsulateKey",
    # Dual-function
    "C_DigestEncryptUpdate",
    "C_DecryptDigestUpdate",
    "C_SignEncryptUpdate",
    "C_DecryptVerifyUpdate",
    # Sign/Verify recover
    "C_SignRecoverInit",
    "C_SignRecover",
    "C_VerifyRecoverInit",
    "C_VerifyRecover",
    # Digest key
    "C_DigestKey",
]

# ---------------------------------------------------------------------------
# Function-to-test keyword mapping
# ---------------------------------------------------------------------------

# Maps PKCS#11 function names to pytest marker/keyword patterns that exercise them.
_FUNCTION_KEYWORDS: dict[str, list[str]] = {
    # General-purpose
    "C_Initialize": ["test_init", "test_interface"],
    "C_Finalize": ["test_init", "test_reinitialize"],
    "C_GetInfo": ["test_init", "test_interface", "test_token_flags"],
    # Slot and token management
    "C_GetSlotList": ["test_slot"],
    "C_GetSlotInfo": ["test_slot", "test_token_flags"],
    "C_GetTokenInfo": ["test_slot", "test_token_flags"],
    "C_GetMechanismList": ["test_slot", "test_mechanism", "test_surface_audit"],
    "C_GetMechanismInfo": ["test_slot", "test_mechanism"],
    "C_InitToken": ["test_init", "test_pin"],
    "C_InitPIN": ["test_access_levels", "test_pin", "test_so_pin"],
    "C_SetPIN": ["test_access_levels", "test_pin", "test_so_pin"],
    "C_WaitForSlotEvent": ["test_slot"],
    # Session management
    "C_OpenSession": ["test_session", "test_ro_session", "test_session_state_machine"],
    "C_CloseSession": ["test_session", "test_session_edge_cases"],
    "C_CloseAllSessions": ["test_session", "test_session_edge_cases"],
    "C_GetSessionInfo": ["test_session", "test_session_info"],
    "C_GetOperationState": ["test_operation_state"],
    "C_SetOperationState": ["test_operation_state"],
    "C_Login": ["test_session", "test_access_levels", "test_session_state_machine"],
    "C_Logout": ["test_session", "test_access_levels", "test_session_state_machine"],
    "C_LoginUser": ["test_v30_session"],
    "C_SessionCancel": ["test_v30_session"],
    # Object management
    "C_CreateObject": ["test_object", "test_data_objects"],
    "C_CopyObject": ["test_access_control", "test_api_security"],
    "C_DestroyObject": ["test_object", "test_attribute_enforcement"],
    "C_GetObjectSize": ["test_object_size"],
    "C_GetAttributeValue": ["test_object", "test_attribute_enforcement", "test_attribute_defaults"],
    "C_SetAttributeValue": ["test_set_attribute", "test_attribute_enforcement"],
    "C_FindObjectsInit": ["test_search", "test_object_visibility", "test_object_search_patterns"],
    "C_FindObjects": ["test_search", "test_object_visibility", "test_object_search_patterns"],
    "C_FindObjectsFinal": ["test_search", "test_object_visibility"],
    # Encryption
    "C_EncryptInit": ["test_encrypt", "test_aes_modes"],
    "C_Encrypt": ["test_encrypt", "test_aes_modes"],
    "C_EncryptUpdate": ["test_encrypt", "test_multipart"],
    "C_EncryptFinal": ["test_encrypt", "test_multipart"],
    # Decryption
    "C_DecryptInit": ["test_encrypt", "test_aes_modes"],
    "C_Decrypt": ["test_encrypt", "test_aes_modes"],
    "C_DecryptUpdate": ["test_encrypt", "test_multipart"],
    "C_DecryptFinal": ["test_encrypt", "test_multipart"],
    # Digest
    "C_DigestInit": ["test_digest", "test_sha3"],
    "C_Digest": ["test_digest", "test_sha3"],
    "C_DigestUpdate": ["test_digest", "test_multipart"],
    "C_DigestFinal": ["test_digest", "test_multipart"],
    "C_DigestKey": ["test_digest"],
    # Signing
    "C_SignInit": ["test_sign", "test_pqc_sign"],
    "C_Sign": ["test_sign", "test_pqc_sign"],
    "C_SignUpdate": ["test_sign", "test_multipart"],
    "C_SignFinal": ["test_sign", "test_multipart"],
    "C_SignRecoverInit": ["test_sign_recover"],
    "C_SignRecover": ["test_sign_recover"],
    # Verification
    "C_VerifyInit": ["test_sign", "test_crossverify"],
    "C_Verify": ["test_sign", "test_crossverify"],
    "C_VerifyUpdate": ["test_sign", "test_multipart"],
    "C_VerifyFinal": ["test_sign", "test_multipart"],
    "C_VerifyRecoverInit": ["test_sign_recover"],
    "C_VerifyRecover": ["test_sign_recover"],
    # Dual-function
    "C_DigestEncryptUpdate": ["test_dual_function"],
    "C_DecryptDigestUpdate": ["test_dual_function"],
    "C_SignEncryptUpdate": ["test_dual_function"],
    "C_DecryptVerifyUpdate": ["test_dual_function"],
    # Key management
    "C_GenerateKey": ["test_keymgmt", "test_encrypt", "test_aes_modes"],
    "C_GenerateKeyPair": ["test_keymgmt", "test_sign", "test_pqc_sign"],
    "C_WrapKey": ["test_keymgmt", "test_rsa_key_wrapping", "test_authenticated_wrap"],
    "C_UnwrapKey": ["test_keymgmt", "test_rsa_key_wrapping", "test_authenticated_wrap"],
    "C_DeriveKey": ["test_kdf", "test_ecdh", "test_dh_key_agreement", "test_hkdf"],
    # Random
    "C_SeedRandom": ["test_rng"],
    "C_GenerateRandom": ["test_rng"],
    # v3.0 interface
    "C_GetInterfaceList": ["test_interface", "test_interface_negotiation"],
    "C_GetInterface": ["test_interface", "test_interface_negotiation"],
    # v3.0 message-based
    "C_MessageEncryptInit": ["test_aead"],
    "C_EncryptMessage": ["test_aead"],
    "C_MessageDecryptInit": ["test_aead"],
    "C_DecryptMessage": ["test_aead"],
    "C_MessageSignInit": ["test_aead"],
    "C_SignMessage": ["test_aead"],
    "C_MessageVerifyInit": ["test_aead"],
    "C_VerifyMessage": ["test_aead"],
    # v3.2 KEM
    "C_EncapsulateKey": ["test_kem"],
    "C_DecapsulateKey": ["test_kem"],
}


_CATALOG_MECHANISM_IDS: dict[str, int] | None = None


def _catalog_mechanism_ids() -> dict[str, int]:
    """Map catalog mechanism names (no ``CKM_`` prefix) to numeric IDs.

    Built from the generated ``types_std`` constants only; the global
    reverse name map is left untouched, so saved manifests and other
    consumers keep their existing spelling for aliased IDs.
    """
    global _CATALOG_MECHANISM_IDS
    if _CATALOG_MECHANISM_IDS is None:
        from pkcs11_check.raw import types_std

        result: dict[str, int] = {}
        for attr_name in dir(types_std):
            if attr_name.startswith("CKM_") and attr_name.isupper():
                value = getattr(types_std, attr_name)
                if isinstance(value, int) and not isinstance(value, bool):
                    result[attr_name[4:]] = int(value)
        _CATALOG_MECHANISM_IDS = result
    return _CATALOG_MECHANISM_IDS


@dataclasses.dataclass(frozen=True)
class _MechanismProbe:
    """Status of each standard mechanism, or why the module could not be asked."""

    mechanisms: dict[str, str]
    error: str | None = None
    slot_missing: bool = False
    #: Mechanisms of the token that the standard list lacks, or None if not known.
    others: tuple[str, ...] | None = None

    def as_probe(self) -> dict[str, Any]:
        return {
            "mechanisms": self.mechanisms,
            "mechanisms_error": self.error,
            "slot_missing": self.slot_missing,
            "other_mechanisms": None if self.others is None else list(self.others),
        }


def _collect_mechanisms(module: Any, slot_index: int = 0) -> _MechanismProbe:
    """Probe module for mechanism support against the standard list.

    ``slot_index`` is an ordinal into the token-present slot list,
    resolved through the shared slot resolver: an unavailable, negative,
    or out-of-range ordinal marks every mechanism ``ERROR`` instead of
    wrapping (negative Python indexing) onto another token. So does a
    refused call. The error then says why. Catalog
    entries match by exact name for name-only adapters and by numeric ID
    for integer-carrying inventories, so one numeric ID advertised under
    an alias spelling still credits its catalog row -- and a different
    numeric ID never implies the base mechanism.
    """
    result: dict[str, str] = {}
    unknown = {m: "ERROR" for m in STANDARD_MECHANISMS}
    try:
        slots = module.get_slots(token_present=True)
    except Exception as exc:
        return _MechanismProbe(unknown, f"the slot list cannot be read: {exc}")

    try:
        slot = resolve_slot_id(slots, slot_index)
    except (ValueError, IndexError) as exc:
        return _MechanismProbe(unknown, str(exc), slot_missing=True)

    try:
        supported = slot.get_mechanisms()
    except Exception as exc:
        return _MechanismProbe(unknown, f"the mechanism list cannot be read: {exc}")

    supported_names: set[str] = set()
    supported_ids: set[int] = set()
    for mech in supported:
        if isinstance(mech, int) and not isinstance(mech, bool):
            supported_ids.add(int(mech))
        name = getattr(mech, "name", None)
        if isinstance(name, str):
            supported_names.add(name)
        else:
            supported_names.add(str(mech))

    catalog_ids = _catalog_mechanism_ids()
    for mech_name in STANDARD_MECHANISMS:
        numeric_id = catalog_ids.get(mech_name)
        if mech_name in supported_names or (numeric_id is not None and numeric_id in supported_ids):
            result[mech_name] = "SUPPORTED"
        else:
            result[mech_name] = "NOT_SUPPORTED"

    listed: set[int | None] = {catalog_ids.get(name) for name in STANDARD_MECHANISMS}
    others = {MechValue(number).name for number in supported_ids - listed}
    # An adapter without numbers gives only names.
    others |= {str(getattr(m, "name", m)) for m in supported if not isinstance(m, int)}
    others -= set(STANDARD_MECHANISMS)
    return _MechanismProbe(result, others=tuple(sorted(others)))


def _file_base(label: str) -> str:
    """Legacy projection key for one recorded label: its file stem.

    Only the portion before the first ``::`` is a path. That head is
    folded to forward slashes (either separator spelling, on any host),
    reduced to its final component, and a terminal ``.py`` removed.
    The selector after ``::`` is never rewritten, so a backslash inside
    a parametrization id cannot leak into the file identity, and a
    parent directory named like a test family never matches. The stem
    is only this legacy projection's key -- never an owner, provenance,
    or deduplication identity.
    """
    head = label.split("::", 1)[0].replace("\\", "/")
    base = head.rsplit("/", 1)[-1]
    return base[:-3] if base.endswith(".py") else base


def _read_results_text(results_path: Path) -> str:
    try:
        return results_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ValueError(f"cannot read results file {results_path}: {exc}") from exc


def _loads_results_json(text: str, source: Path | str) -> Any:
    try:
        return json.loads(text)
    except (RecursionError, ValueError) as exc:
        raise ValueError(f"results file {source} is not valid JSON: {exc}") from exc


def _validate_results_shape(
    data: Any,
    *,
    source: Path | str | None = None,
    strict_null_units: bool = False,
) -> Mapping[str, Any]:
    """Validate one selected-results document shape (the single owner).

    Both entry paths share this rule: the CLI validator
    (:func:`validate_results_input`, ``strict_null_units=True``) and
    the direct readers (:func:`_counts_from_results_data` behind
    :func:`generate_report`, strictness off). A non-mapping top level,
    a present ``units``/``tests``/``results`` that is not a list, and
    a non-mapping row inside ``tests``/``results`` are ``ValueError``
    with the existing message style -- never ``AttributeError``,
    ``TypeError``, or a silent zero-evidence report.

    Two pinned divergences are preserved deliberately. Direct
    test-run ``units: null`` stays lenient (zero units of evidence)
    while the CLI stays strict, selected by ``strict_null_units``;
    null units on any other shape are a list error on both paths.
    Rows inside ``units`` are not checked here: junk and contentless
    unit rows are pinned to record zero evidence and be skipped by
    every consumer, so strictness there would contradict those pins.
    """
    prefix = f"results file {source}: " if source is not None else ""
    if not isinstance(data, Mapping):
        if source is not None:
            raise ValueError(
                f"results file {source} must contain a JSON object, not {type(data).__name__}"
            )
        raise ValueError(f"results data must contain a JSON object, not {type(data).__name__}")
    is_test_run = data.get("kind") == "test-run"
    for key in ("units", "tests", "results"):
        if key not in data:
            continue
        value = data[key]
        if key == "units" and value is None and is_test_run and not strict_null_units:
            continue
        if not isinstance(value, list):
            if key == "units" and is_test_run:
                raise ValueError(
                    f"{prefix}test-run units must be a list, not {type(value).__name__}"
                )
            raise ValueError(f"{prefix}{key!r} must be a list, not {type(value).__name__}")
        if key in ("tests", "results"):
            for row in value:
                if not isinstance(row, Mapping):
                    raise ValueError(
                        f"{prefix}{key!r} rows must be objects, not {type(row).__name__}"
                    )
    return data


def _parse_test_results(
    results_path: Path,
) -> dict[str, dict[str, int]]:
    """Parse a pytest-json-report, pkcs11-check isolated, or unified results JSON.

    Returns a mapping of test file base name to outcome counts.
    """
    data = _loads_results_json(_read_results_text(results_path), results_path)
    return _counts_from_results_data(data, source=results_path)


def _counts_from_results_data(
    data: Any, *, source: Path | str | None = None
) -> dict[str, dict[str, int]]:
    """Count outcomes per file base from already-parsed results JSON.

    Pure projection of :func:`_parse_test_results` over a pre-read
    payload, so report generation can read the selected summary once
    and share it across sections. Shape errors are raised by the
    shared owner (:func:`_validate_results_shape`, naming the
    selected file when ``source`` is known) as ``ValueError`` -- never
    an ``AttributeError`` or ``TypeError`` from iterating the value,
    and never a silent zero-unit report. The pinned direct leniency
    for test-run ``units: null`` is preserved by the owner.
    """
    _validate_results_shape(data, source=source)
    counts: dict[str, dict[str, int]] = {}

    # Unified format: {"kind": "test-run", "units": [{"target": ..., "counts": ...}]}
    if data.get("kind") == "test-run":
        units = data.get("units", [])
        if units is None:
            units = []
        for unit in units:
            if not isinstance(unit, Mapping):
                continue
            if unit_has_no_test(unit):
                continue
            target = unit.get("target", "")
            base = _file_base(str(target))
            if not base:
                continue
            base_counts = _counts_for_base(counts, base)
            unit_counts = unit.get("counts")
            if isinstance(unit_counts, dict):
                # Classify the unit's evidence before converting any of it
                # to test outcomes: harness-error rows folded into ``error``
                # are our own diagnostics, never provider coverage, so they
                # come back out (other explicit outcomes in the same unit
                # keep their credit). An ``empty`` disposition invented no
                # outcome at all, so it must not mint an error either.
                harness_rows = _harness_error_rows(unit)
                values: dict[str, int] = {}
                for key in _OUTCOME_KEYS:
                    value = _count_value(unit_counts.get(key))
                    if key == "error" and harness_rows:
                        value = max(value - harness_rows, 0)
                    values[key] = value
                    base_counts[key] += value
                outcome_total = sum(values.values())
                explicit_total = max(
                    _count_value(unit_counts.get("tests")),
                    _count_value(unit_counts.get("total")),
                )
                status = str(unit.get("status", ""))
                status_outcome = _outcome_from_status(status)
                if (
                    status != "empty"
                    and status_outcome in {"crashed", "timeout", "error"}
                    and values.get(status_outcome, 0) == 0
                    and not (status_outcome == "error" and harness_rows)
                ):
                    base_counts[status_outcome] += 1
                    outcome_total += 1
                base_counts["tests"] += max(outcome_total, explicit_total)
            else:
                # No counted outcomes: a bare unit disposition may only
                # become a test outcome when it is not contradicted by the
                # unit's own evidence. Proved-zero file skips ran nothing,
                # ``empty`` dispositions ran nothing, and execution-only
                # carriers (shared predicate with the merger) carry dropped
                # -execution evidence, not a passing test. Legacy
                # status-only evidence without those markers keeps its
                # historical conversion.
                status = str(unit.get("status", ""))
                if not status or status == "empty":
                    continue
                if _is_proved_zero_file_skip(unit) and not _has_explicit_test_rows(unit):
                    continue
                if unit_is_evidence_only(unit):
                    continue
                if _is_harness_only_unit(unit):
                    continue
                _add_outcome(base_counts, _outcome_from_status(status))
        return counts

    # pytest-json-report format: {"tests": [{"nodeid": "...", "outcome": "..."}]}
    tests = data.get("tests", [])
    if not tests:
        # pkcs11-check isolated run format: {"results": [...]}
        for r in data.get("results", []):
            target = r.get("target", "")
            status = r.get("status", "")
            # Extract base filename
            base = _file_base(str(target))
            if not base:
                continue
            status_text = str(status)
            if status_text:
                _add_outcome(_counts_for_base(counts, base), status_text)
        return counts

    for test in tests:
        nodeid = test.get("nodeid", "")
        outcome = test.get("outcome", "")
        # Extract base filename
        base = _file_base(str(nodeid))
        if not base:
            continue
        report_outcome = _outcome_from_pytest_report(str(outcome), test.get("wasxfail"))
        _add_outcome(_counts_for_base(counts, base), report_outcome)

    return counts


@dataclasses.dataclass(frozen=True)
class _SelectedFileSnapshot:
    """Read-time identity of the selected summary and its sidecars.

    Captured when the selected summary is read: its resolved absolute
    path and ``(st_dev, st_ino)`` identity, plus the same pair for
    each fixed-name candidate sidecar path at that moment. Later
    retargets or replacements must not change which candidates count
    as the selected file itself, so sidecar self-exclusion compares
    against this snapshot instead of live paths. A component is
    ``None`` when it could not be captured, except that a
    degraded path (identity undetermined for any reason other than
    plain non-existence: ``resolve()`` raised, as for a symlink loop
    where it raises ``RuntimeError`` on Python 3.12, or ``stat()``
    failed with an errno other than ENOENT/ENOTDIR) records the
    degraded identity -- its own lexical absolute spelling -- in the
    resolved slot, so comparison for that candidate falls back to
    spelling equality without ever widening the match. Each entry
    also records whether capture was degraded, distinct from a
    merely missing file whose resolution succeeded; degraded entries
    compare by captured spelling only and never fall back to live
    resolution. The mapping keys are the candidates' absolute spellings
    at capture time, so sidecar reads through a carried snapshot stay
    anchored to the validation-time directory.
    """

    selected_resolved: Path | None
    selected_identity: tuple[int, int] | None
    candidates: Mapping[Path, tuple[Path | None, tuple[int, int] | None, bool]]
    selected_degraded: bool = False


_SNAPSHOT_CANDIDATE_NAMES: tuple[str, ...] = ("report.jsonl", "coverage.json")


def _path_snapshot(path: Path) -> tuple[Path | None, tuple[int, int] | None, bool]:
    degraded = False
    try:
        resolved: Path | None = path.resolve()
    except (OSError, RuntimeError, ValueError):
        # Unresolvable (for example a symlink loop, where resolve()
        # raises RuntimeError on Python 3.12): record the degraded
        # identity -- the unresolved absolute spelling -- and
        # continue, so capture never raises. A degraded candidate
        # matches only an identically-spelled selected path.
        degraded = True
        try:
            resolved = path.absolute()
        except (OSError, RuntimeError, ValueError):
            resolved = None
    try:
        stat_result = path.stat()
        identity: tuple[int, int] | None = (stat_result.st_dev, stat_result.st_ino)
    except OSError as exc:
        identity = None
        if exc.errno not in (errno.ENOENT, errno.ENOTDIR):
            # Identity is undetermined for any reason other than
            # plain non-existence: a symlink loop whose resolve()
            # returned the loop endpoint (Python 3.13+ non-strict
            # resolve raises ELOOP here), an inaccessible
            # intermediate (EACCES with a partially resolved path
            # from resolve()), EIO, and the rest are all degraded.
            # A merely missing or dangling path (ENOENT/ENOTDIR)
            # stays non-degraded and keeps the live fallback.
            degraded = True
    except (RuntimeError, ValueError):
        identity = None
        degraded = True
    if degraded and resolved is not None:
        # A degraded entry's spelling is the candidate's own lexical
        # absolute spelling, never a resolve() result: distinct links
        # into one shared loop share the same non-strict endpoint,
        # which would falsely match them. Non-degraded entries keep
        # the true resolved path; missing-file behavior is unchanged.
        try:
            resolved = path.absolute()
        except (OSError, RuntimeError, ValueError):
            resolved = None
    return resolved, identity, degraded


def _snapshot_selected_file(selected: Path) -> _SelectedFileSnapshot:
    """Capture the selected summary's identity and each candidate's.

    Never raises: unresolvable paths record their degraded absolute
    spelling (``None`` only when even that fails) and unstatable paths
    record ``None`` stat components; callers compare those spellings.
    """
    candidates: dict[Path, tuple[Path | None, tuple[int, int] | None, bool]] = {}
    for name in _SNAPSHOT_CANDIDATE_NAMES:
        candidate = selected.parent / name
        try:
            key = candidate.absolute()
        except (OSError, RuntimeError, ValueError):
            key = candidate
        candidates[key] = _path_snapshot(candidate)
    selected_resolved, selected_identity, selected_degraded = _path_snapshot(selected)
    return _SelectedFileSnapshot(
        selected_resolved=selected_resolved,
        selected_identity=selected_identity,
        candidates=candidates,
        selected_degraded=selected_degraded,
    )


class _SnapshotResultsMapping(dict[str, Any]):
    """A validated results payload carrying its read-time snapshot."""

    selected_file_snapshot: _SelectedFileSnapshot | None = None


def _snapshot_payload(
    data: Mapping[str, Any], snapshot: _SelectedFileSnapshot
) -> _SnapshotResultsMapping:
    payload = _SnapshotResultsMapping(data)
    payload.selected_file_snapshot = snapshot
    return payload


def _sidecar_path(results_path: Path, name: str, snapshot: _SelectedFileSnapshot | None) -> Path:
    """Fixed-name sidecar path bound to the read-time snapshot when present.

    A validated payload carries its validation-time snapshot, whose
    captured absolute candidate paths are the only sidecar anchor: the
    path argument may name the summary but cannot re-anchor sidecars to
    a different directory (or to a new working directory under the same
    relative spelling). Without a snapshot the live parent anchors,
    exactly as before.
    """
    if snapshot is not None:
        for known_path in snapshot.candidates:
            if known_path.name == name:
                return known_path
    return results_path.parent / name


def validate_results_input(results_path: Path) -> Mapping[str, Any]:
    """Read an explicitly requested results file once and shape-check it.

    Raises ``ValueError`` with a user-facing message when the file is
    unreadable, is not JSON, is not a JSON object, or carries none of the
    recognized historical shapes (unified test-run, pytest-json-report,
    isolated run). Callers turn that into a handled command diagnostic;
    it is never a provider finding.
    """
    text = _read_results_text(results_path)
    # Snapshot the selected file's identity at read time, before any
    # later retarget or replacement can change the live paths.
    snapshot = _snapshot_selected_file(results_path)
    data = _loads_results_json(text, results_path)
    # The CLI is the strict side of the pinned null-units divergence:
    # test-run units:null is a handled exit 2 here while the direct
    # readers keep their lenient zero-evidence reading (see the owner).
    _validate_results_shape(data, source=results_path, strict_null_units=True)
    if data.get("kind") == "test-run":
        return _snapshot_payload(data, snapshot)
    # Historical partial summaries (e.g. kind="partial-run") still carry a
    # units list and stay useful; only wholly unrecognized documents fail.
    for key in ("tests", "results", "units"):
        if key in data:
            return _snapshot_payload(data, snapshot)
    raise ValueError(
        f"results file {results_path} has an unsupported shape: expected a "
        "test-run document or legacy pytest/isolated results"
    )


def _sources_section(
    payload: Mapping[str, Any] | None,
    module_path: str,
    requested_slot: int,
    *,
    results_unavailable: bool = False,
) -> dict[str, Any]:
    """Label the two evidence sources in a report: saved run vs live probe.

    Historical rows and current inventory are never one unlabeled
    snapshot: the recorded module identity and selected slot travel
    alongside the probe's, and any disagreement is named in
    ``differences``. A difference is a scope change, not proof of a
    different token. A recorded digest whose current identity is
    undetermined is neither verified-same (``[]``) nor proven
    different: it surfaces as ``module_file_unknown``. Digest
    comparison is case-insensitive (hex spelling is not identity).
    """
    from pkcs11_check.provenance import module_file_identity

    current_file = module_file_identity(module_path)
    recorded_file: dict[str, Any] | None = None
    recorded_slot: int | None = None
    state = "omitted"
    if payload is not None:
        state = "usable"
        provenance = payload.get("provenance")
        if isinstance(provenance, Mapping):
            module_block = provenance.get("module")
            if isinstance(module_block, Mapping):
                file_block = module_block.get("file")
                if isinstance(file_block, Mapping):
                    recorded_file = dict(file_block)
        run = payload.get("run")
        if isinstance(run, Mapping):
            selection = run.get("selection")
            if isinstance(selection, Mapping):
                slot_value = selection.get("slot_index")
                if isinstance(slot_value, int) and not isinstance(slot_value, bool):
                    recorded_slot = slot_value
    elif results_unavailable:
        state = "unavailable"
    differences: list[str] = []
    recorded_sha = recorded_file.get("sha256") if recorded_file is not None else None
    if recorded_file is not None and recorded_sha is not None:
        current_sha = current_file.get("sha256") if current_file is not None else None
        if current_file is None or current_sha is None:
            differences.append("module_file_unknown")
        elif isinstance(recorded_sha, str) and isinstance(current_sha, str):
            if recorded_sha.casefold() != current_sha.casefold():
                differences.append("module_file")
        elif recorded_sha != current_sha:
            differences.append("module_file")
    if recorded_slot is not None and recorded_slot != requested_slot:
        differences.append("slot_index")
    return {
        "probe": {"module_file": current_file, "slot_index": requested_slot},
        "results": {
            "state": state,
            "module_file": recorded_file,
            "slot_index": recorded_slot,
        },
        "differences": differences,
    }


def _json_mapping(path: Path) -> Mapping[str, Any] | None:
    # Sidecar reads degrade exactly like a bad-JSON sibling: invalid
    # UTF-8, over-deep nesting, and sidecar numeric errors (a ValueError
    # such as the int digit limit, or an OverflowError) are unreadable
    # (absent), never a crash of the whole report.
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (ValueError, OSError, UnicodeDecodeError, RecursionError, OverflowError):
        return None
    return data if isinstance(data, Mapping) else None


def _coverage_mapping_from_payload(payload: Mapping[str, Any]) -> Mapping[str, Any] | None:
    embedded = payload.get("coverage")
    if isinstance(embedded, Mapping) and isinstance(embedded.get("function_coverage"), Mapping):
        return embedded
    if isinstance(payload.get("function_coverage"), Mapping):
        return payload
    return None


def _counts_from_coverage_payload(coverage: Mapping[str, Any]) -> dict[str, dict[str, int]] | None:
    raw_fc = coverage.get("function_coverage")
    if not isinstance(raw_fc, Mapping):
        return None

    raw_called_names = raw_fc.get("called_names")
    if isinstance(raw_called_names, list):
        called_names = {str(name) for name in raw_called_names if isinstance(name, str)}
    else:
        called_names = set()
    raw_called_counts = raw_fc.get("called_counts")
    called_counts = raw_called_counts if isinstance(raw_called_counts, Mapping) else {}
    raw_bootstrap = raw_fc.get("bootstrap_counts")
    bootstrap_counts = raw_bootstrap if isinstance(raw_bootstrap, Mapping) else {}
    for counts in (called_counts, bootstrap_counts):
        called_names.update(str(name) for name in counts if isinstance(name, str))
    if not called_names:
        return None

    result: dict[str, dict[str, int]] = {}
    for name in sorted(called_names):
        count = _count_value(called_counts.get(name)) + _count_value(bootstrap_counts.get(name))
        if count <= 0:
            count = 1
        result[name] = {"tests": count}
    return result


def _compliance_note_from_mapping(
    raw_note: Mapping[str, Any],
    *,
    nodeid: str = "",
) -> dict[str, str] | None:
    note = {
        field: str(raw_note.get(field, ""))
        for field in _COMPLIANCE_NOTE_FIELDS
        if raw_note.get(field, "") not in (None, "")
    }
    if "nodeid" not in note and nodeid:
        note["nodeid"] = nodeid
    if not note.get("description") or not note.get("level"):
        return None
    return note


def _compliance_notes_from_user_properties(
    user_properties: Any,
    *,
    nodeid: str = "",
) -> list[dict[str, str]]:
    if not isinstance(user_properties, list):
        return []

    notes: list[dict[str, str]] = []
    for prop in user_properties:
        if not isinstance(prop, (list, tuple)) or len(prop) != 2:
            continue
        name, value = prop
        if name != "pkcs11_compliance_notes" or not isinstance(value, list):
            continue
        for raw_note in value:
            if not isinstance(raw_note, Mapping):
                continue
            note = _compliance_note_from_mapping(raw_note, nodeid=nodeid)
            if note is not None:
                notes.append(note)
    return notes


def _append_unique_compliance_note(
    notes: list[dict[str, str]],
    seen: set[tuple[tuple[str, str], ...]],
    note: Mapping[str, str],
) -> None:
    key = tuple((field, note.get(field, "")) for field in _COMPLIANCE_NOTE_FIELDS)
    if key in seen:
        return
    seen.add(key)
    notes.append(dict(note))


def _compliance_notes_from_results_payload(payload: Mapping[str, Any]) -> list[dict[str, str]]:
    notes: list[dict[str, str]] = []
    seen: set[tuple[tuple[str, str], ...]] = set()

    units = payload.get("units")
    if isinstance(units, list):
        for unit in units:
            if not isinstance(unit, Mapping):
                continue
            target = str(unit.get("target", ""))
            raw_notes = unit.get("compliance_notes")
            if not isinstance(raw_notes, list):
                continue
            for raw_note in raw_notes:
                if not isinstance(raw_note, Mapping):
                    continue
                note = _compliance_note_from_mapping(raw_note, nodeid=target)
                if note is not None:
                    _append_unique_compliance_note(notes, seen, note)

    tests = payload.get("tests")
    if isinstance(tests, list):
        for test in tests:
            if not isinstance(test, Mapping):
                continue
            nodeid = str(test.get("nodeid", ""))
            for note in _compliance_notes_from_user_properties(
                test.get("user_properties"),
                nodeid=nodeid,
            ):
                _append_unique_compliance_note(notes, seen, note)

    return notes


def _phase_effective_outcome(record: Mapping[str, Any], mapped: str) -> str | None:
    """Effective outcome of one phase record on the writer's reduction basis.

    Mirrors the writer (``core._report_records``) and the trace counter
    below: a non-call pass never votes, call outcomes stand as mapped,
    and a non-call outcome outside the pass-through set (skipped,
    xfailed, xpassed, crashed, timeout) reduces to ``error``. Records
    without a ``when`` key keep the historical call-phase reading; a
    present ``when`` that is null, empty, non-string, or an unknown
    string is malformed and reduces exactly like an unknown phase --
    never like the missing-key call reading.
    """
    if "when" not in record:
        phase = "call"
    else:
        when = record.get("when")
        phase = when if isinstance(when, str) and when in ("setup", "call", "teardown") else ""
    return logical_test_vote(phase, mapped)


def _record_traced_functions(record: Mapping[str, Any]) -> set[str]:
    return {
        fn
        for entry in _rv_trace_from_user_properties(record.get("user_properties"))
        if isinstance((fn := entry.get("fn")), str) and fn.startswith("C_")
    }


class _ArtifactAssociation:
    """Association between a selected summary and its sibling artifacts.

    A retained ``results.json`` summary may sit next to a later run's
    fixed-name sidecars (``report.jsonl``, ``coverage.json``). Sibling
    evidence is therefore only attributed to the selected run when it is
    demonstrably related to it: a log record's nodeid (or its file) must
    appear in the summary's own units. Association is
    membership, not identity proof -- for older reports without
    embedded bindings it stays unverified -- but demonstrably unrelated
    evidence is refused instead of silently changing the selected run's
    verdicts. In a fully
    accounted single-attempt unit (summary counts exactly tally the
    unit's recorded logical outcomes, no retry executions, complete
    run), a call-phase record is refused when the sidecar's own
    phase-reduced logical outcome for the node contradicts the recorded
    logical outcome -- compared on the same phase-reduced basis, so a
    passing call beside a failing teardown (logical ``error``) is
    corroborated, not contradictory; retry history, per-file aggregates
    without a full tally, and incomplete runs keep the historical
    behaviour. Nodeids compare separator-folded on the file portion, so
    a sidecar record under a separator-only alias is refused exactly
    like the same-spelling record.

    Function-level consistency: when the summary carries embedded
    coverage with a called-function set (``called_names`` /
    ``called_counts``), a sidecar record whose traced ``C_*`` functions
    are all absent from that set is refused outright, and in a mixed
    record the inconsistent functions are dropped (mismatch recorded)
    while consistent credit is retained. The set is run-aggregate, not
    per-node: a function called by other nodes in this run stays
    consistent for any node, and summaries without embedded called data
    (no coverage mapping, or coverage without ``called_names`` /
    ``called_counts``) keep the membership-only treatment above -- in
    those shapes a same-node, same-outcome foreign trace with different
    functions cannot be distinguished from this run's own evidence.
    Only a complete summary's inventory proves a function was never
    called: when the summary reads incomplete (the same signals the
    writers reduce through ``run_is_incomplete`` -- its ``incomplete``
    flag, crash/timeout scalars, or an incomplete, timed-out, or
    completion-unverified unit), a crashed session may have logged
    calls no CoverageReport ever harvested, so traced-function
    evidence is kept and only the membership and outcome checks above
    still apply.
    """

    def __init__(
        self,
        *,
        enforce: bool,
        known_nodeids: frozenset[str],
        known_files: frozenset[str],
        logical_outcomes: dict[str, str],
        call_counts: dict[str, int],
        sidecar_logical_outcomes: dict[str, str],
        known_called_functions: frozenset[str] | None = None,
        inventory_complete: bool = True,
        owns_sidecars: bool = True,
        log_of_another_run: bool = False,
        selected_snapshot: _SelectedFileSnapshot | None = None,
    ) -> None:
        self.enforce = enforce
        self.known_nodeids = known_nodeids
        self.known_files = known_files
        self.logical_outcomes = logical_outcomes
        self.call_counts = call_counts
        self.sidecar_logical_outcomes = sidecar_logical_outcomes
        self.known_called_functions = known_called_functions
        self.inventory_complete = inventory_complete
        self.owns_sidecars = owns_sidecars
        self.log_of_another_run = log_of_another_run
        self.selected_snapshot = selected_snapshot
        self._folded_logical_outcomes = _folded_outcome_map(logical_outcomes)
        self._folded_call_counts = _folded_count_map(call_counts)
        self._folded_sidecar_outcomes = _folded_sidecar_map(sidecar_logical_outcomes)

    def function_is_inconsistent(self, fn: str) -> bool:
        """Whether the embedded called set proves this run never called ``fn``.

        Only a complete summary's inventory proves absence: an
        incomplete run may hold logged calls no CoverageReport caught.
        """
        return (
            self.inventory_complete
            and self.known_called_functions is not None
            and fn not in self.known_called_functions
        )

    def refusal(self, record: Mapping[str, Any]) -> str | None:
        """Return why a report-log record must not be attributed, or None."""
        if not self.enforce:
            return None
        if not self.owns_sidecars:
            return "refused_summary_sidecar"
        nodeid = str(record.get("nodeid") or "")
        file_part = nodeid.split("::")[0] if nodeid else ""
        if not _path_associated(nodeid, self.known_nodeids) and not _path_associated(
            file_part, self.known_files
        ):
            return "foreign_report_record"
        traced = _record_traced_functions(record)
        if (
            traced
            and self.inventory_complete
            and self.known_called_functions is not None
            and traced.isdisjoint(self.known_called_functions)
        ):
            return "inconsistent_function_report_record"
        if "when" in record and record.get("when") != "call":
            return None
        folded_nodeid = _fold_nodeid(nodeid)
        expected = self._folded_logical_outcomes.get(folded_nodeid)
        if expected is None or self._folded_call_counts.get(folded_nodeid, 0) > 1:
            return None
        sidecar = self._folded_sidecar_outcomes.get(folded_nodeid)
        if sidecar is not None and sidecar != expected:
            return "contradictory_report_record"
        return None


def _fold_nodeid(value: str) -> str:
    """Fold a nodeid's file portion to forward slashes.

    Only the portion before the first ``::`` is a path; the selector is
    never rewritten, so a backslash inside a parametrization id cannot
    leak into the file identity.
    """
    head, sep, tail = value.partition("::")
    return head.replace("\\", "/") + sep + tail


@functools.lru_cache(maxsize=16)
def _folded_knowns(knowns: frozenset[str]) -> frozenset[str]:
    """Fold one association inventory once, reused across lookups."""
    return frozenset(_fold_nodeid(known) for known in knowns)


@functools.lru_cache(maxsize=16)
def _suffixes_of_knowns(knowns: frozenset[str]) -> frozenset[str]:
    """Every '/' boundary suffix of each folded known, cached per set."""
    suffixes: set[str] = set()
    for folded_known in _folded_knowns(knowns):
        start = 0
        while True:
            suffixes.add(folded_known[start:])
            slash = folded_known.find("/", start)
            if slash == -1:
                break
            start = slash + 1
    return frozenset(suffixes)


def _folded_outcome_map(outcomes: Mapping[str, str]) -> dict[str, str]:
    """Fold recorded outcomes by nodeid, dropping separator-ambiguous rows.

    Two spellings of one node with the same outcome stay one entry;
    spellings that disagree prove nothing and are dropped, mirroring
    the raw duplicate handling in ``_logical_outcomes_from_units``.
    """
    folded: dict[str, str] = {}
    ambiguous: set[str] = set()
    for nodeid, outcome in outcomes.items():
        key = _fold_nodeid(nodeid)
        if key in folded:
            if folded[key] != outcome:
                ambiguous.add(key)
        else:
            folded[key] = outcome
    for key in ambiguous:
        folded.pop(key, None)
    return folded


def _folded_count_map(counts: Mapping[str, int]) -> dict[str, int]:
    """Fold call counts by nodeid, summing separator aliases together."""
    folded: dict[str, int] = {}
    for nodeid, count in counts.items():
        key = _fold_nodeid(nodeid)
        folded[key] = folded.get(key, 0) + count
    return folded


def _folded_sidecar_map(outcomes: Mapping[str, str]) -> dict[str, str]:
    """Fold sidecar outcomes by nodeid, merging aliases by trace priority."""
    folded: dict[str, str] = {}
    for nodeid, outcome in outcomes.items():
        key = _fold_nodeid(nodeid)
        if _trace_outcome_is_higher(outcome, folded.get(key)):
            folded[key] = outcome
    return folded


def _path_associated(candidate: str, knowns: frozenset[str]) -> bool:
    """Whether a nodeid/file path matches a recorded one, prefix-tolerantly.

    Writer units carry repo-relative targets while older or synthetic
    summaries may carry bare filenames; either side may be the longer
    path. Suffix matching on a ``/`` boundary keeps ``test_digest.py``
    from matching ``test_ckr_digest.py``. The folded inventory and its
    suffix index are cached per knowns set, so exact, suffix, and miss
    lookups are all near O(depth).
    """
    if not candidate:
        return False
    folded = _fold_nodeid(candidate)
    folded_knowns = _folded_knowns(knowns)
    if folded in folded_knowns:
        return True
    slash = folded.find("/")
    while slash != -1:
        if folded[slash + 1 :] in folded_knowns:
            return True
        slash = folded.find("/", slash + 1)
    return folded in _suffixes_of_knowns(knowns)


def _append_mismatch(mismatches: list[dict[str, str]] | None, kind: str, nodeid: str = "") -> None:
    if mismatches is None:
        return
    for entry in mismatches:
        if entry.get("kind") == kind and entry.get("nodeid", "") == nodeid:
            return
    mismatches.append({"kind": kind, "nodeid": nodeid})


def _logical_outcomes_from_units(units: list[Any], *, summary_incomplete: bool) -> dict[str, str]:
    """Recorded logical outcome per nodeid for fully accounted units only."""
    if summary_incomplete:
        return {}
    candidates: dict[str, str] = {}
    ambiguous: set[str] = set()
    for unit in units:
        if not isinstance(unit, Mapping) or unit.get("incomplete") is True:
            continue
        counts = unit.get("counts")
        tests = unit.get("tests")
        if not isinstance(counts, Mapping) or not isinstance(tests, list) or not tests:
            continue
        executions = unit.get("executions")
        if isinstance(executions, list) and any(
            isinstance(item, Mapping) and item.get("attempt") not in (0, None)
            for item in executions
        ):
            continue
        tally: dict[str, int] = {}
        node_outcomes: dict[str, str] = {}
        well_formed = True
        for row in tests:
            if not isinstance(row, Mapping):
                well_formed = False
                break
            nodeid = row.get("nodeid")
            outcome = row.get("outcome")
            if (
                not isinstance(nodeid, str)
                or not nodeid
                or not isinstance(outcome, str)
                or not outcome
                or nodeid in node_outcomes
            ):
                well_formed = False
                break
            mapped = _outcome_from_status(outcome)
            node_outcomes[nodeid] = mapped
            tally[mapped] = tally.get(mapped, 0) + 1
        if not well_formed:
            continue
        if any(_count_value(counts.get(key)) != tally.get(key, 0) for key in _OUTCOME_KEYS):
            continue
        for nodeid, outcome in node_outcomes.items():
            if nodeid in candidates:
                ambiguous.add(nodeid)
            candidates[nodeid] = outcome
    for nodeid in ambiguous:
        candidates.pop(nodeid, None)
    return candidates


def _called_functions_from_payload(payload: Mapping[str, Any] | None) -> frozenset[str] | None:
    """Run-aggregate called-function set from the summary's embedded coverage.

    Returns None when the summary carries no embedded called data (no
    coverage mapping, or a ``function_coverage`` mapping with neither
    ``called_names`` nor ``called_counts``): those shapes stay
    membership-only. A present-but-empty called set is a real set --
    the writer emits both keys for every run, so empty means this run
    called nothing and any traced function is inconsistent once the
    summary also reads complete (see ``_inventory_complete``).
    """
    if payload is None:
        return None
    coverage = _coverage_mapping_from_payload(payload)
    if coverage is None:
        return None
    fc = coverage.get("function_coverage")
    if not isinstance(fc, Mapping):
        return None
    if "called_names" not in fc and "called_counts" not in fc:
        return None
    called: set[str] = set()
    raw_names = fc.get("called_names")
    if isinstance(raw_names, list):
        called.update(name for name in raw_names if isinstance(name, str))
    for key in ("called_counts", "ok_counts", "bootstrap_counts"):
        raw = fc.get(key)
        if isinstance(raw, Mapping):
            called.update(str(name) for name in raw if isinstance(name, str))
    return frozenset(called)


def _summary_flag_incomplete(summary: Any) -> bool:
    """Read the summary ``incomplete`` flag the writers' way.

    Mirrors the flag clause of ``run_is_incomplete`` (``bool(...)``
    truthiness, so a JSON ``1`` or ``"yes"`` reads incomplete exactly
    as :func:`_run_summary_from_payload` projects it) -- not the
    ``is True`` identity check, which let ``incomplete: 1`` read
    incomplete in the run summary yet own foreign sidecars. Per-unit
    ``incomplete`` flags keep ``is True``: that is the unit clause of
    ``run_is_incomplete`` itself.
    """
    return isinstance(summary, Mapping) and bool(summary.get("incomplete", False))


def _raise_on_nonfinite_summary_numbers(summary: Any) -> None:
    """Reject non-finite selected-summary numerics as a handled diagnostic.

    ``run_is_incomplete`` coerces ``crash_limited``/``timeout`` through
    ``int()``, where a JSON ``1e400`` (decoded to ``inf``) raises a raw
    ``OverflowError`` and ``nan`` a swallowed ``ValueError``. Both are
    selected-input defects, so they surface as ``ValueError`` -- the
    handled diagnostic family (CLI exit 2, direct ``ValueError``) --
    never a raw traceback and never silently absorbed.
    """
    if not isinstance(summary, Mapping):
        return
    for key in ("crash_limited", "timeout"):
        value = summary.get(key, 0)
        if isinstance(value, float) and not math.isfinite(value):
            raise ValueError(f"summary {key!r} is not finite: {value!r}")


def _run_summary_from_payload(payload: Mapping[str, Any] | None) -> dict[str, Any] | None:
    """Project the selected summary's own run totals, additively.

    Only keys the saved summary actually carries are projected: an
    omitted legacy field stays absent (unknown), never a fabricated
    zero. ``incomplete`` falls back to the writers' health rule
    (``run_is_incomplete``) over the summary and its units when the
    summary itself does not carry the flag. Totals are read from the
    selected file only -- never derived from per-function rows or
    neighboring artifacts.
    """
    if payload is None or payload.get("kind") != "test-run":
        return None
    summary = payload.get("summary")
    if not isinstance(summary, Mapping):
        return None
    projected: dict[str, Any] = {}
    for key in _OUTCOME_KEYS:
        if key in summary:
            projected[key] = _count_value(summary.get(key))
    if "total" in summary:
        projected["total"] = _count_value(summary.get("total"))
    incomplete = summary.get("incomplete")
    if isinstance(incomplete, bool):
        projected["incomplete"] = incomplete
    else:
        units = payload.get("units")
        mapping_units = (
            [unit for unit in units if isinstance(unit, Mapping)] if isinstance(units, list) else []
        )
        _raise_on_nonfinite_summary_numbers(summary)
        try:
            projected["incomplete"] = run_is_incomplete(summary, mapping_units)
        except OverflowError as exc:
            raise ValueError(f"summary numeric overflow: {exc}") from exc
        except (TypeError, ValueError):
            pass
    return projected


def _unit_bears_remembered_evidence(unit: Any) -> bool:
    """Whether one units entry contributes remembered association evidence.

    Mirrors the two readers that give a unit meaning: the counting gate
    in ``_counts_from_results_data`` (a unit with no target file base is
    skipped) and the association inventory in
    ``_resolve_artifact_association`` (which remembers target, tests, and
    compliance_notes nodeids). A mapping with none of those -- ``{}``,
    unknown keys only, an empty target, or status only -- records zero
    units of evidence, exactly like a non-mapping junk row.
    """
    if not isinstance(unit, Mapping):
        return False
    if _file_base(str(unit.get("target", ""))):
        return True
    tests = unit.get("tests")
    if isinstance(tests, list):
        for row in tests:
            if isinstance(row, Mapping) and str(row.get("nodeid") or ""):
                return True
    notes = unit.get("compliance_notes")
    if isinstance(notes, list):
        for note in notes:
            if isinstance(note, Mapping) and str(note.get("nodeid") or ""):
                return True
    return False


def _summary_owns_no_sidecars(payload: Mapping[str, Any] | None) -> bool:
    """Whether this summary by content owns no sibling artifacts.

    A refused cross-provider collection failure is written to a
    separate ``*.refused`` summary (one ``<collection>`` unit, marked
    incomplete) while the requested path keeps the prior run's summary
    and its fixed-name sidecars. Those sidecars belong to the prior
    run, so the refused summary must not borrow them -- regardless of
    its filename, which a successful run may legitimately share. A
    test-run summary with omitted, empty, all-junk, or all-contentless
    units likewise records no test evidence of its own. Content already
    inside the selected file (embedded coverage or notes) is owned by
    definition and unaffected.
    """
    if payload is None or payload.get("kind") != "test-run":
        return False
    units = payload.get("units")
    if units is None:
        return True
    if not isinstance(units, list):
        return False
    if not units:
        return True
    if not any(_unit_bears_remembered_evidence(unit) for unit in units):
        # Counting skips rows with no target file base and the
        # association remembers nothing from contentless mappings either,
        # so a list of only junk rows and evidence-free mappings records
        # zero units of evidence -- equivalent to empty for sidecar
        # ownership on CLI and direct paths. A list with at least one
        # evidence-bearing unit keeps current behavior exactly.
        return True
    summary = payload.get("summary")
    # The refused-collection determination reads incompleteness exactly
    # like the run summary: the writers' health rule over the whole
    # payload, not the raw summary flag alone, so a summary whose
    # incompleteness is carried only by its <collection> unit still
    # refuses foreign sidecars. Ordinary incomplete runs keep
    # ownership via the all-<collection> check below, unchanged.
    mapping_units = [unit for unit in units if isinstance(unit, Mapping)]
    _raise_on_nonfinite_summary_numbers(summary)
    try:
        incomplete = run_is_incomplete(
            summary if isinstance(summary, Mapping) else {}, mapping_units
        )
    except OverflowError as exc:
        raise ValueError(f"summary numeric overflow: {exc}") from exc
    except (TypeError, ValueError):
        incomplete = _summary_flag_incomplete(summary)
    if not incomplete:
        return False
    # Only evidence-bearing units count toward the determination:
    # appended junk rows (null, {}, status-only) remember nothing, so
    # they must not defeat the trailing all-<collection> check. Any
    # evidence-bearing non-<collection> unit keeps ownership exactly
    # as before.
    return all(
        str(unit.get("target") or "") == "<collection>"
        for unit in units
        if _unit_bears_remembered_evidence(unit)
    )


def _inventory_complete(summary: Any, units: list[Any]) -> bool:
    """Whether the summary's own fields prove its call inventory complete.

    Mirrors the writer-side reduction (``run_is_incomplete``): the
    ``incomplete`` flag, crash/timeout scalars, and per-unit incomplete,
    timeout, or completion-unverified signals all read incomplete. A
    summary whose fields cannot even be read that way is treated as
    incomplete -- its inventory proves nothing about absence.
    """
    mapping_units = [unit for unit in units if isinstance(unit, Mapping)]
    summary_map = summary if isinstance(summary, Mapping) else {}
    _raise_on_nonfinite_summary_numbers(summary_map)
    try:
        return not run_is_incomplete(summary_map, mapping_units)
    except OverflowError as exc:
        raise ValueError(f"summary numeric overflow: {exc}") from exc
    except (TypeError, ValueError):
        return False


def _is_same_selected_file(
    candidate: Path,
    selected: Path,
    snapshot: _SelectedFileSnapshot | None = None,
) -> bool:
    """Whether a sibling candidate is the selected results file itself.

    Literal spelling is not enough: the selected summary may be reached
    through a symlink (or hardlink) whose target is a reserved sidecar
    name, so ``linked-summary.json`` and ``report.jsonl`` can be one
    file. Compare resolved absolute paths, and st_dev/st_ino identity
    when both sides stat, so the selected file is never re-read as a
    sidecar under an alias. Embedded payload data from the one snapshot
    read remains the only version used. Unresolvable or unstatable
    paths fall back to the literal comparison.

    When a read-time ``snapshot`` is supplied, the captured candidate
    decides: the candidate is the selected file when its captured
    identity matches the selected snapshot identity, or its captured
    resolved path equals the captured selected resolved path. A
    degraded capture (unresolvable at snapshot time, for example a
    symlink loop) compares by recorded spelling only -- it matches
    iff that spelling equals the selected snapshot's captured
    resolved path -- and never falls back to live resolution, so a
    later repair or retarget cannot change the exclusion. The same
    spelling-only rule applies when the selected snapshot itself was
    degraded. When stat merely failed at snapshot time for a
    non-degraded entry (for example a missing file whose resolution
    succeeded), the live path-only comparison below applies instead.
    """
    if candidate == selected:
        return True
    if snapshot is not None:
        captured = snapshot.candidates.get(candidate)
        if captured is None:
            for known_path, known in snapshot.candidates.items():
                if known_path.name == candidate.name:
                    captured = known
                    break
        if captured is not None:
            candidate_resolved, candidate_identity, candidate_degraded = captured
            if candidate_identity is not None and snapshot.selected_identity is not None:
                if candidate_identity == snapshot.selected_identity:
                    return True
                if (
                    candidate_resolved is not None
                    and candidate_resolved == snapshot.selected_resolved
                ):
                    return True
                return False
            if candidate_degraded or snapshot.selected_degraded:
                # Degraded capture on either side: spelling only,
                # never live resolution. A later repair or retarget
                # must not turn a distinct sidecar into the selected
                # file (or the selected file into a distinct sidecar).
                return (
                    candidate_resolved is not None
                    and snapshot.selected_resolved is not None
                    and candidate_resolved == snapshot.selected_resolved
                )
            if candidate_resolved is not None and candidate_resolved == snapshot.selected_resolved:
                return True
            # Stat failed at snapshot time for at least one
            # non-degraded side (for example a missing file whose
            # resolution succeeded): fall back to the current live
            # path-only comparison. Loops raise RuntimeError from
            # resolve() on Python 3.12, so both failure shapes stay
            # fail-closed here.
            try:
                return candidate.resolve() == selected.resolve()
            except (OSError, RuntimeError):
                return False
    try:
        resolved_same = candidate.resolve() == selected.resolve()
    except (OSError, RuntimeError):
        resolved_same = False
    if resolved_same:
        return True
    try:
        candidate_stat = candidate.stat()
        selected_stat = selected.stat()
    except (OSError, RuntimeError):
        return False
    return (candidate_stat.st_dev, candidate_stat.st_ino) == (
        selected_stat.st_dev,
        selected_stat.st_ino,
    )


def _resolve_artifact_association(
    results_path: Path,
    payload: Mapping[str, Any] | None = None,
    selected_snapshot: _SelectedFileSnapshot | None = None,
) -> _ArtifactAssociation:
    """Resolve summary-to-sidecar association once for one report."""
    if selected_snapshot is None:
        # No read-time snapshot was threaded in: capture one now, at
        # entry, as the closest available read moment.
        selected_snapshot = _snapshot_selected_file(results_path)
    if payload is None:
        payload = _json_mapping(results_path)
    units = payload.get("units") if payload is not None else None
    if payload is not None and payload.get("kind") == "test-run" and units is None:
        # Omitted units on a test-run summary mean zero recorded units:
        # enforce association against the empty inventory (legacy
        # pytest/partial shapes without units keep the historical
        # unenforced treatment -- they never claimed a units inventory).
        units = []
    enforce = payload is not None and payload.get("kind") == "test-run" and isinstance(units, list)
    if not enforce or units is None:
        return _ArtifactAssociation(
            enforce=False,
            known_nodeids=frozenset(),
            known_files=frozenset(),
            logical_outcomes={},
            call_counts={},
            sidecar_logical_outcomes={},
            selected_snapshot=selected_snapshot,
        )
    known_nodeids: set[str] = set()
    known_files: set[str] = set()

    def _remember(nodeid: str) -> None:
        if nodeid:
            known_nodeids.add(nodeid)
            known_files.add(nodeid.split("::")[0])

    for unit in units:
        if not isinstance(unit, Mapping):
            continue
        _remember(str(unit.get("target") or "").split("::")[0])
        rows = unit.get("tests")
        if isinstance(rows, list):
            for row in rows:
                if isinstance(row, Mapping):
                    _remember(str(row.get("nodeid") or ""))
        notes = unit.get("compliance_notes")
        if isinstance(notes, list):
            for note in notes:
                if isinstance(note, Mapping):
                    _remember(str(note.get("nodeid") or ""))
    summary = payload.get("summary") if payload is not None else None
    summary_incomplete = _summary_flag_incomplete(summary)
    logical_outcomes = _logical_outcomes_from_units(units, summary_incomplete=summary_incomplete)
    call_counts: dict[str, int] = {}
    sidecar_logical_outcomes: dict[str, str] = {}
    sidecar_log = _sidecar_path(results_path, "report.jsonl", selected_snapshot)
    log_of_another_run = False
    if not _is_same_selected_file(sidecar_log, results_path, selected_snapshot):
        # The same tests run each time, so their names do not show that the log is of this run.
        log_of_another_run = (
            payload is not None and same_runs(payload, run_ids_of_a_log(sidecar_log)) is False
        )
        for record in iter_report_log_records(sidecar_log):
            if record.get("$report_type", "TestReport") != "TestReport":
                continue
            nodeid = str(record.get("nodeid") or "")
            if not nodeid:
                continue
            if "when" not in record or record.get("when") == "call":
                call_counts[nodeid] = call_counts.get(nodeid, 0) + 1
            effective = _phase_effective_outcome(record, map_report_record_outcome(record))
            if effective is not None and _trace_outcome_is_higher(
                effective, sidecar_logical_outcomes.get(nodeid)
            ):
                sidecar_logical_outcomes[nodeid] = effective
    return _ArtifactAssociation(
        enforce=True,
        known_nodeids=frozenset(known_nodeids),
        known_files=frozenset(known_files),
        logical_outcomes=logical_outcomes,
        call_counts=call_counts,
        sidecar_logical_outcomes=sidecar_logical_outcomes,
        known_called_functions=_called_functions_from_payload(payload),
        inventory_complete=_inventory_complete(summary, units),
        owns_sidecars=not _summary_owns_no_sidecars(payload),
        log_of_another_run=log_of_another_run,
        selected_snapshot=selected_snapshot,
    )


def _compliance_notes_from_report_jsonl(
    jsonl_path: Path,
    association: _ArtifactAssociation | None = None,
    mismatches: list[dict[str, str]] | None = None,
) -> list[dict[str, str]]:
    notes: list[dict[str, str]] = []
    seen: set[tuple[tuple[str, str], ...]] = set()
    # Binary-safe per-line decode via the shared report-log iterator:
    # an undecodable or unparseable line is skipped and never poisons
    # neighboring lines, exactly like the trace counter reader.
    for record in iter_report_log_records(jsonl_path):
        if record.get("$report_type", "TestReport") != "TestReport":
            continue
        if association is not None:
            reason = association.refusal(record)
            if reason is not None:
                _append_mismatch(mismatches, reason, str(record.get("nodeid") or ""))
                continue
        nodeid = str(record.get("nodeid", ""))
        for note in _compliance_notes_from_user_properties(
            record.get("user_properties"),
            nodeid=nodeid,
        ):
            _append_unique_compliance_note(notes, seen, note)
    return notes


def _unit_diagnostics(
    results_path: Path,
    payload: Mapping[str, Any] | None = None,
) -> tuple[list[dict[str, str]], list[dict[str, str]]]:
    """Surface harness-error and incomplete-unit facts excluded from credit.

    Excluding a unit's invented coverage must not hide why it was
    excluded: harness diagnostics and incomplete dispositions are
    reported separately so a reader can still see them. A pre-read
    selected summary may be passed; otherwise the file is read here.
    """
    harness_errors: list[dict[str, str]] = []
    incomplete_units: list[dict[str, str]] = []
    data = _json_mapping(results_path) if payload is None else payload
    if data is None or data.get("kind") != "test-run":
        return harness_errors, incomplete_units
    units = data.get("units")
    if not isinstance(units, list):
        return harness_errors, incomplete_units
    for unit in units:
        if not isinstance(unit, Mapping):
            continue
        target = str(unit.get("target", ""))
        status = str(unit.get("status", ""))
        if unit.get("incomplete") is True:
            incomplete_units.append({"target": target, "status": status})
        rows = unit.get("tests")
        unit_harness_rows = [
            row
            for row in (rows if isinstance(rows, list) else [])
            if isinstance(row, Mapping) and row.get("evidence_type") == "harness"
        ]
        for row in unit_harness_rows:
            entry = {
                "target": target,
                "nodeid": str(row.get("nodeid") or target),
                "outcome": "error",
            }
            longrepr = row.get("longrepr")
            if isinstance(longrepr, str) and longrepr:
                entry["longrepr"] = longrepr
            harness_errors.append(entry)
        if unit.get("harness_error") is True and not unit_harness_rows:
            harness_errors.append({"target": target, "nodeid": target, "outcome": "error"})
    return harness_errors, incomplete_units


def _load_artifact_compliance_notes(
    results_path: Path,
    association: _ArtifactAssociation | None = None,
    mismatches: list[dict[str, str]] | None = None,
    payload: Mapping[str, Any] | None = None,
    selected_snapshot: _SelectedFileSnapshot | None = None,
    fused_log: dict[str, Any] | None = None,
) -> list[dict[str, str]]:
    notes: list[dict[str, str]] = []
    seen: set[tuple[tuple[str, str], ...]] = set()

    data = _json_mapping(results_path) if payload is None else payload
    if data is not None:
        for note in _compliance_notes_from_results_payload(data):
            _append_unique_compliance_note(notes, seen, note)
    if association is None:
        association = _resolve_artifact_association(results_path, data, selected_snapshot)
    effective_snapshot = selected_snapshot
    if effective_snapshot is None:
        effective_snapshot = getattr(association, "selected_snapshot", None)

    if association.log_of_another_run:
        _append_mismatch(mismatches, "sidecar_of_another_run")
        return notes
    sidecar_log = _sidecar_path(results_path, "report.jsonl", effective_snapshot)
    if not _is_same_selected_file(sidecar_log, results_path, effective_snapshot):
        if fused_log is not None and fused_log.get("streamed"):
            # The trace-counts pass already streamed this log under the
            # same association; reuse its ordered notes (payload notes
            # above keep their first position via the shared dedup).
            for note in fused_log.get("notes", []):
                _append_unique_compliance_note(notes, seen, note)
        else:
            for note in _compliance_notes_from_report_jsonl(sidecar_log, association, mismatches):
                _append_unique_compliance_note(notes, seen, note)

    return notes


def _rv_trace_from_user_properties(user_properties: Any) -> list[Mapping[str, Any]]:
    if not isinstance(user_properties, list):
        return []
    for prop in user_properties:
        if not isinstance(prop, (list, tuple)) or len(prop) != 2:
            continue
        name, value = prop
        if not isinstance(name, str):
            continue
        if name not in {"pkcs11_rv_trace", "pkcs11_rv_trace_compact"}:
            continue
        if isinstance(value, list):
            return [entry for entry in value if isinstance(entry, Mapping)]
    return []


def _counts_from_report_jsonl(
    jsonl_path: Path,
    association: _ArtifactAssociation | None = None,
    mismatches: list[dict[str, str]] | None = None,
    notes_out: list[dict[str, str]] | None = None,
) -> dict[str, dict[str, int]] | None:
    """Count traced functions once per logical testcase and retained attempt.

    The trace is attached to teardown (and mirrored onto call-phase
    failure reports) by design, so counting every traced phase separately
    turns one skipped test into a pass and one failure into a failure
    plus a pass. Instead, mirror the writer's phase normalization
    (core/_report_records): a non-call pass is ignored as an outcome but
    retained as evidence of which functions the testcase touched, and
    the testcase's logical outcome (strongest phase outcome wins) is
    associated once per function it touched, per attempt established by
    preceding IsolatedUnitReport markers, namespaced by SessionStart
    and SessionFinish scope so independent sessions for the same node
    never merge (the counter reader in ``core._jsonl_extract`` scopes
    the same way, including its fail-closed segmentation on malformed
    framing: a damaged or non-object line, or a present-but-non-string
    ``$report_type``, closes the current segment exactly like an intact
    boundary, so an earlier failure never carries into later functions).
    Records without a nodeid keep the historical per-record legacy path:
    they cannot be grouped, and grouping all missing IDs under one key
    would fabricate a testcase.
    """
    counts: dict[str, dict[str, int]] = {}
    _fused_notes_seen: set[tuple[tuple[str, str], ...]] = set()
    logical_outcomes: dict[tuple[str, int | None, int], str] = {}
    touched: dict[tuple[str, int | None, int], set[str]] = {}
    current_attempt: int | None = None
    session_scope = 0

    def _open_segment() -> None:
        # A new segment begins; later records key into it and never
        # inherit an earlier segment's verdict. Fail-closed opener for
        # broken boundaries (a boundary may have stood where the
        # damage is), exactly like the extractor's segment opener;
        # intact SessionStart/SessionFinish markers segment inline
        # below with the same effect.
        nonlocal current_attempt, session_scope
        session_scope += 1
        current_attempt = None

    for record in iter_report_log_records(jsonl_path, on_invalid=_open_segment):
        report_type = record.get("$report_type", "TestReport")
        if not isinstance(report_type, str):
            # Present-but-malformed framing (JSON null, a number, a
            # list, ...): a session boundary may have been destroyed
            # here. Fail closed with a fresh segment; the record
            # itself is skipped. A MISSING key keeps the legacy
            # TestReport reading above (no split: keyless TestReports
            # are ordinary records, not damage).
            _open_segment()
            continue
        if report_type == "SessionStart":
            session_scope += 1
            current_attempt = None
            continue
        if report_type == "SessionFinish":
            # Finish-closed, exactly like the extractor: records after an
            # intact SessionFinish start a fresh segment, so a prior
            # segment's verdict never carries onto functions touched only
            # later. Finish+Start still splits; no-Finish streams group
            # exactly as before.
            session_scope += 1
            current_attempt = None
            continue
        if report_type == "IsolatedUnitReport":
            target, attempt = marker_attempt_scope(record)
            current_attempt = attempt if target else None
            continue
        if report_type != "TestReport":
            continue
        if association is not None:
            reason = association.refusal(record)
            if reason is not None:
                _append_mismatch(mismatches, reason, str(record.get("nodeid") or ""))
                continue
        if notes_out is not None:
            # Fused notes pass: identical acceptance to the standalone
            # notes reader (same shared iterator, same refusal gate),
            # collected in encounter order with ordered dedup.
            for note in _compliance_notes_from_user_properties(
                record.get("user_properties"),
                nodeid=str(record.get("nodeid", "")),
            ):
                _append_unique_compliance_note(notes_out, _fused_notes_seen, note)
        trace = _rv_trace_from_user_properties(record.get("user_properties"))
        nodeid = str(record.get("nodeid") or "")
        mapped = map_report_record_outcome(record)
        if not nodeid:
            for entry in trace:
                fn = entry.get("fn")
                if not isinstance(fn, str) or not fn.startswith("C_"):
                    continue
                if association is not None and association.function_is_inconsistent(fn):
                    _append_mismatch(mismatches, "inconsistent_function_report_record", "")
                    continue
                _add_outcome(_counts_for_base(counts, fn), mapped)
            continue
        key = (_fold_nodeid(nodeid), current_attempt, session_scope)
        for entry in trace:
            fn = entry.get("fn")
            if isinstance(fn, str) and fn.startswith("C_"):
                if association is not None and association.function_is_inconsistent(fn):
                    _append_mismatch(mismatches, "inconsistent_function_report_record", nodeid)
                    continue
                touched.setdefault(key, set()).add(fn)
        effective = _phase_effective_outcome(record, mapped)
        if effective is None:
            continue
        if _trace_outcome_is_higher(effective, logical_outcomes.get(key)):
            logical_outcomes[key] = effective
    for key, functions in touched.items():
        outcome = logical_outcomes.get(key)
        if outcome is None:
            continue
        for fn in functions:
            _add_outcome(_counts_for_base(counts, fn), outcome)
    return counts or None


def _load_observed_function_coverage(
    results_path: Path,
    association: _ArtifactAssociation | None = None,
    mismatches: list[dict[str, str]] | None = None,
    payload: Mapping[str, Any] | None = None,
    selected_snapshot: _SelectedFileSnapshot | None = None,
    fused_log: dict[str, Any] | None = None,
) -> dict[str, dict[str, int]] | None:
    """Load observed C_* coverage from results/coverage/report-log artifacts.

    Coverage embedded in the selected summary wins over a sibling
    ``coverage.json`` copy: the writer embeds the same coverage it writes
    as the sidecar, so a differing sibling is another run's evidence and
    is ignored (recorded as a mismatch when a list is supplied). The
    sibling is only consulted when the summary carries no embedded
    coverage mapping at all. A summary that by content owns no
    sidecars (see ``_summary_owns_no_sidecars``) borrows neither the
    sibling coverage nor the report stream. A pre-read selected summary
    may be passed; otherwise the file is read here.
    """
    observed: dict[str, dict[str, int]] = {}

    data = _json_mapping(results_path) if payload is None else payload
    embedded_present = False
    embedded_counts: dict[str, dict[str, int]] | None = None
    if data is not None:
        coverage = _coverage_mapping_from_payload(data)
        if coverage is not None:
            embedded_present = True
            embedded_counts = _counts_from_coverage_payload(coverage)
            if embedded_counts:
                observed.update(embedded_counts)

    if association is None:
        association = _resolve_artifact_association(results_path, data, selected_snapshot)
    effective_snapshot = selected_snapshot
    if effective_snapshot is None:
        effective_snapshot = getattr(association, "selected_snapshot", None)
    if association.log_of_another_run:
        _append_mismatch(mismatches, "sidecar_of_another_run")
        return observed or None
    if not association.owns_sidecars:
        # A refused (or unit-less) summary owns no fixed-name siblings:
        # the coverage/report sidecars beside it are a prior run's
        # evidence. Coverage embedded in the selected file itself was
        # already honored above; nothing is borrowed from beside it.
        _append_mismatch(mismatches, "refused_summary_sidecar")
        return observed or None

    sibling_path = _sidecar_path(results_path, "coverage.json", effective_snapshot)
    if not _is_same_selected_file(sibling_path, results_path, effective_snapshot):
        sibling_coverage = _json_mapping(sibling_path)
        if sibling_coverage is not None:
            coverage = _coverage_mapping_from_payload(sibling_coverage)
            if coverage is not None:
                sibling_counts = _counts_from_coverage_payload(coverage)
                if embedded_present:
                    if sibling_counts and sibling_counts != embedded_counts:
                        _append_mismatch(mismatches, "coverage_sibling_ignored")
                elif sibling_counts:
                    observed.update(sibling_counts)

    sidecar_log = _sidecar_path(results_path, "report.jsonl", effective_snapshot)
    if not _is_same_selected_file(sidecar_log, results_path, effective_snapshot):
        fused_notes = fused_log.setdefault("notes", []) if fused_log is not None else None
        report_counts = _counts_from_report_jsonl(
            sidecar_log, association, mismatches, notes_out=fused_notes
        )
        if fused_log is not None:
            fused_log["streamed"] = True
        for name, row in (report_counts or {}).items():
            # The trace says what the tests found, the coverage how many calls there were.
            calls = observed.get(name, {}).get("tests")
            observed[name] = row if calls is None else {**row, "calls": calls}

    return observed or None


#: The states of a function for which nothing says what a test found.
_WITHOUT_TESTS = frozenset({"CALLED", "NOT_TESTED", "UNKNOWN"})


def _count_tested(functions: Mapping[str, Mapping[str, Any]]) -> int:
    untested = {*_WITHOUT_TESTS, "SKIP"}
    return sum(1 for row in functions.values() if row["status"] not in untested)


def _row_without_tests(status: str, calls: int | None) -> dict[str, Any]:
    """The row of a function for which nothing says what the tests found."""
    return {"status": status, "calls": calls, "tests": None, **dict.fromkeys(_OUTCOME_COLUMNS)}


def _classify_functions_from_observed_coverage(
    observed_function_counts: Mapping[str, Mapping[str, int]],
    *,
    incomplete: bool = False,
) -> dict[str, dict[str, Any]]:
    """Classify functions from observed C_* calls, not filename keywords.

    Coverage only counts calls. Without a trace nothing says which tests made them, so such
    a function is ``CALLED`` and its numbers of tests are None. With ``incomplete`` coverage
    a function without a recorded call may have been called: ``UNKNOWN``.
    """
    result: dict[str, dict[str, Any]] = {}

    for func_name in STANDARD_FUNCTIONS:
        raw_counts = observed_function_counts.get(func_name)
        totals = _empty_test_counts()
        if raw_counts is not None:
            for key in _OUTCOME_KEYS:
                totals[key] = _count_value(raw_counts.get(key))
            explicit_tests = _count_value(raw_counts.get("tests"))
            outcome_total = sum(totals[key] for key in _OUTCOME_KEYS)
            totals["tests"] = max(explicit_tests, outcome_total)
            if not outcome_total and totals["tests"]:
                result[func_name] = _row_without_tests("CALLED", totals["tests"])
                continue
        elif incomplete:
            result[func_name] = _row_without_tests("UNKNOWN", None)
            continue

        result[func_name] = {
            "status": _status_from_counts(totals),
            "calls": 0 if raw_counts is None else raw_counts.get("calls"),
            "tests": totals["tests"],
            "passed": totals["passed"],
            "failed": totals["failed"],
            "skipped": totals["skipped"],
            "xfailed": totals["xfailed"],
            "xpassed": totals["xpassed"],
            "error": totals["error"],
            "crashed": totals["crashed"],
            "timeout": totals["timeout"],
        }

    return result


def _lost_its_calls(
    payload: Mapping[str, Any] | None, test_counts: Mapping[str, Mapping[str, int]]
) -> bool:
    """Whether a process that ran tests ended early: it saves its calls only at its end."""
    if _summary_owns_no_sidecars(payload) or not any(
        _ckr_executed_count(counts) for counts in test_counts.values()
    ):
        return False
    raw = (payload or {}).get("units")
    units = [unit for unit in raw if isinstance(unit, Mapping)] if isinstance(raw, list) else []
    summary = (payload or {}).get("summary")
    return run_is_incomplete(summary if isinstance(summary, Mapping) else {}, units) or any(
        unit.get("status") == "crashed" for unit in units
    )


def _classify_functions(
    test_counts: dict[str, dict[str, int]],
) -> dict[str, dict[str, Any]]:
    """Classify each standard function based on test results."""
    result: dict[str, dict[str, Any]] = {}

    for func_name in STANDARD_FUNCTIONS:
        keywords = _FUNCTION_KEYWORDS.get(func_name, [])
        totals = _empty_test_counts()

        # fw#123 misuse 2: keywords overlap ("test_interface" is a substring
        # of "test_interface_negotiation"), so one file can match several.
        # Each file's counts apply once per function, never per keyword.
        seen: set[str] = set()
        for keyword in keywords:
            for file_base, cnts in test_counts.items():
                if keyword in file_base and file_base not in seen:
                    seen.add(file_base)
                    for key in _OUTCOME_KEYS:
                        totals[key] += cnts.get(key, 0)

        total_tests = sum(totals[key] for key in _OUTCOME_KEYS)
        status = _status_from_counts(totals)

        result[func_name] = {
            "status": status,
            "calls": None,
            "tests": total_tests,
            "passed": totals["passed"],
            "failed": totals["failed"],
            "skipped": totals["skipped"],
            "xfailed": totals["xfailed"],
            "xpassed": totals["xpassed"],
            "error": totals["error"],
            "crashed": totals["crashed"],
            "timeout": totals["timeout"],
        }

    return result


def _ckr_test_base_for_spec(attr_name: str) -> str:
    return f"test_{attr_name.lower()}"


def _ckr_executed_count(counts: Mapping[str, int]) -> int:
    """Executed cases recorded for one file (skips never execute)."""
    return sum(
        _count_value(counts.get(key))
        for key in ("passed", "failed", "xfailed", "xpassed", "error", "crashed", "timeout")
    )


def _ckr_coverage_summary(
    test_counts: Mapping[str, Mapping[str, int]] | None = None,
) -> dict[str, int]:
    """Count CKR spec expectations and tested coverage.

    ``untestable`` honors each expectation's catalog ``testable`` flag
    (``testable=False`` conditions need NULL-pointer/C-memory semantics
    this harness cannot exercise), so the partition
    ``tested + untested + untestable == total_specs`` always holds.

    ``tested`` is an executed-count-capped family reach, not proof that
    distinct catalog conditions ran: one executed case in a family file
    can credit at most one spec, however large the family. The uncapped
    legacy number (every testable entry of a family with any executed
    case) is reported separately as ``family_reach`` and must never be
    read as checks executed. Exact per-condition coverage needs stable
    catalog keys recorded where each expectation is evaluated; until
    that evidence exists, ``tested`` stays a conservative proxy.
    """
    try:
        from pkcs11_check.testcases.ckr import _ckr_spec
    except ImportError:
        return {"total_specs": 0, "tested": 0, "untestable": 0, "untested": 0, "family_reach": 0}

    total = 0
    tested = 0
    untestable = 0
    family_reach = 0
    for attr_name in dir(_ckr_spec):
        attr = getattr(_ckr_spec, attr_name)
        if isinstance(attr, dict) and attr_name.startswith("CKR_"):
            total += len(attr)
            testable_entries = 0
            for _key, expectation in attr.items():
                if getattr(expectation, "testable", True) is False or getattr(
                    expectation, "untestable", False
                ):
                    untestable += 1
                    continue
                testable_entries += 1
            if test_counts is None:
                continue
            file_counts = test_counts.get(_ckr_test_base_for_spec(attr_name))
            if file_counts is None:
                continue
            executed = _ckr_executed_count(file_counts)
            if executed > 0:
                family_reach += testable_entries
                tested += min(testable_entries, executed)
    # fw#123 misuse 1: with no results there is no evidence, so tested stays
    # zero (every testable item reports untested). The old None-only loop
    # counted each testable spec as tested, exporting 100% coverage
    # without a single supplied test result.
    if test_counts is not None:
        tested = min(tested, max(total - untestable, 0))

    return {
        "total_specs": total,
        "tested": tested,
        "untestable": untestable,
        "untested": max(total - untestable - tested, 0),
        "family_reach": family_reach,
    }


def _compliance_notes_list() -> list[dict[str, str]]:
    """Serialize collected compliance notes."""
    notes: list[ComplianceNote] = get_notes()
    result: list[dict[str, str]] = []
    for n in notes:
        result.append(
            {
                "description": n.description,
                "level": n.level.value,
                "reference": n.reference,
                "test_id": n.test_id,
            }
        )
    return result


def _merge_compliance_notes(
    process_notes: list[dict[str, str]],
    artifact_notes: list[dict[str, str]],
) -> list[dict[str, str]]:
    notes: list[dict[str, str]] = []
    seen: set[tuple[tuple[str, str], ...]] = set()
    for note in [*process_notes, *artifact_notes]:
        _append_unique_compliance_note(notes, seen, note)
    return notes


def collect_compliance_module_probe(
    module_path: str, interface: str, slot_index: int = 0
) -> dict[str, Any]:
    """Load the module and collect the plain-data probe a report needs.

    Top-level (picklable) so the CLI can run it in a spawned child: native
    module code must not be able to take down the parent process (H-11). The
    returned dict is JSON-serializable and accepted as ``module_probe`` by
    :func:`generate_report`.
    """
    from pkcs11_check.core.loader import load_module
    from pkcs11_check.core.module_end import to_close

    module = to_close(load_module(Path(module_path), interface=interface))
    return {
        "interface_version": getattr(module, "interface_version", "2.40"),
        **_collect_mechanisms(module, slot_index=slot_index).as_probe(),
    }


def unknown_module_probe(error: str) -> dict[str, Any]:
    """The probe of a module that gave no answer: what a run found is still reported."""
    unknown = {name: "ERROR" for name in STANDARD_MECHANISMS}
    return {"interface_version": "unknown", **_MechanismProbe(unknown, error).as_probe()}


def generate_report(
    module_path: str,
    module: Any = None,
    test_results_path: Path | None = None,
    slot_index: int = 0,
    *,
    module_probe: Mapping[str, Any] | None = None,
    test_results_payload: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Generate a compliance report dictionary.

    Args:
        module_path: Path string of the PKCS#11 module.
        module: A loaded P11Module instance. Ignored when ``module_probe`` is
            given; required otherwise.
        test_results_path: Optional path to a JSON test results file
            (pytest-json-report or pkcs11-check isolated run format).
        slot_index: Slot requested for this report (default 0). Used with a
            live ``module`` for mechanism collection, and always recorded in
            the ``sources`` section against the saved run's selection.
        module_probe: Plain-data probe from :func:`collect_compliance_module_probe`
            (collected in an isolated child by the CLI). Preferred over a live
            module: callers holding untrusted native code must not pass it in.
        test_results_payload: Pre-read selected summary, used by every
            section instead of rereading ``test_results_path``. When
            omitted the file is read exactly once and shared the same
            way, so a mid-report replacement cannot mix versions.
            Requires ``test_results_path`` (the sidecar anchor and
            snapshot identity); a payload without a path is a
            ``ValueError``, never silently ignored caller data.

    Returns:
        A dictionary suitable for JSON serialization containing mechanism
        support, function coverage, CKR coverage, compliance notes, and
        aggregate scores.
    """
    if test_results_payload is not None and test_results_path is None:
        raise ValueError("test_results_payload requires test_results_path")
    if module_probe is not None:
        interface_version = str(module_probe.get("interface_version", "2.40"))
        mechanisms = dict(module_probe.get("mechanisms", {}))
        mechanisms_error = module_probe.get("mechanisms_error")
        other_mechanisms = module_probe.get("other_mechanisms")
    else:
        if module is None:
            raise TypeError("generate_report() requires module or module_probe")
        interface_version = getattr(module, "interface_version", "2.40")

        # Mechanism support
        probed = _collect_mechanisms(module, slot_index=slot_index)
        mechanisms, mechanisms_error = probed.mechanisms, probed.error
        other_mechanisms = None if probed.others is None else list(probed.others)

    # Function coverage from test results. The summary-to-sidecar
    # association is resolved once, before both count and note extraction,
    # so a later run's fixed-name sidecars cannot supply this run's evidence.
    test_counts: dict[str, dict[str, int]] | None = None
    artifact_association: _ArtifactAssociation | None = None
    artifact_mismatches: list[dict[str, str]] = []
    fused_log: dict[str, Any] = {}
    selected_summary: Mapping[str, Any] | None = None
    selected: Any = None
    selected_snapshot: _SelectedFileSnapshot | None = None
    have_selected = False
    functions_called: int | None = None
    functions_tested: int | None = None
    gap = ""
    if test_results_payload is not None and test_results_path is not None:
        selected = test_results_payload
        selected_summary = selected if isinstance(selected, Mapping) else None
        have_selected = True
        # A CLI-validated payload carries its read-time snapshot; a
        # caller-supplied payload is snapshotted now, at generation
        # entry, as the closest available read moment.
        selected_snapshot = getattr(selected, "selected_file_snapshot", None)
        if selected_snapshot is None:
            selected_snapshot = _snapshot_selected_file(test_results_path)
    elif test_results_path is not None:
        try:
            selected_present = test_results_path.exists()
        except OSError as exc:
            raise ValueError(f"cannot read results file {test_results_path}: {exc}") from exc
        if selected_present:
            # The selected summary is read exactly once: every section
            # below shares this payload, so a mid-report replacement
            # cannot mix versions. Its file identity (and each fixed-name
            # candidate's) is snapshotted at the read, so a later retarget
            # or replacement cannot change sidecar self-exclusion.
            selected = _loads_results_json(_read_results_text(test_results_path), test_results_path)
            selected_snapshot = _snapshot_selected_file(test_results_path)
            selected_summary = selected if isinstance(selected, Mapping) else None
            have_selected = True
    if have_selected and test_results_path is not None:
        test_counts = _counts_from_results_data(selected, source=test_results_path)
        artifact_association = _resolve_artifact_association(
            test_results_path, selected_summary, selected_snapshot
        )
        observed_function_counts = _load_observed_function_coverage(
            test_results_path,
            artifact_association,
            artifact_mismatches,
            selected_summary,
            selected_snapshot,
            fused_log,
        )
        coverage = _coverage_mapping_from_payload(selected_summary) if selected_summary else None
        gap = coverage_gap(coverage)
        if coverage is None and _lost_its_calls(selected_summary, test_counts):
            gap = "the results have no calls: a test process ended before it saved them"
        if observed_function_counts is not None:
            functions = _classify_functions_from_observed_coverage(
                observed_function_counts, incomplete=bool(gap)
            )
            functions_called = sum(1 for row in functions.values() if row["calls"] or row["tests"])
            if any(row["status"] not in _WITHOUT_TESTS for row in functions.values()):
                functions_tested = _count_tested(functions)
        elif coverage is None and gap:
            functions = _classify_functions_from_observed_coverage({}, incomplete=True)
        else:
            functions = _classify_functions(test_counts)
            functions_tested = _count_tested(functions)
            if _called_functions_from_payload(selected_summary) == frozenset() and not gap:
                functions_called = 0
    else:
        functions = {
            f: {
                "status": "NOT_TESTED",
                "calls": None,
                "tests": 0,
                "passed": 0,
                "failed": 0,
                "skipped": 0,
                "xfailed": 0,
                "xpassed": 0,
                "error": 0,
                "crashed": 0,
                "timeout": 0,
            }
            for f in STANDARD_FUNCTIONS
        }

    # CKR coverage
    ckr_coverage = _ckr_coverage_summary(test_counts)

    # Saved-run totals from the selected summary itself (additive;
    # None when the selected file carries no test-run summary).
    run_summary: dict[str, Any] | None = None
    if have_selected:
        run_summary = _run_summary_from_payload(selected_summary)

    # Compliance notes
    artifact_compliance_notes: list[dict[str, str]] = []
    harness_errors: list[dict[str, str]] = []
    incomplete_units: list[dict[str, str]] = []
    if have_selected and test_results_path is not None:
        artifact_compliance_notes = _load_artifact_compliance_notes(
            test_results_path,
            artifact_association,
            artifact_mismatches,
            selected_summary,
            selected_snapshot,
            fused_log,
        )
        harness_errors, incomplete_units = _unit_diagnostics(test_results_path, selected_summary)
    compliance_notes = _merge_compliance_notes(
        _compliance_notes_list(),
        artifact_compliance_notes,
    )

    # Aggregate scores
    mechs_supported = (
        None if mechanisms_error else sum(1 for v in mechanisms.values() if v == "SUPPORTED")
    )
    ckr_total = ckr_coverage["total_specs"]
    ckr_tested = ckr_coverage["tested"]
    ckr_pct = round(ckr_tested / ckr_total * 100, 1) if ckr_total > 0 else 0.0

    sources_payload: Mapping[str, Any] | None = None
    results_unavailable = False
    if have_selected:
        sources_payload = selected_summary
        results_unavailable = sources_payload is None
    elif test_results_path is not None:
        results_unavailable = True

    return {
        "module": module_path,
        "sources": _sources_section(
            sources_payload,
            module_path,
            slot_index,
            results_unavailable=results_unavailable,
        ),
        "interface_version": interface_version,
        "timestamp": datetime.now(UTC).isoformat(),
        "mechanisms": mechanisms,
        "mechanisms_error": mechanisms_error,
        "other_mechanisms": other_mechanisms,
        "functions": functions,
        "coverage_gap": gap or None,
        "run_summary": run_summary,
        "ckr_coverage": ckr_coverage,
        "compliance_notes": compliance_notes,
        "harness_errors": harness_errors,
        "incomplete_units": incomplete_units,
        "artifact_mismatches": artifact_mismatches,
        "aggregate": {
            "mechanisms_supported": mechs_supported,
            "mechanisms_total": len(STANDARD_MECHANISMS),
            "functions_called": functions_called,
            "functions_tested": functions_tested,
            "functions_total": len(STANDARD_FUNCTIONS),
            "ckr_coverage_pct": ckr_pct,
        },
    }


def generate_report_json(
    module_path: str,
    module: Any = None,
    test_results_path: Path | None = None,
    slot_index: int = 0,
    *,
    module_probe: Mapping[str, Any] | None = None,
    test_results_payload: Mapping[str, Any] | None = None,
) -> str:
    """Generate a compliance report as a JSON string.

    Convenience wrapper around :func:`generate_report`.
    """
    report = generate_report(
        module_path=module_path,
        module=module,
        test_results_path=test_results_path,
        slot_index=slot_index,
        module_probe=module_probe,
        test_results_payload=test_results_payload,
    )
    return json.dumps(report, indent=2)
