"""Conformance: C_Verify / C_VerifyFinal / C_Digest / C_EncryptFinal MUST
terminate the operation.

PKCS#11 v3.0/v3.1 makes the termination guarantee UNCONDITIONAL:
  - C_Verify / C_VerifyFinal: "A call to C_Verify[Final] always terminates the
    active verification operation" (whether it returns CKR_OK,
    CKR_SIGNATURE_INVALID, CKR_SIGNATURE_LEN_RANGE, CKR_ARGUMENTS_BAD, ...).
  - C_Digest: "A call to C_Digest always terminates the active digest operation
    unless it returns CKR_BUFFER_TOO_SMALL" (so with an adequate output buffer,
    any return code must terminate the op).

A provider that leaves the operation active after a rejection violates the spec:
the next C_*Init then returns CKR_OPERATION_ACTIVE.

Observed offenders fail on DIFFERENT operations / inputs, so we probe several:
  - verify: wrong-LENGTH sig -> CKR_SIGNATURE_LEN_RANGE, op left active (some modules);
  - verify: empty sig -> CKR_ARGUMENTS_BAD, op left active (some modules; terminates
    fine on CKR_SIGNATURE_INVALID);
  - verify AND digest: empty input -> CKR_ARGUMENTS_BAD, op left active (some modules;
    real-suite cascade observed in digest, test_acvp_hash SHA2-224 tc148,
    a 0-length message).

Under the shared module-scoped session this single dangling operation cascaded
CKR_OPERATION_ACTIVE onto thousands of unrelated tests; the harness now recovers
the shared session (see tests/test_operation_active_recovery.py) and THIS test
attributes the genuine provider bug to its source as a lifecycle
self-contradiction (the op returned a verdict, then did not honor termination).

Runs on a fresh function-scoped session so any operation a non-compliant provider
leaves dangling dies with the session.
"""

from __future__ import annotations

import ctypes
import hashlib
import hmac
from typing import Any, NamedTuple, NoReturn

import pytest

from pkcs11_check.classification import (
    Classification,
    fail_as,
    raise_for_record,
    record_as,
)
from pkcs11_check.raw.api import ckm_name
from pkcs11_check.raw.pack import PackedMechanism, mech_bytes, mech_gcm, mech_simple
from pkcs11_check.raw.recipes import (
    RSAUsage,
    _cancel_operation,
    cut_short,
    decrypt_single,
    destroy_quietly,
    encrypt_multipart,
    encrypt_single,
    import_dsa_public_key,
    import_secret_key,
    output_bytes,
    output_of,
    sign_recover_single,
    sign_single,
    to_ubyte_buf,
    verify_single,
)
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name, expect_rv
from pkcs11_check.raw.types_std import (
    CKA_DECRYPT,
    CKA_ENCRYPT,
    CKA_SIGN,
    CKA_TOKEN,
    CKA_VERIFY,
    CKF_DECRYPT,
    CKF_DIGEST,
    CKF_ENCRYPT,
    CKF_FIND_OBJECTS,
    CKF_MESSAGE_DECRYPT,
    CKF_MESSAGE_ENCRYPT,
    CKF_MESSAGE_SIGN,
    CKF_MESSAGE_VERIFY,
    CKF_SIGN,
    CKF_SIGN_RECOVER,
    CKF_VERIFY,
    CKF_VERIFY_RECOVER,
    CKK_GENERIC_SECRET,
    CKM,
    CKM_AES_CBC,
    CKM_AES_CBC_PAD,
    CKM_AES_GCM,
    CKM_DSA,
    CKM_DSA_SHA256,
    CKM_ECDSA,
    CKM_RSA_PKCS,
    CKM_SHA224,
    CKM_SHA256,
    CKM_SHA256_HMAC,
    CKM_SHA256_RSA_PKCS,
    CKM_SHA_1,
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_BUFFER_TOO_SMALL,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_KEY_SIZE_RANGE,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OK,
    CKR_OPERATION_ACTIVE,
    CKR_OPERATION_CANCEL_FAILED,
    CKR_OPERATION_NOT_INITIALIZED,
    CKR_SIGNATURE_INVALID,
    CKR_SIGNATURE_LEN_RANGE,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases._dsa_fixture import DSA_2048_G, DSA_2048_P, DSA_2048_Q
from pkcs11_check.testcases._key_pairs import KeyUse
from pkcs11_check.testcases._key_use import use_of_imported_key
from pkcs11_check.testcases._well_formed import judge_valid_request, judge_valid_start
from pkcs11_check.testcases.conftest import (
    assert_correct,
    classify_lifecycle_effect,
    classify_negative_rv,
    classify_refusal,
    gen_aes_key_or_xfail,
    gen_nist_keypair_or_xfail,
    gen_rsa_keypair_or_xfail,
    reject_or_classify,
    skip_if_not_implemented,
    skip_unless_create_object_supported,
    skip_unless_mechanism_flag,
    xfail_if_known_ckr,
)
from pkcs11_check.testcases.mechanism_catalog import MechEntry
from pkcs11_check.testcases.mechanism_helpers import (
    generate_key_for_encrypt,
    get_test_plaintext_bytes,
    make_mech_param_or_skip,
)

pytestmark = pytest.mark.key_is_a_means

# Crypto-operation rejection codes meaning "advertised but not operational" (an
# xfail, not a termination finding) when a multipart encrypt cannot run.
_ENCRYPT_RUNTIME_REJECT_RVS = (
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_GENERAL_ERROR,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OPERATION_NOT_INITIALIZED,
)

# A clean refusal to import the fixed HMAC key: the check could not be made.
_KEY_REJECT_RVS = (
    *_ENCRYPT_RUNTIME_REJECT_RVS,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_KEY_SIZE_RANGE,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
)


_DSA_RUNTIME_REJECT_RVS = (
    *_ENCRYPT_RUNTIME_REJECT_RVS,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_KEY_SIZE_RANGE,
)

# The published RFC 6979 A.2.2 example key. It protects nothing.
_DSA_PROBE_X = 0x69C7548C21D0DFEA6B9A51C9EAD4E27C33D3B3F180316E5BCAB92C933F0E4DBC

# AES-XTS does not support multipart on most implementations.
_CKK_AES_XTS_ID = 0
try:
    from pkcs11_check.raw.types_std import CKK_AES_XTS

    _CKK_AES_XTS_ID = int(CKK_AES_XTS)
except ImportError:
    pass


def _bad_sig_variants(good_sig: bytes, wrong_value_sig: bytes) -> list[tuple[str, bytes]]:
    """Malformations that should each be REJECTED -- and, per spec, each terminate
    the operation. Different non-compliant providers fail on different ones."""
    return [
        ("too-short", cut_short(good_sig, len(good_sig) - 1)),
        ("too-long", good_sig + b"\x00\x00"),
        ("empty", cut_short(good_sig, 0)),
        ("all-zero", bytes(len(good_sig))),
        ("wrong-value", wrong_value_sig),
    ]


def _accepted_signature(function: str, variant: str, mechanism: int, label: str) -> Classification:
    """Record a verification that said CKR_OK to a signature that is not valid."""
    return record_as(
        "accepted_invalid",
        kind="crypto",
        label=f"{label}: {function}({variant})",
        operation=function,
        mechanism=ckm_name(mechanism),
        expected=CKR_SIGNATURE_INVALID,
        actual=CKR_OK,
        summary=f"{label}: {function} accepted a wrong signature ({variant})",
    )


def _assert_verify_terminates(
    rs: Any,
    key: int,
    verify_mech: int,
    msg: bytes,
    good_sig: bytes,
    wrong_value_sig: bytes,
    label: str,
) -> None:
    """For each rejected-signature variant, assert C_Verify terminated the op.

    Fails on the FIRST variant that leaves the operation active (one offending
    malformation is enough to surface the spec violation). A variant that is accepted
    fails too, after the others were tried.
    """
    raw, sh = rs.raw, rs.sh
    mech = mech_simple(verify_mech)
    accepted: list[Classification] = []
    codes: list[int] = []
    for name, bad in _bad_sig_variants(good_sig, wrong_value_sig):
        expect_rv(raw.C_VerifyInit(sh, mech.byref(), key), CKR_OK)
        rv = int(raw.C_Verify(sh, to_ubyte_buf(msg), len(msg), to_ubyte_buf(bad), len(bad)))
        if rv == CKR_OK:
            accepted.append(_accepted_signature("C_Verify", name, verify_mech, label))
            continue
        codes.append(rv)
        rv2 = int(raw.C_VerifyInit(sh, mech.byref(), key))
        if rv2 == CKR_OPERATION_ACTIVE:
            _cancel_operation(
                raw, sh, int(CKF_VERIFY)
            )  # tidy (best-effort; session is closed after the test anyway)
            classify_lifecycle_effect(
                label_tells_all=True,
                claimed_success=True,  # C_Verify returned a verdict (op complete per spec)
                effect_observed=True,  # yet a verify op is still active
                label=(
                    f"{label}: C_Verify({name}) returned {ckr_name(rv)} but left the verify "
                    f"operation active (next C_VerifyInit -> CKR_OPERATION_ACTIVE) -- the spec "
                    f"requires C_Verify to ALWAYS terminate the active verification operation"
                ),
            )
            return  # unreachable: classify_lifecycle_effect raised
        # Terminated correctly. rv2 started a fresh verify op -> complete it so the
        # next variant's C_VerifyInit starts clean.
        if rv2 == CKR_OK:
            raw.C_Verify(sh, to_ubyte_buf(msg), len(msg), to_ubyte_buf(bad), len(bad))
        else:
            _cancel_operation(raw, sh, int(CKF_VERIFY))
    if accepted:
        raise_for_record(accepted[0])
    for rv in codes:
        classify_refusal(
            rv,
            label=f"{label}: C_Verify",
            allow_ok=True,
            operation="C_Verify",
            mechanism=ckm_name(verify_mech),
        )
    # Every probed rejection terminated the operation -> spec-compliant.


def test_c_verify_terminates_after_rejected_rsa_signature(p11_raw_session: Any) -> None:
    """RSA PKCS#1 v1.5: a rejected C_Verify must leave no active operation."""
    rs = p11_raw_session
    if not rs.has_mechanism("SHA256_RSA_PKCS"):
        pytest.skip("SHA256_RSA_PKCS not supported by module")
    pub, priv = gen_rsa_keypair_or_xfail(rs, 2048, KeyUse.SIGN)
    try:
        msg = b"pkcs11-check operation-termination conformance probe"
        good_sig = sign_single(rs.raw, rs.sh, priv, CKM_SHA256_RSA_PKCS, msg)
        # structurally valid, wrong hash -> typically CKR_SIGNATURE_INVALID
        wrong = sign_single(rs.raw, rs.sh, priv, CKM_SHA256_RSA_PKCS, b"a different message")
        _assert_verify_terminates(rs, pub, CKM_SHA256_RSA_PKCS, msg, good_sig, wrong, "RSA")
    finally:
        destroy_quietly(rs.raw, rs.sh, pub)
        destroy_quietly(rs.raw, rs.sh, priv)


def test_c_verify_terminates_after_rejected_ecdsa_signature(p11_raw_session: Any) -> None:
    """ECDSA: a rejected C_Verify must leave no active operation."""
    rs = p11_raw_session
    if not rs.has_mechanism("ECDSA"):
        pytest.skip("ECDSA not supported by module")
    pub, priv = gen_nist_keypair_or_xfail(rs)
    try:
        # CKM_ECDSA (raw) signs the message hash directly; no curve is too small for 32 bytes.
        digest = hashlib.sha256(b"pkcs11-check operation-termination conformance probe").digest()
        good_sig = sign_single(rs.raw, rs.sh, priv, CKM_ECDSA, digest)
        wrong = sign_single(rs.raw, rs.sh, priv, CKM_ECDSA, hashlib.sha256(b"different").digest())
        _assert_verify_terminates(rs, pub, CKM_ECDSA, digest, good_sig, wrong, "ECDSA")
    finally:
        destroy_quietly(rs.raw, rs.sh, pub)
        destroy_quietly(rs.raw, rs.sh, priv)


def _dsa_probe_signature() -> bytes:
    """RFC 6979 A.2.2: DSA 2048/256, SHA-256, message "sample"."""
    return bytes.fromhex(
        "eace8bdbbe353c432a795d9ec556c6d021f7a03f42c36e9bc87e4ac7932cc809"
        "7081e175455f9247b812b74583e9e94f9ea79bd640dc962533b0680793a38d53"
    )


def test_c_verify_terminates_after_rejected_dsa_signature(p11_raw_session: Any) -> None:
    """DSA 2048/256: a rejected C_Verify must leave no active operation.

    Uses the published RFC 6979 key and signature, so a module that only
    verifies DSA is probed too.
    """
    rs = p11_raw_session
    msg = b"sample"
    if rs.has_mechanism("DSA_SHA256"):
        mechanism = CKM_DSA_SHA256
    elif rs.has_mechanism("DSA"):
        # CKM_DSA takes the message hash directly.
        mechanism, msg = CKM_DSA, hashlib.sha256(msg).digest()
    else:
        pytest.skip("DSA not supported by module")
    skip_unless_create_object_supported(rs)
    p, g = int.from_bytes(DSA_2048_P, "big"), int.from_bytes(DSA_2048_G, "big")
    try:
        pub = import_dsa_public_key(
            rs.raw,
            rs.sh,
            prime=DSA_2048_P,
            subprime=DSA_2048_Q,
            base_g=DSA_2048_G,
            value=pow(g, _DSA_PROBE_X, p).to_bytes(len(DSA_2048_P), "big"),
            attrs={CKA_VERIFY: True},
        )
    except CkrAssertionError as exc:
        reject_or_classify(exc, (), label="DSA:key-import (termination probe)", kind="lifecycle")
        return
    try:
        good_sig = _dsa_probe_signature()
        wrong = good_sig[:-1] + bytes([good_sig[-1] ^ 1])
        with use_of_imported_key("DSA public key"):
            _assert_verify_terminates(rs, pub, mechanism, msg, good_sig, wrong, "DSA")
    except CkrAssertionError as exc:
        xfail_if_known_ckr(
            exc, _DSA_RUNTIME_REJECT_RVS, "DSA: advertised verification is not operational"
        )
        raise
    finally:
        destroy_quietly(rs.raw, rs.sh, pub)


def _assert_verify_final_terminates(
    rs: Any,
    key: int,
    verify_mech: int,
    chunks: list[bytes],
    good_sig: bytes,
    wrong_value_sig: bytes,
    label: str,
) -> None:
    """Multipart analogue of `_assert_verify_terminates`.

    For each rejected-signature variant, C_VerifyInit + C_VerifyUpdate(chunks) +
    C_VerifyFinal(bad) must leave NO active operation. Fails on the first variant
    that leaves the verify operation active, and also if a variant is accepted.
    """
    raw, sh = rs.raw, rs.sh
    mech = mech_simple(verify_mech)
    accepted: list[Classification] = []
    codes: list[int] = []
    for name, bad in _bad_sig_variants(good_sig, wrong_value_sig):
        expect_rv(raw.C_VerifyInit(sh, mech.byref(), key), CKR_OK)
        for chunk in chunks:
            expect_rv(raw.C_VerifyUpdate(sh, to_ubyte_buf(chunk), len(chunk)), CKR_OK)
        rv = int(raw.C_VerifyFinal(sh, to_ubyte_buf(bad), len(bad)))
        if rv == CKR_OK:
            accepted.append(_accepted_signature("C_VerifyFinal", name, verify_mech, label))
            continue
        codes.append(rv)
        rv2 = int(raw.C_VerifyInit(sh, mech.byref(), key))
        if rv2 == CKR_OPERATION_ACTIVE:
            _cancel_operation(raw, sh, int(CKF_VERIFY))  # tidy; session closed after the test
            classify_lifecycle_effect(
                label_tells_all=True,
                claimed_success=True,  # C_VerifyFinal returned a verdict (op complete per spec)
                effect_observed=True,  # yet a verify op is still active
                label=(
                    f"{label}: C_VerifyFinal({name}) returned {ckr_name(rv)} but left the verify "
                    f"operation active (next C_VerifyInit -> CKR_OPERATION_ACTIVE) -- the spec "
                    f"requires C_VerifyFinal to ALWAYS terminate the active verification operation"
                ),
            )
            return  # unreachable: classify_lifecycle_effect raised
        # Terminated correctly. rv2 started a fresh verify op -> complete it so the
        # next variant's C_VerifyInit starts clean.
        if rv2 == CKR_OK:
            for chunk in chunks:
                raw.C_VerifyUpdate(sh, to_ubyte_buf(chunk), len(chunk))
            raw.C_VerifyFinal(sh, to_ubyte_buf(bad), len(bad))
        else:
            _cancel_operation(raw, sh, int(CKF_VERIFY))
    if accepted:
        raise_for_record(accepted[0])
    for rv in codes:
        classify_refusal(
            rv,
            label=f"{label}: C_VerifyFinal",
            allow_ok=True,
            operation="C_VerifyFinal",
            mechanism=ckm_name(verify_mech),
        )


def test_c_verify_final_terminates_after_rejected_signature(p11_raw_session: Any) -> None:
    """Multipart RSA PKCS#1 v1.5: a rejected C_VerifyFinal must leave no active op.

    The multipart analogue of test_c_verify_terminates_after_rejected_rsa_signature.
    PKCS#11 ("Functions for verifying signatures and MACs", C_VerifyFinal): "A call
    to C_VerifyFinal always terminates the active verification operation" -- including
    a wrong-LENGTH signature (CKR_SIGNATURE_LEN_RANGE), which some modules' verify_final
    leave dangling exactly as their single-shot verify() does.
    """
    rs = p11_raw_session
    if not rs.has_mechanism("SHA256_RSA_PKCS"):
        pytest.skip("SHA256_RSA_PKCS not supported by module")
    pub, priv = gen_rsa_keypair_or_xfail(rs, 2048, KeyUse.SIGN)
    try:
        msg = b"pkcs11-check multipart verify-final termination conformance probe"
        chunks = [msg[: len(msg) // 2], msg[len(msg) // 2 :]]
        good_sig = sign_single(rs.raw, rs.sh, priv, CKM_SHA256_RSA_PKCS, msg)
        wrong = sign_single(rs.raw, rs.sh, priv, CKM_SHA256_RSA_PKCS, b"a different message")
        _assert_verify_final_terminates(
            rs, pub, CKM_SHA256_RSA_PKCS, chunks, good_sig, wrong, "RSA"
        )
    finally:
        destroy_quietly(rs.raw, rs.sh, pub)
        destroy_quietly(rs.raw, rs.sh, priv)


# Digest mechanisms to try, in preference order (first advertised one is used).
_DIGEST_MECHS: tuple[tuple[str, int], ...] = (
    ("SHA256", CKM_SHA256),
    ("SHA224", CKM_SHA224),
    ("SHA_1", CKM_SHA_1),
)


_ABANDONED = bytes(range(16))  # one whole AES block, so that a cipher can keep it


def _fail_not_cancelled(label: str, function: str, mechanism: str | None, effect: str) -> NoReturn:
    fail_as(
        "self_contradiction",
        kind="lifecycle",
        label=label,
        operation=function,
        mechanism=None if mechanism is None else f"CKM_{mechanism}",
        inherit_mechanism=mechanism is not None,
        summary=f"{label} returned CKR_OK, but {effect}",
    )


def _finish_active_digest(raw: Any, sh: int) -> None:
    out = (ctypes.c_ubyte * 64)()
    out_len = ctypes.c_ulong(64)
    raw.C_DigestFinal(sh, out, ctypes.byref(out_len))


def test_digest_init_null_mechanism_cancels_active_digest(
    p11_raw_session: Any, p11_interface_version: str
) -> None:
    """On v3+ interfaces, C_DigestInit(NULL) is an operation-cancel path."""
    if p11_interface_version == "2.40":
        pytest.skip("cancelling with a NULL mechanism needs an interface of v3.0 or later")
    rs = p11_raw_session
    for name, digest_mech in _DIGEST_MECHS:
        if not rs.has_mechanism(name):
            continue
        mech = mech_simple(digest_mech)
        expect_rv(rs.raw.C_DigestInit(rs.sh, mech.byref()), CKR_OK)
        label = f"{name}: C_DigestInit(NULL) for an active digest operation"
        rv = int(rs.raw.C_DigestInit(rs.sh, None))
        if rv != CKR_OK:
            _finish_active_digest(rs.raw, rs.sh)
            classify_negative_rv(
                rv,
                (CKR_OPERATION_CANCEL_FAILED,),
                label=label,
                operation="C_DigestInit",
                mechanism=f"CKM_{name}",
            )
            return
        after = int(rs.raw.C_DigestUpdate(rs.sh, to_ubyte_buf(_ABANDONED), len(_ABANDONED)))
        if after == CKR_OK:
            _finish_active_digest(rs.raw, rs.sh)
            _fail_not_cancelled(label, "C_DigestInit", name, "C_DigestUpdate still worked")

        restart_rv = int(rs.raw.C_DigestInit(rs.sh, mech.byref()))
        if restart_rv != CKR_OK:
            _finish_active_digest(rs.raw, rs.sh)
            _fail_not_cancelled(
                label, "C_DigestInit", name, f"the next one returned {ckr_name(restart_rv)}"
            )
        _finish_active_digest(rs.raw, rs.sh)
        classify_negative_rv(
            after,
            (CKR_OPERATION_NOT_INITIALIZED,),
            label=f"{label}: C_DigestUpdate after it",
            operation="C_DigestUpdate",
            mechanism=f"CKM_{name}",
        )
        return
    pytest.skip("no SHA-1/SHA-224/SHA-256 digest mechanism supported by module")


_NEXT = b"the data of the next operation.."

#: operation -> its Init and Update functions, and its flag for C_SessionCancel
_CANCELLED = {
    "encrypt": ("C_EncryptInit", "C_EncryptUpdate", CKF_ENCRYPT),
    "decrypt": ("C_DecryptInit", "C_DecryptUpdate", CKF_DECRYPT),
    "sign": ("C_SignInit", "C_SignUpdate", CKF_SIGN),
    "verify": ("C_VerifyInit", "C_VerifyUpdate", CKF_VERIFY),
}


def _whole_operation(rs: Any, operation: str, key: int, tag: bytes) -> bytes | bool:
    """Do the operation on ``_NEXT`` (or its ciphertext or MAC) from Init to the end."""
    if operation == "encrypt":
        return encrypt_single(
            rs.raw, rs.sh, key, CKM_AES_CBC, _NEXT, mech_param=mech_bytes(CKM_AES_CBC, bytes(16))
        )
    if operation == "decrypt":
        return decrypt_single(
            rs.raw, rs.sh, key, CKM_AES_CBC, tag, mech_param=mech_bytes(CKM_AES_CBC, bytes(16))
        )
    if operation == "sign":
        return sign_single(rs.raw, rs.sh, key, CKM_SHA256_HMAC, _NEXT)
    return verify_single(rs.raw, rs.sh, key, CKM_SHA256_HMAC, _NEXT, tag)


def _update(rs: Any, operation: str) -> int:
    """Give ``_ABANDONED`` to the active operation, if there is one."""
    update = _CANCELLED[operation][1]
    data = to_ubyte_buf(_ABANDONED)
    if operation in ("encrypt", "decrypt"):
        out, out_len = (ctypes.c_ubyte * 64)(), ctypes.c_ulong(64)
        return int(getattr(rs.raw, update)(rs.sh, data, len(data), out, ctypes.byref(out_len)))
    return int(getattr(rs.raw, update)(rs.sh, data, len(data)))


def _end_quietly(rs: Any, operation: str) -> None:
    """End an operation that a cancel left active, so that later tests can start one."""
    final = getattr(rs.raw, _CANCELLED[operation][1].replace("Update", "Final"))
    out, out_len = (ctypes.c_ubyte * 64)(), ctypes.c_ulong(64)
    final(rs.sh, out, 32 if operation == "verify" else ctypes.byref(out_len))


def _next_operation(rs: Any, operation: str, key: int, mech: Any, data: bytes) -> bytes | bool:
    """Start the next operation and finish it with raw calls.

    The usual helpers end a stale operation with C_SessionCancel and start again. Here that
    would hide the defect: a cancel that returned CKR_OK and did nothing.
    """
    init = _CANCELLED[operation][0]
    expect_rv(getattr(rs.raw, init)(rs.sh, mech.byref(), key), CKR_OK)
    if operation == "verify":
        text = to_ubyte_buf(_NEXT)
        rv = int(rs.raw.C_Verify(rs.sh, text, len(_NEXT), to_ubyte_buf(data), len(data)))
        if rv in (CKR_SIGNATURE_INVALID, CKR_SIGNATURE_LEN_RANGE):
            return False
        expect_rv(rv, CKR_OK)
        return True
    finish = {"encrypt": "C_Encrypt", "decrypt": "C_Decrypt", "sign": "C_Sign"}[operation]
    given = data if operation == "decrypt" else _NEXT
    # Room for the abandoned data too, so that a leak shows as a wrong result.
    out, out_len = (ctypes.c_ubyte * 256)(), ctypes.c_ulong(256)
    rv = getattr(rs.raw, finish)(rs.sh, to_ubyte_buf(given), len(given), out, ctypes.byref(out_len))
    expect_rv(rv, CKR_OK)
    return output_bytes(finish, out, out_len.value)


def _assert_cancel_leaves_nothing(rs: Any, operation: str, route: str) -> None:
    """Abandon an operation after some data, cancel it, and do the next one.

    The next operation must be possible and must have the same result as on a session
    without an abandoned one: nothing of the earlier data may remain.
    """
    cipher = operation in ("encrypt", "decrypt")
    name = "AES_CBC" if cipher else "SHA256_HMAC"
    init, update, flag = _CANCELLED[operation]
    if not rs.has_mechanism_flag(name, int(flag)):
        pytest.skip(f"{name} does not support {operation}")
    if cipher:
        key = gen_aes_key_or_xfail(rs, 128, purpose="operation cancel")
        mech = mech_bytes(CKM_AES_CBC, bytes(16))
    else:
        try:
            key = import_secret_key(
                rs.raw,
                rs.sh,
                CKK_GENERIC_SECRET,
                bytes(range(32)),
                attrs={CKA_SIGN: True, CKA_VERIFY: True, CKA_TOKEN: False},
            )
        except CkrAssertionError as exc:
            xfail_if_known_ckr(exc, _KEY_REJECT_RVS, "SHA256_HMAC: key import not operational")
            raise
        mech = mech_simple(CKM_SHA256_HMAC)
    function = init if route == "null-mechanism" else "C_SessionCancel"
    called = f"{init}(NULL)" if route == "null-mechanism" else function
    label = f"{name}: {called} for an active {operation} operation"
    try:
        try:
            tag = b""
            if operation == "decrypt":
                tag = bytes(_whole_operation(rs, "encrypt", key, b""))
            elif operation == "verify":
                tag = hmac.digest(bytes(range(32)), _NEXT, "sha256")
            expected = _whole_operation(rs, operation, key, tag)
            expect_rv(getattr(rs.raw, init)(rs.sh, mech.byref(), key), CKR_OK)
            expect_rv(_update(rs, operation), CKR_OK)
        except CkrAssertionError as exc:
            xfail_if_known_ckr(
                exc, _ENCRYPT_RUNTIME_REJECT_RVS, f"{name}: {operation} not operational"
            )
            raise

        if route == "null-mechanism":
            rv = int(getattr(rs.raw, init)(rs.sh, None, key))
        else:
            rv = int(rs.raw.C_SessionCancel(rs.sh, int(flag)))
            if rv == CKR_FUNCTION_NOT_SUPPORTED:
                _end_quietly(rs, operation)
                pytest.skip("C_SessionCancel returns CKR_FUNCTION_NOT_SUPPORTED")
        if rv != CKR_OK:
            _end_quietly(rs, operation)
            classify_negative_rv(
                rv,
                (CKR_OPERATION_CANCEL_FAILED,),
                label=label,
                operation=function,
                mechanism=f"CKM_{name}",
            )
            return
        # An Init that replaces the active operation would hide a cancel that did nothing.
        after = _update(rs, operation)
        if after == CKR_OK:
            _end_quietly(rs, operation)
            _fail_not_cancelled(label, function, name, f"{update} still worked")
        try:
            result = _next_operation(rs, operation, key, mech, tag)
        except CkrAssertionError as exc:
            _fail_not_cancelled(
                label, function, name, f"the next one, which worked before, got {ckr_name(exc.rv)}"
            )
        if result != expected:
            fail_as(
                "wrong_result",
                kind="crypto",
                label=label,
                operation=function,
                mechanism=f"CKM_{name}",
                summary=(
                    f"{label} returned CKR_OK, but the next {operation} operation has another "
                    "result than on a session without an abandoned operation"
                ),
            )
        classify_negative_rv(
            after,
            (CKR_OPERATION_NOT_INITIALIZED,),
            label=f"{label}: {update} after it",
            operation=update,
            mechanism=f"CKM_{name}",
        )
    finally:
        destroy_quietly(rs.raw, rs.sh, key)


@pytest.mark.parametrize("operation", list(_CANCELLED))
def test_init_with_null_mechanism_cancels_the_operation(
    p11_raw_session: Any, p11_interface_version: str, operation: str
) -> None:
    """From v3.0 on, C_*Init with a NULL mechanism terminates the active operation."""
    if p11_interface_version == "2.40":
        pytest.skip("cancelling with a NULL mechanism needs an interface of v3.0 or later")
    _assert_cancel_leaves_nothing(p11_raw_session, operation, "null-mechanism")


@pytest.mark.needs_function("C_SessionCancel")
@pytest.mark.parametrize("operation", list(_CANCELLED))
def test_session_cancel_leaves_nothing_of_the_operation(
    p11_raw_session: Any, operation: str
) -> None:
    """C_SessionCancel terminates the operation that its flag names."""
    _assert_cancel_leaves_nothing(p11_raw_session, operation, "session-cancel")


def _cancelled(rv: int, label: str, function: str, mechanism: str | None, end: Any) -> bool:
    """Whether the call ``function`` says that it cancelled the operation, or else a verdict.

    ``end`` ends the operation that goes on then. CKR_OPERATION_CANCEL_FAILED is allowed.
    """
    if rv == CKR_OK:
        return True
    end()
    if rv == CKR_FUNCTION_NOT_SUPPORTED:
        pytest.skip(f"{function} returns CKR_FUNCTION_NOT_SUPPORTED")
    classify_negative_rv(
        rv,
        (CKR_OPERATION_CANCEL_FAILED,),
        label=label,
        operation=function,
        mechanism=mechanism,
    )
    return False


@pytest.mark.needs_function("C_SessionCancel")
def test_session_cancel_ends_a_search(p11_raw_session: Any) -> None:
    """CKF_FIND_OBJECTS "can be passed in as a parameter to C_SessionCancel to cancel an active
    object search operation" (v3.2, table 10). Then there is none, and the next one can start."""
    rs = p11_raw_session
    raw, sh, function = rs.raw, rs.sh, "C_SessionCancel"
    label = "C_SessionCancel(CKF_FIND_OBJECTS) for an active search"

    def search() -> int:
        found, count = ctypes.c_ulong(0), ctypes.c_ulong(0)
        return int(raw.C_FindObjects(sh, ctypes.byref(found), 1, ctypes.byref(count)))

    expect_rv(raw.C_FindObjectsInit(sh, None, 0), CKR_OK, operation="C_FindObjectsInit")
    expect_rv(search(), CKR_OK, operation="C_FindObjects")
    rv = int(raw.C_SessionCancel(sh, int(CKF_FIND_OBJECTS)))
    if not _cancelled(rv, label, function, None, lambda: raw.C_FindObjectsFinal(sh)):
        return
    after = search()
    if after == CKR_OK:
        raw.C_FindObjectsFinal(sh)
        _fail_not_cancelled(label, function, None, "C_FindObjects still worked")
    again = int(raw.C_FindObjectsInit(sh, None, 0))
    if again == CKR_OK:
        again = search()
    raw.C_FindObjectsFinal(sh)
    if again != CKR_OK:
        what = f"the next search, which worked before, got {ckr_name(again)}"
        _fail_not_cancelled(label, function, None, what)
    classify_negative_rv(
        after,
        (CKR_OPERATION_NOT_INITIALIZED,),
        label=f"{label}: C_FindObjects after it",
        operation="C_FindObjects",
    )


@pytest.mark.key_is_a_means
@pytest.mark.parametrize("route", ["null-mechanism", "session-cancel"])
@pytest.mark.parametrize("function", ["C_SignRecover", "C_VerifyRecover"])
def test_cancel_of_a_recover_operation(
    p11_raw_session: Any, p11_interface_version: str, function: str, route: str
) -> None:
    """Both ways that v3.2 names end the operation, and the next one gives the right result."""
    rs, mechanism = p11_raw_session, "CKM_RSA_PKCS"
    signs, init = function == "C_SignRecover", f"{function}Init"
    flag = CKF_SIGN_RECOVER if signs else CKF_VERIFY_RECOVER
    by_init = route == "null-mechanism"
    if by_init and p11_interface_version == "2.40":
        pytest.skip("cancelling with a NULL mechanism needs an interface of v3.0 or later")
    if not by_init and not hasattr(rs.raw, "C_SessionCancel"):
        pytest.skip("C_SessionCancel is not in the function list of the module")
    for needed in {CKF_SIGN_RECOVER, flag}:
        skip_unless_mechanism_flag(rs, "RSA_PKCS", int(needed))
    public, private = gen_rsa_keypair_or_xfail(rs, 2048, KeyUse.RECOVER, usage=RSAUsage.RECOVER)
    mech, key = mech_simple(CKM_RSA_PKCS), private if signs else public

    def start() -> int:
        return int(getattr(rs.raw, init)(rs.sh, mech.byref(), key))

    def finish(data: bytes) -> tuple[int, bytes]:
        out, size = (ctypes.c_ubyte * 1024)(), ctypes.c_ulong(1024)
        given = to_ubyte_buf(data)
        rv = int(getattr(rs.raw, function)(rs.sh, given, len(data), out, ctypes.byref(size)))
        return rv, output_of(function, rv, out, size.value)

    try:
        with skip_if_not_implemented(rs, "C_SignRecover", CKM_RSA_PKCS, int(CKF_SIGN_RECOVER)):
            signature = sign_recover_single(rs.raw, rs.sh, private, CKM_RSA_PKCS, _NEXT)
        given, expected = (_NEXT, signature) if signs else (signature, _NEXT)
        judge_valid_start(rs, start(), init, CKM_RSA_PKCS)
        rv, before = finish(given)
        judge_valid_request(rv, f"{function} with CKM_RSA_PKCS", function)
        if before != expected:
            pytest.skip(f"{function} gives a wrong result without a cancel too")
        judge_valid_start(rs, start(), init, CKM_RSA_PKCS)
        called = init if by_init else "C_SessionCancel"
        label = f"RSA_PKCS: {called}{'(NULL)' if by_init else ''} for an active {function}"
        rv = int(
            getattr(rs.raw, init)(rs.sh, None, key)
            if by_init
            else rs.raw.C_SessionCancel(rs.sh, int(flag))
        )
        if not _cancelled(rv, label, called, mechanism, lambda: finish(given)):
            return
        after, _ = finish(given)
        if after == CKR_OK:
            _fail_not_cancelled(label, called, "RSA_PKCS", f"{function} still worked")
        again = start()
        result = finish(given) if again == CKR_OK else (again, b"")
        if result != (CKR_OK, expected):
            what = f"the next {function}, which worked before, got {ckr_name(result[0])}"
            _fail_not_cancelled(label, called, "RSA_PKCS", what)
        classify_negative_rv(
            after,
            (CKR_OPERATION_NOT_INITIALIZED,),
            label=f"{label}: {function} after it",
            operation=function,
            mechanism=mechanism,
        )
    finally:
        destroy_quietly(rs.raw, rs.sh, public)
        destroy_quietly(rs.raw, rs.sh, private)


def _skip_if_a_stub(rs: Any, rv: int, function: str, flag: int) -> None:
    """A function that the module does not have cannot end the operation.

    v3.2, section 5: it "MUST have a stub in the library which simply returns the value
    CKR_FUNCTION_NOT_SUPPORTED".
    """
    if rv == CKR_FUNCTION_NOT_SUPPORTED:
        _cancel_operation(rs.raw, rs.sh, flag)
        pytest.skip(f"{function} is not supported")


@pytest.mark.parametrize("operation", ["sign", "verify"])
def test_final_ends_an_operation_in_one_part(p11_raw_session: Any, operation: str) -> None:
    """A mechanism that signs in one part only may refuse the Final call. The operation has ended.

    v3.2, C_SignFinal: "always terminates the active signing operation unless it returns
    CKR_BUFFER_TOO_SMALL or is a successful call (...) to determine the length"; C_VerifyFinal:
    "always terminates the active verification operation".
    """
    rs = p11_raw_session
    init, _, flag = _CANCELLED[operation]
    if not rs.has_mechanism_flag("RSA_PKCS", int(flag)):
        pytest.skip(f"RSA_PKCS does not support {operation}")
    pub, priv = gen_rsa_keypair_or_xfail(rs, 2048, KeyUse.SIGN)
    start, mech = getattr(rs.raw, init), mech_simple(CKM_RSA_PKCS)
    key, final = (priv, "C_SignFinal") if operation == "sign" else (pub, "C_VerifyFinal")
    try:
        judge_valid_start(rs, int(start(rs.sh, mech.byref(), key)), init, CKM_RSA_PKCS)
        out, out_len = (ctypes.c_ubyte * 256)(), ctypes.c_ulong(256)
        size = ctypes.byref(out_len) if operation == "sign" else 256
        rv = int(getattr(rs.raw, final)(rs.sh, out, size))
        _skip_if_a_stub(rs, rv, final, int(flag))
        again = int(start(rs.sh, mech.byref(), key))
        _cancel_operation(rs.raw, rs.sh, int(flag))
        classify_lifecycle_effect(
            label_tells_all=True,
            claimed_success=True,
            effect_observed=again == CKR_OPERATION_ACTIVE and rv != CKR_BUFFER_TOO_SMALL,
            label=(
                f"RSA_PKCS: {final} returned {ckr_name(rv)} and left the operation active "
                f"(next {init} -> {ckr_name(again)})"
            ),
        )
        classify_refusal(
            rv,
            label=f"RSA_PKCS: {final} without data",
            allow_ok=True,
            operation=final,
            mechanism="CKM_RSA_PKCS",
        )
    finally:
        destroy_quietly(rs.raw, rs.sh, pub)
        destroy_quietly(rs.raw, rs.sh, priv)


#: Every operation of C_SessionCancel but the digest.
_NO_DIGEST = (
    CKF_ENCRYPT
    | CKF_DECRYPT
    | CKF_SIGN
    | CKF_SIGN_RECOVER
    | CKF_VERIFY
    | CKF_VERIFY_RECOVER
    | CKF_MESSAGE_ENCRYPT
    | CKF_MESSAGE_DECRYPT
    | CKF_MESSAGE_SIGN
    | CKF_MESSAGE_VERIFY
    | CKF_FIND_OBJECTS
)


@pytest.mark.needs_function("C_SessionCancel")
def test_session_cancel_ignores_the_flags_of_other_operations(p11_raw_session: Any) -> None:
    """v3.2, 5.6.5: the flag of an operation that is not active "will be ignored"."""
    rs = p11_raw_session
    if not rs.has_mechanism("SHA256"):
        pytest.skip("CKM_SHA256 not supported")
    raw, sh = rs.raw, rs.sh
    judge_valid_start(
        rs, int(raw.C_DigestInit(sh, mech_simple(CKM_SHA256).byref())), "C_DigestInit", CKM_SHA256
    )
    out, out_len = (ctypes.c_ubyte * 32)(), ctypes.c_ulong(32)
    expect_rv(raw.C_DigestUpdate(sh, to_ubyte_buf(b"one "), 4), CKR_OK)
    rv = int(raw.C_SessionCancel(sh, int(_NO_DIGEST)))
    rest = int(raw.C_DigestUpdate(sh, to_ubyte_buf(b"digest"), 6))
    rest = int(raw.C_DigestFinal(sh, out, ctypes.byref(out_len))) or rest
    label = "C_SessionCancel with the flags of all operations but the active digest"
    if rv == CKR_FUNCTION_NOT_SUPPORTED:
        pytest.skip("C_SessionCancel returns CKR_FUNCTION_NOT_SUPPORTED")
    classify_lifecycle_effect(
        label_tells_all=True,
        claimed_success=True,
        effect_observed=rest == CKR_OPERATION_NOT_INITIALIZED,
        label=f"{label} returned {ckr_name(rv)} and ended the digest",
    )
    judge_valid_request(rv, label, "C_SessionCancel")
    expect_rv(rest, CKR_OK, operation="C_DigestFinal")
    assert_correct(
        actual=bytes(out),
        expected=hashlib.sha256(b"one digest").digest(),
        label=f"digest after {label}",
        operation="C_DigestFinal",
        mechanism="CKM_SHA256",
    )


def _assert_digest_terminates(rs: Any, digest_mech: int, label: str) -> None:
    """For several inputs, assert C_Digest terminated the digest operation.

    PKCS#11 ("Message digesting functions", C_Digest): "A call to C_Digest always
    terminates the active digest operation unless it returns CKR_BUFFER_TOO_SMALL"
    -- so with an adequate output buffer the operation MUST be terminated for ANY
    return code. The empty-message digest is itself well-defined (the hash of the
    empty string), so a compliant module returns CKR_OK for it; some modules instead
    return CKR_ARGUMENTS_BAD AND leave the digest operation active (the exact
    cascade trigger observed in test_acvp_hash, SHA2-224 tc148, a 0-length msg).
    """
    raw, sh = rs.raw, rs.sh
    mech = mech_simple(digest_mech)
    codes: list[int] = []
    for name, data in (("empty", b""), ("one-byte", b"\x00"), ("block", b"\x00" * 64)):
        expect_rv(raw.C_DigestInit(sh, mech.byref()), CKR_OK)
        out = (ctypes.c_ubyte * 64)()  # >= any SHA-1/2 digest length, so never BUFFER_TOO_SMALL
        out_len = ctypes.c_ulong(64)
        rv = int(raw.C_Digest(sh, to_ubyte_buf(data), len(data), out, ctypes.byref(out_len)))
        codes.append(rv)
        rv2 = int(raw.C_DigestInit(sh, mech.byref()))
        if rv2 == CKR_OPERATION_ACTIVE:
            _cancel_operation(raw, sh, int(CKF_DIGEST))
            classify_lifecycle_effect(
                label_tells_all=True,
                claimed_success=True,  # C_Digest returned a verdict (op complete per spec)
                effect_observed=True,  # yet a digest op is still active
                label=(
                    f"{label}: C_Digest({name}) returned {ckr_name(rv)} but left the digest "
                    f"operation active (next C_DigestInit -> CKR_OPERATION_ACTIVE) -- the spec "
                    f"requires C_Digest to always terminate the active digest operation"
                ),
            )
            return  # unreachable: classify_lifecycle_effect raised
        # Terminated correctly. rv2 started a fresh digest op -> complete it so the
        # next input's C_DigestInit starts clean.
        if rv2 == CKR_OK:
            out2 = (ctypes.c_ubyte * 64)()
            out2_len = ctypes.c_ulong(64)
            raw.C_Digest(sh, to_ubyte_buf(data), len(data), out2, ctypes.byref(out2_len))
        else:
            _cancel_operation(raw, sh, int(CKF_DIGEST))
    for rv in codes:
        classify_refusal(
            rv,
            label=f"{label}: C_Digest",
            allow_ok=True,
            operation="C_Digest",
            mechanism=ckm_name(digest_mech),
        )


def test_c_digest_terminates_after_each_call(p11_raw_session: Any) -> None:
    """A single-shot C_Digest must leave no active operation, including for the
    empty message (a known cascade trigger -- see test_acvp_hash)."""
    rs = p11_raw_session
    for name, mech in _DIGEST_MECHS:
        if rs.has_mechanism(name):
            _assert_digest_terminates(rs, mech, name)
            return
    pytest.skip("no SHA-1/SHA-224/SHA-256 digest mechanism supported by module")


def test_c_encrypt_terminates_after_multipart(
    p11_raw_session: Any, mech_multipart_encrypt_entry: MechEntry
) -> None:
    """A multipart C_Encrypt (Init+Update+Final) must leave no active operation.

    PKCS#11 ("Encryption functions", C_EncryptFinal): "A call to C_EncryptFinal
    always terminates the active encryption operation unless it returns
    CKR_BUFFER_TOO_SMALL ...". Parametrized over every multipart-encrypt mechanism
    the module advertises, on a FRESH function-scoped session so each mechanism's
    own termination is tested in isolation. Some modules leave the operation
    active after C_EncryptFinal for essentially every symmetric cipher - a
    widespread spec violation that the shared-session run can mask down to one
    collateral failure.
    """
    rs = p11_raw_session
    entry = mech_multipart_encrypt_entry
    config = entry.config
    if config is None:
        pytest.skip(f"{entry.mech_name}: no registry config")
    if config.key_type is not None and int(config.key_type) == _CKK_AES_XTS_ID:
        pytest.skip(f"{entry.mech_name}: AES-XTS multipart not widely supported")

    enc_key, _dec_key = generate_key_for_encrypt(rs, entry, config)
    try:
        packed = make_mech_param_or_skip(entry)  # PackedMechanism | None (may skip)
        mech_id = CKM(entry.mech_id)
        plaintext = get_test_plaintext_bytes()
        chunks = [plaintext[: len(plaintext) // 2], plaintext[len(plaintext) // 2 :]]
        try:
            encrypt_multipart(rs.raw, rs.sh, enc_key, mech_id, chunks, mech_param=packed)
        except AssertionError as exc:
            xfail_if_known_ckr(
                exc,
                (*_ENCRYPT_RUNTIME_REJECT_RVS, CKR_FUNCTION_NOT_SUPPORTED),
                f"{entry.mech_name}: multipart encrypt not operational",
            )
            return
        probe = packed if packed is not None else mech_simple(mech_id)
        rv2 = int(rs.raw.C_EncryptInit(rs.sh, probe.byref(), enc_key))
        _cancel_operation(rs.raw, rs.sh, int(CKF_ENCRYPT))  # tidy (session closed after the test)
        classify_lifecycle_effect(
            label_tells_all=True,
            claimed_success=True,  # C_EncryptFinal completed (op complete per spec)
            effect_observed=(rv2 == CKR_OPERATION_ACTIVE),  # yet an encrypt op is still active
            label=(
                f"{entry.mech_name}: C_EncryptFinal completed but left the encrypt operation "
                f"active (next C_EncryptInit -> {ckr_name(rv2)}) -- the spec requires "
                f"C_EncryptFinal to terminate the active encryption operation"
            ),
        )
    finally:
        destroy_quietly(rs.raw, rs.sh, enc_key)


_NULL_ARG_ENC_DEC_CASES = (
    pytest.param("encrypt", "single", "input", id="encrypt-input"),
    pytest.param("encrypt", "single", "length", id="encrypt-length"),
    pytest.param("encrypt", "update", "input", id="encrypt-update-input"),
    pytest.param("encrypt", "update", "length", id="encrypt-update-length"),
    pytest.param("decrypt", "single", "input", id="decrypt-input"),
    pytest.param("decrypt", "single", "length", id="decrypt-length"),
    pytest.param("decrypt", "update", "input", id="decrypt-update-input"),
    pytest.param("decrypt", "update", "length", id="decrypt-update-length"),
)


def _start_aes_cbc_op(rs: Any, operation: str, key: int, mech: Any) -> int:
    if operation == "encrypt":
        return int(rs.raw.C_EncryptInit(rs.sh, mech.byref(), key))
    if operation == "decrypt":
        return int(rs.raw.C_DecryptInit(rs.sh, mech.byref(), key))
    raise ValueError(f"unknown operation: {operation}")


def _enc_dec_cancel_flag(operation: str) -> int:
    if operation == "encrypt":
        return int(CKF_ENCRYPT)
    if operation == "decrypt":
        return int(CKF_DECRYPT)
    raise ValueError(f"unknown operation: {operation}")


def _call_null_arg_enc_dec(rs: Any, operation: str, call_kind: str, null_arg: str) -> int:
    data = to_ubyte_buf(bytes(range(16)))
    out = (ctypes.c_ubyte * 64)()
    out_len = ctypes.c_ulong(64)
    data_arg = None if null_arg == "input" else data
    len_arg = None if null_arg == "length" else ctypes.byref(out_len)
    if operation == "encrypt":
        if call_kind == "single":
            return int(rs.raw.C_Encrypt(rs.sh, data_arg, 16, out, len_arg))
        if call_kind == "update":
            return int(rs.raw.C_EncryptUpdate(rs.sh, data_arg, 16, out, len_arg))
    if operation == "decrypt":
        if call_kind == "single":
            return int(rs.raw.C_Decrypt(rs.sh, data_arg, 16, out, len_arg))
        if call_kind == "update":
            return int(rs.raw.C_DecryptUpdate(rs.sh, data_arg, 16, out, len_arg))
    raise ValueError(f"unknown operation/call kind: {operation}/{call_kind}")


@pytest.mark.parametrize("operation,call_kind,null_arg", _NULL_ARG_ENC_DEC_CASES)
def test_null_argument_rejection_terminates_encrypt_decrypt_operation(
    p11_raw_session: Any,
    operation: str,
    call_kind: str,
    null_arg: str,
) -> None:
    """Clean invalid-argument rejections in encrypt/decrypt paths must terminate state."""
    rs = p11_raw_session
    if not rs.has_mechanism("AES_CBC"):
        pytest.skip("AES_CBC not supported by module")

    key = gen_aes_key_or_xfail(rs, 128, purpose="AES-CBC null-argument lifecycle")
    mech = mech_bytes(CKM_AES_CBC, bytes(16))
    label = f"C_{operation.capitalize()}{'Update' if call_kind == 'update' else ''}"
    try:
        expect_rv(_start_aes_cbc_op(rs, operation, key, mech), CKR_OK)
        rv = _call_null_arg_enc_dec(rs, operation, call_kind, null_arg)
        if call_kind == "update":
            _skip_if_a_stub(rs, rv, label, _enc_dec_cancel_flag(operation))
        restart_rv = _start_aes_cbc_op(rs, operation, key, mech)
        if restart_rv == CKR_OPERATION_ACTIVE:
            _cancel_operation(rs.raw, rs.sh, _enc_dec_cancel_flag(operation))
            classify_lifecycle_effect(
                label_tells_all=True,
                claimed_success=True,
                effect_observed=True,
                label=(
                    f"{label} with NULL {null_arg} pointer returned {ckr_name(rv)} but "
                    f"left the {operation} operation active (next init -> "
                    "CKR_OPERATION_ACTIVE)"
                ),
            )
        if restart_rv != CKR_OK:
            fail_as(
                "self_contradiction",
                kind="lifecycle",
                label=f"{label}:state-after-null-arg-reject",
                operation=label,
                actual=restart_rv,
                summary=(
                    f"{label} with NULL {null_arg} pointer returned {ckr_name(rv)}; "
                    f"fresh {operation} init after rejection returned {ckr_name(restart_rv)}"
                ),
            )
        _cancel_operation(rs.raw, rs.sh, _enc_dec_cancel_flag(operation))
        if rv == CKR_OK:
            fail_as(
                "accepted_invalid",
                kind="crypto",
                label=f"{label}:null-pointer-nonzero-length",
                operation=label,
                actual=rv,
                summary=f"{label} accepted NULL {null_arg} pointer with non-zero length",
            )
        classify_negative_rv(
            rv,
            (CKR_ARGUMENTS_BAD,),
            label=f"{label} with NULL {null_arg} pointer and non-zero length",
        )
    finally:
        destroy_quietly(rs.raw, rs.sh, key)


class _Refused(NamedTuple):
    """Input that C_Encrypt or C_Decrypt has to refuse: ``parts`` go to Update, or it is whole."""

    mechanism: str
    decrypts: bool
    #: Bytes of input for the last call, or None for the one with a wrong tag.
    size: int | None
    parts: bool = False

    @property
    def last_call(self) -> str:
        return ("C_Decrypt" if self.decrypts else "C_Encrypt") + ("Final" if self.parts else "")


_REFUSED = {
    "decrypt, less than a block": _Refused("AES_CBC_PAD", True, 15),
    "decrypt, more than a block": _Refused("AES_CBC_PAD", True, 17),
    "decrypt in parts, more than a block": _Refused("AES_CBC_PAD", True, 17, parts=True),
    "decrypt, wrong tag": _Refused("AES_GCM", True, None),
    "encrypt, less than a block": _Refused("AES_CBC", False, 15),
    "encrypt in parts, more than a block": _Refused("AES_CBC", False, 17, parts=True),
}


def _packed(mechanism: str) -> PackedMechanism:
    if mechanism == "AES_GCM":
        return mech_gcm(CKM_AES_GCM, bytes(range(12)))
    return mech_bytes(CKM_AES_CBC_PAD if mechanism == "AES_CBC_PAD" else CKM_AES_CBC, bytes(16))


def _finish(rs: Any, function: str, data: bytes) -> tuple[int, bytes]:
    """Give ``data`` to an active operation in one call, or in Update and Final."""
    out, out_len = (ctypes.c_ubyte * 256)(), ctypes.c_ulong(256)
    given = to_ubyte_buf(data)
    if not function.endswith("Final"):
        rv = getattr(rs.raw, function)(rs.sh, given, len(data), out, ctypes.byref(out_len))
        return int(rv), output_of(function, int(rv), out, out_len.value)
    update = getattr(rs.raw, function.replace("Final", "Update"))
    rv = int(update(rs.sh, given, len(data), out, ctypes.byref(out_len)))
    if rv != CKR_OK:  # this ends the operation too
        return rv, b""
    out_len = ctypes.c_ulong(256)
    return int(getattr(rs.raw, function)(rs.sh, out, ctypes.byref(out_len))), b""


@pytest.mark.parametrize("name", list(_REFUSED))
def test_refused_data_ends_the_encryption_or_decryption(p11_raw_session: Any, name: str) -> None:
    """Refused input ends the operation, and the next one gives the right result.

    PKCS#11 v3.2, sections 5.8.2, 5.8.4, 5.10.2 and 5.10.4: the call "always terminates the
    active" operation unless it returns CKR_BUFFER_TOO_SMALL or only tells a length.
    """
    rs = p11_raw_session
    case = _REFUSED[name]
    start = "C_DecryptInit" if case.decrypts else "C_EncryptInit"
    skip_unless_mechanism_flag(rs, case.mechanism, int(CKF_ENCRYPT))
    if case.decrypts:
        skip_unless_mechanism_flag(rs, case.mechanism, int(CKF_DECRYPT))
    key = gen_aes_key_or_xfail(
        rs, 128, attrs={CKA_TOKEN: False, CKA_ENCRYPT: True, CKA_DECRYPT: True}
    )
    mech = _packed(case.mechanism)
    number = int(mech.ck.mechanism)

    def init() -> int:
        return int(getattr(rs.raw, start)(rs.sh, mech.byref(), key))

    try:
        rv = int(rs.raw.C_EncryptInit(rs.sh, mech.byref(), key))
        judge_valid_start(rs, rv, "C_EncryptInit", number)
        rv, sealed = _finish(rs, "C_Encrypt", _NEXT)
        judge_valid_request(rv, f"encryption with {case.mechanism}", "C_Encrypt")
        good, result = (sealed, _NEXT) if case.decrypts else (_NEXT, sealed)
        bad = good[:-1] + bytes([good[-1] ^ 1]) if case.size is None else good[: case.size]

        judge_valid_start(rs, init(), start, number)
        rv, _ = _finish(rs, case.last_call, bad)
        if case.parts:
            both = f"{case.last_call} or {case.last_call.replace('Final', 'Update')}"
            _skip_if_a_stub(rs, rv, both, int(CKF_DECRYPT if case.decrypts else CKF_ENCRYPT))
        again = init()
        label = f"{case.last_call} ({name})"
        if again == CKR_OPERATION_ACTIVE:
            _cancel_operation(rs.raw, rs.sh, int(CKF_DECRYPT if case.decrypts else CKF_ENCRYPT))
            classify_lifecycle_effect(
                claimed_success=True,
                effect_observed=True,
                label=f"{label} returned {ckr_name(rv)} but left the operation active "
                f"(next {start} -> CKR_OPERATION_ACTIVE)",
                label_tells_all=True,
            )
        judge_valid_start(rs, again, start, number)
        after, given = _finish(rs, "C_Decrypt" if case.decrypts else "C_Encrypt", good)
        expect_rv(after, CKR_OK, operation=case.last_call.removesuffix("Final"))
        assert_correct(
            label=f"{label}: the operation after it",
            operation=case.last_call.removesuffix("Final"),
            mechanism=f"CKM_{case.mechanism}",
            expected=result,
            actual=given,
        )
        classify_refusal(
            rv,
            label=label,
            kind="crypto",
            operation=case.last_call,
            mechanism=f"CKM_{case.mechanism}",
        )
    finally:
        destroy_quietly(rs.raw, rs.sh, key)
