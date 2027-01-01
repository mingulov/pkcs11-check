"""Tests for PKCS#11 v3.0 message-based encrypt/decrypt/sign/verify functions."""

from __future__ import annotations

import ctypes
import os
from ctypes import byref
from typing import Any

import pytest

from pkcs11_check.classification import classify, fail_as, xfail_as
from pkcs11_check.raw import key_login
from pkcs11_check.raw.api import mechanism_flag_name
from pkcs11_check.raw.pack import PackedMechanism, mech_simple
from pkcs11_check.raw.recipes import (
    decrypt_single,
    destroy_quietly,
    output_bytes,
    sign_single,
    to_ubyte_buf,
    verify_single,
)
from pkcs11_check.raw.rv import ckr_name, is_standard_ckr, is_vendor_defined_ckr
from pkcs11_check.raw.types_std import (
    CK_ULONG,
    CKF_DECRYPT,
    CKF_END_OF_MESSAGE,
    CKF_MESSAGE_DECRYPT,
    CKF_MESSAGE_ENCRYPT,
    CKF_MESSAGE_SIGN,
    CKF_MESSAGE_VERIFY,
    CKM_AES_CBC,
    CKM_SHA256_RSA_PKCS,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OK,
    CKR_SIGNATURE_INVALID,
)
from pkcs11_check.testcases._error_tuples import lists_refusal
from pkcs11_check.testcases._genuine_data import require_verified
from pkcs11_check.testcases._key_pairs import gen_rsa_keypair
from pkcs11_check.testcases._message_operation import end_message, require_messages_in_parts
from pkcs11_check.testcases._named_length import fail_if_own_size_refused
from pkcs11_check.testcases._signature_policy import (
    NON_CLEAN_SIGNATURE_REJECT_RVS,
    SIGNATURE_REJECT_RVS,
)
from pkcs11_check.testcases._usable_sizes import rsa_len
from pkcs11_check.testcases._well_formed import fail_if_last_start_contradicts
from pkcs11_check.testcases.conftest import (
    assert_correct,
    gen_aes_key_or_xfail,
    xfail_if_known_ckr,
)

pytestmark = pytest.mark.key_is_a_means

# The tests check the mechanism flags first, so a clean refusal, also a stub that answers
# CKR_FUNCTION_NOT_SUPPORTED, contradicts the flag: xfail, not skip. Any other error stays
# a failure.
_MESSAGE_OP_REJECT_RVS = (
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_FUNCTION_FAILED,
    CKR_DEVICE_ERROR,
    CKR_GENERAL_ERROR,
)

MESSAGE_ENCRYPT_FUNCS = [
    "C_MessageEncryptInit",
    "C_EncryptMessage",
    "C_EncryptMessageBegin",
    "C_EncryptMessageNext",
    "C_MessageEncryptFinal",
]

MESSAGE_DECRYPT_FUNCS = [
    "C_MessageDecryptInit",
    "C_DecryptMessage",
    "C_DecryptMessageBegin",
    "C_DecryptMessageNext",
    "C_MessageDecryptFinal",
]

MESSAGE_SIGN_FUNCS = [
    "C_MessageSignInit",
    "C_SignMessage",
    "C_SignMessageBegin",
    "C_SignMessageNext",
    "C_MessageSignFinal",
]

MESSAGE_VERIFY_FUNCS = [
    "C_MessageVerifyInit",
    "C_VerifyMessage",
    "C_VerifyMessageBegin",
    "C_VerifyMessageNext",
    "C_MessageVerifyFinal",
]

ALL_MESSAGE_FUNCS = (
    MESSAGE_ENCRYPT_FUNCS + MESSAGE_DECRYPT_FUNCS + MESSAGE_SIGN_FUNCS + MESSAGE_VERIFY_FUNCS
)

_MESSAGE_ADVERTISED_REJECT_RVS = (
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_GENERAL_ERROR,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
)


def _one_message(functions: list[str]) -> list[str]:
    """Init, the one-call function and Final: what a flag promises without CKF_MULTI_MESSAGE."""
    return [functions[0], functions[1], functions[-1]]


def _require_message_functions(rs: Any, *functions: str) -> None:
    """Call this after the check of the flags that promise ``functions``.

    A function table too old to have the function proves nothing about the token.
    """
    tabled = getattr(rs.raw, "selected_function_list_names", None)
    for name in functions:
        if not hasattr(rs.raw, name):
            if callable(tabled) and name not in tabled():
                pytest.skip(f"the function table of the module is too old for {name}")
            xfail_as(
                "not_operational",
                kind="metadata",
                label=f"{name} missing",
                operation=name,
                summary=f"the mechanism flags promise {name}, but the function list lacks it",
            )


def _require_message_flags(
    rs: Any, mechanism: str, required_flags: tuple[int, ...], context: str
) -> None:
    """Skip before setup when an advertised mechanism lacks a required v3 flag."""
    for flag in required_flags:
        if not rs.has_mechanism_flag(mechanism, flag):
            name = mechanism_flag_name(flag)
            pytest.skip(f"{mechanism} does not advertise {name} for {context}")


def _handle_message_rv(
    rv: int, context: str, *, advertised: bool = False, named: int | None = None
) -> None:
    """Classify a message operation CK_RV without losing provider evidence.

    ``named`` is the size of the buffer, which the module itself gave for the same input.
    """
    fail_if_last_start_contradicts(rv, label=context)
    if named is not None:
        fail_if_own_size_refused(rv, named, context)
    if advertised and rv in (CKR_FUNCTION_NOT_SUPPORTED, CKR_MECHANISM_INVALID):
        classify(
            "self_contradiction",
            kind="metadata",
            label=context,
            operation=context,
            expected=CKR_OK,
            actual=rv,
            summary=(
                f"{context} advertised message operation returned {ckr_name(rv)} "
                "(metadata self-contradiction)"
            ),
        )
    if rv in _MESSAGE_ADVERTISED_REJECT_RVS or is_standard_ckr(rv) or is_vendor_defined_ckr(rv):
        xfail_as(
            "not_operational",
            label=context,
            actual=rv,
            summary=f"{context} rejected advertised message operation: {ckr_name(rv)}",
        )
    if advertised:
        classify(
            "self_contradiction",
            kind="metadata",
            label=context,
            operation=context,
            expected=CKR_OK,
            actual=rv,
            summary=(
                f"{context} advertised message operation returned undefined "
                f"{ckr_name(rv)} (metadata self-contradiction)"
            ),
        )
    xfail_as(
        "not_operational",
        label=context,
        actual=rv,
        summary=f"{context} returned unexpected CKR for advertised message op: {ckr_name(rv)}",
    )


def _key_wants_login(rs: Any, key: int, rv: int) -> bool:
    """The first use of ``key`` got ``rv``: whether to start again, with a login of the key."""
    if not key_login.wanted(rs.raw, rs.sh, key, rv):
        return False
    end_message(rs.raw, rs.sh, "C_MessageSignFinal")
    return True


def _message_sign(
    rs: Any,
    key: int,
    mechanism: int | PackedMechanism,
    data: bytes,
) -> bytes:
    if isinstance(mechanism, PackedMechanism):
        packed = mechanism
    else:
        mech = rs.raw._funcs["_pack_mech_simple"] if hasattr(rs.raw, "_pack_mech_simple") else None
        packed = mech_simple(mechanism) if mech is None else mech(mechanism)

    rv = rs.raw.C_MessageSignInit(rs.sh, packed.byref(), key)
    if rv != CKR_OK:
        _handle_message_rv(rv, "C_MessageSignInit", advertised=True)
    key_login.log_in(rs.raw, rs.sh, key)

    in_buf = to_ubyte_buf(data)
    sig_len = CK_ULONG(0)
    rv = rs.raw.C_SignMessage(rs.sh, None, 0, in_buf, len(data), None, byref(sig_len))
    if _key_wants_login(rs, key, rv):
        return _message_sign(rs, key, mechanism, data)
    if rv != CKR_OK:
        _handle_message_rv(rv, "C_SignMessage (size)", advertised=True)
    sig_buf = (ctypes.c_ubyte * sig_len.value)()
    rv = rs.raw.C_SignMessage(rs.sh, None, 0, in_buf, len(data), sig_buf, byref(sig_len))
    if rv != CKR_OK:
        _handle_message_rv(rv, "C_SignMessage", advertised=True, named=len(sig_buf))
    rv = rs.raw.C_MessageSignFinal(rs.sh)
    if rv != CKR_OK:
        _handle_message_rv(rv, "C_MessageSignFinal", advertised=True)
    return output_bytes("C_SignMessage", sig_buf, sig_len.value)


def _message_verify(
    rs: Any,
    key: int,
    mechanism: int | PackedMechanism,
    data: bytes,
    signature: bytes,
    *,
    expect_valid: bool = True,
) -> bool:
    packed = mechanism if isinstance(mechanism, PackedMechanism) else mech_simple(mechanism)
    rv = rs.raw.C_MessageVerifyInit(rs.sh, packed.byref(), key)
    if rv != CKR_OK:
        _handle_message_rv(rv, "C_MessageVerifyInit", advertised=True)

    in_buf = to_ubyte_buf(data)
    sig_buf = to_ubyte_buf(signature)
    rv = rs.raw.C_VerifyMessage(rs.sh, None, 0, in_buf, len(data), sig_buf, len(signature))
    final_rv = rs.raw.C_MessageVerifyFinal(rs.sh)
    if rv == CKR_OK:
        if final_rv != CKR_OK:
            _handle_message_rv(final_rv, "C_MessageVerifyFinal", advertised=True)
        return True
    if not expect_valid:
        return _message_verify_rejection(rv, operation="C_VerifyMessage")
    # Preserve the primary verify CK_RV when both the message operation and Final
    # reject.  The operation result is the evidence for this test; Final must not
    # overwrite it with a secondary lifecycle error.
    _fail_if_valid_signature_rejected(rv, operation="C_VerifyMessage")
    _handle_message_rv(rv, "C_VerifyMessage", advertised=True)
    return False


def _fail_if_valid_signature_rejected(rv: int, *, operation: str) -> None:
    """The callers give a correct signature: calling it invalid is a wrong result."""
    if rv in SIGNATURE_REJECT_RVS:
        classify(
            "wrong_result",
            kind="crypto",
            label=f"{operation}:valid-signature",
            operation=operation,
            expected=CKR_OK,
            actual=rv,
            summary=f"{operation} rejected a valid signature ({ckr_name(rv)})",
        )


def _message_verify_rejection(rv: int, *, operation: str) -> bool:
    if lists_refusal(rv, NON_CLEAN_SIGNATURE_REJECT_RVS):
        xfail_as(
            "nonspec_reject",
            label=f"{operation}:wrong-signature",
            operation=operation,
            actual=rv,
            summary=(f"{operation} rejected wrong signature with non-clean CKR: {ckr_name(rv)}"),
        )
    if rv == CKR_OK:
        return True
    if rv not in SIGNATURE_REJECT_RVS:
        fail_as(
            "self_contradiction",
            kind="lifecycle" if is_standard_ckr(rv) else "metadata",
            label=f"{operation}:wrong-signature",
            operation=operation,
            expected=CKR_SIGNATURE_INVALID,
            actual=rv,
            summary=f"{operation} answered a wrong signature with {ckr_name(rv)}",
        )
    return False


def _assert_signature_rejected(accepted: bool, *, operation: str) -> None:
    if accepted:
        classify(
            "accepted_invalid",
            kind="crypto",
            label=f"{operation}:wrong-signature",
            operation=operation,
            mechanism="CKM_SHA256_RSA_PKCS",
            summary=f"{operation} accepted a wrong signature",
        )


def _assert_signature_verifies(verified: bool, *, made_by: str) -> None:
    if not verified:
        classify(
            "self_contradiction",
            kind="crypto",
            label=f"{made_by}:signature",
            operation="C_Verify",
            mechanism="CKM_SHA256_RSA_PKCS",
            summary=f"the signature that {made_by} made does not verify with C_Verify",
        )


def _message_sign_multipart(
    rs: Any,
    key: int,
    mechanism: int,
    parts: list[bytes],
) -> bytes:
    from pkcs11_check.raw.pack import mech_simple

    packed = mech_simple(mechanism)
    rv = rs.raw.C_MessageSignInit(rs.sh, packed.byref(), key)
    if rv != CKR_OK:
        _handle_message_rv(rv, "C_MessageSignInit", advertised=True)
    if not parts:
        raise ValueError("multipart message signing requires at least one part")
    key_login.log_in(rs.raw, rs.sh, key)

    rv = rs.raw.C_SignMessageBegin(rs.sh, None, 0)
    if _key_wants_login(rs, key, rv):
        return _message_sign_multipart(rs, key, mechanism, parts)
    if rv != CKR_OK:
        _handle_message_rv(rv, "C_SignMessageBegin", advertised=True)

    for part in parts[:-1]:
        in_buf = to_ubyte_buf(part)
        rv = rs.raw.C_SignMessageNext(rs.sh, None, 0, in_buf, len(part), None, None)
        if _key_wants_login(rs, key, rv):
            return _message_sign_multipart(rs, key, mechanism, parts)
        if rv != CKR_OK:
            _handle_message_rv(rv, "C_SignMessageNext", advertised=True)

    final_buf = to_ubyte_buf(parts[-1])
    sig_len = CK_ULONG(0)
    rv = rs.raw.C_SignMessageNext(rs.sh, None, 0, final_buf, len(parts[-1]), None, byref(sig_len))
    if _key_wants_login(rs, key, rv):
        return _message_sign_multipart(rs, key, mechanism, parts)
    if rv != CKR_OK:
        _handle_message_rv(rv, "C_SignMessageNext (size)", advertised=True)
    sig_buf = (ctypes.c_ubyte * sig_len.value)()
    rv = rs.raw.C_SignMessageNext(
        rs.sh, None, 0, final_buf, len(parts[-1]), sig_buf, byref(sig_len)
    )
    if rv != CKR_OK:
        _handle_message_rv(rv, "C_SignMessageNext", advertised=True, named=len(sig_buf))

    rv = rs.raw.C_MessageSignFinal(rs.sh)
    if rv != CKR_OK:
        _handle_message_rv(rv, "C_MessageSignFinal", advertised=True)

    return output_bytes("C_SignMessageNext", sig_buf, sig_len.value)


def _message_verify_multipart(
    rs: Any,
    key: int,
    mechanism: int,
    parts: list[bytes],
    signature: bytes,
    *,
    expect_valid: bool = True,
) -> bool:
    """Verify one multipart message, supplying a signature only on final Next."""
    from pkcs11_check.raw.pack import mech_simple

    if not parts:
        raise ValueError("multipart message verification requires at least one part")
    packed = mech_simple(mechanism)
    rv = rs.raw.C_MessageVerifyInit(rs.sh, packed.byref(), key)
    if rv != CKR_OK:
        _handle_message_rv(rv, "C_MessageVerifyInit", advertised=True)

    rv = rs.raw.C_VerifyMessageBegin(rs.sh, None, 0)
    if rv != CKR_OK:
        _handle_message_rv(rv, "C_VerifyMessageBegin", advertised=True)

    for part in parts[:-1]:
        in_buf = to_ubyte_buf(part)
        rv = rs.raw.C_VerifyMessageNext(rs.sh, None, 0, in_buf, len(part), None, 0)
        if rv != CKR_OK:
            _handle_message_rv(rv, "C_VerifyMessageNext", advertised=True)

    final_buf = to_ubyte_buf(parts[-1])
    sig_buf = to_ubyte_buf(signature)
    message_rv = rs.raw.C_VerifyMessageNext(
        rs.sh, None, 0, final_buf, len(parts[-1]), sig_buf, len(signature)
    )
    final_rv = rs.raw.C_MessageVerifyFinal(rs.sh)
    if message_rv == CKR_OK:
        if final_rv != CKR_OK:
            _handle_message_rv(final_rv, "C_MessageVerifyFinal", advertised=True)
        return True
    if not expect_valid:
        return _message_verify_rejection(message_rv, operation="C_VerifyMessageNext")
    # Preserve a primary signature/setup rejection if Final also returns an error.
    _fail_if_valid_signature_rejected(message_rv, operation="C_VerifyMessageNext")
    _handle_message_rv(message_rv, "C_VerifyMessageNext", advertised=True)
    return False


@pytest.mark.needs_function("C_MessageEncryptInit")
class TestMessageEncryptDecrypt:
    """Test message-based encrypt/decrypt lifecycle."""

    def test_message_encrypt_single(self, p11_raw_session: Any) -> None:
        """C_MessageEncryptInit + C_EncryptMessage -- single-shot encrypt."""
        rs = p11_raw_session
        if not rs.has_mechanism("AES_CBC"):
            pytest.skip("CKM_AES_CBC not supported")
        _require_message_flags(
            rs,
            "AES_CBC",
            (int(CKF_MESSAGE_ENCRYPT),),
            "single message encrypt",
        )
        _require_message_functions(rs, *_one_message(MESSAGE_ENCRYPT_FUNCS))
        key = gen_aes_key_or_xfail(rs, 256, purpose="message encrypt setup")
        plaintext = b"A" * 32
        try:
            from pkcs11_check.raw.pack import mech_bytes
            from pkcs11_check.raw.recipes import message_encrypt

            iv = os.urandom(16)
            try:
                ct = message_encrypt(
                    rs.raw,
                    rs.sh,
                    key,
                    CKM_AES_CBC,
                    plaintext,
                    mech_param=mech_bytes(CKM_AES_CBC, iv),
                    msg_param=iv,
                )
            except AssertionError as exc:
                xfail_if_known_ckr(
                    exc, _MESSAGE_OP_REJECT_RVS, "advertised message encrypt rejected (CKM_AES_CBC)"
                )
                raise
            assert len(ct) > 0
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_message_decrypt_single(self, p11_raw_session: Any) -> None:
        """C_MessageDecryptInit + C_DecryptMessage -- single-shot decrypt."""
        rs = p11_raw_session
        if not rs.has_mechanism("AES_CBC"):
            pytest.skip("CKM_AES_CBC not supported")
        _require_message_flags(
            rs,
            "AES_CBC",
            (int(CKF_MESSAGE_ENCRYPT), int(CKF_MESSAGE_DECRYPT)),
            "single message decrypt",
        )
        _require_message_functions(rs, *_one_message(MESSAGE_DECRYPT_FUNCS))
        key = gen_aes_key_or_xfail(rs, 256, purpose="message decrypt setup")
        plaintext = b"A" * 32
        try:
            from pkcs11_check.raw.pack import mech_bytes
            from pkcs11_check.raw.recipes import message_decrypt, message_encrypt

            iv = os.urandom(16)
            cbc_param = mech_bytes(CKM_AES_CBC, iv)
            try:
                ct = message_encrypt(
                    rs.raw, rs.sh, key, CKM_AES_CBC, plaintext, mech_param=cbc_param, msg_param=iv
                )
            except AssertionError as exc:
                xfail_if_known_ckr(
                    exc, _MESSAGE_OP_REJECT_RVS, "advertised message encrypt rejected (CKM_AES_CBC)"
                )
                raise
            try:
                pt = message_decrypt(
                    rs.raw, rs.sh, key, CKM_AES_CBC, ct, mech_param=cbc_param, msg_param=iv
                )
            except AssertionError as exc:
                xfail_if_known_ckr(
                    exc, _MESSAGE_OP_REJECT_RVS, "advertised message decrypt rejected (CKM_AES_CBC)"
                )
                raise
            assert_correct(
                actual=pt,
                expected=plaintext,
                label="AES_CBC:message decrypt(encrypt(pt)) roundtrip",
                operation="C_DecryptMessage",
                mechanism="CKM_AES_CBC",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_message_encrypt_multipart(self, p11_raw_session: Any) -> None:
        """C_MessageEncryptInit + Begin + Next + Final multipart encrypt."""
        rs = p11_raw_session
        if not rs.has_mechanism("AES_CBC"):
            pytest.skip("CKM_AES_CBC not supported")
        _require_message_flags(
            rs,
            "AES_CBC",
            (int(CKF_MESSAGE_ENCRYPT),),
            "multipart message encrypt",
        )
        _require_message_functions(rs, *MESSAGE_ENCRYPT_FUNCS)
        key = gen_aes_key_or_xfail(rs, 256, purpose="message multipart encrypt setup")
        plaintext = b"A" * 32
        try:
            from pkcs11_check.raw.pack import mech_bytes

            iv = os.urandom(16)
            iv_buf = to_ubyte_buf(iv)
            packed = mech_bytes(CKM_AES_CBC, iv)
            require_messages_in_parts(rs, packed, key, "Encrypt", iv_buf, len(iv))
            rv = rs.raw.C_MessageEncryptInit(rs.sh, packed.byref(), key)
            if rv != CKR_OK:
                _handle_message_rv(rv, "C_MessageEncryptInit")

            in_buf = to_ubyte_buf(plaintext)
            rv = rs.raw.C_EncryptMessageBegin(rs.sh, iv_buf, len(iv), None, 0)
            if rv != CKR_OK:
                _handle_message_rv(rv, "C_EncryptMessageBegin")

            out_len = CK_ULONG(0)
            rv = rs.raw.C_EncryptMessageNext(
                rs.sh,
                iv_buf,
                len(iv),
                in_buf,
                len(plaintext),
                None,
                byref(out_len),
                CKF_END_OF_MESSAGE,
            )
            if rv != CKR_OK:
                _handle_message_rv(rv, "C_EncryptMessageNext (size)")
            out_buf = (ctypes.c_ubyte * out_len.value)()
            rv = rs.raw.C_EncryptMessageNext(
                rs.sh,
                iv_buf,
                len(iv),
                in_buf,
                len(plaintext),
                out_buf,
                byref(out_len),
                CKF_END_OF_MESSAGE,
            )
            if rv != CKR_OK:
                _handle_message_rv(rv, "C_EncryptMessageNext", named=len(out_buf))

            rv = rs.raw.C_MessageEncryptFinal(rs.sh)
            if rv != CKR_OK:
                _handle_message_rv(rv, "C_MessageEncryptFinal")

            if not rs.has_mechanism_flag("AES_CBC", int(CKF_DECRYPT)):
                pytest.skip("CKM_AES_CBC does not decrypt, so the ciphertext was not checked")
            assert_correct(
                actual=decrypt_single(
                    rs.raw,
                    rs.sh,
                    key,
                    CKM_AES_CBC,
                    output_bytes("C_EncryptMessageNext", out_buf, out_len.value),
                    mech_param=packed,
                ),
                expected=plaintext,
                label="AES_CBC:C_Decrypt of a message encrypted with Begin and Next",
                operation="C_EncryptMessageNext",
                mechanism="CKM_AES_CBC",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_message_decrypt_multipart(self, p11_raw_session: Any) -> None:
        """C_MessageDecryptInit + Begin + Next + Final multipart decrypt."""
        rs = p11_raw_session
        if not rs.has_mechanism("AES_CBC"):
            pytest.skip("CKM_AES_CBC not supported")
        _require_message_flags(
            rs,
            "AES_CBC",
            (int(CKF_MESSAGE_ENCRYPT), int(CKF_MESSAGE_DECRYPT)),
            "multipart message decrypt",
        )
        _require_message_functions(rs, *MESSAGE_DECRYPT_FUNCS)
        key = gen_aes_key_or_xfail(rs, 256, purpose="message multipart decrypt setup")
        plaintext = b"A" * 32
        try:
            from pkcs11_check.raw.pack import mech_bytes
            from pkcs11_check.raw.recipes import message_encrypt

            iv = os.urandom(16)
            iv_buf = to_ubyte_buf(iv)
            cbc_param = mech_bytes(CKM_AES_CBC, iv)
            require_messages_in_parts(rs, cbc_param, key, "Decrypt", iv_buf, len(iv))
            try:
                ct = message_encrypt(
                    rs.raw, rs.sh, key, CKM_AES_CBC, plaintext, mech_param=cbc_param, msg_param=iv
                )
            except AssertionError as exc:
                xfail_if_known_ckr(
                    exc, _MESSAGE_OP_REJECT_RVS, "advertised message encrypt rejected (CKM_AES_CBC)"
                )
                raise

            packed = mech_bytes(CKM_AES_CBC, iv)
            rv = rs.raw.C_MessageDecryptInit(rs.sh, packed.byref(), key)
            if rv != CKR_OK:
                _handle_message_rv(rv, "C_MessageDecryptInit")

            in_buf = to_ubyte_buf(ct)
            rv = rs.raw.C_DecryptMessageBegin(rs.sh, iv_buf, len(iv), None, 0)
            if rv != CKR_OK:
                _handle_message_rv(rv, "C_DecryptMessageBegin")

            out_len = CK_ULONG(0)
            rv = rs.raw.C_DecryptMessageNext(
                rs.sh,
                iv_buf,
                len(iv),
                in_buf,
                len(ct),
                None,
                byref(out_len),
                CKF_END_OF_MESSAGE,
            )
            if rv != CKR_OK:
                _handle_message_rv(rv, "C_DecryptMessageNext (size)")
            out_buf = (ctypes.c_ubyte * out_len.value)()
            rv = rs.raw.C_DecryptMessageNext(
                rs.sh,
                iv_buf,
                len(iv),
                in_buf,
                len(ct),
                out_buf,
                byref(out_len),
                CKF_END_OF_MESSAGE,
            )
            if rv != CKR_OK:
                _handle_message_rv(rv, "C_DecryptMessageNext", named=len(out_buf))

            rv = rs.raw.C_MessageDecryptFinal(rs.sh)
            if rv != CKR_OK:
                _handle_message_rv(rv, "C_MessageDecryptFinal")

            assert_correct(
                actual=output_bytes("C_DecryptMessageNext", out_buf, out_len.value),
                expected=plaintext,
                label="AES_CBC:message multipart decrypt roundtrip",
                operation="C_DecryptMessageNext",
                mechanism="CKM_AES_CBC",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_message_encrypt_decrypt_roundtrip(self, p11_raw_session: Any) -> None:
        """Encrypt with message API, decrypt with standard C_Decrypt API (cross-verification)."""
        rs = p11_raw_session
        if not rs.has_mechanism("AES_CBC"):
            pytest.skip("CKM_AES_CBC not supported")
        _require_message_flags(
            rs,
            "AES_CBC",
            (int(CKF_MESSAGE_ENCRYPT),),
            "message cross-verify",
        )
        _require_message_functions(rs, *_one_message(MESSAGE_ENCRYPT_FUNCS))
        key = gen_aes_key_or_xfail(rs, 256, purpose="message cross-verify setup")
        plaintext = b"cross-verify test data padding!!"
        try:
            from pkcs11_check.raw.pack import mech_bytes
            from pkcs11_check.raw.recipes import message_encrypt

            iv = os.urandom(16)
            cbc_param = mech_bytes(CKM_AES_CBC, iv)
            try:
                ct = message_encrypt(
                    rs.raw, rs.sh, key, CKM_AES_CBC, plaintext, mech_param=cbc_param, msg_param=iv
                )
            except AssertionError as exc:
                xfail_if_known_ckr(
                    exc, _MESSAGE_OP_REJECT_RVS, "advertised message encrypt rejected (CKM_AES_CBC)"
                )
                raise
            if ct == plaintext:
                classify(
                    "wrong_result",
                    kind="crypto",
                    label="AES_CBC:message encrypt produced plaintext (no-op)",
                    operation="C_EncryptMessage",
                    mechanism="CKM_AES_CBC",
                    summary=(
                        "AES_CBC: message-API ciphertext equals the plaintext -- "
                        "encryption was a no-op (crypto break)"
                    ),
                )
            pt = decrypt_single(rs.raw, rs.sh, key, CKM_AES_CBC, ct, mech_param=cbc_param)
            assert_correct(
                actual=pt,
                expected=plaintext,
                label="AES_CBC:message-encrypt standard-decrypt cross-verify",
                operation="C_Decrypt",
                mechanism="CKM_AES_CBC",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)


class TestMessageSignVerify:
    """Test message-based sign/verify lifecycle."""

    @pytest.mark.needs_function("C_MessageSignInit")
    def test_message_sign_single(self, p11_raw_session: Any) -> None:
        """C_MessageSignInit + C_SignMessage -- single-shot sign."""
        rs = p11_raw_session
        if not rs.has_mechanism("SHA256_RSA_PKCS"):
            pytest.skip("CKM_SHA256_RSA_PKCS not supported")
        _require_message_flags(
            rs,
            "SHA256_RSA_PKCS",
            (int(CKF_MESSAGE_SIGN),),
            "single message sign",
        )
        _require_message_functions(rs, *_one_message(MESSAGE_SIGN_FUNCS))
        pub, priv = gen_rsa_keypair(rs.raw, rs.sh, 2048)
        data = b"message sign test data"
        try:
            sig = _message_sign(rs, priv, CKM_SHA256_RSA_PKCS, data)
            assert len(sig) > 0
            assert len(sig) == rsa_len(pub)
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    @pytest.mark.needs_function("C_MessageVerifyInit")
    def test_message_verify_single(self, p11_raw_session: Any) -> None:
        """C_MessageVerifyInit + C_VerifyMessage -- single-shot verify."""
        rs = p11_raw_session
        if not rs.has_mechanism("SHA256_RSA_PKCS"):
            pytest.skip("CKM_SHA256_RSA_PKCS not supported")
        _require_message_flags(
            rs,
            "SHA256_RSA_PKCS",
            (int(CKF_MESSAGE_VERIFY),),
            "single message verify",
        )
        _require_message_functions(rs, *_one_message(MESSAGE_VERIFY_FUNCS))
        pub, priv = gen_rsa_keypair(rs.raw, rs.sh, 2048)
        data = b"message verify test data"
        try:
            sig = sign_single(rs.raw, rs.sh, priv, CKM_SHA256_RSA_PKCS, data)
            result = _message_verify(rs, pub, CKM_SHA256_RSA_PKCS, data, sig)
            require_verified(result, mechanism=CKM_SHA256_RSA_PKCS, operation="C_VerifyMessage")
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    @pytest.mark.needs_function("C_MessageSignInit")
    def test_message_sign_verify_roundtrip(self, p11_raw_session: Any) -> None:
        """Sign with message API, verify with standard C_Verify API (cross-verification)."""
        rs = p11_raw_session
        if not rs.has_mechanism("SHA256_RSA_PKCS"):
            pytest.skip("CKM_SHA256_RSA_PKCS not supported")
        _require_message_flags(
            rs,
            "SHA256_RSA_PKCS",
            (int(CKF_MESSAGE_SIGN),),
            "single message sign cross-verification",
        )
        _require_message_functions(rs, *_one_message(MESSAGE_SIGN_FUNCS))
        pub, priv = gen_rsa_keypair(rs.raw, rs.sh, 2048)
        data = b"cross-verify sign data payload"
        try:
            sig = _message_sign(rs, priv, CKM_SHA256_RSA_PKCS, data)
            _assert_signature_verifies(
                verify_single(rs.raw, rs.sh, pub, CKM_SHA256_RSA_PKCS, data, sig),
                made_by="C_SignMessage",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    @pytest.mark.needs_function("C_MessageSignInit")
    def test_message_sign_multipart(self, p11_raw_session: Any) -> None:
        """C_MessageSignInit + C_SignMessageBegin + C_SignMessageNext + C_MessageSignFinal."""
        rs = p11_raw_session
        if not rs.has_mechanism("SHA256_RSA_PKCS"):
            pytest.skip("CKM_SHA256_RSA_PKCS not supported")
        _require_message_flags(
            rs,
            "SHA256_RSA_PKCS",
            (int(CKF_MESSAGE_SIGN),),
            "multipart message sign",
        )
        _require_message_functions(rs, *MESSAGE_SIGN_FUNCS)
        pub, priv = gen_rsa_keypair(rs.raw, rs.sh, 2048)
        try:
            require_messages_in_parts(rs, mech_simple(CKM_SHA256_RSA_PKCS), priv, "Sign")
            sig = _message_sign_multipart(
                rs, priv, CKM_SHA256_RSA_PKCS, [b"part one ", b"part two ", b"part three"]
            )
            assert len(sig) == rsa_len(pub)
            _assert_signature_verifies(
                verify_single(
                    rs.raw, rs.sh, pub, CKM_SHA256_RSA_PKCS, b"part one part two part three", sig
                ),
                made_by="C_SignMessageNext",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    @pytest.mark.needs_function("C_MessageVerifyInit")
    def test_message_verify_bad_signature(self, p11_raw_session: Any) -> None:
        """C_VerifyMessage with wrong signature should fail."""
        rs = p11_raw_session
        if not rs.has_mechanism("SHA256_RSA_PKCS"):
            pytest.skip("CKM_SHA256_RSA_PKCS not supported")
        _require_message_flags(
            rs,
            "SHA256_RSA_PKCS",
            (int(CKF_MESSAGE_VERIFY),),
            "single message verify bad signature",
        )
        _require_message_functions(rs, *_one_message(MESSAGE_VERIFY_FUNCS))
        pub, priv = gen_rsa_keypair(rs.raw, rs.sh, 2048)
        data = b"correct data"
        try:
            result = _message_verify(
                rs,
                pub,
                CKM_SHA256_RSA_PKCS,
                data,
                bytes(rsa_len(pub)),
                expect_valid=False,
            )
            _assert_signature_rejected(result, operation="C_VerifyMessage")
            # One changed bit: a module that only looks for an empty signature takes it.
            signature = sign_single(rs.raw, rs.sh, priv, CKM_SHA256_RSA_PKCS, data)
            changed = signature[:-1] + bytes([signature[-1] ^ 0x01])
            result = _message_verify(
                rs, pub, CKM_SHA256_RSA_PKCS, data, changed, expect_valid=False
            )
            _assert_signature_rejected(result, operation="C_VerifyMessage")
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    @pytest.mark.needs_function("C_MessageVerifyInit")
    def test_message_verify_multipart(self, p11_raw_session: Any) -> None:
        """C_MessageVerifyInit + Begin + Next + Final verifies a multipart message."""
        rs = p11_raw_session
        if not rs.has_mechanism("SHA256_RSA_PKCS"):
            pytest.skip("CKM_SHA256_RSA_PKCS not supported")
        _require_message_flags(
            rs,
            "SHA256_RSA_PKCS",
            (int(CKF_MESSAGE_VERIFY),),
            "multipart message verify",
        )
        _require_message_functions(rs, *MESSAGE_VERIFY_FUNCS)
        pub, priv = gen_rsa_keypair(rs.raw, rs.sh, 2048)
        parts = [b"part one ", b"part two ", b"part three"]
        try:
            require_messages_in_parts(rs, mech_simple(CKM_SHA256_RSA_PKCS), pub, "Verify")
            signature = sign_single(rs.raw, rs.sh, priv, CKM_SHA256_RSA_PKCS, b"".join(parts))
            require_verified(
                _message_verify_multipart(rs, pub, CKM_SHA256_RSA_PKCS, parts, signature),
                mechanism=CKM_SHA256_RSA_PKCS,
                operation="C_VerifyMessageNext",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    @pytest.mark.needs_function("C_MessageVerifyInit")
    def test_message_verify_multipart_bad_signature(self, p11_raw_session: Any) -> None:
        """A bad multipart signature follows the clean-versus-non-clean policy."""
        rs = p11_raw_session
        if not rs.has_mechanism("SHA256_RSA_PKCS"):
            pytest.skip("CKM_SHA256_RSA_PKCS not supported")
        _require_message_flags(
            rs,
            "SHA256_RSA_PKCS",
            (int(CKF_MESSAGE_VERIFY),),
            "multipart message verify bad signature",
        )
        _require_message_functions(rs, *MESSAGE_VERIFY_FUNCS)
        pub, priv = gen_rsa_keypair(rs.raw, rs.sh, 2048)
        parts = [b"correct data ", b"with multiple parts"]
        try:
            require_messages_in_parts(rs, mech_simple(CKM_SHA256_RSA_PKCS), pub, "Verify")
            signature = sign_single(rs.raw, rs.sh, priv, CKM_SHA256_RSA_PKCS, b"".join(parts))
            bad_signature = signature[:-1] + bytes([signature[-1] ^ 0x01])
            result = _message_verify_multipart(
                rs, pub, CKM_SHA256_RSA_PKCS, parts, bad_signature, expect_valid=False
            )
            _assert_signature_rejected(result, operation="C_VerifyMessageNext")
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)


class TestMessageAvailability:
    """Verify message-based functions are present in v3.0+ modules."""

    @pytest.mark.needs_function("C_MessageEncryptInit")
    def test_message_functions_available(self, p11_raw_session: Any) -> None:
        """All 20 message functions should be present on v3.0+ modules."""
        rs = p11_raw_session
        available = rs.raw.available_function_names()
        missing = [name for name in ALL_MESSAGE_FUNCS if name not in available]
        if missing:
            pytest.skip(f"Message functions not available: {', '.join(missing)}")
        assert all(name in available for name in ALL_MESSAGE_FUNCS)
