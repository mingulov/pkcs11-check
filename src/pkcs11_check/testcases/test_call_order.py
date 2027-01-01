"""Calls in an order that PKCS#11 does not allow.

A function of an operation needs the Init before it, there is one operation of a kind in a session,
and a single-part function "cannot be used to terminate a multi-part operation, and MUST be called
after" the Init "without intervening" Update calls (v3.2, sections 5.8.2, 5.10.2, 5.12.2, 5.13.2 and
5.15.2). A module that takes such a call may use the data of both or lose some of it, and the caller
is not told. A result that fits neither way is wrong and fails. Otherwise the accepted call is a
deviation of the module, and an expected failure.
"""

from __future__ import annotations

import ctypes
from collections.abc import Iterable
from ctypes import byref
from typing import Any, NoReturn

import pytest

from pkcs11_check.classification import fail_as, xfail_as
from pkcs11_check.raw.pack import PackedMechanism, mech_simple
from pkcs11_check.raw.recipes import (
    RSAUsage,
    decrypt_single,
    destroy_quietly,
    digest_single,
    encrypt_single,
    output_of,
    sign_single,
    to_ubyte_buf,
)
from pkcs11_check.raw.rv import expect_rv
from pkcs11_check.raw.types_std import (
    CK_OBJECT_HANDLE,
    CK_ULONG,
    CKA_DECRYPT,
    CKA_ENCRYPT,
    CKA_SIGN,
    CKA_TOKEN,
    CKA_VERIFY,
    CKF_DECRYPT,
    CKF_ENCRYPT,
    CKF_SIGN,
    CKF_SIGN_RECOVER,
    CKF_VERIFY,
    CKF_VERIFY_RECOVER,
    CKK_GENERIC_SECRET,
    CKM_RSA_PKCS,
    CKM_SHA256,
    CKM_SHA256_HMAC,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_KEY_INDIGESTIBLE,
    CKR_OK,
    CKR_OPERATION_ACTIVE,
    CKR_OPERATION_NOT_INITIALIZED,
    CKR_SIGNATURE_INVALID,
)
from pkcs11_check.testcases._block_cipher import block_cipher_or_skip
from pkcs11_check.testcases._key_pairs import KeyUse
from pkcs11_check.testcases._well_formed import judge_valid_start, skip_missing_function
from pkcs11_check.testcases.conftest import (
    classify_negative_rv,
    classify_refusal,
    gen_aes_key_or_xfail,
    gen_nist_keypair_or_xfail,
    gen_rsa_keypair_or_xfail,
    import_secret_key_negotiated,
    skip_unless_mechanism,
    skip_unless_mechanism_flag,
)

pytestmark = pytest.mark.access

_FIRST, _SECOND = bytes(range(16)), bytes(range(100, 116))


def _accepted(function: str, label: str, what: str, expected: int) -> NoReturn:
    """The module took a call that it had to refuse, and gave no wrong result."""
    xfail_as(
        "honest_deviation",
        kind="lifecycle",
        label=label,
        operation=function,
        inherit_mechanism=False,
        expected=expected,
        actual=CKR_OK,
        summary=f"{label} returned CKR_OK: {what}",
    )


def _output(rs: Any, function: str, data: bytes) -> tuple[int, bytes]:
    out, out_len = (ctypes.c_ubyte * 256)(), CK_ULONG(256)
    rv = getattr(rs.raw, function)(rs.sh, to_ubyte_buf(data), len(data), out, byref(out_len))
    return int(rv), output_of(function, int(rv), out, out_len.value)


def _judge_mixed(
    function: str, rv: int, given: bytes, joined: Iterable[bytes], alone: bytes
) -> None:
    """Judge ``function`` for `_SECOND` after an Update with `_FIRST`."""
    label = f"{function} after {function}Update"
    if rv != CKR_OK:
        classify_refusal(rv, (CKR_OPERATION_ACTIVE,), label=label, operation=function)
        return
    whole, last = given in joined, given == alone
    if whole or last:
        parts = "it ended the operation in parts"
        lost = "it lost the data of the Update, which had returned CKR_OK"
        # In ECB mode both give the same result.
        what = f"{parts}, or {lost}" if whole and last else parts if whole else lost
        _accepted(function, label, what, CKR_OPERATION_ACTIVE)
    fail_as(
        "wrong_result",
        kind="crypto",
        label=label,
        operation=function,
        expected=alone,
        actual=given,
        summary=f"{label} returned CKR_OK and a result that fits neither the data of both "
        "calls nor the data of the last one",
    )


def test_digest_after_an_update(p11_raw_session: Any) -> None:
    rs = p11_raw_session
    skip_unless_mechanism(rs, "SHA256")
    joined = digest_single(rs.raw, rs.sh, CKM_SHA256, _FIRST + _SECOND)
    alone = digest_single(rs.raw, rs.sh, CKM_SHA256, _SECOND)
    mech = mech_simple(CKM_SHA256)
    expect_rv(rs.raw.C_DigestInit(rs.sh, mech.byref()), CKR_OK, operation="C_DigestInit")
    expect_rv(
        rs.raw.C_DigestUpdate(rs.sh, to_ubyte_buf(_FIRST), 16), CKR_OK, operation="C_DigestUpdate"
    )
    _judge_mixed("C_Digest", *_output(rs, "C_Digest", _SECOND), [joined], alone)


@pytest.mark.key_is_a_means
@pytest.mark.parametrize("function", ["C_Encrypt", "C_Decrypt"])
def test_cipher_after_an_update(p11_raw_session: Any, function: str) -> None:
    rs = p11_raw_session
    mode = block_cipher_or_skip(rs, int(CKF_ENCRYPT), int(CKF_DECRYPT))
    key = gen_aes_key_or_xfail(rs, attrs={CKA_TOKEN: False, CKA_ENCRYPT: True, CKA_DECRYPT: True})
    run = encrypt_single if function == "C_Encrypt" else decrypt_single
    try:
        joined = run(rs.raw, rs.sh, key, mode.mechanism, _FIRST + _SECOND, mech_param=mode.packed())
        alone = run(rs.raw, rs.sh, key, mode.mechanism, _SECOND, mech_param=mode.packed())
        mech = mode.packed()
        rv = getattr(rs.raw, f"{function}Init")(rs.sh, mech.byref(), key)
        judge_valid_start(rs, rv, f"{function}Init", mode.mechanism)
        rv, before = _output(rs, f"{function}Update", _FIRST)
        expect_rv(rv, CKR_OK, operation=f"{function}Update")
        # The Update may keep back a part of the output.
        rests = [joined[len(before) :], joined]
        _judge_mixed(function, *_output(rs, function, _SECOND), rests, alone)
    finally:
        destroy_quietly(rs.raw, rs.sh, key)


def _hmac_key(rs: Any) -> int:
    for flag in (CKF_SIGN, CKF_VERIFY):
        skip_unless_mechanism_flag(rs, "SHA256_HMAC", int(flag))
    return import_secret_key_negotiated(
        rs,
        CKK_GENERIC_SECRET,
        bytes(range(32)),
        attrs={CKA_TOKEN: False, CKA_SIGN: True, CKA_VERIFY: True},
        purpose="HMAC key",
    )


def test_sign_after_an_update(p11_raw_session: Any) -> None:
    rs = p11_raw_session
    key = _hmac_key(rs)
    try:
        joined = sign_single(rs.raw, rs.sh, key, CKM_SHA256_HMAC, _FIRST + _SECOND)
        alone = sign_single(rs.raw, rs.sh, key, CKM_SHA256_HMAC, _SECOND)
        _start_mac(rs, "C_Sign", key)
        _judge_mixed("C_Sign", *_output(rs, "C_Sign", _SECOND), [joined], alone)
    finally:
        destroy_quietly(rs.raw, rs.sh, key)


def _start_mac(rs: Any, function: str, key: int) -> None:
    mech = mech_simple(CKM_SHA256_HMAC)
    rv = getattr(rs.raw, f"{function}Init")(rs.sh, mech.byref(), key)
    judge_valid_start(rs, rv, f"{function}Init", CKM_SHA256_HMAC)
    rv = getattr(rs.raw, f"{function}Update")(rs.sh, to_ubyte_buf(_FIRST), len(_FIRST))
    expect_rv(rv, CKR_OK, operation=f"{function}Update")


def test_verify_after_an_update(p11_raw_session: Any) -> None:
    """The MAC is that of the data of both calls, so the answer tells what was verified."""
    rs = p11_raw_session
    key = _hmac_key(rs)
    label = "C_Verify after C_VerifyUpdate"
    try:
        mac = sign_single(rs.raw, rs.sh, key, CKM_SHA256_HMAC, _FIRST + _SECOND)
        _start_mac(rs, "C_Verify", key)
        rv = int(
            rs.raw.C_Verify(rs.sh, to_ubyte_buf(_SECOND), len(_SECOND), to_ubyte_buf(mac), len(mac))
        )
        if rv == CKR_OK:
            _accepted("C_Verify", label, "it ended the operation in parts", CKR_OPERATION_ACTIVE)
        # CKR_SIGNATURE_INVALID: it verified, and without the data of the Update.
        expected = (CKR_OPERATION_ACTIVE, CKR_OPERATION_NOT_INITIALIZED)
        if rv == CKR_SIGNATURE_INVALID:
            classify_negative_rv(rv, expected, label=label, operation="C_Verify")
        classify_refusal(rv, expected, label=label, operation="C_Verify")
    finally:
        destroy_quietly(rs.raw, rs.sh, key)


def judge_second_init(function: str, rv: int) -> None:
    """``rv`` answers a start while an operation of the same kind is active."""
    label = f"second {function} with an active operation"
    if rv == CKR_OK:
        _accepted(function, label, "nobody knows which of the two goes on", CKR_OPERATION_ACTIVE)
    classify_negative_rv(rv, (CKR_OPERATION_ACTIVE,), label=label, operation=function)


@pytest.mark.key_is_a_means
@pytest.mark.parametrize("function", ["C_VerifyInit", "C_SignRecoverInit", "C_VerifyRecoverInit"])
def test_second_init(p11_raw_session: Any, function: str) -> None:
    """The other operations are in ckr/test_ckr_raw_state.py, and those for messages in
    test_message_encrypt_aead.py and test_signature_families.py."""
    rs = p11_raw_session
    flag, use = {
        "C_VerifyInit": (CKF_VERIFY, KeyUse.SIGN),
        "C_SignRecoverInit": (CKF_SIGN_RECOVER, KeyUse.RECOVER),
        "C_VerifyRecoverInit": (CKF_VERIFY_RECOVER, KeyUse.RECOVER),
    }[function]
    skip_unless_mechanism_flag(rs, "RSA_PKCS", int(flag))
    usage = RSAUsage.RECOVER if use is KeyUse.RECOVER else None
    public, private = gen_rsa_keypair_or_xfail(rs, 2048, use, usage=usage)
    key = private if "Sign" in function else public
    mech: PackedMechanism = mech_simple(CKM_RSA_PKCS)
    try:
        first = int(getattr(rs.raw, function)(rs.sh, mech.byref(), key))
        judge_valid_start(rs, first, function, CKM_RSA_PKCS)
        judge_second_init(function, int(getattr(rs.raw, function)(rs.sh, mech.byref(), key)))
    finally:
        for handle in (public, private):
            destroy_quietly(rs.raw, rs.sh, handle)


def test_second_search(p11_raw_session: Any) -> None:
    """Section 5.7.7: "At most one search operation may be active at a given time"."""
    rs = p11_raw_session
    expect_rv(rs.raw.C_FindObjectsInit(rs.sh, None, 0), CKR_OK, operation="C_FindObjectsInit")
    try:
        judge_second_init("C_FindObjectsInit", int(rs.raw.C_FindObjectsInit(rs.sh, None, 0)))
    finally:
        rs.raw.C_FindObjectsFinal(rs.sh)


def _judge_without_init(function: str, rv: int) -> None:
    label = f"{function} without an active operation"
    if rv == CKR_OK:
        _accepted(function, label, "it did nothing", CKR_OPERATION_NOT_INITIALIZED)
    if rv == CKR_FUNCTION_NOT_SUPPORTED:
        skip_missing_function(function)
    classify_negative_rv(rv, (CKR_OPERATION_NOT_INITIALIZED,), label=label, operation=function)


def test_search_without_init(p11_raw_session: Any) -> None:
    rs = p11_raw_session
    handles, count = (CK_OBJECT_HANDLE * 4)(), CK_ULONG(0)
    rv = int(rs.raw.C_FindObjects(rs.sh, handles, 4, byref(count)))
    if rv == CKR_OK and count.value:
        fail_as(
            "self_contradiction",
            kind="lifecycle",
            label="C_FindObjects without an active operation",
            operation="C_FindObjects",
            inherit_mechanism=False,
            expected=CKR_OPERATION_NOT_INITIALIZED,
            actual=rv,
            summary=f"C_FindObjects gave {count.value} objects, but no search was started",
        )
    _judge_without_init("C_FindObjects", rv)


def test_end_of_a_search_without_init(p11_raw_session: Any) -> None:
    rs = p11_raw_session
    _judge_without_init("C_FindObjectsFinal", int(rs.raw.C_FindObjectsFinal(rs.sh)))


@pytest.mark.key_is_a_means
def test_digest_key_without_init(p11_raw_session: Any) -> None:
    rs = p11_raw_session
    key = gen_aes_key_or_xfail(rs, attrs={CKA_TOKEN: False}, purpose="key to digest")
    try:
        _judge_without_init("C_DigestKey", int(rs.raw.C_DigestKey(rs.sh, key)))
    finally:
        destroy_quietly(rs.raw, rs.sh, key)


@pytest.mark.key_is_a_means
@pytest.mark.parametrize("half", ["public", "private"])
def test_digest_key_that_is_not_secret(p11_raw_session: Any, half: str) -> None:
    """Section 5.12.4: the function digests "the value of a secret key", and a key pair has none."""
    rs = p11_raw_session
    skip_unless_mechanism(rs, "SHA256")
    pair = gen_nist_keypair_or_xfail(rs, {CKA_TOKEN: False}, {CKA_TOKEN: False})
    secret = 0
    try:
        secret = gen_aes_key_or_xfail(rs, attrs={CKA_TOKEN: False}, purpose="key to digest")
        mech = mech_simple(CKM_SHA256)
        control = _digest_key(rs, mech, secret)
        if control == CKR_FUNCTION_NOT_SUPPORTED:
            skip_missing_function("C_DigestKey")
        if control != CKR_OK:  # section 5.12.4 lets a token refuse any key
            classify_refusal(control, label="C_DigestKey of an AES key", operation="C_DigestKey")
            pytest.skip("the token digests no AES key, so its refusal of another key shows nothing")
        rv = _digest_key(rs, mech, pair[0] if half == "public" else pair[1])
        label = f"C_DigestKey of a {half} key"
        if rv == CKR_OK:
            _accepted(
                "C_DigestKey", label, "nobody can tell what was digested", CKR_KEY_INDIGESTIBLE
            )
        classify_refusal(rv, label=label, operation="C_DigestKey")
    finally:
        for handle in (*pair, secret):
            if handle:
                destroy_quietly(rs.raw, rs.sh, handle)


def _digest_key(rs: Any, mech: PackedMechanism, key: int) -> int:
    """The answer of C_DigestKey in an operation of its own."""
    expect_rv(rs.raw.C_DigestInit(rs.sh, mech.byref()), CKR_OK, operation="C_DigestInit")
    rv = int(rs.raw.C_DigestKey(rs.sh, key))
    out, out_len = (ctypes.c_ubyte * 64)(), CK_ULONG(64)
    rs.raw.C_DigestFinal(rs.sh, out, byref(out_len))  # ends it for the next call
    return rv
