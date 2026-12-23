"""Tests for PKCS#11 error handling, edge cases, and robustness.

Covers invalid operations, boundary conditions, empty inputs,
session edge cases, and key lifecycle.

Migrated to pkcs11_check.raw -- error tests use raw C_* calls with
specific CKR code checks; happy-path tests use recipes.
"""

from __future__ import annotations

import ctypes
import hashlib
from ctypes import byref
from typing import Any, NoReturn

import pytest

from pkcs11_check.classification import Classification, classify, raise_for_record, record_as
from pkcs11_check.raw.pack import mech_bytes, mech_simple
from pkcs11_check.raw.recipes import (
    create_object,
    destroy_quietly,
    digest_single,
    encrypt_single,
    gen_aes_key,
    generate_random,
    input_random_bytes,
    read_attributes,
    sign_single,
    verify_single,
)
from pkcs11_check.raw.rv import (
    CkrAssertionError,
    ckr_name,
    is_standard_ckr,
    is_vendor_defined_ckr,
)
from pkcs11_check.raw.types_std import (
    CK_ULONG,
    CKA_CLASS,
    CKA_DECRYPT,
    CKA_ENCRYPT,
    CKA_KEY_TYPE,
    CKA_LABEL,
    CKA_TOKEN,
    CKA_VALUE,
    CKF_ENCRYPT,
    CKK_AES,
    CKM_AES_CBC_PAD,
    CKM_AES_ECB,
    CKM_RSA_PKCS,
    CKM_SHA256,
    CKM_SHA256_RSA_PKCS,
    CKM_SHA384_RSA_PKCS,
    CKO_SECRET_KEY,
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_ENCRYPTED_DATA_INVALID,
    CKR_ENCRYPTED_DATA_LEN_RANGE,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_KEY_HANDLE_INVALID,
    CKR_KEY_SIZE_RANGE,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OBJECT_HANDLE_INVALID,
    CKR_OK,
    CKR_SIGNATURE_INVALID,
    CKR_SIGNATURE_LEN_RANGE,
)
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE, attr_or_record
from pkcs11_check.testcases._block_cipher import block_cipher_or_skip
from pkcs11_check.testcases._key_pairs import KeyUse, gen_rsa_keypair
from pkcs11_check.testcases._rsa_rejection import (
    V15Attempt,
    assess_v15_samples,
    attempt_evidence,
    observe_v15_sample,
    sample_evidence,
)
from pkcs11_check.testcases.conftest import (
    AES_KEYGEN_RUNTIME_REJECT_RVS,
    KEYPAIR_RUNTIME_REJECT_RVS,
    classify_negative_rv,
    skip_unless_generate_random_supported,
    skip_unless_mechanism,
    skip_unless_mechanism_flag,
    xfail_if_known_ckr,
)

pytestmark = pytest.mark.security

# ---------------------------------------------------------------------------
# Acceptable CKR sets per error category
# ---------------------------------------------------------------------------

# M-15: narrowed to the spec codes. A module reporting a crypto failure as
# a generic error is a noted deviation (nonspec_reject xfail), not a
# spec-correct pass. Pinned by tests/test_expected_rv_set_pins.py.
_VERIFY_MISMATCH_RVS = {
    CKR_SIGNATURE_INVALID,
    CKR_SIGNATURE_LEN_RANGE,
}

_KEY_FUNCTION_RVS = {
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
    CKR_ARGUMENTS_BAD,
}

_DECRYPT_GARBAGE_RVS = {
    CKR_ENCRYPTED_DATA_INVALID,
    CKR_ENCRYPTED_DATA_LEN_RANGE,
}

#: Fixed-garbage probe width: the 256 zero bytes are both the ciphertext and
#: the output capacity (RSA-2048, so the mechanism maximum is 256 - 11 = 245).
_GARBAGE_CAPACITY = 256


def _fail_garbage_overrun(
    *, first: V15Attempt, repeat: V15Attempt | None, bad_label: str
) -> NoReturn:
    """Terminal ``wrong_result`` for an impossible garbage length claim.

    A CKR_OK length beyond capacity cannot be read safely, so no repeat runs
    past it (fail closed, mirroring the structured overrun stop).
    """
    bad = first if bad_label == "first" else repeat
    assert bad is not None and bad.reported_len is not None
    classify(
        "wrong_result",
        kind="crypto",
        label="C_Decrypt of random garbage under RSA-PKCS",
        operation="C_Decrypt",
        mechanism="CKM_RSA_PKCS",
        actual="CKR_OK",
        summary="module returned CKR_OK claiming "
        f"{bad.reported_len} output bytes for invalid RSA-PKCS padding, "
        f"exceeding buffer capacity ({bad.capacity}); malformed output "
        "length, not a proved plaintext exposure",
        detail={
            "attempt": bad_label,
            "reported": bad.reported_len,
            "capacity": bad.capacity,
            "mechanism_max": _GARBAGE_CAPACITY - 11,
            "first": attempt_evidence(first),
            "repeat": None if repeat is None else attempt_evidence(repeat),
        },
    )
    raise AssertionError("unreachable: wrong_result must raise")


def _gen_aes_key_or_xfail(
    rs: Any,
    *,
    bits: int = 128,
    attrs: dict[Any, Any] | None = None,
    purpose: str,
) -> int:
    skip_unless_mechanism(rs, "AES_KEY_GEN")
    try:
        return gen_aes_key(rs.raw, rs.sh, bits, attrs=attrs)
    except AssertionError as exc:
        xfail_if_known_ckr(
            exc,
            AES_KEYGEN_RUNTIME_REJECT_RVS,
            f"AES_KEY_GEN advertised but AES-{bits} key generation for {purpose} "
            "is not operational",
        )
    raise


def _gen_rsa_keypair_or_xfail(
    rs: Any,
    *,
    bits: int = 2048,
    public_attrs: dict[Any, Any] | None = None,
    private_attrs: dict[Any, Any] | None = None,
    purpose: str,
    needs: KeyUse | None = None,
) -> tuple[int, int]:
    skip_unless_mechanism(rs, "RSA_PKCS_KEY_PAIR_GEN")
    try:
        return gen_rsa_keypair(
            rs.raw,
            rs.sh,
            bits,
            needs,
            public_attrs=public_attrs,
            private_attrs=private_attrs,
        )
    except AssertionError as exc:
        xfail_if_known_ckr(
            exc,
            KEYPAIR_RUNTIME_REJECT_RVS,
            f"RSA_PKCS_KEY_PAIR_GEN advertised but keypair generation for {purpose} "
            "is not operational",
        )
    raise


_ADVERTISED_FUNCTION_UNAVAILABLE_RVS = {
    CKR_FUNCTION_NOT_SUPPORTED,
}


def _xfail_if_advertised_function_unavailable(rv: int, mechanism: str, purpose: str) -> None:
    if rv in _ADVERTISED_FUNCTION_UNAVAILABLE_RVS:
        classify(
            "not_operational",
            label=f"{mechanism}:{purpose}",
            mechanism=mechanism,
            actual=rv,
            summary=f"{mechanism} advertised but {purpose} is not operational: {ckr_name(rv)}",
        )


def _xfail_on_empty_input_reject(rv: int, *, label: str, operation: str, mechanism: str) -> None:
    """Classify a clean refusal of a well-defined empty-input op as xfail.

    Empty input is valid for digest/sign/padded-encrypt: digest and
    signatures over ``b""`` are well-defined, and CBC_PAD encryption of
    empty input must yield one full padding block. A module that refuses
    such an op deviates (xfail) -- no reject code passes here. An
    undefined CK_RV is a return-value-contract violation (fail).
    """
    if not (is_standard_ckr(rv) or is_vendor_defined_ckr(rv)):
        classify(
            "self_contradiction",
            kind="metadata",
            label=label,
            operation=operation,
            mechanism=mechanism,
            actual=rv,
            expected=("CKR_OK",),
            summary=f"{label}: rejected with undefined CK_RV {ckr_name(rv)}, expected CKR_OK",
        )
        return  # classify() raises; defensive
    classify(
        "nonspec_reject",
        label=label,
        operation=operation,
        mechanism=mechanism,
        actual=rv,
        expected=("CKR_OK",),
        summary=f"{label}: rejected well-defined empty input with {ckr_name(rv)}, expected CKR_OK",
    )


def _classify_accepted_invalid_size_key(rs: Any, handle: int) -> None:
    """Usability probe for an invalid-size key the module accepted (F-11).

    The caller established ``C_GenerateKey`` returned ``CKR_OK`` for a
    1-byte AES key. Probe whether the handle actually encrypts: a
    working 1-byte AES key is broken crypto (fail); a dangling handle
    the module itself cannot use is a deviation (xfail).
    """
    try:
        encrypt_single(
            rs.raw,
            rs.sh,
            handle,
            CKM_AES_ECB,
            b"0123456789abcdef",
        )
    except CkrAssertionError as exc:
        if not (is_standard_ckr(exc.rv) or is_vendor_defined_ckr(exc.rv)):
            classify(
                "self_contradiction",
                kind="metadata",
                label="1-byte AES key accepted but unusable",
                operation="C_Encrypt",
                mechanism="AES_ECB",
                actual=exc.rv,
                summary="module accepted a 1-byte AES key, then answered the "
                f"usability probe with undefined CK_RV {ckr_name(exc.rv)}",
            )
            return  # classify() raises; defensive
        classify(
            "honest_deviation",
            label="1-byte AES key accepted but unusable",
            operation="C_Encrypt",
            mechanism="AES_ECB",
            actual=exc.rv,
            summary=f"module accepted a 1-byte AES key it cannot encrypt with: {ckr_name(exc.rv)}",
        )
        return  # classify() raises; defensive
    classify(
        "accepted_invalid",
        kind="crypto",
        label="1-byte AES key accepted and usable",
        operation="C_Encrypt",
        mechanism="AES_ECB",
        actual="CKR_OK",
        summary="module generated a 1-byte AES key that encrypts (broken crypto)",
    )


class TestInvalidOperations:
    def test_invalid_mechanism_param(self, p11_raw_session: Any) -> None:
        """Using wrong mechanism parameters should raise or produce garbage."""
        rs = p11_raw_session
        skip_unless_mechanism(rs, "AES_CBC_PAD")
        key = _gen_aes_key_or_xfail(rs, bits=128, purpose="invalid-parameter check")
        try:
            mech = mech_bytes(CKM_AES_CBC_PAD, b"short")
            rv = rs.raw.C_EncryptInit(rs.sh, mech.byref(), key)
            _xfail_if_advertised_function_unavailable(
                rv,
                "AES_CBC_PAD",
                "invalid-parameter check",
            )
            if rv == CKR_OK:
                # Init succeeded, try encrypt -- module may reject at this stage
                out_len = CK_ULONG(0)
                in_buf = (ctypes.c_ubyte * 16)(*b"0123456789abcdef")
                rv = rs.raw.C_Encrypt(
                    rs.sh,
                    in_buf,
                    16,
                    None,
                    byref(out_len),
                )
                if rv == CKR_OK:
                    out_buf = (ctypes.c_ubyte * out_len.value)()
                    rv = rs.raw.C_Encrypt(
                        rs.sh,
                        in_buf,
                        16,
                        out_buf,
                        byref(out_len),
                    )
                    # If we got OK both times, the module accepted a short IV
                    assert isinstance(bytes(out_buf[: out_len.value]), bytes)
                else:
                    classify_negative_rv(
                        rv,
                        (CKR_MECHANISM_PARAM_INVALID,),
                        label="C_Encrypt with an undersized AES-CBC-PAD IV",
                    )
            else:
                classify_negative_rv(
                    rv,
                    (CKR_MECHANISM_PARAM_INVALID,),
                    label="C_EncryptInit with an undersized AES-CBC-PAD IV",
                )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_generate_key_invalid_size(self, p11_raw_session: Any) -> None:
        """Requesting unsupported key size should fail or produce unusable key."""
        rs = p11_raw_session
        skip_unless_mechanism(rs, "AES_KEY_GEN")
        from pkcs11_check.raw.pack import attr_ulong, template
        from pkcs11_check.raw.types_std import (
            CK_OBJECT_HANDLE,
            CKA_VALUE_LEN,
            CKM_AES_KEY_GEN,
        )

        packed = [attr_ulong(CKA_VALUE_LEN, 13 // 8)]  # 1 byte -- invalid
        tmpl = template(*packed)
        mech = mech_simple(CKM_AES_KEY_GEN)
        key = CK_OBJECT_HANDLE(0)
        rv = rs.raw.C_GenerateKey(
            rs.sh,
            mech.byref(),
            tmpl.ptr,
            tmpl.count,
            byref(key),
        )
        if rv == CKR_OK:
            # The module accepted an invalid 1-byte AES key: probe whether
            # the handle is actually usable instead of passing silently.
            try:
                if not rs.has_mechanism("AES_ECB"):
                    classify(
                        "honest_deviation",
                        label="1-byte AES key accepted; usability untestable",
                        operation="C_GenerateKey",
                        mechanism="AES_KEY_GEN",
                        actual=rv,
                        summary="module accepted a 1-byte AES key; no AES_ECB to probe it with",
                    )
                _classify_accepted_invalid_size_key(rs, key.value)
            finally:
                destroy_quietly(rs.raw, rs.sh, key.value)
        else:
            _xfail_if_advertised_function_unavailable(
                rv,
                "AES_KEY_GEN",
                "invalid-size key generation",
            )
            classify_negative_rv(
                rv,
                (CKR_KEY_SIZE_RANGE, CKR_ATTRIBUTE_VALUE_INVALID),
                label="C_GenerateKey for an invalid AES key size",
            )

    def test_verify_with_wrong_mechanism(self, p11_raw_session: Any) -> None:
        """Sign with one mechanism, verify with another -- should fail or differ."""
        rs = p11_raw_session
        skip_unless_mechanism(rs, "SHA256_RSA_PKCS")
        skip_unless_mechanism(rs, "SHA384_RSA_PKCS")
        pub, priv = _gen_rsa_keypair_or_xfail(
            rs,
            purpose="wrong-mechanism verification",
            needs=KeyUse.SIGN,
        )
        try:
            data = b"mechanism mismatch test"
            sig = sign_single(rs.raw, rs.sh, priv, CKM_SHA256_RSA_PKCS, data)

            # Attempt verify with a different hash mechanism
            mech = mech_simple(CKM_SHA384_RSA_PKCS)
            rv = rs.raw.C_VerifyInit(rs.sh, mech.byref(), pub)
            if rv == CKR_OK:
                data_buf = (ctypes.c_ubyte * len(data))(*data)
                sig_buf = (ctypes.c_ubyte * len(sig))(*sig)
                rv = rs.raw.C_Verify(
                    rs.sh,
                    data_buf,
                    len(data),
                    sig_buf,
                    len(sig),
                )
                # crypto-correctness: a signature produced under one hash
                # mechanism that verifies under a different hash mechanism
                # (CKR_OK) accepts a signature over the wrong message digest --
                # a break for any provider -> fail; an expected reject -> pass;
                # another clean reject -> xfail.
                classify_negative_rv(
                    rv,
                    tuple(_VERIFY_MISMATCH_RVS),
                    label="verify a SHA256-RSA signature under a SHA384-RSA mechanism",
                )
            else:
                # VerifyInit itself rejected the cross-mechanism use -- a clean,
                # acceptable rejection. Spec-preferred: the signature/key-function
                # codes; any other clean reject -> xfail.
                classify_negative_rv(
                    rv,
                    tuple(_VERIFY_MISMATCH_RVS | _KEY_FUNCTION_RVS),
                    label="C_VerifyInit under a different hash mechanism than signing",
                )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    def test_encrypt_with_sign_key(self, p11_raw_session: Any) -> None:
        """Using a sign-only key for encryption should fail."""
        rs = p11_raw_session
        skip_unless_mechanism(rs, "RSA_PKCS")
        pub, priv = _gen_rsa_keypair_or_xfail(rs, purpose="encrypt-with-sign-key check")
        try:
            mech = mech_simple(CKM_RSA_PKCS)
            rv = rs.raw.C_EncryptInit(rs.sh, mech.byref(), priv)
            if rv == CKR_MECHANISM_INVALID:
                # Without CKF_ENCRYPT this refusal says nothing about the key.
                skip_unless_mechanism_flag(rs, "RSA_PKCS", CKF_ENCRYPT)
            # A private key without CKA_ENCRYPT must be rejected: CKR_OK
            # bypasses the key-function gate (fail); the spec-preferred
            # reject passes; any other clean reject xfails.
            classify_negative_rv(
                rv,
                (CKR_KEY_FUNCTION_NOT_PERMITTED, CKR_KEY_TYPE_INCONSISTENT),
                label="C_EncryptInit with a sign-only private key",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    def test_decrypt_garbage(self, p11_raw_session: Any) -> None:
        """Decrypting fixed invalid ciphertext should fail cleanly.

        QF4 (fw#37): CKR_OK takes the shared v1.5 observation model. One
        all-zero ciphertext plus one same-input repeat cannot prove plaintext
        exposure (the separator-less block has no defined would-be plaintext)
        and cannot confirm implicit rejection (one input cannot distinguish a
        ciphertext-derived synthetic decoder from a constant-output decoder,
        and there is no valid-control evidence), so any CKR_OK xfails as
        visible unresolved evidence. Only a malformed length claim (beyond
        capacity or the RSA k-11 mechanism maximum) fails as wrong_result.
        """
        rs = p11_raw_session
        skip_unless_mechanism(rs, "RSA_PKCS")
        pub, priv = _gen_rsa_keypair_or_xfail(
            rs,
            public_attrs={CKA_ENCRYPT: True, CKA_TOKEN: False},
            private_attrs={CKA_DECRYPT: True, CKA_TOKEN: False},
            purpose="decrypt-garbage check",
            needs=KeyUse.DECRYPT,
        )
        try:
            garbage = bytes(_GARBAGE_CAPACITY)
            mech = mech_simple(CKM_RSA_PKCS)
            rv = rs.raw.C_DecryptInit(rs.sh, mech.byref(), priv)
            if rv != CKR_OK:
                # Some modules reject decrypt on default-generated keys -- a
                # clean rejection at init is acceptable; other clean codes xfail.
                classify_negative_rv(
                    rv,
                    tuple(_KEY_FUNCTION_RVS | _DECRYPT_GARBAGE_RVS),
                    label="C_DecryptInit on a default-generated RSA private key",
                )
                return
            in_buf = (ctypes.c_ubyte * len(garbage))(*garbage)
            out_len = CK_ULONG(_GARBAGE_CAPACITY)
            out_buf = (ctypes.c_ubyte * _GARBAGE_CAPACITY)()
            rv = rs.raw.C_Decrypt(
                rs.sh,
                in_buf,
                len(garbage),
                out_buf,
                byref(out_len),
            )
            if rv == CKR_OK:
                reported = out_len.value
                first = V15Attempt(
                    rv=int(CKR_OK),
                    phase="output",
                    init_rv=int(CKR_OK),
                    reported_len=reported,
                    capacity=_GARBAGE_CAPACITY,
                    output=bytes(out_buf[:reported]) if reported <= _GARBAGE_CAPACITY else None,
                )
                if reported > _GARBAGE_CAPACITY:
                    _fail_garbage_overrun(first=first, repeat=None, bad_label="first")
                # The first attempt's k-11 verdict floor is validated BEFORE
                # the risky repeat, so a repeat fault cannot erase an
                # established malformed-length finding (AMEND-1). The repeat
                # still runs for complete stability evidence.
                floor: Classification | None = None
                if reported > len(garbage) - 11:
                    floor_obs = observe_v15_sample(
                        sample_id="fixed-garbage",
                        category="garbage",
                        historical=True,
                        encoded=None,
                        ciphertext=garbage,
                        first=first,
                        repeated=None,
                        would_be_plaintext=None,
                        modulus_len=len(garbage),
                        seq=0,
                    )
                    floor = record_as(
                        "wrong_result",
                        kind="crypto",
                        label="C_Decrypt of random garbage under RSA-PKCS",
                        operation="C_Decrypt",
                        mechanism="CKM_RSA_PKCS",
                        actual=rv,
                        summary="module returned CKR_OK claiming "
                        f"{reported} output bytes for invalid RSA-PKCS "
                        "padding, exceeding the CKM_RSA_PKCS k-11 maximum "
                        f"({len(garbage) - 11}); malformed output length, "
                        "not a proved plaintext exposure",
                        detail={
                            "reported": reported,
                            "capacity": _GARBAGE_CAPACITY,
                            "mechanism_max": len(garbage) - 11,
                            "sample": sample_evidence(floor_obs),
                        },
                    )
                # Repeat the decrypt: the single input plus its repeat still
                # cannot prove exposure or rejection either way, but the
                # repeat's exact RV/length/bytes are retained stability evidence.
                repeat_attempt: V15Attempt
                rv2 = rs.raw.C_DecryptInit(rs.sh, mech.byref(), priv)
                if rv2 != CKR_OK:
                    repeat_attempt = V15Attempt(rv=int(rv2), phase="init", init_rv=int(rv2))
                else:
                    out_len2 = CK_ULONG(_GARBAGE_CAPACITY)
                    out_buf2 = (ctypes.c_ubyte * _GARBAGE_CAPACITY)()
                    rv2 = rs.raw.C_Decrypt(
                        rs.sh,
                        in_buf,
                        len(garbage),
                        out_buf2,
                        byref(out_len2),
                    )
                    if rv2 != CKR_OK:
                        repeat_attempt = V15Attempt(
                            rv=int(rv2),
                            phase="output",
                            init_rv=int(CKR_OK),
                        )
                    else:
                        reported2 = out_len2.value
                        repeat_bad = V15Attempt(
                            rv=int(CKR_OK),
                            phase="output",
                            init_rv=int(CKR_OK),
                            reported_len=reported2,
                            capacity=_GARBAGE_CAPACITY,
                            output=bytes(out_buf2[:reported2])
                            if reported2 <= _GARBAGE_CAPACITY
                            else None,
                        )
                        if reported2 > _GARBAGE_CAPACITY:
                            _fail_garbage_overrun(
                                first=first, repeat=repeat_bad, bad_label="repeat"
                            )
                        repeat_attempt = repeat_bad
                obs = observe_v15_sample(
                    sample_id="fixed-garbage",
                    category="garbage",
                    historical=True,
                    encoded=None,
                    ciphertext=garbage,
                    first=first,
                    repeated=repeat_attempt,
                    would_be_plaintext=None,
                    modulus_len=len(garbage),
                    seq=0,
                )
                assessment = assess_v15_samples((obs,), None, modulus_len=len(garbage))
                if assessment.overlong:
                    # Over-capacity claims stopped above; what remains is a
                    # k-11 mechanism-maximum excess within capacity. A
                    # first-established floor raises terminally once the
                    # repeat's stability evidence is collected. The floor is
                    # refreshed with the completed observation first, so the
                    # terminal record carries both attempts (repeat RV,
                    # length, bytes, stability) instead of the first-only
                    # sample retained before the risky repeat.
                    if floor is not None:
                        assert floor.detail is not None
                        floor.detail["sample"] = sample_evidence(obs)
                        raise_for_record(floor)
                    bad = first if "first" in obs.overlong_attempts else repeat_attempt
                    limit = len(garbage) - 11
                    assert bad.reported_len is not None
                    classify(
                        "wrong_result",
                        kind="crypto",
                        label="C_Decrypt of random garbage under RSA-PKCS",
                        operation="C_Decrypt",
                        mechanism="CKM_RSA_PKCS",
                        actual=rv,
                        summary="module returned CKR_OK claiming "
                        f"{bad.reported_len} output bytes for invalid RSA-PKCS "
                        "padding, exceeding the CKM_RSA_PKCS k-11 maximum "
                        f"({limit}); malformed output length, not a proved "
                        "plaintext exposure",
                        detail={
                            "reported": bad.reported_len,
                            "capacity": bad.capacity,
                            "mechanism_max": limit,
                            "sample": sample_evidence(obs),
                        },
                    )
                classify(
                    "honest_deviation",
                    kind="crypto",
                    label="C_Decrypt of random garbage under RSA-PKCS",
                    operation="C_Decrypt",
                    mechanism="CKM_RSA_PKCS",
                    actual=rv,
                    summary="module returned CKR_OK for the fixed all-zero "
                    "invalid RSA-PKCS ciphertext; one input plus a repeat "
                    "cannot prove plaintext exposure (no separator-defined "
                    "would-be plaintext) or implicit rejection (no cross-input "
                    "or valid-control evidence) — visible unresolved evidence",
                    detail={
                        "assessment": "unresolved",
                        "stable": obs.stable,
                        "sample": sample_evidence(obs),
                    },
                )
            else:
                classify_negative_rv(
                    rv,
                    (CKR_ENCRYPTED_DATA_INVALID, CKR_ENCRYPTED_DATA_LEN_RANGE),
                    label="C_Decrypt of random garbage under RSA-PKCS",
                )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)


class TestEmptyInputs:
    def test_encrypt_empty_data(self, p11_raw_session: Any) -> None:
        """Encrypting empty data under AES-CBC-PAD must yield one padding block.

        PKCS#7 pads empty input to a full 16-byte block, so success with a
        16-byte ciphertext is the only correct outcome. A clean refusal is
        a deviation (xfail); empty or short output is wrong output (fail).
        """
        rs = p11_raw_session
        skip_unless_mechanism(rs, "AES_CBC_PAD")
        key = _gen_aes_key_or_xfail(rs, bits=128, purpose="empty-data encryption")
        try:
            iv, _ = input_random_bytes(rs.raw, rs.sh, 16, context=rs)  # 16 bytes
            mech = mech_bytes(CKM_AES_CBC_PAD, iv)
            rv = rs.raw.C_EncryptInit(rs.sh, mech.byref(), key)
            if rv != CKR_OK:
                _xfail_on_empty_input_reject(
                    rv,
                    label="C_EncryptInit before empty-data encryption",
                    operation="C_EncryptInit",
                    mechanism="AES_CBC_PAD",
                )
                return
            # Try encrypting empty buffer
            out_len = CK_ULONG(0)
            rv = rs.raw.C_Encrypt(
                rs.sh,
                None,
                0,
                None,
                byref(out_len),
            )
            # A length query may somewhat exceed the need (PKCS#11 5.2). One
            # block more is allowed; the call that writes must give 16 bytes.
            if rv == CKR_OK and 16 <= out_len.value <= 32:
                out_buf = (ctypes.c_ubyte * out_len.value)()
                rv = rs.raw.C_Encrypt(
                    rs.sh,
                    None,
                    0,
                    out_buf,
                    byref(out_len),
                )
                if rv == CKR_OK:
                    if out_len.value != 16:
                        classify(
                            "wrong_result",
                            kind="crypto",
                            label="C_Encrypt of empty data under AES-CBC-PAD",
                            operation="C_Encrypt",
                            mechanism="AES_CBC_PAD",
                            actual=f"{out_len.value} bytes",
                            summary="CBC_PAD encryption of empty input must yield one "
                            f"16-byte block, got {out_len.value} bytes",
                        )
                    assert isinstance(bytes(out_buf[: out_len.value]), bytes)
                else:
                    _xfail_on_empty_input_reject(
                        rv,
                        label="C_Encrypt of empty data under AES-CBC-PAD",
                        operation="C_Encrypt",
                        mechanism="AES_CBC_PAD",
                    )
            elif rv == CKR_OK:
                # CKR_OK with a zero (or short) length query: the padding
                # block was dropped -- wrong output, not a pass.
                classify(
                    "wrong_result",
                    kind="crypto",
                    label="C_Encrypt (length query) of empty data under AES-CBC-PAD",
                    operation="C_Encrypt",
                    mechanism="AES_CBC_PAD",
                    actual=f"{out_len.value} bytes",
                    summary="CBC_PAD length query for empty input must report one "
                    f"16-byte block, got {out_len.value} bytes",
                )
            else:
                _xfail_on_empty_input_reject(
                    rv,
                    label="C_Encrypt (length query) of empty data under AES-CBC-PAD",
                    operation="C_Encrypt",
                    mechanism="AES_CBC_PAD",
                )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_digest_empty_data(self, p11_raw_session: Any) -> None:
        """Digest of empty data should succeed and produce correct hash."""
        rs = p11_raw_session
        skip_unless_mechanism(rs, "SHA256")
        try:
            digest = digest_single(rs.raw, rs.sh, CKM_SHA256, b"")
        except AssertionError as exc:
            xfail_if_known_ckr(
                exc,
                AES_KEYGEN_RUNTIME_REJECT_RVS,
                "SHA256 advertised but digest is not operational",
            )
        assert digest == hashlib.sha256(b"").digest()

    def test_sign_empty_data(self, p11_raw_session: Any) -> None:
        """Signing empty data should succeed (hash handles it)."""
        rs = p11_raw_session
        skip_unless_mechanism(rs, "SHA256_RSA_PKCS")
        pub, priv = _gen_rsa_keypair_or_xfail(rs, purpose="empty-data signing", needs=KeyUse.SIGN)
        try:
            mech = mech_simple(CKM_SHA256_RSA_PKCS)
            rv = rs.raw.C_SignInit(rs.sh, mech.byref(), priv)
            if rv != CKR_OK:
                _xfail_on_empty_input_reject(
                    rv,
                    label="C_SignInit before empty-data signing",
                    operation="C_SignInit",
                    mechanism="SHA256_RSA_PKCS",
                )
                return
            # Two-call pattern: query length, then sign
            out_len = CK_ULONG(0)
            rv = rs.raw.C_Sign(rs.sh, None, 0, None, byref(out_len))
            if rv == CKR_OK and out_len.value == 256:
                out_buf = (ctypes.c_ubyte * out_len.value)()
                rv = rs.raw.C_Sign(
                    rs.sh,
                    None,
                    0,
                    out_buf,
                    byref(out_len),
                )
                if rv == CKR_OK:
                    assert out_len.value == 256  # RSA-2048 signature
                else:
                    _xfail_on_empty_input_reject(
                        rv,
                        label="C_Sign of empty data under SHA256-RSA-PKCS",
                        operation="C_Sign",
                        mechanism="SHA256_RSA_PKCS",
                    )
            elif rv == CKR_OK:
                # CKR_OK with a zero (or short) length query: an RSA-2048
                # signature is exactly 256 bytes -- wrong output, not a pass.
                classify(
                    "wrong_result",
                    kind="crypto",
                    label="C_Sign (length query) of empty data under SHA256-RSA-PKCS",
                    operation="C_Sign",
                    mechanism="SHA256_RSA_PKCS",
                    actual=f"{out_len.value} bytes",
                    summary="signature length query for empty input must report "
                    f"256 bytes, got {out_len.value} bytes",
                )
            else:
                _xfail_on_empty_input_reject(
                    rv,
                    label="C_Sign (length query) of empty data under SHA256-RSA-PKCS",
                    operation="C_Sign",
                    mechanism="SHA256_RSA_PKCS",
                )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)


class TestKeyLifecycle:
    def test_use_destroyed_key(self, p11_raw_session: Any) -> None:
        """Using a key after destroy should fail."""
        rs = p11_raw_session
        cipher = block_cipher_or_skip(rs)
        key = _gen_aes_key_or_xfail(rs, bits=128, purpose="destroyed-key check")
        destroy_quietly(rs.raw, rs.sh, key)
        mech = cipher.packed()
        rv = rs.raw.C_EncryptInit(rs.sh, mech.byref(), key)
        classify_negative_rv(
            rv,
            (CKR_KEY_HANDLE_INVALID, CKR_OBJECT_HANDLE_INVALID),
            label="C_EncryptInit with a destroyed key handle",
        )

    def test_bulk_key_generation(self, p11_raw_session: Any) -> None:
        """Generate many keys in sequence without issues."""
        rs = p11_raw_session
        skip_unless_mechanism(rs, "AES_KEY_GEN")
        keys: list[int] = []
        try:
            for i in range(10):
                key = _gen_aes_key_or_xfail(
                    rs,
                    bits=128,
                    attrs={CKA_LABEL: f"bulk-{i}".encode()},
                    purpose="bulk-key-generation check",
                )
                keys.append(key)
            assert len(keys) == 10
        finally:
            for k in keys:
                destroy_quietly(rs.raw, rs.sh, k)

    def test_key_attribute_access(self, p11_raw_session: Any) -> None:
        """Key attributes should be readable."""
        rs = p11_raw_session
        key = _gen_aes_key_or_xfail(rs, bits=128, purpose="key-attribute access")
        try:
            attrs = read_attributes(
                rs.raw,
                rs.sh,
                key,
                [CKA_KEY_TYPE, CKA_ENCRYPT],
            )
            key_type = attr_or_record(
                attrs,
                CKA_KEY_TYPE,
                label="CKA_KEY_TYPE:key-attribute-access",
                reason="not_operational",
                inherit_mechanism=False,
                strict_delivery=True,
            )
            if key_type is not MISSING_ATTRIBUTE:
                assert key_type == CKK_AES
            encrypt_flag = attr_or_record(
                attrs,
                CKA_ENCRYPT,
                label="CKA_ENCRYPT:key-attribute-access",
                reason="honest_deviation",
                inherit_mechanism=False,
                strict_delivery=True,
            )
            if encrypt_flag is not MISSING_ATTRIBUTE:
                assert encrypt_flag in (True, False)
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_create_object_minimal(self, p11_raw_session: Any) -> None:
        """Import a key with minimal attributes."""
        rs = p11_raw_session
        key = create_object(
            rs.raw,
            rs.sh,
            {
                CKA_CLASS: CKO_SECRET_KEY,
                CKA_KEY_TYPE: CKK_AES,
                CKA_VALUE: bytes(32),
                CKA_TOKEN: False,
            },
        )
        try:
            assert key is not None
        finally:
            destroy_quietly(rs.raw, rs.sh, key)


class TestSessionEdgeCases:
    def test_large_random_generation(self, p11_raw_session: Any) -> None:
        """Generate a large random buffer (1024 bytes)."""
        rs = p11_raw_session
        skip_unless_generate_random_supported(rs, length=1024)
        data = generate_random(rs.raw, rs.sh, 1024)
        assert len(data) == 1024

    def test_small_random_generation(self, p11_raw_session: Any) -> None:
        """Generate minimal random (1 byte)."""
        rs = p11_raw_session
        skip_unless_generate_random_supported(rs, length=1)
        data = generate_random(rs.raw, rs.sh, 1)
        assert len(data) == 1

    def test_sign_verify_large_data(self, p11_raw_session: Any) -> None:
        """Sign and verify a larger data payload (10 KB)."""
        rs = p11_raw_session
        skip_unless_mechanism(rs, "SHA256_RSA_PKCS")
        pub, priv = _gen_rsa_keypair_or_xfail(
            rs, purpose="large-data sign/verify", needs=KeyUse.SIGN
        )
        try:
            data = b"x" * 10000
            sig = sign_single(
                rs.raw,
                rs.sh,
                priv,
                CKM_SHA256_RSA_PKCS,
                data,
            )
            assert (
                verify_single(
                    rs.raw,
                    rs.sh,
                    pub,
                    CKM_SHA256_RSA_PKCS,
                    data,
                    sig,
                )
                is True
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    def test_multiple_operations_same_key(self, p11_raw_session: Any) -> None:
        """Multiple sequential operations on the same key."""
        rs = p11_raw_session
        cipher = block_cipher_or_skip(rs)
        key = _gen_aes_key_or_xfail(rs, bits=128, purpose="multiple-operations check")
        try:
            for _ in range(100):
                ct = cipher.encrypt(rs, key, b"0123456789abcdef")
                pt = cipher.decrypt(rs, key, ct)
                assert pt == b"0123456789abcdef"
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_concurrent_keypair_generation(self, p11_raw_session: Any) -> None:
        """Generate multiple keypairs in sequence."""
        rs = p11_raw_session
        pairs: list[tuple[int, int]] = []
        try:
            for _ in range(3):
                pub, priv = _gen_rsa_keypair_or_xfail(
                    rs,
                    purpose="concurrent-keypair-generation check",
                )
                pairs.append((pub, priv))
                assert pub is not None
                assert priv is not None
        finally:
            for pub, priv in pairs:
                destroy_quietly(rs.raw, rs.sh, pub)
                destroy_quietly(rs.raw, rs.sh, priv)
