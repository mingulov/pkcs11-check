"""Tests for extended RSA mechanisms.

Covers CKM_RSA_X9_31, CKM_RSA_X9_31_KEY_PAIR_GEN, CKM_RSA_AES_KEY_WRAP,
and CKM_RSA_PKCS_OAEP_TPM_1_1.

OASIS PKCS#11 v3.2 spec: RSA.
"""

from __future__ import annotations

import ctypes
import os
from ctypes import byref
from typing import Any

import pytest

from pkcs11_check.classification import classify, xfail_as
from pkcs11_check.raw.pack import (
    PackedMechanism,
    attr_ulong,
    mech_oaep,
    mech_simple,
    template,
)
from pkcs11_check.raw.recipes import (
    decrypt_single,
    destroy_quietly,
    encrypt_single,
    read_attributes,
    sign_single,
    verify_single,
    wrap_key,
)
from pkcs11_check.raw.rv import CkrAssertionError, expect_rv
from pkcs11_check.raw.types_std import (
    CK_OBJECT_HANDLE,
    CK_RSA_AES_KEY_WRAP_PARAMS,
    CK_RSA_PKCS_OAEP_PARAMS,
    CKA_CLASS,
    CKA_DECRYPT,
    CKA_ENCRYPT,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_MODULUS,
    CKA_MODULUS_BITS,
    CKA_PUBLIC_EXPONENT,
    CKA_SENSITIVE,
    CKA_SIGN,
    CKA_TOKEN,
    CKA_UNWRAP,
    CKA_VALUE,
    CKA_VERIFY,
    CKA_WRAP,
    CKG_MGF1_SHA256,
    CKK_AES,
    CKM_RSA_AES_KEY_WRAP,
    CKM_RSA_PKCS_OAEP,
    CKM_RSA_PKCS_OAEP_TPM_1_1,
    CKM_RSA_X9_31,
    CKM_RSA_X9_31_KEY_PAIR_GEN,
    CKM_SHA256,
    CKM_SHA256_RSA_PKCS,
    CKO_SECRET_KEY,
    CKR_OK,
    CKZ_DATA_SPECIFIED,
)
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE, attr_or_record
from pkcs11_check.testcases._genuine_data import require_verified
from pkcs11_check.testcases._key_pairs import KeyUse, gen_rsa_keypair
from pkcs11_check.testcases._signature_policy import require_rejected, vendor_code_xfails
from pkcs11_check.testcases._usable_sizes import gen_aes_key, rsa_len
from pkcs11_check.testcases._wrap_keys import skip_if_only_for_private_keys
from pkcs11_check.testcases._x931 import verify_x931_signature, x931_sign_input
from pkcs11_check.testcases.conftest import (
    CIPHER_OP_RUNTIME_REJECT_RVS,
    KEYPAIR_RUNTIME_REJECT_RVS,
    assert_correct,
    classify_discrimination,
    classify_refusal,
    unwrap_key_for_mechanism_roundtrip,
    xfail_if_known_ckr,
)

pytestmark = [pytest.mark.full, pytest.mark.key_is_a_means]

# Phase 5 P1b: first-leg "advertised but not operational" reject sets. These
# guard the *produce* leg only (sign/wrap/encrypt/keygen); the dependent
# second leg (verify/unwrap/decrypt of the just-produced output) is left
# unguarded so a self-contradiction there stays a hard failure. A non-CKR
# Python error always propagates (xfail_if_known_ckr re-raises).
_RSA_OP_REJECT_RVS = CIPHER_OP_RUNTIME_REJECT_RVS
_RSA_KEYGEN_REJECT_RVS = KEYPAIR_RUNTIME_REJECT_RVS


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


#: The size of a pair from CKM_RSA_X9_31_KEY_PAIR_GEN: no other one is tried.
_X931_BITS = 2048


def _rsa_keypair(
    rs: Any,
    bits: int = 2048,
    *,
    sign: bool = False,
    encrypt: bool = False,
    wrap: bool = False,
    mechanism: int | None = None,
) -> tuple[int, int]:
    """Generate an RSA keypair with specific capabilities; one named use is the needed one."""
    named = [
        use
        for use, wanted in (
            (KeyUse.SIGN, sign),
            (KeyUse.DECRYPT, encrypt),
            (KeyUse.WRAP, wrap),
        )
        if wanted
    ]
    needs = named[0] if len(named) == 1 else None
    pub_attrs: dict[int, Any] = {CKA_TOKEN: False}
    priv_attrs: dict[int, Any] = {CKA_TOKEN: False}

    if sign:
        pub_attrs[CKA_VERIFY] = True
        priv_attrs[CKA_SIGN] = True
    if encrypt:
        pub_attrs[CKA_ENCRYPT] = True
        priv_attrs[CKA_DECRYPT] = True
    if wrap:
        pub_attrs[CKA_WRAP] = True
        priv_attrs[CKA_UNWRAP] = True

    if mechanism is not None and mechanism != CKM_RSA_X9_31_KEY_PAIR_GEN:
        # Standard RSA keygen
        return gen_rsa_keypair(
            rs.raw,
            rs.sh,
            bits,
            public_attrs=pub_attrs,
            private_attrs=priv_attrs,
        )

    if mechanism is not None:
        # Non-standard keygen mechanism (e.g. X9.31): call C_GenerateKeyPair directly
        pub_packed = [attr_ulong(CKA_MODULUS_BITS, bits)]
        from pkcs11_check.raw.recipes import pack_attrs

        pub_packed.extend(pack_attrs(pub_attrs, skip={CKA_MODULUS_BITS}))
        priv_packed = pack_attrs(priv_attrs)
        pub_tmpl = template(*pub_packed)
        priv_tmpl = template(*priv_packed) if priv_packed else template()
        mech = mech_simple(mechanism)
        pub_h = CK_OBJECT_HANDLE(0)
        priv_h = CK_OBJECT_HANDLE(0)
        rv = rs.raw.C_GenerateKeyPair(
            rs.sh,
            mech.byref(),
            pub_tmpl.ptr,
            pub_tmpl.count,
            priv_tmpl.ptr,
            priv_tmpl.count,
            byref(pub_h),
            byref(priv_h),
        )
        expect_rv(rv, CKR_OK)
        return pub_h.value, priv_h.value

    return gen_rsa_keypair(
        rs.raw,
        rs.sh,
        bits,
        needs,
        public_attrs=pub_attrs,
        private_attrs=priv_attrs,
    )


def _make_extractable_aes(rs: Any, bits: int = 128) -> int:
    """Generate an extractable AES key suitable for wrapping."""
    return gen_aes_key(
        rs.raw,
        rs.sh,
        bits,
        attrs={
            CKA_EXTRACTABLE: True,
            CKA_SENSITIVE: False,
            CKA_TOKEN: False,
        },
    )


# ---------------------------------------------------------------------------
# CKM_RSA_X9_31 - X9.31 signature padding
# ---------------------------------------------------------------------------


def _read_rsa_pubkey_numbers_or_xfail(rs: Any, pub: int) -> tuple[int, int]:
    """Read (n, e) for the X9.31 oracle; unreadable attrs xfail (fw#43)."""
    try:
        attrs = read_attributes(rs.raw, rs.sh, pub, [CKA_MODULUS, CKA_PUBLIC_EXPONENT])
    except AssertionError as exc:
        xfail_if_known_ckr(exc, _RSA_OP_REJECT_RVS, "RSA public-number readback not operational")
        raise
    n_bytes = attr_or_record(
        attrs,
        CKA_MODULUS,
        label="X9.31 oracle CKA_MODULUS",
        reason="not_operational",
        inherit_mechanism=False,
        strict_delivery=True,
    )
    e_bytes = attr_or_record(
        attrs,
        CKA_PUBLIC_EXPONENT,
        label="X9.31 oracle CKA_PUBLIC_EXPONENT",
        reason="not_operational",
        inherit_mechanism=False,
        strict_delivery=True,
    )
    if (
        n_bytes is MISSING_ATTRIBUTE
        or e_bytes is MISSING_ATTRIBUTE
        or not isinstance(n_bytes, bytes)
        or not isinstance(e_bytes, bytes)
    ):
        xfail_as(
            "not_operational",
            kind="crypto",
            label="RSA public-number readback",
            operation="C_GetAttributeValue",
            mechanism="CKM_RSA_X9_31",
            summary="unusable RSA public modulus/exponent for the X9.31 oracle",
        )
    return int.from_bytes(n_bytes, "big"), int.from_bytes(e_bytes, "big")


class TestRSAX931:
    """CKM_RSA_X9_31 sign/verify with digest || trailer-ID input (fw#43)."""

    def test_sign_verify_sha256(self, p11_raw_session: Any) -> None:
        """Sign SHA-256 digest||trailer with RSA X9.31, verify + oracle-check."""
        rs = p11_raw_session
        if not rs.has_mechanism("RSA_X9_31"):
            pytest.skip("CKM_RSA_X9_31 not supported")

        pub, priv = _rsa_keypair(rs, sign=True)
        try:
            # X9.31 signs digest || trailer-ID (the application applies the
            # trailer; a bare digest is invalid input).
            message = b"test data for X9.31 signing"
            sign_input = x931_sign_input(message, "sha256")
            assert len(sign_input) == 33

            try:
                sig = sign_single(rs.raw, rs.sh, priv, CKM_RSA_X9_31, sign_input)
            except AssertionError as exc:
                xfail_if_known_ckr(exc, _RSA_OP_REJECT_RVS, "CKM_RSA_X9_31 sign not operational")
                raise

            assert len(sig) == rsa_len(pub)
            n, e = _read_rsa_pubkey_numbers_or_xfail(rs, pub)
            assert_correct(
                actual=verify_x931_signature(sig, e, n, message, "sha256"),
                expected=None,
                label="CKM_RSA_X9_31:oracle SHA-256 signature block",
                operation="C_Sign",
                mechanism="CKM_RSA_X9_31",
            )
            result = verify_single(rs.raw, rs.sh, pub, CKM_RSA_X9_31, sign_input, sig)
            require_verified(result, mechanism=CKM_RSA_X9_31)
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    def test_sign_verify_sha1(self, p11_raw_session: Any) -> None:
        """Sign SHA-1 digest||trailer with RSA X9.31, verify + oracle-check."""
        rs = p11_raw_session
        if not rs.has_mechanism("RSA_X9_31"):
            pytest.skip("CKM_RSA_X9_31 not supported")

        pub, priv = _rsa_keypair(rs, sign=True)
        try:
            message = b"test data for X9.31 SHA-1"
            sign_input = x931_sign_input(message, "sha1")
            assert len(sign_input) == 21

            try:
                sig = sign_single(rs.raw, rs.sh, priv, CKM_RSA_X9_31, sign_input)
            except AssertionError as exc:
                xfail_if_known_ckr(
                    exc, _RSA_OP_REJECT_RVS, "CKM_RSA_X9_31 sign with SHA-1 input not operational"
                )
                raise

            n, e = _read_rsa_pubkey_numbers_or_xfail(rs, pub)
            assert_correct(
                actual=verify_x931_signature(sig, e, n, message, "sha1"),
                expected=None,
                label="CKM_RSA_X9_31:oracle SHA-1 signature block",
                operation="C_Sign",
                mechanism="CKM_RSA_X9_31",
            )
            result = verify_single(rs.raw, rs.sh, pub, CKM_RSA_X9_31, sign_input, sig)
            require_verified(result, mechanism=CKM_RSA_X9_31)
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    def test_tampered_signature_fails(self, p11_raw_session: Any) -> None:
        """Verification with tampered signature should fail (module + oracle)."""
        rs = p11_raw_session
        if not rs.has_mechanism("RSA_X9_31"):
            pytest.skip("CKM_RSA_X9_31 not supported")

        pub, priv = _rsa_keypair(rs, sign=True)
        try:
            message = b"tamper detection test"
            sign_input = x931_sign_input(message, "sha256")

            try:
                sig = sign_single(rs.raw, rs.sh, priv, CKM_RSA_X9_31, sign_input)
            except AssertionError as exc:
                xfail_if_known_ckr(exc, _RSA_OP_REJECT_RVS, "CKM_RSA_X9_31 sign not operational")
                raise

            # Flip a byte in the signature
            tampered = bytearray(sig)
            tampered[-1] ^= 0xFF
            tampered_sig = bytes(tampered)

            with vendor_code_xfails("a changed signature", mechanism="CKM_RSA_X9_31"):
                result = verify_single(rs.raw, rs.sh, pub, CKM_RSA_X9_31, sign_input, tampered_sig)
            require_rejected(
                result,
                what="a changed signature",
                mechanism="CKM_RSA_X9_31",
            )
            n, e = _read_rsa_pubkey_numbers_or_xfail(rs, pub)
            reason = verify_x931_signature(tampered_sig, e, n, message, "sha256")
            assert reason is not None, "oracle accepted a tampered X9.31 signature"
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    def test_wrong_digest_fails(self, p11_raw_session: Any) -> None:
        """Verification against other input should fail (module + oracle)."""
        rs = p11_raw_session
        if not rs.has_mechanism("RSA_X9_31"):
            pytest.skip("CKM_RSA_X9_31 not supported")

        pub, priv = _rsa_keypair(rs, sign=True)
        try:
            message = b"original data"
            other_message = b"different data"
            sign_input = x931_sign_input(message, "sha256")
            other_input = x931_sign_input(other_message, "sha256")

            try:
                sig = sign_single(rs.raw, rs.sh, priv, CKM_RSA_X9_31, sign_input)
            except AssertionError as exc:
                xfail_if_known_ckr(exc, _RSA_OP_REJECT_RVS, "CKM_RSA_X9_31 sign not operational")
                raise

            with vendor_code_xfails("a signature over other data", mechanism="CKM_RSA_X9_31"):
                result = verify_single(rs.raw, rs.sh, pub, CKM_RSA_X9_31, other_input, sig)
            require_rejected(
                result,
                what="a signature over other data",
                mechanism="CKM_RSA_X9_31",
            )
            n, e = _read_rsa_pubkey_numbers_or_xfail(rs, pub)
            reason = verify_x931_signature(sig, e, n, other_message, "sha256")
            assert reason is not None, "oracle accepted an X9.31 signature for other input"
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)


# ---------------------------------------------------------------------------
# CKM_RSA_X9_31_KEY_PAIR_GEN - alternative RSA key generation
# ---------------------------------------------------------------------------


class TestRSAX931KeyPairGen:
    """CKM_RSA_X9_31_KEY_PAIR_GEN - generate RSA keys using X9.31 method."""

    def test_generate_keypair(self, p11_raw_session: Any) -> None:
        """Generate an RSA keypair using X9.31 key generation."""
        rs = p11_raw_session
        if not rs.has_mechanism("RSA_X9_31_KEY_PAIR_GEN"):
            pytest.skip("CKM_RSA_X9_31_KEY_PAIR_GEN not supported")

        try:
            pub, priv = _rsa_keypair(
                rs,
                sign=True,
                encrypt=True,
                mechanism=CKM_RSA_X9_31_KEY_PAIR_GEN,
                bits=_X931_BITS,
            )
        except AssertionError as exc:
            xfail_if_known_ckr(
                exc, _RSA_KEYGEN_REJECT_RVS, "CKM_RSA_X9_31_KEY_PAIR_GEN not operational"
            )
            raise

        try:
            assert pub != 0
            assert priv != 0
            # Verify the key has the expected modulus size
            attrs = read_attributes(rs.raw, rs.sh, pub, [CKA_MODULUS])
            modulus = attr_or_record(
                attrs,
                CKA_MODULUS,
                label="RSA X9.31 keypair gen: CKA_MODULUS readback",
                reason="not_operational",
                kind="metadata",
                inherit_mechanism=False,
            )
            if modulus is not MISSING_ATTRIBUTE:
                assert isinstance(modulus, bytes)
                assert len(modulus) == _X931_BITS // 8
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    def test_generated_key_can_sign(self, p11_raw_session: Any) -> None:
        """Keys generated with X9.31 method can perform standard RSA signing."""
        rs = p11_raw_session
        if not rs.has_mechanism("RSA_X9_31_KEY_PAIR_GEN"):
            pytest.skip("CKM_RSA_X9_31_KEY_PAIR_GEN not supported")
        if not rs.has_mechanism("SHA256_RSA_PKCS"):
            pytest.skip("CKM_SHA256_RSA_PKCS not supported")

        try:
            pub, priv = _rsa_keypair(
                rs,
                sign=True,
                mechanism=CKM_RSA_X9_31_KEY_PAIR_GEN,
                bits=_X931_BITS,
            )
        except AssertionError as exc:
            xfail_if_known_ckr(
                exc, _RSA_KEYGEN_REJECT_RVS, "CKM_RSA_X9_31_KEY_PAIR_GEN not operational"
            )
            raise

        try:
            data = b"sign with X9.31-generated key"
            sig = sign_single(rs.raw, rs.sh, priv, CKM_SHA256_RSA_PKCS, data)
            assert len(sig) == _X931_BITS // 8
            result = verify_single(rs.raw, rs.sh, pub, CKM_SHA256_RSA_PKCS, data, sig)
            require_verified(result, mechanism=CKM_SHA256_RSA_PKCS)
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    def test_generated_key_can_encrypt(self, p11_raw_session: Any) -> None:
        """Keys generated with X9.31 method can perform RSA-OAEP encrypt/decrypt."""
        rs = p11_raw_session
        if not rs.has_mechanism("RSA_X9_31_KEY_PAIR_GEN"):
            pytest.skip("CKM_RSA_X9_31_KEY_PAIR_GEN not supported")
        if not rs.has_mechanism("RSA_PKCS_OAEP"):
            pytest.skip("CKM_RSA_PKCS_OAEP not supported")

        try:
            pub, priv = _rsa_keypair(
                rs,
                encrypt=True,
                mechanism=CKM_RSA_X9_31_KEY_PAIR_GEN,
                bits=_X931_BITS,
            )
        except AssertionError as exc:
            xfail_if_known_ckr(
                exc, _RSA_KEYGEN_REJECT_RVS, "CKM_RSA_X9_31_KEY_PAIR_GEN not operational"
            )
            raise

        try:
            oaep = mech_oaep(
                CKM_RSA_PKCS_OAEP,
                hash_mech=CKM_SHA256,
                mgf=CKG_MGF1_SHA256,
            )
            plaintext = b"encrypt with X9.31 key"
            ct = encrypt_single(
                rs.raw,
                rs.sh,
                pub,
                CKM_RSA_PKCS_OAEP,
                plaintext,
                mech_param=oaep,
            )
            pt = decrypt_single(
                rs.raw,
                rs.sh,
                priv,
                CKM_RSA_PKCS_OAEP,
                ct,
                mech_param=oaep,
            )
            assert_correct(
                actual=pt,
                expected=plaintext,
                label="RSA-OAEP:decrypt(X9.31 key) roundtrip",
                operation="C_Decrypt",
                mechanism="CKM_RSA_PKCS_OAEP",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)


# ---------------------------------------------------------------------------
# CKM_RSA_AES_KEY_WRAP - hybrid RSA+AES key wrapping
# ---------------------------------------------------------------------------


def _mech_rsa_aes_key_wrap(aes_key_bits: int = 256) -> PackedMechanism:
    """Build CKM_RSA_AES_KEY_WRAP mechanism params."""
    oaep = CK_RSA_PKCS_OAEP_PARAMS()
    oaep.hashAlg = CKM_SHA256
    oaep.mgf = CKG_MGF1_SHA256
    oaep.source = CKZ_DATA_SPECIFIED
    oaep.pSourceData = None
    oaep.ulSourceDataLen = 0

    params = CK_RSA_AES_KEY_WRAP_PARAMS()
    params.ulAESKeyBits = aes_key_bits
    params.pOAEPParams = ctypes.cast(ctypes.pointer(oaep), ctypes.c_void_p)

    from pkcs11_check.raw.pack import LengthArg, PointerArg

    pointer_arg = PointerArg.to_storage(params, origin="mech_rsa_aes_key_wrap")
    length_arg = LengthArg.native(ctypes.sizeof(params))
    from pkcs11_check.raw.types_std import CK_MECHANISM

    result = PackedMechanism(
        CK_MECHANISM(CKM_RSA_AES_KEY_WRAP, pointer_arg.pointer, length_arg.value),
        storage=params,
        pointer_arg=pointer_arg,
        length_arg=length_arg,
        params=params,
    )
    # Keep oaep struct alive
    result._keepalive.append(oaep)
    return result


class TestRSAAESKeyWrap:
    """CKM_RSA_AES_KEY_WRAP - wraps a key with AES, then wraps the AES key with RSA-OAEP."""

    def test_wrap_unwrap_aes128(self, p11_raw_session: Any, p11_config: Any) -> None:
        """Wrap an AES-128 key using RSA_AES_KEY_WRAP and unwrap it."""
        rs = p11_raw_session
        if not rs.has_mechanism("RSA_AES_KEY_WRAP"):
            pytest.skip("CKM_RSA_AES_KEY_WRAP not supported")

        pub, priv = _rsa_keypair(rs, wrap=True)
        aes_key = _make_extractable_aes(rs, 128)
        try:
            attrs = read_attributes(rs.raw, rs.sh, aes_key, [CKA_VALUE])
            original_value = attr_or_record(
                attrs,
                CKA_VALUE,
                label="RSA-AES-KEY-WRAP AES-128: original key value",
                reason="not_operational",
                kind="metadata",
                inherit_mechanism=False,
            )
            if original_value is not MISSING_ATTRIBUTE:
                assert isinstance(original_value, bytes)

            wrap_param = _mech_rsa_aes_key_wrap(256)

            try:
                wrapped = wrap_key(
                    rs.raw,
                    rs.sh,
                    pub,
                    aes_key,
                    CKM_RSA_AES_KEY_WRAP,
                    mech_param=wrap_param,
                )
            except AssertionError as exc:
                skip_if_only_for_private_keys(CKM_RSA_AES_KEY_WRAP, exc)
                xfail_if_known_ckr(
                    exc, _RSA_OP_REJECT_RVS, "CKM_RSA_AES_KEY_WRAP wrap not operational"
                )
                raise

            assert wrapped is not None
            assert len(wrapped) > 0

            unwrap_param = _mech_rsa_aes_key_wrap(256)
            unwrapped = unwrap_key_for_mechanism_roundtrip(
                rs,
                p11_config,
                unwrapping_key=priv,
                wrapped_key=wrapped,
                mechanism=CKM_RSA_AES_KEY_WRAP,
                attrs={
                    CKA_CLASS: CKO_SECRET_KEY,
                    CKA_KEY_TYPE: CKK_AES,
                    CKA_EXTRACTABLE: True,
                    CKA_SENSITIVE: False,
                    CKA_TOKEN: False,
                },
                mech_param=unwrap_param,
                purpose="RSA-AES-KEY-WRAP AES-128 roundtrip",
            )
            try:
                unwrapped_attrs = read_attributes(
                    rs.raw,
                    rs.sh,
                    unwrapped,
                    [CKA_VALUE],
                )
                unwrapped_value = attr_or_record(
                    unwrapped_attrs,
                    CKA_VALUE,
                    label="CKM_RSA_AES_KEY_WRAP:unwrap AES-128 roundtrip material",
                    reason="not_operational",
                    kind="metadata",
                    inherit_mechanism=False,
                )
                if (
                    original_value is not MISSING_ATTRIBUTE
                    and unwrapped_value is not MISSING_ATTRIBUTE
                ):
                    assert_correct(
                        actual=unwrapped_value,
                        expected=original_value,
                        label="CKM_RSA_AES_KEY_WRAP:unwrap AES-128 roundtrip",
                        operation="C_UnwrapKey",
                        mechanism="CKM_RSA_AES_KEY_WRAP",
                    )
            finally:
                destroy_quietly(rs.raw, rs.sh, unwrapped)
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)
            destroy_quietly(rs.raw, rs.sh, aes_key)

    def test_wrap_unwrap_aes256(self, p11_raw_session: Any, p11_config: Any) -> None:
        """Wrap an AES-256 key using RSA_AES_KEY_WRAP."""
        rs = p11_raw_session
        if not rs.has_mechanism("RSA_AES_KEY_WRAP"):
            pytest.skip("CKM_RSA_AES_KEY_WRAP not supported")

        pub, priv = _rsa_keypair(rs, wrap=True)
        aes_key = _make_extractable_aes(rs, 256)
        try:
            attrs = read_attributes(rs.raw, rs.sh, aes_key, [CKA_VALUE])
            original_value = attr_or_record(
                attrs,
                CKA_VALUE,
                label="RSA-AES-KEY-WRAP AES-256: original key value",
                reason="not_operational",
                kind="metadata",
                inherit_mechanism=False,
            )
            if original_value is not MISSING_ATTRIBUTE:
                assert isinstance(original_value, bytes)

            wrap_param = _mech_rsa_aes_key_wrap(256)

            try:
                wrapped = wrap_key(
                    rs.raw,
                    rs.sh,
                    pub,
                    aes_key,
                    CKM_RSA_AES_KEY_WRAP,
                    mech_param=wrap_param,
                )
            except AssertionError as exc:
                skip_if_only_for_private_keys(CKM_RSA_AES_KEY_WRAP, exc)
                xfail_if_known_ckr(
                    exc, _RSA_OP_REJECT_RVS, "CKM_RSA_AES_KEY_WRAP wrap not operational"
                )
                raise

            unwrap_param = _mech_rsa_aes_key_wrap(256)
            unwrapped = unwrap_key_for_mechanism_roundtrip(
                rs,
                p11_config,
                unwrapping_key=priv,
                wrapped_key=wrapped,
                mechanism=CKM_RSA_AES_KEY_WRAP,
                attrs={
                    CKA_CLASS: CKO_SECRET_KEY,
                    CKA_KEY_TYPE: CKK_AES,
                    CKA_EXTRACTABLE: True,
                    CKA_SENSITIVE: False,
                    CKA_TOKEN: False,
                },
                mech_param=unwrap_param,
                purpose="RSA-AES-KEY-WRAP AES-256 roundtrip",
            )
            try:
                unwrapped_attrs = read_attributes(
                    rs.raw,
                    rs.sh,
                    unwrapped,
                    [CKA_VALUE],
                )
                unwrapped_value = attr_or_record(
                    unwrapped_attrs,
                    CKA_VALUE,
                    label="CKM_RSA_AES_KEY_WRAP:unwrap AES-256 roundtrip material",
                    reason="not_operational",
                    kind="metadata",
                    inherit_mechanism=False,
                )
                if (
                    original_value is not MISSING_ATTRIBUTE
                    and unwrapped_value is not MISSING_ATTRIBUTE
                ):
                    assert_correct(
                        actual=unwrapped_value,
                        expected=original_value,
                        label="CKM_RSA_AES_KEY_WRAP:unwrap AES-256 roundtrip",
                        operation="C_UnwrapKey",
                        mechanism="CKM_RSA_AES_KEY_WRAP",
                    )
            finally:
                destroy_quietly(rs.raw, rs.sh, unwrapped)
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)
            destroy_quietly(rs.raw, rs.sh, aes_key)

    def test_wrapped_data_differs_from_original(self, p11_raw_session: Any) -> None:
        """Wrapped key data should not contain the original key material."""
        rs = p11_raw_session
        if not rs.has_mechanism("RSA_AES_KEY_WRAP"):
            pytest.skip("CKM_RSA_AES_KEY_WRAP not supported")

        pub, priv = _rsa_keypair(rs, wrap=True)
        aes_key = _make_extractable_aes(rs, 128)
        try:
            attrs = read_attributes(rs.raw, rs.sh, aes_key, [CKA_VALUE])
            original_value = attr_or_record(
                attrs,
                CKA_VALUE,
                label="RSA-AES-KEY-WRAP confidentiality: original key value",
                reason="not_operational",
                kind="metadata",
                inherit_mechanism=False,
            )
            if original_value is not MISSING_ATTRIBUTE:
                assert isinstance(original_value, bytes)

            wrap_param = _mech_rsa_aes_key_wrap(256)

            try:
                wrapped = wrap_key(
                    rs.raw,
                    rs.sh,
                    pub,
                    aes_key,
                    CKM_RSA_AES_KEY_WRAP,
                    mech_param=wrap_param,
                )
            except AssertionError as exc:
                skip_if_only_for_private_keys(CKM_RSA_AES_KEY_WRAP, exc)
                xfail_if_known_ckr(
                    exc, _RSA_OP_REJECT_RVS, "CKM_RSA_AES_KEY_WRAP wrap not operational"
                )
                raise

            # The wrapped blob should not contain the raw key bytes
            if original_value is not MISSING_ATTRIBUTE:
                assert original_value not in wrapped
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)
            destroy_quietly(rs.raw, rs.sh, aes_key)

    def test_tampered_blob_rejected(self, p11_raw_session: Any, p11_config: Any) -> None:
        """Bit-flipped RSA-AES hybrid wrapped blobs must not unwrap successfully."""
        rs = p11_raw_session
        if not rs.has_mechanism("RSA_AES_KEY_WRAP"):
            pytest.skip("CKM_RSA_AES_KEY_WRAP not supported")

        pub, priv = _rsa_keypair(rs, wrap=True)
        aes_key = _make_extractable_aes(rs, 128)
        try:
            attrs = read_attributes(rs.raw, rs.sh, aes_key, [CKA_VALUE])
            original_value = attr_or_record(
                attrs,
                CKA_VALUE,
                label="RSA-AES-KEY-WRAP tamper test: original key value",
                reason="not_operational",
                kind="metadata",
                inherit_mechanism=False,
            )
            if original_value is not MISSING_ATTRIBUTE:
                assert isinstance(original_value, bytes)

            try:
                wrapped = wrap_key(
                    rs.raw,
                    rs.sh,
                    pub,
                    aes_key,
                    CKM_RSA_AES_KEY_WRAP,
                    mech_param=_mech_rsa_aes_key_wrap(256),
                )
            except AssertionError as exc:
                skip_if_only_for_private_keys(CKM_RSA_AES_KEY_WRAP, exc)
                xfail_if_known_ckr(
                    exc, _RSA_OP_REJECT_RVS, "CKM_RSA_AES_KEY_WRAP wrap not operational"
                )
                raise

            assert len(wrapped) > 2, "CKM_RSA_AES_KEY_WRAP output unexpectedly short"

            unwrap_attrs = {
                CKA_CLASS: CKO_SECRET_KEY,
                CKA_KEY_TYPE: CKK_AES,
                CKA_EXTRACTABLE: True,
                CKA_SENSITIVE: False,
                CKA_TOKEN: False,
            }

            try:
                good = unwrap_key_for_mechanism_roundtrip(
                    rs,
                    p11_config,
                    unwrapping_key=priv,
                    wrapped_key=wrapped,
                    mechanism=CKM_RSA_AES_KEY_WRAP,
                    attrs=unwrap_attrs,
                    mech_param=_mech_rsa_aes_key_wrap(256),
                    purpose="RSA-AES-KEY-WRAP unwrap (valid leg)",
                )
            except AssertionError as exc:
                xfail_if_known_ckr(
                    exc,
                    _RSA_OP_REJECT_RVS,
                    "CKM_RSA_AES_KEY_WRAP unwrap (valid leg) not operational",
                    holds_valid_key=True,
                )
                raise
            good_attrs = read_attributes(rs.raw, rs.sh, good, [CKA_VALUE])
            good_value = attr_or_record(
                good_attrs,
                CKA_VALUE,
                label="RSA-AES-KEY-WRAP unwrap (valid leg): unwrapped key value",
                reason="not_operational",
                kind="metadata",
                inherit_mechanism=False,
            )
            destroy_quietly(rs.raw, rs.sh, good)
            valid_accepted = (
                original_value is not MISSING_ATTRIBUTE
                and good_value is not MISSING_ATTRIBUTE
                and good_value == original_value
            )

            tampered = bytearray(wrapped)
            tampered[-2] ^= 0xFF
            invalid_outcome: Any
            try:
                h = unwrap_key_for_mechanism_roundtrip(
                    rs,
                    p11_config,
                    unwrapping_key=priv,
                    wrapped_key=bytes(tampered),
                    mechanism=CKM_RSA_AES_KEY_WRAP,
                    attrs=unwrap_attrs,
                    mech_param=_mech_rsa_aes_key_wrap(256),
                    purpose="RSA-AES-KEY-WRAP unwrap of bit-flipped ciphertext",
                    holds_valid_key=False,
                )
                invalid_outcome = h
                destroy_quietly(rs.raw, rs.sh, h)
            except AssertionError as exc:
                invalid_outcome = exc

            tamper_label = "RSA-AES-KEY-WRAP unwrap of bit-flipped ciphertext"
            if original_value is MISSING_ATTRIBUTE or good_value is MISSING_ATTRIBUTE:
                # Missing readback evidence disables only the "was the valid leg's
                # material correct" oracle -- the two not_operational records above
                # already document why it is unverifiable. It must not fabricate a
                # crypto break for a conformant provider (a clean tamper rejection),
                # and it must not suppress a real, independently observable
                # forgery-acceptance (no readback needed: the invalid leg either
                # raised a clean CkrAssertionError or handed back a live handle).
                if isinstance(invalid_outcome, CkrAssertionError):
                    # Judge the code first: an undefined or module-fault code is no
                    # rejection, whether or not the key value was readable.
                    classify_refusal(invalid_outcome.rv, label=tamper_label, kind="crypto")
                elif isinstance(invalid_outcome, BaseException):
                    raise invalid_outcome
                else:
                    classify(
                        "accepted_invalid",
                        kind="crypto",
                        label=tamper_label,
                        summary=f"{tamper_label}: accepted the tampered/forged/confused "
                        "input (security break)",
                    )
            else:
                classify_discrimination(
                    valid_accepted=valid_accepted,
                    invalid_outcome=invalid_outcome,
                    label=tamper_label,
                )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)
            destroy_quietly(rs.raw, rs.sh, aes_key)


# ---------------------------------------------------------------------------
# CKM_RSA_PKCS_OAEP_TPM_1_1 - TPM 1.1 variant of RSA-OAEP
# ---------------------------------------------------------------------------


class TestRSAOAEPTPM:
    """CKM_RSA_PKCS_OAEP_TPM_1_1 - TPM 1.1 specific RSA-OAEP variant."""

    def test_encrypt_decrypt_roundtrip(self, p11_raw_session: Any) -> None:
        """Encrypt and decrypt with RSA-OAEP TPM 1.1."""
        rs = p11_raw_session
        if not rs.has_mechanism("RSA_PKCS_OAEP_TPM_1_1"):
            pytest.skip("CKM_RSA_PKCS_OAEP_TPM_1_1 not supported")

        pub, priv = _rsa_keypair(rs, encrypt=True)
        try:
            plaintext = b"TPM 1.1 OAEP test data"

            try:
                ct = encrypt_single(rs.raw, rs.sh, pub, CKM_RSA_PKCS_OAEP_TPM_1_1, plaintext)
            except AssertionError as exc:
                xfail_if_known_ckr(
                    exc, _RSA_OP_REJECT_RVS, "CKM_RSA_PKCS_OAEP_TPM_1_1 encrypt not operational"
                )
                raise

            assert len(ct) == rsa_len(pub)
            if ct == plaintext:
                classify(
                    "wrong_result",
                    kind="crypto",
                    label="CKM_RSA_PKCS_OAEP_TPM_1_1:encrypt",
                    operation="C_Encrypt",
                    mechanism="CKM_RSA_PKCS_OAEP_TPM_1_1",
                    summary="ciphertext equals plaintext -- encryption was a no-op "
                    "(plaintext leak)",
                )

            pt = decrypt_single(rs.raw, rs.sh, priv, CKM_RSA_PKCS_OAEP_TPM_1_1, ct)
            assert_correct(
                actual=pt,
                expected=plaintext,
                label="CKM_RSA_PKCS_OAEP_TPM_1_1:decrypt roundtrip",
                operation="C_Decrypt",
                mechanism="CKM_RSA_PKCS_OAEP_TPM_1_1",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    def test_ciphertext_is_randomized(self, p11_raw_session: Any) -> None:
        """OAEP encryption is randomized - same plaintext gives different ciphertexts."""
        rs = p11_raw_session
        if not rs.has_mechanism("RSA_PKCS_OAEP_TPM_1_1"):
            pytest.skip("CKM_RSA_PKCS_OAEP_TPM_1_1 not supported")

        pub, priv = _rsa_keypair(rs, encrypt=True)
        try:
            plaintext = b"randomization test"

            try:
                ct1 = encrypt_single(
                    rs.raw,
                    rs.sh,
                    pub,
                    CKM_RSA_PKCS_OAEP_TPM_1_1,
                    plaintext,
                )
                ct2 = encrypt_single(
                    rs.raw,
                    rs.sh,
                    pub,
                    CKM_RSA_PKCS_OAEP_TPM_1_1,
                    plaintext,
                )
            except AssertionError as exc:
                xfail_if_known_ckr(
                    exc, _RSA_OP_REJECT_RVS, "CKM_RSA_PKCS_OAEP_TPM_1_1 encrypt not operational"
                )
                raise

            # OAEP uses random padding - two encryptions should differ
            if ct1 == ct2:
                classify(
                    "wrong_result",
                    kind="crypto",
                    label="CKM_RSA_PKCS_OAEP_TPM_1_1:encrypt randomization",
                    operation="C_Encrypt",
                    mechanism="CKM_RSA_PKCS_OAEP_TPM_1_1",
                    summary="two OAEP encryptions of the same plaintext are identical -- "
                    "padding is not randomized",
                )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    def test_max_plaintext_size(self, p11_raw_session: Any) -> None:
        """Encrypt the maximum-size plaintext for RSA OAEP.

        For OAEP with SHA-1 (TPM 1.1 default): max = k - 2*hLen - 2 = 256 - 42 = 214 bytes.
        """
        rs = p11_raw_session
        if not rs.has_mechanism("RSA_PKCS_OAEP_TPM_1_1"):
            pytest.skip("CKM_RSA_PKCS_OAEP_TPM_1_1 not supported")

        pub, priv = _rsa_keypair(rs, encrypt=True)
        try:
            # TPM 1.1 OAEP uses SHA-1 (hLen=20)
            max_plaintext = os.urandom(rsa_len(pub) - 2 * 20 - 2)

            try:
                ct = encrypt_single(
                    rs.raw,
                    rs.sh,
                    pub,
                    CKM_RSA_PKCS_OAEP_TPM_1_1,
                    max_plaintext,
                )
            except AssertionError as exc:
                xfail_if_known_ckr(
                    exc, _RSA_OP_REJECT_RVS, "CKM_RSA_PKCS_OAEP_TPM_1_1 encrypt not operational"
                )
                raise

            pt = decrypt_single(rs.raw, rs.sh, priv, CKM_RSA_PKCS_OAEP_TPM_1_1, ct)
            assert_correct(
                actual=pt,
                expected=max_plaintext,
                label="CKM_RSA_PKCS_OAEP_TPM_1_1:decrypt max-plaintext roundtrip",
                operation="C_Decrypt",
                mechanism="CKM_RSA_PKCS_OAEP_TPM_1_1",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)
