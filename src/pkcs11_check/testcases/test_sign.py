"""Tests for PKCS#11 sign/verify operations.

Covers RSA PKCS#1 v1.5, RSA-PSS, ECDSA, HMAC, and DSA sign/verify.
Uses the raw PKCS#11 API via pkcs11_check.raw.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from ctypes import byref
from typing import Any

import pytest

from pkcs11_check.classification import fail_as
from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.raw.ec import encode_named_curve_parameters
from pkcs11_check.raw.pack import attr_bytes, attr_ulong, mech_pss, mech_simple, template
from pkcs11_check.raw.recipes import destroy_quietly, read_attributes, sign_single, verify_single
from pkcs11_check.raw.types_std import (
    CK_OBJECT_HANDLE,
    CKA_BASE,
    CKA_KEY_TYPE,
    CKA_PRIME,
    CKA_PRIME_BITS,
    CKA_SIGN,
    CKA_SUBPRIME,
    CKA_TOKEN,
    CKA_VERIFY,
    CKF_VERIFY,
    CKG_MGF1_SHA256,
    CKK_GENERIC_SECRET,
    CKM_DSA_KEY_PAIR_GEN,
    CKM_DSA_PARAMETER_GEN,
    CKM_DSA_SHA256,
    CKM_ECDSA,
    CKM_GENERIC_SECRET_KEY_GEN,
    CKM_SHA1_RSA_PKCS,
    CKM_SHA256,
    CKM_SHA256_HMAC,
    CKM_SHA256_RSA_PKCS,
    CKM_SHA256_RSA_PKCS_PSS,
    CKM_SHA384_RSA_PKCS,
    CKM_SHA512_RSA_PKCS,
    CKR_ARGUMENTS_BAD,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_KEY_SIZE_RANGE,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
)
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE, attr_or_record
from pkcs11_check.testcases._ec_export import nist_curve, parse_raw_dss_or_classify
from pkcs11_check.testcases._genuine_data import require_verified
from pkcs11_check.testcases._key_pairs import KeyUse
from pkcs11_check.testcases._signature_policy import require_rejected, signature_rejected_or_xfail
from pkcs11_check.testcases._usable_sizes import gen_aes_key, rsa_len
from pkcs11_check.testcases._well_formed import judge_valid_start
from pkcs11_check.testcases.conftest import (
    gen_ec_keypair_or_xfail,
    gen_nist_keypair_or_xfail,
    gen_rsa_keypair_or_xfail,
    require_keygen_key_size,
    skip_unless_mechanism,
    xfail_if_known_ckr,
)

pytestmark = [pytest.mark.full, pytest.mark.key_is_a_means]

# Distinct-digest sample size for the repeated-r invariant below.
_DISTINCT_MESSAGE_SAMPLES = 20

_SIGN_OPERATION_REJECT_RVS = (
    CKR_ARGUMENTS_BAD,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_KEY_SIZE_RANGE,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
)

_SIGN_MECHANISM_NAMES = {
    int(CKM_SHA1_RSA_PKCS): "SHA1_RSA_PKCS",
    int(CKM_SHA256_RSA_PKCS): "SHA256_RSA_PKCS",
    int(CKM_SHA384_RSA_PKCS): "SHA384_RSA_PKCS",
    int(CKM_SHA512_RSA_PKCS): "SHA512_RSA_PKCS",
    int(CKM_SHA256_RSA_PKCS_PSS): "SHA256_RSA_PKCS_PSS",
}


def _assert_invalid_signature_rejected(
    call_verify: Callable[[], bool], label: str, mechanism: str
) -> None:
    """Assert invalid signature input is rejected, allowing non-clean CKR xfails."""
    try:
        accepted = call_verify()
    except AssertionError as exc:
        signature_rejected_or_xfail(exc, label)
        return
    require_rejected(accepted, what=f"the input of {label}", mechanism=mechanism)


def _require_sign_mechanism(rs: Any, mechanism: Any) -> str:
    name = _SIGN_MECHANISM_NAMES[int(mechanism)]
    skip_unless_mechanism(rs, name)
    return name


def _rsa_keypair_for_signing(rs: Any) -> tuple[int, int]:
    return gen_rsa_keypair_or_xfail(rs, 2048, KeyUse.SIGN)


def _sign_or_xfail(
    rs: Any,
    private_key: int,
    mechanism: Any,
    data: bytes,
    *,
    mech_param: Any | None = None,
) -> bytes:
    mech_name = _SIGN_MECHANISM_NAMES[int(mechanism)]
    try:
        return sign_single(rs.raw, rs.sh, private_key, mechanism, data, mech_param=mech_param)
    except AssertionError as exc:
        xfail_if_known_ckr(exc, _SIGN_OPERATION_REJECT_RVS, f"{mech_name} sign rejected")
    raise


def _verify_or_xfail(
    rs: Any,
    public_key: int,
    mechanism: Any,
    data: bytes,
    signature: bytes,
    *,
    mech_param: Any | None = None,
) -> bool:
    mech_name = _SIGN_MECHANISM_NAMES[int(mechanism)]
    try:
        return verify_single(
            rs.raw,
            rs.sh,
            public_key,
            mechanism,
            data,
            signature,
            mech_param=mech_param,
        )
    except AssertionError as exc:
        xfail_if_known_ckr(exc, _SIGN_OPERATION_REJECT_RVS, f"{mech_name} verify rejected")
    raise


class TestRSASignature:
    def test_rsa_generate_keypair(self, p11_raw_session: Any) -> None:
        """Generate an RSA-2048 key pair."""
        rs = p11_raw_session
        pub, priv = gen_rsa_keypair_or_xfail(rs, 2048)
        try:
            assert pub != 0
            assert priv != 0
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    def test_rsa_pkcs_sign_verify(self, p11_raw_session: Any) -> None:
        """Sign data with RSA PKCS#1 v1.5 and verify."""
        rs = p11_raw_session
        _require_sign_mechanism(rs, CKM_SHA256_RSA_PKCS)
        pub, priv = _rsa_keypair_for_signing(rs)
        try:
            data = b"test data for PKCS#11 signing"
            sig = _sign_or_xfail(rs, priv, CKM_SHA256_RSA_PKCS, data)
            assert len(sig) == rsa_len(pub)
            require_verified(
                _verify_or_xfail(rs, pub, CKM_SHA256_RSA_PKCS, data, sig),
                mechanism=CKM_SHA256_RSA_PKCS,
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    def test_rsa_sign_wrong_data_fails_verify(self, p11_raw_session: Any) -> None:
        """Verification with wrong data should fail."""
        rs = p11_raw_session
        _require_sign_mechanism(rs, CKM_SHA256_RSA_PKCS)
        pub, priv = _rsa_keypair_for_signing(rs)
        try:
            data = b"original data"
            wrong_data = b"tampered data"
            sig = _sign_or_xfail(rs, priv, CKM_SHA256_RSA_PKCS, data)
            _assert_invalid_signature_rejected(
                lambda: verify_single(
                    rs.raw,
                    rs.sh,
                    pub,
                    CKM_SHA256_RSA_PKCS,
                    wrong_data,
                    sig,
                ),
                "RSA wrong-data verification",
                "CKM_SHA256_RSA_PKCS",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    @pytest.mark.parametrize(
        "mechanism",
        [CKM_SHA1_RSA_PKCS, CKM_SHA256_RSA_PKCS, CKM_SHA384_RSA_PKCS, CKM_SHA512_RSA_PKCS],
        ids=["SHA1", "SHA256", "SHA384", "SHA512"],
    )
    def test_rsa_hash_mechanisms(self, p11_raw_session: Any, mechanism: Any) -> None:
        """RSA sign/verify works with all standard hash mechanisms."""
        rs = p11_raw_session
        _require_sign_mechanism(rs, mechanism)
        pub, priv = _rsa_keypair_for_signing(rs)
        try:
            data = b"hash mechanism test data"
            sig = _sign_or_xfail(rs, priv, mechanism, data)
            require_verified(_verify_or_xfail(rs, pub, mechanism, data, sig), mechanism=mechanism)
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    def test_rsa_pss_sign_verify(self, p11_raw_session: Any) -> None:
        """RSA-PSS sign/verify roundtrip."""
        rs = p11_raw_session
        _require_sign_mechanism(rs, CKM_SHA256_RSA_PKCS_PSS)
        pub, priv = _rsa_keypair_for_signing(rs)
        try:
            data = b"RSA-PSS test data for signing"
            pss = mech_pss(
                CKM_SHA256_RSA_PKCS_PSS,
                hash_mech=CKM_SHA256,
                mgf=CKG_MGF1_SHA256,
                salt_len=32,
            )
            sig = _sign_or_xfail(rs, priv, CKM_SHA256_RSA_PKCS_PSS, data, mech_param=pss)
            require_verified(
                _verify_or_xfail(rs, pub, CKM_SHA256_RSA_PKCS_PSS, data, sig, mech_param=pss),
                mechanism=CKM_SHA256_RSA_PKCS_PSS,
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    def test_rsa_different_keys_different_signatures(self, p11_raw_session: Any) -> None:
        """Same data signed with different keys produces different signatures."""
        rs = p11_raw_session
        _require_sign_mechanism(rs, CKM_SHA256_RSA_PKCS)
        pub1, priv1 = _rsa_keypair_for_signing(rs)
        pub2, priv2 = _rsa_keypair_for_signing(rs)
        try:
            data = b"key independence test"
            sig1 = _sign_or_xfail(rs, priv1, CKM_SHA256_RSA_PKCS, data)
            sig2 = _sign_or_xfail(rs, priv2, CKM_SHA256_RSA_PKCS, data)
            assert sig1 != sig2
        finally:
            destroy_quietly(rs.raw, rs.sh, pub1)
            destroy_quietly(rs.raw, rs.sh, priv1)
            destroy_quietly(rs.raw, rs.sh, pub2)
            destroy_quietly(rs.raw, rs.sh, priv2)


class TestECDSASignature:
    def test_ec_generate_keypair(self, p11_raw_session: Any) -> None:
        """Generate an EC key pair, on P-256 if possible."""
        rs = p11_raw_session
        if not rs.has_mechanism("ECDSA"):
            pytest.skip("CKM_ECDSA not supported")
        pub, priv = gen_nist_keypair_or_xfail(rs)
        try:
            assert pub != 0
            assert priv != 0
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    def test_ecdsa_sign_verify(self, p11_raw_session: Any) -> None:
        """Sign and verify with ECDSA, on P-256 if possible."""
        rs = p11_raw_session
        if not rs.has_mechanism("ECDSA"):
            pytest.skip("CKM_ECDSA not supported")
        pub, priv = gen_nist_keypair_or_xfail(rs)
        try:
            digest = hashlib.sha256(b"ECDSA test data").digest()
            try:
                sig = sign_single(rs.raw, rs.sh, priv, CKM_ECDSA, digest)
            except AssertionError as exc:
                xfail_if_known_ckr(
                    exc,
                    _SIGN_OPERATION_REJECT_RVS,
                    "ECDSA advertised but sign is not operational",
                )
            assert len(sig) > 0
            require_verified(
                verify_single(rs.raw, rs.sh, pub, CKM_ECDSA, digest, sig), mechanism=CKM_ECDSA
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    def test_ecdsa_wrong_data_fails(self, p11_raw_session: Any) -> None:
        """ECDSA verification with wrong digest should fail."""
        rs = p11_raw_session
        if not rs.has_mechanism("ECDSA"):
            pytest.skip("CKM_ECDSA not supported")
        pub, priv = gen_nist_keypair_or_xfail(rs)
        try:
            digest = hashlib.sha256(b"original").digest()
            wrong_digest = hashlib.sha256(b"tampered").digest()
            try:
                sig = sign_single(rs.raw, rs.sh, priv, CKM_ECDSA, digest)
            except AssertionError as exc:
                xfail_if_known_ckr(
                    exc,
                    _SIGN_OPERATION_REJECT_RVS,
                    "ECDSA advertised but sign is not operational",
                )
            _assert_invalid_signature_rejected(
                lambda: verify_single(rs.raw, rs.sh, pub, CKM_ECDSA, wrong_digest, sig),
                "ECDSA wrong-digest verification",
                "CKM_ECDSA",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    @pytest.mark.parametrize("curve", ["secp256r1", "secp384r1"])
    def test_ecdsa_multiple_curves(self, p11_raw_session: Any, curve: str) -> None:
        """ECDSA sign/verify works with P-256 and P-384."""
        rs = p11_raw_session
        if not rs.has_mechanism("ECDSA"):
            pytest.skip("CKM_ECDSA not supported")
        curve_oid = encode_named_curve_parameters(curve)
        pub, priv = gen_ec_keypair_or_xfail(rs, curve_oid)
        try:
            digest = hashlib.sha256(b"multi-curve test").digest()
            sig = sign_single(rs.raw, rs.sh, priv, CKM_ECDSA, digest)
            require_verified(
                verify_single(rs.raw, rs.sh, pub, CKM_ECDSA, digest, sig), mechanism=CKM_ECDSA
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    def test_ecdsa_deterministic_signing_distinct_r(self, p11_raw_session: Any) -> None:
        """Same-digest resignature passes (deterministic signing is valid).

        Identical signatures for the same digest are valid deterministic DSS
        behavior (RFC 6979 / FIPS 186-5), not nonce reuse. The adverse
        invariant is a repeated valid ``r`` across distinct digests, which
        signals equivalent-nonce reuse.
        """
        rs = p11_raw_session
        if not rs.has_mechanism("ECDSA"):
            pytest.skip("CKM_ECDSA not supported")
        pub, priv = gen_nist_keypair_or_xfail(rs)
        try:
            digest = hashlib.sha256(b"nonce test").digest()
            sig1 = sign_single(rs.raw, rs.sh, priv, CKM_ECDSA, digest)
            parse_raw_dss_or_classify(
                sig1,
                half_len=nist_curve(pub).size,
                order=nist_curve(pub).order,
                label="CKM_ECDSA:sign deterministic signing",
                operation="C_Sign",
                mechanism="CKM_ECDSA",
            )
            sig2 = sign_single(rs.raw, rs.sh, priv, CKM_ECDSA, digest)
            parse_raw_dss_or_classify(
                sig2,
                half_len=nist_curve(pub).size,
                order=nist_curve(pub).order,
                label="CKM_ECDSA:sign deterministic signing",
                operation="C_Sign",
                mechanism="CKM_ECDSA",
            )
            if sig1 == sig2:
                note(
                    "CKM_ECDSA: identical signatures for the same digest "
                    "(deterministic signing; valid per RFC 6979 / FIPS 186-5)",
                    ComplianceLevel.STANDARD,
                    reference="RFC 6979; FIPS 186-5",
                )
            else:
                note(
                    "CKM_ECDSA: varying signatures for the same digest (randomized signing)",
                    ComplianceLevel.EXTENDED,
                    reference="RFC 6979; FIPS 186-5",
                )
            seen_r: dict[int, int] = {}
            for i in range(_DISTINCT_MESSAGE_SAMPLES):
                distinct = hashlib.sha256(f"ECDSA raw distinct digest {i}".encode()).digest()
                sig = sign_single(rs.raw, rs.sh, priv, CKM_ECDSA, distinct)
                r, _ = parse_raw_dss_or_classify(
                    sig,
                    half_len=nist_curve(pub).size,
                    order=nist_curve(pub).order,
                    label="CKM_ECDSA:sign distinct-digest r",
                    operation="C_Sign",
                    mechanism="CKM_ECDSA",
                )
                if r in seen_r:
                    fail_as(
                        "wrong_result",
                        kind="crypto",
                        label="CKM_ECDSA:sign distinct-digest r",
                        operation="C_Sign",
                        mechanism="CKM_ECDSA",
                        summary=(
                            "CKM_ECDSA: repeated valid r across distinct digests "
                            f"(samples {seen_r[r]} and {i}); dangerous "
                            "equivalent-nonce reuse signal"
                        ),
                        detail={
                            "first_index": seen_r[r],
                            "repeat_index": i,
                            "samples": _DISTINCT_MESSAGE_SAMPLES,
                            "r_bit_length": r.bit_length(),
                        },
                    )
                seen_r[r] = i
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)


class TestHMACSign:
    def _hmac_key(self, rs: Any) -> int:
        if not rs.has_mechanism("GENERIC_SECRET_KEY_GEN"):
            pytest.skip("CKM_GENERIC_SECRET_KEY_GEN not supported")
        return gen_aes_key(
            rs.raw,
            rs.sh,
            256,
            mechanism=CKM_GENERIC_SECRET_KEY_GEN,
            attrs={
                CKA_KEY_TYPE: CKK_GENERIC_SECRET,
                CKA_SIGN: True,
                CKA_VERIFY: True,
                CKA_TOKEN: False,
            },
        )

    def test_hmac_sha256_sign_verify(self, p11_raw_session: Any) -> None:
        """The module takes its own MAC, and does not take it for other data."""
        rs = p11_raw_session
        key = self._hmac_key(rs)
        try:
            data = b"HMAC test data"
            mac = sign_single(rs.raw, rs.sh, key, CKM_SHA256_HMAC, data)
            if len(mac) != 32:
                fail_as(
                    "wrong_result",
                    kind="crypto",
                    label="CKM_SHA256_HMAC",
                    operation="C_Sign",
                    mechanism="CKM_SHA256_HMAC",
                    summary=f"CKM_SHA256_HMAC: the MAC has {len(mac)} bytes instead of 32",
                )
            if not rs.has_mechanism_flag(CKM_SHA256_HMAC, int(CKF_VERIFY)):
                pytest.skip("CKM_SHA256_HMAC does not advertise CKF_VERIFY")
            try:
                verified = verify_single(rs.raw, rs.sh, key, CKM_SHA256_HMAC, data, mac)
            except AssertionError as exc:
                xfail_if_known_ckr(
                    exc,
                    _SIGN_OPERATION_REJECT_RVS,
                    "CKM_SHA256_HMAC advertised but verify is not operational",
                )
            require_verified(verified, mechanism=CKM_SHA256_HMAC)
            _assert_invalid_signature_rejected(
                lambda: verify_single(rs.raw, rs.sh, key, CKM_SHA256_HMAC, b"other test data", mac),
                "HMAC wrong-data verification",
                "CKM_SHA256_HMAC",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_hmac_different_data_different_mac(self, p11_raw_session: Any) -> None:
        """Different messages produce different MACs."""
        rs = p11_raw_session
        key = self._hmac_key(rs)
        try:
            mac1 = sign_single(rs.raw, rs.sh, key, CKM_SHA256_HMAC, b"message one")
            mac2 = sign_single(rs.raw, rs.sh, key, CKM_SHA256_HMAC, b"message two")
            assert mac1 != mac2
        finally:
            destroy_quietly(rs.raw, rs.sh, key)


class TestDSASignature:
    @pytest.mark.slow
    def test_dsa_generate_and_sign(self, p11_raw_session: Any) -> None:
        """Generate DSA params + keypair, sign and verify."""
        rs = p11_raw_session
        if not rs.has_mechanism("DSA_SHA256"):
            pytest.skip("CKM_DSA_SHA256 not supported")
        skip_unless_mechanism(rs, "DSA_PARAMETER_GEN")
        skip_unless_mechanism(rs, "DSA_KEY_PAIR_GEN")

        # Step 1: Generate DSA domain parameters
        dsa_tmpl = template(attr_ulong(CKA_PRIME_BITS, 2048))
        mech = mech_simple(CKM_DSA_PARAMETER_GEN)
        param_obj = CK_OBJECT_HANDLE(0)
        rv = rs.raw.C_GenerateKey(
            rs.sh, mech.byref(), dsa_tmpl.ptr, dsa_tmpl.count, byref(param_obj)
        )
        if rv == CKR_KEY_SIZE_RANGE:
            require_keygen_key_size(rs, "DSA_PARAMETER_GEN", 2048, label="DSA parameters")
        judge_valid_start(
            rs, rv, "C_GenerateKey", CKM_DSA_PARAMETER_GEN, templates=({CKA_PRIME_BITS: 2048},)
        )

        pub_h = CK_OBJECT_HANDLE(0)
        priv_h = CK_OBJECT_HANDLE(0)
        try:
            # Step 2: Extract P, Q, G from domain parameters
            params = read_attributes(
                rs.raw,
                rs.sh,
                param_obj.value,
                [CKA_PRIME, CKA_SUBPRIME, CKA_BASE],
            )
            prime = attr_or_record(
                params,
                CKA_PRIME,
                label="CKA_PRIME:DSA-domain-parameters",
                reason="not_operational",
                inherit_mechanism=False,
                strict_delivery=True,
            )
            subprime = attr_or_record(
                params,
                CKA_SUBPRIME,
                label="CKA_SUBPRIME:DSA-domain-parameters",
                reason="not_operational",
                inherit_mechanism=False,
                strict_delivery=True,
            )
            base = attr_or_record(
                params,
                CKA_BASE,
                label="CKA_BASE:DSA-domain-parameters",
                reason="not_operational",
                inherit_mechanism=False,
                strict_delivery=True,
            )
            if (
                prime is MISSING_ATTRIBUTE
                or subprime is MISSING_ATTRIBUTE
                or base is MISSING_ATTRIBUTE
            ):
                return

            # Step 3: Generate keypair with extracted domain parameters
            pub_tmpl = template(
                attr_bytes(CKA_PRIME, prime),
                attr_bytes(CKA_SUBPRIME, subprime),
                attr_bytes(CKA_BASE, base),
            )
            priv_tmpl = template()
            kp_mech = mech_simple(CKM_DSA_KEY_PAIR_GEN)
            rv = rs.raw.C_GenerateKeyPair(
                rs.sh,
                kp_mech.byref(),
                pub_tmpl.ptr,
                pub_tmpl.count,
                priv_tmpl.ptr,
                priv_tmpl.count,
                byref(pub_h),
                byref(priv_h),
            )
            judge_valid_start(rs, rv, "C_GenerateKeyPair", CKM_DSA_KEY_PAIR_GEN)

            # Step 4: Sign and verify
            data = b"DSA test data for signing"
            sig = sign_single(rs.raw, rs.sh, priv_h.value, CKM_DSA_SHA256, data)
            require_verified(
                verify_single(rs.raw, rs.sh, pub_h.value, CKM_DSA_SHA256, data, sig),
                mechanism=CKM_DSA_SHA256,
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, param_obj.value)
            if pub_h.value:
                destroy_quietly(rs.raw, rs.sh, pub_h.value)
            if priv_h.value:
                destroy_quietly(rs.raw, rs.sh, priv_h.value)
