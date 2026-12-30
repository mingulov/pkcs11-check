"""Tests for EdDSA (Ed25519/Ed448) key generation, signing, and properties.

EdDSA is available on some PKCS#11 modules.
Uses the raw PKCS#11 API via pkcs11_check.raw.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest

from pkcs11_check.classification import classify, fail_as
from pkcs11_check.raw.ec import (
    encode_edwards_curve_name_parameters,
    encode_named_curve_parameters,
)
from pkcs11_check.raw.pack import attr_bytes, mech_eddsa, mech_simple
from pkcs11_check.raw.recipes import read_attributes, sign_single, verify_single
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_EC_PARAMS,
    CKA_KEY_TYPE,
    CKA_SIGN,
    CKA_TOKEN,
    CKA_VERIFY,
    CKK_EC_EDWARDS,
    CKM_EC_EDWARDS_KEY_PAIR_GEN,
    CKM_EDDSA,
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_GENERAL_ERROR,
    CKR_KEY_SIZE_RANGE,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
)
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE, attr_or_record
from pkcs11_check.testcases._copy_mutability import classify_rv_validity_or_none
from pkcs11_check.testcases._ec_export import RawECPointFamily, read_raw_ec_point_or_xfail
from pkcs11_check.testcases._genuine_data import require_verified
from pkcs11_check.testcases._key_forms import gen_keypair
from pkcs11_check.testcases._signature_policy import require_rejected, vendor_code_xfails
from pkcs11_check.testcases._size_limit import large_request
from pkcs11_check.testcases.conftest import (
    EC_CURVE_UNSUPPORTED_RVS,
    KEYPAIR_RUNTIME_REJECT_RVS,
    assert_correct,
    is_known_error,
    xfail_if_known_ckr,
)

_EDDSA_RUNTIME_REJECT_RVS = (
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_GENERAL_ERROR,
    CKR_KEY_SIZE_RANGE,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
)


def _sign_eddsa_params(rs: Any, priv: int, data: bytes, mech_param: Any) -> bytes:
    """Sign with CKM_EDDSA and explicit params, xfail on advertised-path rejects."""
    try:
        return sign_single(rs.raw, rs.sh, priv, CKM_EDDSA, data, mech_param=mech_param)
    except CkrAssertionError as exc:
        # CKR_ARGUMENTS_BAD gets the same verdict as in test_mech_sign.py. A C_Verify that must
        # reject a signature may not answer it, so only signing takes it.
        refusals = (*_EDDSA_RUNTIME_REJECT_RVS, CKR_ARGUMENTS_BAD)
        xfail_if_known_ckr(exc, refusals, "advertised EdDSA sign rejected")
    raise


def _verify_eddsa_params(rs: Any, pub: int, data: bytes, sig: bytes, mech_param: Any) -> bool:
    """Verify with CKM_EDDSA and explicit params, xfail on advertised-path rejects."""
    try:
        return verify_single(rs.raw, rs.sh, pub, CKM_EDDSA, data, sig, mech_param=mech_param)
    except CkrAssertionError as exc:
        classify_rv_validity_or_none(
            exc.rv,
            label="EdDSA verify",
            operation=exc.operation or "C_Verify",
            kind="crypto",
            mechanism="CKM_EDDSA",
        )
        xfail_if_known_ckr(exc, _EDDSA_RUNTIME_REJECT_RVS, "advertised EdDSA verify rejected")
    raise


def _sign_eddsa(rs: Any, priv: int, data: bytes) -> bytes:
    """Sign RFC8410 pure data with CKM_EDDSA and explicit NULL params."""
    return _sign_eddsa_params(rs, priv, data, mech_simple(CKM_EDDSA))


def _sign_of_length(rs: Any, priv: int, size: int, signature_length: int) -> None:
    """Sign ``size`` bytes. A module may have a limit on that."""

    def check(signature: bytes, _size: int) -> None:
        assert len(signature) == signature_length

    large_request(
        lambda length: _sign_eddsa(rs, priv, b"a" * length),
        size,
        "C_Sign",
        mechanism=CKM_EDDSA,
        check=check,
    )


def _verify_eddsa(rs: Any, pub: int, data: bytes, sig: bytes) -> bool:
    """Verify RFC8410 pure data with CKM_EDDSA and explicit NULL params."""
    return _verify_eddsa_params(rs, pub, data, sig, mech_simple(CKM_EDDSA))


def _accepts_wrong(rs: Any, pub: int, data: bytes, sig: bytes, mech_param: Any = None) -> bool:
    """Whether the module accepts a signature that it has to refuse here."""
    with vendor_code_xfails("a signature for other data or parameters", mechanism="CKM_EDDSA"):
        return _verify_eddsa_params(rs, pub, data, sig, mech_param or mech_simple(CKM_EDDSA))


pytestmark = [pytest.mark.crossverify, pytest.mark.key_is_a_means]

ED25519_OID = encode_named_curve_parameters("ed25519")


def _sign_verified(rs: Any, pub: int, priv: int, data: bytes, mech_param: Any = None) -> bytes:
    """Sign, and check that the signature verifies: only then does a later rejection mean much."""
    if mech_param is None:
        signature = _sign_eddsa(rs, priv, data)
        valid = _verify_eddsa(rs, pub, data, signature)
    else:
        signature = _sign_eddsa_params(rs, priv, data, mech_param)
        valid = _verify_eddsa_params(rs, pub, data, signature, mech_param)
    if not valid:
        fail_as(
            "wrong_result",
            kind="crypto",
            label="CKM_EDDSA:own signature",
            operation="C_Verify",
            mechanism="CKM_EDDSA",
            expected="the signature of the same key, data and parameters verifies",
            actual="rejected",
            summary="C_Verify rejects what C_Sign made with the same data and parameters",
        )
    return signature


def _gen_ed25519(rs: Any) -> tuple[int, int]:
    """Generate Ed25519 keypair via raw C_GenerateKeyPair."""
    return gen_keypair(
        rs.raw,
        rs.sh,
        CKM_EC_EDWARDS_KEY_PAIR_GEN,
        pub_base=[attr_bytes(CKA_EC_PARAMS, ED25519_OID)],
        priv_base=[],
        public_attrs={
            CKA_VERIFY: True,
            CKA_TOKEN: False,
        },
        private_attrs={
            CKA_SIGN: True,
            CKA_TOKEN: False,
        },
        pub_skip={CKA_EC_PARAMS},
    )


def _gen_edwards_or_skip(
    rs: Any, curve_name: str, generator: Callable[[Any], tuple[int, int]]
) -> tuple[int, int]:
    """Skip an explicitly unsupported curve; expose other keygen failures."""
    try:
        return generator(rs)
    except CkrAssertionError as exc:
        if is_known_error(exc, EC_CURVE_UNSUPPORTED_RVS):
            pytest.skip(f"{curve_name} curve not supported")
        xfail_if_known_ckr(
            exc,
            KEYPAIR_RUNTIME_REJECT_RVS,
            f"{curve_name} key generation advertised but not operational",
        )
        raise


@pytest.fixture()
def ed25519_keypair(p11_raw_session: Any) -> tuple[int, int]:
    """Generate Ed25519 keypair, skip if unsupported."""
    rs = p11_raw_session
    if not rs.has_mechanism("EDDSA"):
        pytest.skip("EDDSA mechanism not supported")

    return _gen_edwards_or_skip(rs, "Ed25519", _gen_ed25519)


class TestEdDSAKeyGeneration:
    def test_ed25519_keygen(self, p11_raw_session: Any, ed25519_keypair: tuple[int, int]) -> None:
        """Generate Ed25519 key pair."""
        pub, priv = ed25519_keypair
        assert pub != 0
        assert priv != 0

    def test_ed25519_key_type(self, p11_raw_session: Any, ed25519_keypair: tuple[int, int]) -> None:
        """Ed25519 key should have EC_EDWARDS key type."""
        rs = p11_raw_session
        pub, priv = ed25519_keypair
        pub_kt = attr_or_record(
            read_attributes(rs.raw, rs.sh, pub, [CKA_KEY_TYPE]),
            CKA_KEY_TYPE,
            label="Ed25519:public CKA_KEY_TYPE readback",
            reason="not_operational",
            inherit_mechanism=False,
        )
        priv_kt = attr_or_record(
            read_attributes(rs.raw, rs.sh, priv, [CKA_KEY_TYPE]),
            CKA_KEY_TYPE,
            label="Ed25519:private CKA_KEY_TYPE readback",
            reason="not_operational",
            inherit_mechanism=False,
        )
        if pub_kt is not MISSING_ATTRIBUTE:
            assert_correct(
                actual=pub_kt,
                expected=CKK_EC_EDWARDS,
                label="Ed25519:public CKA_KEY_TYPE readback",
                operation="C_GetAttributeValue",
                inherit_mechanism=False,
                kind="metadata",
            )
        if priv_kt is not MISSING_ATTRIBUTE:
            assert_correct(
                actual=priv_kt,
                expected=CKK_EC_EDWARDS,
                label="Ed25519:private CKA_KEY_TYPE readback",
                operation="C_GetAttributeValue",
                inherit_mechanism=False,
                kind="metadata",
            )

    def test_ed25519_ec_params(
        self, p11_raw_session: Any, ed25519_keypair: tuple[int, int]
    ) -> None:
        """Ed25519 key should have correct EC params (OID)."""
        rs = p11_raw_session
        pub, _ = ed25519_keypair
        params = attr_or_record(
            read_attributes(rs.raw, rs.sh, pub, [CKA_EC_PARAMS]),
            CKA_EC_PARAMS,
            label="Ed25519:CKA_EC_PARAMS readback",
            reason="not_operational",
            inherit_mechanism=False,
        )
        if params is not MISSING_ATTRIBUTE:
            assert_correct(
                actual=params,
                expected=ED25519_OID,
                label="Ed25519:CKA_EC_PARAMS readback",
                operation="C_GetAttributeValue",
                inherit_mechanism=False,
                kind="metadata",
            )


class TestEdDSASignVerify:
    def test_sign_verify_roundtrip(
        self, p11_raw_session: Any, ed25519_keypair: tuple[int, int]
    ) -> None:
        """Sign and verify with Ed25519."""
        rs = p11_raw_session
        pub, priv = ed25519_keypair
        data = b"EdDSA sign-verify test data"

        signature = _sign_eddsa(rs, priv, data)
        assert len(signature) == 64  # Ed25519 = 64 bytes

        result = _verify_eddsa(rs, pub, data, signature)
        require_verified(result, mechanism=CKM_EDDSA)

    def test_wrong_data_fails(self, p11_raw_session: Any, ed25519_keypair: tuple[int, int]) -> None:
        """Verification with wrong data must fail."""
        rs = p11_raw_session
        pub, priv = ed25519_keypair

        sig = _sign_verified(rs, pub, priv, b"original data")

        result = _accepts_wrong(rs, pub, b"tampered data", sig)
        require_rejected(
            result,
            what="a signature over changed data",
            mechanism="CKM_EDDSA",
        )

    def test_signature_length(self, p11_raw_session: Any, ed25519_keypair: tuple[int, int]) -> None:
        """Ed25519 signatures are always exactly 64 bytes."""
        rs = p11_raw_session
        _, priv = ed25519_keypair
        for size in (0, 1, 1000):
            _sign_of_length(rs, priv, size, 64)

    def test_different_data_different_signatures(
        self, p11_raw_session: Any, ed25519_keypair: tuple[int, int]
    ) -> None:
        """Different messages produce different signatures."""
        rs = p11_raw_session
        _, priv = ed25519_keypair
        sig1 = _sign_eddsa(rs, priv, b"message one")
        sig2 = _sign_eddsa(rs, priv, b"message two")
        if sig1 == sig2:
            classify(
                "wrong_result",
                kind="crypto",
                label="CKM_EDDSA:sign message dependence",
                operation="C_Sign",
                mechanism="CKM_EDDSA",
                summary="different messages produced identical signatures -- "
                "signature does not depend on the message",
            )

    def test_deterministic_signatures(
        self, p11_raw_session: Any, ed25519_keypair: tuple[int, int]
    ) -> None:
        """Ed25519 signatures are deterministic (same key+data -> same sig)."""
        rs = p11_raw_session
        _, priv = ed25519_keypair
        data = b"determinism test"
        sig1 = _sign_eddsa(rs, priv, data)
        sig2 = _sign_eddsa(rs, priv, data)
        assert_correct(
            actual=sig1,
            expected=sig2,
            label="CKM_EDDSA:sign determinism",
            operation="C_Sign",
            mechanism="CKM_EDDSA",
        )

    def test_different_keys_different_signatures(self, p11_raw_session: Any) -> None:
        """Same data signed with different Ed25519 keys gives different sigs."""
        rs = p11_raw_session
        if not rs.has_mechanism("EDDSA"):
            pytest.skip("EDDSA not supported")
        _, priv1 = _gen_edwards_or_skip(rs, "Ed25519", _gen_ed25519)
        _, priv2 = _gen_edwards_or_skip(rs, "Ed25519", _gen_ed25519)

        data = b"key independence test"
        sig1 = _sign_eddsa(rs, priv1, data)
        sig2 = _sign_eddsa(rs, priv2, data)
        if sig1 == sig2:
            classify(
                "wrong_result",
                kind="crypto",
                label="CKM_EDDSA:sign key independence",
                operation="C_Sign",
                mechanism="CKM_EDDSA",
                summary="different keys produced identical signatures -- key not used",
            )


class TestEdDSACrossVerify:
    """Cross-verify Ed25519 signatures with Python cryptography."""

    def test_sign_p11_verify_crypto(
        self, p11_raw_session: Any, ed25519_keypair: tuple[int, int]
    ) -> None:
        """Sign in PKCS#11, verify with cryptography Ed25519."""
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

        rs = p11_raw_session
        pub, priv = ed25519_keypair
        data = b"Ed25519 cross-verify test"

        sig = _sign_eddsa(rs, priv, data)

        raw_key = read_raw_ec_point_or_xfail(
            rs,
            pub,
            RawECPointFamily.ED25519,
            label="Ed25519 public key",
        )

        pub_crypto = Ed25519PublicKey.from_public_bytes(raw_key)
        pub_crypto.verify(sig, data)  # raises on failure


# ---------------------------------------------------------------------------
# Ed448 tests
# ---------------------------------------------------------------------------

ED448_OID = encode_named_curve_parameters("ed448")


def _gen_ed448(rs: Any) -> tuple[int, int]:
    """Generate Ed448 keypair via raw C_GenerateKeyPair."""
    return gen_keypair(
        rs.raw,
        rs.sh,
        CKM_EC_EDWARDS_KEY_PAIR_GEN,
        pub_base=[attr_bytes(CKA_EC_PARAMS, ED448_OID)],
        priv_base=[],
        public_attrs={
            CKA_VERIFY: True,
            CKA_TOKEN: False,
        },
        private_attrs={
            CKA_SIGN: True,
            CKA_TOKEN: False,
        },
        pub_skip={CKA_EC_PARAMS},
    )


@pytest.fixture()
def ed448_keypair(p11_raw_session: Any) -> tuple[int, int]:
    """Generate Ed448 keypair, skip if unsupported."""
    rs = p11_raw_session
    if not rs.has_mechanism("EDDSA"):
        pytest.skip("EDDSA mechanism not supported")
    return _gen_edwards_or_skip(rs, "Ed448", _gen_ed448)


class TestEd448:
    """Ed448 key generation, signing, and verification."""

    def test_ed448_keygen(self, p11_raw_session: Any, ed448_keypair: tuple[int, int]) -> None:
        """Generate Ed448 key pair."""
        pub, priv = ed448_keypair
        assert pub != 0
        assert priv != 0

    def test_ed448_key_type(self, p11_raw_session: Any, ed448_keypair: tuple[int, int]) -> None:
        """Ed448 key type is CKK_EC_EDWARDS."""
        rs = p11_raw_session
        pub, _ = ed448_keypair
        attrs = read_attributes(rs.raw, rs.sh, pub, [CKA_KEY_TYPE])
        key_type = attr_or_record(
            attrs,
            CKA_KEY_TYPE,
            label="Ed448:CKA_KEY_TYPE readback",
            reason="not_operational",
            inherit_mechanism=False,
        )
        if key_type is not MISSING_ATTRIBUTE:
            assert_correct(
                actual=key_type,
                expected=int(CKK_EC_EDWARDS),
                label="Ed448:CKA_KEY_TYPE readback",
                operation="C_GetAttributeValue",
                inherit_mechanism=False,
                kind="metadata",
            )

    def test_sign_verify_roundtrip(
        self, p11_raw_session: Any, ed448_keypair: tuple[int, int]
    ) -> None:
        """Sign and verify with Ed448."""
        rs = p11_raw_session
        pub, priv = ed448_keypair
        data = b"Ed448 sign-verify test data"
        signature = _sign_eddsa(rs, priv, data)
        assert len(signature) == 114, f"Ed448 signature must be 114 bytes, got {len(signature)}"
        result = _verify_eddsa(rs, pub, data, signature)
        require_verified(result, mechanism=CKM_EDDSA)

    def test_wrong_data_fails(self, p11_raw_session: Any, ed448_keypair: tuple[int, int]) -> None:
        """Verification with wrong data must fail."""
        rs = p11_raw_session
        pub, priv = ed448_keypair
        sig = _sign_verified(rs, pub, priv, b"original data")
        result = _accepts_wrong(rs, pub, b"tampered data", sig)
        require_rejected(
            result,
            what="a signature over changed data",
            mechanism="CKM_EDDSA",
        )

    def test_signature_length(self, p11_raw_session: Any, ed448_keypair: tuple[int, int]) -> None:
        """Ed448 signatures are always exactly 114 bytes."""
        rs = p11_raw_session
        _, priv = ed448_keypair
        for size in (0, 1, 1000):
            _sign_of_length(rs, priv, size, 114)


# ---------------------------------------------------------------------------
# RFC8032 curveName profiles: ctx/ph schemes selected via CK_EDDSA_PARAMS
# ---------------------------------------------------------------------------

EDWARDS25519_CURVE_NAME = encode_edwards_curve_name_parameters("edwards25519")
EDWARDS448_CURVE_NAME = encode_edwards_curve_name_parameters("edwards448")

_CTX_A = b"eddsa-test-context-a"
_CTX_B = b"eddsa-test-context-b"
_CTX_1 = b"\x42"
_CTX_MAX = bytes(range(255))


def _gen_curve_name_keypair(rs: Any, curve_name_params: bytes) -> tuple[int, int]:
    """Generate an Edwards keypair for RFC8032 curveName CKA_EC_PARAMS."""
    return gen_keypair(
        rs.raw,
        rs.sh,
        CKM_EC_EDWARDS_KEY_PAIR_GEN,
        pub_base=[attr_bytes(CKA_EC_PARAMS, curve_name_params)],
        priv_base=[],
        public_attrs={
            CKA_VERIFY: True,
            CKA_TOKEN: False,
        },
        private_attrs={
            CKA_SIGN: True,
            CKA_TOKEN: False,
        },
        pub_skip={CKA_EC_PARAMS},
    )


def _gen_edwards25519_curve_name(rs: Any) -> tuple[int, int]:
    return _gen_curve_name_keypair(rs, EDWARDS25519_CURVE_NAME)


def _gen_edwards448_curve_name(rs: Any) -> tuple[int, int]:
    return _gen_curve_name_keypair(rs, EDWARDS448_CURVE_NAME)


@pytest.fixture()
def edwards25519_curve_name_keypair(p11_raw_session: Any) -> tuple[int, int]:
    """Generate an RFC8032 edwards25519 keypair, skip if unsupported."""
    rs = p11_raw_session
    if not rs.has_mechanism("EDDSA"):
        pytest.skip("EDDSA mechanism not supported")
    return _gen_edwards_or_skip(rs, "edwards25519 curveName", _gen_edwards25519_curve_name)


@pytest.fixture()
def edwards448_curve_name_keypair(p11_raw_session: Any) -> tuple[int, int]:
    """Generate an RFC8032 edwards448 keypair, skip if unsupported."""
    rs = p11_raw_session
    if not rs.has_mechanism("EDDSA"):
        pytest.skip("EDDSA mechanism not supported")
    return _gen_edwards_or_skip(rs, "edwards448 curveName", _gen_edwards448_curve_name)


def _refute_ignored_structure(label: str, summary: str) -> None:
    """Fail when a provider verifies across modes: it ignored the structure."""
    classify(
        "wrong_result",
        kind="crypto",
        label=label,
        operation="C_Verify",
        mechanism="CKM_EDDSA",
        summary=summary,
    )


def _refute_ignored_context(rs: Any, pub: int, data: bytes, signature: bytes, scheme: str) -> None:
    """Verify a signature for ``_CTX_A``, which is valid there, with another context."""
    other = mech_eddsa(CKM_EDDSA, context_data=_CTX_B, prehash=scheme.endswith("ph"))
    if _accepts_wrong(rs, pub, data, signature, other):
        _refute_ignored_structure(
            f"CKM_EDDSA:{scheme} context",
            f"C_Verify accepted an {scheme} signature with another context than C_Sign had: the "
            "module ignores the context in CK_EDDSA_PARAMS",
        )


class TestEdDSAParametrizedModes:
    """RFC8032 scheme rows: NULL pure plus ctx/ph structures by key profile."""

    def test_edwards25519_curve_name_pure_null_roundtrip(
        self, p11_raw_session: Any, edwards25519_curve_name_keypair: tuple[int, int]
    ) -> None:
        """Pure Ed25519 on a curveName key takes NULL."""
        rs = p11_raw_session
        pub, priv = edwards25519_curve_name_keypair
        data = b"Ed25519 curveName pure test data"

        signature = _sign_eddsa(rs, priv, data)
        assert len(signature) == 64

        require_verified(_verify_eddsa(rs, pub, data, signature), mechanism=CKM_EDDSA)

    def test_edwards25519_ctx_roundtrip(
        self, p11_raw_session: Any, edwards25519_curve_name_keypair: tuple[int, int]
    ) -> None:
        """Ed25519ctx: structure with phFlag=false and context."""
        rs = p11_raw_session
        pub, priv = edwards25519_curve_name_keypair
        data = b"Ed25519ctx test data"
        mech = mech_eddsa(CKM_EDDSA, context_data=_CTX_A)

        signature = _sign_eddsa_params(rs, priv, data, mech)
        assert len(signature) == 64

        require_verified(_verify_eddsa_params(rs, pub, data, signature, mech), mechanism=CKM_EDDSA)
        _refute_ignored_context(rs, pub, data, signature, "Ed25519ctx")

    def test_edwards25519_ph_roundtrip(
        self, p11_raw_session: Any, edwards25519_curve_name_keypair: tuple[int, int]
    ) -> None:
        """Ed25519ph: structure with phFlag=true and context."""
        rs = p11_raw_session
        pub, priv = edwards25519_curve_name_keypair
        data = b"Ed25519ph test data"
        mech = mech_eddsa(CKM_EDDSA, context_data=_CTX_A, prehash=True)

        signature = _sign_eddsa_params(rs, priv, data, mech)
        assert len(signature) == 64

        require_verified(_verify_eddsa_params(rs, pub, data, signature, mech), mechanism=CKM_EDDSA)
        _refute_ignored_context(rs, pub, data, signature, "Ed25519ph")

    def test_edwards448_ctx_roundtrip(
        self, p11_raw_session: Any, edwards448_curve_name_keypair: tuple[int, int]
    ) -> None:
        """Ed448: structure with phFlag=false and context."""
        rs = p11_raw_session
        pub, priv = edwards448_curve_name_keypair
        data = b"Ed448 test data"
        mech = mech_eddsa(CKM_EDDSA, context_data=_CTX_A)

        signature = _sign_eddsa_params(rs, priv, data, mech)
        assert len(signature) == 114

        require_verified(_verify_eddsa_params(rs, pub, data, signature, mech), mechanism=CKM_EDDSA)
        _refute_ignored_context(rs, pub, data, signature, "Ed448")

    def test_edwards448_ph_roundtrip(
        self, p11_raw_session: Any, edwards448_curve_name_keypair: tuple[int, int]
    ) -> None:
        """Ed448ph: structure with phFlag=true and context."""
        rs = p11_raw_session
        pub, priv = edwards448_curve_name_keypair
        data = b"Ed448ph test data"
        mech = mech_eddsa(CKM_EDDSA, context_data=_CTX_A, prehash=True)

        signature = _sign_eddsa_params(rs, priv, data, mech)
        assert len(signature) == 114

        require_verified(_verify_eddsa_params(rs, pub, data, signature, mech), mechanism=CKM_EDDSA)
        _refute_ignored_context(rs, pub, data, signature, "Ed448ph")

    def test_eddsa_context_mismatch_does_not_verify(
        self, p11_raw_session: Any, edwards25519_curve_name_keypair: tuple[int, int]
    ) -> None:
        """A signature under one context must not verify under another."""
        rs = p11_raw_session
        pub, priv = edwards25519_curve_name_keypair
        data = b"Ed25519ctx mismatch test data"

        signature = _sign_verified(rs, pub, priv, data, mech_eddsa(CKM_EDDSA, context_data=_CTX_A))
        if _accepts_wrong(rs, pub, data, signature, mech_eddsa(CKM_EDDSA, context_data=_CTX_B)):
            _refute_ignored_structure(
                "CKM_EDDSA:ctx verify context dependence",
                "signature verified under a different context -- provider ignores "
                "CK_EDDSA_PARAMS context",
            )

    def test_eddsa_pure_and_ctx_modes_do_not_cross_verify(
        self, p11_raw_session: Any, edwards25519_curve_name_keypair: tuple[int, int]
    ) -> None:
        """Pure NULL and ctx-structure modes must not cross-verify."""
        rs = p11_raw_session
        pub, priv = edwards25519_curve_name_keypair
        data = b"Ed25519 pure/ctx cross-mode test data"
        ctx_mech = mech_eddsa(CKM_EDDSA, context_data=_CTX_A)

        pure_sig = _sign_verified(rs, pub, priv, data)
        if _accepts_wrong(rs, pub, data, pure_sig, ctx_mech):
            _refute_ignored_structure(
                "CKM_EDDSA:ctx verify pure-signature rejection",
                "pure NULL signature verified under a ctx structure -- provider "
                "ignores CK_EDDSA_PARAMS",
            )

        ctx_sig = _sign_verified(rs, pub, priv, data, ctx_mech)
        if _accepts_wrong(rs, pub, data, ctx_sig):
            _refute_ignored_structure(
                "CKM_EDDSA:pure verify ctx-signature rejection",
                "ctx-structure signature verified under NULL -- provider ignores CK_EDDSA_PARAMS",
            )

    def test_edwards25519_ctx_null_pointer_roundtrip(
        self, p11_raw_session: Any, edwards25519_curve_name_keypair: tuple[int, int]
    ) -> None:
        """Ed25519ctx with NULL pContextData and zero length roundtrips.

        RFC8032 domain-separates empty-context Ed25519ctx from pure Ed25519,
        so the empty structure must not cross-verify with pure NULL.
        """
        rs = p11_raw_session
        pub, priv = edwards25519_curve_name_keypair
        data = b"Ed25519ctx NULL-pointer test data"
        mech = mech_eddsa(CKM_EDDSA, context_data=None)

        signature = _sign_eddsa_params(rs, priv, data, mech)
        assert len(signature) == 64

        require_verified(_verify_eddsa_params(rs, pub, data, signature, mech), mechanism=CKM_EDDSA)

        pure_sig = _sign_verified(rs, pub, priv, data)
        if _accepts_wrong(rs, pub, data, pure_sig, mech):
            _refute_ignored_structure(
                "CKM_EDDSA:ctx-empty-null verify pure-signature rejection",
                "pure NULL signature verified under an empty-context (NULL-pointer) "
                "structure -- provider ignores CK_EDDSA_PARAMS",
            )

        if _accepts_wrong(rs, pub, data, signature):
            _refute_ignored_structure(
                "CKM_EDDSA:pure verify ctx-empty-null-signature rejection",
                "empty-context (NULL-pointer) structure signature verified under NULL "
                "-- provider ignores CK_EDDSA_PARAMS",
            )

    def test_edwards25519_ctx_empty_bytes_roundtrip(
        self, p11_raw_session: Any, edwards25519_curve_name_keypair: tuple[int, int]
    ) -> None:
        """Ed25519ctx with an empty (non-NULL) context buffer roundtrips.

        RFC8032 domain-separates empty-context Ed25519ctx from pure Ed25519,
        so the empty structure must not cross-verify with pure NULL.
        """
        rs = p11_raw_session
        pub, priv = edwards25519_curve_name_keypair
        data = b"Ed25519ctx empty-bytes test data"
        mech = mech_eddsa(CKM_EDDSA, context_data=b"")

        signature = _sign_eddsa_params(rs, priv, data, mech)
        assert len(signature) == 64

        require_verified(_verify_eddsa_params(rs, pub, data, signature, mech), mechanism=CKM_EDDSA)

        pure_sig = _sign_verified(rs, pub, priv, data)
        if _accepts_wrong(rs, pub, data, pure_sig, mech):
            _refute_ignored_structure(
                "CKM_EDDSA:ctx-empty-bytes verify pure-signature rejection",
                "pure NULL signature verified under an empty-context (empty-bytes) "
                "structure -- provider ignores CK_EDDSA_PARAMS",
            )

        if _accepts_wrong(rs, pub, data, signature):
            _refute_ignored_structure(
                "CKM_EDDSA:pure verify ctx-empty-bytes-signature rejection",
                "empty-context (empty-bytes) structure signature verified under NULL "
                "-- provider ignores CK_EDDSA_PARAMS",
            )

    def test_edwards25519_ctx_single_byte_roundtrip(
        self, p11_raw_session: Any, edwards25519_curve_name_keypair: tuple[int, int]
    ) -> None:
        """Ed25519ctx with a one-byte context roundtrips."""
        rs = p11_raw_session
        pub, priv = edwards25519_curve_name_keypair
        data = b"Ed25519ctx single-byte test data"
        mech = mech_eddsa(CKM_EDDSA, context_data=_CTX_1)

        signature = _sign_eddsa_params(rs, priv, data, mech)
        assert len(signature) == 64

        require_verified(_verify_eddsa_params(rs, pub, data, signature, mech), mechanism=CKM_EDDSA)

    def test_edwards25519_ctx_max_length_roundtrip(
        self, p11_raw_session: Any, edwards25519_curve_name_keypair: tuple[int, int]
    ) -> None:
        """Ed25519ctx with a maximal 255-byte context roundtrips."""
        rs = p11_raw_session
        pub, priv = edwards25519_curve_name_keypair
        data = b"Ed25519ctx max-length test data"
        mech = mech_eddsa(CKM_EDDSA, context_data=_CTX_MAX)

        signature = _sign_eddsa_params(rs, priv, data, mech)
        assert len(signature) == 64

        require_verified(_verify_eddsa_params(rs, pub, data, signature, mech), mechanism=CKM_EDDSA)

    def test_eddsa_ph_mode_does_not_cross_verify(
        self, p11_raw_session: Any, edwards25519_curve_name_keypair: tuple[int, int]
    ) -> None:
        """ph mode must not cross-verify with pure NULL or ctx modes."""
        rs = p11_raw_session
        pub, priv = edwards25519_curve_name_keypair
        data = b"Ed25519 ph cross-mode test data"
        ctx_mech = mech_eddsa(CKM_EDDSA, context_data=_CTX_A)
        ph_mech = mech_eddsa(CKM_EDDSA, context_data=_CTX_A, prehash=True)

        ph_sig = _sign_verified(rs, pub, priv, data, ph_mech)
        if _accepts_wrong(rs, pub, data, ph_sig):
            _refute_ignored_structure(
                "CKM_EDDSA:pure verify ph-signature rejection",
                "ph-structure signature verified under NULL -- provider ignores CK_EDDSA_PARAMS",
            )
        if _accepts_wrong(rs, pub, data, ph_sig, ctx_mech):
            _refute_ignored_structure(
                "CKM_EDDSA:ctx verify ph-signature rejection",
                "ph-structure signature verified under a ctx structure -- provider "
                "ignores CK_EDDSA_PARAMS phFlag",
            )

        pure_sig = _sign_verified(rs, pub, priv, data)
        if _accepts_wrong(rs, pub, data, pure_sig, ph_mech):
            _refute_ignored_structure(
                "CKM_EDDSA:ph verify pure-signature rejection",
                "pure NULL signature verified under a ph structure -- provider "
                "ignores CK_EDDSA_PARAMS",
            )

        ctx_sig = _sign_verified(rs, pub, priv, data, ctx_mech)
        if _accepts_wrong(rs, pub, data, ctx_sig, ph_mech):
            _refute_ignored_structure(
                "CKM_EDDSA:ph verify ctx-signature rejection",
                "ctx-structure signature verified under a ph structure -- provider "
                "ignores CK_EDDSA_PARAMS phFlag",
            )
