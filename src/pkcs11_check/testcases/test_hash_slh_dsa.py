"""HashSLH-DSA (pre-hash SLH-DSA) sign/verify tests - PKCS#11 v3.2.

Tests all 11 HASH_SLH_DSA mechanism variants:
- CKM_HASH_SLH_DSA (generic, single-part only, requires CK_HASH_SIGN_ADDITIONAL_CONTEXT)
- CKM_HASH_SLH_DSA_SHA224/256/384/512 (hash-specific, single+multi-part)
- CKM_HASH_SLH_DSA_SHA3_224/256/384/512 (hash-specific, single+multi-part)
- CKM_HASH_SLH_DSA_SHAKE128/256 (hash-specific, single+multi-part)

All tests require PKCS#11 v3.2 interface.  Auto-skips on v3.1 and earlier.
Uses the raw PKCS#11 API via pkcs11_check.raw.
"""

from __future__ import annotations

import hashlib
from typing import Any

import pytest

from pkcs11_check.raw.pack import attr_ulong
from pkcs11_check.raw.pack_mechanisms import mech_hash_sign_context
from pkcs11_check.raw.recipes import (
    destroy_quietly,
    gen_keypair,
    sign_single,
    verify_single,
)
from pkcs11_check.raw.types_std import (
    CKA_PARAMETER_SET,
    CKA_SIGN,
    CKA_TOKEN,
    CKA_VERIFY,
    CKM,
    CKM_HASH_SLH_DSA,
    CKM_HASH_SLH_DSA_SHA3_224,
    CKM_HASH_SLH_DSA_SHA3_256,
    CKM_HASH_SLH_DSA_SHA3_384,
    CKM_HASH_SLH_DSA_SHA3_512,
    CKM_HASH_SLH_DSA_SHA224,
    CKM_HASH_SLH_DSA_SHA256,
    CKM_HASH_SLH_DSA_SHA384,
    CKM_HASH_SLH_DSA_SHA512,
    CKM_HASH_SLH_DSA_SHAKE128,
    CKM_HASH_SLH_DSA_SHAKE256,
    CKM_SHA3_256,
    CKM_SHA256,
    CKM_SHA384,
    CKM_SHA512,
    CKM_SLH_DSA_KEY_PAIR_GEN,
    CKP_SLH_DSA_SHA2_128S,
    CKR_DATA_LEN_RANGE,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_MECHANISM_INVALID,
)
from pkcs11_check.testcases._genuine_data import require_verified
from pkcs11_check.testcases._signature_policy import require_rejected, vendor_code_xfails
from pkcs11_check.testcases.conftest import xfail_if_known_ckr

pytestmark = [pytest.mark.pqc]
# Availability checks do not require key generation. Gate each item below.

_MESSAGE = b"HashSLH-DSA pre-hash signature test message 2026"

# Phase 5 P1b: produce-leg "advertised but not operational" reject set, mirroring
# test_hash_ml_dsa. Only a known clean CKR -> xfail; a non-CKR Python error
# propagates. The dependent verify leg is left unguarded (self-contradiction
# stays a hard failure).
_SIGN_ERROR_CKRS = (
    CKR_MECHANISM_INVALID,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_DEVICE_ERROR,
    CKR_DATA_LEN_RANGE,
    CKR_GENERAL_ERROR,
)

# Hash-specific HASH_SLH_DSA variants mapped to their CKM constants.
# These support both single-part and multi-part sign/verify.
# The CK_SIGN_ADDITIONAL_CONTEXT parameter is optional (defaults apply).
_HASH_VARIANTS: dict[str, CKM] = {
    "HASH_SLH_DSA_SHA224": CKM_HASH_SLH_DSA_SHA224,
    "HASH_SLH_DSA_SHA256": CKM_HASH_SLH_DSA_SHA256,
    "HASH_SLH_DSA_SHA384": CKM_HASH_SLH_DSA_SHA384,
    "HASH_SLH_DSA_SHA512": CKM_HASH_SLH_DSA_SHA512,
    "HASH_SLH_DSA_SHA3_224": CKM_HASH_SLH_DSA_SHA3_224,
    "HASH_SLH_DSA_SHA3_256": CKM_HASH_SLH_DSA_SHA3_256,
    "HASH_SLH_DSA_SHA3_384": CKM_HASH_SLH_DSA_SHA3_384,
    "HASH_SLH_DSA_SHA3_512": CKM_HASH_SLH_DSA_SHA3_512,
    "HASH_SLH_DSA_SHAKE128": CKM_HASH_SLH_DSA_SHAKE128,
    "HASH_SLH_DSA_SHAKE256": CKM_HASH_SLH_DSA_SHAKE256,
}

_VARIANT_NAMES = list(_HASH_VARIANTS.keys())


def _skip_if_no(rs: Any, mech_name: str) -> None:
    if not rs.has_mechanism(mech_name):
        pytest.skip(f"CKM_{mech_name} not supported by module")


def _generate_slh_dsa_keypair(rs: Any, param_set: int | None = None) -> tuple[int, int]:
    """Generate an SLH-DSA key pair for HashSLH-DSA sign/verify."""
    effective_param = param_set if param_set is not None else CKP_SLH_DSA_SHA2_128S
    return gen_keypair(
        rs.raw,
        rs.sh,
        CKM_SLH_DSA_KEY_PAIR_GEN,
        pub_base=[attr_ulong(CKA_PARAMETER_SET, effective_param)],
        priv_base=[],
        public_attrs={
            CKA_VERIFY: True,
            CKA_TOKEN: False,
        },
        private_attrs={
            CKA_SIGN: True,
            CKA_TOKEN: False,
        },
        pub_skip={CKA_PARAMETER_SET},
    )


def _hash_message(hash_name: str) -> bytes:
    """Return the selected prehash of the preserved generic test message."""
    algorithms = {
        "SHA-256": hashlib.sha256,
        "SHA-384": hashlib.sha384,
        "SHA-512": hashlib.sha512,
        "SHA3-256": hashlib.sha3_256,
    }
    try:
        return algorithms[hash_name](_MESSAGE).digest()
    except KeyError as exc:
        raise ValueError(f"unsupported generic HashSLH-DSA hash: {hash_name}") from exc


class TestHashSLHDSAGeneric:
    """CKM_HASH_SLH_DSA - generic pre-hash SLH-DSA (single-part only).

    This mechanism requires a CK_HASH_SIGN_ADDITIONAL_CONTEXT parameter
    that specifies which hash algorithm to use.
    """

    def test_mechanism_available(self, p11_raw_session: Any) -> None:
        """Check that CKM_HASH_SLH_DSA is advertised by the module."""
        _skip_if_no(p11_raw_session, "HASH_SLH_DSA")

    def test_sign_verify_roundtrip(self, p11_raw_session: Any) -> None:
        """CKM_HASH_SLH_DSA sign + verify with CK_HASH_SIGN_ADDITIONAL_CONTEXT (SHA-256)."""
        rs = p11_raw_session
        _skip_if_no(rs, "HASH_SLH_DSA")
        _skip_if_no(rs, "SLH_DSA_KEY_PAIR_GEN")

        mech_param = mech_hash_sign_context(CKM_HASH_SLH_DSA, hash_mech=CKM_SHA256)
        digest = _hash_message("SHA-256")
        pub, priv = _generate_slh_dsa_keypair(rs)
        try:
            try:
                sig = sign_single(
                    rs.raw, rs.sh, priv, CKM_HASH_SLH_DSA, digest, mech_param=mech_param
                )
            except AssertionError as exc:
                xfail_if_known_ckr(exc, _SIGN_ERROR_CKRS, "CKM_HASH_SLH_DSA sign not operational")
                raise
            assert isinstance(sig, bytes) and len(sig) > 0
            result = verify_single(
                rs.raw, rs.sh, pub, CKM_HASH_SLH_DSA, digest, sig, mech_param=mech_param
            )
            require_verified(result, mechanism=CKM_HASH_SLH_DSA)
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    @pytest.mark.parametrize(
        "hash_name,hash_mech",
        [
            ("SHA-384", CKM_SHA384),
            ("SHA-512", CKM_SHA512),
            ("SHA3-256", CKM_SHA3_256),
        ],
    )
    def test_sign_verify_roundtrip_for_hash(
        self, p11_raw_session: Any, hash_name: str, hash_mech: int
    ) -> None:
        """Exercise generic HashSLH-DSA with each additional supported digest."""
        rs = p11_raw_session
        _skip_if_no(rs, "HASH_SLH_DSA")
        _skip_if_no(rs, "SLH_DSA_KEY_PAIR_GEN")

        mech_param = mech_hash_sign_context(CKM_HASH_SLH_DSA, hash_mech=hash_mech)
        digest = _hash_message(hash_name)
        pub, priv = _generate_slh_dsa_keypair(rs)
        try:
            try:
                sig = sign_single(
                    rs.raw, rs.sh, priv, CKM_HASH_SLH_DSA, digest, mech_param=mech_param
                )
            except AssertionError as exc:
                xfail_if_known_ckr(
                    exc,
                    _SIGN_ERROR_CKRS,
                    f"CKM_HASH_SLH_DSA sign not operational ({hash_name})",
                )
                raise
            assert isinstance(sig, bytes) and len(sig) > 0
            result = verify_single(
                rs.raw, rs.sh, pub, CKM_HASH_SLH_DSA, digest, sig, mech_param=mech_param
            )
            require_verified(result, mechanism=CKM_HASH_SLH_DSA)
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)


class TestHashSLHDSAVariants:
    """Hash-specific HASH_SLH_DSA variants - sign/verify round-trips.

    Each variant does the hashing on-token.  The CK_SIGN_ADDITIONAL_CONTEXT
    parameter is optional (defaults: hedgeVariant=CKH_HEDGE_PREFERRED,
    pContext=NULL, ulContextLen=0), so we call sign/verify without
    mechanism_param.
    """

    @pytest.mark.parametrize("mech_attr", _VARIANT_NAMES)
    def test_mechanism_available(self, p11_raw_session: Any, mech_attr: str) -> None:
        """Check that the hash-specific HASH_SLH_DSA variant is advertised."""
        _skip_if_no(p11_raw_session, mech_attr)

    @pytest.mark.parametrize("mech_attr", _VARIANT_NAMES)
    def test_sign_verify_roundtrip(self, p11_raw_session: Any, mech_attr: str) -> None:
        """Sign + verify round-trip with CKM_HASH_SLH_DSA_{hash}."""
        rs = p11_raw_session
        _skip_if_no(rs, mech_attr)
        _skip_if_no(rs, "SLH_DSA_KEY_PAIR_GEN")

        mech = _HASH_VARIANTS[mech_attr]
        pub, priv = _generate_slh_dsa_keypair(rs)
        try:
            try:
                sig = sign_single(rs.raw, rs.sh, priv, mech, _MESSAGE)
            except AssertionError as exc:
                xfail_if_known_ckr(exc, _SIGN_ERROR_CKRS, f"CKM_{mech_attr} sign not operational")
                raise
            assert isinstance(sig, bytes) and len(sig) > 0
            result = verify_single(rs.raw, rs.sh, pub, mech, _MESSAGE, sig)
            require_verified(result, mechanism=mech)
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    @pytest.mark.parametrize("mech_attr", _VARIANT_NAMES)
    def test_tampered_message_fails(self, p11_raw_session: Any, mech_attr: str) -> None:
        """Tampered message must fail verification for CKM_HASH_SLH_DSA_{hash}."""
        rs = p11_raw_session
        _skip_if_no(rs, mech_attr)
        _skip_if_no(rs, "SLH_DSA_KEY_PAIR_GEN")

        mech = _HASH_VARIANTS[mech_attr]
        pub, priv = _generate_slh_dsa_keypair(rs)
        try:
            try:
                sig = sign_single(rs.raw, rs.sh, priv, mech, _MESSAGE)
            except AssertionError as exc:
                xfail_if_known_ckr(exc, _SIGN_ERROR_CKRS, f"CKM_{mech_attr} sign not operational")
                raise
            tampered = _MESSAGE[:-1] + bytes([_MESSAGE[-1] ^ 0xFF])
            try:
                with vendor_code_xfails(
                    "a signature over changed data", mechanism=f"CKM_{mech_attr}"
                ):
                    result = verify_single(rs.raw, rs.sh, pub, mech, tampered, sig)
                require_rejected(
                    result,
                    what="a signature over changed data",
                    mechanism=f"CKM_{mech_attr}",
                )
            except AssertionError as exc:
                # A tampered signature must be rejected; a clean non-spec reject
                # code (e.g. CKR_DEVICE_ERROR instead of CKR_SIGNATURE_INVALID) is
                # a noted deviation -> xfail, while a wrong-output assertion (the
                # tampered signature verified) propagates as a real failure.
                xfail_if_known_ckr(
                    exc, _SIGN_ERROR_CKRS, "tampered signature rejected with non-spec CKR"
                )
                raise
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    @pytest.mark.parametrize("mech_attr", _VARIANT_NAMES)
    def test_empty_message(self, p11_raw_session: Any, mech_attr: str) -> None:
        """Sign/verify with an empty message (hash variants hash on-token)."""
        rs = p11_raw_session
        _skip_if_no(rs, mech_attr)
        _skip_if_no(rs, "SLH_DSA_KEY_PAIR_GEN")

        mech = _HASH_VARIANTS[mech_attr]
        pub, priv = _generate_slh_dsa_keypair(rs)
        try:
            try:
                sig = sign_single(rs.raw, rs.sh, priv, mech, b"")
            except AssertionError as exc:
                xfail_if_known_ckr(exc, _SIGN_ERROR_CKRS, f"CKM_{mech_attr} sign not operational")
                raise
            assert isinstance(sig, bytes) and len(sig) > 0
            result = verify_single(rs.raw, rs.sh, pub, mech, b"", sig)
            require_verified(result, mechanism=mech)
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)
