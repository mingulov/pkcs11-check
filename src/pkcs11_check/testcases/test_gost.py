"""Tests for GOST PKCS#11 mechanisms.

Covers GOST 28147-89 (symmetric), GOST R 34.10-2001 (signature),
and GOST R 34.11-94 (digest/HMAC).

Almost no modules support GOST - tests skip cleanly when unsupported.
"""

from __future__ import annotations

from collections.abc import Mapping
from functools import partial
from typing import Any

import pytest

from pkcs11_check.classification import classify, fail_as
from pkcs11_check.raw.pack import attr_bytes, mech_bytes
from pkcs11_check.raw.recipes import (
    decrypt_single,
    destroy_quietly,
    digest_single,
    encrypt_single,
    gen_keypair,
    gen_secret_key,
    import_secret_key,
    input_random_bytes,
    sign_single,
    verify_single,
    wrap_key,
)
from pkcs11_check.raw.types_std import (
    CKA_DECRYPT,
    CKA_ENCRYPT,
    CKA_EXTRACTABLE,
    CKA_GOST28147_PARAMS,
    CKA_GOSTR3410_PARAMS,
    CKA_GOSTR3411_PARAMS,
    CKA_SENSITIVE,
    CKA_SIGN,
    CKA_TOKEN,
    CKA_VERIFY,
    CKA_WRAP,
    CKK_GENERIC_SECRET,
    CKK_GOST28147,
    CKM_GOST28147,
    CKM_GOST28147_ECB,
    CKM_GOST28147_KEY_GEN,
    CKM_GOST28147_KEY_WRAP,
    CKM_GOST28147_MAC,
    CKM_GOSTR3410,
    CKM_GOSTR3410_KEY_PAIR_GEN,
    CKM_GOSTR3410_WITH_GOSTR3411,
    CKM_GOSTR3411,
    CKM_GOSTR3411_HMAC,
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases._genuine_data import require_verified
from pkcs11_check.testcases.conftest import assert_correct, xfail_if_known_ckr

pytestmark = pytest.mark.full

# 16 bytes - 2 x 8-byte GOST 28147-89 blocks
_TWO_BLOCKS = b"12345678abcdefgh"

# 32 bytes - typical GOST R 34.11-94 hash output size
_HASH_SIZE_DATA = bytes(range(32))

_GOST_RUNTIME_REJECT_RVS = (
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
)

_GOST28147_TC26_PARAM_Z_OID_DER = bytes.fromhex("06092a8503070102050101")
_GOST28147_RFC7836_SEED = bytes.fromhex("af21434145656378")
_GOST28147_RFC7836_DERIVED_KEK = bytes.fromhex(
    "a1aa5f7de402d7b3d323f2991c8d4534013137010a83754fd0af6d7cd4922ed9"
)
_GOST28147_RFC7836_CONTENT_KEY = bytes.fromhex(
    "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"
)
_GOST28147_RFC7836_CEK_MAC = bytes.fromhex("be33f052")
_GOST28147_RFC7836_CEK_ENC = bytes.fromhex(
    "d15547f8ee85121bc87d4b1027d26027ecc071bba6e72f3fec6f620f56834c5a"
)
# RFC 7836 wraps as seed || CEK_ENC || CEK_MAC; CKM_GOST28147_KEY_WRAP takes the
# seed/IV as the mechanism parameter and returns the OASIS CEK_ENC || CEK_MAC body.
_GOST28147_RFC7836_WRAPPED_KEY = _GOST28147_RFC7836_CEK_ENC + _GOST28147_RFC7836_CEK_MAC
_GOST28147_RFC8891_MAGMA_KEY = bytes.fromhex(
    "ffeeddccbbaa99887766554433221100f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"
)
_GOST28147_RFC8891_MAGMA_PLAINTEXT = bytes.fromhex("fedcba9876543210")
_GOST28147_RFC8891_MAGMA_CIPHERTEXT = bytes.fromhex("4ee901e5c2d8ca3d")


# The CryptoPro parameter sets of RFC 4357: 1.2.643.2.2.31.1, .30.1 and .35.1. A key has to be
# generated with them (PKCS#11 v3.2, tables 237 and 248).
_GOST28147_PARAMS = bytes.fromhex("06072a850302021f01")
_GOSTR3411_PARAMS = bytes.fromhex("06072a850302021e01")
_GOSTR3410_PARAMS = bytes.fromhex("06072a850302022301")

#: GOST R 34.11-94 with the CryptoPro set, which PKCS#11 v3.2, 6.56.3 and 6.56.4 name for a
#: mechanism without a parameter. Computed with libgcrypt 1.12.0 (GCRY_MD_GOSTR3411_CP).
GOSTR3411_DIGESTS = {
    b"": bytes.fromhex("981e5f3ca30c841487830f84fb433e13ac1101569b9c13584ac483234cd656c0"),
    b"abc": bytes.fromhex("b285056dbf18d7392d7677369524dd14747459ed8143997e163b2986f92fd42c"),
    b"GOST digest test data": bytes.fromhex(
        "5c5e6498a823d1b247706cfd0fc2fc880f3d3824214d9fb1f809c14b0141474e"
    ),
    bytes(range(100)): bytes.fromhex(
        "4a8b71e4e615742415303d70d9d3485e5cade77b3611a136f8fe5832ae44a07d"
    ),
}
_HMAC_DATA = b"GOST HMAC test data"
#: The HMAC of ``_HMAC_DATA`` with the key 00 01 ... 1f. Its block has 32 bytes, not 64.
GOSTR3411_HMAC_VALUE = bytes.fromhex(
    "f21cf0b4d5bffd23e2957e264376fc2242634c60711bfe752b492a24dfc20ba6"
)


def _gost_key(raw: Any, sh: int, attrs: Mapping[Any, Any]) -> int:
    """Generate a GOST 28147-89 key via C_GenerateKey. All of them have 256 bits."""
    params = {CKA_GOST28147_PARAMS: _GOST28147_PARAMS}
    return gen_secret_key(raw, sh, CKM_GOST28147_KEY_GEN, {**params, **attrs})


def _import_gost28147_key(raw: Any, sh: int, value: bytes, attrs: Mapping[Any, Any]) -> int:
    """Import a GOST 28147-89 key with the TC26 param-Z OID."""
    return import_secret_key(
        raw,
        sh,
        CKK_GOST28147,
        value,
        attrs={
            CKA_TOKEN: False,
            CKA_GOST28147_PARAMS: _GOST28147_TC26_PARAM_Z_OID_DER,
            **attrs,
        },
    )


def _gost_keypair(raw: Any, sh: int) -> tuple[int, int]:
    """Generate a GOST R 34.10-2001 keypair."""
    return gen_keypair(
        raw,
        sh,
        CKM_GOSTR3410_KEY_PAIR_GEN,
        pub_base=[
            attr_bytes(CKA_GOSTR3410_PARAMS, _GOSTR3410_PARAMS),
            attr_bytes(CKA_GOSTR3411_PARAMS, _GOSTR3411_PARAMS),
        ],
        priv_base=[],
        public_attrs={CKA_TOKEN: False, CKA_VERIFY: True},
        private_attrs={CKA_TOKEN: False, CKA_SIGN: True},
        pub_skip={CKA_GOSTR3410_PARAMS, CKA_GOSTR3411_PARAMS},
    )


def _compare(actual: bytes, expected: bytes, *, mechanism: str, operation: str) -> None:
    if actual != expected:
        fail_as(
            "wrong_result",
            kind="crypto",
            label=f"{mechanism}: known answer",
            operation=operation,
            mechanism=mechanism,
            expected=expected.hex(),
            actual=actual.hex(),
            summary=(
                f"{operation} with {mechanism} gave {actual.hex()}, which is not the value of "
                f"GOST R 34.11-94 with the CryptoPro parameters: {expected.hex()}"
            ),
        )


def _try_or_xfail(fn: Any, msg: str) -> Any:
    """Call fn; xfail only specific advertised-but-not-operational CKRs."""
    try:
        return fn()
    except AssertionError as exc:
        xfail_if_known_ckr(exc, _GOST_RUNTIME_REJECT_RVS, msg)
        raise


class TestGOST28147KeyGen:
    """CKM_GOST28147_KEY_GEN - generate GOST 28147-89 symmetric keys."""

    def test_gost28147_key_gen(self, p11_raw_session: Any) -> None:
        """Generate a 256-bit GOST 28147-89 secret key."""
        rs = p11_raw_session
        if not rs.has_mechanism("GOST28147_KEY_GEN"):
            pytest.skip("CKM_GOST28147_KEY_GEN not supported")

        key = _gost_key(
            rs.raw,
            rs.sh,
            {
                CKA_ENCRYPT: True,
                CKA_DECRYPT: True,
                CKA_SIGN: True,
                CKA_VERIFY: True,
                CKA_TOKEN: False,
                CKA_SENSITIVE: False,
                CKA_EXTRACTABLE: True,
            },
        )
        try:
            assert key != 0
        finally:
            destroy_quietly(rs.raw, rs.sh, key)


class TestGOST28147Encryption:
    """CKM_GOST28147_ECB and CKM_GOST28147 - GOST 28147-89 encrypt/decrypt."""

    def test_ecb_rfc8891_magma_tc26_z_vector(self, p11_raw_session: Any) -> None:
        """Encrypt and decrypt the RFC 8891 Magma TC26 param-Z ECB vector."""
        rs = p11_raw_session
        if not rs.has_mechanism("GOST28147_ECB"):
            pytest.skip("CKM_GOST28147_ECB not supported")

        key = 0
        try:

            def _setup() -> int:
                return _import_gost28147_key(
                    rs.raw,
                    rs.sh,
                    _GOST28147_RFC8891_MAGMA_KEY,
                    {
                        CKA_ENCRYPT: True,
                        CKA_DECRYPT: True,
                        CKA_SENSITIVE: False,
                        CKA_EXTRACTABLE: True,
                    },
                )

            key = _try_or_xfail(_setup, "CKM_GOST28147_ECB RFC 8891 key import not operational")

            def _do() -> tuple[bytes, bytes]:
                ct = encrypt_single(
                    rs.raw,
                    rs.sh,
                    key,
                    CKM_GOST28147_ECB,
                    _GOST28147_RFC8891_MAGMA_PLAINTEXT,
                )
                pt = decrypt_single(
                    rs.raw,
                    rs.sh,
                    key,
                    CKM_GOST28147_ECB,
                    _GOST28147_RFC8891_MAGMA_CIPHERTEXT,
                )
                return ct, pt

            ciphertext, plaintext = _try_or_xfail(
                _do,
                "CKM_GOST28147_ECB RFC 8891 KAT not operational",
            )
            assert_correct(
                actual=ciphertext,
                expected=_GOST28147_RFC8891_MAGMA_CIPHERTEXT,
                label="CKM_GOST28147_ECB:encrypt RFC 8891 Magma KAT",
                operation="C_Encrypt",
                mechanism="CKM_GOST28147_ECB",
                source="RFC8891",
            )
            assert_correct(
                actual=plaintext,
                expected=_GOST28147_RFC8891_MAGMA_PLAINTEXT,
                label="CKM_GOST28147_ECB:decrypt RFC 8891 Magma KAT",
                operation="C_Decrypt",
                mechanism="CKM_GOST28147_ECB",
                source="RFC8891",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_ecb_roundtrip(self, p11_raw_session: Any) -> None:
        """Encrypt and decrypt two blocks with CKM_GOST28147_ECB."""
        rs = p11_raw_session
        if not rs.has_mechanism("GOST28147_ECB"):
            pytest.skip("CKM_GOST28147_ECB not supported")
        if not rs.has_mechanism("GOST28147_KEY_GEN"):
            pytest.skip("CKM_GOST28147_KEY_GEN not supported")

        key = _gost_key(
            rs.raw,
            rs.sh,
            {
                CKA_ENCRYPT: True,
                CKA_DECRYPT: True,
                CKA_TOKEN: False,
            },
        )
        try:

            def _do() -> None:
                ct = encrypt_single(rs.raw, rs.sh, key, CKM_GOST28147_ECB, _TWO_BLOCKS)
                pt = decrypt_single(rs.raw, rs.sh, key, CKM_GOST28147_ECB, ct)
                assert_correct(
                    actual=pt,
                    expected=_TWO_BLOCKS,
                    label="CKM_GOST28147_ECB:decrypt roundtrip",
                    operation="C_Decrypt",
                    mechanism="CKM_GOST28147_ECB",
                )

            _try_or_xfail(_do, "CKM_GOST28147_ECB not operational")
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_ecb_different_keys_produce_different_ciphertext(
        self,
        p11_raw_session: Any,
    ) -> None:
        """Two distinct keys must produce different ECB ciphertext for the same plaintext."""
        rs = p11_raw_session
        if not rs.has_mechanism("GOST28147_ECB"):
            pytest.skip("CKM_GOST28147_ECB not supported")
        if not rs.has_mechanism("GOST28147_KEY_GEN"):
            pytest.skip("CKM_GOST28147_KEY_GEN not supported")

        tmpl = {CKA_ENCRYPT: True, CKA_DECRYPT: True, CKA_TOKEN: False}
        key1 = _gost_key(rs.raw, rs.sh, tmpl)
        key2 = _gost_key(rs.raw, rs.sh, tmpl)
        try:

            def _do() -> None:
                ct1 = encrypt_single(rs.raw, rs.sh, key1, CKM_GOST28147_ECB, _TWO_BLOCKS)
                ct2 = encrypt_single(rs.raw, rs.sh, key2, CKM_GOST28147_ECB, _TWO_BLOCKS)
                if ct1 == ct2:
                    classify(
                        "wrong_result",
                        kind="crypto",
                        label="CKM_GOST28147_ECB:encrypt key independence",
                        operation="C_Encrypt",
                        mechanism="CKM_GOST28147_ECB",
                        summary="different keys produced identical ECB ciphertext -- key not used",
                    )

            _try_or_xfail(_do, "CKM_GOST28147_ECB not operational")
        finally:
            destroy_quietly(rs.raw, rs.sh, key2)
            destroy_quietly(rs.raw, rs.sh, key1)

    def test_cbc_roundtrip(self, p11_raw_session: Any) -> None:
        """Encrypt and decrypt two blocks with CKM_GOST28147 (CBC-like mode) with an IV."""
        rs = p11_raw_session
        if not rs.has_mechanism("GOST28147"):
            pytest.skip("CKM_GOST28147 not supported")
        if not rs.has_mechanism("GOST28147_KEY_GEN"):
            pytest.skip("CKM_GOST28147_KEY_GEN not supported")

        key = _gost_key(
            rs.raw,
            rs.sh,
            {
                CKA_ENCRYPT: True,
                CKA_DECRYPT: True,
                CKA_TOKEN: False,
            },
        )
        try:
            iv, _ = input_random_bytes(rs.raw, rs.sh, 8, context=rs)

            def _do() -> None:
                ct = encrypt_single(
                    rs.raw,
                    rs.sh,
                    key,
                    CKM_GOST28147,
                    _TWO_BLOCKS,
                    mech_param=mech_bytes(CKM_GOST28147, iv),
                )
                pt = decrypt_single(
                    rs.raw,
                    rs.sh,
                    key,
                    CKM_GOST28147,
                    ct,
                    mech_param=mech_bytes(CKM_GOST28147, iv),
                )
                assert_correct(
                    actual=pt,
                    expected=_TWO_BLOCKS,
                    label="CKM_GOST28147:decrypt roundtrip",
                    operation="C_Decrypt",
                    mechanism="CKM_GOST28147",
                )

            _try_or_xfail(_do, "CKM_GOST28147 not operational")
        finally:
            destroy_quietly(rs.raw, rs.sh, key)


class TestGOST28147MAC:
    """CKM_GOST28147_MAC - GOST 28147-89 message authentication code."""

    def test_mac_rfc7836_tc26_z_vector(self, p11_raw_session: Any) -> None:
        """Sign and verify the RFC 7836 TC26 param-Z CEK_MAC vector."""
        rs = p11_raw_session
        if not rs.has_mechanism("GOST28147_MAC"):
            pytest.skip("CKM_GOST28147_MAC not supported")

        key = 0
        try:

            def _setup() -> int:
                return _import_gost28147_key(
                    rs.raw,
                    rs.sh,
                    _GOST28147_RFC7836_DERIVED_KEK,
                    {
                        CKA_SIGN: True,
                        CKA_VERIFY: True,
                        CKA_SENSITIVE: False,
                        CKA_EXTRACTABLE: True,
                    },
                )

            key = _try_or_xfail(_setup, "CKM_GOST28147_MAC RFC 7836 key import not operational")

            def _do() -> bytes:
                mech = mech_bytes(CKM_GOST28147_MAC, _GOST28147_RFC7836_SEED)
                mac = sign_single(
                    rs.raw,
                    rs.sh,
                    key,
                    CKM_GOST28147_MAC,
                    _GOST28147_RFC7836_CONTENT_KEY,
                    mech_param=mech,
                    output_size_hint=len(_GOST28147_RFC7836_CEK_MAC),
                )
                ok = verify_single(
                    rs.raw,
                    rs.sh,
                    key,
                    CKM_GOST28147_MAC,
                    _GOST28147_RFC7836_CONTENT_KEY,
                    _GOST28147_RFC7836_CEK_MAC,
                    mech_param=mech_bytes(CKM_GOST28147_MAC, _GOST28147_RFC7836_SEED),
                )
                require_verified(ok, mechanism=CKM_GOST28147_MAC, made_by="RFC 7836")
                return mac

            mac = _try_or_xfail(_do, "CKM_GOST28147_MAC RFC 7836 KAT not operational")
            assert_correct(
                actual=mac,
                expected=_GOST28147_RFC7836_CEK_MAC,
                label="CKM_GOST28147_MAC:sign RFC 7836 CEK_MAC KAT",
                operation="C_Sign",
                mechanism="CKM_GOST28147_MAC",
                source="RFC7836",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_mac_sign_verify(self, p11_raw_session: Any) -> None:
        """Sign and verify a MAC with CKM_GOST28147_MAC."""
        rs = p11_raw_session
        if not rs.has_mechanism("GOST28147_MAC"):
            pytest.skip("CKM_GOST28147_MAC not supported")
        if not rs.has_mechanism("GOST28147_KEY_GEN"):
            pytest.skip("CKM_GOST28147_KEY_GEN not supported")

        key = _gost_key(
            rs.raw,
            rs.sh,
            {
                CKA_SIGN: True,
                CKA_VERIFY: True,
                CKA_TOKEN: False,
            },
        )
        try:

            def _do() -> None:
                mac = sign_single(rs.raw, rs.sh, key, CKM_GOST28147_MAC, _TWO_BLOCKS)
                assert mac is not None
                assert len(mac) > 0
                assert_correct(
                    actual=verify_single(rs.raw, rs.sh, key, CKM_GOST28147_MAC, _TWO_BLOCKS, mac),
                    expected=True,
                    label="GOST 28147 MAC roundtrip",
                    operation="C_Verify",
                    mechanism="CKM_GOST28147_MAC",
                )

            _try_or_xfail(_do, "CKM_GOST28147_MAC not operational")
        finally:
            destroy_quietly(rs.raw, rs.sh, key)


class TestGOST28147KeyWrap:
    """CKM_GOST28147_KEY_WRAP - GOST 28147-89 key wrapping."""

    def test_key_wrap_rfc7836_tc26_z_vector(self, p11_raw_session: Any) -> None:
        """Wrap the RFC 7836 TC26 param-Z example key material."""
        rs = p11_raw_session
        if not rs.has_mechanism("GOST28147_KEY_WRAP"):
            pytest.skip("CKM_GOST28147_KEY_WRAP not supported")

        wrapping_key = 0
        target_key = 0
        try:

            def _setup() -> tuple[int, int]:
                return (
                    _import_gost28147_key(
                        rs.raw,
                        rs.sh,
                        _GOST28147_RFC7836_DERIVED_KEK,
                        {
                            CKA_WRAP: True,
                            CKA_SENSITIVE: False,
                            CKA_EXTRACTABLE: True,
                        },
                    ),
                    _import_gost28147_key(
                        rs.raw,
                        rs.sh,
                        _GOST28147_RFC7836_CONTENT_KEY,
                        {
                            CKA_SENSITIVE: False,
                            CKA_EXTRACTABLE: True,
                        },
                    ),
                )

            wrapping_key, target_key = _try_or_xfail(
                _setup,
                "CKM_GOST28147_KEY_WRAP RFC 7836 key import not operational",
            )

            def _do() -> bytes:
                return wrap_key(
                    rs.raw,
                    rs.sh,
                    wrapping_key,
                    target_key,
                    CKM_GOST28147_KEY_WRAP,
                    mech_param=mech_bytes(CKM_GOST28147_KEY_WRAP, _GOST28147_RFC7836_SEED),
                    output_size_hint=len(_GOST28147_RFC7836_WRAPPED_KEY),
                )

            wrapped = _try_or_xfail(_do, "CKM_GOST28147_KEY_WRAP RFC 7836 KAT not operational")
            assert_correct(
                actual=wrapped,
                expected=_GOST28147_RFC7836_WRAPPED_KEY,
                label="CKM_GOST28147_KEY_WRAP:wrap RFC 7836 KAT",
                operation="C_WrapKey",
                mechanism="CKM_GOST28147_KEY_WRAP",
                source="RFC7836",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, target_key)
            destroy_quietly(rs.raw, rs.sh, wrapping_key)


class TestGOSTR3410Signature:
    """CKM_GOSTR3410 and CKM_GOSTR3410_WITH_GOSTR3411 - GOST R 34.10-2001 signatures."""

    def test_keypair_gen(self, p11_raw_session: Any) -> None:
        """Generate a GOST R 34.10-2001 key pair."""
        rs = p11_raw_session
        if not rs.has_mechanism("GOSTR3410_KEY_PAIR_GEN"):
            pytest.skip("CKM_GOSTR3410_KEY_PAIR_GEN not supported")

        pub, priv = _gost_keypair(rs.raw, rs.sh)
        try:
            assert pub != 0
            assert priv != 0
        finally:
            destroy_quietly(rs.raw, rs.sh, priv)
            destroy_quietly(rs.raw, rs.sh, pub)

    def test_sign_verify_raw(self, p11_raw_session: Any) -> None:
        """Sign 32 bytes of data with CKM_GOSTR3410 (raw) and verify."""
        rs = p11_raw_session
        if not rs.has_mechanism("GOSTR3410_KEY_PAIR_GEN"):
            pytest.skip("CKM_GOSTR3410_KEY_PAIR_GEN not supported")
        if not rs.has_mechanism("GOSTR3410"):
            pytest.skip("CKM_GOSTR3410 not supported")

        pub, priv = _gost_keypair(rs.raw, rs.sh)
        try:

            def _do() -> None:
                # GOSTR3410 signs a pre-hashed 32-byte value
                sig = sign_single(rs.raw, rs.sh, priv, CKM_GOSTR3410, _HASH_SIZE_DATA)
                assert sig is not None
                assert len(sig) > 0
                assert_correct(
                    actual=verify_single(rs.raw, rs.sh, pub, CKM_GOSTR3410, _HASH_SIZE_DATA, sig),
                    expected=True,
                    label="raw GOST R 34.10 signature",
                    operation="C_Verify",
                    mechanism="CKM_GOSTR3410",
                )

            _try_or_xfail(_do, "CKM_GOSTR3410 sign/verify not operational")
        finally:
            destroy_quietly(rs.raw, rs.sh, priv)
            destroy_quietly(rs.raw, rs.sh, pub)

    def test_sign_verify_with_hash(self, p11_raw_session: Any) -> None:
        """Sign arbitrary data with CKM_GOSTR3410_WITH_GOSTR3411 and verify."""
        rs = p11_raw_session
        if not rs.has_mechanism("GOSTR3410_KEY_PAIR_GEN"):
            pytest.skip("CKM_GOSTR3410_KEY_PAIR_GEN not supported")
        if not rs.has_mechanism("GOSTR3410_WITH_GOSTR3411"):
            pytest.skip("CKM_GOSTR3410_WITH_GOSTR3411 not supported")

        pub, priv = _gost_keypair(rs.raw, rs.sh)
        try:
            data = b"GOST signature test data"

            def _do() -> None:
                sig = sign_single(
                    rs.raw,
                    rs.sh,
                    priv,
                    CKM_GOSTR3410_WITH_GOSTR3411,
                    data,
                )
                assert sig is not None
                assert len(sig) > 0
                assert_correct(
                    actual=verify_single(
                        rs.raw,
                        rs.sh,
                        pub,
                        CKM_GOSTR3410_WITH_GOSTR3411,
                        data,
                        sig,
                    ),
                    expected=True,
                    label="hashed GOST R 34.10 signature",
                    operation="C_Verify",
                    mechanism="CKM_GOSTR3410_WITH_GOSTR3411",
                )

            _try_or_xfail(_do, "CKM_GOSTR3410_WITH_GOSTR3411 sign/verify not operational")
        finally:
            destroy_quietly(rs.raw, rs.sh, priv)
            destroy_quietly(rs.raw, rs.sh, pub)


class TestGOSTR3411Digest:
    """CKM_GOSTR3411 and CKM_GOSTR3411_HMAC - GOST R 34.11-94 digest and HMAC."""

    def test_digest(self, p11_raw_session: Any) -> None:
        """Compare GOST R 34.11-94 digests with known answers (no key needed)."""
        rs = p11_raw_session
        if not rs.has_mechanism("GOSTR3411"):
            pytest.skip("CKM_GOSTR3411 not supported")

        for data, expected in GOSTR3411_DIGESTS.items():
            digest = _try_or_xfail(
                partial(digest_single, rs.raw, rs.sh, CKM_GOSTR3411, data),
                "CKM_GOSTR3411 digest not operational",
            )
            _compare(digest, expected, mechanism="CKM_GOSTR3411", operation="C_Digest")

    def test_digest_deterministic(self, p11_raw_session: Any) -> None:
        """Same input must always produce the same GOST R 34.11-94 digest."""
        rs = p11_raw_session
        if not rs.has_mechanism("GOSTR3411"):
            pytest.skip("CKM_GOSTR3411 not supported")

        data = b"deterministic GOST digest"

        def _do() -> None:
            d1 = digest_single(rs.raw, rs.sh, CKM_GOSTR3411, data)
            d2 = digest_single(rs.raw, rs.sh, CKM_GOSTR3411, data)
            if d1 != d2:
                classify(
                    "wrong_result",
                    kind="crypto",
                    label="CKM_GOSTR3411:digest determinism",
                    operation="C_Digest",
                    mechanism="CKM_GOSTR3411",
                    summary="two digests of the same input differ -- digest is not deterministic",
                )

        _try_or_xfail(_do, "CKM_GOSTR3411 digest not operational")

    def test_hmac_sign_verify(self, p11_raw_session: Any) -> None:
        """Sign and verify an HMAC with CKM_GOSTR3411_HMAC."""
        rs = p11_raw_session
        if not rs.has_mechanism("GOSTR3411_HMAC"):
            pytest.skip("CKM_GOSTR3411_HMAC not supported")

        # The other type that the standard allows is CKK_GOST28147.
        key = 0
        try:
            try:
                key = import_secret_key(
                    rs.raw,
                    rs.sh,
                    CKK_GENERIC_SECRET,
                    bytes(range(32)),
                    attrs={
                        CKA_SIGN: True,
                        CKA_VERIFY: True,
                        CKA_TOKEN: False,
                        CKA_SENSITIVE: False,
                    },
                )
            except AssertionError as exc:
                xfail_if_known_ckr(
                    exc,
                    _GOST_RUNTIME_REJECT_RVS,
                    "CKM_GOSTR3411_HMAC key setup is not operational",
                )

            def _do() -> None:
                mac = sign_single(rs.raw, rs.sh, key, CKM_GOSTR3411_HMAC, _HMAC_DATA)
                _compare(
                    mac, GOSTR3411_HMAC_VALUE, mechanism="CKM_GOSTR3411_HMAC", operation="C_Sign"
                )
                assert_correct(
                    actual=verify_single(rs.raw, rs.sh, key, CKM_GOSTR3411_HMAC, _HMAC_DATA, mac),
                    expected=True,
                    label="GOST R 34.11 HMAC roundtrip",
                    operation="C_Verify",
                    mechanism="CKM_GOSTR3411_HMAC",
                )

            _try_or_xfail(_do, "CKM_GOSTR3411_HMAC not operational")
        finally:
            destroy_quietly(rs.raw, rs.sh, key)
