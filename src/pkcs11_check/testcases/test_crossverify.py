"""Cross-verification: perform ops via PKCS#11, verify with cryptography library."""

from __future__ import annotations

import hashlib
from typing import Any

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from pkcs11_check.raw.ec import encode_named_curve_parameters
from pkcs11_check.raw.recipes import (
    decrypt_single,
    destroy_quietly,
    digest_single,
    encrypt_single,
    gen_ec_keypair,
    import_secret_key,
    sign_single,
)
from pkcs11_check.raw.types_std import (
    CKA_ALLOWED_MECHANISMS,
    CKA_DECRYPT,
    CKA_ENCRYPT,
    CKA_EXTRACTABLE,
    CKA_SENSITIVE,
    CKA_SIGN,
    CKA_TOKEN,
    CKA_VERIFY,
    CKK_AES,
    CKK_GENERIC_SECRET,
    CKK_SHA256_HMAC,
    CKK_SHA_1_HMAC,
    CKM_AES_ECB,
    CKM_ECDSA,
    CKM_SHA1_RSA_PKCS,
    CKM_SHA224,
    CKM_SHA224_RSA_PKCS,
    CKM_SHA256,
    CKM_SHA256_HMAC,
    CKM_SHA256_RSA_PKCS,
    CKM_SHA384,
    CKM_SHA384_RSA_PKCS,
    CKM_SHA512,
    CKM_SHA512_RSA_PKCS,
    CKM_SHA_1,
    CKM_SHA_1_HMAC,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_KEY_SIZE_RANGE,
    CKR_MECHANISM_INVALID,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases._ec_export import read_ec_public_key_or_xfail
from pkcs11_check.testcases._generated_key import readable_instead, secret_key_with_known_value
from pkcs11_check.testcases._interop_runtime import xfail_if_interop_operation_reject
from pkcs11_check.testcases._key_pairs import KeyUse
from pkcs11_check.testcases._rsa_export import read_rsa_public_key_or_xfail
from pkcs11_check.testcases.conftest import (
    gen_rsa_keypair_or_xfail,
    import_secret_key_negotiated,
    is_known_error,
    xfail_if_known_ckr,
)

pytestmark = pytest.mark.crossverify


def _require_mechanisms(rs: Any, *names: str) -> None:
    for name in names:
        if not rs.has_mechanism(name):
            pytest.skip(f"{name} not supported")


def _import_aes_key_raw(rs: Any, key_bytes: bytes, *allowed_mechanisms: int) -> int:
    """Import raw AES key bytes via raw API."""
    attrs: dict[Any, Any] = {
        CKA_ENCRYPT: True,
        CKA_DECRYPT: True,
        CKA_TOKEN: False,
        CKA_SENSITIVE: False,
        CKA_EXTRACTABLE: True,
    }
    if allowed_mechanisms:
        attrs[CKA_ALLOWED_MECHANISMS] = [int(mech) for mech in allowed_mechanisms]
    return import_secret_key_negotiated(
        rs,
        CKK_AES,
        key_bytes,
        attrs=attrs,
    )


class TestAESCrossVerify:
    """Verify AES encrypt via PKCS#11 matches cryptography library.

    Uses AES-ECB for exact comparison (no padding ambiguity).
    """

    def test_aes_256_ecb_encrypt(self, p11_raw_session: Any) -> None:
        """AES-256-ECB: PKCS#11 encrypt must match cryptography."""
        rs = p11_raw_session
        _require_mechanisms(rs, "AES_ECB")
        key_bytes = bytes(range(32))
        p11_key, key_bytes = secret_key_with_known_value(
            rs,
            lambda: _import_aes_key_raw(rs, key_bytes, CKM_AES_ECB),
            key_type=CKK_AES,
            value=key_bytes,
            attrs={
                CKA_ENCRYPT: True,
                CKA_DECRYPT: True,
                CKA_TOKEN: False,
                CKA_ALLOWED_MECHANISMS: [CKM_AES_ECB],
            },
        )
        plaintext = b"cross-verify AES"  # exactly 16 bytes

        try:
            try:
                p11_ct = encrypt_single(rs.raw, rs.sh, p11_key, CKM_AES_ECB, plaintext)
            except AssertionError as exc:
                xfail_if_interop_operation_reject(exc, "AES_ECB encrypt")

            # Intentional CKM_AES_ECB reference vector for PKCS#11 interoperability.
            cipher = Cipher(algorithms.AES(key_bytes), modes.ECB())  # nosec B305
            enc = cipher.encryptor()
            crypto_ct = enc.update(plaintext) + enc.finalize()

            assert p11_ct == crypto_ct
        finally:
            destroy_quietly(rs.raw, rs.sh, p11_key)

    def test_aes_128_ecb_encrypt(self, p11_raw_session: Any) -> None:
        """AES-128-ECB cross-verification."""
        rs = p11_raw_session
        _require_mechanisms(rs, "AES_ECB")
        key_bytes = bytes(16)
        p11_key, key_bytes = secret_key_with_known_value(
            rs,
            lambda: _import_aes_key_raw(rs, key_bytes, CKM_AES_ECB),
            key_type=CKK_AES,
            value=key_bytes,
            attrs={
                CKA_ENCRYPT: True,
                CKA_DECRYPT: True,
                CKA_TOKEN: False,
                CKA_ALLOWED_MECHANISMS: [CKM_AES_ECB],
            },
        )
        plaintext = b"128-bit AES key!"

        try:
            try:
                p11_ct = encrypt_single(rs.raw, rs.sh, p11_key, CKM_AES_ECB, plaintext)
            except AssertionError as exc:
                xfail_if_interop_operation_reject(exc, "AES_ECB encrypt")

            # Intentional CKM_AES_ECB reference vector for PKCS#11 interoperability.
            cipher = Cipher(algorithms.AES(key_bytes), modes.ECB())  # nosec B305
            enc = cipher.encryptor()
            crypto_ct = enc.update(plaintext) + enc.finalize()

            assert p11_ct == crypto_ct
        finally:
            destroy_quietly(rs.raw, rs.sh, p11_key)

    def test_aes_ecb_decrypt(self, p11_raw_session: Any) -> None:
        """Encrypt with cryptography, decrypt with PKCS#11."""
        rs = p11_raw_session
        _require_mechanisms(rs, "AES_ECB")
        key_bytes = bytes(range(32))
        p11_key, key_bytes = secret_key_with_known_value(
            rs,
            lambda: _import_aes_key_raw(rs, key_bytes, CKM_AES_ECB),
            key_type=CKK_AES,
            value=key_bytes,
            attrs={
                CKA_ENCRYPT: True,
                CKA_DECRYPT: True,
                CKA_TOKEN: False,
                CKA_ALLOWED_MECHANISMS: [CKM_AES_ECB],
            },
        )
        plaintext = b"decrypt-xverify!"

        # Intentional CKM_AES_ECB reference vector for PKCS#11 interoperability.
        cipher = Cipher(algorithms.AES(key_bytes), modes.ECB())  # nosec B305
        enc = cipher.encryptor()
        ciphertext = enc.update(plaintext) + enc.finalize()

        try:
            try:
                p11_pt = decrypt_single(rs.raw, rs.sh, p11_key, CKM_AES_ECB, ciphertext)
            except AssertionError as exc:
                xfail_if_interop_operation_reject(exc, "AES_ECB decrypt")
            assert p11_pt == plaintext
        finally:
            destroy_quietly(rs.raw, rs.sh, p11_key)

    def test_aes_ecb_multiblock(self, p11_raw_session: Any) -> None:
        """AES-ECB with multiple blocks cross-verification."""
        rs = p11_raw_session
        _require_mechanisms(rs, "AES_ECB")
        key_bytes = bytes(range(32))
        p11_key, key_bytes = secret_key_with_known_value(
            rs,
            lambda: _import_aes_key_raw(rs, key_bytes, CKM_AES_ECB),
            key_type=CKK_AES,
            value=key_bytes,
            attrs={
                CKA_ENCRYPT: True,
                CKA_DECRYPT: True,
                CKA_TOKEN: False,
                CKA_ALLOWED_MECHANISMS: [CKM_AES_ECB],
            },
        )
        plaintext = b"A" * 64  # 4 blocks

        try:
            try:
                p11_ct = encrypt_single(rs.raw, rs.sh, p11_key, CKM_AES_ECB, plaintext)
            except AssertionError as exc:
                xfail_if_interop_operation_reject(exc, "AES_ECB encrypt")

            # Intentional CKM_AES_ECB reference vector for PKCS#11 interoperability.
            cipher = Cipher(algorithms.AES(key_bytes), modes.ECB())  # nosec B305
            enc = cipher.encryptor()
            crypto_ct = enc.update(plaintext) + enc.finalize()

            assert p11_ct == crypto_ct
        finally:
            destroy_quietly(rs.raw, rs.sh, p11_key)


class TestRSACrossVerify:
    """Verify RSA signatures via PKCS#11 are valid per cryptography.

    Exports modulus + exponent (v2.40 compatible) instead of PUBLIC_KEY_INFO.
    """

    def _export_rsa_pubkey(self, rs: Any, pub_h: int) -> rsa.RSAPublicKey:
        """Export RSA public key from PKCS#11 and load into cryptography."""
        return read_rsa_public_key_or_xfail(rs, pub_h)

    def test_rsa_pkcs_sign(self, p11_raw_session: Any) -> None:
        """RSA PKCS#1 v1.5: sign with PKCS#11, verify with cryptography."""
        rs = p11_raw_session
        _require_mechanisms(rs, "RSA_PKCS_KEY_PAIR_GEN", "SHA256_RSA_PKCS")
        pub, priv = gen_rsa_keypair_or_xfail(rs, 2048, KeyUse.SIGN)
        try:
            data = b"RSA PKCS cross-verify test data"
            signature = sign_single(rs.raw, rs.sh, priv, CKM_SHA256_RSA_PKCS, data)

            pub_crypto = self._export_rsa_pubkey(rs, pub)
            pub_crypto.verify(signature, data, padding.PKCS1v15(), hashes.SHA256())
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    def test_rsa_4096_sign(self, p11_raw_session: Any) -> None:
        """RSA-4096 PKCS#1 v1.5 cross-verification."""
        rs = p11_raw_session
        _require_mechanisms(rs, "RSA_PKCS_KEY_PAIR_GEN", "SHA256_RSA_PKCS")
        pub, priv = gen_rsa_keypair_or_xfail(rs, 4096, KeyUse.SIGN)
        try:
            data = b"RSA-4096 cross-verify"
            signature = sign_single(rs.raw, rs.sh, priv, CKM_SHA256_RSA_PKCS, data)
            assert len(signature) == 512

            pub_crypto = self._export_rsa_pubkey(rs, pub)
            pub_crypto.verify(signature, data, padding.PKCS1v15(), hashes.SHA256())
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    def test_rsa_sha512_sign(self, p11_raw_session: Any) -> None:
        """RSA with SHA-512 cross-verification."""
        rs = p11_raw_session
        _require_mechanisms(rs, "RSA_PKCS_KEY_PAIR_GEN", "SHA512_RSA_PKCS")
        pub, priv = gen_rsa_keypair_or_xfail(rs, 2048, KeyUse.SIGN)
        try:
            data = b"RSA SHA-512 cross-verify"
            signature = sign_single(rs.raw, rs.sh, priv, CKM_SHA512_RSA_PKCS, data)

            pub_crypto = self._export_rsa_pubkey(rs, pub)
            pub_crypto.verify(signature, data, padding.PKCS1v15(), hashes.SHA512())
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)


class TestECDSACrossVerify:
    """Verify ECDSA signatures via PKCS#11 are valid per cryptography.

    Exports EC point (v2.40 compatible) and constructs public key.
    """

    def _export_ec_pubkey(
        self,
        rs: Any,
        pub_h: int,
        curve: ec.EllipticCurve,
    ) -> ec.EllipticCurvePublicKey:
        """Export EC public key from PKCS#11 point encoding."""
        return read_ec_public_key_or_xfail(rs, pub_h, curve, label="ECDSA public key")

    def test_ecdsa_p256(self, p11_raw_session: Any) -> None:
        """ECDSA P-256: sign with PKCS#11, verify with cryptography."""
        rs = p11_raw_session
        _require_mechanisms(rs, "EC_KEY_PAIR_GEN", "ECDSA")

        curve_oid = encode_named_curve_parameters("secp256r1")
        pub, priv = gen_ec_keypair(rs.raw, rs.sh, curve_oid)
        try:
            data = b"ECDSA P-256 cross-verify"
            digest = hashlib.sha256(data).digest()
            signature = sign_single(rs.raw, rs.sh, priv, CKM_ECDSA, digest)

            pub_crypto = self._export_ec_pubkey(rs, pub, ec.SECP256R1())

            r = int.from_bytes(signature[:32], "big")
            s = int.from_bytes(signature[32:], "big")
            der_sig = encode_dss_signature(r, s)

            pub_crypto.verify(der_sig, data, ec.ECDSA(hashes.SHA256()))
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    def test_ecdsa_p384(self, p11_raw_session: Any) -> None:
        """ECDSA P-384: sign with PKCS#11, verify with cryptography."""
        rs = p11_raw_session
        _require_mechanisms(rs, "EC_KEY_PAIR_GEN", "ECDSA")

        curve_oid = encode_named_curve_parameters("secp384r1")
        pub, priv = gen_ec_keypair(rs.raw, rs.sh, curve_oid)
        try:
            data = b"ECDSA P-384 cross-verify"
            digest = hashlib.sha384(data).digest()
            signature = sign_single(rs.raw, rs.sh, priv, CKM_ECDSA, digest)

            pub_crypto = self._export_ec_pubkey(rs, pub, ec.SECP384R1())

            half = len(signature) // 2
            r = int.from_bytes(signature[:half], "big")
            s = int.from_bytes(signature[half:], "big")
            der_sig = encode_dss_signature(r, s)

            pub_crypto.verify(der_sig, data, ec.ECDSA(hashes.SHA384()))
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)


# Clean codes a module may return from C_Digest when it advertises the SHA
# mechanism but standalone digest is not operational (some modules return
# CKR_FUNCTION_FAILED; modules exposing SHA* only for composite sign).
# CKR_ARGUMENTS_BAD is deliberately EXCLUDED: an ARGUMENTS_BAD reject of an
# empty-message digest is a real finding (empty digest is well-defined) and
# must stay a hard fail, as must any wrong digest output.
_DIGEST_OP_REJECT_RVS = (
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
)


def _assert_digest_matches(rs: Any, mech: int, data: bytes, expected: bytes) -> None:
    """Produce a PKCS#11 digest and compare to the reference.

    The produce leg is xfailed on a clean advertised-but-not-operational reject
    (_DIGEST_OP_REJECT_RVS); a wrong digest value stays a hard fail.
    """
    try:
        actual = digest_single(rs.raw, rs.sh, mech, data)
    except AssertionError as exc:
        xfail_if_known_ckr(exc, _DIGEST_OP_REJECT_RVS, f"digest {mech:#x}")
        raise
    assert actual == expected


class TestDigestCrossVerify:
    """Verify PKCS#11 digests match Python hashlib."""

    def test_sha256(self, p11_raw_session: Any) -> None:
        rs = p11_raw_session
        _require_mechanisms(rs, "SHA256")
        data = b"digest cross-verification data"
        _assert_digest_matches(rs, CKM_SHA256, data, hashlib.sha256(data).digest())

    def test_sha512(self, p11_raw_session: Any) -> None:
        rs = p11_raw_session
        _require_mechanisms(rs, "SHA512")
        data = b"sha512 cross-verify"
        _assert_digest_matches(rs, CKM_SHA512, data, hashlib.sha512(data).digest())

    def test_sha384(self, p11_raw_session: Any) -> None:
        rs = p11_raw_session
        _require_mechanisms(rs, "SHA384")
        data = b"sha384 cross-verify"
        _assert_digest_matches(rs, CKM_SHA384, data, hashlib.sha384(data).digest())

    def test_sha1(self, p11_raw_session: Any) -> None:
        rs = p11_raw_session
        _require_mechanisms(rs, "SHA_1")
        data = b"sha1 cross-verify"
        _assert_digest_matches(
            rs, CKM_SHA_1, data, hashlib.sha1(data, usedforsecurity=False).digest()
        )

    def test_sha256_empty(self, p11_raw_session: Any) -> None:
        rs = p11_raw_session
        _require_mechanisms(rs, "SHA256")
        _assert_digest_matches(rs, CKM_SHA256, b"", hashlib.sha256(b"").digest())

    def test_sha256_large(self, p11_raw_session: Any) -> None:
        rs = p11_raw_session
        _require_mechanisms(rs, "SHA256")
        data = b"X" * 100_000
        _assert_digest_matches(rs, CKM_SHA256, data, hashlib.sha256(data).digest())

    def test_sha224(self, p11_raw_session: Any) -> None:
        rs = p11_raw_session
        _require_mechanisms(rs, "SHA224")
        data = b"sha224 cross-verify"
        _assert_digest_matches(rs, CKM_SHA224, data, hashlib.sha224(data).digest())


class TestHMACCrossVerify:
    """Verify PKCS#11 HMAC matches Python hmac module."""

    def test_hmac_sha256(self, p11_raw_session: Any) -> None:
        """HMAC-SHA256: PKCS#11 vs Python hmac."""
        import hmac as hmac_mod

        rs = p11_raw_session
        _require_mechanisms(rs, "SHA256_HMAC")
        key_bytes = bytes(range(32))
        data = b"HMAC cross-verification data"

        # Try SHA256_HMAC key type first, fall back to GENERIC_SECRET
        p11_key = 0
        refusal: AssertionError | None = None
        for key_type in (CKK_SHA256_HMAC, CKK_GENERIC_SECRET):
            try:
                p11_key = import_secret_key(
                    rs.raw,
                    rs.sh,
                    key_type,
                    key_bytes,
                    attrs={
                        CKA_SIGN: True,
                        CKA_VERIFY: True,
                        CKA_TOKEN: False,
                        CKA_SENSITIVE: False,
                        CKA_ALLOWED_MECHANISMS: [CKM_SHA256_HMAC],
                    },
                )
                break
            except AssertionError as exc:
                if is_known_error(
                    exc,
                    {
                        CKR_MECHANISM_INVALID,
                        CKR_KEY_SIZE_RANGE,
                        CKR_TEMPLATE_INCONSISTENT,
                    },
                ):
                    refusal = exc
                    continue
                raise
        if p11_key == 0 and refusal is not None:
            for key_type in (CKK_SHA256_HMAC, CKK_GENERIC_SECRET):
                made = readable_instead(
                    rs,
                    refusal,
                    key_type=key_type,
                    size=len(key_bytes),
                    attrs={
                        CKA_SIGN: True,
                        CKA_VERIFY: True,
                        CKA_TOKEN: False,
                        CKA_ALLOWED_MECHANISMS: [CKM_SHA256_HMAC],
                    },
                )
                if made is not None:
                    p11_key, key_bytes = made
                    break
        if p11_key == 0:
            pytest.skip("Cannot create HMAC key")

        try:
            try:
                p11_mac = sign_single(rs.raw, rs.sh, p11_key, CKM_SHA256_HMAC, data)
            except AssertionError as exc:
                xfail_if_interop_operation_reject(exc, "SHA256_HMAC sign")
            py_mac = hmac_mod.new(key_bytes, data, "sha256").digest()
            assert p11_mac == py_mac
        finally:
            destroy_quietly(rs.raw, rs.sh, p11_key)

    def test_hmac_sha1(self, p11_raw_session: Any) -> None:
        """HMAC-SHA1: PKCS#11 vs Python hmac."""
        import hmac as hmac_mod

        rs = p11_raw_session
        _require_mechanisms(rs, "SHA_1_HMAC")
        key_bytes = bytes(range(20))

        try:
            p11_key, key_bytes = secret_key_with_known_value(
                rs,
                lambda: import_secret_key(
                    rs.raw,
                    rs.sh,
                    CKK_SHA_1_HMAC,
                    key_bytes,
                    attrs={
                        CKA_SIGN: True,
                        CKA_TOKEN: False,
                        CKA_SENSITIVE: False,
                        CKA_ALLOWED_MECHANISMS: [CKM_SHA_1_HMAC],
                    },
                ),
                key_type=CKK_SHA_1_HMAC,
                value=key_bytes,
                attrs={
                    CKA_SIGN: True,
                    CKA_TOKEN: False,
                    CKA_ALLOWED_MECHANISMS: [CKM_SHA_1_HMAC],
                },
            )
        except AttributeError:
            pytest.skip("SHA-1 HMAC key type not supported")
            return
        except AssertionError as exc:
            if is_known_error(
                exc,
                {
                    CKR_MECHANISM_INVALID,
                    CKR_KEY_SIZE_RANGE,
                    CKR_TEMPLATE_INCONSISTENT,
                },
            ):
                pytest.skip("SHA-1 HMAC key type not supported")
            xfail_if_known_ckr(
                exc,
                {CKR_GENERAL_ERROR},
                "SHA_1_HMAC key import is not operational",
            )
            raise

        try:
            data = b"HMAC-SHA1 cross-verify"
            try:
                p11_mac = sign_single(rs.raw, rs.sh, p11_key, CKM_SHA_1_HMAC, data)
            except AssertionError as exc:
                xfail_if_interop_operation_reject(exc, "SHA_1_HMAC sign")
            py_mac = hmac_mod.new(key_bytes, data, "sha1").digest()
            assert p11_mac == py_mac
        finally:
            destroy_quietly(rs.raw, rs.sh, p11_key)


class TestRSAKeySizeCrossVerify:
    """Cross-verify RSA across different key sizes and hash algorithms."""

    def _export_rsa_pubkey(self, rs: Any, pub_h: int) -> Any:
        return read_rsa_public_key_or_xfail(rs, pub_h)

    def test_rsa_3072_sha384(self, p11_raw_session: Any) -> None:
        """RSA-3072 with SHA-384."""
        rs = p11_raw_session
        _require_mechanisms(rs, "RSA_PKCS_KEY_PAIR_GEN", "SHA384_RSA_PKCS")
        pub, priv = gen_rsa_keypair_or_xfail(rs, 3072, KeyUse.SIGN)
        try:
            data = b"RSA-3072 SHA-384 cross-verify"
            signature = sign_single(rs.raw, rs.sh, priv, CKM_SHA384_RSA_PKCS, data)
            pub_crypto = self._export_rsa_pubkey(rs, pub)
            pub_crypto.verify(signature, data, padding.PKCS1v15(), hashes.SHA384())
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    def test_rsa_2048_sha1(self, p11_raw_session: Any) -> None:
        """RSA-2048 with SHA-1 (legacy, still common)."""
        from pkcs11_check.compliance import ComplianceLevel, note

        rs = p11_raw_session
        _require_mechanisms(rs, "RSA_PKCS_KEY_PAIR_GEN", "SHA1_RSA_PKCS")
        note(
            "RSA with SHA-1 signatures",
            ComplianceLevel.DEPRECATED,
            reference="NIST SP 800-131A Rev. 2",
        )
        pub, priv = gen_rsa_keypair_or_xfail(rs, 2048, KeyUse.SIGN)
        try:
            data = b"RSA SHA-1 cross-verify"
            signature = sign_single(rs.raw, rs.sh, priv, CKM_SHA1_RSA_PKCS, data)
            pub_crypto = self._export_rsa_pubkey(rs, pub)
            # Intentional CKM_SHA1_RSA_PKCS compatibility coverage for legacy modules.
            pub_crypto.verify(signature, data, padding.PKCS1v15(), hashes.SHA1())  # nosec B303
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    def test_rsa_2048_sha224(self, p11_raw_session: Any) -> None:
        """RSA-2048 with SHA-224."""
        rs = p11_raw_session
        _require_mechanisms(rs, "RSA_PKCS_KEY_PAIR_GEN", "SHA224_RSA_PKCS")
        pub, priv = gen_rsa_keypair_or_xfail(rs, 2048, KeyUse.SIGN)
        try:
            data = b"RSA SHA-224 cross-verify"
            signature = sign_single(rs.raw, rs.sh, priv, CKM_SHA224_RSA_PKCS, data)
            pub_crypto = self._export_rsa_pubkey(rs, pub)
            pub_crypto.verify(signature, data, padding.PKCS1v15(), hashes.SHA224())
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)
