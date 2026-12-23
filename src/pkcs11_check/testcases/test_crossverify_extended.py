"""Extended cross-verification tests.

Cross-verifies PKCS#11 operations against the Python cryptography library
for operations not covered in test_crossverify.py: AES-CBC, AES-GCM,
RSA-OAEP encrypt/decrypt, and RSA-PSS sign/verify.
"""

from __future__ import annotations

from typing import Any

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding as rsa_padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from pkcs11_check.classification import fail_as, xfail_as
from pkcs11_check.raw.pack import mech_bytes, mech_gcm, mech_oaep, mech_pss
from pkcs11_check.raw.recipes import (
    RSAUsage,
    decrypt_single,
    destroy_quietly,
    encrypt_single,
    read_attributes,
    sign_single,
)
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name
from pkcs11_check.raw.types_std import (
    CKA_ALLOWED_MECHANISMS,
    CKA_DECRYPT,
    CKA_ENCRYPT,
    CKA_EXTRACTABLE,
    CKA_SENSITIVE,
    CKA_TOKEN,
    CKG_MGF1_SHA1,
    CKG_MGF1_SHA256,
    CKK_AES,
    CKM_AES_CBC,
    CKM_AES_GCM,
    CKM_RSA_PKCS_OAEP,
    CKM_SHA256,
    CKM_SHA256_RSA_PKCS_PSS,
    CKM_SHA_1,
    CKR_ATTRIBUTE_READ_ONLY,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE, attr_or_record
from pkcs11_check.testcases._copy_mutability import classify_rv_validity_or_none
from pkcs11_check.testcases._generated_key import secret_key_with_known_value
from pkcs11_check.testcases._interop_runtime import xfail_if_interop_operation_reject
from pkcs11_check.testcases._key_pairs import KeyUse, gen_rsa_keypair
from pkcs11_check.testcases._rsa_export import (
    read_rsa_private_key_or_xfail,
    read_rsa_public_key_or_xfail,
)
from pkcs11_check.testcases.conftest import (
    CIPHER_OP_RUNTIME_REJECT_RVS,
    assert_correct,
    import_secret_key_negotiated,
    xfail_if_known_ckr,
)

pytestmark = pytest.mark.crossverify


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


class TestAESCBCCrossVerify:
    """Cross-verify AES-CBC against cryptography library."""

    def test_aes_cbc_encrypt_crossverify(self, p11_raw_session: Any) -> None:
        """AES-CBC encryption matches cryptography library output."""
        rs = p11_raw_session
        key_bytes = bytes(range(32))
        p11_key, key_bytes = secret_key_with_known_value(
            rs,
            lambda: _import_aes_key_raw(rs, key_bytes, CKM_AES_CBC),
            key_type=CKK_AES,
            value=key_bytes,
            attrs={
                CKA_ENCRYPT: True,
                CKA_DECRYPT: True,
                CKA_TOKEN: False,
                CKA_ALLOWED_MECHANISMS: [CKM_AES_CBC],
            },
        )
        iv = bytes(range(16))
        data = b"\xaa" * 64  # 4 blocks

        # PKCS#11
        try:
            try:
                ct_p11 = encrypt_single(
                    rs.raw,
                    rs.sh,
                    p11_key,
                    CKM_AES_CBC,
                    data,
                    mech_param=mech_bytes(CKM_AES_CBC, iv),
                )
            except AssertionError as exc:
                xfail_if_interop_operation_reject(exc, "AES_CBC encrypt")

            # cryptography
            cipher = Cipher(algorithms.AES(key_bytes), modes.CBC(iv))
            enc = cipher.encryptor()
            ct_crypto = enc.update(data) + enc.finalize()

            assert_correct(
                actual=ct_p11,
                expected=ct_crypto,
                label="AES_CBC:encrypt cross-verify vs cryptography",
                operation="C_Encrypt",
                mechanism="CKM_AES_CBC",
                source="cryptography",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, p11_key)

    def test_aes_cbc_decrypt_crossverify(self, p11_raw_session: Any) -> None:
        """AES-CBC decryption of cryptography-generated ciphertext works."""
        rs = p11_raw_session
        key_bytes = bytes(range(32))
        p11_key, key_bytes = secret_key_with_known_value(
            rs,
            lambda: _import_aes_key_raw(rs, key_bytes, CKM_AES_CBC),
            key_type=CKK_AES,
            value=key_bytes,
            attrs={
                CKA_ENCRYPT: True,
                CKA_DECRYPT: True,
                CKA_TOKEN: False,
                CKA_ALLOWED_MECHANISMS: [CKM_AES_CBC],
            },
        )
        iv = b"\x00" * 16
        data = b"\xbb" * 48

        # Encrypt with cryptography
        cipher = Cipher(algorithms.AES(key_bytes), modes.CBC(iv))
        enc = cipher.encryptor()
        ct = enc.update(data) + enc.finalize()

        # Decrypt with PKCS#11
        try:
            try:
                pt = decrypt_single(
                    rs.raw,
                    rs.sh,
                    p11_key,
                    CKM_AES_CBC,
                    ct,
                    mech_param=mech_bytes(CKM_AES_CBC, iv),
                )
            except AssertionError as exc:
                xfail_if_interop_operation_reject(exc, "AES_CBC decrypt")
            assert_correct(
                actual=pt,
                expected=data,
                label="AES_CBC:decrypt cross-verify vs cryptography",
                operation="C_Decrypt",
                mechanism="CKM_AES_CBC",
                source="cryptography",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, p11_key)


class TestAESGCMCrossVerify:
    """Cross-verify AES-GCM against cryptography library."""

    def test_aes_gcm_decrypt_crossverify(self, p11_raw_session: Any) -> None:
        """Decrypt ciphertext generated by cryptography library."""
        rs = p11_raw_session
        if not rs.has_mechanism("AES_GCM"):
            pytest.skip("CKM_AES_GCM not supported")

        key_bytes = bytes(range(32))
        p11_key, key_bytes = secret_key_with_known_value(
            rs,
            lambda: _import_aes_key_raw(rs, key_bytes, CKM_AES_GCM),
            key_type=CKK_AES,
            value=key_bytes,
            attrs={
                CKA_ENCRYPT: True,
                CKA_DECRYPT: True,
                CKA_TOKEN: False,
                CKA_ALLOWED_MECHANISMS: [CKM_AES_GCM],
            },
        )
        plaintext = b"AES-GCM cross-verify test data!!"
        iv = bytes(range(12))  # 96-bit nonce

        # Encrypt with cryptography
        aesgcm = AESGCM(key_bytes)
        ct_tag = aesgcm.encrypt(iv, plaintext, None)
        # ct_tag = ciphertext || tag (16 bytes)

        # Decrypt with PKCS#11
        try:
            gcm = mech_gcm(CKM_AES_GCM, iv, tag_bits=128)
            try:
                pt = decrypt_single(
                    rs.raw,
                    rs.sh,
                    p11_key,
                    CKM_AES_GCM,
                    ct_tag,
                    mech_param=gcm,
                )
            except AssertionError as exc:
                # A clean reject of the decrypt op (e.g. unsupported GCM param
                # format) is advertised-but-not-operational -> xfail. A non-CKR
                # error propagates (xfail_if_known_ckr re-raises).
                xfail_if_known_ckr(
                    exc,
                    CIPHER_OP_RUNTIME_REJECT_RVS,
                    "AES-GCM cross-verify decrypt advertised but not operational",
                )
                raise
            # Phase 6 P2: the decrypt succeeded -- a plaintext that does not match
            # the reference (cryptography AESGCM) is a crypto-correctness break
            # and must fail, never be swallowed by a skip.
            assert_correct(
                actual=pt,
                expected=plaintext,
                label="AES_GCM:decrypt cross-verify vs cryptography",
                operation="C_Decrypt",
                mechanism="CKM_AES_GCM",
                source="cryptography",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, p11_key)


class TestRSAPSSCrossVerify:
    """Cross-verify RSA-PSS against cryptography library."""

    def test_rsa_pss_sign_p11_verify_crypto(self, p11_raw_session: Any) -> None:
        """Sign with PKCS#11 RSA-PSS, verify with cryptography."""
        rs = p11_raw_session
        if not rs.has_mechanism("SHA256_RSA_PKCS_PSS"):
            pytest.skip("RSA-PSS not supported")

        pub, priv = gen_rsa_keypair(rs.raw, rs.sh, 2048, KeyUse.SIGN)
        try:
            data = b"RSA-PSS cross-verify test"
            pss = mech_pss(
                CKM_SHA256_RSA_PKCS_PSS,
                hash_mech=CKM_SHA256,
                mgf=CKG_MGF1_SHA256,
                salt_len=32,
            )
            sig = sign_single(
                rs.raw,
                rs.sh,
                priv,
                CKM_SHA256_RSA_PKCS_PSS,
                data,
                mech_param=pss,
            )

            # Export public key components
            # Reconstruct public key in cryptography
            crypto_pub = read_rsa_public_key_or_xfail(rs, pub)

            # Verify with cryptography (PSS with SHA-256)
            try:
                crypto_pub.verify(
                    sig,
                    data,
                    rsa_padding.PSS(
                        mgf=rsa_padding.MGF1(hashes.SHA256()),
                        salt_length=rsa_padding.PSS.AUTO,
                    ),
                    hashes.SHA256(),
                )
            except Exception as exc:
                fail_as(
                    "wrong_result",
                    kind="crypto",
                    label="RSA-PSS:cross-verify",
                    operation="C_Sign",
                    mechanism="CKM_SHA256_RSA_PKCS_PSS",
                    summary=f"cryptography failed to verify PKCS#11 RSA-PSS signature: {exc}",
                )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)


def _flag_detail(value: Any) -> bool | str:
    """Render a protection-flag readback for structured detail (R2C3).

    Only Boolean values, presence, and shape are recorded: raw bytes
    and the missing sentinel never enter the detail mapping, so it
    always serializes.
    """
    if value is MISSING_ATTRIBUTE:
        return "missing"
    if isinstance(value, bool):
        return value
    if isinstance(value, bytes):
        return f"bytes:{len(value)}"
    return type(value).__name__


def _gen_readable_rsa_or_xfail(rs: Any, bits: int, *, label: str) -> tuple[int, int]:
    """Generate an RSA pair with a readable private half, or void honestly.

    The cross-verify leg decrypts with cryptography, so it needs the
    private components in the clear (SENSITIVE False + EXTRACTABLE True).
    The template declares decrypt-only purpose so single-purpose
    providers are not refused on the multi-purpose default. A refusal
    of the submitted template voids the leg with the template and RV
    named, never an inferred cause. The stored flags are read back:
    a module that normalizes them voids the leg (export would fail).
    Any other outcome propagates unchanged.
    """
    try:
        pub, priv = gen_rsa_keypair(
            rs.raw,
            rs.sh,
            bits,
            usage=RSAUsage.DECRYPT,
            private_attrs={
                CKA_SENSITIVE: False,
                CKA_EXTRACTABLE: True,
            },
        )
    except CkrAssertionError as exc:
        classify_rv_validity_or_none(
            exc.rv, label=label, operation="C_GenerateKeyPair", kind="policy"
        )
        if exc.rv in (int(CKR_TEMPLATE_INCONSISTENT), int(CKR_ATTRIBUTE_READ_ONLY)):
            xfail_as(
                "not_operational",
                kind="policy",
                label=label,
                operation="C_GenerateKeyPair",
                inherit_mechanism=False,
                actual=exc.rv,
                summary=(
                    f"{label}: decrypt-purpose readable private-key template "
                    f"(SENSITIVE False + EXTRACTABLE True) refused with "
                    f"{ckr_name(exc.rv)}; export untestable"
                ),
            )
        raise
    # R2C3: the pair is owned here until vetted return. Every terminal
    # below destroys both halves first: exiting before the caller
    # receives the handles would otherwise strand them (the caller's
    # finally never runs).
    try:
        try:
            read = read_attributes(rs.raw, rs.sh, priv, [CKA_SENSITIVE, CKA_EXTRACTABLE])
        except CkrAssertionError as exc:
            classify_rv_validity_or_none(
                exc.rv,
                label=f"{label}: protection flags",
                operation="C_GetAttributeValue",
                kind="policy",
            )
            xfail_as(
                "not_operational",
                kind="policy",
                label=f"{label}: protection flags",
                operation="C_GetAttributeValue",
                inherit_mechanism=False,
                actual=exc.rv,
                summary=(
                    f"{label}: stored protection flags unreadable ({ckr_name(exc.rv)}); "
                    "readability unproved, export void"
                ),
            )
        sensitive = attr_or_record(
            read,
            CKA_SENSITIVE,
            label=f"{label}: protection flags",
            reason="not_operational",
            kind="policy",
            inherit_mechanism=False,
            strict_delivery=True,
        )
        extractable = attr_or_record(
            read,
            CKA_EXTRACTABLE,
            label=f"{label}: protection flags",
            reason="not_operational",
            kind="policy",
            inherit_mechanism=False,
            strict_delivery=True,
        )
        if (
            sensitive is MISSING_ATTRIBUTE
            or extractable is MISSING_ATTRIBUTE
            or sensitive is not False
            or extractable is not True
        ):
            xfail_as(
                "not_operational",
                kind="policy",
                label=f"{label}: protection flags",
                operation="C_GetAttributeValue",
                inherit_mechanism=False,
                summary=(
                    f"{label}: stored protection flags differ from the readable request; "
                    "export void"
                ),
                detail={
                    "sensitive": _flag_detail(sensitive),
                    "extractable": _flag_detail(extractable),
                },
            )
    except BaseException:
        destroy_quietly(rs.raw, rs.sh, pub)
        destroy_quietly(rs.raw, rs.sh, priv)
        raise
    return pub, priv


class TestRSAOAEPCrossVerify:
    """Cross-verify RSA-OAEP against cryptography library."""

    def test_rsa_oaep_encrypt_p11_decrypt_crypto(self, p11_raw_session: Any) -> None:
        """Encrypt with PKCS#11 RSA-OAEP, decrypt with cryptography."""
        rs = p11_raw_session
        if not rs.has_mechanism("RSA_PKCS_OAEP"):
            pytest.skip("RSA-OAEP not supported")

        pub, priv = _gen_readable_rsa_or_xfail(rs, 2048, label="RSA-OAEP cross-verify keygen")
        try:
            plaintext = b"OAEP cross-verify"
            oaep = mech_oaep(
                CKM_RSA_PKCS_OAEP,
                hash_mech=CKM_SHA_1,
                mgf=CKG_MGF1_SHA1,
            )
            ct = encrypt_single(
                rs.raw,
                rs.sh,
                pub,
                CKM_RSA_PKCS_OAEP,
                plaintext,
                mech_param=oaep,
            )

            # Export private key components for cryptography
            crypto_priv = read_rsa_private_key_or_xfail(rs, priv)

            # Decrypt with cryptography (OAEP SHA-1, default for PKCS#11)
            pt = crypto_priv.decrypt(
                ct,
                rsa_padding.OAEP(
                    # Intentional PKCS#11 OAEP SHA-1 default compatibility coverage.
                    mgf=rsa_padding.MGF1(algorithm=hashes.SHA1()),  # nosec B303
                    algorithm=hashes.SHA1(),  # nosec B303
                    label=None,
                ),
            )
            assert_correct(
                actual=pt,
                expected=plaintext,
                label="RSA_PKCS_OAEP:P11-encrypt cryptography-decrypt round-trip",
                operation="C_Decrypt",
                mechanism="CKM_RSA_PKCS_OAEP",
                source="cryptography",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)
