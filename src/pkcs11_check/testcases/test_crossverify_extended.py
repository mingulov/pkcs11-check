"""Extended cross-verification tests.

Cross-verifies PKCS#11 operations against the Python cryptography library
for operations not covered in test_crossverify.py: AES-CBC, AES-GCM,
RSA-OAEP encrypt/decrypt, and RSA-PSS sign/verify.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import pytest
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding as rsa_padding
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from pkcs11_check.classification import (
    Classification,
    fail_as,
    raise_strongest,
    record_as,
    xfail_as,
)
from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.raw.pack import mech_bytes, mech_gcm, mech_pss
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
    CKA_DECRYPT,
    CKA_ENCRYPT,
    CKA_EXTRACTABLE,
    CKA_SENSITIVE,
    CKA_TOKEN,
    CKG,
    CKG_MGF1_SHA1,
    CKG_MGF1_SHA3_224,
    CKG_MGF1_SHA3_256,
    CKG_MGF1_SHA3_384,
    CKG_MGF1_SHA3_512,
    CKG_MGF1_SHA224,
    CKG_MGF1_SHA256,
    CKG_MGF1_SHA384,
    CKG_MGF1_SHA512,
    CKK_AES,
    CKM,
    CKM_AES_CBC,
    CKM_AES_GCM,
    CKM_RSA_PKCS_OAEP,
    CKM_SHA1_RSA_PKCS_PSS,
    CKM_SHA3_224,
    CKM_SHA3_224_RSA_PKCS_PSS,
    CKM_SHA3_256,
    CKM_SHA3_256_RSA_PKCS_PSS,
    CKM_SHA3_384,
    CKM_SHA3_384_RSA_PKCS_PSS,
    CKM_SHA3_512,
    CKM_SHA3_512_RSA_PKCS_PSS,
    CKM_SHA224,
    CKM_SHA224_RSA_PKCS_PSS,
    CKM_SHA256,
    CKM_SHA256_RSA_PKCS_PSS,
    CKM_SHA384,
    CKM_SHA384_RSA_PKCS_PSS,
    CKM_SHA512,
    CKM_SHA512_RSA_PKCS_PSS,
    CKM_SHA_1,
    CKR_ATTRIBUTE_READ_ONLY,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE, attr_or_record
from pkcs11_check.testcases._copy_mutability import classify_rv_validity_or_none
from pkcs11_check.testcases._generated_key import secret_key_for_mechanism
from pkcs11_check.testcases._interop_runtime import xfail_if_interop_operation_reject
from pkcs11_check.testcases._key_pairs import KeyUse, gen_rsa_keypair
from pkcs11_check.testcases._local_verify import rsa_pss_local_any_salt, rsa_pss_local_recover_mgf
from pkcs11_check.testcases._oaep import oaep_encrypt
from pkcs11_check.testcases._rsa_export import (
    read_rsa_private_key_or_xfail,
    read_rsa_public_key_or_xfail,
)
from pkcs11_check.testcases.conftest import (
    CIPHER_OP_RUNTIME_REJECT_RVS,
    assert_correct,
    gen_rsa_keypair_or_xfail,
    is_known_refusal,
    skip_if_start_not_offered,
    xfail_if_known_ckr,
)

pytestmark = pytest.mark.crossverify

_CIPHER_KEY = {CKA_ENCRYPT: True, CKA_DECRYPT: True, CKA_TOKEN: False, CKA_SENSITIVE: False}


class TestAESCBCCrossVerify:
    """Cross-verify AES-CBC against cryptography library."""

    def test_aes_cbc_encrypt_crossverify(self, p11_raw_session: Any) -> None:
        """AES-CBC encryption matches cryptography library output."""
        rs = p11_raw_session
        key_bytes = bytes(range(32))
        p11_key, key_bytes = secret_key_for_mechanism(
            rs, CKM_AES_CBC, CKK_AES, key_bytes, _CIPHER_KEY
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
        p11_key, key_bytes = secret_key_for_mechanism(
            rs, CKM_AES_CBC, CKK_AES, key_bytes, _CIPHER_KEY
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
        p11_key, key_bytes = secret_key_for_mechanism(
            rs, CKM_AES_GCM, CKK_AES, key_bytes, _CIPHER_KEY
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

    def test_rsa_pss_other_digests_verify_crypto(self, p11_raw_session: Any) -> None:
        """The host accepts an RSA-PSS signature with each other digest. One key pair is enough."""
        rs = p11_raw_session
        offered = [case for case in _PSS_CASES if rs.has_mechanism(case.name)]
        if not offered:
            pytest.skip("no RSA-PSS mechanism with another digest than SHA-256")
        pub, priv = gen_rsa_keypair_or_xfail(rs, 2048, KeyUse.SIGN)
        try:
            host_key = read_rsa_public_key_or_xfail(rs, pub)
            found = [_sign_pss_and_check(rs, priv, host_key, case) for case in offered]
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)
        raise_strongest([record for record in found if record is not None])


@dataclass(frozen=True)
class _PssCase:
    name: str
    mechanism: CKM
    digest: CKM
    mgf: CKG
    host: hashes.HashAlgorithm


#: The digests that the test above does not use.
_PSS_CASES = (
    _PssCase(
        "SHA1_RSA_PKCS_PSS",
        CKM_SHA1_RSA_PKCS_PSS,
        CKM_SHA_1,
        CKG_MGF1_SHA1,
        hashes.SHA1(),  # nosec B303
    ),
    _PssCase(
        "SHA224_RSA_PKCS_PSS",
        CKM_SHA224_RSA_PKCS_PSS,
        CKM_SHA224,
        CKG_MGF1_SHA224,
        hashes.SHA224(),
    ),
    _PssCase(
        "SHA384_RSA_PKCS_PSS",
        CKM_SHA384_RSA_PKCS_PSS,
        CKM_SHA384,
        CKG_MGF1_SHA384,
        hashes.SHA384(),
    ),
    _PssCase(
        "SHA512_RSA_PKCS_PSS",
        CKM_SHA512_RSA_PKCS_PSS,
        CKM_SHA512,
        CKG_MGF1_SHA512,
        hashes.SHA512(),
    ),
    _PssCase(
        "SHA3_224_RSA_PKCS_PSS",
        CKM_SHA3_224_RSA_PKCS_PSS,
        CKM_SHA3_224,
        CKG_MGF1_SHA3_224,
        hashes.SHA3_224(),
    ),
    _PssCase(
        "SHA3_256_RSA_PKCS_PSS",
        CKM_SHA3_256_RSA_PKCS_PSS,
        CKM_SHA3_256,
        CKG_MGF1_SHA3_256,
        hashes.SHA3_256(),
    ),
    _PssCase(
        "SHA3_384_RSA_PKCS_PSS",
        CKM_SHA3_384_RSA_PKCS_PSS,
        CKM_SHA3_384,
        CKG_MGF1_SHA3_384,
        hashes.SHA3_384(),
    ),
    _PssCase(
        "SHA3_512_RSA_PKCS_PSS",
        CKM_SHA3_512_RSA_PKCS_PSS,
        CKM_SHA3_512,
        CKG_MGF1_SHA3_512,
        hashes.SHA3_512(),
    ),
)


def _sign_pss_and_check(
    rs: Any, private_key: int, host_key: rsa.RSAPublicKey, case: _PssCase
) -> Classification | None:
    """Sign with one RSA-PSS mechanism and let the host verify the signature."""
    data = b"RSA-PSS cross-verify test"
    salt_len = case.host.digest_size
    pss = mech_pss(case.mechanism, hash_mech=case.digest, mgf=case.mgf, salt_len=salt_len)
    try:
        sig = sign_single(rs.raw, rs.sh, private_key, case.mechanism, data, mech_param=pss)
    except CkrAssertionError as exc:
        if not is_known_refusal(exc, CIPHER_OP_RUNTIME_REJECT_RVS):
            raise
        return record_as(
            "not_operational",
            kind="crypto",
            label=f"CKM_{case.name}:sign",
            operation=exc.operation or "C_Sign",
            mechanism=f"CKM_{case.name}",
            actual=exc.rv,
        )
    # test_pss_parameter_fidelity.py looks at the length of the salt.
    try:
        if rsa_pss_local_any_salt(host_key, data, sig, case.host, case.host):
            return None
    except UnsupportedAlgorithm:
        note(f"CKM_{case.name}: the host cannot verify the signature", ComplianceLevel.STANDARD)
        return None
    asked = f"MGF1-{case.host.name.upper()}"
    try:
        used = rsa_pss_local_recover_mgf(host_key, data, sig, case.host)
        found = used and f"is valid with MGF1-{used.name.upper()}, but {asked} was requested"
    except UnsupportedAlgorithm:
        found = f"is not valid with {asked}, and the host cannot try every other hash for MGF1"
    if found:
        return record_as(
            "honest_deviation",
            kind="metadata",
            label=f"CKM_{case.name}:MGF1 hash",
            operation="C_Sign",
            mechanism=f"CKM_{case.name}",
            summary=f"the signature of CKM_{case.name} {found}",
        )
    return record_as(
        "wrong_result",
        kind="crypto",
        label=f"CKM_{case.name}:cross-verify",
        operation="C_Sign",
        mechanism=f"CKM_{case.name}",
        summary=f"the host does not accept the signature that CKM_{case.name} made",
    )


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
            try:
                oaep, ct = oaep_encrypt(rs, pub, plaintext)
            except CkrAssertionError as exc:
                skip_if_start_not_offered(rs, exc, int(CKM_RSA_PKCS_OAEP))
                raise

            # Export private key components for cryptography
            crypto_priv = read_rsa_private_key_or_xfail(rs, priv)

            # Decrypt with cryptography
            pt = crypto_priv.decrypt(ct, oaep.padding)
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
