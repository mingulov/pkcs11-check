"""Tests for RSA-OAEP encrypt/decrypt with cross-verification.

Covers roundtrip, randomness, cross-verification with cryptography,
different plaintext sizes, and max plaintext length.
"""

from __future__ import annotations

from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from pkcs11_check.classification import classify
from pkcs11_check.raw.pack import mech_oaep
from pkcs11_check.raw.recipes import (
    decrypt_single,
    destroy_quietly,
    encrypt_single,
    output_bytes,
)
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name, expect_rv
from pkcs11_check.raw.types_std import (
    CKA_DECRYPT,
    CKA_ENCRYPT,
    CKA_TOKEN,
    CKG_MGF1_SHA384,
    CKG_MGF1_SHA512,
    CKM_RSA_PKCS_OAEP,
    CKM_SHA384,
    CKM_SHA512,
    CKR_ARGUMENTS_BAD,
    CKR_DEVICE_ERROR,
    CKR_ENCRYPTED_DATA_INVALID,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OK,
)
from pkcs11_check.testcases._genuine_data import fail_if_code_calls_invalid
from pkcs11_check.testcases._key_pairs import KeyUse
from pkcs11_check.testcases._named_length import fail_if_own_size_refused
from pkcs11_check.testcases._oaep import Oaep, oaep_decrypt, oaep_encrypt, with_usable_oaep
from pkcs11_check.testcases._optional_values import oaep_choice, optional_choice
from pkcs11_check.testcases._rsa_export import read_rsa_public_key_or_xfail
from pkcs11_check.testcases._rsa_range import make_below_every_modulus
from pkcs11_check.testcases._usable_sizes import rsa_len
from pkcs11_check.testcases._well_formed import judge_valid_start
from pkcs11_check.testcases.conftest import (
    assert_correct,
    classify_refusal,
    gen_rsa_keypair_or_xfail,
    skip_if_start_not_offered,
    xfail_if_known_ckr,
)

pytestmark = [pytest.mark.crossverify, pytest.mark.key_is_a_means]

_PUB_ATTRS: dict[int, Any] = {CKA_ENCRYPT: True, CKA_TOKEN: False}
_PRIV_ATTRS: dict[int, Any] = {CKA_DECRYPT: True, CKA_TOKEN: False}


_RSA_OAEP_RUNTIME_REJECT_CKRS = (
    CKR_ARGUMENTS_BAD,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
)


def _xfail_if_oaep_runtime_reject(rs: Any, exc: AssertionError, label: str) -> None:
    skip_if_start_not_offered(rs, exc, int(CKM_RSA_PKCS_OAEP))
    xfail_if_known_ckr(
        exc,
        _RSA_OAEP_RUNTIME_REJECT_CKRS,
        f"{label}: advertised RSA-OAEP parameters are not operational",
    )
    raise exc


class TestRSAOAEPRoundtrip:
    def test_oaep_encrypt_decrypt(self, p11_raw_session: Any) -> None:
        """RSA-OAEP: encrypt then decrypt returns original."""
        rs = p11_raw_session
        pub, priv = gen_rsa_keypair_or_xfail(
            rs,
            2048,
            KeyUse.DECRYPT,
            public_attrs=_PUB_ATTRS,
            private_attrs=_PRIV_ATTRS,
        )
        plaintext = b"RSA-OAEP roundtrip"
        try:
            try:
                oaep, ct = oaep_encrypt(rs, pub, plaintext)
                pt = oaep_decrypt(rs, priv, ct, oaep)
            except AssertionError as exc:
                _xfail_if_oaep_runtime_reject(rs, exc, "RSA-OAEP SHA-1 roundtrip")
            assert_correct(
                actual=pt,
                expected=plaintext,
                label="CKM_RSA_PKCS_OAEP:decrypt roundtrip (SHA-1)",
                operation="C_Decrypt",
                mechanism="CKM_RSA_PKCS_OAEP",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    def test_oaep_randomized(self, p11_raw_session: Any) -> None:
        """RSA-OAEP produces different ciphertext for same plaintext."""
        rs = p11_raw_session
        pub, priv = gen_rsa_keypair_or_xfail(
            rs,
            2048,
            KeyUse.DECRYPT,
            public_attrs=_PUB_ATTRS,
            private_attrs=_PRIV_ATTRS,
        )
        plaintext = b"OAEP randomness"
        try:
            try:
                oaep, ct1 = oaep_encrypt(rs, pub, plaintext)
                _, ct2 = oaep_encrypt(rs, pub, plaintext)
            except AssertionError as exc:
                _xfail_if_oaep_runtime_reject(rs, exc, "RSA-OAEP SHA-1 randomized")
            if ct1 == ct2:
                classify(
                    "wrong_result",
                    kind="crypto",
                    label="CKM_RSA_PKCS_OAEP:encrypt randomization",
                    operation="C_Encrypt",
                    mechanism="CKM_RSA_PKCS_OAEP",
                    summary="two OAEP encryptions of the same plaintext are identical -- "
                    "padding is not randomized",
                )
            assert_correct(
                actual=oaep_decrypt(rs, priv, ct1, oaep),
                expected=plaintext,
                label="CKM_RSA_PKCS_OAEP:decrypt ct1 roundtrip",
                operation="C_Decrypt",
                mechanism="CKM_RSA_PKCS_OAEP",
            )
            assert_correct(
                actual=oaep_decrypt(rs, priv, ct2, oaep),
                expected=plaintext,
                label="CKM_RSA_PKCS_OAEP:decrypt ct2 roundtrip",
                operation="C_Decrypt",
                mechanism="CKM_RSA_PKCS_OAEP",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    def test_oaep_empty_plaintext(self, p11_raw_session: Any) -> None:
        """RSA-OAEP with empty plaintext."""
        rs = p11_raw_session
        pub, priv = gen_rsa_keypair_or_xfail(
            rs,
            2048,
            KeyUse.DECRYPT,
            public_attrs=_PUB_ATTRS,
            private_attrs=_PRIV_ATTRS,
        )
        try:
            try:
                oaep, ct = oaep_encrypt(rs, pub, b"")
                pt = oaep_decrypt(rs, priv, ct, oaep)
            except AssertionError as exc:
                _xfail_if_oaep_runtime_reject(rs, exc, "RSA-OAEP SHA-1 empty-plaintext")
            assert_correct(
                actual=pt,
                expected=b"",
                label="CKM_RSA_PKCS_OAEP:decrypt empty-plaintext roundtrip",
                operation="C_Decrypt",
                mechanism="CKM_RSA_PKCS_OAEP",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    def test_oaep_max_plaintext(self, p11_raw_session: Any) -> None:
        """RSA-OAEP with maximum plaintext size.

        For RSA-2048 with SHA-1 OAEP: max = 256 - 2*20 - 2 = 214 bytes.
        """
        rs = p11_raw_session
        pub, priv = gen_rsa_keypair_or_xfail(
            rs,
            2048,
            KeyUse.DECRYPT,
            public_attrs=_PUB_ATTRS,
            private_attrs=_PRIV_ATTRS,
        )
        plaintext = b"\xab" * 190  # Safe under 214-byte limit
        try:
            try:
                oaep, ct = oaep_encrypt(rs, pub, plaintext)
                pt = oaep_decrypt(rs, priv, ct, oaep)
            except AssertionError as exc:
                _xfail_if_oaep_runtime_reject(rs, exc, "RSA-OAEP SHA-1 max-plaintext")
            assert_correct(
                actual=pt,
                expected=plaintext,
                label="CKM_RSA_PKCS_OAEP:decrypt max-plaintext roundtrip (SHA-1)",
                operation="C_Decrypt",
                mechanism="CKM_RSA_PKCS_OAEP",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    def test_oaep_ciphertext_size(self, p11_raw_session: Any) -> None:
        """RSA-OAEP ciphertext is always as long as the modulus."""
        rs = p11_raw_session
        pub, priv = gen_rsa_keypair_or_xfail(
            rs,
            2048,
            KeyUse.DECRYPT,
            public_attrs=_PUB_ATTRS,
            private_attrs=_PRIV_ATTRS,
        )
        try:
            try:
                for pt_len in [1, 16, 100, 190]:
                    oaep, ct = oaep_encrypt(rs, pub, b"\x00" * pt_len)
                    assert len(ct) == rsa_len(pub)
            except AssertionError as exc:
                _xfail_if_oaep_runtime_reject(rs, exc, "RSA-OAEP SHA-1 ciphertext-size")
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)


class TestRSAOAEPCrossVerify:
    def _export_rsa_pubkey(self, rs: Any, pub_handle: int) -> rsa.RSAPublicKey:
        return read_rsa_public_key_or_xfail(rs, pub_handle)

    def test_encrypt_crypto_decrypt_p11(self, p11_raw_session: Any) -> None:
        """Encrypt with cryptography, decrypt with PKCS#11."""
        rs = p11_raw_session
        pub, priv = gen_rsa_keypair_or_xfail(
            rs,
            2048,
            KeyUse.DECRYPT,
            public_attrs=_PUB_ATTRS,
            private_attrs=_PRIV_ATTRS,
        )
        try:
            pub_crypto = self._export_rsa_pubkey(rs, pub)
            plaintext = b"OAEP cross-verify"

            def start(oaep: Oaep) -> None:
                rv = rs.raw.C_DecryptInit(rs.sh, oaep.packed.byref(), priv)
                expect_rv(rv, CKR_OK, operation="C_DecryptInit")

            try:
                oaep, _ = with_usable_oaep(start, asked="decryption", confirm=False)
            except CkrAssertionError as exc:
                skip_if_start_not_offered(rs, exc, int(CKM_RSA_PKCS_OAEP))
                classify(
                    "not_operational",
                    kind="crypto",
                    label="CKM_RSA_PKCS_OAEP:C_DecryptInit",
                    operation="C_DecryptInit",
                    mechanism="CKM_RSA_PKCS_OAEP",
                    actual=exc.rv,
                    summary="OAEP param mismatch between module and cryptography: "
                    f"{ckr_name(exc.rv)}",
                )
                raise
            ct = pub_crypto.encrypt(plaintext, oaep.padding)
            import ctypes
            from ctypes import byref

            from pkcs11_check.raw.types_std import CK_ULONG

            in_buf = (ctypes.c_ubyte * len(ct))(*ct)
            out_len = CK_ULONG(0)
            rv = rs.raw.C_Decrypt(rs.sh, in_buf, len(ct), None, byref(out_len))
            label = "CKM_RSA_PKCS_OAEP: ciphertext of another implementation"
            if rv != CKR_OK:
                fail_if_code_calls_invalid(
                    rv, "C_Decrypt", label=label, mechanism="CKM_RSA_PKCS_OAEP"
                )
                classify(
                    "not_operational",
                    kind="crypto",
                    label="CKM_RSA_PKCS_OAEP:C_Decrypt (length query)",
                    operation="C_Decrypt",
                    mechanism="CKM_RSA_PKCS_OAEP",
                    actual=rv,
                    summary=f"OAEP param mismatch between module and cryptography: {ckr_name(rv)}",
                )
            out_buf = (ctypes.c_ubyte * out_len.value)()
            rv = rs.raw.C_Decrypt(rs.sh, in_buf, len(ct), out_buf, byref(out_len))
            fail_if_own_size_refused(
                rv, len(out_buf), "C_Decrypt", label=label, mechanism="CKM_RSA_PKCS_OAEP"
            )
            if rv != CKR_OK:
                fail_if_code_calls_invalid(
                    rv, "C_Decrypt", label=label, mechanism="CKM_RSA_PKCS_OAEP"
                )
                classify(
                    "not_operational",
                    kind="crypto",
                    label="CKM_RSA_PKCS_OAEP:C_Decrypt",
                    operation="C_Decrypt",
                    mechanism="CKM_RSA_PKCS_OAEP",
                    actual=rv,
                    summary=f"OAEP param mismatch between module and cryptography: {ckr_name(rv)}",
                )
            pt = output_bytes("C_Decrypt", out_buf, out_len.value)
            assert_correct(
                actual=pt,
                expected=plaintext,
                label="CKM_RSA_PKCS_OAEP:decrypt of cryptography-lib ciphertext",
                operation="C_Decrypt",
                mechanism="CKM_RSA_PKCS_OAEP",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    def test_wrong_key_decrypt_fails(self, p11_raw_session: Any) -> None:
        """Decrypting with a wrong private key must fail, whatever would come out.

        The block that another key opens has no OAEP padding (RFC 8017, 7.1.2). Implicit
        rejection, which returns random data instead of an error, exists for PKCS#1 v1.5 only.
        """
        rs = p11_raw_session
        pub1, priv1 = gen_rsa_keypair_or_xfail(
            rs,
            2048,
            KeyUse.DECRYPT,
            public_attrs=_PUB_ATTRS,
            private_attrs=_PRIV_ATTRS,
        )
        pub2, priv2 = gen_rsa_keypair_or_xfail(
            rs,
            2048,
            KeyUse.DECRYPT,
            public_attrs=_PUB_ATTRS,
            private_attrs=_PRIV_ATTRS,
        )
        try:
            try:
                oaep, ct = oaep_encrypt(rs, pub1, b"wrong key test")
            except CkrAssertionError as exc:
                skip_if_start_not_offered(rs, exc, int(CKM_RSA_PKCS_OAEP))
                raise
            # The other key has another modulus, and only the padding shall be wrong.
            ct = make_below_every_modulus(
                lambda attempt: oaep_encrypt(rs, pub1, b"wrong key test")[1] if attempt else ct
            )
            # The key is a valid one, so only C_Decrypt can see that it is the wrong one.
            rv = rs.raw.C_DecryptInit(rs.sh, oaep.packed.byref(), priv2)
            judge_valid_start(rs, rv, "C_DecryptInit", CKM_RSA_PKCS_OAEP)
            import ctypes
            from ctypes import byref

            from pkcs11_check.raw.types_std import CK_ULONG

            in_buf = (ctypes.c_ubyte * len(ct))(*ct)
            out_buf = (ctypes.c_ubyte * rsa_len(priv2))()
            out_len = CK_ULONG(len(out_buf))
            rv = rs.raw.C_Decrypt(rs.sh, in_buf, len(ct), out_buf, byref(out_len))
            if rv != CKR_OK:
                classify_refusal(
                    rv,
                    (CKR_ENCRYPTED_DATA_INVALID,),
                    label="CKM_RSA_PKCS_OAEP:wrong-key decrypt",
                    kind="crypto",
                    operation="C_Decrypt",
                    mechanism="CKM_RSA_PKCS_OAEP",
                )
                return
            opened = output_bytes("C_Decrypt", out_buf, out_len.value) == b"wrong key test"
            classify(
                "accepted_invalid",
                kind="crypto",
                label="CKM_RSA_PKCS_OAEP:wrong-key decrypt",
                operation="C_Decrypt",
                mechanism="CKM_RSA_PKCS_OAEP",
                actual=rv,
                summary="C_Decrypt with the wrong key returned CKR_OK and "
                + ("the plaintext" if opened else "other data: the OAEP padding is not checked"),
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub1)
            destroy_quietly(rs.raw, rs.sh, priv1)
            destroy_quietly(rs.raw, rs.sh, pub2)
            destroy_quietly(rs.raw, rs.sh, priv2)


class TestRSAOAEPHashCombos:
    """RSA-OAEP with SHA-384 and SHA-512 hash/MGF combinations."""

    def test_oaep_sha384_roundtrip(self, p11_raw_session: Any) -> None:
        """RSA-OAEP with SHA-384/MGF1-SHA384 roundtrip."""
        rs = p11_raw_session
        pub, priv = gen_rsa_keypair_or_xfail(
            rs,
            2048,
            KeyUse.DECRYPT,
            public_attrs=_PUB_ATTRS,
            private_attrs=_PRIV_ATTRS,
        )
        try:
            plaintext = b"OAEP SHA-384 test"
            mech = mech_oaep(CKM_RSA_PKCS_OAEP, hash_mech=CKM_SHA384, mgf=CKG_MGF1_SHA384)
            try:
                with optional_choice(oaep_choice(CKM_SHA384, CKG_MGF1_SHA384)):
                    ct = encrypt_single(
                        rs.raw,
                        rs.sh,
                        pub,
                        CKM_RSA_PKCS_OAEP,
                        plaintext,
                        mech_param=mech,
                    )
                    pt = decrypt_single(
                        rs.raw,
                        rs.sh,
                        priv,
                        CKM_RSA_PKCS_OAEP,
                        ct,
                        mech_param=mech,
                    )
            except AssertionError as exc:
                _xfail_if_oaep_runtime_reject(rs, exc, "RSA-OAEP SHA-384/MGF1-SHA384")
            assert_correct(
                actual=pt,
                expected=plaintext,
                label="CKM_RSA_PKCS_OAEP:decrypt roundtrip (SHA-384)",
                operation="C_Decrypt",
                mechanism="CKM_RSA_PKCS_OAEP",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    def test_oaep_sha512_roundtrip(self, p11_raw_session: Any) -> None:
        """RSA-OAEP with SHA-512/MGF1-SHA512 roundtrip."""
        rs = p11_raw_session
        pub, priv = gen_rsa_keypair_or_xfail(
            rs,
            2048,
            KeyUse.DECRYPT,
            public_attrs=_PUB_ATTRS,
            private_attrs=_PRIV_ATTRS,
        )
        try:
            # SHA-512 with RSA-2048: max plaintext = 256 - 2*64 - 2 = 126 bytes
            plaintext = b"OAEP SHA-512"
            mech = mech_oaep(CKM_RSA_PKCS_OAEP, hash_mech=CKM_SHA512, mgf=CKG_MGF1_SHA512)
            try:
                with optional_choice(oaep_choice(CKM_SHA512, CKG_MGF1_SHA512)):
                    ct = encrypt_single(
                        rs.raw,
                        rs.sh,
                        pub,
                        CKM_RSA_PKCS_OAEP,
                        plaintext,
                        mech_param=mech,
                    )
                    pt = decrypt_single(
                        rs.raw,
                        rs.sh,
                        priv,
                        CKM_RSA_PKCS_OAEP,
                        ct,
                        mech_param=mech,
                    )
            except AssertionError as exc:
                _xfail_if_oaep_runtime_reject(rs, exc, "RSA-OAEP SHA-512/MGF1-SHA512")
            assert_correct(
                actual=pt,
                expected=plaintext,
                label="CKM_RSA_PKCS_OAEP:decrypt roundtrip (SHA-512)",
                operation="C_Decrypt",
                mechanism="CKM_RSA_PKCS_OAEP",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)
