"""Mechanism-driven sign-recover / verify-recover tests.

Tests the C_SignRecoverInit / C_SignRecover / C_VerifyRecoverInit / C_VerifyRecover
API path using high-level recipes.  Low-level raw-ctypes and CKR error-path tests
live in test_sign_recover.py and testcases/ckr/.
"""

from __future__ import annotations

import pytest

from pkcs11_check.fixtures import RawSession
from pkcs11_check.raw.recipes import (
    destroy_quietly,
    sign_recover_single,
    verify_recover_single,
)
from pkcs11_check.raw.types_std import (
    CKA_SIGN_RECOVER,
    CKA_TOKEN,
    CKA_VERIFY_RECOVER,
    CKF_SIGN_RECOVER,
    CKF_VERIFY_RECOVER,
    CKM_RSA_X_509,
)
from pkcs11_check.testcases._capability_claims import claim_refusal_passes
from pkcs11_check.testcases._genuine_data import require_verified
from pkcs11_check.testcases._signature_policy import require_rejected
from pkcs11_check.testcases.conftest import gen_rsa_keypair_or_xfail, skip_without_function

pytestmark = [pytest.mark.mechanism_coverage, pytest.mark.sign_recover]


def _rsa_x509_keypair(rs: RawSession) -> tuple[int, int]:
    """Generate a 2048-bit RSA keypair with sign-recover/verify-recover attributes."""
    return gen_rsa_keypair_or_xfail(
        rs,
        2048,
        public_attrs={CKA_TOKEN: False, CKA_VERIFY_RECOVER: True},
        private_attrs={CKA_TOKEN: False, CKA_SIGN_RECOVER: True},
    )


class TestSignRecover:
    """Sign-recover and verify-recover for CKM_RSA_X_509."""

    def test_rsa_x509_sign_recover_roundtrip(self, p11_module_session: RawSession) -> None:
        """RSA X.509 sign-recover -> verify-recover roundtrip recovers original data.

        C_SignRecover (PKCS#11 Sec.5.10.6): embeds the data directly in the RSA
        block so it can be extracted by C_VerifyRecover without the caller holding
        a separate copy.  CKM_RSA_X_509 (raw RSA) is the standard mechanism for
        this operation.

        Data must be PKCS#1 raw-RSA padded to the modulus length (256 bytes for
        2048-bit key).  The sign-recover_single recipe handles the padding.
        """
        rs = p11_module_session
        if not rs.has_mechanism("RSA_X_509"):
            pytest.skip("CKM_RSA_X_509 not supported")
        pub, priv = _rsa_x509_keypair(rs)
        try:
            # Pad data to 256 bytes for raw RSA (modulus size for 2048-bit key).
            # Layout: 0x00 0x01 || PS (0xff bytes) || 0x00 || M
            # PS length = 256 - 2 - 1 - len(M) = 256 - 2 - 1 - 16 = 237
            data = b"\x00\x01" + b"\xff" * 237 + b"\x00" + b"SignRecover data"
            assert len(data) == 256
            try:
                sig = sign_recover_single(rs.raw, rs.sh, priv, CKM_RSA_X_509, data)
            except NotImplementedError:
                skip_without_function(rs, "C_SignRecover", CKM_RSA_X_509, CKF_SIGN_RECOVER)
            except AssertionError as exc:
                if claim_refusal_passes(exc, rs, probe_key="CKM_RSA_X_509:sign-recover"):
                    return
            assert len(sig) == 256, f"Unexpected signature length: {len(sig)}"

            try:
                ok, recovered = verify_recover_single(rs.raw, rs.sh, pub, CKM_RSA_X_509, sig)
            except NotImplementedError:
                skip_without_function(rs, "C_VerifyRecover", CKM_RSA_X_509, CKF_VERIFY_RECOVER)
            require_verified(ok, mechanism=CKM_RSA_X_509, operation="C_VerifyRecover")
            assert recovered == data, f"Recovered data mismatch: {recovered!r} != {data!r}"
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    def test_rsa_x509_verify_recover_invalid_sig(self, p11_module_session: RawSession) -> None:
        """C_VerifyRecover on tampered data does not recover the original message.

        CKM_RSA_X_509 is raw RSA: C_VerifyRecover computes sig^e mod n and returns
        whatever bytes result.  There is no padding validation, so a tampered
        signature rarely returns CKR_SIGNATURE_INVALID.  Instead, the recovered
        bytes will differ from the original data -- that is the observable test.

        Modules that do not implement C_VerifyRecover at all return
        CKR_FUNCTION_NOT_SUPPORTED; those are skipped unless they set CKF_VERIFY_RECOVER.
        """
        rs = p11_module_session
        if not rs.has_mechanism("RSA_X_509"):
            pytest.skip("CKM_RSA_X_509 not supported")
        pub, priv = _rsa_x509_keypair(rs)
        try:
            # Build a valid PKCS#1 raw-RSA padded block (same layout as roundtrip test)
            data = b"\x00\x01" + b"\xff" * 237 + b"\x00" + b"SignRecover data"
            assert len(data) == 256
            try:
                sig = sign_recover_single(rs.raw, rs.sh, priv, CKM_RSA_X_509, data)
            except NotImplementedError:
                skip_without_function(rs, "C_SignRecover", CKM_RSA_X_509, CKF_SIGN_RECOVER)

            # Tamper: flip the last byte of the signature
            tampered = sig[:-1] + bytes([sig[-1] ^ 0xFF])

            try:
                ok, recovered = verify_recover_single(rs.raw, rs.sh, pub, CKM_RSA_X_509, tampered)
            except NotImplementedError:
                skip_without_function(rs, "C_VerifyRecover", CKM_RSA_X_509, CKF_VERIFY_RECOVER)

            # For raw RSA the operation may or may not return CKR_SIGNATURE_INVALID.
            # What must hold: if it claims ok, the recovered bytes are not the
            # original data (because the tampered sig decrypts to something else).
            require_rejected(
                ok and recovered == data,
                what="a changed signature and recovered the original data from it",
                mechanism="CKM_RSA_X_509",
                operation="C_VerifyRecover",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)
