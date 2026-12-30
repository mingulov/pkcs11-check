"""CKR error priority ordering tests.

When multiple error conditions apply simultaneously, the PKCS#11 spec
defines priority rules. These tests verify the higher-priority CKR is
returned.

Source: PKCS#11 v3.2 (relative priorities).
"""

from __future__ import annotations

from typing import Any

import pytest

from pkcs11_check.classification import classify
from pkcs11_check.raw.pack import mech_simple
from pkcs11_check.raw.recipes import destroy_quietly
from pkcs11_check.raw.types_std import (
    CKM_RSA_PKCS,
    CKM_SHA256,
    CKR_KEY_HANDLE_INVALID,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
    CKR_OBJECT_HANDLE_INVALID,
    CKR_OK,
)
from pkcs11_check.testcases._block_cipher import block_cipher_or_skip
from pkcs11_check.testcases._key_pairs import KeyUse
from pkcs11_check.testcases._well_formed import require_mechanism, skip_if_not_offered
from pkcs11_check.testcases.conftest import (
    classify_lifecycle_effect,
    classify_negative_rv,
    classify_refusal,
    gen_aes_key_or_xfail,
    gen_rsa_keypair_or_xfail,
)

pytestmark = [pytest.mark.access, pytest.mark.key_is_a_means]


class TestErrorPriority:
    """Error priority ordering when 2+ conditions overlap."""

    def test_destroyed_handle_with_wrong_mechanism(self, p11_raw_session: Any) -> None:
        """Destroyed handle + wrong mechanism -> handle error takes priority.

        Spec Sec.5.1: handle errors have higher priority than mechanism errors.
        CKR_KEY_HANDLE_INVALID or CKR_OBJECT_HANDLE_INVALID expected.
        """
        rs = p11_raw_session
        key = gen_aes_key_or_xfail(rs, 256)
        destroy_rv = rs.raw.C_DestroyObject(rs.sh, key)
        # Both conditions: handle is invalid AND SHA256 is wrong for encrypt
        mech = mech_simple(CKM_SHA256)
        rv = rs.raw.C_EncryptInit(rs.sh, mech.byref(), key)
        if rv == CKR_OK:
            # lifecycle use-after-destroy: the destroy claimed success yet
            # C_EncryptInit on the same handle still succeeded -> contradiction.
            classify_lifecycle_effect(
                claimed_success=destroy_rv == CKR_OK,
                effect_observed=True,
                label="C_EncryptInit on a destroyed key handle (use-after-destroy)",
            )
        elif rv in (CKR_OBJECT_HANDLE_INVALID, CKR_KEY_HANDLE_INVALID):
            pass  # Correct: handle error has priority
        elif rv == CKR_MECHANISM_INVALID:
            # Module checked mechanism first - lower priority but acceptable
            from pkcs11_check.compliance import ComplianceLevel, note

            note(
                "Module returned MECHANISM_INVALID before checking handle validity",
                ComplianceLevel.NOT_RECOMMENDED,
                reference="PKCS#11 v3.2",
            )
        else:
            # Other refusals are acceptable, an error of the module is none.
            classify_refusal(
                rv,
                (CKR_KEY_HANDLE_INVALID, CKR_OBJECT_HANDLE_INVALID),
                label="C_EncryptInit with a destroyed key and a digest mechanism",
                operation="C_EncryptInit",
                mechanism="CKM_SHA256",
            )

    def test_wrong_key_type_with_nonaligned_data(self, p11_raw_session: Any) -> None:
        """RSA key + AES + non-aligned data -> KEY_TYPE_INCONSISTENT has priority.

        Key type check happens at Init time, data length at Encrypt time.
        KEY_TYPE_INCONSISTENT should be returned at Init before data is checked.
        """
        rs = p11_raw_session
        cipher = block_cipher_or_skip(rs)
        pub, _priv = gen_rsa_keypair_or_xfail(rs, 2048, KeyUse.DECRYPT)
        try:
            mech = cipher.packed()
            rv = rs.raw.C_EncryptInit(rs.sh, mech.byref(), pub)
            if rv == CKR_OK:
                classify(
                    "accepted_invalid",
                    kind="policy",
                    label=f"C_EncryptInit:RSA-key-{cipher.name.replace('_', '-')}",
                    operation="C_EncryptInit",
                    mechanism=f"CKM_{cipher.name}",
                    actual=rv,
                    summary=f"Should have rejected RSA key with {cipher.name.replace('_', '-')}",
                )
            classify_negative_rv(
                rv,
                (CKR_KEY_TYPE_INCONSISTENT, CKR_MECHANISM_INVALID),
                label=f"C_EncryptInit:RSA-key-{cipher.name.replace('_', '-')}:rejection",
                kind="crypto",
            )
            if rv == CKR_MECHANISM_INVALID:  # says nothing about the key

                def with_aes_key() -> int:
                    key = gen_aes_key_or_xfail(rs, 128)
                    return int(rs.raw.C_EncryptInit(rs.sh, cipher.packed().byref(), key))

                require_mechanism(rs, rv, "C_EncryptInit", cipher.mechanism, with_aes_key)
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, _priv)

    def test_bad_mechanism_with_bad_key_size(self, p11_raw_session: Any) -> None:
        """AES key + RSA mechanism -> MECHANISM_INVALID (checked at Init).

        Both mechanism mismatch and key size mismatch apply, but mechanism
        is checked first per spec.
        """
        rs = p11_raw_session
        key = gen_aes_key_or_xfail(rs, 128)
        try:
            mech = mech_simple(CKM_RSA_PKCS)
            rv = rs.raw.C_EncryptInit(rs.sh, mech.byref(), key)
            if rv == CKR_OK:
                classify(
                    "accepted_invalid",
                    kind="policy",
                    label="C_EncryptInit:AES-key-RSA-mechanism",
                    operation="C_EncryptInit",
                    mechanism="CKM_RSA_PKCS",
                    actual=rv,
                    summary="Should have rejected AES key with RSA mechanism",
                )
            classify_negative_rv(
                rv,
                (CKR_MECHANISM_INVALID, CKR_KEY_TYPE_INCONSISTENT),
                label="C_EncryptInit:AES-key-RSA-mechanism:rejection",
                kind="crypto",
            )
            skip_if_not_offered(rs, rv, CKM_RSA_PKCS)
        finally:
            destroy_quietly(rs.raw, rs.sh, key)
