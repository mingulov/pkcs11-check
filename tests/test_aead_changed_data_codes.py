"""Every AEAD decryption of changed data accepts CKR_AEAD_DECRYPT_FAILED."""

from __future__ import annotations

from typing import Any

import pytest

from pkcs11_check.raw.types_std import CKR_AEAD_DECRYPT_FAILED
from pkcs11_check.testcases.security import (
    test_aead_short_ciphertext,
    test_operation_state_uaf,
    test_parameter_validation,
)
from pkcs11_check.testcases.wycheproof import (
    test_wycheproof,
    test_wycheproof_aes,
    test_wycheproof_chacha,
)


@pytest.mark.parametrize(
    "codes",
    [
        test_parameter_validation._GCM_TAG_VERIFY_REJECT_RVS,
        test_aead_short_ciphertext._SHORT_CT_REJECT_RVS,
        test_wycheproof_chacha._CHACHA_TAG_REJECT_RVS,
        test_wycheproof_aes._AES_CCM_NEGATIVE_REJECT_CKRS,
        test_wycheproof._AES_GCM_NEGATIVE_REJECT_CKRS,
        test_operation_state_uaf._AES_GCM_DECRYPT_REJECT_RVS,
    ],
    ids=["gcm-tag", "short", "chacha", "ccm-vectors", "gcm-vectors", "gcm-after-destroy"],
)
def test_aead_negative_accepts_the_aead_code(codes: Any) -> None:
    assert CKR_AEAD_DECRYPT_FAILED in codes


def test_unauthenticated_modes_do_not_accept_the_aead_code() -> None:
    assert CKR_AEAD_DECRYPT_FAILED not in test_wycheproof._AUTHENTICATED_DECRYPT_REJECT_CKRS
    assert CKR_AEAD_DECRYPT_FAILED not in test_operation_state_uaf._AES_DECRYPT_REJECT_RVS
