"""Verdicts for a key that the module made or took and then does not let the test use."""

from __future__ import annotations

import ast
import inspect
from contextlib import AbstractContextManager
from types import ModuleType

import pytest

from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKM_AES_GCM,
    CKR_DEVICE_ERROR,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_KEY_HANDLE_INVALID,
)
from pkcs11_check.testcases import (
    test_aead,
    test_gcm_parameter_fidelity,
    test_interop,
    test_mech_lifecycle,
)
from pkcs11_check.testcases._key_use import first_cipher_use
from pkcs11_check.testcases.security import test_parameter_validation


def _refuse(context: AbstractContextManager[None], operation: str, rv: int) -> None:
    exc = CkrAssertionError(f"{operation} failed", rv, operation)
    exc.mechanism = CKM_AES_GCM
    with context:
        raise exc


@pytest.mark.parametrize("operation", ["C_EncryptInit", "C_DecryptInit"])
def test_refused_first_use_is_an_expected_failure(operation: str) -> None:
    with pytest.raises(pytest.xfail.Exception, match=rf"{operation}\(CKM_AES_GCM\) refused"):
        _refuse(first_cipher_use(), operation, CKR_KEY_FUNCTION_NOT_PERMITTED)


@pytest.mark.parametrize(
    ("operation", "rv"),
    [
        ("C_Encrypt", CKR_KEY_FUNCTION_NOT_PERMITTED),  # the init had accepted the key
        ("C_EncryptInit", CKR_DEVICE_ERROR),
        ("C_EncryptInit", CKR_KEY_HANDLE_INVALID),
    ],
)
def test_other_answers_to_the_first_use_stay_as_they_are(operation: str, rv: int) -> None:
    with pytest.raises(CkrAssertionError):
        _refuse(first_cipher_use(), operation, rv)


def test_accepted_use_passes() -> None:
    with first_cipher_use():
        pass


@pytest.mark.parametrize(
    ("module", "helper", "functions"),
    [
        (
            test_aead,
            "first_cipher_use",
            {
                "_encrypt_gcm_generated_iv",
                "test_gcm_128_encrypt_crossverify",
                "test_gcm_256_encrypt_crossverify",
                "test_gcm_decrypt_crossverify",
                "test_gcm_different_nonces_different_ct",
                "test_gcm_generated_iv_strict_writeback_two_call",
                "test_gcm_generated_iv_zeroed_piv_writeback_two_call",
                "test_gcm_roundtrip",
            },
        ),
        (test_gcm_parameter_fidelity, "first_cipher_use", {"test_gcm_tag_length_honored"}),
        (test_interop, "first_cipher_use", {"test_aes_gcm_encrypt_p11_decrypt_crypto"}),
        (test_mech_lifecycle, "first_cipher_use", {"test_aes_gcm_encrypt_decrypt"}),
        (
            test_parameter_validation,
            "first_cipher_use",
            {"test_gcm_full_tag_enforced_on_verify", "test_gcm_iv_reuse_same_key"},
        ),
    ],
)
def test_the_tests_use_the_helper(module: ModuleType, helper: str, functions: set[str]) -> None:
    users = {
        function.name
        for function in ast.walk(ast.parse(inspect.getsource(module)))
        if isinstance(function, ast.FunctionDef)
        for node in ast.walk(function)
        if isinstance(node, ast.Call) and getattr(node.func, "id", "") == helper
    }
    assert users >= functions
