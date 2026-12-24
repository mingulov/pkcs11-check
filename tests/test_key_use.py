"""The verdict for an imported key that the module then does not know."""

from __future__ import annotations

import ast
import inspect
from types import ModuleType

import pytest

from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKM_AES_GCM,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_KEY_HANDLE_INVALID,
    CKR_OBJECT_HANDLE_INVALID,
    CKR_SIGNATURE_INVALID,
)
from pkcs11_check.testcases import (
    test_dsa_complete,
    test_ec_import_export,
    test_key_lifecycle,
    test_object,
    test_operation_termination,
    test_rsa_key_import,
)
from pkcs11_check.testcases._key_use import use_of_imported_key


def _refuse(operation: str, rv: int) -> None:
    exc = CkrAssertionError(f"{operation} failed", rv, operation)
    exc.mechanism = CKM_AES_GCM
    with use_of_imported_key("EC public key"):
        raise exc


@pytest.mark.parametrize("rv", [CKR_KEY_HANDLE_INVALID, CKR_OBJECT_HANDLE_INVALID])
def test_unknown_handle_after_an_accepted_import_is_a_fault(rv: int) -> None:
    with pytest.raises(
        pytest.fail.Exception, match="accepted the EC public key with CKR_OK, but C_VerifyInit"
    ):
        _refuse("C_VerifyInit", rv)


@pytest.mark.parametrize("rv", [CKR_KEY_FUNCTION_NOT_PERMITTED, CKR_SIGNATURE_INVALID])
def test_other_answers_for_an_imported_key_stay_as_they_are(rv: int) -> None:
    with pytest.raises(CkrAssertionError):
        _refuse("C_VerifyInit", rv)


def test_the_call_names_the_function_if_the_caller_does_not() -> None:
    exc = CkrAssertionError("refused", CKR_KEY_HANDLE_INVALID)
    for text in ("but the next call does not know", "but C_VerifyInit does not know"):
        with pytest.raises(pytest.fail.Exception, match=text), use_of_imported_key("key"):
            raise exc
        exc.called = "C_VerifyInit"


def test_accepted_use_passes() -> None:
    with use_of_imported_key("EC public key"):
        pass


@pytest.mark.parametrize(
    ("module", "functions"),
    [
        (
            test_dsa_complete,
            {"_qc6b_baseline_signature", "test_fixed_dsa_even_padded_halves_rejected"},
        ),
        (test_ec_import_export, {"test_generate_export_import_verify"}),
        (
            test_key_lifecycle,
            {"test_ec_export_import_verify", "test_rsa_export_import_verify"},
        ),
        (test_object, {"test_imported_key_verifies_signature"}),
        (
            test_operation_termination,
            {"test_c_verify_terminates_after_rejected_dsa_signature"},
        ),
        (test_rsa_key_import, {"test_imported_public_key_verifies"}),
    ],
)
def test_the_tests_use_the_helper(module: ModuleType, functions: set[str]) -> None:
    users = {
        function.name
        for function in ast.walk(ast.parse(inspect.getsource(module)))
        if isinstance(function, ast.FunctionDef)
        for node in ast.walk(function)
        if isinstance(node, ast.Call) and getattr(node.func, "id", "") == "use_of_imported_key"
    }
    assert users >= functions
