"""A skip after a refusal must look at the code, and an own error is never the right refusal."""

from __future__ import annotations

import ast
import importlib
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.raw.types_std import (
    CKR_CURVE_NOT_SUPPORTED,
    CKR_DEVICE_ERROR,
    CKR_GENERAL_ERROR,
    CKR_OK,
)
from pkcs11_check.testcases.conftest import skip_refused

TESTCASES = Path(__file__).parents[1] / "src/pkcs11_check/testcases"

#: Calls that look at the code, or end the test before the skip.
_JUDGES = (
    "classify",
    "fail",
    "grade",
    "is_known_error",
    "is_refusal_without_a_reason",
    "judge",
    "reject",
    "require",
    "skip_if",
    "skip_refused",
)


def _names_ok(node: ast.AST) -> bool:
    return any(isinstance(n, ast.Name) and n.id == "CKR_OK" for n in ast.walk(node))


def _called(node: ast.AST) -> str:
    return ast.unparse(node.func) if isinstance(node, ast.Call) else ""


def _blind_skips(source: str) -> list[int]:
    """Lines of ``if rv != CKR_OK: pytest.skip(...)`` where nothing looks at the code."""
    found = []
    for node in ast.walk(ast.parse(source)):
        if not (
            isinstance(node, ast.If)
            and isinstance(node.test, ast.Compare)
            and isinstance(node.test.ops[0], ast.NotEq)
            and _names_ok(node.test.comparators[0])
        ):
            continue
        for statement in node.body:
            calls = [_called(n) for n in ast.walk(statement)]
            if any(judge in call for call in calls for judge in _JUDGES):
                break
            if isinstance(statement, ast.If | ast.Raise):
                break
            if "pytest.skip" in calls:
                found.append(node.lineno)
                break
    return found


def test_the_scan_sees_a_blind_skip() -> None:
    blind = "if rv != CKR_OK:\n    pytest.skip(f'refused: {rv}')\n"
    assert _blind_skips(blind) == [1]
    assert _blind_skips(blind.replace("CKR_OK", "int(CKR_OK)")) == [1]
    assert not _blind_skips("if rv != CKR_OK:\n    classify_refusal(rv)\n    pytest.skip('x')\n")


def test_no_skip_after_a_refusal_that_nobody_looked_at() -> None:
    blind = [
        f"{path.relative_to(TESTCASES)}:{line}"
        for path in sorted(TESTCASES.rglob("*.py"))
        for line in _blind_skips(path.read_text(encoding="utf-8"))
    ]
    assert not blind, "use skip_refused() or judge_valid_start(): " + ", ".join(blind)


@pytest.mark.parametrize(
    ("rv", "outcome"),
    [
        (0x1234, pytest.fail.Exception),
        (CKR_DEVICE_ERROR, pytest.xfail.Exception),
        (CKR_GENERAL_ERROR, pytest.xfail.Exception),
        (0x80000010, pytest.xfail.Exception),
        (CKR_CURVE_NOT_SUPPORTED, pytest.skip.Exception),
        (CKR_OK, pytest.skip.Exception),
    ],
)
def test_skip_refused(rv: int, outcome: Any) -> None:
    with pytest.raises(outcome):
        skip_refused(int(rv), "not supported", label="a setup call", operation="C_GenerateKey")


@pytest.mark.parametrize(
    ("module", "name"),
    [
        ("security.test_aes_keywrap_pad_overflow", "_ENCRYPT_REJECT_RVS"),
        ("security.test_derive_value_len", "_REFUSALS"),
        ("security.test_ec_missing_params", "_CURVELESS_REJECT_RVS"),
        ("security.test_error_path_kwp", "_KW_KWP_REJECT_RVS"),
        ("security.test_mldsa_missing_param_set", "_PARAMLESS_REJECT_RVS"),
        ("security.test_operation_state_uaf", "_COMPLETION_REJECT_RVS"),
        ("security.test_operation_state_uaf", "_RSA_DECRYPT_REJECT_RVS"),
        ("security.test_random_length_truncation", "_GENRAND_REJECT_RVSS"),
        ("security.test_random_length_truncation", "_SEEDRAND_REJECT_RVSS"),
        ("security.test_secret_key_value_len", "_VALUE_LEN_REJECT_RVS"),
        ("wycheproof.test_wycheproof_mlkem", "_IMPORT_REJECT_RVS"),
    ],
)
def test_an_error_of_the_module_is_not_the_right_refusal(module: str, name: str) -> None:
    codes = getattr(importlib.import_module(f"pkcs11_check.testcases.{module}"), name)
    assert not {CKR_GENERAL_ERROR, CKR_DEVICE_ERROR} & set(codes)
