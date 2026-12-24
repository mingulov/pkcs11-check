"""A verification that accepts what it must refuse is named, not a bare assertion."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from pkcs11_check import classification
from pkcs11_check.testcases._signature_policy import require_rejected

TESTCASES = Path(__file__).parents[1] / "src" / "pkcs11_check" / "testcases"


@pytest.fixture(autouse=True)
def _clean() -> None:
    classification.clear()


def test_a_refusal_says_nothing() -> None:
    require_rejected(False, what="a changed signature", mechanism="CKM_DSA")
    assert not classification.get_records()


def test_an_acceptance_names_operation_and_mechanism() -> None:
    with pytest.raises(pytest.fail.Exception, match=r"C_Verify \(CKM_DSA\) accepted"):
        require_rejected(True, what="a changed signature", mechanism="CKM_DSA")
    (record,) = classification.get_records()
    assert (record.reason, record.kind, record.operation, record.mechanism) == (
        "accepted_invalid",
        "crypto",
        "C_Verify",
        "CKM_DSA",
    )


def _bare_forgery_asserts(path: Path) -> list[str]:
    """Asserts that expect a verify call to answer "no", directly or through a variable."""
    found = []
    for function in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if not isinstance(function, ast.FunctionDef):
            continue
        sources = {
            node.targets[0].id: ast.unparse(node.value)
            for node in ast.walk(function)
            if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name)
        }
        for node in ast.walk(function):
            if not isinstance(node, ast.Assert):
                continue
            test = node.test
            if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
                subject = test.operand
            elif (
                isinstance(test, ast.Compare)
                and isinstance(test.ops[0], (ast.Is, ast.Eq))
                and isinstance(test.comparators[0], ast.Constant)
                and test.comparators[0].value is False
            ):
                subject = test.left
            else:
                continue
            text = ast.unparse(subject)
            origin = sources.get(text, "")
            classified = f"if {text} is True" in ast.unparse(function)
            if "verify" in f"{text} {origin}".lower() and not classified:
                found.append(f"{path.name}:{node.lineno}")
    return found


def test_no_testcase_expects_a_refusal_with_a_bare_assert() -> None:
    assert [
        line
        for path in sorted(TESTCASES.rglob("test_*.py"))
        for line in _bare_forgery_asserts(path)
    ] == []
