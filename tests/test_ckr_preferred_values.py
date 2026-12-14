"""Catalog declared-value regressions; pure checker calls, no module needed.

A row whose declared code is missing from its own compat tuple makes
compat mode report a nonspec finding for the row's stated value. The
read-only row is pinned here.
"""

from __future__ import annotations

import pytest

from pkcs11_check import classification
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases.ckr import _ckr_spec as spec


def _attempt_outcome(row: spec.CkrExpectation, actual: int, strict: bool) -> str:
    """Run one row assertion; map the pytest signal to an outcome word."""
    try:
        spec.assert_ckr(row, actual, strict)
    except pytest.xfail.Exception:
        return "xfail"
    except pytest.fail.Exception:
        return "fail"
    return "returned"


def _observe(row: spec.CkrExpectation, actual: int, strict: bool) -> tuple[str, list[str]]:
    """Observe one assertion: (outcome, recorded reasons), registry left clean."""
    classification.clear()
    try:
        outcome = _attempt_outcome(row, actual, strict)
        reasons = [entry.reason for entry in classification.get_records()]
    finally:
        classification.clear()
    return outcome, reasons


_DECLARED_ROWS = [
    pytest.param(
        spec.CKR_WRAP_AUTH["unwrap_auth_attribute_type_invalid"],
        ck.CKR_ATTRIBUTE_TYPE_INVALID,
        id="type",
    ),
    pytest.param(
        spec.CKR_DECRYPT["encrypted_data_invalid"],
        ck.CKR_ENCRYPTED_DATA_LEN_RANGE,
        id="alternative",
    ),
]


@pytest.mark.parametrize("strict", [False, True], ids=("compat", "strict"))
@pytest.mark.parametrize(("row", "actual"), _DECLARED_ROWS)
def test_declared_code_returns_cleanly(row: spec.CkrExpectation, actual: int, strict: bool) -> None:
    accepted = row.spec_ckr if isinstance(row.spec_ckr, tuple) else (row.spec_ckr,)
    assert actual in accepted
    assert _observe(row, actual, strict) == ("returned", [])


def test_declared_read_only_code_returns_cleanly_strict() -> None:
    # Strict dispatch checks the declared list and already returns cleanly;
    # the compat arm passes plain in the test below since the S116 fix.
    row = spec.CKR_WRAP_AUTH["unwrap_auth_attribute_read_only"]
    assert _observe(row, int(ck.CKR_ATTRIBUTE_READ_ONLY), True) == ("returned", [])


def test_read_only_declared_value_not_nonspec_in_compat() -> None:
    row = spec.CKR_WRAP_AUTH["unwrap_auth_attribute_read_only"]
    assert _observe(row, int(ck.CKR_ATTRIBUTE_READ_ONLY), False) == ("returned", [])


@pytest.mark.parametrize("strict", [False, True], ids=("compat", "strict"))
def test_undeclared_code_still_reported(strict: bool) -> None:
    row = spec.CKR_WRAP_AUTH["unwrap_auth_attribute_read_only"]
    expected = ("fail", ["self_contradiction"]) if strict else ("xfail", ["nonspec_reject"])
    assert _observe(row, int(ck.CKR_FUNCTION_FAILED), strict) == expected
