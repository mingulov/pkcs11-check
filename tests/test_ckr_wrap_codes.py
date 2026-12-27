"""The table of return codes names the key of a wrap or an unwrap as the standard does."""

from __future__ import annotations

import pytest

from pkcs11_check.raw.types_std import (
    CKR_KEY_HANDLE_INVALID,
    CKR_KEY_SIZE_RANGE,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_UNWRAPPING_KEY_HANDLE_INVALID,
    CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT,
    CKR_WRAPPING_KEY_TYPE_INCONSISTENT,
)
from pkcs11_check.testcases.ckr import _ckr_spec as spec

#: Codes for the key of other functions. The lists of these two functions do not have them.
_OF_OTHER_FUNCTIONS = {CKR_KEY_HANDLE_INVALID, CKR_KEY_SIZE_RANGE, CKR_KEY_TYPE_INCONSISTENT}


def _codes(expectation: spec.CkrExpectation) -> tuple[int, ...]:
    codes = expectation.spec_ckr
    return codes if isinstance(codes, tuple) else (codes,)


@pytest.mark.parametrize(
    ("table", "row", "code"),
    [
        ("CKR_KEM", "decap_key_handle_invalid", CKR_UNWRAPPING_KEY_HANDLE_INVALID),
        ("CKR_KEM", "decap_key_type_inconsistent", CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT),
        ("CKR_WRAP", "unwrap_key_type_inconsistent", CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT),
        ("CKR_WRAP", "wrap_key_type_inconsistent", CKR_WRAPPING_KEY_TYPE_INCONSISTENT),
    ],
)
def test_the_first_code_is_the_one_of_the_function(table: str, row: str, code: int) -> None:
    expectation = getattr(spec, table)[row]
    assert _codes(expectation)[0] == code
    assert code in expectation.compat_tuple


@pytest.mark.parametrize("table", ["CKR_KEM", "CKR_WRAP"])
def test_no_row_takes_a_code_that_the_list_of_the_function_lacks(table: str) -> None:
    wrong = [
        name
        for name, each in getattr(spec, table).items()
        if each.function in {"C_UnwrapKey", "C_DecapsulateKey"}
        and _OF_OTHER_FUNCTIONS & set(_codes(each))
    ]
    assert not wrong
