"""The control of the seed import test names the function that refused the imported key."""

from __future__ import annotations

import pytest

from pkcs11_check import classification
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases.security import test_pqc_seed_import as seed_import

_TEMPLATE = {"seed": "00", "value": "11"}


@pytest.mark.parametrize(
    ("param_set", "facts", "function"),
    [
        ("ML-KEM-512", {"control_use_function": "C_EncapsulateKey"}, "C_EncapsulateKey"),
        ("ML-KEM-512", {"control_use_function": None}, "C_DecapsulateKey"),
        ("ML-DSA-44", {"control_use_function": "C_SignInit"}, "C_SignInit"),
        ("ML-DSA-44", {}, "C_Verify"),
    ],
)
def test_the_function_and_the_code_are_named(
    param_set: str, facts: dict[str, object], function: str
) -> None:
    classification.clear()
    facts = {
        "control_rv": int(ck.CKR_OK),
        "control_use_rv": int(ck.CKR_DEVICE_ERROR),
        **facts,
    }
    with pytest.raises(pytest.xfail.Exception) as caught:
        seed_import._judge(facts, "C_CreateObject(x)", param_set, _TEMPLATE)
    record = classification.get_records()[-1]
    assert (record.operation, record.actual_ckr) == (function, "CKR_DEVICE_ERROR")
    assert f"{function} with it returned CKR_DEVICE_ERROR" in str(caught.value)
