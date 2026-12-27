"""A CKA_CHECK_VALUE in the template of an import must match the key."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from pkcs11_check import classification
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases import test_attribute_enforcement as subject
from pkcs11_check.testcases._well_formed import reset_well_formed_cache
from tests._scripted_objects import Attributes, ObjectStore, session

_KCV = int(ck.CKA_CHECK_VALUE)


class _Module(ObjectStore):
    """Computes the check value itself and compares a supplied one, unless a fault says no."""

    refusal = int(ck.CKR_ATTRIBUTE_VALUE_INVALID)

    def add(self, attributes: Attributes, out: Any, operation: str) -> int:
        if self.fault == "no_import":
            return int(ck.CKR_FUNCTION_NOT_SUPPORTED)
        cipher = Cipher(algorithms.AES(attributes[int(ck.CKA_VALUE)]), modes.ECB())  # nosec B305
        right = cipher.encryptor().update(bytes(16))[:3]
        supplied = attributes.pop(_KCV, None)
        if self.fault == "refuses_all" and supplied is not None:
            return int(ck.CKR_TEMPLATE_INCONSISTENT)
        if supplied not in (None, right) and self.fault not in ("takes_all", "no_attribute"):
            return self.refusal
        if self.fault != "no_attribute":
            attributes[_KCV] = right
        return super().add(attributes, out, operation)


@pytest.fixture(autouse=True)
def _fresh() -> Iterator[None]:
    classification.clear()
    reset_well_formed_cache()
    yield
    classification.clear()
    reset_well_formed_cache()


def _run(module: _Module) -> None:
    try:
        subject.TestCheckValue().test_supplied_check_value_must_match(session(module))
    finally:
        assert module.objects == {}


def test_a_module_that_compares_passes() -> None:
    _run(_Module())
    assert classification.get_records() == []


def test_a_wrong_value_that_is_taken_is_a_failure() -> None:
    with pytest.raises(pytest.fail.Exception, match="CKA_CHECK_VALUE"):
        _run(_Module("takes_all"))
    assert classification.get_records()[-1].reason == "accepted_invalid"


def test_another_code_is_a_deviation() -> None:
    module = _Module()
    module.refusal = int(ck.CKR_TEMPLATE_INCONSISTENT)
    with pytest.raises(pytest.xfail.Exception):
        _run(module)


def test_a_module_that_refuses_the_right_value_too_is_not_called_right() -> None:
    with pytest.raises(pytest.xfail.Exception):
        _run(_Module("refuses_all"))


@pytest.mark.parametrize("fault", ["no_attribute", "no_import"])
def test_nothing_to_judge(fault: str) -> None:
    with pytest.raises(pytest.skip.Exception):
        _run(_Module(fault))
