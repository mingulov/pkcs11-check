# ruff: noqa: N802 - the functions of a module
"""An Ed25519 public key that does not decode to a point."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from pkcs11_check import classification
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases._eddsa_public_key import clear_eddsa_public_key_encoding_cache
from pkcs11_check.testcases.security import test_curve_oid_confusion as subject
from tests._scripted_objects import ObjectStore, session

_BAD = (2).to_bytes(32, "little")
_OK = int(ck.CKR_OK)


class _Module(ObjectStore):
    """Refuses the bad key at import, at the start, or as the fault says."""

    def __init__(self, fault: str = "", answer: int = int(ck.CKR_ATTRIBUTE_VALUE_INVALID)) -> None:
        super().__init__(fault)
        self.answer = answer
        self.point = b""

    def add(self, attributes: Any, out: Any, operation: str) -> int:
        bad = attributes[int(ck.CKA_EC_POINT)] == _BAD
        if self.fault == "refuses all" or (bad and not self.fault):
            return self.answer
        return super().add(attributes, out, operation)

    def C_VerifyInit(self, _sh: int, _mechanism: Any, key: int) -> int:
        self.point = self.objects[key][int(ck.CKA_EC_POINT)]
        return self.answer if self.point == _BAD and self.fault == "looks later" else _OK

    def C_Verify(self, _sh: int, data: Any, size: int, signature: Any, length: int) -> int:
        if self.point == _BAD:
            return _OK if self.fault == "verifies" else int(ck.CKR_SIGNATURE_INVALID)
        try:
            Ed25519PublicKey.from_public_bytes(self.point).verify(
                bytes(signature[:length]), bytes(data[:size])
            )
        except InvalidSignature:
            return int(ck.CKR_SIGNATURE_INVALID)
        return _OK


@pytest.fixture(autouse=True)
def _clean() -> Iterator[None]:
    classification.clear()
    clear_eddsa_public_key_encoding_cache()
    yield
    clear_eddsa_public_key_encoding_cache()
    classification.clear()


def _run(module: _Module, offered: bool = True) -> None:
    rs = session(module)
    rs.has_mechanism_flag = lambda *_: offered
    try:
        subject.TestMalformedECPoint().test_ed25519_point_that_does_not_exist(rs)
    finally:
        assert not module.objects


@pytest.mark.parametrize("code", [ck.CKR_ATTRIBUTE_VALUE_INVALID, ck.CKR_PUBLIC_KEY_INVALID])
def test_a_refused_import_passes(code: int) -> None:
    _run(_Module(answer=int(code)))
    assert classification.get_records() == []


def test_a_refusal_at_the_start_with_the_right_code_passes() -> None:
    _run(_Module("looks later", int(ck.CKR_PUBLIC_KEY_INVALID)))


def test_a_key_that_verifies_is_a_failure() -> None:
    with pytest.raises(pytest.fail.Exception):
        _run(_Module("verifies"))
    assert classification.get_records()[-1].reason == "accepted_invalid"


@pytest.mark.parametrize("fault", ["takes it", "looks later"])
def test_a_key_that_only_exists_is_a_deviation(fault: str) -> None:
    with pytest.raises(pytest.xfail.Exception):
        _run(_Module(fault, int(ck.CKR_FUNCTION_FAILED)))
    assert classification.get_records()[-1].reason == "honest_deviation"


def test_a_module_that_takes_no_key_shows_nothing() -> None:
    with pytest.raises(pytest.xfail.Exception):
        _run(_Module("refuses all"))
    assert classification.get_records()[-1].reason == "not_operational"


def test_without_the_mechanism_nothing_is_tried() -> None:
    with pytest.raises(pytest.skip.Exception):
        _run(_Module(), offered=False)
