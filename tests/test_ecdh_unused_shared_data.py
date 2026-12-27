"""Shared data for ECDH without a derivation function: the standard allows none."""

from __future__ import annotations

from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases import test_ec_known_answers as subject
from tests._scripted_objects import ObjectStore, parse, session

SECRET = bytes.fromhex(subject.RFC5903["secp256r1"][2])


@pytest.fixture(autouse=True)
def _fresh() -> Iterator[None]:
    classification.clear()
    yield
    classification.clear()


class _Module(ObjectStore):
    refusal = int(ck.CKR_MECHANISM_PARAM_INVALID)

    def C_DeriveKey(  # noqa: N802
        self, _sh: int, mechanism: Any, _base: int, template: Any, count: int, out: Any
    ) -> int:
        given = ck.CK_ECDH1_DERIVE_PARAMS.from_address(mechanism._obj.pParameter)
        assert given.kdf == ck.CKD_NULL
        value = SECRET
        if given.ulSharedDataLen or self.fault == "refuses all":
            if self.fault == "mixes":
                value = bytes(32)
            elif self.fault != "ignores":
                return self.refusal
        return self.add(parse(template, count) | {int(ck.CKA_VALUE): value}, out, "C_DeriveKey")


def _run(fault: str = "", refusal: int = int(ck.CKR_MECHANISM_PARAM_INVALID)) -> None:
    module = _Module(fault)
    module.refusal = refusal
    config = SimpleNamespace(key_inject="auto", slot=0)
    try:
        subject.test_shared_data_without_a_key_derivation_function(session(module), config)
    finally:
        assert not module.objects


@pytest.mark.parametrize("refusal", [ck.CKR_MECHANISM_PARAM_INVALID, ck.CKR_ARGUMENTS_BAD])
def test_every_clean_refusal_is_right(refusal: int) -> None:
    _run(refusal=int(refusal))
    assert not classification.get_records()


@pytest.mark.parametrize(
    ("fault", "outcome", "reason"),
    [
        ("ignores", pytest.xfail.Exception, "honest_deviation"),
        ("mixes", pytest.fail.Exception, "wrong_result"),
        ("refuses all", pytest.xfail.Exception, "not_operational"),
    ],
)
def test_the_other_answers(fault: str, outcome: type[BaseException], reason: str) -> None:
    with pytest.raises(outcome):
        _run(fault)
    assert classification.get_records()[-1].reason == reason


def test_an_error_of_the_module_is_no_proof() -> None:
    with pytest.raises(pytest.xfail.Exception):
        _run(refusal=int(ck.CKR_DEVICE_ERROR))


def test_no_ecdh_no_test() -> None:
    rs = session(_Module())
    rs.has_mechanism = lambda _name: False
    with pytest.raises(pytest.skip.Exception):
        subject.test_shared_data_without_a_key_derivation_function(rs, SimpleNamespace())
