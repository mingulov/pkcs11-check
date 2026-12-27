# ruff: noqa: N802 - the functions of a module
"""C_VerifyFinal of an HMAC right after C_VerifyInit."""

from __future__ import annotations

import hmac
from collections.abc import Iterator
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases import test_mech_state as subject
from tests._scripted_objects import ObjectStore, session

_MAC = hmac.digest(bytes(range(32)), b"", "sha256")


class _Module(ObjectStore):
    def __init__(self, fault: str = "", start: int = int(ck.CKR_OK)) -> None:
        super().__init__(fault)
        self.start = start

    def C_VerifyInit(self, *_args: Any) -> int:
        return self.start

    def C_VerifyFinal(self, _sh: int, mac: Any, size: int) -> int:
        if self.fault == "wants data":
            return int(ck.CKR_FUNCTION_FAILED)
        right = bytes(mac[:size]) == _MAC
        if self.fault == "takes any":
            right = True
        if self.fault == "takes none":
            right = False
        return int(ck.CKR_OK if right else ck.CKR_SIGNATURE_INVALID)


@pytest.fixture(autouse=True)
def _clean() -> Iterator[None]:
    classification.clear()
    yield
    classification.clear()


def _run(module: _Module, genuine: bool, offered: bool = True) -> None:
    rs = session(module)
    rs.has_mechanism_flag = lambda *_: offered
    try:
        subject.TestZeroDataFinal().test_verify_final_no_update(rs, genuine)
    finally:
        assert not module.objects


_BOTH = pytest.mark.parametrize("genuine", [True, False])


@_BOTH
def test_a_correct_module_passes(genuine: bool) -> None:
    _run(_Module(), genuine)
    assert classification.get_records() == []


@pytest.mark.parametrize(("fault", "genuine"), [("takes any", False), ("takes none", True)])
def test_a_wrong_verdict_on_the_mac_is_a_failure(fault: str, genuine: bool) -> None:
    with pytest.raises(pytest.fail.Exception):
        _run(_Module(fault), genuine)


@_BOTH
def test_a_refusal_is_at_most_a_deviation(genuine: bool) -> None:
    with pytest.raises(pytest.xfail.Exception):
        _run(_Module("wants data"), genuine)


@_BOTH
def test_a_refused_start_shows_nothing(genuine: bool) -> None:
    with pytest.raises(pytest.xfail.Exception, match="C_VerifyInit"):
        _run(_Module(start=int(ck.CKR_FUNCTION_FAILED)), genuine)


def test_without_the_mechanism_nothing_is_tried() -> None:
    with pytest.raises(pytest.skip.Exception):
        _run(_Module(), True, offered=False)
