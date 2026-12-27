# ruff: noqa: N802 - the functions of a module
"""The other half of an RSA pair for the recover functions, and an RSA key for a CMAC."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases import test_mech_negative, test_sign_recover
from tests._scripted_objects import ObjectStore, session

_PUBLIC, _PRIVATE = 7, 8
_OK = int(ck.CKR_OK)


class _Module(ObjectStore):
    def __init__(self, fault: str = "", answer: int = int(ck.CKR_KEY_TYPE_INCONSISTENT)) -> None:
        super().__init__(fault)
        self.answer = answer
        self.keys: list[int] = []

    def _start(self, key: int, right: bool) -> int:
        self.keys.append(key)
        if self.fault == "takes any key" or (right and self.fault != "refuses all"):
            return _OK
        return self.answer

    def C_SignRecoverInit(self, _sh: int, _mechanism: Any, key: int) -> int:
        return self._start(key, key == _PRIVATE)

    def C_VerifyRecoverInit(self, _sh: int, _mechanism: Any, key: int) -> int:
        return self._start(key, key == _PUBLIC)

    def C_SignInit(self, _sh: int, _mechanism: Any, key: int) -> int:
        return self._start(key, key not in (_PUBLIC, _PRIVATE))

    def C_Sign(self, *_args: Any) -> int:
        return _OK


@pytest.fixture(autouse=True)
def _pair(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    classification.clear()

    def of(objects: dict[int, Any]) -> tuple[int, int]:
        objects.update({_PUBLIC: {}, _PRIVATE: {}})
        return _PUBLIC, _PRIVATE

    monkeypatch.setattr(
        test_sign_recover, "gen_rsa_keypair", lambda raw, *_a, **_k: of(raw.objects)
    )
    monkeypatch.setattr(test_sign_recover, "has_function", lambda *_a: True)
    monkeypatch.setattr(
        test_mech_negative, "gen_rsa_keypair_or_xfail", lambda rs, *_a: of(rs.raw.objects)
    )
    yield
    classification.clear()


def _sign(rs: Any) -> None:
    test_sign_recover.test_recover_with_the_other_half_of_the_pair(rs, "C_SignRecoverInit")


def _verify(rs: Any) -> None:
    test_sign_recover.test_recover_with_the_other_half_of_the_pair(rs, "C_VerifyRecoverInit")


def _cmac(rs: Any) -> None:
    test_mech_negative.TestWrongKeyType().test_aes_cmac_with_rsa_key_rejected(rs)


_ALL = pytest.mark.parametrize("test", [_sign, _verify, _cmac])


def _run(test: Callable[[Any], None], module: _Module, offered: bool = True) -> None:
    rs = session(module)
    rs.has_mechanism_flag = lambda *_: offered
    try:
        test(rs)
    finally:
        assert not module.objects


@_ALL
@pytest.mark.parametrize("code", [ck.CKR_KEY_TYPE_INCONSISTENT, ck.CKR_KEY_FUNCTION_NOT_PERMITTED])
def test_a_refusal_of_the_wrong_key_passes(test: Callable[[Any], None], code: int) -> None:
    module = _Module(answer=int(code))
    _run(test, module)
    assert len(module.keys) == 2
    assert classification.get_records() == []


@_ALL
def test_a_start_with_the_wrong_key_is_a_failure(test: Callable[[Any], None]) -> None:
    with pytest.raises(pytest.fail.Exception, match="must reject"):
        _run(test, _Module("takes any key"))


@_ALL
def test_an_error_of_the_module_is_no_refusal(test: Callable[[Any], None]) -> None:
    with pytest.raises(pytest.xfail.Exception):
        _run(test, _Module(answer=int(ck.CKR_GENERAL_ERROR)))


@_ALL
def test_a_module_that_refuses_every_key_shows_nothing(test: Callable[[Any], None]) -> None:
    with pytest.raises(pytest.xfail.Exception, match="with valid input"):
        _run(test, _Module("refuses all"))


@_ALL
def test_without_the_use_nothing_is_tried(test: Callable[[Any], None]) -> None:
    with pytest.raises(pytest.skip.Exception):
        _run(test, _Module(), offered=False)
