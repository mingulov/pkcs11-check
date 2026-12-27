# ruff: noqa: N802 - the functions of a module
"""The SO sets the user PIN after a lockout: the probe and its judge together."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import nullcontext
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases import test_pin as subject
from pkcs11_check.testcases._probes import token_admin
from pkcs11_check.testcases._probes.params import _check_no_pin
from pkcs11_check.testcases._probes.session import ProbeContext

_OK = int(ck.CKR_OK)
_LOCKED = int(ck.CKF_USER_PIN_LOCKED)


class _Token:
    """Locks the user after three wrong PINs, and C_InitPIN ends that, or as the fault says."""

    def __init__(self, fault: str = "", refusal: int = 0) -> None:
        self.fault, self.refusal = fault, refusal
        self.pin = b""
        self.wrong = 0
        self.flag = False

    def C_GetSlotList(self, _present: int, slots: Any, count: Any) -> int:
        count._obj.value = 1
        if slots is not None:
            slots[0] = 0
        return _OK

    def C_InitToken(self, *_args: Any) -> int:
        return _OK

    def C_OpenSession(self, _slot: int, _flags: int, _app: Any, _notify: Any, out: Any) -> int:
        out._obj.value = 1
        return _OK

    def C_CloseSession(self, _sh: int) -> int:
        return _OK

    def C_Logout(self, _sh: int) -> int:
        return _OK

    def C_GetTokenInfo(self, _slot: int, info: Any) -> int:
        info._obj.flags = int(ck.CKF_TOKEN_INITIALIZED) | (_LOCKED if self.flag else 0)
        info._obj.ulMinPinLen, info._obj.ulMaxPinLen = 4, 32
        return _OK

    def C_InitPIN(self, _sh: int, pin: Any, size: int) -> int:
        if self.wrong and self.refusal:
            return self.refusal
        self.pin = bytes(pin[:size])
        if self.fault != "stays locked":
            self.wrong = 0
            self.flag = self.flag and self.fault == "keeps the flag"
        return _OK

    def C_Login(self, _sh: int, user: int, pin: Any, size: int) -> int:
        if user == ck.CKU_SO:
            return _OK
        if self.wrong >= 3 and self.fault != "never locks":
            return int(ck.CKR_PIN_LOCKED)
        if bytes(pin[:size]) == self.pin:
            return _OK
        self.wrong += 1
        self.flag = self.wrong >= 3 and self.fault != "never locks"
        return int(ck.CKR_PIN_INCORRECT)


@pytest.fixture(autouse=True)
def _clean() -> Iterator[None]:
    classification.clear()
    yield
    classification.clear()


@pytest.fixture
def run(capsys: Any) -> Callable[[_Token], None]:
    def go(token: _Token) -> None:
        def launch(_minted: Any, probe: str, extra: dict[str, Any], **_kw: Any) -> Any:
            _check_no_pin(extra)
            context: Any = ProbeContext(
                raw=token, sh=None, slot_id=0, cleanup=lambda: None, module_path=""
            )
            token_admin._run(context, {"probe": probe, **extra})
            return 0, capsys.readouterr().out, ""

        any_: Any = SimpleNamespace()
        subject._run_init_pin_after_lockout(
            any_, any_, _session_factory=lambda *_a, **_k: nullcontext(any_), _launch=launch
        )

    return go


@pytest.mark.parametrize("fault", ["", "stays locked"])
def test_a_token_whose_flag_is_true_passes(run: Callable[[_Token], None], fault: str) -> None:
    run(_Token(fault))
    assert classification.get_records() == []


def test_a_login_against_the_flag_is_a_contradiction(run: Callable[[_Token], None]) -> None:
    with pytest.raises(pytest.fail.Exception, match="CKF_USER_PIN_LOCKED"):
        run(_Token("keeps the flag"))
    assert classification.get_records()[-1].reason == "self_contradiction"


def test_a_refused_new_pin_is_a_deviation(run: Callable[[_Token], None]) -> None:
    with pytest.raises(pytest.xfail.Exception):
        run(_Token(refusal=int(ck.CKR_FUNCTION_FAILED)))


def test_a_token_that_never_locks_shows_nothing(run: Callable[[_Token], None]) -> None:
    with pytest.raises(pytest.skip.Exception, match="not locked"):
        run(_Token("never locks"))
