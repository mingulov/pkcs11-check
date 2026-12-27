"""If a token does not say how many tries a PIN has left, no PIN is sent, and no slot is guessed.

A wrong PIN at the last try locks a token for good, and C_InitToken destroys what is on it.
"""

from __future__ import annotations

import contextlib
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.core.doctor_probe import LoginProbe, probe_login
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.api import RawPKCS11
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases import _so_login, test_so_pin
from pkcs11_check.testcases._probes import _good_logins, token_admin
from pkcs11_check.testcases._probes.session import ProbeContext
from tests.test_write_protection import SLOT, LoginToken

OK = int(ck.CKR_OK)
_FAILURES = [
    int(ck.CKR_FUNCTION_FAILED),
    int(ck.CKR_DEVICE_ERROR),
    int(ck.CKR_TOKEN_NOT_PRESENT),
    int(ck.CKR_SLOT_ID_INVALID),
]


class _Raw:
    """Its flags cannot be read. It notes each PIN and each C_InitToken."""

    def __init__(self, info: int) -> None:
        self.info, self.sent = info, []  # type: tuple[int, list[str]]

    def C_GetTokenInfo(self, _slot: int, _info: Any) -> int:  # noqa: N802
        return self.info

    def C_Login(self, *_args: Any) -> int:  # noqa: N802
        self.sent.append("C_Login")
        return int(ck.CKR_PIN_INCORRECT)

    def C_InitToken(self, *_args: Any) -> int:  # noqa: N802
        self.sent.append("C_InitToken")
        return OK

    def C_Logout(self, _sh: int) -> int:  # noqa: N802
        return OK


@pytest.fixture(autouse=True)
def _no_earlier_refusal(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_so_login, "_SO_PIN_REJECTED", False)


def _officer(raw: Any) -> None:
    _so_login.guard_so_lockout(raw, 0, explicit=True)


def _user(raw: Any) -> None:
    config = SimpleNamespace(pin=None)
    _so_login.guard_user_lockout(SimpleNamespace(raw=raw, sh=1, slot_id=0), config)


@pytest.mark.parametrize("guard", [_officer, _user])
@pytest.mark.parametrize("code", _FAILURES)
def test_the_guards_let_no_pin_through_and_record_the_failure(guard: Any, code: int) -> None:
    with pytest.raises(pytest.xfail.Exception, match="C_GetTokenInfo returned"):
        guard(_Raw(code))


@pytest.mark.parametrize("guard", [_officer, _user])
def test_a_module_without_that_function_skips_the_tests_with_a_wrong_pin(guard: Any) -> None:
    with pytest.raises(pytest.skip.Exception, match="tries left are not known"):
        guard(_Raw(int(ck.CKR_FUNCTION_NOT_SUPPORTED)))


def test_the_check_before_the_run_sends_no_so_pin(monkeypatch: pytest.MonkeyPatch) -> None:
    class Token(LoginToken):
        said: list[int] = []

        def C_GetTokenInfo(self, _slot: int, _info: Any) -> int:  # noqa: N802
            return int(ck.CKR_FUNCTION_FAILED)

        def C_Login(self, _sh: int, user: int, _pin: Any, _size: int) -> int:  # noqa: N802
            self.said.append(int(user))
            return OK

        def C_Logout(self, _sh: int) -> int:  # noqa: N802
            return OK

    token = Token(writer=OK)
    monkeypatch.setattr(RawPKCS11, "from_lib", classmethod(lambda *_a, **_k: token.raw))
    monkeypatch.setattr("pkcs11_check.raw.bootstrap.slot_positions", lambda *_a, **_k: [SLOT])
    assert probe_login(Path("m.so"), "auto", 0, b"1234", so_pin=b"87654321") == LoginProbe("ok")
    assert token.said == [int(ck.CKU_USER)]


@pytest.mark.parametrize("code", [*_FAILURES, int(ck.CKR_FUNCTION_NOT_SUPPORTED)])
def test_an_empty_so_pin_is_a_try_too(monkeypatch: pytest.MonkeyPatch, code: int) -> None:
    raw = _Raw(code)
    monkeypatch.setattr(test_so_pin, "_session_for_call", lambda _rs: contextlib.nullcontext(1))
    session = SimpleNamespace(raw=raw, sh=1, slot_id=0)
    with pytest.raises((pytest.skip.Exception, pytest.xfail.Exception)):
        for each in vars(test_so_pin).values():
            if hasattr(each, "test_so_empty_pin_must_not_fail_open"):
                each().test_so_empty_pin_must_not_fail_open(session)
    assert raw.sent == []


def _context(raw: Any) -> ProbeContext:
    return ProbeContext(raw=raw, sh=1, slot_id=0, cleanup=lambda: None, module_path="")


def test_a_probe_does_not_log_in_as_officer(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(_good_logins.OWN_SO_PIN_ENV, "87654321")
    raw = _Raw(int(ck.CKR_FUNCTION_FAILED))
    with pytest.raises(CkrAssertionError, match="CKR_FUNCTION_FAILED"):
        _good_logins.log_in_officer(_context(raw))
    assert raw.sent == []


@pytest.mark.parametrize("code", [int(ck.CKR_FUNCTION_FAILED), int(ck.CKR_BUFFER_TOO_SMALL)])
def test_a_slot_list_that_failed_names_no_slot(code: int) -> None:
    """The unwritten entry is 0, which can be the slot of a token of the user."""

    class Raw(_Raw):
        def C_GetSlotList(self, _present: int, slots: Any, count: Any) -> int:  # noqa: N802
            count._obj.value = 2
            return OK if slots is None else code

    raw = Raw(OK)
    assert token_admin._discover_slot(_context(raw)) is None


def test_a_slot_list_that_worked_names_the_first_slot() -> None:
    class Raw(_Raw):
        def C_GetSlotList(self, _present: int, slots: Any, count: Any) -> int:  # noqa: N802
            count._obj.value = 2
            if slots is not None:
                slots[0], slots[1] = 7, 0
            return OK

    assert token_admin._discover_slot(_context(Raw(OK))) == 7
