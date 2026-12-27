"""Classification meta-tests for ckr/test_ckr_session wrong-PIN (Phase 6 C).

The wrong-PIN negative test now:
- a module that still reports a login after C_Logout -> xfail,
- wrong PIN accepted (CKR_OK) -> fail,
- CKR_PIN_INCORRECT -> pass,
- any other clean reject -> xfail.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest
from _pytest.outcomes import Failed, XFailed
from pydantic import SecretStr

from pkcs11_check.raw.types_std import (
    CKF_LOGIN_REQUIRED,
    CKF_USER_PIN_INITIALIZED,
    CKR_FUNCTION_FAILED,
    CKR_OK,
    CKR_PIN_INCORRECT,
    CKR_USER_ALREADY_LOGGED_IN,
)
from pkcs11_check.testcases.ckr import test_ckr_session as tcs

_PIN = "1234"


class _Token:
    """Takes the right PIN, and answers ``login_rv`` to every other one."""

    def __init__(self, login_rv: int) -> None:
        self.login_rv = int(login_rv)
        self.wrong_tries = 0

    def C_GetTokenInfo(self, _slot: int, info: Any) -> int:  # noqa: N802
        info._obj.flags = int(CKF_LOGIN_REQUIRED | CKF_USER_PIN_INITIALIZED)
        return int(CKR_OK)

    def C_Login(self, _sh: int, _user: int, pin: Any, length: int) -> int:  # noqa: N802
        if bytes(pin[:length]) == _PIN.encode():
            return int(CKR_OK)
        self.wrong_tries += 1
        return self.login_rv

    def C_Logout(self, _sh: int) -> int:  # noqa: N802
        return int(CKR_OK)


def _run(monkeypatch: pytest.MonkeyPatch, login_rv: int) -> None:
    monkeypatch.setattr(tcs, "_raw_open_session", lambda *_a, **_k: 7)
    monkeypatch.setattr(tcs, "close_session_quietly", lambda *_a, **_k: None)
    token = _Token(login_rv)
    session = SimpleNamespace(raw=token, sh=1, slot_id=0)
    try:
        tcs.TestLoginErrors().test_wrong_pin(session, SimpleNamespace(pin=SecretStr(_PIN)))
    finally:
        assert token.wrong_tries == 1


def test_token_state_xfails(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(XFailed):
        _run(monkeypatch, int(CKR_USER_ALREADY_LOGGED_IN))


def test_wrong_pin_accepted_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(Failed) as ei:
        _run(monkeypatch, int(CKR_OK))
    assert not isinstance(ei.value, XFailed)


def test_pin_incorrect_passes(monkeypatch: pytest.MonkeyPatch) -> None:
    _run(monkeypatch, int(CKR_PIN_INCORRECT))


def test_other_reject_xfails(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(XFailed):
        _run(monkeypatch, int(CKR_FUNCTION_FAILED))
