"""The tests about a second login, or a login after a logout, check the module.

A scripted token with one login state for all sessions stands in for it. The session of the
test is logged in, as the fixture leaves it. A correct token passes; each fault is reported.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest
from _pytest.outcomes import Failed, Skipped, XFailed

from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKF_LOGIN_REQUIRED,
    CKR_ARGUMENTS_BAD,
    CKR_OK,
    CKR_PIN_INCORRECT,
    CKR_SESSION_COUNT,
    CKR_SESSION_READ_ONLY_EXISTS,
    CKR_USER_ALREADY_LOGGED_IN,
    CKR_USER_ANOTHER_ALREADY_LOGGED_IN,
    CKR_USER_NOT_LOGGED_IN,
    CKR_USER_TYPE_INVALID,
    CKS_RO_PUBLIC_SESSION,
    CKS_RO_USER_FUNCTIONS,
    CKS_RW_PUBLIC_SESSION,
    CKS_RW_SO_FUNCTIONS,
    CKS_RW_USER_FUNCTIONS,
    CKU_SO,
    CKU_USER,
)
from pkcs11_check.testcases import (
    _so_login,
    test_access_levels,
    test_pin,
    test_so_pin,
    test_v30_session,
)
from pkcs11_check.testcases import test_session_state_machine as machine
from pkcs11_check.testcases.ckr import test_ckr_session

OWN = 1
PINS = {int(CKU_USER): b"1234", int(CKU_SO): b"5678"}


class Token:
    """``fault`` names one wrong behaviour; ``required`` is CKF_LOGIN_REQUIRED."""

    def __init__(self, *, fault: str = "", required: bool = True) -> None:
        self.fault = fault
        self.required = required
        self.who: int | None = int(CKU_USER)  # the fixture logged in
        self.writable = {OWN: True}
        self.opened = OWN
        self.logins: list[tuple[int, bytes, int]] = []

    def open(self, _raw: Any, _slot: int, flags: int) -> int:
        self.opened += 1
        self.writable[self.opened] = bool(flags & 2)
        return self.opened

    def close(self, _raw: Any, sh: int) -> None:
        self.writable.pop(sh, None)

    def _answer(self, user: int, pin: bytes) -> int:
        if self.who is not None:
            if self.fault == "second-login-accepted":
                self.who = user
                return int(CKR_OK)
            same = self.who == user
            if self.fault == "wrong-code":
                same = not same
            if self.fault == "login-lost":
                self.who = None
            return int(CKR_USER_ALREADY_LOGGED_IN if same else CKR_USER_ANOTHER_ALREADY_LOGGED_IN)
        if not self.required:
            return int(CKR_OK)
        if pin != PINS[user]:
            if self.fault == "wrong-pin-accepted":
                self.who = user
                return int(CKR_OK)
            if self.fault == "wrong-code":
                return int(CKR_ARGUMENTS_BAD)
            return int(CKR_PIN_INCORRECT)
        self.who = user
        return int(CKR_OK)

    def C_Login(self, sh: int, user: int, pin: Any, length: int) -> int:  # noqa: N802
        assert sh in self.writable
        value = bytes(pin[:length]) if pin is not None else b""
        if user == CKU_SO and not all(self.writable.values()):
            rv = int(CKR_SESSION_READ_ONLY_EXISTS)
        else:
            rv = self._answer(int(user), value)
        self.logins.append((int(user), value, rv))
        return rv

    def C_Logout(self, sh: int) -> int:  # noqa: N802
        assert sh in self.writable
        if self.who is None:
            return int(CKR_USER_NOT_LOGGED_IN)
        if self.fault != "logout-does-nothing":
            self.who = None
        return int(CKR_OK)

    def C_GetSessionInfo(self, sh: int, ref: Any) -> int:  # noqa: N802
        rw = self.writable[sh]
        if not self.required:  # such a token may read as logged in at any time
            state = CKS_RW_USER_FUNCTIONS if rw else CKS_RO_USER_FUNCTIONS
        elif self.who == CKU_SO:
            state = CKS_RW_SO_FUNCTIONS
        elif self.who == CKU_USER:
            state = CKS_RW_USER_FUNCTIONS if rw else CKS_RO_USER_FUNCTIONS
        else:
            state = CKS_RW_PUBLIC_SESSION if rw else CKS_RO_PUBLIC_SESSION
        ref._obj.state = int(state)
        ref._obj.flags = 6 if rw else 4
        return int(CKR_OK)

    def C_GetTokenInfo(self, _slot: int, ref: Any) -> int:  # noqa: N802
        ref._obj.flags = int(CKF_LOGIN_REQUIRED) if self.required else 0
        ref._obj.ulMaxSessionCount = 0
        return int(CKR_OK)


CONFIG = SimpleNamespace(
    pin=SimpleNamespace(get_secret_value=lambda: "1234"),
    so_pin=SimpleNamespace(get_secret_value=lambda: "5678"),
)


def run(
    monkeypatch: pytest.MonkeyPatch, cls: type, name: str, token: Token, config: Any = CONFIG
) -> None:
    for module in (
        machine,
        test_access_levels,
        test_pin,
        test_so_pin,
        test_v30_session,
        test_ckr_session,
        _so_login,
    ):
        for attr, value in (
            ("raw_open_session", token.open),
            ("open_session", token.open),
            ("_raw_open_session", token.open),
            ("close_session_quietly", token.close),
        ):
            if hasattr(module, attr):
                monkeypatch.setattr(module, attr, value)
    monkeypatch.setattr(_so_login, "_SO_PIN_REJECTED", False)
    for module in (machine, test_v30_session):
        monkeypatch.setattr(module, "gen_aes_key_or_xfail", lambda *_a, **_k: 41)
        monkeypatch.setattr(module, "destroy_quietly", lambda *_a: None)
    rs = SimpleNamespace(raw=token, sh=OWN, slot_id=0, has_mechanism=lambda _n: True)
    getattr(cls(), name)(rs, config)


USER_AGAIN = [
    (machine.TestLoginConflicts, "test_user_login_via_second_session_rejected"),
    (test_ckr_session.TestLoginErrors, "test_already_logged_in"),
]
AFTER_LOGOUT = [
    (machine.TestLoginStateTransitions, "test_login_user_enables_private_access"),
    (machine.TestLoginStateTransitions, "test_login_logout_login_cycle"),
    (machine.TestROvsRWSessionState, "test_ro_session_can_login_user"),
    (machine.TestSOLoginState, "test_so_logout_returns_to_public"),
    (test_v30_session.TestLoginLogoutCycle, "test_normal_login_logout"),
]
WRONG_PIN = [
    (test_ckr_session.TestLoginErrors, "test_wrong_pin"),
    (test_pin.TestWrongPIN, "test_empty_pin_rejected"),
    (test_pin.TestWrongPIN, "test_wrong_pin_does_not_reveal_objects"),
    (test_pin.TestPINEdgeCases, "test_very_long_pin"),
    (test_pin.TestPINEdgeCases, "test_unicode_pin"),
    (test_pin.TestPINEdgeCases, "test_null_bytes_in_pin"),
    (test_so_pin.TestSOLogin, "test_so_login_wrong_pin"),
]


def ids(cases: list[tuple[type, str]]) -> list[str]:
    return [name for _, name in cases]


@pytest.fixture(autouse=True)
def _no_objects(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(test_pin, "find_objects", lambda *_a: [], raising=False)


@pytest.mark.parametrize(
    ("cls", "name"),
    USER_AGAIN + AFTER_LOGOUT + WRONG_PIN,
    ids=ids(USER_AGAIN + AFTER_LOGOUT + WRONG_PIN),
)
def test_a_correct_token_passes_and_the_module_is_asked(
    monkeypatch: pytest.MonkeyPatch, cls: type, name: str
) -> None:
    token = Token()
    run(monkeypatch, cls, name, token)
    assert token.logins, "no C_Login: the test checked nothing"


@pytest.mark.parametrize(("cls", "name"), USER_AGAIN, ids=ids(USER_AGAIN))
@pytest.mark.parametrize(
    ("fault", "outcome"),
    [("second-login-accepted", Failed), ("wrong-code", XFailed), ("login-lost", Failed)],
)
def test_a_wrong_answer_to_a_second_login_is_reported(
    monkeypatch: pytest.MonkeyPatch, cls: type, name: str, fault: str, outcome: type
) -> None:
    with pytest.raises(outcome) as caught:
        run(monkeypatch, cls, name, Token(fault=fault))
    assert caught.type is outcome


@pytest.mark.parametrize(("cls", "name"), AFTER_LOGOUT, ids=ids(AFTER_LOGOUT))
def test_a_logout_that_keeps_the_login_is_not_a_pass(
    monkeypatch: pytest.MonkeyPatch, cls: type, name: str
) -> None:
    with pytest.raises((Failed, XFailed)):
        run(monkeypatch, cls, name, Token(fault="logout-does-nothing"))


@pytest.mark.parametrize(("cls", "name"), WRONG_PIN, ids=ids(WRONG_PIN))
def test_an_accepted_wrong_pin_fails_and_the_login_is_restored(
    monkeypatch: pytest.MonkeyPatch, cls: type, name: str
) -> None:
    token = Token(fault="wrong-pin-accepted")
    with pytest.raises(Failed) as caught:
        run(monkeypatch, cls, name, token)
    assert caught.type is Failed
    assert token.who == CKU_USER


# CKF_LOGIN_REQUIRED is about the user: it excuses no wrong SO PIN (see the count tests).
ALL = USER_AGAIN + AFTER_LOGOUT + [t for t in WRONG_PIN if t[0] is not test_so_pin.TestSOLogin]


@pytest.mark.parametrize(("cls", "name"), ALL, ids=ids(ALL))
def test_a_token_without_login_gets_no_finding(
    monkeypatch: pytest.MonkeyPatch, cls: type, name: str
) -> None:
    try:
        run(monkeypatch, cls, name, Token(required=False))
    except Skipped:
        pass


NEEDS_PIN = (
    USER_AGAIN
    + AFTER_LOGOUT
    + [
        (test_access_levels.TestUserSessionCapabilities, "test_user_cannot_login_as_so"),
        (test_so_pin.TestSOLogin, "test_user_and_so_cannot_coexist"),
    ]
)


@pytest.mark.parametrize(("cls", "name"), NEEDS_PIN, ids=ids(NEEDS_PIN))
def test_no_user_pin_is_a_skip_without_any_login(
    monkeypatch: pytest.MonkeyPatch, cls: type, name: str
) -> None:
    token = Token()
    token.who = None
    with pytest.raises(Skipped):
        run(monkeypatch, cls, name, token, SimpleNamespace(pin=None, so_pin=CONFIG.so_pin))
    assert token.logins == []


@pytest.mark.parametrize(
    ("cls", "name"),
    [
        (machine.TestROvsRWSessionState, "test_so_login_requires_rw_session"),
        (test_access_levels.TestSOOnROSession, "test_so_login_rejected_on_ro_session"),
    ],
)
def test_so_on_a_read_only_session_is_asked_with_nobody_logged_in(
    monkeypatch: pytest.MonkeyPatch, cls: type, name: str
) -> None:
    class Strict(Token):
        def C_Login(self, sh: int, user: int, pin: Any, length: int) -> int:  # noqa: N802
            if self.who is not None:  # a module may name the other user first
                return int(CKR_USER_ANOTHER_ALREADY_LOGGED_IN)
            return super().C_Login(sh, user, pin, length)

    run(monkeypatch, cls, name, Strict())


def test_a_token_without_a_user_type_is_a_skip_not_a_finding(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class NoUsers(Token):
        def C_Login(self, *_a: Any) -> int:  # noqa: N802
            return int(CKR_USER_TYPE_INVALID)

    with pytest.raises(Skipped):
        run(monkeypatch, *USER_AGAIN[1], NoUsers(required=False))


def test_the_wrong_pin_runs_in_the_only_session(monkeypatch: pytest.MonkeyPatch) -> None:
    def no_more(*_a: Any) -> int:
        raise CkrAssertionError("no session", int(CKR_SESSION_COUNT))

    token = Token()
    token.open = no_more  # type: ignore[method-assign]
    run(monkeypatch, *WRONG_PIN[0], token)
    assert [rv for _, _, rv in token.logins] == [int(CKR_PIN_INCORRECT), int(CKR_OK)]
    assert token.who == CKU_USER
