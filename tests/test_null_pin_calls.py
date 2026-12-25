"""C_InitPIN and C_InitToken with a NULL argument: the NULL is the only thing to refuse.

The token here looks at the login, the open sessions and the PIN first, as a correct one may. It
counts wrong PINs. A probe that sends one, or that leaves the token with another user PIN, could
lock a real token.
"""

from __future__ import annotations

import contextlib
import io
from collections.abc import Callable, Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import pytest
from pydantic import SecretStr

from pkcs11_check import classification as C  # noqa: N812 - existing classification convention
from pkcs11_check.core import changed_pins
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases import _changed_pin, _so_login
from pkcs11_check.testcases._probes import ffi_null_pointer as probe
from pkcs11_check.testcases._probes.session import ProbeContext
from pkcs11_check.testcases.security import test_ffi_null_pointer as subject

OK = int(ck.CKR_OK)
USER, OFFICER = int(ck.CKU_USER), int(ck.CKU_SO)
PIN, SO_PIN = b"739182", b"56785678"
INIT_PIN = subject.TestNullPinBuffer.test_init_pin_null_with_length
NULL_PIN = subject.TestNullInitToken.test_init_token_null_pin
NULL_LABEL = subject.TestNullInitToken.test_init_token_null_label
every_call = pytest.mark.parametrize(
    "test", [INIT_PIN, NULL_PIN, NULL_LABEL], ids=lambda test: test.__name__
)


CRASH = -11


class CrashError(Exception):
    """The process of the probe ended in the call."""


class Token:
    """Answers ``answer`` to a NULL that it reaches, and forgets the user PIN if that is CKR_OK."""

    def __init__(self, answer: int, *, so_pin: bytes = SO_PIN, reader: bool = False) -> None:
        self.answer = int(answer)
        self.pins: dict[int, bytes | None] = {USER: PIN, OFFICER: so_pin}
        self.reader = reader
        self.sessions, self.next = {1}, 2
        self.who: int | None = None
        #: The role of each login with a wrong PIN, and of each with none.
        self.wrong: list[int] = []
        self.empty: list[int] = []
        self.reached: list[str] = []
        self.keeps_history = False
        self.has_officer = True
        self.asks_for_login = True

    def _null(self, function: str) -> int:
        self.reached.append(function)
        if self.answer == CRASH:
            raise CrashError
        if self.answer == OK:
            self.pins[USER] = None
        return self.answer

    def C_GetTokenInfo(self, _slot: int, info: Any) -> int:  # noqa: N802
        info._obj.flags = int(ck.CKF_PROTECTED_AUTHENTICATION_PATH) if self.reader else 0
        return OK

    def C_OpenSession(self, _slot: int, _flags: int, _a: Any, _n: Any, new: Any) -> int:  # noqa: N802
        new._obj.value = self.next
        self.sessions.add(self.next)
        self.next += 1
        return OK

    def C_CloseSession(self, sh: int) -> int:  # noqa: N802
        if sh not in self.sessions:
            return int(ck.CKR_SESSION_HANDLE_INVALID)
        self.sessions.remove(sh)
        self.who = self.who if self.sessions else None
        return OK

    def C_Logout(self, _sh: int) -> int:  # noqa: N802
        self.who = None
        return OK

    def C_Login(self, sh: int, role: int, pin: Any, length: int) -> int:  # noqa: N802
        if sh not in self.sessions:
            return int(ck.CKR_SESSION_HANDLE_INVALID)
        if role == OFFICER and not self.has_officer:
            return int(ck.CKR_USER_TYPE_INVALID)
        if pin is None:
            self.empty.append(role)
            return int(ck.CKR_ARGUMENTS_BAD)
        if bytes(pin[:length]) != self.pins[role]:
            self.wrong.append(role)
            return int(ck.CKR_PIN_INCORRECT)
        self.who = role
        return OK

    def C_InitPIN(self, _sh: int, pin: Any, length: int) -> int:  # noqa: N802
        if self.asks_for_login and self.who != OFFICER:
            return int(ck.CKR_USER_NOT_LOGGED_IN)
        if pin is None:
            return self._null("C_InitPIN")
        if self.keeps_history:
            return int(ck.CKR_PIN_INVALID)
        self.pins[USER] = bytes(pin[:length])
        return OK

    def C_InitToken(self, _slot: int, pin: Any, length: int, label: Any) -> int:  # noqa: N802
        if self.sessions:
            return int(ck.CKR_SESSION_EXISTS)
        if pin is not None and bytes(pin[:length]) != self.pins[OFFICER]:
            self.wrong.append(OFFICER)
            return int(ck.CKR_PIN_INCORRECT)
        assert pin is None or label is None
        return self._null("C_InitToken")


@pytest.fixture(autouse=True)
def _fresh(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[None]:
    monkeypatch.setattr(changed_pins, "_stopped", None)
    monkeypatch.setattr(_so_login, "_SO_PIN_REJECTED", False)
    monkeypatch.setenv(changed_pins.FOLDER_ENV, str(tmp_path))
    C.clear()
    yield
    C.clear()


@pytest.fixture
def verdict(monkeypatch: pytest.MonkeyPatch) -> Callable[[Any, Token], str]:
    def run(test: Any, token: Token) -> str:
        def run_probe(_name: str, params: dict[str, Any], **given: Any) -> SimpleNamespace:
            for name, pin in zip(
                ("_P11CHECK_OWN_PIN", "_P11CHECK_OWN_SO_PIN"), given["pins_after"], strict=True
            ):
                monkeypatch.setenv(name, pin or "")
            ctx = ProbeContext(cast(Any, token), 1, 0, lambda: None, "m")
            token.sessions = {1}
            out, code = io.StringIO(), 0
            with contextlib.redirect_stdout(out):
                try:
                    probe._main(ctx, params)
                except CrashError:
                    code = CRASH
            assert PIN.decode() not in out.getvalue() and SO_PIN.decode() not in out.getvalue()
            return SimpleNamespace(returncode=code, stdout=out.getvalue(), stderr="")

        monkeypatch.setattr(_changed_pin, "run_probe", run_probe)
        config = SimpleNamespace(
            module="m", slot=0, pin=SecretStr(PIN.decode()), so_pin=SecretStr(SO_PIN.decode())
        )
        try:
            test(None, config)
        except pytest.skip.Exception:
            return "skip"
        except pytest.xfail.Exception:  # before the failure, which is its base class
            return "xfail"
        except (pytest.fail.Exception, CkrAssertionError):
            return "fail"
        return "pass"

    return run


@every_call
def test_a_refused_null_passes_and_costs_no_try(verdict: Any, test: Any) -> None:
    token = Token(ck.CKR_ARGUMENTS_BAD)
    assert verdict(test, token) == "pass"
    assert len(token.reached) == 1 and token.wrong == []
    assert token.pins[USER] == PIN and token.who is None


@every_call
def test_an_accepted_null_fails_and_the_user_gets_the_pin_back(verdict: Any, test: Any) -> None:
    token = Token(OK)
    assert verdict(test, token) == "fail"
    assert C.get_records()[-1].reason == "accepted_invalid"
    assert token.pins[USER] == PIN and token.wrong == []
    assert changed_pins.why_stopped() is None


@every_call
def test_the_run_ends_if_the_user_does_not_get_the_pin_back(verdict: Any, test: Any) -> None:
    token = Token(OK)
    token.keeps_history = True
    assert verdict(test, token) == "fail"
    assert changed_pins.why_stopped() is not None


@pytest.mark.parametrize("test", [INIT_PIN, NULL_LABEL], ids=lambda test: test.__name__)
def test_a_wrong_so_pin_is_sent_once_and_the_null_not_at_all(verdict: Any, test: Any) -> None:
    token = Token(ck.CKR_ARGUMENTS_BAD, so_pin=b"another one")
    assert verdict(test, token) == "skip"
    assert token.wrong == [OFFICER] and token.reached == []
    assert _so_login.so_pin_refused() and changed_pins.why_stopped() is None


@pytest.mark.parametrize("test", [INIT_PIN, NULL_LABEL], ids=lambda test: test.__name__)
def test_no_pin_goes_to_a_token_that_takes_it_at_its_reader(verdict: Any, test: Any) -> None:
    token = Token(ck.CKR_ARGUMENTS_BAD, reader=True)
    assert verdict(test, token) == "skip"
    assert token.reached == [] and token.who is None and token.wrong == []


@pytest.mark.parametrize(
    ("test", "answer", "expected"),
    [
        (INIT_PIN, ck.CKR_ARGUMENTS_BAD, "xfail"),  # the token asks for the login first
        (NULL_LABEL, ck.CKR_PIN_INCORRECT, "xfail"),
        (NULL_LABEL, ck.CKR_ARGUMENTS_BAD, "pass"),
        (NULL_LABEL, ck.CKR_OK, "fail"),
    ],
)
def test_a_token_without_an_officer_gets_the_call_all_the_same(
    verdict: Any, test: Any, answer: int, expected: str
) -> None:
    token = Token(answer)
    token.has_officer = False
    assert verdict(test, token) == expected
    if expected == "xfail":
        assert C.get_records()[-1].reason == "not_operational"


@pytest.mark.parametrize("answer", [OK, CRASH])
def test_a_null_pin_taken_without_the_login_fails(verdict: Any, answer: int) -> None:
    token = Token(answer, so_pin=b"another one")
    token.asks_for_login = False
    assert verdict(INIT_PIN, token) == "fail"
    assert token.wrong.count(OFFICER) == 1  # also not again after the crash
    assert _so_login.so_pin_refused()
    assert (changed_pins.why_stopped() is not None) == (answer == OK)


@pytest.mark.parametrize(
    ("test", "answer", "expected"),
    [
        (INIT_PIN, ck.CKR_USER_NOT_LOGGED_IN, "xfail"),
        (INIT_PIN, ck.CKR_PIN_INVALID, "pass"),
        (NULL_PIN, ck.CKR_PIN_INCORRECT, "pass"),
        (NULL_LABEL, ck.CKR_PIN_INCORRECT, "xfail"),
        # Another program may have a session with the token.
        (NULL_LABEL, ck.CKR_SESSION_EXISTS, "pass"),
        (NULL_LABEL, 0x1234, "fail"),
    ],
)
def test_only_the_codes_for_the_null_fit(
    verdict: Any, test: Any, answer: int, expected: str
) -> None:
    assert verdict(test, Token(answer)) == expected
