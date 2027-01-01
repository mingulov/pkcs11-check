"""The rules for sessions: what the tests notice in a faulty module, and who is not blamed."""

from __future__ import annotations

import ctypes
from collections.abc import Callable, Iterator
from types import SimpleNamespace
from typing import Any

import pytest
from pydantic import SecretStr

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.bootstrap import login_user, open_session
from pkcs11_check.testcases import test_last_session as last
from pkcs11_check.testcases import test_operation_termination as ending
from pkcs11_check.testcases.ckr import test_ckr_session as opening
from tests._two_token_module import PINS, SLOTS, SO_PINS, TwoTokenModule
from tests.test_unnamed_refusals import outcome

SLOT = SLOTS[0]
CONFIG = SimpleNamespace(
    pin=SecretStr(PINS[SLOT].decode()), so_pin=SecretStr(SO_PINS[SLOT].decode())
)
SERIAL, CANCEL_FAILED = int(ck.CKF_SERIAL_SESSION), int(ck.CKR_OPERATION_CANCEL_FAILED)


@pytest.fixture(autouse=True)
def _clear() -> Iterator[None]:
    C.clear()
    yield
    C.clear()


class Module(TwoTokenModule):
    """One token of a correct module. ``fault`` gives it one fault; ``answer`` is a refusal."""

    def __init__(self, fault: str = "", answer: int = 0, **given: Any) -> None:
        super().__init__(**given)
        self.wrong, self.answer = fault, answer

    def _end(self, *numbers: int) -> None:
        user = self.who[SLOT]
        super()._end(*numbers)
        if self.wrong == "the login stays":
            self.who[SLOT] = user

    def C_OpenSession(  # noqa: N802
        self, slot: int, flags: int, app: Any, notify: Any, made: Any
    ) -> int:
        asked = ""
        if not flags & SERIAL:
            asked, right = "no serial flag", int(ck.CKR_SESSION_PARALLEL_NOT_SUPPORTED)
        elif not flags & int(ck.CKF_RW_SESSION) and self.who[slot] == int(ck.CKU_SO):
            asked, right = "read-only beside the SO", int(ck.CKR_SESSION_READ_WRITE_SO_EXISTS)
        if asked and self.wrong != asked:
            return right
        if asked and self.answer:
            return self.answer
        return super().C_OpenSession(slot, flags, app, notify, made)

    def C_FindObjectsInit(self, sh: int, wanted: Any, n: int) -> int:  # noqa: N802
        if n:
            return super().C_FindObjectsInit(sh, wanted, n)
        return self._start(sh, "search", list(self.objects))

    def C_SessionCancel(self, sh: int, flags: int) -> int:  # noqa: N802
        assert flags == int(ck.CKF_FIND_OBJECTS)
        if self.answer:
            return self.answer
        if self.wrong != "the search goes on":
            self.sessions[sh].active.pop("search", None)
        if self.wrong == "no search any more":
            self._start = lambda *_: int(ck.CKR_OPERATION_ACTIVE)  # type: ignore[method-assign]
        return 0


def _session(module: Module) -> Any:
    write = 0 if module._read_only else int(ck.CKF_RW_SESSION)
    sh = open_session(module, SLOT, SERIAL | write)
    login_user(module, sh, int(ck.CKU_USER), PINS[SLOT])
    return SimpleNamespace(raw=module, sh=sh, slot_id=SLOT, has_mechanism=lambda _: True)


def _verdict(module: Module, test: Callable[..., None], *args: Any) -> tuple[str, list[str]]:
    rs = _session(module)
    ended = outcome(lambda: test(rs, *args))
    return ended, [str(record.summary) for record in C.get_records()]


# --- The login ends with the last session --------------------------------------------------

CLOSING = pytest.mark.parametrize("function", ["C_CloseSession", "C_CloseAllSessions"])


@CLOSING
@pytest.mark.parametrize("read_only", [False, True])
def test_a_login_that_ends_passes(function: str, read_only: bool) -> None:
    """A token that takes no object is judged by the state of the session alone."""
    module = Module(read_only=read_only)
    test = last.test_the_login_ends_with_the_last_session
    assert _verdict(module, test, CONFIG, function) == ("pass", [])
    assert not module.sessions
    assert not module.objects


@CLOSING
def test_a_login_that_stays_fails(function: str) -> None:
    module = Module("the login stays")
    ended, told = _verdict(module, last.test_the_login_ends_with_the_last_session, CONFIG, function)
    assert ended == "fail"
    assert function in told[0]
    assert not module.objects


def test_without_a_pin_there_is_no_login() -> None:
    config = SimpleNamespace(pin=None)
    test = last.test_the_login_ends_with_the_last_session
    assert _verdict(Module(), test, config, "C_CloseSession")[0] == "skip"


# --- C_OpenSession -------------------------------------------------------------------------

_ERRORS = opening.TestOpenSessionErrors


@pytest.mark.parametrize(
    ("fault", "answer", "ended"),
    [
        ("", 0, "pass"),
        # "should return unsuccessfully": a session is a deviation and no failure.
        ("no serial flag", 0, "xfail"),
        ("no serial flag", int(ck.CKR_ARGUMENTS_BAD), "xfail"),
        ("no serial flag", 0x1234, "fail"),
    ],
)
def test_a_session_without_the_serial_flag(fault: str, answer: int, ended: str) -> None:
    module = Module(fault, answer)
    assert _verdict(module, _ERRORS().test_without_the_serial_flag)[0] == ended
    assert len(module.sessions) == 1, "a session stays open"


@pytest.mark.parametrize(
    ("fault", "answer", "ended"),
    [
        ("", 0, "pass"),
        ("read-only beside the SO", 0, "fail"),
        ("read-only beside the SO", int(ck.CKR_FUNCTION_FAILED), "xfail"),
    ],
)
def test_a_read_only_session_beside_the_officer(fault: str, answer: int, ended: str) -> None:
    module = Module(fault, answer)
    assert _verdict(module, _ERRORS().test_read_only_beside_the_security_officer, CONFIG)[0] == (
        ended
    )
    assert len(module.sessions) == 1, "a session stays open"


# --- C_SessionCancel -----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("fault", "answer", "ended"),
    [
        ("", 0, "pass"),
        ("", CANCEL_FAILED, "pass"),
        ("", int(ck.CKR_FUNCTION_NOT_SUPPORTED), "skip"),
        ("", int(ck.CKR_ARGUMENTS_BAD), "xfail"),
        ("the search goes on", 0, "fail"),
        ("no search any more", 0, "fail"),
    ],
)
def test_the_cancel_of_a_search(fault: str, answer: int, ended: str) -> None:
    module = Module(fault, answer)
    assert _verdict(module, ending.test_session_cancel_ends_a_search)[0] == ended
    assert not any(each.active for each in module.sessions.values())


class Recover:
    """C_SignRecover puts an S before the data, and C_VerifyRecover takes it away."""

    def __init__(self, fault: str = "", answer: int = 0) -> None:
        self.fault, self.answer = fault, answer
        self.active = ""
        self.cancelled = False

    def _cancel(self) -> int:
        if self.answer:
            return self.answer
        self.cancelled = True
        if self.fault != "goes on":
            self.active = ""
        return 0

    def _init(self, name: str, mechanism: Any) -> int:
        if mechanism is None:
            return self._cancel()
        if self.active:
            return int(ck.CKR_OPERATION_ACTIVE)
        self.active = name
        return 0

    def _finish(self, name: str, result: bytes, out: Any, size: Any) -> int:
        if self.active != name:
            return int(ck.CKR_OPERATION_NOT_INITIALIZED)
        if self.cancelled and self.fault == "wrong afterwards":
            result = b"?" + result[1:]
        size._obj.value = len(result)
        if out is not None:
            ctypes.memmove(out, result, len(result))
            self.active = ""
        return 0

    def C_SignRecoverInit(self, _sh: int, mechanism: Any, _key: int) -> int:  # noqa: N802
        return self._init("sign", mechanism)

    def C_VerifyRecoverInit(self, _sh: int, mechanism: Any, _key: int) -> int:  # noqa: N802
        return self._init("verify", mechanism)

    def C_SignRecover(self, _sh: int, data: Any, n: int, out: Any, size: Any) -> int:  # noqa: N802
        return self._finish("sign", b"S" + bytes(data[:n]), out, size)

    def C_VerifyRecover(  # noqa: N802
        self, _sh: int, data: Any, n: int, out: Any, size: Any
    ) -> int:
        return self._finish("verify", bytes(data[1:n]), out, size)

    def C_SessionCancel(self, _sh: int, _flags: int) -> int:  # noqa: N802
        return self._cancel()


@pytest.mark.parametrize("route", ["null-mechanism", "session-cancel"])
@pytest.mark.parametrize("function", ["C_SignRecover", "C_VerifyRecover"])
@pytest.mark.parametrize(
    ("fault", "answer", "ended"),
    [
        ("", 0, "pass"),
        ("", CANCEL_FAILED, "pass"),
        ("", int(ck.CKR_FUNCTION_NOT_SUPPORTED), "skip"),
        ("", int(ck.CKR_MECHANISM_PARAM_INVALID), "xfail"),
        ("goes on", 0, "fail"),
        ("wrong afterwards", 0, "fail"),
    ],
)
def test_the_cancel_of_a_recover_operation(
    monkeypatch: pytest.MonkeyPatch, function: str, route: str, fault: str, answer: int, ended: str
) -> None:
    monkeypatch.setattr(ending, "gen_rsa_keypair_or_xfail", lambda *_a, **_k: (1, 2))
    monkeypatch.setattr(ending, "destroy_quietly", lambda *_: None)
    module: Any = Recover(fault, answer)
    rs: Any = SimpleNamespace(
        raw=module, sh=1, has_mechanism=lambda _: True, has_mechanism_flag=lambda *_: True
    )
    test = ending.test_cancel_of_a_recover_operation
    assert outcome(lambda: test(rs, "3.0", function, route)) == ended
    assert not module.active
    if route == "null-mechanism":
        assert outcome(lambda: test(rs, "2.40", function, route)) == "skip"
