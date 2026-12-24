"""A token that needs a login is tested without a PIN as far as that goes.

What ends for want of a login is skipped, with one reason. Everything else keeps its
verdict: a fault, a wrong use of the code, and every refusal while a PIN is configured.
"""

from __future__ import annotations

import ast
import ctypes
import sys
from collections.abc import Callable, Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812 - existing classification convention
from pkcs11_check import testcases
from pkcs11_check.cli import doctor_cmd, test_cmd
from pkcs11_check.cli.app import app
from pkcs11_check.config import P11TestConfig
from pkcs11_check.core import preflight
from pkcs11_check.core.doctor_probe import LoginProbe
from pkcs11_check.core.preflight import CapabilityManifest
from pkcs11_check.raw import known_state, without_login
from pkcs11_check.raw import rv as raw_rv
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.bootstrap import open_session
from pkcs11_check.raw.recipes import create_object
from pkcs11_check.raw.rv import CkrAssertionError, expect_rv, last_call
from pkcs11_check.testcases._login_state import skip_if_a_login_is_wanted
from pkcs11_check.testcases._probes import runner, session
from pkcs11_check.testcases._probes.runner import run_probe
from pkcs11_check.testcases._subprocess_result import assert_subprocess_completed
from pkcs11_check.testcases.conftest import classify_negative_rv
from tests._plain_cli_runner import PlainCliRunner
from tests.test_write_protection import (
    READ_WRITE,
    SLOT,
    LoginToken,
    _data,
    _item,
    _probe,
    _run,
    _skipped,
)
from tests.test_write_protection import Token as _Token

OK = int(ck.CKR_OK)
NOT_LOGGED_IN = int(ck.CKR_USER_NOT_LOGGED_IN)
REASON = "Skipped: no user PIN is configured, and the token requires a login"
NEEDS_LOGIN = int(ck.CKF_LOGIN_REQUIRED | ck.CKF_TOKEN_INITIALIZED)


@pytest.fixture(autouse=True)
def _fresh() -> Iterator[None]:
    resets = (C.clear, known_state.forget_everything, without_login.forget_everything)
    for reset in resets:
        reset()
    last_call.seen = None
    yield
    for reset in resets:
        reset()
    last_call.seen = None


class Token(_Token):
    """Answers ``refusal`` where it wants a login. ``flags`` are those of its token info."""

    def __init__(self, refusal: int = NOT_LOGGED_IN, flags: int | None = NEEDS_LOGIN) -> None:
        super().__init__(writer=OK, write=refusal, session_object=refusal)
        self.refusal, self.flags = refusal, flags
        self.login = OK
        self.digests, self.signature = refusal, OK

    def C_GetTokenInfo(self, slot: int, info: Any) -> int:  # noqa: N802
        self.calls.append(("C_GetTokenInfo", 0))
        info._obj.flags = self.flags or 0
        return OK if self.flags is not None else int(ck.CKR_DEVICE_ERROR)

    def C_Login(self, *_args: Any) -> int:  # noqa: N802
        return self.login

    def C_Logout(self, _sh: int) -> int:  # noqa: N802
        return OK

    def C_CloseSession(self, _sh: int) -> int:  # noqa: N802
        return OK

    def C_FindObjectsInit(self, *_args: Any) -> int:  # noqa: N802
        return self.refusal

    def C_DigestInit(self, *_args: Any) -> int:  # noqa: N802
        return self.digests

    def C_SignInit(self, *_args: Any) -> int:  # noqa: N802
        return OK

    def C_Sign(self, *_args: Any) -> int:  # noqa: N802
        return self.signature

    def asked(self) -> int:
        return [name for name, _ in self.calls].count("C_GetTokenInfo")


def _create(token: Token, sh: int) -> None:
    create_object(token.raw, sh, _data(False))


def _search(token: Token, sh: int) -> None:
    expect_rv(token.raw.C_FindObjectsInit(sh, None, 0), ck.CKR_OK)


def _judge(token: Token, sh: int) -> None:
    """A test that wants another refusal and gives a verdict about the code itself."""
    rv = token.raw.C_CreateObject(sh, (ck.CK_ATTRIBUTE * 0)(), 0, ctypes.byref(ck.CK_ULONG()))
    classify_negative_rv(rv, (ck.CKR_TEMPLATE_INCOMPLETE,), label="no template")


def _marked(*names: str) -> Any:
    item = _item()
    item.get_closest_marker = lambda name: name if name in names else None
    return item


def _end(
    token: Token,
    body: Callable[[Token, int], object] = _create,
    *,
    pin: bool = False,
    when: str = "call",
    marks: tuple[str, ...] = (),
) -> Any:
    without_login.configured(pin=pin)
    sh = open_session(token.raw, SLOT, READ_WRITE)
    return _run(lambda: body(token, sh), when, _marked(*marks))


# -- the verdict --------------------------------------------------------------------------


@pytest.mark.parametrize("when", ["setup", "call"])
@pytest.mark.parametrize("body", [_create, _judge])
def test_what_ends_for_want_of_a_login_is_skipped(body: Any, when: str) -> None:
    token = Token()
    report = _end(token, body, when=when)
    assert _skipped(report)
    assert report.longrepr[2].startswith(REASON)
    assert report.longrepr[2].endswith("(C_CreateObject: CKR_USER_NOT_LOGGED_IN)")
    assert not C.get_records()


@pytest.mark.parametrize("body", [_create, _judge])
def test_with_a_pin_the_same_answer_keeps_its_verdict(body: Any) -> None:
    token = Token()
    report = _end(token, body, pin=True)
    assert not _skipped(report)
    assert token.asked() == 0


@pytest.mark.parametrize("flags", [int(ck.CKF_TOKEN_INITIALIZED), None], ids=["unset", "unread"])
def test_a_token_that_needs_no_login_is_not_excused(flags: int | None) -> None:
    assert _end(Token(flags=flags)).outcome == "failed"


@pytest.mark.parametrize("code", [ck.CKR_DEVICE_ERROR, ck.CKR_FUNCTION_FAILED, 0x1234], ids=str)
def test_a_fault_stays_a_failure(code: int) -> None:
    assert _end(Token(int(code))).outcome == "failed"


def test_a_function_that_never_needs_a_login_is_not_excused() -> None:
    assert _end(Token(), _search).outcome == "failed"


def test_one_such_answer_spoils_the_excuse_of_the_test() -> None:
    def both(token: Token, sh: int) -> None:
        token.raw.C_FindObjectsInit(sh, None, 0)
        _create(token, sh)

    assert _end(Token(), both).outcome == "failed"


@pytest.mark.parametrize("logout", [False, True])
def test_after_a_login_the_answer_is_not_excused(logout: bool) -> None:
    def body(token: Token, sh: int) -> None:
        expect_rv(token.raw.C_Login(sh, ck.CKU_SO, None, 0), ck.CKR_OK)
        if logout:
            token.raw.C_Logout(sh)
        _create(token, sh)

    assert _end(Token(), body).outcome == "failed"


def test_a_token_that_calls_the_user_logged_in_is_not_excused() -> None:
    def body(token: Token, sh: int) -> None:
        token.raw.C_Login(sh, ck.CKU_USER, None, 0)
        _create(token, sh)

    token = Token()
    token.login = int(ck.CKR_USER_ALREADY_LOGGED_IN)
    assert _end(token, body).outcome == "failed"


def test_a_test_about_the_login_state_keeps_its_verdict() -> None:
    assert _end(Token(), marks=("login_state",)).outcome == "failed"


def test_only_tests_about_the_login_state_are_marked_so() -> None:
    """Without a PIN they are never skipped, so none may need what a token may refuse then.

    That is a lot: the standard lists this code even for digests and random numbers.
    """
    folder = Path(testcases.__file__).parent
    marked = set()
    for path in folder.rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        if "mark.login_state" in text:
            for part in ast.walk(ast.parse(text)):
                marks = getattr(part, "decorator_list", [])
                if any("login_state" in ast.dump(mark) for mark in marks):
                    marked.add(f"{path.relative_to(folder).as_posix()}::{part.name}")
            assert text.count("mark.login_state") == sum(
                name.startswith(path.relative_to(folder).as_posix()) for name in marked
            ), f"{path.name}: a mark for the whole module"
    assert marked == {
        "ckr/test_ckr_session.py::TestLogoutErrors",
        "test_access.py::test_public_session_no_private_keys",
        "test_session_state_machine.py::TestLogoutWithoutLogin",
        "test_session_state_machine.py::test_open_session_is_public",
    }


@pytest.mark.parametrize(
    ("function", "code", "flags", "skipped"),
    [
        ("C_GenerateRandom", NOT_LOGGED_IN, NEEDS_LOGIN, True),
        ("C_GenerateRandom", NOT_LOGGED_IN, int(ck.CKF_TOKEN_INITIALIZED), False),
        ("C_GenerateRandom", int(ck.CKR_DEVICE_ERROR), NEEDS_LOGIN, False),
        ("C_FindObjectsInit", NOT_LOGGED_IN, NEEDS_LOGIN, False),
    ],
)
def test_after_a_logout_the_token_may_want_a_login_again(
    function: str, code: int, flags: int, skipped: bool
) -> None:
    """With a PIN such a test logs out itself and asks for something."""
    rs = SimpleNamespace(raw=Token(flags=flags).raw, slot_id=SLOT)
    with pytest.raises(CkrAssertionError) as caught:
        expect_rv(code, ck.CKR_OK, operation=function)
    if skipped:
        with pytest.raises(pytest.skip.Exception, match=f"wants a login for {function}"):
            skip_if_a_login_is_wanted(rs, caught.value)
    else:
        skip_if_a_login_is_wanted(rs, caught.value)


def test_a_verdict_that_wanted_this_code_is_about_something_else() -> None:
    def body(token: Token, sh: int) -> None:
        rv = token.raw.C_CreateObject(sh, (ck.CK_ATTRIBUTE * 0)(), 0, ctypes.byref(ck.CK_ULONG()))
        C.fail_as(
            "self_contradiction",
            kind="lifecycle",
            label="the object is there all the same",
            expected=ck.CKR_USER_NOT_LOGGED_IN,
            actual=rv,
        )

    assert _end(Token(), body).outcome == "failed"


def test_a_later_failure_keeps_its_own_verdict() -> None:
    def body(token: Token, sh: int) -> None:
        with pytest.raises(CkrAssertionError):
            _create(token, sh)
        raise AssertionError("wrong data")

    assert _end(Token(), body).outcome == "failed"


@pytest.mark.parametrize("goes_on", [False, True])
def test_a_bare_assertion_right_after_the_refusal(goes_on: bool) -> None:
    def body(token: Token, sh: int) -> None:
        rv = token.raw.C_CreateObject(sh, (ck.CK_ATTRIBUTE * 0)(), 0, ctypes.byref(ck.CK_ULONG()))
        if goes_on:
            open_session(token.raw, SLOT, READ_WRITE)
        try:
            assert rv == OK, f"C_CreateObject failed: {rv}"
        finally:
            token.raw.C_CloseSession(sh)

    assert _skipped(_end(Token(), body)) is not goes_on


def test_a_login_of_an_earlier_test_that_is_still_there() -> None:
    """Without a PIN no login is expected, so this answer after one is about something else."""
    without_login.configured(pin=False)
    token = Token()
    sh = open_session(token.raw, SLOT, READ_WRITE)
    _run(lambda: token.raw.C_Login(sh, ck.CKU_SO, None, 0), "call", _marked())
    _next_test()
    assert _run(lambda: _create(token, sh), "call", _marked()).outcome == "failed"


def test_the_next_test_starts_anew() -> None:
    _end(Token())
    _run(lambda: None, "teardown", _marked())
    assert _run(lambda: expect_rv(NOT_LOGGED_IN, ck.CKR_OK), "call", _marked()).outcome == "failed"


def test_an_answer_kept_from_an_earlier_test() -> None:
    """Some tests ask for something valid first, and only once in a process."""
    _end(Token())
    _run(lambda: None, "teardown", _marked())

    def judge(function: str) -> Any:
        return lambda: C.xfail_as(
            "not_operational", label="x", operation=function, expected=OK, actual=NOT_LOGGED_IN
        )

    assert _skipped(_run(judge("C_CreateObject"), "call", _marked()))
    assert not _skipped(_run(judge("C_GenerateKey"), "call", _marked()))


def test_a_shared_fixture_that_failed_skips_every_test() -> None:
    without_login.configured(pin=False)
    token = Token()
    sh = open_session(token.raw, SLOT, READ_WRITE)
    with pytest.raises(CkrAssertionError) as caught:
        _create(token, sh)

    def again() -> None:
        raise caught.value

    for _ in range(2):
        assert _skipped(_run(again, "setup", _marked()))
        _run(lambda: None, "teardown", _marked())


def test_the_token_is_asked_once_and_only_if_nobody_did() -> None:
    token = Token()
    for _ in range(2):
        assert _skipped(_end(token))
    assert token.asked() == 1

    without_login.forget_everything()
    without_login.flags_known(SLOT, NEEDS_LOGIN)
    token = Token()
    assert _skipped(_end(token)) and token.asked() == 0


def test_the_last_call_of_the_test_is_still_known() -> None:
    without_login.configured(pin=False)
    token = Token()
    token.raw.C_FindObjects  # noqa: B018 - the model has it, so the call below is the last one
    sh = open_session(token.raw, SLOT, READ_WRITE)
    rv = token.raw.C_CreateObject(sh, (ck.CK_ATTRIBUTE * 0)(), 0, ctypes.byref(ck.CK_ULONG()))
    assert rv == NOT_LOGGED_IN and token.asked() == 1
    assert last_call.seen is not None and last_call.seen[0].function == "C_CreateObject"


# -- a module that did the same thing before ----------------------------------------------


def _start_digest(token: Token, sh: int, mechanism: int = int(ck.CKM_SHA256)) -> None:
    asked = ctypes.byref(ck.CK_MECHANISM(mechanism, None, 0))
    expect_rv(token.raw.C_DigestInit(sh, asked), ck.CKR_OK)


def _sign(token: Token, sh: int) -> None:
    asked = ctypes.byref(ck.CK_MECHANISM(int(ck.CKM_SHA256_HMAC), None, 0))
    expect_rv(token.raw.C_SignInit(sh, asked, 1), ck.CKR_OK)
    size = ctypes.byref(ck.CK_ULONG(32))
    data = (ck.CK_BYTE * 3)()
    expect_rv(token.raw.C_Sign(sh, data, 3, (ck.CK_BYTE * 32)(), size), ck.CKR_OK)


def _next_test() -> None:
    _run(lambda: None, "teardown", _marked())


def test_what_worked_without_a_login_is_refused_later() -> None:
    token = Token()
    assert _skipped(_end(token, _start_digest))
    _next_test()
    token.digests = OK
    assert _end(token, _start_digest).outcome == "passed"
    _next_test()
    token.digests = NOT_LOGGED_IN
    assert _end(token, _start_digest).outcome == "failed"
    _next_test()
    other = _end(token, lambda t, sh: _start_digest(t, sh, int(ck.CKM_SHA384)))
    assert _skipped(other)


def test_an_operation_that_worked_is_refused_after_its_start() -> None:
    token = Token()
    token.signature = NOT_LOGGED_IN
    assert _skipped(_end(token, _sign))
    _next_test()
    token.signature = OK
    assert _end(token, _sign).outcome == "passed"
    _next_test()
    token.signature = NOT_LOGGED_IN
    assert _end(token, _sign).outcome == "failed"


def test_the_same_template_worked_before() -> None:
    """A token may take public objects without a login and want one for private ones."""
    token = Token()
    private = {**_data(False), ck.CKA_PRIVATE: True}
    token.session_object = OK
    assert _end(token).outcome == "passed"
    _next_test()
    token.session_object = NOT_LOGGED_IN
    assert _skipped(_end(token, lambda t, sh: create_object(t.raw, sh, private)))
    _next_test()
    assert _end(token).outcome == "failed"


def test_what_worked_with_a_login_says_nothing_about_a_session_without_one() -> None:
    def logged_in(token: Token, sh: int) -> None:
        token.raw.C_Login(sh, ck.CKU_SO, None, 0)
        _start_digest(token, sh)
        token.raw.C_Logout(sh)

    token = Token()
    token.digests = OK
    assert _end(token, logged_in).outcome == "passed"
    _next_test()
    token.digests = NOT_LOGGED_IN
    assert _skipped(_end(token, _start_digest))


def test_another_process_can_find_out_that_it_worked(monkeypatch: pytest.MonkeyPatch) -> None:
    """Files and workers have a process each; the notes are compared at the end of the run."""
    notes: list[tuple[str, tuple[Any, ...]]] = []
    monkeypatch.setattr(raw_rv, "note_request", lambda kind, *what: notes.append((kind, what)))
    token = Token()
    token.digests = OK
    _end(token, _start_digest)
    accepted = {kind for field, kinds in notes if field == raw_rv.ACCEPTED for kind in kinds}
    _next_test()
    notes.clear()
    raw_rv.ever_accepted.clear()  # the other process
    token.digests = NOT_LOGGED_IN
    assert _skipped(_end(token, _start_digest))
    assumed = {kind for field, kinds in notes if field == raw_rv.ASSUMED_NEW for kind in kinds}
    assert assumed & accepted


# -- a finding is not lost with the refusal -----------------------------------------------


def _after(finding: Callable[[], object]) -> Callable[[Token, int], None]:
    """A test whose cleanup is refused while ``finding`` is on its way."""

    def body(token: Token, sh: int) -> None:
        try:
            finding()
        finally:
            _create(token, sh)

    return body


def _wrong_data() -> None:
    raise AssertionError("wrong data")


@pytest.mark.parametrize(
    "finding",
    [
        _wrong_data,
        lambda: C.fail_as("wrong_result", kind="crypto", label="x", summary="wrong bytes"),
        lambda: C.xfail_as("accepted_invalid", kind="crypto", label="x", summary="took it"),
        lambda: expect_rv(int(ck.CKR_DEVICE_ERROR), ck.CKR_OK),
    ],
    ids=["assertion", "wrong result", "accepted", "fault"],
)
def test_a_refusal_in_a_cleanup_does_not_hide_a_finding(finding: Callable[[], object]) -> None:
    assert not _skipped(_end(Token(), _after(finding)))


@pytest.mark.parametrize("summary", ["key import refused: {}", "not operational ({})"])
@pytest.mark.parametrize("name", ["CKR_USER_NOT_LOGGED_IN", "CKR_DEVICE_ERROR"])
def test_a_text_that_ends_with_the_code_is_about_it(summary: str, name: str) -> None:
    def body(token: Token, sh: int) -> None:
        try:
            _create(token, sh)
        except CkrAssertionError:
            C.xfail_as("not_operational", label="x", summary=summary.format(name))

    assert _skipped(_end(Token(), body)) is (name == "CKR_USER_NOT_LOGGED_IN")


def test_a_finding_that_names_no_code_is_not_about_the_refusal_before_it() -> None:
    """What a module accepted does not become a skip because its next answer was a refusal."""

    def body(token: Token, sh: int) -> None:
        try:
            _create(token, sh)
        except CkrAssertionError:
            C.xfail_as("accepted_invalid", kind="crypto", label="x", summary="took generator 0")

    assert not _skipped(_end(Token(), body))


def test_a_missing_function_in_a_cleanup_does_not_hide_a_finding() -> None:
    def missing(_token: Token, _sh: int) -> None:
        try:
            _wrong_data()
        finally:
            raise AttributeError("C_SeedRandom not available in this module")

    assert _end(Token(), missing).outcome == "failed"


# -- measurements -------------------------------------------------------------------------


@pytest.mark.parametrize("folder", ["characterization", "characterization_disposable"])
def test_a_profile_keeps_what_it_measured(folder: str) -> None:
    """That a public session gets no answer is the result."""
    without_login.configured(pin=False)
    token = Token()
    sh = open_session(token.raw, SLOT, READ_WRITE)
    item = _marked()
    item.nodeid = f"src/pkcs11_check/testcases/{folder}/probe_x.py::t"
    assert _run(lambda: _start_digest(token, sh), "call", item).outcome == "failed"


# -- probe processes ----------------------------------------------------------------------


def _probe_says(token: Token, body: Callable[[Token, int], object], capsys: Any) -> str:
    """The output of a probe process that ended with the error of ``body``."""
    without_login.configured(pin=False, telling=True)
    sh = open_session(token.raw, SLOT, READ_WRITE)
    with pytest.raises(AssertionError) as caught:
        body(token, sh)
    without_login.tell_the_end(caught.value)
    without_login.forget_everything()
    raw_rv.ever_accepted.clear()
    without_login.configured(pin=False)
    return str(capsys.readouterr().out)


def _taken(said: str) -> Any:
    """The report of a test that ran a probe with this output."""

    def body() -> None:
        refusal = without_login.refusal_from(without_login.take_from_probe(said))
        raise refusal or AssertionError("the probe failed")

    return _run(body, "call", _marked())


def test_a_probe_tells_its_parent(capsys: pytest.CaptureFixture[str]) -> None:
    assert _skipped(_taken(_probe_says(Token(), _create, capsys)))


@pytest.mark.parametrize("bare", [False, True])
def test_a_probe_process_and_its_parent_agree(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], bare: bool
) -> None:
    """From the main function of the probe to what the test makes of its output."""
    token = Token()
    parameters = SimpleNamespace(module_path="m.so", slot_id=None, extra={})
    monkeypatch.setenv(without_login.NO_PIN_ENV, "1")
    monkeypatch.setattr(sys, "argv", ["the probe", "its parameters"])
    monkeypatch.setattr(session.ProbeParams, "load", lambda _path: parameters)
    monkeypatch.setattr(session.RawPKCS11, "from_lib", lambda _path, **_options: token.raw)
    monkeypatch.setattr(session.atexit, "register", lambda *_a, **_k: None)

    def ask(_context: Any, _extra: Any) -> None:
        try:
            _create(token, open_session(token.raw, SLOT, READ_WRITE))
        except CkrAssertionError as exc:
            if bare:
                raise AssertionError(str(exc)) from None
            raise

    with pytest.raises(AssertionError):
        session.probe_main(ask, level=session.Level.LOAD)
    said = f"text of the module\n{capsys.readouterr().out}"
    without_login.forget_everything()
    without_login.configured(pin=False)
    rest = without_login.take_from_probe(said)
    report = _run(
        lambda: assert_subprocess_completed(1, rest, "Traceback", context="probe"),
        "call",
        _marked(),
    )
    assert _skipped(report) and report.longrepr[2].startswith(REASON)


@pytest.mark.parametrize("kind", ["login", "wrong function"])
def test_a_probe_tells_what_spoils_the_excuse(
    capsys: pytest.CaptureFixture[str], kind: str
) -> None:
    def body(token: Token, sh: int) -> None:
        if kind == "login":
            token.raw.C_Login(sh, ck.CKU_SO, None, 0)
            token.raw.C_Logout(sh)
        else:
            token.raw.C_FindObjectsInit(sh, None, 0)
        _create(token, sh)

    said = _probe_says(Token(), body, capsys)
    assert not _skipped(_taken(said + _probe_says(Token(), _create, capsys)))


@pytest.mark.parametrize("goes_on", [False, True])
def test_a_probe_that_ends_with_a_bare_assertion(
    capsys: pytest.CaptureFixture[str], goes_on: bool
) -> None:
    def body(token: Token, sh: int) -> None:
        with pytest.raises(CkrAssertionError):
            _create(token, sh)
        if goes_on:
            open_session(token.raw, SLOT, READ_WRITE)
        raise AssertionError("C_CreateObject returned CKR_USER_NOT_LOGGED_IN")

    assert _skipped(_taken(_probe_says(Token(), body, capsys))) is not goes_on


@pytest.mark.parametrize("line", ["MATCH:0", "GUARD_OVERWRITTEN:32"])
def test_what_a_probe_observed_besides_the_refusal_is_not_dropped(
    capsys: pytest.CaptureFixture[str], line: str
) -> None:
    said = _probe_says(Token(), _create, capsys)
    assert not _skipped(_taken(f"{line}\n{said}"))
    without_login.forget_everything()
    without_login.configured(pin=False)
    assert not _skipped(_taken(said + said))


def test_a_probe_tells_what_worked(capsys: pytest.CaptureFixture[str]) -> None:
    def body(token: Token, sh: int) -> None:
        token.digests = OK
        _start_digest(token, sh)
        _create(token, sh)

    _taken(_probe_says(Token(), body, capsys))
    _next_test()
    assert _end(Token(), _start_digest).outcome == "failed"


@pytest.mark.parametrize("pin", [False, True])
def test_the_runner_asks_the_probe_to_tell_only_without_a_pin(
    monkeypatch: pytest.MonkeyPatch, pin: bool
) -> None:
    given: list[Any] = []

    def stop(*_args: Any, env: dict[str, str], **_kwargs: Any) -> Any:
        given.append(env.get(without_login.NO_PIN_ENV))
        raise OSError("not started")

    monkeypatch.setattr(runner, "_test_file", "test_a.py")
    monkeypatch.setattr(runner, "_test_timeout", None)
    monkeypatch.setattr(runner.subprocess, "Popen", stop)
    without_login.configured(pin=pin)
    with pytest.raises(OSError, match="not started"):
        run_probe("_echo", {"module_path": "m.so"})
    assert given == [None if pin else "1"]


# -- before the run -----------------------------------------------------------------------


@pytest.mark.parametrize("ask", [False, True])
def test_the_preflight_reads_the_flags_when_asked(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, ask: bool
) -> None:
    slot = SimpleNamespace(
        slot_id=SLOT,
        get_mechanisms=lambda: [],
        get_token=lambda: SimpleNamespace(flags=NEEDS_LOGIN),
    )
    module = SimpleNamespace(
        interface_version="3.0", raw=SimpleNamespace(available_function_names=lambda: [])
    )
    monkeypatch.setattr(preflight, "load_module", lambda *_a, **_k: module)
    monkeypatch.setattr(preflight, "positioned_slots", lambda *_a, **_k: [slot])
    manifest = preflight.probe_capabilities(Path("m.so"), "auto", 0, token_flags=ask)
    assert manifest.token_flags == (NEEDS_LOGIN if ask else None)
    path = tmp_path / "manifest.json"
    preflight.save_manifest(path, manifest)
    assert ("token_flags" in path.read_text(encoding="utf-8")) is ask
    assert preflight.load_manifest(path) == manifest


def test_only_the_block_asks_for_the_flags(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    asked: list[bool] = []

    def stop(*_args: Any, env: dict[str, str], **_kwargs: Any) -> Any:
        asked.append(preflight.TOKEN_FLAGS_ENV in env)
        raise OSError("not started")

    monkeypatch.setenv(preflight.TOKEN_FLAGS_ENV, "1")  # is not passed on
    monkeypatch.setattr(preflight.subprocess, "Popen", stop)
    options: Any = {"interface": "auto", "slot": 0, "timeout": 1, "output_path": tmp_path / "m"}
    for wanted in (True, False):
        with preflight.asking_for_token_flags(wanted), pytest.raises(OSError, match="not start"):
            preflight.run_preflight_subprocess(Path("m.so"), **options)
    with pytest.raises(OSError, match="not started"):
        preflight.run_preflight_subprocess(Path("m.so"), **options)
    assert asked == [True, False, False]


class _Provider:
    def __init__(self, flags: int | None, answer: str = "ok") -> None:
        self.flags, self.answer = flags, answer
        self.asked: list[bool] = []
        self.logins: list[bytes] = []
        self.runs = 0

    def preflight(self, module: Path, **_options: Any) -> CapabilityManifest:
        ask = preflight._token_flags_wanted.get()
        self.asked.append(ask)
        return CapabilityManifest(
            *("ok", str(module), "auto", "3.0", 0, 1, []), token_flags=self.flags if ask else None
        )

    def login(self, _module: Path, **options: Any) -> LoginProbe:
        self.logins.append(options["pin"])
        return LoginProbe(self.answer)

    def run(self, *_args: Any, **_options: Any) -> int:
        self.runs += 1
        return 0


def _call(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, provider: _Provider, *arguments: str
) -> Any:
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("P11TEST_PIN", raising=False)
    Path("m.so").write_bytes(b"")
    for command in (test_cmd, doctor_cmd):
        monkeypatch.setattr(command, "run_preflight_subprocess", provider.preflight)
        monkeypatch.setattr(command, "run_login_probe_subprocess", provider.login)
    monkeypatch.setattr(test_cmd, "run_isolated_pytest_units", provider.run)
    monkeypatch.setattr(test_cmd, "discover_pytest_units", lambda *_a, **_k: ["a unit"])
    command, *options = arguments
    if command == "test":
        options += ["--isolation", "file", "--ignore-disabled-tests"]
    return PlainCliRunner().invoke(app, [command, "--module", "m.so", *options])


@pytest.mark.parametrize("command", ["test", "doctor"])
def test_a_missing_pin_is_said_once(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, command: str
) -> None:
    provider = _Provider(NEEDS_LOGIN)
    result = _call(monkeypatch, tmp_path, provider, command)
    assert result.exit_code == 0, result.output
    assert result.output.count("no user PIN is configured, and the token requires a login") == 1
    assert "P11TEST_PIN" in result.output and "All checks passed" not in result.output
    assert provider.runs == (command == "test")
    assert provider.logins == ([] if command == "test" else [b""])


@pytest.mark.parametrize("command", ["test", "doctor"])
@pytest.mark.parametrize("flags", [int(ck.CKF_TOKEN_INITIALIZED), None])
def test_a_token_that_needs_no_login_gets_no_such_note(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, command: str, flags: int | None
) -> None:
    result = _call(monkeypatch, tmp_path, _Provider(flags), command)
    assert result.exit_code == 0 and "requires a login" not in result.output


@pytest.mark.parametrize("command", ["test", "doctor"])
def test_with_a_pin_nothing_more_is_asked(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, command: str
) -> None:
    provider = _Provider(NEEDS_LOGIN)
    result = _call(monkeypatch, tmp_path, provider, command, "--pin", "98765")
    assert result.exit_code == 0 and "no user PIN" not in result.output
    assert provider.asked == [False] and provider.logins == [b"98765"]


@pytest.mark.parametrize("pin", [(), ("--pin", "98765")], ids=["no PIN", "PIN"])
def test_a_token_that_is_not_initialized_is_one_message(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, pin: tuple[str, ...]
) -> None:
    provider = _Provider(0, "token_not_recognized")
    result = _call(monkeypatch, tmp_path, provider, "test", *pin)
    assert result.exit_code == 2 and provider.runs == 0
    assert result.output.count("not initialized") == 1 and "initialize it" in result.output


def test_a_token_that_only_forgets_the_flag_is_tested(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    provider = _Provider(0)
    result = _call(monkeypatch, tmp_path, provider, "test")
    assert result.exit_code == 0 and provider.runs == 1 and provider.logins == [b""]


def test_an_empty_pin_is_no_pin() -> None:
    assert P11TestConfig(module=Path("m.so"), pin="").pin is None  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("code", "status"),
    [
        (ck.CKR_PIN_INCORRECT, "pin_incorrect"),
        (ck.CKR_PIN_INVALID, "pin_incorrect"),
        (ck.CKR_PIN_LEN_RANGE, "pin_incorrect"),
        (ck.CKR_PIN_LOCKED, "pin_locked"),
        (ck.CKR_FUNCTION_FAILED, "error"),
    ],
    ids=str,
)
def test_what_the_one_login_finds(monkeypatch: pytest.MonkeyPatch, code: int, status: str) -> None:
    """A token may have its own word for a PIN that cannot be right."""

    class Refusing(LoginToken):
        def C_Login(self, *_args: Any) -> int:  # noqa: N802
            return int(code)

    token = Refusing(writer=OK, write=OK)
    assert _probe(monkeypatch, token).status == status
