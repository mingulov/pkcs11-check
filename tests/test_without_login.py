"""A token that needs a login is tested without a PIN as far as that goes.

What ends for want of a login is skipped, with one reason. Everything else keeps its
verdict: a fault, a wrong use of the code, and every refusal while a PIN is configured.
"""

from __future__ import annotations

import ctypes
from collections.abc import Callable, Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812 - existing classification convention
from pkcs11_check.cli import doctor_cmd, test_cmd
from pkcs11_check.cli.app import app
from pkcs11_check.config import P11TestConfig
from pkcs11_check.core import preflight
from pkcs11_check.core.doctor_probe import LoginProbe
from pkcs11_check.core.preflight import CapabilityManifest
from pkcs11_check.raw import known_state, without_login
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.bootstrap import open_session
from pkcs11_check.raw.recipes import create_object
from pkcs11_check.raw.rv import CkrAssertionError, expect_rv, last_call
from pkcs11_check.testcases._probes import runner
from pkcs11_check.testcases._probes.runner import run_probe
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
def test_a_fault_is_no_missing_login(code: int) -> None:
    report = _end(Token(int(code)))
    if code == 0x1234:
        assert report.outcome == "failed"
    else:  # the common rule for a valid request that the module never accepted
        assert "object import refused" in report.wasxfail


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


# -- probe processes ----------------------------------------------------------------------


def test_a_probe_tells_its_parent(capsys: pytest.CaptureFixture[str]) -> None:
    without_login.configured(pin=False, telling=True)
    token = Token()
    sh = open_session(token.raw, SLOT, READ_WRITE)
    with pytest.raises(CkrAssertionError) as caught:
        _create(token, sh)
    assert without_login.tell_the_end(caught.value)
    said = capsys.readouterr().out

    without_login.forget_everything()
    without_login.configured(pin=False)
    refusal = without_login.refusal_from(without_login.take_from_probe(said))
    assert refusal is not None

    def body() -> None:
        assert refusal is not None
        raise refusal

    assert _skipped(_run(body, "call", _marked()))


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
