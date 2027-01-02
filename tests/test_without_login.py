"""A token that needs a login is tested without a PIN as far as that goes.

What ends for want of a login is skipped, with one reason. Everything else keeps its
verdict: a fault, a wrong use of the code, and every refusal while a PIN is configured.
"""

from __future__ import annotations

import ast
import ctypes
import functools
import sys
from collections.abc import Callable, Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from pydantic import SecretStr

from pkcs11_check import classification as C  # noqa: N812 - existing classification convention
from pkcs11_check import testcases
from pkcs11_check.cli import doctor_cmd, test_cmd
from pkcs11_check.cli.app import app
from pkcs11_check.config import P11TestConfig
from pkcs11_check.core import preflight
from pkcs11_check.core.doctor_probe import LoginProbe
from pkcs11_check.core.preflight import CapabilityManifest
from pkcs11_check.raw import api as raw_api
from pkcs11_check.raw import known_state, pack, without_login
from pkcs11_check.raw import rv as raw_rv
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.api import OPTIONAL_ATOMIC_EXPORTS
from pkcs11_check.raw.bootstrap import open_session
from pkcs11_check.raw.recipes import create_object
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name, expect_rv, last_call
from pkcs11_check.testcases import _login_state, test_session_state_machine
from pkcs11_check.testcases._login_state import skip_if_random_wants_a_login
from pkcs11_check.testcases._probes import runner, session
from pkcs11_check.testcases._probes.runner import run_probe
from pkcs11_check.testcases._subprocess_result import assert_subprocess_completed
from pkcs11_check.testcases.conftest import classify_negative_rv
from tests._plain_cli_runner import PlainCliRunner
from tests._process_checks import answering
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

    def C_GetSessionInfo(self, _sh: int, _info: Any) -> int:  # noqa: N802
        return int(ck.CKR_FUNCTION_FAILED)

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


class _Random(Token):
    """Gives the answers of ``random`` one after the other, then the last one again."""

    def __init__(self, *random: int, flags: int = NEEDS_LOGIN) -> None:
        super().__init__(flags=flags)
        self.random = list(random)

    def C_GenerateRandom(self, *_args: Any) -> int:  # noqa: N802
        return self.random.pop(0) if len(self.random) > 1 else self.random[0]


CONFIG = SimpleNamespace(module="m.so", slot=0, pin=SecretStr("1234"))


@pytest.fixture(autouse=True)
def elsewhere(monkeypatch: pytest.MonkeyPatch) -> dict[str, int]:
    """What the module answers in a process where nobody was ever logged in."""
    answer = {"rv": NOT_LOGGED_IN}

    def child(probe: str, extra: dict[str, Any], *, pin: object, **_options: Any) -> Any:
        assert (probe, extra["which"], extra["length"], pin) == (
            "random_length",
            "generate",
            4,
            None,
        )
        said = f"GENRAND_RV:0x{answer['rv']:08x}\n"
        return SimpleNamespace(returncode=0, stdout=said, stderr="", observation=None)

    monkeypatch.setattr(_login_state, "run_probe", child)
    return answer


def _after_a_logout(token: Token, sh: int, rv: int = NOT_LOGGED_IN) -> None:
    del sh
    rs = SimpleNamespace(raw=token.raw, slot_id=SLOT)
    skip_if_random_wants_a_login(rs, rv, CONFIG)
    raise CkrAssertionError("refused after the logout", rv, "C_GenerateRandom")


@pytest.mark.parametrize(
    ("token", "rv", "skipped"),
    [
        (_Random(NOT_LOGGED_IN), NOT_LOGGED_IN, True),
        (_Random(OK), NOT_LOGGED_IN, False),
        (_Random(int(ck.CKR_DEVICE_ERROR)), NOT_LOGGED_IN, False),
        (_Random(NOT_LOGGED_IN, flags=int(ck.CKF_TOKEN_INITIALIZED)), NOT_LOGGED_IN, False),
        (_Random(int(ck.CKR_DEVICE_ERROR)), int(ck.CKR_DEVICE_ERROR), False),
    ],
    ids=["for everybody", "only after a logout", "another answer", "needs no login", "fault"],
)
def test_random_numbers_after_a_logout_are_compared_with_a_new_session(
    token: Token, rv: int, skipped: bool
) -> None:
    report = _end(token, lambda t, sh: _after_a_logout(t, sh, rv), pin=True)
    assert _skipped(report) is skipped


@pytest.mark.parametrize("rv", [OK, int(ck.CKR_DEVICE_ERROR)])
def test_random_numbers_that_only_a_logout_takes_away(elsewhere: dict[str, int], rv: int) -> None:
    """All sessions of this process get the refusal, but it is the logout that broke them."""
    elsewhere["rv"] = rv
    assert _end(_Random(NOT_LOGGED_IN), _after_a_logout, pin=True).outcome == "failed"


@pytest.mark.parametrize("for_everybody", [False, True])
def test_the_test_after_a_logout_uses_that(for_everybody: bool) -> None:
    """The first answer is for the check that the token gives random numbers at all."""
    flags = NEEDS_LOGIN | int(ck.CKF_RNG)
    token = _Random(OK, NOT_LOGGED_IN, NOT_LOGGED_IN if for_everybody else OK, flags=flags)

    def public(_sh: int, info: Any) -> int:
        info._obj.state = int(ck.CKS_RO_PUBLIC_SESSION)
        return OK

    token.raw.C_GetSessionInfo = public

    def body(token: Token, sh: int) -> None:
        token.raw.C_Login(sh, ck.CKU_USER, None, 0)
        rs = SimpleNamespace(raw=token.raw, slot_id=SLOT, sh=sh)
        tests = test_session_state_machine.TestLogoutEffects()
        tests.test_generate_random_works_after_logout(rs, CONFIG)

    report = _end(token, body, pin=True)
    assert _skipped(report) is for_everybody, report.longrepr
    assert report.outcome != "passed"


@pytest.mark.parametrize("login", [False, True])
def test_random_numbers_that_came_before_without_a_login(login: bool) -> None:
    """Only those say that the token wants no login for them. A PIN is configured."""

    def earlier(token: Token, sh: int) -> None:
        if login:
            token.raw.C_Login(sh, ck.CKU_USER, None, 0)
        expect_rv(token.raw.C_GenerateRandom(sh, (ck.CK_BYTE * 4)(), 4), ck.CKR_OK)
        token.raw.C_Logout(sh)

    token = _Random(OK, NOT_LOGGED_IN)
    assert _end(token, earlier, pin=True).outcome == "passed"
    _next_test()
    assert _skipped(_end(token, _after_a_logout, pin=True)) is login


@pytest.mark.parametrize("destructive", [False, True])
def test_another_process_can_get_random_numbers(
    monkeypatch: pytest.MonkeyPatch, destructive: bool
) -> None:
    """In a destructive run it may have been before the token was made anew."""
    if destructive:
        without_login.token_may_have_changed()
    notes: dict[str, set[Any]] = {raw_rv.ACCEPTED: set(), raw_rv.ASSUMED_NEVER: set()}

    def note(field: str, *kinds: Any) -> None:
        notes.setdefault(field, set()).update(kinds)

    for module in (raw_rv, without_login):
        monkeypatch.setattr(module, "note_request", note)
    token = _Random(NOT_LOGGED_IN)
    assert _skipped(_end(token, _after_a_logout, pin=True))
    token.random = [OK]
    ask = ((ck.CK_BYTE * 4)(), 4)
    assert _end(token, lambda t, sh: t.raw.C_GenerateRandom(sh, *ask), pin=True).outcome == "passed"
    assert bool(notes[raw_rv.ACCEPTED] & notes[raw_rv.ASSUMED_NEVER]) is not destructive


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
    for module in (raw_rv, without_login):
        monkeypatch.setattr(module, "note_request", lambda kind, *what: notes.append((kind, what)))
    token = Token()
    token.digests = OK
    _end(token, _start_digest)
    accepted = {kind for field, kinds in notes if field == raw_rv.ACCEPTED for kind in kinds}
    _next_test()
    notes.clear()
    raw_rv.ever_accepted.clear()  # the other process
    token.digests = NOT_LOGGED_IN
    assert _skipped(_end(token, _start_digest))
    assumed = {kind for field, kinds in notes if field == raw_rv.ASSUMED_NEVER for kind in kinds}
    assert assumed & accepted


KEY, OBJECT = 41, 42
#: The arguments of each function that gets a template, after the session. `...` is a template.
_CALLS: dict[str, tuple[Any, ...]] = {
    "C_CopyObject": (OBJECT, ...),
    "C_CreateObject": (...,),
    "C_DecapsulateKey": ("mechanism", KEY, ..., "buffer", 8),
    "C_DeriveKey": ("mechanism", KEY, ...),
    "C_EncapsulateKey": ("mechanism", KEY, ..., "buffer", "length"),
    "C_GenerateKey": ("mechanism", ...),
    "C_GenerateKeyPair": ("mechanism", ..., ...),
    "C_SetAttributeValue": (OBJECT, ...),
    "C_UnwrapKey": ("mechanism", KEY, "buffer", 8, ...),
    "C_UnwrapKeyAuthenticated": ("mechanism", KEY, "buffer", 8, ..., "buffer", 8),
}


class _Every(Token):
    """Every function gives ``answer``. The token knows the key and the object above."""

    def __init__(self) -> None:
        super().__init__()
        self.answer = OK
        names = ("C_DigestInit", "C_GenerateRandom", "C_SeedRandom", "C_WrapKey")
        names += (*_CALLS, *_IN_ONE_CALL)
        self.raw._funcs |= dict.fromkeys(names, lambda *_args: self.answer)
        self.raw._funcs |= dict.fromkeys(("C_InitToken", "C_InitPIN", "C_SetPIN"), lambda *_: OK)

    def call(self, sh: int, function: str, *args: Any) -> None:
        # Known anew each time, because a call may change the object.
        known_state.key_facts[KEY] = (int(ck.CKK_AES), 16, None, None)
        known_state.object_facts[OBJECT] = known_state.ObjectFacts(
            int(ck.CKO_DATA), None, False, False
        )
        expect_rv(getattr(self.raw, function)(sh, *args), ck.CKR_OK)


def _arguments(function: str, sent: Callable[[], tuple[Any, int]]) -> list[Any]:
    made: list[Any] = []
    for each in _CALLS[function]:
        if each is ...:
            made += sent()
        elif each == "mechanism":
            made.append(ctypes.byref(ck.CK_MECHANISM(0x1234, None, 0)))
        elif each == "buffer":
            made.append((ck.CK_BYTE * 8)())
        elif each == "length":
            made.append(ctypes.byref(ck.CK_ULONG(8)))
        else:
            made.append(each)
    if function != "C_SetAttributeValue":
        made += [ctypes.byref(ck.CK_OBJECT_HANDLE())] * (2 if function.endswith("Pair") else 1)
    return made


def _template(attributes: dict[Any, Any]) -> Callable[[], tuple[Any, int]]:
    def sent() -> tuple[Any, int]:
        made = pack.template_from_dict(attributes)
        return made.ptr, made.count

    return sent


def _one_test(token: _Every, answer: int, function: str, *args: Any) -> Any:
    token.answer = answer
    report = _end(token, lambda _token, sh: token.call(sh, function, *args))
    _next_test()
    return report


def _both_orders(
    monkeypatch: pytest.MonkeyPatch, one: Callable[[int], Any], other: Callable[[int], Any]
) -> set[bool]:
    """Whether ``one`` that worked and ``other`` that is refused contradict each other."""
    found = set()
    for refused_first in (False, True):
        notes: dict[str, set[Any]] = {raw_rv.ACCEPTED: set(), raw_rv.ASSUMED_NEVER: set()}
        with monkeypatch.context() as patch:
            patch.setattr(
                raw_rv,
                "note_request",
                lambda kind, *what: notes.setdefault(kind, set()).update(what),
            )
            patch.setattr(without_login, "note_request", raw_rv.note_request)
            raw_rv.ever_accepted.clear()
            without_login.forget_everything()
            if refused_first:
                assert _skipped(other(NOT_LOGGED_IN))
                assert one(OK).outcome == "passed"
                found.add(bool(notes[raw_rv.ACCEPTED] & notes[raw_rv.ASSUMED_NEVER]))
            else:
                assert one(OK).outcome == "passed"
                found.add(not _skipped(other(NOT_LOGGED_IN)))
    return found


_SENT = {ck.CKA_CLASS: ck.CKO_DATA, ck.CKA_PRIVATE: False, ck.CKA_LABEL: "one", ck.CKA_VALUE: b"12"}


@pytest.mark.parametrize("function", _CALLS)
@pytest.mark.parametrize(
    ("change", "same"),
    [
        ({}, True),
        ({ck.CKA_LABEL: "another", ck.CKA_VALUE: b"34"}, True),
        ({ck.CKA_PRIVATE: True}, False),
        ({ck.CKA_CLASS: ck.CKO_SECRET_KEY}, False),
        ({ck.CKA_VALUE: b"1234"}, False),
        ({ck.CKA_TOKEN: True}, False),
    ],
)
def test_the_call_layer_compares_what_a_template_asks_for(
    monkeypatch: pytest.MonkeyPatch, function: str, change: dict[Any, Any], same: bool
) -> None:
    """Whoever makes the call, a recipe or the test itself, and whatever came first."""
    token = _Every()

    def ask(attributes: dict[Any, Any]) -> Callable[[int], Any]:
        args = _arguments(function, _template(attributes))
        return lambda answer: _one_test(token, answer, function, *args)

    assert _both_orders(monkeypatch, ask(_SENT), ask(_SENT | change)) == {same}


#: Longer than any memory made here, and still a CK_ULONG on Windows, where 1 << 40 is 0.
_FAR = 1 << 30


def _wild_address() -> tuple[Any, int]:
    return (ck.CK_ATTRIBUTE * 1)(ck.CK_ATTRIBUTE(ck.CKA_LABEL, 0x10, _FAR)), 1


def _changed_address() -> tuple[Any, int]:
    made = pack.template_from_dict(_SENT)
    made.array[0].pValue = 0x10
    return made.ptr, made.count


def _changed_length() -> tuple[Any, int]:
    made = pack.template_from_dict(_SENT)
    made.array[1].ulValueLen = _FAR
    return made.ptr, made.count


def _wrong_count() -> tuple[Any, int]:
    made = pack.template_from_dict(_SENT)
    return made.ptr, 1 << 32


def _nested_length() -> tuple[Any, int]:
    inner = pack.template_from_dict(_SENT)
    size = pack.LengthArg.explicit_value(_FAR)
    made = pack.template(pack.attr_template(ck.CKA_WRAP_TEMPLATE, inner, length=size))
    return made.ptr, made.count


@pytest.mark.parametrize(
    "sent", [_wild_address, _changed_address, _changed_length, _wrong_count, _nested_length]
)
def test_memory_that_was_not_made_here_is_not_read(sent: Callable[[], tuple[Any, int]]) -> None:
    token = _Every()
    args = _arguments("C_CreateObject", sent)
    assert _one_test(token, OK, "C_CreateObject", *args).outcome == "passed"
    assert _skipped(_one_test(token, NOT_LOGGED_IN, "C_CreateObject", *args))


def test_a_nested_template_is_compared(monkeypatch: pytest.MonkeyPatch) -> None:
    token = _Every()

    def ask(private: bool) -> Callable[[int], Any]:
        inner = pack.template_from_dict({ck.CKA_PRIVATE: private})
        made = pack.template(pack.attr_template(ck.CKA_WRAP_TEMPLATE, inner))
        args = _arguments("C_CreateObject", lambda: (made.ptr, made.count))
        return lambda answer: _one_test(token, answer, "C_CreateObject", *args)

    assert _both_orders(monkeypatch, ask(False), ask(False)) == {True}
    assert _both_orders(monkeypatch, ask(False), ask(True)) == {False}


@pytest.mark.parametrize("function", ["C_CopyObject", "C_SetAttributeValue"])
def test_an_object_that_nobody_knows_is_not_compared(function: str) -> None:
    token = _Every()
    args = _arguments(function, _template(_SENT))
    args[0] = OBJECT + 1
    assert _one_test(token, OK, function, *args).outcome == "passed"
    assert _skipped(_one_test(token, NOT_LOGGED_IN, function, *args))


def _wrap(output: Any) -> tuple[Any, ...]:
    mechanism = ctypes.byref(ck.CK_MECHANISM(0x1234, None, 0))
    return "C_WrapKey", mechanism, KEY, KEY, output, ctypes.byref(ck.CK_ULONG(8))


def _encapsulate(output: Any) -> tuple[Any, ...]:
    args = _arguments("C_EncapsulateKey", _template(_SENT))
    args[4] = output
    return "C_EncapsulateKey", *args


def _in_one_call(function: str, output: Any) -> tuple[Any, ...]:
    """A call of the draft of PKCS#11 3.3 that is start and operation."""
    mechanism, data = ctypes.byref(ck.CK_MECHANISM(0x1234, None, 0)), (ck.CK_BYTE * 8)()
    associated = (None, 0) if "crypt" in function else ()
    room = ctypes.byref(ck.CK_ULONG(8))
    key = () if function == "C_DigestAtomic" else (KEY,)
    return function, mechanism, *key, *associated, data, 8, output, room


_IN_ONE_CALL = {
    name: functools.partial(_in_one_call, name)
    for name in OPTIONAL_ATOMIC_EXPORTS
    if name not in ("C_FindObjectsAtomic", "C_VerifyAtomic")
}


def test_every_function_that_starts_something_is_compared() -> None:
    """What the mechanism and the key are is known from the call itself, not from a start."""
    starts = without_login.MAY_NEED_A_LOGIN & raw_api._MECHANISM_ARG_FUNCS
    of_a_template = without_login._TEMPLATE_ARGS.keys()
    assert starts - of_a_template <= without_login._WITHOUT_TEMPLATE


@pytest.mark.parametrize("function", _IN_ONE_CALL)
def test_a_call_that_does_it_all_is_compared(
    monkeypatch: pytest.MonkeyPatch, function: str
) -> None:
    token, call = _Every(), _IN_ONE_CALL[function]((ck.CK_BYTE * 8)())
    ask = functools.partial(_one_test, token)
    assert _both_orders(
        monkeypatch, lambda answer: ask(answer, *call), lambda answer: ask(answer, *call)
    ) == {True}
    assert not without_login._state.started


@pytest.mark.parametrize("call", [_wrap, _encapsulate, *_IN_ONE_CALL.values()])
def test_the_answer_to_a_question_for_a_length_proves_nothing(
    monkeypatch: pytest.MonkeyPatch, call: Callable[[Any], tuple[Any, ...]]
) -> None:
    token = _Every()
    output = (ck.CK_BYTE * 8)()
    asks = [
        lambda answer, args=call(given): _one_test(token, answer, *args) for given in (None, output)
    ]
    assert _both_orders(monkeypatch, asks[0], asks[1]) == {False}
    assert _both_orders(monkeypatch, asks[1], asks[1]) == {True}


@pytest.mark.parametrize("function", ["C_GenerateRandom", "C_SeedRandom"])
def test_random_numbers_are_compared(monkeypatch: pytest.MonkeyPatch, function: str) -> None:
    token = _Every()

    def ask(answer: int) -> Any:
        return _one_test(token, answer, function, (ck.CK_BYTE * 8)(), 8)

    assert _both_orders(monkeypatch, ask, ask) == {True}


def test_another_kind_of_key_or_another_token_is_another_request(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(known_state, "tested_slot", SLOT)
    token = _Every()
    token.raw._funcs["C_SignInit"] = lambda *_args: token.answer

    def ask(size: int, slot: int = SLOT) -> Callable[[int], Any]:
        def body(_token: Token, _sh: int) -> None:
            sh = open_session(token.raw, slot, READ_WRITE)
            known_state.key_facts[KEY] = (int(ck.CKK_AES), size, None, None)
            mechanism = ctypes.byref(ck.CK_MECHANISM(0x1234, None, 0))
            expect_rv(token.raw.C_SignInit(sh, mechanism, KEY), ck.CKR_OK)

        def one(answer: int) -> Any:
            token.answer = answer
            report = _end(token, body)
            _next_test()
            return report

        return one

    assert _both_orders(monkeypatch, ask(16), ask(16)) == {True}
    assert _both_orders(monkeypatch, ask(16), ask(32)) == {False}
    assert _both_orders(monkeypatch, ask(16), ask(16, SLOT + 1)) == {False}


def test_each_refusal_of_a_test_is_compared() -> None:
    token = _Every()
    known, new = ((ck.CK_BYTE * 8)(), 8), _arguments("C_CreateObject", _template(_SENT))
    assert _one_test(token, OK, "C_GenerateRandom", *known).outcome == "passed"

    def both(_token: Token, sh: int) -> None:
        token.raw.C_GenerateRandom(sh, *known)
        token.call(sh, "C_CreateObject", *new)

    token.answer = NOT_LOGGED_IN
    assert _end(token, both).outcome == "failed"


@pytest.mark.parametrize("function", ["C_InitToken", "C_InitPIN", "C_SetPIN"])
@pytest.mark.parametrize("by_a_probe", [False, True])
@pytest.mark.parametrize("wants_it_now", [False, True])
def test_a_token_may_want_a_login_only_after_it_was_set_up(
    capsys: pytest.CaptureFixture[str], function: str, by_a_probe: bool, wants_it_now: bool
) -> None:
    """Destructive tests change that. What worked before is then another request."""
    token = _Every()
    random = ((ck.CK_BYTE * 8)(), 8)
    assert _one_test(token, OK, "C_GenerateRandom", *random).outcome == "passed"
    if by_a_probe:
        without_login.configured(pin=False, telling=True)
    getattr(token.raw, function)(SLOT, None, 0, None)
    if by_a_probe:
        without_login.configured(pin=False)
        without_login.flags_known(SLOT, NEEDS_LOGIN)
        assert without_login.take_from_probe(capsys.readouterr().out).strip() == ""
    if wants_it_now:
        token.flags = NEEDS_LOGIN | int(ck.CKF_USER_PIN_INITIALIZED)
    refused = _one_test(token, NOT_LOGGED_IN, "C_GenerateRandom", *random)
    assert _skipped(refused) is wants_it_now


def test_a_destructive_run_reads_the_flags_in_each_process() -> None:
    without_login.token_may_have_changed()
    without_login.configured(pin=False)
    without_login.flags_known(SLOT, NEEDS_LOGIN)
    assert without_login.environment() == {without_login.NO_PIN_ENV: "{}"}
    token = Token()
    assert _skipped(_end(token)) and token.asked() == 1


# -- a finding is not lost with the refusal -----------------------------------------------


def _after(finding: Callable[[], object]) -> Callable[[Token, int], None]:
    """A test whose cleanup is refused while ``finding`` is on its way."""

    def body(token: Token, sh: int) -> None:
        try:
            finding()
        finally:
            _create(token, sh)

    return body


def _refused(token: Token, sh: int) -> int:
    empty = (ck.CK_ATTRIBUTE * 0)()
    return int(token.raw.C_CreateObject(sh, empty, 0, ctypes.byref(ck.CK_ULONG())))


def _after_a_skip(finding: Callable[[], object]) -> None:
    try:
        finding()
    finally:
        pytest.skip("the cleanup needs something else")


def _wrong_data() -> None:
    raise AssertionError("wrong data")


@pytest.mark.parametrize(
    "finding",
    [
        _wrong_data,
        lambda: C.fail_as("wrong_result", kind="crypto", label="x", summary="wrong bytes"),
        lambda: C.xfail_as("accepted_invalid", kind="crypto", label="x", summary="took it"),
        lambda: expect_rv(int(ck.CKR_DEVICE_ERROR), ck.CKR_OK),
        lambda: expect_rv(int(ck.CKR_ARGUMENTS_BAD), ck.CKR_OK),
        lambda: {}["what the module should have given"],
        lambda: _after_a_skip(_wrong_data),
    ],
    ids=[
        "assertion",
        "wrong result",
        "accepted",
        "fault",
        "refusal",
        "error of Python",
        "behind a skip",
    ],
)
def test_a_refusal_in_a_cleanup_does_not_hide_a_finding(finding: Callable[[], object]) -> None:
    assert not _skipped(_end(Token(), _after(finding)))


def test_a_bare_assertion_in_a_cleanup_does_not_hide_a_finding() -> None:
    def body(token: Token, sh: int) -> None:
        try:
            _wrong_data()
        finally:
            rv = _refused(token, sh)
            assert rv == OK, ckr_name(rv)

    assert _end(Token(), body).outcome == "failed"


@pytest.mark.parametrize(
    "verdict",
    [
        lambda: C.fail_as("wrong_result", kind="crypto", label="x", actual=NOT_LOGGED_IN),
        lambda: C.xfail_as("honest_deviation", label="x", summary="not CKR_USER_NOT_LOGGED_IN"),
    ],
    ids=["an effect", "only a text"],
)
def test_a_verdict_about_something_else_is_kept(verdict: Callable[[], object]) -> None:
    def body(token: Token, sh: int) -> None:
        _refused(token, sh)
        verdict()

    assert not _skipped(_end(Token(), body))


@pytest.mark.parametrize(
    ("reason", "expected", "kept"),
    [
        ("not_operational", None, False),
        ("honest_deviation", ck.CKR_KEY_FUNCTION_NOT_PERMITTED, False),
        ("honest_deviation", ck.CKR_USER_NOT_LOGGED_IN, True),
        ("accepted_invalid", None, True),
    ],
)
def test_what_the_test_noted_about_the_refusal_goes_with_it(
    reason: str, expected: int | None, kept: bool
) -> None:
    """Otherwise the reason says "skipped" and the test still counts as an expected failure."""

    def body(token: Token, sh: int) -> None:
        try:
            _create(token, sh)
        except CkrAssertionError as exc:
            C.record_as(reason, kind="crypto", label="x", expected=expected, actual=exc.rv)
        _create(token, sh)

    report = _end(Token(), body)
    assert bool(C.get_records()) is kept
    assert _skipped(report) or kept


def _raise(error: BaseException) -> None:
    raise error


@pytest.mark.parametrize(
    "error",
    [
        lambda: CkrAssertionError("x", int(ck.CKR_USER_NOT_LOGGED_IN), "C_SignInit"),
        lambda: AttributeError("C_SeedRandom not available in this module"),
        lambda: pytest.skip.Exception("not here"),
    ],
    ids=["the same code", "missing function", "skip"],
)
def test_what_is_no_finding_does_not_spoil_the_excuse(error: Callable[[], BaseException]) -> None:
    assert _skipped(_end(Token(), _after(lambda: _raise(error()))))


_ERRORS: list[Callable[[], BaseException]] = [
    lambda: KeyError("no such mechanism"),
    lambda: ValueError("no such curve"),
    lambda: CkrAssertionError("x", int(ck.CKR_SESSION_READ_ONLY), "C_CreateObject"),
    lambda: CkrAssertionError("x", int(ck.CKR_TOKEN_WRITE_PROTECTED), "C_CreateObject"),
    lambda: CkrAssertionError("x", int(ck.CKR_ARGUMENTS_BAD), "C_CreateObject"),
]


@pytest.mark.parametrize("error", _ERRORS)
@pytest.mark.parametrize("nested", [False, True])
def test_an_error_that_the_test_caught_is_no_finding(
    error: Callable[[], BaseException], nested: bool
) -> None:
    """The test takes another route then, and only that one ends for want of a login."""

    def body(token: Token, sh: int) -> None:
        try:
            _raise(error())
        except (KeyError, ValueError, CkrAssertionError):
            if nested:
                try:
                    _raise(error())
                except (KeyError, ValueError, CkrAssertionError):
                    _create(token, sh)
            else:
                _create(token, sh)

    assert _skipped(_end(Token(), body))


@pytest.mark.parametrize("error", _ERRORS)
@pytest.mark.parametrize("named", [False, True])
def test_an_error_that_is_raised_again_is_a_finding(
    error: Callable[[], BaseException], named: bool
) -> None:
    def body(token: Token, sh: int) -> None:
        if named:
            try:
                _raise(error())
            except (KeyError, ValueError, CkrAssertionError) as exc:
                _create(token, sh)
                raise exc
        try:
            _raise(error())
        except (KeyError, ValueError, CkrAssertionError):
            _create(token, sh)
            raise

    assert not _skipped(_end(Token(), body))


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


def test_a_probe_that_ends_with_another_code_is_no_refusal(
    capsys: pytest.CaptureFixture[str],
) -> None:
    def body(token: Token, sh: int) -> None:
        _refused(token, sh)
        expect_rv(int(ck.CKR_DEVICE_ERROR), ck.CKR_OK)

    assert _taken(_probe_says(Token(), body, capsys)).outcome == "failed"


def test_a_probe_tells_its_parent(capsys: pytest.CaptureFixture[str]) -> None:
    assert _skipped(_taken(_probe_says(Token(), _create, capsys)))


@pytest.mark.parametrize("bare", [False, True])
def test_a_probe_process_and_its_parent_agree(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], bare: bool
) -> None:
    """From the main function of the probe to what the test makes of its output."""
    token = Token()
    parameters = SimpleNamespace(module_path="m.so", slot_id=None, extra={})
    without_login.configured(pin=False)
    for name, value in without_login.environment().items():
        monkeypatch.setenv(name, value)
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
    said = capsys.readouterr().out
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

    without_login.flags_known(SLOT, NEEDS_LOGIN)
    monkeypatch.setattr(runner, "_test_file", "test_a.py")
    monkeypatch.setattr(runner, "_test_timeout", None)
    monkeypatch.setattr(runner.subprocess, "Popen", stop)
    without_login.configured(pin=pin)
    with pytest.raises(OSError, match="not started"):
        run_probe("_echo", {"module_path": "m.so"})
    assert given == [None if pin else f'{{"{SLOT}": {NEEDS_LOGIN}}}']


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
        monkeypatch.setattr(command, "run_preflight_subprocess", answering(provider.preflight))
        monkeypatch.setattr(command, "run_login_probe_subprocess", answering(provider.login))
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
def test_a_token_with_a_pin_reader_says_so_at_the_end(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, command: str
) -> None:
    provider = _Provider(NEEDS_LOGIN | int(ck.CKF_PROTECTED_AUTHENTICATION_PATH))
    for _ in range(2):  # the second run does not repeat the text of the first
        result = _call(monkeypatch, tmp_path, provider, command)
        assert result.exit_code == 0, result.output
        assert result.output.count("the token wants it at its own reader") == 1
        assert "requires a login" not in result.output
    if command == "test":
        assert provider.runs == 2 and provider.logins == []
        assert result.output.rstrip().endswith("The tests that need a login did not run.")


@pytest.mark.parametrize("command", ["test", "doctor"])
@pytest.mark.parametrize("flags", [int(ck.CKF_TOKEN_INITIALIZED), None])
def test_a_token_that_needs_no_login_gets_no_such_note(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, command: str, flags: int | None
) -> None:
    result = _call(monkeypatch, tmp_path, _Provider(flags), command)
    assert "requires a login" not in result.output
    # A module that gives no token info is judged by the tests, and named by `doctor`.
    assert result.exit_code == int(command == "doctor" and flags is None)


@pytest.mark.parametrize("command", ["test", "doctor"])
def test_with_a_pin_a_run_asks_nothing_more(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, command: str
) -> None:
    provider = _Provider(NEEDS_LOGIN)
    result = _call(monkeypatch, tmp_path, provider, command, "--pin", "98765")
    assert result.exit_code == 0 and "no user PIN" not in result.output
    # `doctor` asks for the token info each time: it says whether the module gives any.
    assert provider.asked == [command == "doctor"] and provider.logins == [b"98765"]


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
