"""The session state and access level tests on a token with one or few sessions.

A small token model stands in for the module: session limits, a login shared by all sessions,
and objects that end with their session. A correct token gets no finding. A faulty one does.
"""

from __future__ import annotations

import hashlib
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification, compliance
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_CLASS,
    CKA_KEY_TYPE,
    CKA_LABEL,
    CKA_PRIVATE,
    CKA_TOKEN,
    CKF_LOGIN_REQUIRED,
    CKF_RW_SESSION,
    CKO_SECRET_KEY,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_OK,
    CKR_SESSION_HANDLE_INVALID,
    CKR_USER_ALREADY_LOGGED_IN,
    CKR_USER_NOT_LOGGED_IN,
)
from pkcs11_check.testcases import _generated_key
from pkcs11_check.testcases import test_access_levels as access
from pkcs11_check.testcases import test_session_state_machine as machine
from tests.test_limited_sessions import FIXTURE_SESSION, LimitedToken

OK = int(CKR_OK)


class Token(LimitedToken):
    """``fault`` names one wrong behaviour."""

    def __init__(self, most: int | None, most_rw: int | None = None, *, fault: str = "") -> None:
        super().__init__(most, most_rw)
        self.fault = fault
        self.logged_in = True  # the fixture logged in
        self.objects: dict[int, tuple[dict[int, Any], int]] = {}
        self.next_object = 40

    def C_GetTokenInfo(self, _slot: int, info: Any) -> int:  # noqa: N802
        info._obj.flags = int(CKF_LOGIN_REQUIRED)
        return OK

    def C_CloseSession(self, session: int) -> int:  # noqa: N802
        if self.fault == "closed-handle" and session not in self.sessions:
            return OK
        rv = super().C_CloseSession(session)
        if self.fault != "objects-survive":
            self.objects = {
                handle: (attrs, owner)
                for handle, (attrs, owner) in self.objects.items()
                if attrs.get(CKA_TOKEN) or owner != session
            }
        if not self.sessions:
            self.logged_in = False
        return rv

    def C_Login(self, session: int, *_args: object) -> int:  # noqa: N802
        assert session in self.sessions, "login in a closed session"
        if self.logged_in:
            return int(CKR_USER_ALREADY_LOGGED_IN)
        self.logged_in = True
        return OK

    def C_Logout(self, session: int) -> int:  # noqa: N802
        if session not in self.sessions:
            return int(CKR_SESSION_HANDLE_INVALID)
        if not self.logged_in:
            return int(CKR_USER_NOT_LOGGED_IN)
        if self.fault == "logout-refused":
            return int(CKR_DEVICE_ERROR)
        if self.fault == "logout-hides-public-objects":
            self.objects = {}
        self.logged_in = self.fault == "logout-does-nothing"
        return OK

    def C_GetSessionInfo(self, session: int, info: Any) -> int:  # noqa: N802
        if session in self.sessions:  # the state numbers of CK_SESSION_INFO
            rw = self.sessions[session]
            info._obj.state = (3 if rw else 1) if self.logged_in else (2 if rw else 0)
        if session in self.sessions or self.fault == "closed-handle":
            return OK
        return int(CKR_SESSION_HANDLE_INVALID)

    def C_GenerateRandom(self, session: int, *_args: object) -> int:  # noqa: N802
        return self.C_GetSessionInfo(session, None)

    def has_mechanism(self, _name: str) -> bool:
        return True

    def make(self, sh: int, attrs: dict[int, Any]) -> int:
        assert sh in self.sessions, "an object made in a closed session"
        assert not attrs.get(CKA_TOKEN) or self.sessions[sh], "a token object in a reader"
        self.next_object += 1
        self.objects[self.next_object] = (dict(attrs), sh)
        return self.next_object

    def find(self, sh: int, template: dict[int, Any]) -> list[int]:
        assert sh in self.sessions, "a search in a closed session"
        label = template.get(CKA_LABEL)
        return [
            handle
            for handle, (attrs, _) in self.objects.items()
            if (label is None or attrs.get(CKA_LABEL) == label)
            and (self.logged_in or not attrs.get(CKA_PRIVATE))
        ]

    def told(self, _raw: Any, sh: int, handle: int, attribute: int) -> Any:
        assert handle in self.find(sh, {}), "an attribute of an object that is not there"
        return self.objects[handle][0].get(attribute)


def _fake(monkeypatch: pytest.MonkeyPatch, token: Token) -> None:
    def make_key(_rs: Any, _bits: int = 128, *, sh: int, attrs: Any = None, **_: Any) -> int:
        return token.make(sh, {CKA_PRIVATE: True, **(attrs or {})})

    def info(_raw: Any, sh: int) -> dict[str, int]:
        assert sh in token.sessions, "session info of a closed session"
        flags = int(CKF_RW_SESSION) if token.sessions[sh] else 0
        state = (3 if token.logged_in else 2) if flags else (1 if token.logged_in else 0)
        return {"flags": flags, "state": state, "slot_id": 0}

    def digest(_raw: Any, sh: int, _mechanism: int, data: bytes) -> bytes:
        assert sh in token.sessions
        return hashlib.sha256(data).digest()

    def rand(_raw: Any, sh: int, size: int) -> bytes:
        assert sh in token.sessions
        return bytes(size)

    def destroy(_raw: Any, _sh: int, handle: int) -> None:
        token.objects.pop(handle, None)

    def destroy_all(_raw: Any, _sh: int, handles: list[int], _label: str) -> None:
        for handle in handles:
            token.objects.pop(handle, None)

    for module in (machine, access):
        monkeypatch.setattr(module, "template_from_dict", dict)
        for name in ("find_objects", "find_objects_if_offered"):
            find = lambda _r, sh, t, **_: token.find(sh, t)  # noqa: E731
            monkeypatch.setattr(module, name, find, raising=False)
        monkeypatch.setattr(module, "destroy_quietly", destroy)
        monkeypatch.setattr(module, "destroy_labeled", destroy_all)
        monkeypatch.setattr(module, "digest_single", digest)
        monkeypatch.setattr(module, "generate_random", rand)
        monkeypatch.setattr(module, "get_pin_bytes", lambda _c: b"1234")
    monkeypatch.setattr(machine, "gen_aes_key_or_xfail", make_key)
    monkeypatch.setattr(machine, "_raw_create_object", lambda _r, sh, a: token.make(sh, a))
    monkeypatch.setattr(machine, "get_session_info", info)
    monkeypatch.setattr(machine, "told_attribute", token.told)


def _run(monkeypatch: pytest.MonkeyPatch, token: Token, cls: type, name: str) -> None:
    _fake(monkeypatch, token)
    rs: Any = SimpleNamespace(
        raw=token, sh=FIXTURE_SESSION, slot_id=0, has_mechanism=token.has_mechanism
    )
    getattr(cls(), name)(rs, SimpleNamespace(pin="1234", so_pin=None))


def _pass(monkeypatch: pytest.MonkeyPatch, token: Token, cls: type, name: str) -> None:
    try:
        _run(monkeypatch, token, cls, name)
    except pytest.skip.Exception as exc:
        raise AssertionError(f"{name} was skipped: {exc}") from exc
    assert classification.get_records() == []
    # Nothing but the session of the test stays open.
    assert set(token.sessions) <= {FIXTURE_SESSION}


@pytest.fixture(autouse=True)
def _clean() -> Any:
    classification.clear()
    compliance.clear_notes()
    yield
    classification.clear()
    compliance.clear_notes()


# (most, most read/write)
ONE = (1, None)
ONE_WRITER = (None, 1)
TWO = (2, None)
NO_LIMIT = (None, None)

PAIRS: list[tuple[type, str]] = [
    (machine.TestConcurrentSessionLogin, "test_login_in_one_session_visible_in_another"),
    (machine.TestConcurrentSessionLogin, "test_logout_affects_all_sessions"),
    (machine.TestLoginConflicts, "test_user_login_via_second_session_rejected"),
    (machine.TestSessionFlags, "test_rw_and_ro_sessions_coexist"),
    (machine.TestSessionCloseEffects, "test_close_one_session_others_remain"),
]


@pytest.mark.parametrize("limits", [TWO, ONE_WRITER, NO_LIMIT], ids=["two", "one-writer", "none"])
@pytest.mark.parametrize(("cls", "name"), PAIRS, ids=[name for _, name in PAIRS])
def test_two_sessions_with_the_session_of_the_test_as_one(
    monkeypatch: pytest.MonkeyPatch, cls: type, name: str, limits: tuple[int | None, int | None]
) -> None:
    token = Token(*limits)
    _pass(monkeypatch, token, cls, name)
    if limits == NO_LIMIT:
        assert token.opens == 2 and FIXTURE_SESSION not in token.closed


@pytest.mark.parametrize(("limits", "opens"), [(TWO, 2), ((3, None), 3), (NO_LIMIT, 3)])
def test_several_writers_are_as_many_as_there_are(
    monkeypatch: pytest.MonkeyPatch, limits: tuple[int | None, int | None], opens: int
) -> None:
    token = Token(*limits)
    _pass(monkeypatch, token, machine.TestSessionFlags, "test_multiple_rw_sessions")
    assert token.opens == opens


@pytest.mark.parametrize(
    ("cls", "name"),
    [*PAIRS, (machine.TestSessionFlags, "test_multiple_rw_sessions")],
    ids=[name for _, name in PAIRS] + ["test_multiple_rw_sessions"],
)
def test_two_at_once_is_skipped_on_one_session_and_leaks_none(
    monkeypatch: pytest.MonkeyPatch, cls: type, name: str
) -> None:
    token = Token(1)
    with pytest.raises(pytest.skip.Exception):
        _run(monkeypatch, token, cls, name)
    assert list(token.sessions) == [FIXTURE_SESSION]


def test_several_writers_are_skipped_on_one_writer(monkeypatch: pytest.MonkeyPatch) -> None:
    token = Token(None, 1)
    with pytest.raises(pytest.skip.Exception):
        _run(monkeypatch, token, machine.TestSessionFlags, "test_multiple_rw_sessions")
    assert list(token.sessions) == [FIXTURE_SESSION]


SINGLE: list[tuple[type, str]] = [
    (machine.TestLoginStateTransitions, "test_open_session_is_public"),
    (machine.TestLoginStateTransitions, "test_login_user_enables_private_access"),
    (machine.TestLoginStateTransitions, "test_logout_returns_to_public"),
    (machine.TestLoginStateTransitions, "test_login_logout_login_cycle"),
    (machine.TestSessionFlags, "test_rw_session_flag"),
    (machine.TestSessionFlags, "test_ro_session_flag"),
    (machine.TestLogoutEffects, "test_private_session_key_invisible_after_logout"),
    (machine.TestLogoutEffects, "test_public_object_remains_after_logout"),
    (machine.TestLogoutEffects, "test_generate_random_works_after_logout"),
    (machine.TestSessionCloseEffects, "test_close_session_destroys_its_session_objects"),
    (machine.TestSessionCloseEffects, "test_token_object_survives_session_close"),
    (machine.TestROvsRWSessionState, "test_ro_session_can_login_user"),
    (machine.TestROvsRWSessionState, "test_ro_session_can_digest"),
    (machine.TestLogoutWithoutLogin, "test_logout_without_login_raises"),
    (machine.TestSessionContextManager, "test_open_close_session_works"),
    (machine.TestSessionContextManager, "test_open_close_with_login"),
    (machine.TestLoginTypeSpecificity, "test_user_login_creates_session_objects"),
    (machine.TestLoginTypeSpecificity, "test_generate_random_without_login"),
    (machine.TestLoginTypeSpecificity, "test_digest_without_login"),
    (access.TestPublicSessionVisibility, "test_public_session_can_digest"),
    (access.TestPublicSessionVisibility, "test_public_session_can_generate_random"),
]
# Unlimited: the sessions that each test opens. The others open one.
TWO_IN_TURN = {
    "test_close_session_destroys_its_session_objects",
    "test_token_object_survives_session_close",
    "test_logout_without_login_raises",
}


@pytest.mark.parametrize("limits", [ONE, ONE_WRITER, NO_LIMIT], ids=["one", "one-writer", "none"])
@pytest.mark.parametrize(("cls", "name"), SINGLE, ids=[name for _, name in SINGLE])
def test_one_session_at_a_time_is_enough(
    monkeypatch: pytest.MonkeyPatch, cls: type, name: str, limits: tuple[int | None, int | None]
) -> None:
    monkeypatch.setattr(machine, "skip_unless_generate_random_supported", lambda *_a, **_k: None)
    monkeypatch.setattr(access, "skip_unless_generate_random_supported", lambda *_a, **_k: None)
    monkeypatch.setattr(machine, "skip_unless_mechanism", lambda *_a: None)
    token = Token(*limits)
    _pass(monkeypatch, token, cls, name)
    if limits == NO_LIMIT:
        assert token.opens == (2 if name in TWO_IN_TURN else 1)
        assert FIXTURE_SESSION not in token.closed


@pytest.mark.parametrize("limits", [ONE, ONE_WRITER, NO_LIMIT], ids=["one", "one-writer", "none"])
@pytest.mark.parametrize("broken", [False, True])
def test_a_token_that_wants_a_login_for_digests(
    monkeypatch: pytest.MonkeyPatch, limits: tuple[int | None, int | None], broken: bool
) -> None:
    token = Token(*limits)
    _fake(monkeypatch, token)

    def digest(_raw: Any, _sh: int, _mechanism: int, data: bytes) -> bytes:
        if broken or not token.logged_in:
            raise CkrAssertionError("refused", int(CKR_USER_NOT_LOGGED_IN), "C_DigestInit")
        return hashlib.sha256(data).digest()

    monkeypatch.setattr(machine, "digest_single", digest)
    monkeypatch.setattr(machine, "skip_unless_mechanism", lambda *_a: None)
    rs: Any = SimpleNamespace(raw=token, sh=FIXTURE_SESSION, slot_id=0)
    config = SimpleNamespace(pin="1234", so_pin=None)
    test = machine.TestROvsRWSessionState().test_ro_session_can_digest
    if not broken:
        test(rs, config)
        return
    with pytest.raises(CkrAssertionError):
        test(rs, config)


@pytest.mark.parametrize("key_generation", [True, False])
@pytest.mark.parametrize("fault", ["", "logout-hides-all"])
def test_a_public_object_without_import_is_a_generated_key(
    monkeypatch: pytest.MonkeyPatch, fault: str, key_generation: bool
) -> None:
    token = Token(*NO_LIMIT)
    _fake(monkeypatch, token)

    def refuse(*_args: Any) -> int:
        exc = CkrAssertionError("refused", int(CKR_FUNCTION_NOT_SUPPORTED), "C_CreateObject")
        exc.wanted_ok = True
        raise exc

    def generate(_raw: Any, sh: int, key_type: int, _size: int, attrs: Any) -> int | None:
        named = {CKA_CLASS: CKO_SECRET_KEY, CKA_KEY_TYPE: key_type, **attrs}
        return token.make(sh, named) if key_generation else None

    def find(_raw: Any, sh: int, wanted: Any, **_: Any) -> list[int]:
        assert wanted[CKA_CLASS] == CKO_SECRET_KEY
        return [] if fault and not token.logged_in else token.find(sh, wanted)

    monkeypatch.setattr(machine, "_raw_create_object", refuse)
    monkeypatch.setattr(machine, "find_objects", find)
    monkeypatch.setattr(machine, "find_objects_if_offered", find)
    monkeypatch.setattr(_generated_key, "_generate", generate)
    rs: Any = SimpleNamespace(raw=token, sh=FIXTURE_SESSION, slot_id=0)
    config: Any = SimpleNamespace(pin="1234", so_pin=None)
    run = machine.TestLogoutEffects().test_public_object_remains_after_logout
    if not key_generation:
        with pytest.raises(CkrAssertionError):
            run(rs, config)
    elif fault:
        with pytest.raises(pytest.fail.Exception, match="not found after C_Logout"):
            run(rs, config)
    else:
        run(rs, config)
        assert len(compliance.get_notes()) == 1
    assert not token.objects and set(token.sessions) == {FIXTURE_SESSION}


LOGOUT_ONE = (machine.TestLoginStateTransitions, "test_logout_returns_to_public")
LOGOUT_ALL = (machine.TestConcurrentSessionLogin, "test_logout_affects_all_sessions")
CLOSED = (machine.TestSessionContextManager, "test_open_close_session_works")
PUBLIC = (machine.TestLogoutEffects, "test_public_object_remains_after_logout")
RANDOM = (machine.TestLogoutEffects, "test_generate_random_works_after_logout")
DESTROYS = (machine.TestSessionCloseEffects, "test_close_session_destroys_its_session_objects")


@pytest.mark.parametrize(
    ("fault", "limits", "test"),
    [
        ("logout-does-nothing", ONE, LOGOUT_ONE),
        ("logout-does-nothing", TWO, LOGOUT_ALL),
        ("logout-does-nothing", ONE_WRITER, LOGOUT_ALL),
        ("closed-handle", ONE, CLOSED),
        ("objects-survive", ONE, DESTROYS),
        ("logout-hides-public-objects", ONE, PUBLIC),
        ("logout-refused", ONE, PUBLIC),
        ("logout-refused", ONE, RANDOM),
    ],
    ids=[
        "logout-one",
        "logout-two",
        "logout-one-writer",
        "closed-handle-one",
        "objects-one",
        "public-object",
        "public-refused",
        "random-refused",
    ],
)
def test_a_fault_is_still_reported(
    monkeypatch: pytest.MonkeyPatch,
    fault: str,
    limits: tuple[int | None, int | None],
    test: tuple[type, str],
) -> None:
    monkeypatch.setattr(machine, "skip_unless_generate_random_supported", lambda *_a, **_k: None)
    with pytest.raises((AssertionError, pytest.fail.Exception)):
        _run(monkeypatch, Token(*limits, fault=fault), *test)


def test_a_skip_on_one_session_leaves_no_token_object(monkeypatch: pytest.MonkeyPatch) -> None:
    token = Token(1)
    with pytest.raises(pytest.skip.Exception):
        _run(monkeypatch, token, *PAIRS[0])
    assert token.objects == {}
