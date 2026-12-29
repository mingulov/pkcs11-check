"""What a test says about a public session, if C_Logout is refused, lies, or is not needed.

A scripted token holds one login state and the objects that the tests make. The login of the
session fixture is in place, so a refusal of C_Logout leaves every session a user session.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from types import SimpleNamespace
from typing import Any

import pytest
from _pytest.outcomes import Failed, Skipped

from pkcs11_check import classification
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_CLASS,
    CKA_PRIVATE,
    CKA_TOKEN,
    CKF_LOGIN_REQUIRED,
    CKF_USER_PIN_INITIALIZED,
    CKR_FUNCTION_FAILED,
    CKR_OK,
    CKR_USER_NOT_LOGGED_IN,
    CKS_RW_PUBLIC_SESSION,
    CKS_RW_SO_FUNCTIONS,
    CKS_RW_USER_FUNCTIONS,
    CKU_SO,
    CKU_USER,
)
from pkcs11_check.testcases import _changed_pin, _login_state, _so_login, test_access_levels
from pkcs11_check.testcases import test_session_state_machine as machine
from pkcs11_check.testcases.security import test_public_session_private_creation as creation

CONFIG = SimpleNamespace(
    pin=SimpleNamespace(get_secret_value=lambda: "1234"),
    so_pin=SimpleNamespace(get_secret_value=lambda: "5678"),
)


class Token:
    """``logout`` is "works", "refused" or "lies"; ``open`` shows private objects to all."""

    def __init__(self, *, logout: str = "works", required: bool = True, open: bool = False) -> None:
        self.logout, self.required, self.open = logout, required, open
        self.who: int | None = int(CKU_USER)
        self.objects: dict[int, dict[int, Any]] = {}
        self.next = 40

    def C_Login(self, _sh: int, user: int, _pin: Any, _length: int) -> int:  # noqa: N802
        self.who = int(user)
        return int(CKR_OK)

    def C_Logout(self, _sh: int) -> int:  # noqa: N802
        if self.logout == "refused":
            return int(CKR_FUNCTION_FAILED)
        if self.who is None:
            return int(CKR_USER_NOT_LOGGED_IN)
        if self.logout == "works":
            self.who = None
        return int(CKR_OK)

    def C_GetSessionInfo(self, _sh: int, ref: Any) -> int:  # noqa: N802
        states = {int(CKU_USER): CKS_RW_USER_FUNCTIONS, int(CKU_SO): CKS_RW_SO_FUNCTIONS}
        ref._obj.state = int(states.get(self.who, CKS_RW_PUBLIC_SESSION))  # type: ignore[arg-type]
        ref._obj.flags = 6
        return int(CKR_OK)

    def C_GetTokenInfo(self, _slot: int, ref: Any) -> int:  # noqa: N802
        ref._obj.flags = int(CKF_LOGIN_REQUIRED) if self.required else 0
        return int(CKR_OK)

    def sees_private(self) -> bool:
        return self.open or self.who == CKU_USER

    def make(self, attrs: dict[Any, Any]) -> int:
        told = {int(key): value for key, value in attrs.items()}
        if told.get(CKA_PRIVATE) and not self.sees_private():
            raise CkrAssertionError("refused", int(CKR_USER_NOT_LOGGED_IN))
        self.next += 1
        self.objects[self.next] = told
        return self.next

    def find(self) -> list[int]:
        return [
            each
            for each, told in self.objects.items()
            if self.sees_private() or not told.get(CKA_PRIVATE)
        ]

    def left(self) -> list[int]:
        """The objects that do not end with the session."""
        return [each for each, told in self.objects.items() if told.get(CKA_TOKEN)]

    def read(self, handle: int, wanted: list[int]) -> dict[int, Any]:
        told = {int(CKA_CLASS): 0, **self.objects[handle]}
        return {int(each): told[int(each)] for each in wanted if int(each) in told}


@pytest.fixture(autouse=True)
def _clean_records() -> Iterator[None]:
    classification.clear()
    yield
    classification.clear()


def run(monkeypatch: pytest.MonkeyPatch, test: Callable[..., None], token: Token) -> None:
    stand_ins: dict[str, Any] = {
        "open_in_place": lambda *_a, **_k: 2,
        "raw_open_session": lambda *_a, **_k: 2,
        "_open_access_session_or_skip": lambda *_a, **_k: 2,
        "close_session_quietly": lambda *_a: None,
        "open_session": lambda *_a, **_k: 2,
        "gen_aes_key": lambda _raw, _sh, *_a, attrs, **_k: token.make(attrs),
        "gen_aes_key_or_xfail": lambda _rs, *_a, attrs, **_k: token.make(attrs),
        "make_hkdf_base": lambda _rs, attrs: token.make(attrs),
        "create_object": lambda _raw, _sh, attrs: token.make(attrs),
        "_raw_create_object": lambda _raw, _sh, attrs: token.make(attrs),
        "copy_object": lambda _raw, _sh, _source, attrs: token.make(attrs),
        "find_objects": lambda *_a, **_k: token.find(),
        "find_objects_if_offered": lambda *_a, **_k: token.find(),
        "read_attributes": lambda _raw, _sh, handle, wanted: token.read(handle, wanted),
        "fail_if_public": lambda *_a: None,
        "told_attribute": lambda _raw, _sh, handle, wanted: token.objects[handle].get(wanted),
        "destroy_quietly": lambda _raw, _sh, handle: token.objects.pop(handle, None),
        "destroy_labeled": lambda _raw, _sh, found, _label: [
            token.objects.pop(each, None) for each in list(found)
        ],
        "require_operational_aes_keygen": lambda *_a, **_k: None,
        "skip_unless_create_object_supported": lambda *_a: None,
        "guard_so_lockout": lambda *_a, **_k: None,
        "made_with_label": lambda *_a: None,
        "get_session_info": lambda _raw, _sh: {
            "state": int(CKS_RW_USER_FUNCTIONS if token.who else CKS_RW_PUBLIC_SESSION)
        },
    }
    for module in (machine, test_access_levels, creation, _so_login):
        for name, stand_in in stand_ins.items():
            if hasattr(module, name):
                monkeypatch.setattr(module, name, stand_in)

    class Pair:
        def __enter__(self) -> tuple[int, int]:
            return 2, 3

        def __exit__(self, *_a: Any) -> None:
            return None

    monkeypatch.setattr(machine, "writer_and_other", lambda *_a, **_k: Pair())
    rs = SimpleNamespace(raw=token, sh=1, slot_id=0, has_mechanism=lambda _name: True)
    test(rs, CONFIG)


_PUBLIC = test_access_levels.TestPublicSessionVisibility()
_MATRIX = test_access_levels.TestAccessLevelMatrix()
_RESTRICTED = test_access_levels.TestPublicSessionRestrictions()
_CREATION = creation.TestPublicSessionPrivateCreation()
#: A session without a login must not see or make a private object.
PROTECTED = [
    _PUBLIC.test_public_cannot_see_private_objects,
    _MATRIX.test_token_private_object_invisible_in_public,
    _MATRIX.test_session_private_object_invisible_after_logout,
    _RESTRICTED.test_public_cannot_create_private_token_object,
    _RESTRICTED.test_public_create_private_session_object_rejected,
    _CREATION.test_public_cannot_copy_to_private_object,
    machine.TestLoginStateTransitions().test_logout_returns_to_public,
    machine.TestConcurrentSessionLogin().test_logout_affects_all_sessions,
    machine.TestLogoutEffects().test_private_session_key_invisible_after_logout,
]
#: What it may do, or what an officer sees.
OTHERS = [
    _PUBLIC.test_public_sees_non_private_objects,
    _MATRIX.test_token_public_object_visible_in_public,
    _RESTRICTED.test_public_can_create_non_private_data,
    test_access_levels.TestSOSessionCapabilities().test_so_cannot_use_private_crypto_keys,
    machine.TestLogoutEffects().test_public_object_remains_after_logout,
]
ALL = PROTECTED + OTHERS


def names(tests: list[Any]) -> list[str]:
    return [each.__name__ for each in tests]


@pytest.mark.parametrize("test", ALL, ids=names(ALL))
def test_a_correct_token_passes_and_nothing_stays(
    monkeypatch: pytest.MonkeyPatch, test: Callable[..., None]
) -> None:
    token = Token()
    run(monkeypatch, test, token)
    assert token.left() == []


@pytest.mark.parametrize("test", ALL, ids=names(ALL))
def test_a_refused_logout_ends_the_test_with_the_refusal(
    monkeypatch: pytest.MonkeyPatch, test: Callable[..., None]
) -> None:
    token = Token(logout="refused")
    with pytest.raises(CkrAssertionError) as caught:
        run(monkeypatch, test, token)
    assert (caught.value.operation, caught.value.rv) == ("C_Logout", CKR_FUNCTION_FAILED)
    assert classification.get_records() == []
    assert token.left() == []


@pytest.mark.parametrize("test", ALL, ids=names(ALL))
def test_a_logout_that_ends_nothing_is_blamed_itself(
    monkeypatch: pytest.MonkeyPatch, test: Callable[..., None]
) -> None:
    with pytest.raises(Failed):
        run(monkeypatch, test, Token(logout="lies"))
    (record,) = classification.get_records()
    assert (record.reason, record.kind, record.operation) == (
        "self_contradiction",
        "lifecycle",
        "C_Logout",
    )


@pytest.mark.parametrize("test", PROTECTED, ids=names(PROTECTED))
def test_a_token_that_wants_a_login_must_protect_private_objects(
    monkeypatch: pytest.MonkeyPatch, test: Callable[..., None]
) -> None:
    with pytest.raises(Failed):
        run(monkeypatch, test, Token(open=True))
    (record,) = classification.get_records()
    assert (record.reason, record.severity) == ("self_contradiction", "CRITICAL")


@pytest.mark.parametrize("logout", ["works", "lies"])
@pytest.mark.parametrize("test", PROTECTED, ids=names(PROTECTED))
def test_a_token_that_needs_no_login_is_a_skip(
    monkeypatch: pytest.MonkeyPatch, test: Callable[..., None], logout: str
) -> None:
    with pytest.raises(Skipped, match=r"CKF_LOGIN_REQUIRED not set"):
        run(monkeypatch, test, Token(logout=logout, required=False, open=True))


@pytest.mark.parametrize("test", PROTECTED, ids=names(PROTECTED))
def test_a_token_without_the_flag_that_protects_them_passes(
    monkeypatch: pytest.MonkeyPatch, test: Callable[..., None]
) -> None:
    run(monkeypatch, test, Token(required=False))


def test_nobody_logged_in_is_no_refusal() -> None:
    token = Token()
    token.who = None
    _login_state.log_out(SimpleNamespace(raw=token, slot_id=0), 1)


def test_the_state_is_not_asked_of_a_module_that_does_not_tell_it() -> None:
    token = Token(logout="lies")
    token.C_GetSessionInfo = lambda *_a: int(CKR_FUNCTION_FAILED)  # type: ignore[method-assign]
    _login_state.log_out(SimpleNamespace(raw=token, slot_id=0), 1)


def test_a_refused_logout_is_not_called_another_login_of_the_officer(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def officer(rs: Any, config: Any) -> None:
        with _so_login.so_session(rs, config):
            pass

    monkeypatch.setattr(_so_login, "_SO_PIN_REJECTED", False)
    run(monkeypatch, officer, Token())
    with pytest.raises(CkrAssertionError) as caught:
        run(monkeypatch, officer, Token(logout="refused"))
    assert caught.value.operation == "C_Logout"


def test_a_login_that_is_still_there_does_not_answer_for_the_new_pin() -> None:
    pin = object.__new__(_changed_pin.ChangedPin)
    pin._accepted, pin.new = True, b"4321"
    pin._rs = SimpleNamespace(raw=Token(), slot_id=0)
    assert pin.login(1) == CKR_OK
    pin._rs = SimpleNamespace(raw=Token(logout="refused"), slot_id=0)
    with pytest.raises(CkrAssertionError):
        pin.login(1)


@pytest.mark.parametrize(
    ("flags", "found", "noted"),
    [
        (CKF_USER_PIN_INITIALIZED, [7], True),
        (CKF_USER_PIN_INITIALIZED, [], False),
        (0, [7], False),
        (CKF_USER_PIN_INITIALIZED | CKF_LOGIN_REQUIRED, [7], False),
    ],
    ids=["shown", "hidden", "no PIN", "a failure"],
)
def test_a_pin_that_protects_nothing_leaves_a_note(
    flags: int, found: list[int], noted: bool
) -> None:
    def token_info(_slot: int, ref: Any) -> int:
        ref._obj.flags = int(flags)
        return int(CKR_OK)

    rs = SimpleNamespace(raw=SimpleNamespace(C_GetTokenInfo=token_info), slot_id=0)
    _login_state.note_if_a_pin_protects_nothing(rs, found)
    assert [each.outcome for each in classification.get_records()] == ["xfail"] * noted
