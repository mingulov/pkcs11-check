"""Tests that say "without a login" log the user out, and judge what a public session gives.

A login counts for all sessions of an application with a token, and the fixtures log the user in.
So a further session without a call of C_Login is no public one.
"""

from __future__ import annotations

import hashlib
import sys
from collections.abc import Callable, Iterator
from contextlib import nullcontext
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification as shared
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKF_LOGIN_REQUIRED,
    CKR_GENERAL_ERROR,
    CKR_OK,
    CKR_USER_NOT_LOGGED_IN,
)
from pkcs11_check.testcases import (
    _login_state,
    test_access_control,
    test_access_levels,
    test_object_visibility,
    test_session_state_machine,
)
from pkcs11_check.testcases.security import test_api_security

_Case = tuple[ModuleType, Callable[[Any, Any], None]]
_control = test_access_control.TestPrivateAttribute()
_levels, _seen = test_access_levels.TestAccessLevelMatrix(), test_object_visibility
_public = test_access_levels.TestPublicSessionVisibility()
_states = test_session_state_machine.TestLoginTypeSpecificity()

_PUBLIC: dict[str, _Case] = {
    "visibility": (_seen, _seen.TestPrivateVisibility().test_public_object_visible_without_login),
    "control": (test_access_control, _control.test_non_private_object_visible_without_login),
    "levels": (test_access_levels, _levels.test_token_public_object_visible_in_public),
    "public": (test_access_levels, _public.test_public_sees_non_private_objects),
}
_PRIVATE: dict[str, _Case] = {
    "hidden": (_seen, _seen.TestPrivateVisibility().test_private_object_hidden_without_login),
    "security": (
        test_api_security,
        test_api_security.TestAccessControl().test_no_login_private_objects_invisible,
    ),
}
_SESSION: dict[str, _Case] = {
    "session": (test_access_levels, _levels.test_session_public_object_visible_in_public),
}
_USES: dict[str, _Case] = {
    "digest": (test_access_levels, _public.test_public_session_can_digest),
    "random": (test_access_levels, _public.test_public_session_can_generate_random),
    "digest in a state": (test_session_state_machine, _states.test_digest_without_login),
    "random in a state": (test_session_state_machine, _states.test_generate_random_without_login),
}


class _Token:
    """Stands in for the module below one test. It knows whether the user is logged in."""

    def __init__(
        self, found: list[int], refuses: int | None = None, flags: int = int(CKF_LOGIN_REQUIRED)
    ) -> None:
        self.found, self.refuses, self.flags = found, refuses, flags
        self.logged_in = True  # by the fixture
        self.judged_at: list[bool] = []
        self.removed: list[str] = []
        self.raw = SimpleNamespace(C_Logout=self._logout, C_GetTokenInfo=self._token_info)

    def _logout(self, _session: int) -> int:
        self.logged_in, was = False, self.logged_in
        return int(CKR_OK if was else CKR_USER_NOT_LOGGED_IN)

    def _token_info(self, _slot: int, info: Any) -> int:
        info._obj.flags = self.flags
        return int(CKR_OK)

    def login(self, *_args: Any) -> None:
        self.logged_in = True

    def search(self, *_args: Any, **_kwargs: Any) -> list[int]:
        self.judged_at.append(self.logged_in)
        return self.found

    def use(self, *_args: Any, **_kwargs: Any) -> bytes:
        self.judged_at.append(self.logged_in)
        if self.refuses is not None:
            raise CkrAssertionError("refused", self.refuses, "C_DigestInit")
        return bytes(16)

    def digest(self, _raw: Any, _sh: int, _mechanism: int, data: bytes) -> bytes:
        self.use()
        return hashlib.sha256(data).digest()

    def remove(self, name: str) -> Callable[..., None]:
        return lambda *_a, **_k: self.removed.append(name)


def _run(monkeypatch: pytest.MonkeyPatch, case: _Case, token: _Token) -> None:
    module, test = case
    answers: dict[str, Any] = {
        "find_objects": token.search,
        "digest_single": token.digest,
        "generate_random": token.use,
        "get_pin_bytes": lambda _config: b"1234",
        "logged_in_session": lambda *_a, **_k: nullcontext(1),
        "own_session_replaced": lambda _rs: False,
        "read_attributes": lambda _raw, _sh, _handle, wanted: {wanted[0]: b"public-data"},
        "login_user": token.login,
        "_login_user_raw": token.login,
        "_logout_safe": lambda *_a: token.raw.C_Logout(1),
    }
    answers |= {name: token.remove(name) for name in ("_remove_data", "destroy_labeled")}
    if module is not test_access_levels:
        answers["destroy_quietly"] = token.remove("destroy_quietly")
    sessions = ("_open_ro_session", "open_in_place", "raw_open_session")
    objects = ("create_object", "_create_data_obj", "_create_access_data_object")
    answers |= dict.fromkeys((*sessions, *objects), lambda *_a, **_k: 2)
    answers["_open_rw_session"] = lambda *_a, **_k: token.login() or 1
    nothing = ("skip_if_token_write_protected", "skip_if_data_objects_unsupported")
    nothing += ("close_session_quietly", "skip_unless_generate_random_supported")
    nothing += ("fail_if_made_differently", "skip_unless_mechanism")
    for name in (*answers, *nothing):
        if hasattr(module, name):
            monkeypatch.setattr(module, name, answers.get(name, lambda *_a, **_k: None))
    monkeypatch.setattr(_login_state, "login_user", token.login)
    has = SimpleNamespace(raw=token.raw, sh=1, slot_id=0, has_mechanism=lambda _name: True)
    test(has, None)


@pytest.fixture(autouse=True)
def _fresh() -> Iterator[None]:
    shared.clear()
    yield
    shared.clear()


@pytest.mark.parametrize("name", [*_PUBLIC, *_SESSION])
def test_a_public_object_is_searched_for_without_a_login(
    monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    token = _Token([9])
    _run(monkeypatch, {**_PUBLIC, **_SESSION}[name], token)
    assert token.judged_at[0] is False
    assert shared.get_records() == [] and len(token.removed) == (name in _PUBLIC)


@pytest.mark.parametrize("name", _PUBLIC)
def test_a_public_object_that_is_not_found_is_a_deviation(
    monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    token = _Token([])
    with pytest.raises(pytest.xfail.Exception, match="without a login"):
        _run(monkeypatch, _PUBLIC[name], token)
    (record,) = shared.get_records()
    assert (record.reason, record.operation) == ("honest_deviation", "C_FindObjects")
    assert len(token.removed) == 1, "the object stays on the token"


_CROSS = test_object_visibility.TestSessionObjectCrossVisibility()
_DESTROY = test_object_visibility.TestCrossSessionDestruction()


@pytest.mark.parametrize(
    "test",
    [
        *(case[1] for case in _SESSION.values()),
        _CROSS.test_session_object_visible_in_concurrent_session,
        _DESTROY.test_destroy_session_object_cross_session,
    ],
)
def test_a_session_object_that_another_session_does_not_find_is_a_deviation(
    monkeypatch: pytest.MonkeyPatch, test: Any
) -> None:
    """All sessions of an application share its session objects."""
    module = sys.modules[test.__func__.__module__]
    monkeypatch.setattr(module, "destroy_quietly", lambda *_a: None)
    with pytest.raises(pytest.xfail.Exception, match="all sessions share"):
        _run(monkeypatch, (module, test), _Token([]))
    (record,) = shared.get_records()
    assert (record.reason, record.operation) == ("honest_deviation", "C_FindObjects")


@pytest.mark.parametrize("name", _PRIVATE)
def test_a_private_object_that_is_found_is_a_failure(
    monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    token = _Token([])
    _run(monkeypatch, _PRIVATE[name], token)
    assert token.judged_at[0] is False and shared.get_records() == []
    token = _Token([9])
    with pytest.raises(pytest.fail.Exception, match="without a login"):
        _run(monkeypatch, _PRIVATE[name], token)
    (record,) = shared.get_records()
    assert (record.reason, record.kind) == ("self_contradiction", "policy")
    assert len(token.removed) == (name == "hidden"), "the object stays on the token"
    with pytest.raises(pytest.skip.Exception, match="needs no login"):
        _run(monkeypatch, _PRIVATE[name], _Token([9], flags=0))


@pytest.mark.parametrize("name", _USES)
def test_a_use_without_a_login_is_one(monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    token = _Token([])
    _run(monkeypatch, _USES[name], token)
    assert token.judged_at == [False] and token.logged_in
    # The standard leaves it to the token whether these need a login.
    with pytest.raises(pytest.skip.Exception, match="wants a login"):
        _run(monkeypatch, _USES[name], _Token([], int(CKR_USER_NOT_LOGGED_IN)))
    with pytest.raises(CkrAssertionError):
        _run(monkeypatch, _USES[name], _Token([], int(CKR_GENERAL_ERROR)))
