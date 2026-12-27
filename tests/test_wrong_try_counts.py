"""How many wrong PINs and unknown user names a run sends, counted by a fake token.

docs/architecture.md and docs/commands.md state these numbers. A change that raises one of
them has to change this file and those documents.
"""

from __future__ import annotations

import ast
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from _pytest.outcomes import Failed, Skipped, XFailed
from pydantic import SecretStr

from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKF_LOGIN_REQUIRED,
    CKF_PROTECTED_AUTHENTICATION_PATH,
    CKF_SO_PIN_COUNT_LOW,
    CKF_USER_PIN_COUNT_LOW,
    CKF_USER_PIN_INITIALIZED,
    CKR_ARGUMENTS_BAD,
    CKR_OK,
    CKR_OPERATION_NOT_INITIALIZED,
    CKR_PIN_INCORRECT,
    CKR_PIN_LOCKED,
    CKR_USER_ALREADY_LOGGED_IN,
    CKU_CONTEXT_SPECIFIC,
    CKU_SO,
    CKU_USER,
)
from pkcs11_check.testcases import (
    _changed_pin,
    _so_login,
    test_access_levels,
    test_pin,
    test_so_pin,
    test_v30_session,
)
from pkcs11_check.testcases import test_session_state_machine as machine
from pkcs11_check.testcases.ckr import test_ckr_session
from pkcs11_check.testcases.security import test_crypto_weakness, test_ffi_null_pointer
from tests.test_login_state_tests import CONFIG, PINS, Token, run

ROOT = Path(__file__).resolve().parents[1]
OUTCOMES = (CkrAssertionError, AssertionError, Failed, Skipped, XFailed)
NO_SO_PIN_CONFIG = SimpleNamespace(pin=CONFIG.pin, so_pin=None)
EMPTY_SO_PIN_CONFIG = SimpleNamespace(pin=CONFIG.pin, so_pin=SecretStr(""))


class Counting(Token):
    """A token that counts wrong tries; a good login resets the counter if ``resets``."""

    def __init__(
        self,
        *,
        shows_flags: bool = True,
        resets: bool = True,
        empty_name_counted: bool = False,
        counts_while_logged_in: bool = False,
        accepts_wrong: bool = False,
        locked_answer: bool = False,
        name_required: bool = False,
        login_required: bool = True,
        login_user_answers: int | None = None,
        pin_reader: bool = False,
    ) -> None:
        super().__init__(required=login_required)
        #: C_LoginUser returns this and logs nobody in.
        self.login_user_answers = login_user_answers
        #: The token asks at its own reader and ignores the PIN of the call.
        self.pin_reader = pin_reader
        self.shows_flags = shows_flags
        self.resets = resets
        self.empty_name_counted = empty_name_counted
        #: It looks at the empty name before it looks whether somebody is logged in.
        self.counts_while_logged_in = counts_while_logged_in
        self.accepts_wrong = accepts_wrong
        self.locked_answer = locked_answer
        self.name_required = name_required
        self.tries = {int(CKU_USER): 0, int(CKU_SO): 0}
        self.counter = {int(CKU_USER): 0, int(CKU_SO): 0}
        self.good_after_wrong = {int(CKU_USER): True, int(CKU_SO): True}

    def available_function_names(self) -> set[str]:
        return {"C_Login", "C_LoginUser", "C_Logout"}

    def _wrong(self, user: int) -> int:
        self.tries[user] += 1
        self.counter[user] += 1
        self.good_after_wrong[user] = False
        if self.accepts_wrong:
            self.who = user
            return int(CKR_OK)
        return int(CKR_PIN_LOCKED if self.locked_answer else CKR_PIN_INCORRECT)

    def _good(self, user: int) -> int:
        rv = self._answer(user, PINS[user])
        if rv == CKR_OK:
            self.good_after_wrong[user] = True
            if self.resets:
                self.counter[user] = 0
        return rv

    def C_Login(self, sh: int, user: int, pin: Any, length: int) -> int:  # noqa: N802
        value = bytes(pin[:length]) if pin is not None else b""
        if self.pin_reader:
            value = PINS[int(user)]
        if self.who is None and value != PINS[int(user)]:
            rv = self._wrong(int(user))
        elif value == PINS[int(user)]:
            rv = self._good(int(user))
        else:
            rv = self._answer(int(user), value)
        self.logins.append((int(user), value, rv))
        return rv

    def C_LoginUser(  # noqa: N802
        self, sh: int, user: int, pin: Any, length: int, name: Any, name_length: int
    ) -> int:
        if self.login_user_answers is not None:
            return self.login_user_answers
        if self.counts_while_logged_in and not name_length:
            return self._wrong(int(CKU_USER))
        if user == CKU_CONTEXT_SPECIFIC:
            return int(CKR_OPERATION_NOT_INITIALIZED)
        if self.who is None:
            if name_length:
                return self._wrong(int(user))
            if self.name_required:
                return int(CKR_ARGUMENTS_BAD)
            if self.empty_name_counted:
                return self._wrong(int(user))
        return self.C_Login(sh, user, pin, length)

    def C_GetTokenInfo(self, _slot: int, ref: Any) -> int:  # noqa: N802
        flags = int(CKF_USER_PIN_INITIALIZED)
        flags |= int(CKF_LOGIN_REQUIRED) if self.required else 0
        flags |= int(CKF_PROTECTED_AUTHENTICATION_PATH) if self.pin_reader else 0
        if self.shows_flags:
            flags |= int(CKF_USER_PIN_COUNT_LOW) if self.counter[int(CKU_USER)] else 0
            flags |= int(CKF_SO_PIN_COUNT_LOW) if self.counter[int(CKU_SO)] else 0
        ref._obj.flags = flags
        ref._obj.ulMaxSessionCount = 0
        return int(CKR_OK)


#: Every test that can send a wrong PIN, an unknown user name, or a PIN as a role whose
#: PIN it is not, with what it takes from the token in the worst case.
_TESTS: tuple[tuple[type, str], ...] = (
    (test_ckr_session.TestLoginErrors, "test_wrong_pin"),
    (test_v30_session.TestCLoginUser, "test_c_login_user_empty_username_user_type"),
    (test_v30_session.TestCLoginUser, "test_c_login_user_wrong_pin"),
    (test_v30_session.TestCLoginUser, "test_c_login_user_non_empty_username"),
    (test_v30_session.TestCLoginUser, "test_c_login_user_utf8_multibyte_username"),
    (test_v30_session.TestCLoginUser, "test_c_login_user_long_username"),
    (test_v30_session.TestCLoginUser, "test_c_login_user_username_with_embedded_nul"),
    (test_v30_session.TestContextSpecificLogin, "test_context_specific_via_c_login_user"),
    (test_v30_session.TestLoginLogoutCycle, "test_c_login_user_then_logout"),
    (test_v30_session.TestLoginLogoutCycle, "test_double_login_rejected"),
    (test_v30_session.TestLoginUserWithNameRecipe, "test_login_user_with_name_empty_username"),
    (test_v30_session.TestLoginUserWithNameRecipe, "test_login_user_with_name_nonempty_username"),
    (machine.TestLoginConflicts, "test_so_login_while_user_logged_in"),
    (machine.TestROvsRWSessionState, "test_so_login_requires_rw_session"),
    (test_access_levels.TestUserSessionCapabilities, "test_user_cannot_login_as_so"),
    (test_pin.TestWrongPIN, "test_empty_pin_rejected"),
    (test_pin.TestWrongPIN, "test_correct_pin_after_wrong_attempt"),
    (test_pin.TestWrongPIN, "test_wrong_pin_does_not_reveal_objects"),
    (test_pin.TestPINEdgeCases, "test_very_long_pin"),
    (test_pin.TestPINEdgeCases, "test_pin_with_an_extra_character"),
    (test_pin.TestPINEdgeCases, "test_unicode_pin"),
    (test_pin.TestPINEdgeCases, "test_null_bytes_in_pin"),
    (test_so_pin.TestSOLogin, "test_so_login_wrong_pin"),
    (test_crypto_weakness.TestPinTimingSideChannel, "test_pin_timing_side_channel"),
)


def _destructive(cls: type, name: str) -> bool:
    module = __import__(cls.__module__, fromlist=["pytestmark"])
    marks: list[Any] = []
    for owner in (module, cls, getattr(cls, name)):
        found = getattr(owner, "pytestmark", [])
        marks += found if isinstance(found, list) else [found]
    return any(mark.name == "destructive" for mark in marks)


@pytest.fixture(autouse=True)
def _fresh_process(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_so_login, "_SO_PIN_REJECTED", False)
    monkeypatch.setattr(test_v30_session, "_EMPTY_NAME_REFUSED", None, raising=False)
    monkeypatch.setattr(test_pin, "find_objects", lambda *_a: [])
    monkeypatch.setattr(test_pin, "gen_aes_key", lambda *_a: 7)
    monkeypatch.setattr(test_pin, "destroy_quietly", lambda *_a: None)


def _session(monkeypatch: pytest.MonkeyPatch, token: Counting, tests: Any, config: Any) -> None:
    """One after another, as in one process: each starts with the user logged in."""
    for cls, name in tests:
        if token.who is None:
            token.who = int(CKU_USER)
            if token.resets:
                token.counter[int(CKU_USER)] = 0
        try:
            run(monkeypatch, cls, name, token, config)
        except OUTCOMES:
            pass


DEFAULT = tuple(t for t in _TESTS if not _destructive(*t))


@pytest.mark.parametrize("config", [CONFIG, NO_SO_PIN_CONFIG], ids=["so-pin", "no-so-pin"])
@pytest.mark.parametrize(
    ("faults", "user_tries"),
    [
        ({}, 1),
        ({"shows_flags": False, "resets": False}, 1),
        ({"resets": False}, 1),
        ({"empty_name_counted": True}, 2),
        ({"empty_name_counted": True, "shows_flags": False, "resets": False}, 2),
        ({"empty_name_counted": True, "resets": False}, 1),
        ({"counts_while_logged_in": True}, 2),
        ({"counts_while_logged_in": True, "shows_flags": False, "resets": False}, 2),
        ({"counts_while_logged_in": True, "resets": False}, 1),
    ],
)
def test_default_run(
    monkeypatch: pytest.MonkeyPatch, faults: dict[str, bool], user_tries: int, config: Any
) -> None:
    token = Counting(**faults)
    _session(monkeypatch, token, DEFAULT, config)
    assert token.tries == {int(CKU_USER): user_tries, int(CKU_SO): 0}
    assert token.good_after_wrong == {int(CKU_USER): True, int(CKU_SO): True}
    if config.so_pin is None:
        assert not [login for login in token.logins if login[0] == CKU_SO]


#: The default tests that send an empty user name, whoever is logged in.
EMPTY_NAMES = [
    t
    for t in DEFAULT
    if t[1]
    in (
        "test_c_login_user_empty_username_user_type",
        "test_context_specific_via_c_login_user",
        "test_double_login_rejected",
    )
]


@pytest.mark.parametrize("first", range(3))
def test_any_refused_empty_name_is_the_last_one(
    monkeypatch: pytest.MonkeyPatch, first: int
) -> None:
    """Whichever of the tests comes first in a process, also if the first one is left out."""
    token = Counting(counts_while_logged_in=True, shows_flags=False, resets=False)
    _session(monkeypatch, token, EMPTY_NAMES[first:] + EMPTY_NAMES[:first], CONFIG)
    assert token.tries[int(CKU_USER)] == 1


def test_a_process_for_each_test_sends_each_empty_name(monkeypatch: pytest.MonkeyPatch) -> None:
    token = Counting(counts_while_logged_in=True)
    for one in DEFAULT:
        monkeypatch.setattr(test_v30_session, "_EMPTY_NAME_REFUSED", None)
        _session(monkeypatch, token, [one], CONFIG)
    assert token.tries[int(CKU_USER)] == 4
    assert token.good_after_wrong[int(CKU_USER)]


#: The wrong tries of each destructive test (user, SO), on a token that shows no flags.
DESTRUCTIVE = {
    "test_c_login_user_then_logout": (1, 0),
    "test_login_user_with_name_empty_username": (1, 0),
    "test_c_login_user_wrong_pin": (1, 0),
    "test_c_login_user_non_empty_username": (1, 0),
    "test_c_login_user_utf8_multibyte_username": (1, 0),
    "test_c_login_user_long_username": (1, 0),
    "test_c_login_user_username_with_embedded_nul": (1, 0),
    "test_login_user_with_name_nonempty_username": (1, 0),
    "test_empty_pin_rejected": (1, 0),
    "test_correct_pin_after_wrong_attempt": (1, 0),
    "test_wrong_pin_does_not_reveal_objects": (1, 0),
    "test_very_long_pin": (1, 0),
    "test_pin_with_an_extra_character": (1, 0),
    "test_unicode_pin": (1, 0),
    "test_null_bytes_in_pin": (1, 0),
    "test_so_login_wrong_pin": (0, 1),
    "test_pin_timing_side_channel": (50, 0),
}


@pytest.mark.parametrize(("cls", "name"), [t for t in _TESTS if _destructive(*t)])
def test_destructive_test(monkeypatch: pytest.MonkeyPatch, cls: type, name: str) -> None:
    token = Counting(shows_flags=False, resets=False, empty_name_counted=True)
    _session(monkeypatch, token, [(cls, name)], CONFIG)
    assert (token.tries[int(CKU_USER)], token.tries[int(CKU_SO)]) == DESTRUCTIVE[name]
    assert token.good_after_wrong == {int(CKU_USER): True, int(CKU_SO): True}


@pytest.mark.parametrize(
    "name",
    # The other two guard once and then spend their own number.
    [
        n
        for n in DESTRUCTIVE
        if n not in ("test_so_login_wrong_pin", "test_pin_timing_side_channel")
    ],
)
def test_a_counted_try_is_not_repeated_where_the_flags_show_it(
    monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    token = Counting(resets=False, empty_name_counted=True)
    cls = next(c for c, n in _TESTS if n == name)
    _session(monkeypatch, token, [(cls, name), (cls, name)], CONFIG)
    # Most of test_pin does not ask for COUNT_LOW: it spends tries until the last one.
    until_the_last = cls.__module__.endswith("test_pin") and "extra" not in name
    assert token.tries[int(CKU_USER)] == (2 if until_the_last else 1)


WRONG_PIN_TESTS = [
    t for t in _TESTS if "wrong" in t[1] or t[0].__module__.endswith("test_pin") or "timing" in t[1]
]


@pytest.mark.parametrize(("cls", "name"), WRONG_PIN_TESTS)
def test_a_wrong_pin_is_not_judged_at_a_pin_reader(
    monkeypatch: pytest.MonkeyPatch, cls: type, name: str
) -> None:
    token = Counting(pin_reader=True)
    with pytest.raises(Skipped, match="at its own reader"):
        if cls.__module__.endswith("test_pin"):
            rs = SimpleNamespace(raw=token, sh=1, slot_id=0)
            test_pin.spared_pin.__wrapped__(rs, CONFIG)  # type: ignore[attr-defined]
        else:
            run(monkeypatch, cls, name, token)
    assert not token.logins


@pytest.mark.parametrize("config", [NO_SO_PIN_CONFIG, EMPTY_SO_PIN_CONFIG], ids=["none", "empty"])
def test_no_so_pin_sends_no_so_login_in_a_destructive_run(
    monkeypatch: pytest.MonkeyPatch, config: Any
) -> None:
    token = Counting()
    _session(monkeypatch, token, _TESTS, config)
    assert not [login for login in token.logins if login[0] == CKU_SO]


def _not_skipped(monkeypatch: pytest.MonkeyPatch, cls: type, name: str, token: Counting) -> None:
    try:
        run(monkeypatch, cls, name, token)
    except Skipped as exc:
        raise AssertionError(f"skipped: {exc}") from exc


@pytest.mark.parametrize(
    ("cls", "name"),
    [
        (test_ckr_session.TestLoginErrors, "test_wrong_pin"),
        (test_v30_session.TestCLoginUser, "test_c_login_user_wrong_pin"),
        (test_pin.TestPINEdgeCases, "test_very_long_pin"),
        (test_pin.TestPINEdgeCases, "test_pin_with_an_extra_character"),
    ],
)
@pytest.mark.parametrize("fault", ["resets", "login_required"])
def test_a_wrong_pin_that_is_accepted_fails(
    monkeypatch: pytest.MonkeyPatch, cls: type, name: str, fault: str
) -> None:
    token = Counting(accepts_wrong=True, **{fault: False})
    with pytest.raises(Failed):
        _not_skipped(monkeypatch, cls, name, token)
    assert token.good_after_wrong[int(CKU_USER)]


@pytest.mark.parametrize("login_required", [True, False])
def test_a_wrong_so_pin_that_is_accepted_fails(
    monkeypatch: pytest.MonkeyPatch, login_required: bool
) -> None:
    token = Counting(accepts_wrong=True, login_required=login_required)
    with pytest.raises(Failed):
        _not_skipped(monkeypatch, test_so_pin.TestSOLogin, "test_so_login_wrong_pin", token)
    assert token.good_after_wrong == {int(CKU_USER): True, int(CKU_SO): True}


@pytest.mark.parametrize(
    ("cls", "name"),
    [
        (test_pin.TestWrongPIN, "test_correct_pin_after_wrong_attempt"),
        (test_pin.TestWrongPIN, "test_wrong_pin_does_not_reveal_objects"),
        (test_pin.TestPINEdgeCases, "test_unicode_pin"),
    ],
)
def test_locked_although_the_right_pin_works_is_an_expected_failure(
    monkeypatch: pytest.MonkeyPatch, cls: type, name: str
) -> None:
    with pytest.raises(XFailed, match="right PIN logs in afterwards"):
        run(monkeypatch, cls, name, Counting(locked_answer=True))


@pytest.mark.parametrize(
    ("cls", "name"),
    [
        (test_v30_session.TestCLoginUser, "test_c_login_user_empty_username_user_type"),
        (test_v30_session.TestLoginUserWithNameRecipe, "test_login_user_with_name_empty_username"),
        (test_v30_session.TestLoginLogoutCycle, "test_c_login_user_then_logout"),
    ],
)
def test_a_refused_empty_name_gets_one_verdict(
    monkeypatch: pytest.MonkeyPatch, cls: type, name: str
) -> None:
    with pytest.raises(XFailed):
        run(monkeypatch, cls, name, Counting(name_required=True))


@pytest.mark.parametrize(
    ("cls", "name"),
    [
        (test_v30_session.TestCLoginUser, "test_c_login_user_non_empty_username"),
        (
            test_v30_session.TestLoginUserWithNameRecipe,
            "test_login_user_with_name_nonempty_username",
        ),
    ],
)
def test_a_refused_unknown_name_passes(
    monkeypatch: pytest.MonkeyPatch, cls: type, name: str
) -> None:
    run(monkeypatch, cls, name, Counting())


@pytest.mark.parametrize(
    ("cls", "name"),
    [
        (test_ffi_null_pointer.TestNullPinBuffer, "test_init_pin_null_with_length"),
        (test_ffi_null_pointer.TestNullInitToken, "test_init_token_null_pin"),
        (test_ffi_null_pointer.TestNullInitToken, "test_init_token_null_label"),
    ],
)
def test_an_so_call_probe_needs_a_configured_so_pin(
    monkeypatch: pytest.MonkeyPatch, cls: type, name: str
) -> None:
    monkeypatch.setattr(_changed_pin, "run_probe", lambda *_a, **_k: pytest.fail("sent"))
    with pytest.raises(Skipped, match="No SO PIN configured"):
        getattr(cls(), name)(NO_SO_PIN_CONFIG)


@pytest.mark.parametrize("answer", [CKR_OK, CKR_USER_ALREADY_LOGGED_IN], ids=["ok", "already"])
@pytest.mark.parametrize(
    ("cls", "name"),
    [t for t in DEFAULT if "LoginUser" in t[0].__name__ or "c_login_user" in t[1]],
)
def test_a_login_user_that_logs_nobody_in_fails(
    monkeypatch: pytest.MonkeyPatch, cls: type, name: str, answer: int
) -> None:
    with pytest.raises(Failed):
        _not_skipped(monkeypatch, cls, name, Counting(login_user_answers=int(answer)))


#: Where a PIN or a user name is sent other than through ``login_user`` (the configured PIN).
#: A new entry needs its count above, or a reason in the documents.
_SENDERS = """
_changed_pin.py::_login
_changed_pin.py::_officer_sets_old
_changed_pin.py::_restore
_login_state.py::login_after_logout
_login_state.py::officer_login_after
_probes/_good_logins.py::_login
_probes/_good_logins.py::give_user_pin_back
_probes/ckr_destructive.py::_init_pin_not_logged_in
_probes/ckr_destructive.py::_init_pin_short_pin
_probes/ckr_destructive.py::_init_pin_token_not_initialized
_probes/ckr_destructive.py::_init_token_session_exists
_probes/ckr_destructive.py::_init_token_wrong_so_pin
_probes/ckr_destructive.py::_set_pin_wrong_old
_probes/ffi_null_pointer.py::_init_token
_probes/ffi_null_pointer.py::_run_init_pin_null
_probes/ffi_null_pointer.py::_run_login_null_pin
_probes/ffi_null_pointer.py::_run_set_pin_null_new_pin
_probes/ffi_null_pointer.py::_run_set_pin_null_old_pin
_probes/_process_worker.py::do_change_pin
_probes/mutex_workload.py::_control
_probes/token_admin.py::_init_pin_and_login
_probes/token_admin.py::_init_token
_probes/token_admin.py::_login
_probes/token_admin.py::_qc11b_pin_lengths
_probes/token_admin.py::_qc11c_concurrent_pin
_probes/token_admin.py::_qc11c_journey
_probes/token_admin.py::_qc9b_cross_token
_probes/token_admin.py::_setup_burn_session
_probes/token_admin.py::race
_probes/v30_session.py::_cancel_after_digest_init
_so_login.py::so_session
_two_tokens.py::log_in
ckr/test_ckr_session.py::test_already_logged_in
ckr/test_ckr_session.py::test_wrong_pin
security/test_crypto_weakness.py::test_pin_timing_side_channel
security/test_public_session_private_creation.py::_login_user_raw
security/test_public_session_private_creation.py::_qc10a_login_user_verified
security/test_public_session_private_creation.py::_qc10a_restore_user
security/test_public_session_private_creation.py::_qc10a_so_login_scope
test_access_levels.py::_login_user_raw
test_access_levels.py::test_always_authenticate_with_context_login
test_access_levels.py::test_so_can_init_pin
test_access_levels.py::test_so_login_rejected_on_ro_session
test_access_levels.py::test_so_login_succeeds_on_rw_session
test_access_levels.py::test_so_user_mutual_exclusion
test_access_levels.py::test_user_cannot_login_as_so
test_always_authenticate.py::_context_specific_login
test_pin.py::_try_login
test_pin.py::test_correct_pin_after_wrong_attempt
test_pin.py::test_empty_pin_rejected
test_pin.py::test_null_bytes_in_pin
test_pin.py::test_pin_with_an_extra_character
test_pin.py::test_unicode_pin
test_pin.py::test_very_long_pin
test_pin.py::test_wrong_pin_does_not_reveal_objects
test_private_object_access.py::_cleanup
test_private_object_access.py::_login_user
test_ro_session_restrictions.py::_login_ro
test_session_state_machine.py::_login_user_raw
test_session_state_machine.py::test_so_login_requires_rw_session
test_session_state_machine.py::test_so_login_while_user_logged_in
test_session_state_machine.py::test_user_login_via_second_session_rejected
test_so_pin.py::test_set_pin_changes_pin
test_so_pin.py::test_so_empty_pin_must_not_fail_open
test_so_pin.py::test_so_login_wrong_pin
test_so_pin.py::test_user_and_so_cannot_coexist
test_two_slots.py::_give_pin
test_two_slots.py::_works_without
test_two_slots.py::test_a_new_pin_of_the_second_token_is_none_of_the_tested_one
test_two_slots.py::test_a_new_second_token_leaves_the_tested_one_as_it_was
test_two_slots.py::test_a_wrong_pin_on_the_second_token_leaves_the_login_on_the_tested_one
test_v30_session.py::_login_user_while_logged_in
test_v30_session.py::_login_with_empty_name
test_v30_session.py::_raw_login
test_v30_session.py::_raw_login_user
test_v30_session.py::test_c_login_user_long_username
test_v30_session.py::test_c_login_user_non_empty_username
test_v30_session.py::test_c_login_user_username_with_embedded_nul
test_v30_session.py::test_c_login_user_utf8_multibyte_username
test_v30_session.py::test_c_login_user_wrong_pin
test_v30_session.py::test_context_specific_login_uses_c_login
test_v30_session.py::test_context_specific_login_without_active_op
test_v30_session.py::test_double_login_rejected
test_v30_session.py::test_login_user_with_name_empty_username
test_v30_session.py::test_login_user_with_name_nonempty_username
"""


def _senders() -> set[str]:
    calls = {
        "C_Login",
        "C_LoginUser",
        "C_SetPIN",
        "C_InitPIN",
        "C_InitToken",
        "set_pin",
        "init_pin",
        "_raw_login",
        "_raw_login_user",
        "_try_login",
        "login_user_with_name",
        "wrong_pin_like",
    }
    root = ROOT / "src" / "pkcs11_check" / "testcases"
    found = set()
    for path in root.rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if not isinstance(node, ast.FunctionDef):
                continue
            for call in ast.walk(node):
                if isinstance(call, ast.Call):
                    func = call.func
                    called = func.attr if isinstance(func, ast.Attribute) else None
                    called = func.id if isinstance(func, ast.Name) else called
                    first = call.args[0] if call.args else None
                    if called in ("ask", "need") and isinstance(first, ast.Constant):
                        called = first.value  # `Side` takes the name of the function
                    if called in calls:
                        found.add(f"{path.relative_to(root).as_posix()}::{node.name}")
    return found


def test_no_unlisted_place_sends_a_pin() -> None:
    assert _senders() == set(_SENDERS.split())


@pytest.mark.parametrize("document", ["docs/architecture.md", "docs/commands.md"])
def test_the_documents_state_the_numbers(document: str) -> None:
    text = " ".join((ROOT / document).read_text(encoding="utf-8").split())
    assert "A default run sends one wrong user PIN" in text
    if document.endswith("commands.md"):
        for stated in (
            "Up to 68 wrong user tries",
            "so up to 72",
            "up to 3 wrong SO tries",
            "two in the worst",
            "four with `--isolation test`",
        ):
            assert stated in text
