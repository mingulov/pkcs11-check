"""What `test_two_slots` finds in a module that mixes up two tokens, and in a correct one."""

from __future__ import annotations

import ctypes
import json
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from types import SimpleNamespace
from typing import Any

import pytest
from _pytest.outcomes import Failed, Skipped, XFailed
from pydantic import SecretStr

from pkcs11_check import classification
from pkcs11_check.core import changed_pins
from pkcs11_check.core.second_token import HOW_TO_GIVE, SECOND_TOKEN_ENV
from pkcs11_check.raw import recipes
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases import test_two_slots as tests
from pkcs11_check.testcases._two_tokens import SECOND, TESTED, SecondSession, Side, TwoTokens
from tests._two_token_module import (
    MECHANISMS,
    PINS,
    SLOTS,
    SO_PINS,
    TwoTokenModule,
    _Object,
)

CONFIG = SimpleNamespace(
    pin=SecretStr(PINS[70].decode()),
    other_slot="1",
    other_pin=SecretStr(PINS[71].decode()),
    other_so_pin=SecretStr(SO_PINS[71].decode()),
)
_WITH_FILE = {
    "test_a_wrong_pin_on_the_second_token_leaves_the_login_on_the_tested_one",
    "test_a_new_pin_of_the_second_token_is_none_of_the_tested_one",
}
_WITH_CONFIG = {*_WITH_FILE, "test_a_new_second_token_leaves_the_tested_one_as_it_was"}
Case = tuple[type, str, tuple[Any, ...]]


def _cases() -> Iterator[Case]:
    """Every test of the file with every value of its parameters, except the process of threads."""
    for cls in vars(tests).values():
        if not isinstance(cls, type) or not cls.__name__.startswith("Test"):
            continue
        for name, function in vars(cls).items():
            if not name.startswith("test_") or cls is tests.TestThreads:
                continue
            every: list[dict[str, Any]] = [{}]
            for mark in getattr(function, "pytestmark", ()):
                if mark.name == "parametrize":
                    key, values = mark.args[:2]
                    every = [{**each, key: value} for each in every for value in values]
            for each in every:
                yield cls, name, tuple(sorted(each.items()))


CASES = list(_cases())


@pytest.fixture(autouse=True)
def _clean(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.delenv(SECOND_TOKEN_ENV, raising=False)
    monkeypatch.setattr(changed_pins, "note", lambda _: None)
    monkeypatch.setattr(changed_pins, "clear", lambda: None)
    monkeypatch.setattr(changed_pins, "give_up", lambda _: None)
    yield
    recipes.consume_session_reopen_request()
    classification.clear()


@contextmanager
def _two(module: Any, config: Any = CONFIG) -> Iterator[tuple[TwoTokens, Any]]:
    from pkcs11_check.raw.bootstrap import login_user, open_session

    sh = open_session(module, SLOTS[0], 6)
    if config.pin:
        login_user(module, sh, 1, PINS[70])
    names = frozenset({"any"})
    ids = frozenset(int(each) for each in MECHANISMS)
    rs = SimpleNamespace(raw=module, sh=sh, slot_id=SLOTS[0], mechanisms=names, _mechanism_ids=ids)
    second = SecondSession(module, config, SLOTS[0])
    yield second.beside(rs, config), SimpleNamespace(session=second)


def _run(module: Any, case: Case, config: Any = CONFIG) -> tuple[str, str]:
    """(outcome, text) of one test."""
    cls, name, params = case
    given = dict(params)
    classification.clear()
    try:
        with _two(module, config) as (two, of_file):
            if name in _WITH_FILE:
                given["_second_of_file"] = of_file
            if name in _WITH_CONFIG:
                given["p11_config"] = config
            if two.tested.sh == two.second.sh and name != "test_each_session_belongs_to_its_slot":
                return "skipped", tests._SAME_NUMBER
            if two.refused_beside and name != "test_the_user_is_logged_in_to_both":
                return "skipped", tests._ONE_LOGIN
            getattr(cls(), name)(*(two,), **given)
    except (Failed, XFailed, Skipped) as error:
        return {Failed: "failed", XFailed: "xfailed", Skipped: "skipped"}[type(error)], str(error)
    return "passed", ""


def _name(case: Case) -> str:
    return "-".join([case[1], *(str(value) for _, value in case[2])])


def test_a_correct_module_passes_every_test() -> None:
    results = {_name(case): _run(TwoTokenModule(), case) for case in CASES}
    assert {name: found for name, found in results.items() if found[0] != "passed"} == {}


#: fault -> (the test that has to find it, a part of its text, its severity)
FAULTS = {
    "one login for both": (
        "test_a_login_counts_for_one_token",
        "C_Login to the tested token logged the user in to the second token as well",
        "CRITICAL",
    ),
    "one logout for both": (
        "test_a_logout_counts_for_one_token",
        "C_Logout on the tested token logged out the user of the second token",
        "HIGH",
    ),
    "a wrong PIN logs out both": (
        "test_a_wrong_pin_on_the_second_token_leaves_the_login_on_the_tested_one",
        "a wrong PIN for the second token logged out the user of the tested token",
        "HIGH",
    ),
    "C_CloseAllSessions closes everything": (
        "test_closing_one_token_leaves_the_other_alone",
        "C_CloseAllSessions for the second token closed the session on the tested token",
        "HIGH",
    ),
    "closing one token logs out both": (
        "test_closing_one_token_leaves_the_other_alone",
        "C_CloseSession for the second token logged out the user of the tested token",
        "HIGH",
    ),
    "closing the tested token ends the other sessions": (
        "test_closing_one_token_leaves_the_other_alone",
        "C_CloseSession for the tested token closed the session on the second token",
        "HIGH",
    ),
    "one login at a time": (
        "test_the_user_is_logged_in_to_both",
        "CKR_USER_ANOTHER_ALREADY_LOGGED_IN while the user was logged in to the tested token",
        "HIGH",
    ),
    "C_Logout does nothing": (
        "test_a_logout_counts_for_one_token",
        "C_Logout on the second token did not log out the user",
        "HIGH",
    ),
    "C_Logout does nothing on the other token": (
        "test_a_login_counts_for_one_token",
        "C_Logout on the second token did not log out the user",
        "HIGH",
    ),
    "same session handles": (
        "test_each_session_belongs_to_its_slot",
        "no call can tell the two apart",
        "HIGH",
    ),
    "wrong slot in the session info": (
        "test_each_session_belongs_to_its_slot",
        "the slot ID 70 for the session on the second token, which is in the slot 71",
        "HIGH",
    ),
    "a search finds objects of both": (
        "test_a_search_finds_only_objects_of_its_token",
        "C_FindObjects in a session of the second token finds an object of the tested token",
        "CRITICAL",
    ),
    "one operation for both": (
        "test_in_turns",
        "CKR_OPERATION_ACTIVE, but only while the other token has an active digest",
        "HIGH",
    ),
    "data goes to the last operation": (
        "test_in_turns",
        "but only while the other token has an active encryption",
        "HIGH",
    ),
    "C_SessionCancel ends both": (
        "test_the_end_of_one_leaves_the_other",
        "but only while C_SessionCancel ends a digest on the other token",
        "HIGH",
    ),
    "one PIN for both": (
        "test_a_new_pin_of_the_second_token_is_none_of_the_tested_one",
        "C_SetPIN on the second token changed the PIN of the tested token",
        "CRITICAL",
    ),
    "C_InitToken erases both": (
        "test_a_new_second_token_leaves_the_tested_one_as_it_was",
        "C_InitToken on the second token destroyed an object of the tested token",
        "HIGH",
    ),
    "sessions elsewhere stop C_InitToken": (
        "test_a_new_second_token_leaves_the_tested_one_as_it_was",
        "CKR_SESSION_EXISTS as long as a session was open on the tested token",
        "HIGH",
    ),
}


@pytest.mark.parametrize("fault", FAULTS)
def test_a_mix_up_is_found_and_named(fault: str) -> None:
    test, text, severity = FAULTS[fault]
    found = []
    for case in CASES:
        if case[1] == test:
            outcome, said = _run(TwoTokenModule(fault), case)
            severities = {each.severity for each in classification.get_records()}
            found.append((outcome, said, severities))
    assert any(o == "failed" and text in said and severity in s for o, said, s in found), found


_STOLEN = {
    ("test_read", ()): "C_GetAttributeValue",
    ("test_change", ()): "C_SetAttributeValue",
    ("test_copy", ()): "C_CopyObject",
    ("test_destroy", ()): "C_DestroyObject",
    ("test_cipher", ("Encrypt",)): "encrypted with its key",
    ("test_cipher", ("Decrypt",)): "decrypted with its key",
    ("test_mac", ()): "made the MAC of its key",
    ("test_sign", ()): "signed with its private key",
    ("test_wrap_with_the_key", ()): "wrapped with its key",
    ("test_wrap_the_key", ()): "wrapped its key with one of the second token",
    ("test_derive", ()): "derived a key from its key",
}


@pytest.mark.parametrize("private", [False, True])
@pytest.mark.parametrize("use", _STOLEN, ids=lambda use: "-".join([use[0], *use[1]]))
def test_a_common_table_of_handles_is_found_in_every_use(
    use: tuple[str, tuple[str, ...]], private: bool
) -> None:
    (case,) = (
        case
        for case in CASES
        if case[0] is tests.TestHandles
        and case[1] == use[0]
        and dict(case[2])["private"] is private
        and dict(case[2]).get("operation") in (*use[1], *([None] if not use[1] else []))
    )
    outcome, text = _run(TwoTokenModule("one table of handles"), case)
    assert outcome == "failed" and _STOLEN[use] in text, text
    (record,) = classification.get_records()
    is_key = not _STOLEN[use].startswith("C_")
    assert record.severity == ("CRITICAL" if private or is_key else "HIGH")


@pytest.mark.parametrize("private", [False, True])
@pytest.mark.parametrize(
    ("rv", "expected"),
    [(ck.CKR_OK, "failed"), (ck.CKR_ACTION_PROHIBITED, "xfailed"), (0x1FF, "failed")],
)
def test_an_object_that_the_other_token_sees_and_does_not_destroy(
    rv: int, expected: str, private: bool
) -> None:
    """It is the object of the tested token, so it is no object of the second one."""

    class Keeps(TwoTokenModule):
        def C_DestroyObject(self, sh: int, handle: int) -> int:  # noqa: N802
            owner = self.objects.get(int(handle))
            if owner is not None and owner.slot != self.sessions[sh].slot:
                return int(rv)
            return super().C_DestroyObject(sh, handle)

    (case,) = (
        case
        for case in CASES
        if case[:2] == (tests.TestHandles, "test_destroy") and dict(case[2])["private"] is private
    )
    outcome, text = _run(Keeps("one table of handles"), case)
    assert outcome == expected and "C_DestroyObject" in text, (outcome, text)


@pytest.mark.parametrize("shown", [None, b"\x9c\xff\x02\xe1"], ids=["refused", "no text"])
@pytest.mark.parametrize("can_change", [True, False])
def test_a_key_that_hides_its_label_is_used_only_if_it_is_the_one_of_the_tested_token(
    can_change: bool, shown: bytes | None
) -> None:
    """A change of the key, seen in the second session, tells it from a key of that token.

    A label that was decrypted with the key of the other token is refused, or it is no text.
    """

    class Hides(TwoTokenModule):
        def C_GetAttributeValue(self, sh: int, handle: int, wanted: Any, n: int) -> int:  # noqa: N802
            rv = super().C_GetAttributeValue(sh, handle, wanted, n)
            if int(wanted[0].type) == ck.CKA_LABEL and self.sessions[sh].slot == SLOTS[1]:
                if shown is None:
                    return int(ck.CKR_GENERAL_ERROR)
                ctypes.memmove(wanted[0].pValue, shown, len(shown))
                wanted[0].ulValueLen = len(shown)
            return rv

        def C_SetAttributeValue(self, sh: int, *args: Any) -> int:  # noqa: N802
            if not can_change:
                return int(ck.CKR_ATTRIBUTE_READ_ONLY)
            return super().C_SetAttributeValue(sh, *args)

    (case,) = (c for c in CASES if c[1] == "test_mac" and dict(c[2])["private"])
    outcome, text = _run(Hides("one table of handles"), case)
    assert outcome == "failed"
    assert ("made the MAC of its key" if can_change else "gave the class of its object") in text


class _KeyOfTheUser(TwoTokenModule):
    """Correct. The user of the second token has a private key under every number there."""

    touched: tuple[str, ...] = ()

    def _visible(self, sh: int, handle: int) -> Any:
        found = super()._visible(sh, handle)
        slot = self.sessions[sh].slot
        if found is not None or slot == SLOTS[0] or int(handle) % 2 or self.who[slot] is None:
            return found
        caller = sys._getframe(1).f_code.co_name
        if caller != "C_GetAttributeValue":
            self.touched += (caller,)
        attributes = {int(ck.CKA_LABEL): b"the user's", int(ck.CKA_VALUE): b"U" * 32}
        return _Object(slot, None, True, attributes)

    def C_DestroyObject(self, sh: int, handle: int) -> int:  # noqa: N802
        self._visible(sh, handle)
        return super().C_DestroyObject(sh, handle)


@pytest.mark.parametrize("case", CASES, ids=_name)
def test_a_key_of_the_user_with_the_same_number_is_not_used(case: Case) -> None:
    module = _KeyOfTheUser()
    assert _run(module, case) == ("passed", "")
    assert module.touched == ()


def test_a_refusal_that_tells_nothing_ends_the_use_of_a_foreign_handle() -> None:
    class Broken(TwoTokenModule):
        def _visible(self, sh: int, handle: int) -> Any:
            found = super()._visible(sh, handle)
            if found is None and self.sessions[sh].slot == SLOTS[1]:
                assert sys._getframe(1).f_code.co_name == "C_GetAttributeValue"
            return found

        def C_GetAttributeValue(self, sh: int, handle: int, *args: Any) -> int:  # noqa: N802
            known = super()._visible(sh, handle)
            rv = super().C_GetAttributeValue(sh, handle, *args)
            return rv if known else int(ck.CKR_DEVICE_ERROR)

    for case in CASES:
        if case[0] is tests.TestHandles:
            outcome, text = _run(Broken(), case)
            assert outcome == "xfailed" and "CKR_DEVICE_ERROR" in text, case


def test_nobody_is_blamed_for_the_rules_of_a_session_without_a_login_or_a_write() -> None:
    """The same answer comes for every object, so that it says nothing about the handle."""

    class LoginFirst(TwoTokenModule):
        def _first(self, name: str, sh: int, *args: Any) -> int:
            if self.who[self.sessions[sh].slot] is None:
                return int(ck.CKR_USER_NOT_LOGGED_IN)
            return int(getattr(TwoTokenModule, name)(self, sh, *args))

    class ReadOnly(TwoTokenModule):
        def _first(self, name: str, sh: int, *args: Any) -> int:
            if self.sessions[sh].slot == SLOTS[1]:
                return int(ck.CKR_SESSION_READ_ONLY)
            return int(getattr(TwoTokenModule, name)(self, sh, *args))

    def every(cls: type, *names: str) -> None:
        for name in names:
            setattr(cls, name, lambda self, *args, name=name: self._first(name, *args))

    every(LoginFirst, "C_GetAttributeValue", "C_CreateObject", "C_GenerateKey", "C_EncryptInit")
    every(ReadOnly, "C_SetAttributeValue", "C_CopyObject")
    no_pin = SimpleNamespace(**{**vars(CONFIG), "other_pin": None, "other_so_pin": None})
    for case in CASES:
        for module, config in ((LoginFirst(), no_pin), (ReadOnly(protected=71), CONFIG)):
            assert _run(module, case, config)[0] in ("passed", "skipped"), case


@pytest.mark.parametrize("rv", [ck.CKR_SESSION_COUNT, ck.CKR_FUNCTION_FAILED])
def test_a_login_that_is_refused_alone_too_is_no_mix_up(rv: int) -> None:
    class Never(TwoTokenModule):
        def C_Login(self, sh: int, *args: Any) -> int:  # noqa: N802
            second = self.sessions[sh].slot == SLOTS[1]
            return int(rv) if second else super().C_Login(sh, *args)

    (case,) = (each for each in CASES if each[1] == "test_the_user_is_logged_in_to_both")
    outcome, text = _run(Never(), case)
    assert outcome == "xfailed" and "the second token cannot log in" in text


class _RefusesTheFirstLogin(TwoTokenModule):
    """No login to the second token beside the tested one, until there was one without it.

    With ``passes`` only the very first call is refused.
    """

    passes = False
    is_ready = False

    def C_Login(self, sh: int, *args: Any) -> int:  # noqa: N802
        second = self.sessions[sh].slot == SLOTS[1]
        if second and not self.is_ready and self.is_beside():
            self.is_ready = self.passes
            return int(ck.CKR_DEVICE_ERROR)
        rv = super().C_Login(sh, *args)
        self.is_ready |= second and rv == ck.CKR_OK
        return rv

    def is_beside(self) -> bool:
        info = ck.CK_SESSION_INFO()
        first = next(each for each, it in self.sessions.items() if it.slot == SLOTS[0])
        assert self.C_GetSessionInfo(first, ctypes.byref(info)) == ck.CKR_OK
        return int(info.state) in (ck.CKS_RO_USER_FUNCTIONS, ck.CKS_RW_USER_FUNCTIONS)


def test_a_login_that_works_only_after_one_without_the_other_token_is_a_failure() -> None:
    (case,) = (each for each in CASES if each[1] == "test_the_user_is_logged_in_to_both")
    outcome, _ = _run(_RefusesTheFirstLogin(), case)
    assert outcome == "failed"


def test_one_refused_login_is_recorded_and_the_file_goes_on(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(_RefusesTheFirstLogin, "passes", True)
    (case,) = (each for each in CASES if each[1] == "test_the_user_is_logged_in_to_both")
    assert _run(_RefusesTheFirstLogin(), case) == ("passed", "")
    (record,) = classification.get_records()
    assert (record.reason, record.operation) == ("not_operational", "C_Login")
    assert "worked when repeated at once" in str(record.summary)


def test_the_login_that_is_refused_beside_another_is_tried_once_for_the_file() -> None:
    module = TwoTokenModule("one login at a time")
    with _two(module) as (two, of_file):
        assert two.refused_beside is not None and two.tested.is_logged_in()
        before = len(module.logins)
        rs = SimpleNamespace(
            raw=module, sh=two.tested.sh, slot_id=SLOTS[0], mechanisms=(), _mechanism_ids=()
        )
        assert of_file.session.beside(rs, CONFIG).refused_beside is two.refused_beside
        assert len(module.logins) == before


@pytest.mark.parametrize("theirs", [False, True])
def test_only_objects_with_the_label_of_the_test_are_destroyed(theirs: bool) -> None:
    class Ignores(TwoTokenModule):
        def C_FindObjectsInit(self, sh: int, _wanted: Any, _count: int) -> int:  # noqa: N802
            return int(self._start(sh, "search", list(self.objects)))

    module = Ignores()
    with _two(module) as (two, _):
        mine, other = b"mine", b"somebody's"
        two.tested.object_named(mine)
        if theirs:
            two.tested.object_named(other)
        two.tested.destroy_named(mine)
    left = [each.attributes[int(ck.CKA_LABEL)] for each in module.objects.values()]
    assert left == ([other] if theirs else [])


class _Unlabelled(TwoTokenModule):
    """Correct, but it does not show CKA_LABEL."""

    def C_GetAttributeValue(self, sh: int, handle: int, wanted: Any, n: int) -> int:  # noqa: N802
        rv = super().C_GetAttributeValue(sh, handle, wanted, n)
        hidden = rv == 0 and int(wanted[0].type) == ck.CKA_LABEL
        return int(ck.CKR_ATTRIBUTE_SENSITIVE) if hidden else rv


@pytest.mark.parametrize("cls", [TwoTokenModule, _Unlabelled])
def test_what_a_test_left_is_destroyed_by_its_label(cls: type[TwoTokenModule]) -> None:
    """The module ended one object by itself, and a key of the user has the number now."""
    module = cls()
    with _two(module) as (two, _):
        side = two.second
        with_label, without = side.object_named(b"mine"), side.aes_key()
        lost = side.cipher_key()
        users = _Object(SLOTS[1], None, True, {int(ck.CKA_LABEL): b"the user's"})
        module.objects[lost] = users
        side.tidy()
        assert not side.made and not {with_label, without} & module.objects.keys()
    assert module.objects == {lost: users}


def test_no_number_of_a_dead_object_is_kept_after_a_logout() -> None:
    name, first = "test_a_logout_counts_for_one_token", {"acting": TESTED}
    (case,) = (each for each in CASES if each[1] == name and dict(each[2]) == first)
    with _two(TwoTokenModule()) as (two, _):
        two.tested.object_named(b"private", private=True)
        getattr(case[0](), case[1])(two, **dict(case[2]))
        assert not two.tested.made


@pytest.mark.parametrize("rv", [0, ck.CKR_FUNCTION_FAILED])
def test_the_number_that_a_refused_copy_leaves_is_not_destroyed(rv: int) -> None:
    class Copies(TwoTokenModule):
        def C_CopyObject(self, sh: int, handle: int, *args: Any) -> int:  # noqa: N802
            if rv == 0:
                return super().C_CopyObject(sh, handle, *args)
            args[-1]._obj.value = 5000
            return int(rv)

    module = Copies("one table of handles")
    module.objects[5000] = _Object(SLOTS[1], None, False, {int(ck.CKA_LABEL): b"the user's"})
    (case,) = (c for c in CASES if c[1] == "test_copy" and not dict(c[2])["private"])
    outcome, _ = _run(module, case)
    assert outcome == ("xfailed" if rv else "failed")
    assert [h for h in module.objects if h >= 1000] == [5000]


def test_an_object_of_the_second_token_with_the_same_number_is_left_alone() -> None:
    class Same(TwoTokenModule):
        """Both tokens count their objects from one, and the second one has them all."""

        def _visible(self, sh: int, handle: int) -> Any:
            if self.sessions[sh].slot == SLOTS[1] and int(handle) % 2 == 0:
                return SimpleNamespace(attributes={int(ck.CKA_LABEL): b"somebody's object"})
            return super()._visible(sh, handle)

        def _touch(self, sh: int, *_: Any) -> int:
            assert self.sessions[sh].slot == SLOTS[0], "it is not ours"
            return 0

        C_SetAttributeValue = C_CopyObject = _touch

        def C_DestroyObject(self, sh: int, handle: int) -> int:  # noqa: N802
            return self._touch(sh) or super().C_DestroyObject(sh, handle)

    for case in CASES:
        if case[1] in ("test_read", "test_change", "test_copy", "test_destroy"):
            assert _run(Same(), case) == ("passed", "")


@pytest.mark.parametrize("read_only", [False, True])
def test_without_the_second_pin_nobody_logs_in_there(read_only: bool) -> None:
    config = SimpleNamespace(**{**vars(CONFIG), "other_pin": None, "other_so_pin": None})
    for case in CASES:
        module = TwoTokenModule(read_only=read_only)
        outcome, text = _run(module, case, config)
        assert outcome in ("passed", "skipped"), text
        assert {slot for slot, *_ in module.logins} <= {SLOTS[0]}


@pytest.mark.parametrize("slot", SLOTS)
def test_a_write_protected_token_is_not_blamed_for_storing_nothing(slot: int) -> None:
    results = [_run(TwoTokenModule(protected=slot), case) for case in CASES]
    assert {outcome for outcome, _ in results} == {"passed", "skipped"}, results
    assert any("write-protected" in text for _, text in results)


@pytest.mark.parametrize("fault", ["", "C_InitToken erases both", "a refused search"])
@pytest.mark.parametrize("moved", [False, True])
def test_the_cleanup_after_c_init_token_takes_only_its_own_object(fault: str, moved: bool) -> None:
    """In a new session the old number can be that of somebody's object."""

    class Module(TwoTokenModule):
        theirs = 0

        def C_InitToken(self, slot: int, *args: Any) -> int:  # noqa: N802
            rv = super().C_InitToken(slot, *args)
            ours = [h for h, each in self.objects.items() if each.slot == SLOTS[0]]
            for handle in ours if moved else ():
                self.objects[5000] = self.objects[handle]
                self.objects[handle] = type(self.objects[handle])(SLOTS[0], None, False, {})
                self.theirs = handle
            if fault == "a refused search":
                self.C_FindObjectsInit = lambda *_: int(ck.CKR_OPERATION_ACTIVE)  # type: ignore
            return rv

    module = Module(fault)
    (case,) = (each for each in CASES if each[1].startswith("test_a_new_second_token"))
    _run(module, case)
    left = [handle for handle, each in module.objects.items() if each.slot == SLOTS[0]]
    if fault == "a refused search" and moved:
        left.remove(5000)  # nobody can tell its new number
    assert left == ([module.theirs] if module.theirs else [])


def test_a_refused_pin_is_sent_once() -> None:
    module = TwoTokenModule()
    module.pins[71] = b"another"
    second = SecondSession(module, CONFIG, SLOTS[0])
    for _ in range(3):
        with pytest.raises(RuntimeError, match="refuses P11TEST_OTHER_PIN"):
            second.ready(Side(module, SLOTS[0], 0, TESTED))
    assert module.logins == [(71, 1, PINS[71])]


def test_a_destructive_run_sends_one_wrong_pin_to_the_second_token() -> None:
    """docs/commands.md states this number."""
    wrong = []
    for case in CASES:
        module = TwoTokenModule()
        assert _run(module, case)[0] == "passed"
        for slot, user, pin in module.logins:
            known = PINS[slot] if user == 1 else SO_PINS[slot]
            if pin != known and case[1] != (
                "test_a_new_pin_of_the_second_token_is_none_of_the_tested_one"
            ):
                wrong.append((case[1], slot, user))
    assert wrong == [
        ("test_a_wrong_pin_on_the_second_token_leaves_the_login_on_the_tested_one", 71, 1)
    ]


def test_no_call_is_made_without_a_second_token() -> None:
    fixture = tests._second_of_file.__wrapped__  # type: ignore[attr-defined]
    with pytest.raises(Skipped, match="--other-slot") as skipped:
        next(fixture(SimpleNamespace(other_slot=None)))
    assert str(skipped.value) == HOW_TO_GIVE


@pytest.mark.parametrize(
    ("result", "outcome", "text"),
    [
        ({}, "passed", ""),
        ({"wrong": 2}, "failed", "a result differs from the one that the token gave without"),
        ({"refused": [[SECOND, "C_DigestInit", 0x90]]}, "failed", "CKR_OPERATION_ACTIVE"),
        ({"refused": [[SECOND, "C_DigestInit", 0x31]]}, "xfailed", "CKR_DEVICE_MEMORY"),
        ({"crashed": ["0xc0000005"]}, "failed", "crashed"),
        ({"alone": [TESTED, "C_Initialize", 0xA]}, "skipped", "CKR_CANT_LOCK"),
        ({"alone": [TESTED, "C_GenerateKey", 0x101]}, "skipped", "wants a login"),
        ({"alone": [SECOND, "C_DigestInit", 0x6]}, "xfailed", "before the threads"),
    ],
)
def test_the_result_of_the_threads_is_judged(
    result: dict[str, Any], outcome: str, text: str
) -> None:
    result = {"wrong": 0, "refused": [], "crashed": [], "internal": [], **result}
    try:
        tests._judge_threads(json.loads(json.dumps(result)), "digest", "two threads")
    except (Failed, XFailed, Skipped) as error:
        assert type(error).__name__.lower() == outcome and text in str(error)
    else:
        assert outcome == "passed"


@pytest.mark.parametrize("fault", ["", "one operation for both", "data goes to the last operation"])
def test_the_probe_reports_what_two_threads_see(fault: str) -> None:
    from pkcs11_check.testcases._probes import two_tokens as probe
    from pkcs11_check.testcases._two_tokens import Side

    module = TwoTokenModule()
    sides = [
        probe._open(Side(module, slot, 0, name, mechanisms=probe._KEY_GENERATION))
        for slot, name in zip(SLOTS, (TESTED, SECOND), strict=True)
    ]
    works = [
        probe._Work(side, "digest", int(ck.CKM_SHA256), fill) for fill, side in enumerate(sides, 1)
    ]
    if fault:  # as if the other thread had been here in the middle
        module.fault = fault
        module.C_DigestInit(sides[0].sh, None)
    result = probe._run(works, 5)
    assert not result["internal"] and not result["crashed"]
    assert bool(result["wrong"] or result["refused"]) is bool(fault)
