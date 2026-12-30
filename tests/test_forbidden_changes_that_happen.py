# ruff: noqa: N802 - the functions of a module
"""A forbidden change, copy or creation that is refused, but happens all the same, is a failure.

The module here refuses each such request with a poor code. Without an effect that is an
expected failure; its faulty twin has the effect too. Both do everything else right.
"""

from __future__ import annotations

import ctypes
from collections.abc import Callable, Iterator
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812 - existing classification convention
from pkcs11_check.raw import known_state, rv
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases import _copy_mutability as mutability
from pkcs11_check.testcases import _wrong_refusal as wrong_refusal
from pkcs11_check.testcases import test_access_control as access_control
from pkcs11_check.testcases import test_access_levels as access_levels
from pkcs11_check.testcases import test_attribute_enforcement as enforcement
from pkcs11_check.testcases import test_ro_session_restrictions as read_only
from pkcs11_check.testcases import test_session_info as session_info
from pkcs11_check.testcases import test_session_state_machine as state_machine
from pkcs11_check.testcases import test_set_attribute as set_attribute
from pkcs11_check.testcases._own_objects import new_label
from pkcs11_check.testcases.ckr import test_ckr_object as ckr_object
from pkcs11_check.testcases.security import test_api_security as api_security
from pkcs11_check.testcases.security import test_cve_regression as cve_regression
from pkcs11_check.testcases.security import test_handle_reuse as handle_reuse
from pkcs11_check.testcases.security import test_public_session_private_creation as public_session
from pkcs11_check.testcases.security import test_tookan as tookan
from tests._scripted_objects import ObjectStore, parse, through_the_call_layer, ulong
from tests.test_unnamed_refusals import VENDOR, outcome

NO_SKIP_OR_XFAIL = True
ERROR = int(ck.CKR_GENERAL_ERROR)
READ_ONLY = 7
NO, YES = b"\0", b"\1"

#: What a new object has without being asked. The order of the numbers does not matter.
_DEFAULTS = {
    int(ck.CKA_CLASS): ulong(ck.CKO_SECRET_KEY),
    int(ck.CKA_KEY_TYPE): ulong(ck.CKK_AES),
    int(ck.CKA_KEY_GEN_MECHANISM): ulong(ck.CKM_AES_KEY_GEN),
    int(ck.CKA_VALUE): bytes(range(16)),
    int(ck.CKA_TOKEN): NO,
    int(ck.CKA_PRIVATE): NO,
    int(ck.CKA_TRUSTED): NO,
    int(ck.CKA_WRAP_WITH_TRUSTED): NO,
    int(ck.CKA_SENSITIVE): NO,
    int(ck.CKA_EXTRACTABLE): YES,
    int(ck.CKA_COPYABLE): YES,
    int(ck.CKA_MODIFIABLE): YES,
    int(ck.CKA_DESTROYABLE): YES,
}


class Module(ObjectStore):
    """It refuses with ``code``. ``done``: and does it. ``gone``: destroyed keys go on living."""

    def __init__(self, code: int, *, done: bool = False) -> None:
        super().__init__()
        self.code, self.done, self.gone = code, done, {}  # type: ignore[var-annotated]
        self.sessions = READ_ONLY - 1
        self.user = True
        self.searches = 0

    def _answer(self, forbidden: bool, call: Callable[[], int]) -> int:
        if not forbidden:
            return call()
        if self.done:
            assert call() == 0
        return self.code

    def add(self, attributes: dict[int, bytes], out: Any, operation: str) -> int:
        made = SimpleNamespace(_obj=SimpleNamespace(value=0))
        given = _DEFAULTS | attributes
        rejected = given[int(ck.CKA_TRUSTED)] == YES or operation == "refused"
        rejected |= given[int(ck.CKA_PRIVATE)] == YES and not self.user
        answer = self._answer(rejected, lambda: ObjectStore.add(self, given, made, operation))
        if answer == 0:
            out._obj.value = made._obj.value
        return answer

    def _operation(self, session: int, template: Any, count: int, name: str) -> str:
        items = {int(template[i].type): template[i] for i in range(count)}
        token = items.get(int(ck.CKA_TOKEN))
        writes = session == READ_ONLY and token is not None and _one(token)
        return "refused" if writes else name

    def C_CreateObject(self, session: int, template: Any, count: int, out: Any) -> int:
        name = self._operation(session, template, count, "C_CreateObject")
        return self.add(parse(template, count), out, name)

    def C_GenerateKey(
        self, session: int, mechanism: Any, template: Any, count: int, out: Any
    ) -> int:
        name = self._operation(session, template, count, "C_GenerateKey")
        return self.add(parse(template, count), out, name)

    def C_GenerateKeyPair(self, session: int, _mechanism: Any, *args: Any) -> int:
        for template, count, out in ((*args[:2], args[4]), (*args[2:4], args[5])):
            answer = self.C_GenerateKey(session, None, template, count, out)
        return answer

    def C_CopyObject(self, session: int, handle: int, template: Any, count: int, out: Any) -> int:
        source = self.objects.get(handle, self.gone.get(handle))
        assert source is not None
        return self.add(source | parse(template, count), out, "refused")

    def C_SetAttributeValue(self, session: int, handle: int, template: Any, count: int) -> int:
        if handle in self.gone and self.done:
            self.objects[handle] = dict(self.gone[handle])
        change = ObjectStore.C_SetAttributeValue
        return self._answer(True, lambda: change(self, session, handle, template, count))

    def C_DestroyObject(self, session: int, handle: int) -> int:
        kept = self.objects.get(handle)
        if kept is None:
            return int(ck.CKR_OBJECT_HANDLE_INVALID)
        self.gone[handle] = kept
        forbidden = session == READ_ONLY or kept[int(ck.CKA_DESTROYABLE)] == NO
        return self._answer(forbidden, lambda: ObjectStore.C_DestroyObject(self, session, handle))

    def C_GetAttributeValue(self, session: int, handle: int, template: Any, count: int) -> int:
        if handle not in self.objects:
            return int(ck.CKR_OBJECT_HANDLE_INVALID)
        return super().C_GetAttributeValue(session, handle, template, count)

    def matches(self, wanted: dict[int, bytes]) -> list[int]:
        self.searches += 1
        shown = super().matches(wanted)
        return [h for h in shown if self.user or self.objects[h][int(ck.CKA_PRIVATE)] == NO]

    def C_OpenSession(self, _slot: int, flags: int, _app: Any, _notify: Any, out: Any) -> int:
        self.sessions += 2
        out._obj.value = self.sessions if flags & ck.CKF_RW_SESSION else READ_ONLY
        return 0

    def C_CloseSession(self, _session: int) -> int:
        return 0

    def C_Login(self, *_args: Any) -> int:
        self.user = True
        return 0

    def C_Logout(self, _session: int) -> int:
        self.user = False
        return 0

    def C_GetMechanismInfo(self, _slot: int, _mechanism: int, info: Any) -> int:
        info._obj.ulMinKeySize, info._obj.ulMaxKeySize = 16, 32
        return 0

    def C_GetSessionInfo(self, _session: int, info: Any) -> int:
        info._obj.state = ck.CKS_RW_USER_FUNCTIONS if self.user else ck.CKS_RW_PUBLIC_SESSION
        return 0


def _one(attribute: Any) -> bool:
    return ctypes.string_at(attribute.pValue, 1) == YES


@pytest.fixture(autouse=True)
def _fresh() -> Iterator[None]:
    def forget() -> None:
        C.clear()
        rv.ever_accepted.clear()
        known_state.forget_everything()

    forget()
    yield
    forget()


def _session(module: Module) -> Any:
    yes = lambda *_args: True  # noqa: E731
    return SimpleNamespace(
        raw=through_the_call_layer(module),
        sh=1,
        slot_id=0,
        has_mechanism=yes,
        has_mechanism_flag=yes,
        mech_info=lambda *_args: None,
    )


_CONFIG = SimpleNamespace(module="/module.so", slot=0, pin="1234", so_pin=None)
_RO_NEW, _RO_OLD = read_only.TestROTokenObjectCreation(), read_only.TestROTokenObjectMutation()
_RO_CODE, _TRUSTED = read_only.TestROExactCKR(), access_levels.TestTrustedAttribute()
_PUBLIC = access_levels.TestPublicSessionRestrictions()
_REUSE = handle_reuse.TestHandleReuseAfterDestroy()
_ESCALATION = api_security.TestAttributeEscalation()
_COPIES = api_security.TestAttributeLaunderingViaCopy()
_SITES: list[tuple[Any, tuple[Any, ...]]] = [
    (tookan.TestSensitivePreservation().test_extractable_cannot_escalate_on_copy, ()),
    (_TRUSTED.test_user_cannot_set_trusted, ()),
    (_TRUSTED.test_user_cannot_setattr_trusted, ()),
    (_TRUSTED.test_user_cannot_make_trusted_key, ("create",)),
    (_TRUSTED.test_wrap_with_trusted_cannot_be_cleared_once_true, ()),
    (_PUBLIC.test_public_cannot_create_private_token_object, (_CONFIG,)),
    (_PUBLIC.test_public_create_private_session_object_rejected, (_CONFIG,)),
    (enforcement.TestCopyableOneWay().test_copyable_false_cannot_be_set_true, ()),
    (enforcement.TestDestroyable().test_destroyable_false_blocks_destroy, ()),
    (enforcement.TestKeyGenMechanism().test_key_gen_mechanism_read_only, ()),
    (access_control.TestCopyObject().test_non_copyable_key_rejected, ()),
    (_RO_NEW.test_create_token_object_in_ro_fails, (_CONFIG,)),
    (_RO_NEW.test_generate_key_token_true_in_ro_fails, (_CONFIG,)),
    (_RO_NEW.test_generate_keypair_token_true_in_ro_fails, (_CONFIG,)),
    (_RO_OLD.test_destroy_token_object_in_ro_fails, ()),
    (_RO_CODE.test_create_token_object_returns_session_read_only, (_CONFIG,)),
    (_RO_CODE.test_destroy_token_object_returns_session_read_only, ()),
    (_RO_CODE.test_generate_key_token_returns_session_read_only, (_CONFIG,)),
    (session_info.TestSessionInfo().test_ro_session_cannot_generate_token_objects, (_CONFIG,)),
    (
        state_machine.TestROvsRWSessionState().test_ro_session_cannot_create_token_objects,
        (_CONFIG,),
    ),
    (set_attribute.TestSetAttributeNegative().test_cannot_change_class, ()),
    (set_attribute.TestSetAttributeNegative().test_cannot_change_key_type, ()),
    (ckr_object.TestSetAttributeErrors().test_set_readonly_class, ()),
    (ckr_object.TestCopyObjectErrors().test_copy_destroyed_handle, ()),
    (_REUSE.test_set_attribute_after_destroy, ()),
    (_REUSE.test_copy_after_destroy, ()),
    (cve_regression.TestCKATrusted().test_create_trusted_data_object, ()),
    (enforcement.TestTokenAttributePromotion().test_setattr_token_promotion_consistency, ()),
    (_ESCALATION.test_extractable_cannot_be_set_true, ()),
    (_ESCALATION.test_sensitive_cannot_be_set_false, ()),
    (_COPIES.test_copy_cannot_escalate_extractable, ()),
    (_COPIES.test_copy_cannot_downgrade_sensitive, ()),
    (
        public_session.TestPublicSessionPrivateCreation().test_public_cannot_copy_to_private_object,
        (_CONFIG,),
    ),
]
_NAMES = [
    f"{check.__name__}{list(more) if more and more[0] != _CONFIG else ''}" for check, more in _SITES
]


@pytest.mark.parametrize("code", [ERROR, VENDOR], ids=["general error", "vendor code"])
@pytest.mark.parametrize(("check", "more"), _SITES, ids=_NAMES)
def test_what_happened_counts_and_not_the_code(
    check: Any, more: tuple[Any, ...], code: int
) -> None:
    for done, wanted in ((False, "xfail"), (True, "fail")):
        C.clear()
        module = Module(code, done=done)
        assert outcome(lambda module=module: check(_session(module), *more)) == wanted
        if done:
            strongest = [each for each in C.get_records() if each.outcome == "fail"]
            assert strongest[0].reason == "self_contradiction"


_RIGHT = int(ck.CKR_ATTRIBUTE_READ_ONLY)
_RIGHT_CODE_SITES = [
    (tookan.TestSensitivePreservation().test_extractable_cannot_escalate_on_copy, _RIGHT),
    (access_control.TestModifiableAttribute().test_modifiable_false_blocks_set_attribute, _RIGHT),
    (_RO_OLD.test_set_attribute_token_object_in_ro_fails, int(ck.CKR_SESSION_READ_ONLY)),
    (_RO_OLD.test_copy_token_object_in_ro_as_token_fails, int(ck.CKR_SESSION_READ_ONLY)),
    (_RO_OLD.test_copy_token_object_in_ro_without_token_fails, int(ck.CKR_SESSION_READ_ONLY)),
]


@pytest.mark.parametrize(("check", "right"), _RIGHT_CODE_SITES, ids=lambda each: str(each)[-60:-20])
def test_a_right_code_does_not_hide_the_change(check: Any, right: int) -> None:
    assert outcome(lambda: check(_session(Module(right)))) == "pass"
    assert outcome(lambda: check(_session(Module(right, done=True)))) == "fail"
    (record,) = C.get_records()
    assert (record.reason, record.severity) == ("self_contradiction", "CRITICAL")


@pytest.mark.parametrize(("check", "right"), _RIGHT_CODE_SITES, ids=lambda each: str(each)[-60:-20])
def test_a_right_code_and_nothing_to_read_pass(check: Any, right: int) -> None:
    """Only a proof turns a right refusal into a failure."""
    silent = int(ck.CKR_FUNCTION_NOT_SUPPORTED)

    class Blind(Module):
        refused = False

        def _answer(self, forbidden: bool, call: Callable[[], int]) -> int:
            self.refused |= forbidden
            return super()._answer(forbidden, call)

        def C_GetAttributeValue(self, *args: Any) -> int:
            return silent if self.refused else super().C_GetAttributeValue(*args)

        def C_FindObjectsInit(self, *args: Any) -> int:
            return silent if self.refused else super().C_FindObjectsInit(*args)

    assert outcome(lambda: check(_session(Blind(right)))) == "pass"


_FITTING = [
    int(each)
    for each in (
        ck.CKR_ACTION_PROHIBITED,
        ck.CKR_ATTRIBUTE_READ_ONLY,
        ck.CKR_OBJECT_HANDLE_INVALID,
        ck.CKR_SESSION_READ_ONLY,
        ck.CKR_TEMPLATE_INCONSISTENT,
        ck.CKR_USER_NOT_LOGGED_IN,
    )
]


@pytest.mark.parametrize(("check", "more"), _SITES, ids=_NAMES)
def test_no_code_that_fits_hides_the_change(check: Any, more: tuple[Any, ...]) -> None:
    def judged(code: int, done: bool) -> str:
        C.clear()
        rv.ever_accepted.clear()
        known_state.forget_everything()
        return outcome(lambda: check(_session(Module(code, done=done)), *more))

    fits = [code for code in _FITTING if judged(code, False) == "pass"]
    assert fits
    assert {code: judged(code, True) for code in fits} == dict.fromkeys(fits, "fail")


class _LeavesOne(Module):
    """A refused creation leaves the object, but without the property that was forbidden."""

    def add(self, attributes: dict[int, bytes], out: Any, operation: str) -> int:
        answer = super().add(attributes, out, operation)
        if answer == self.code:
            plain = {int(ck.CKA_TRUSTED): NO, int(ck.CKA_TOKEN): NO, int(ck.CKA_PRIVATE): NO}
            made = SimpleNamespace(_obj=SimpleNamespace(value=0))
            ObjectStore.add(self, _DEFAULTS | attributes | plain, made, operation)
        return answer


@pytest.mark.parametrize("code", [ERROR, int(ck.CKR_ATTRIBUTE_READ_ONLY)], ids=["poor", "right"])
@pytest.mark.parametrize(
    ("check", "more"),
    [
        (cve_regression.TestCKATrusted().test_create_trusted_data_object, ()),
        (_TRUSTED.test_user_cannot_set_trusted, ()),
        (_RO_NEW.test_create_token_object_in_ro_fails, (_CONFIG,)),
        (_PUBLIC.test_public_create_private_session_object_rejected, (_CONFIG,)),
    ],
    ids=["trusted data", "trusted key", "token object", "private object"],
)
def test_an_object_that_a_refused_creation_leaves_is_no_broken_protection(
    check: Any, more: tuple[Any, ...], code: int
) -> None:
    for module, severity in ((_LeavesOne(code), "HIGH"), (Module(code, done=True), "CRITICAL")):
        C.clear()
        assert outcome(lambda module=module: check(_session(module), *more)) == "fail"
        record = next(each for each in C.get_records() if each.outcome == "fail")
        assert (record.reason, record.severity) == ("self_contradiction", severity)
        assert "the object exists" in str(record.summary)


def _judged(code: int, found: str | None) -> tuple[str, int]:
    looks: list[int] = []

    def happened() -> str | None:
        looks.append(1)
        return found

    def check() -> None:
        wrong_refusal.fail_if_done(code, (_RIGHT,), function="C_X", label="x", happened=happened)

    return outcome(check), len(looks)


@pytest.mark.parametrize(
    ("code", "nobody_knows"),
    [
        (ERROR, "fail"),
        (VENDOR, "fail"),
        (int(ck.CKR_ARGUMENTS_BAD), "fail"),
        (int(ck.CKR_FUNCTION_NOT_SUPPORTED), "pass"),
        (int(ck.CKR_ATTRIBUTE_TYPE_INVALID), "pass"),
        (int(ck.CKR_DEVICE_ERROR), "pass"),
        (int(ck.CKR_OBJECT_HANDLE_INVALID), "pass"),
    ],
)
def test_only_the_effect_decides(code: int, nobody_knows: str) -> None:
    assert _judged(code, "") == ("pass", 1)
    assert _judged(code, "it exists") == ("fail", 1)
    assert _judged(code, None) == (nobody_knows, 1)


def test_when_nobody_looks() -> None:
    """After CKR_OK and an undefined code the test itself fails."""
    for code in (0, 0x1234):
        assert _judged(code, "it exists") == ("pass", 0)


def test_after_a_right_code_only_a_proof_counts() -> None:
    assert _judged(_RIGHT, "it exists") == ("fail", 1)
    assert _judged(_RIGHT, None) == _judged(_RIGHT, "") == ("pass", 1)


def _key(module: Module, label: bytes) -> int:
    made = SimpleNamespace(_obj=SimpleNamespace(value=0))
    module.add({int(ck.CKA_LABEL): label}, made, "C_GenerateKey")
    return int(made._obj.value)


def test_a_copy_counts_only_with_a_label_of_our_own() -> None:
    module = Module(ERROR)
    rs, label = _session(module), new_label()
    source, other = _key(module, label), _key(module, b"fixed label")
    look = wrong_refusal.copied_from
    assert look(rs, source, ck.CKA_CLASS) == ""
    copy = _key(module, label)
    assert look(rs, source, ck.CKA_CLASS, copy) == ""
    assert look(rs, source, ck.CKA_VALUE) == "the object exists"  # and never the value
    assert set(module.objects) == {source, other}, "only the copy is destroyed"
    _key(module, b"fixed label")
    assert look(rs, other, ck.CKA_CLASS) is None, "that may be a key of the user"
    assert len(module.objects) == 3


def test_an_object_that_nothing_proves_absent() -> None:
    module = Module(ERROR)
    rs, label = _session(module), new_label()
    assert wrong_refusal.made_with_label(rs, label) == ""
    made = _key(module, label)
    assert "CKA_COPYABLE is True" in str(wrong_refusal.made_with_label(rs, label, ck.CKA_COPYABLE))
    assert made not in module.objects


class _Labels(Module):
    """It drops the label of a new object, or stores it with blanks behind it."""

    def __init__(self, stored: Callable[[bytes], bytes | None]) -> None:
        super().__init__(ERROR)
        self.stored = stored

    def add(self, attributes: dict[int, bytes], out: Any, operation: str) -> int:
        label = self.stored(attributes.get(int(ck.CKA_LABEL), b""))
        kept = {k: v for k, v in attributes.items() if k != int(ck.CKA_LABEL)}
        return super().add(kept | ({int(ck.CKA_LABEL): label} if label else {}), out, operation)


def test_a_search_by_label_that_finds_nothing_at_all_proves_nothing() -> None:
    module = _Labels(lambda _label: None)
    rs, label = _session(module), new_label()
    assert wrong_refusal.made_with_label(rs, label) is None
    assert not module.objects, "the control object is destroyed"


def test_a_module_that_stores_labels_with_blanks() -> None:
    module = _Labels(lambda label: label.ljust(32))
    rs, label = _session(module), new_label()
    assert wrong_refusal.made_with_label(rs, label) == ""
    _key(module, label.ljust(32))
    assert wrong_refusal.made_with_label(rs, label) == "the object exists"
    assert not module.objects


@pytest.mark.parametrize("missing", [False, True], ids=["refused", "missing"])
def test_without_a_control_object_an_empty_search_is_believed(missing: bool) -> None:
    """A token that makes no such object is common, and its search is not known to be wrong."""
    module = Module(ERROR)
    rs = _session(module)
    if missing:
        del rs.raw._funcs["C_CreateObject"]
    else:
        rs.raw._funcs["C_CreateObject"] = lambda *_args: int(ck.CKR_FUNCTION_NOT_SUPPORTED)
    assert wrong_refusal.made_with_label(rs, new_label()) == ""


def test_a_destroyed_object() -> None:
    module = Module(ERROR)
    rs, label = _session(module), new_label()
    key = _key(module, label)
    before = wrong_refusal.label_before(rs, key, label)
    assert wrong_refusal.is_gone(rs, key, label, before) == ""
    other = wrong_refusal.label_before(rs, key, b"another")
    assert wrong_refusal.is_gone(rs, key, b"another", other) is None
    del module.objects[key]
    assert "not exist" in str(wrong_refusal.is_gone(rs, key, label, before))


class _OddLabels(Module):
    """It has its own way with labels.

    It shows them with blanks up to a fixed length, or not at all, or it stores the blanks too.
    """

    def __init__(self, habit: str, code: int = ERROR, *, done: bool = False) -> None:
        super().__init__(code, done=done)
        self.habit = habit
        #: What the handle of a dead object answers when it is asked for the label, if it does.
        self.after_death: bytes | None = None
        self.answers_after_death = False
        self.answers_as_before = False  # also for a changed label
        self.first_labels: dict[int, bytes] = {}
        self.ignores_template = False

    def add(self, attributes: dict[int, bytes], out: Any, operation: str) -> int:
        label = attributes.get(int(ck.CKA_LABEL))
        if self.habit == "store" and label is not None:
            attributes = attributes | {int(ck.CKA_LABEL): label.ljust(40)}
        return super().add(attributes, out, operation)

    def matches(self, wanted: dict[int, bytes]) -> list[int]:
        return super().matches({} if self.ignores_template else wanted)

    def _shown(self, handle: int) -> dict[int, bytes]:
        if handle not in self.objects:
            shown = dict(self.gone[handle])
            del shown[int(ck.CKA_LABEL)]
            told = self.after_death
            return shown if told is None else shown | {int(ck.CKA_LABEL): told}
        label = self.objects[handle].get(int(ck.CKA_LABEL), b"")
        if self.answers_as_before:
            label = self.first_labels.setdefault(handle, label)
        odd = {"pad": label.ljust(40), "empty": b""}.get(self.habit, label)
        return self.objects[handle] | {int(ck.CKA_LABEL): odd}

    def C_GetAttributeValue(self, session: int, handle: int, template: Any, count: int) -> int:
        dead = handle not in self.objects
        if dead and not (self.answers_after_death and handle in self.gone):
            return int(ck.CKR_OBJECT_HANDLE_INVALID)
        shown = self._shown(handle)
        if self.habit == "hidden" and not dead:
            del shown[int(ck.CKA_LABEL)]
        real, self.objects = self.objects, {handle: shown}
        try:
            return ObjectStore.C_GetAttributeValue(self, session, handle, template, count)
        finally:
            self.objects = real


_LABELLED_SITES = [
    (tookan.TestSensitivePreservation().test_extractable_cannot_escalate_on_copy, ()),
    (enforcement.TestDestroyable().test_destroyable_false_blocks_destroy, ()),
    (access_control.TestModifiableAttribute().test_modifiable_false_blocks_set_attribute, ()),
    (access_control.TestCopyObject().test_non_copyable_key_rejected, ()),
    (_RO_OLD.test_destroy_token_object_in_ro_fails, ()),
    (_RO_OLD.test_set_attribute_token_object_in_ro_fails, ()),
    (_RO_OLD.test_copy_token_object_in_ro_as_token_fails, ()),
    (_RO_OLD.test_copy_token_object_in_ro_without_token_fails, ()),
    (_RO_CODE.test_destroy_token_object_returns_session_read_only, ()),
]


@pytest.mark.parametrize("habit", ["pad", "empty", "hidden", "store"])
@pytest.mark.parametrize(
    ("check", "more"), _LABELLED_SITES, ids=lambda each: getattr(each, "__name__", "")
)
def test_a_module_that_shows_labels_in_its_own_way(
    check: Any, more: tuple[Any, ...], habit: str
) -> None:
    for done, wanted in ((False, "xfail"), (True, "fail")):
        C.clear()
        module = _OddLabels(habit, done=done)
        assert outcome(lambda module=module: check(_session(module), *more)) == wanted


@pytest.mark.parametrize("habit", ["pad", "empty", "hidden"])
@pytest.mark.parametrize("told", [b"", b"another label", None])
@pytest.mark.parametrize("check", [each for each, _ in _LABELLED_SITES if "destroy" in str(each)])
def test_the_handle_of_a_dead_object_that_still_answers(
    check: Any, told: bytes | None, habit: str
) -> None:
    module = _OddLabels(habit, done=True)
    module.answers_after_death, module.after_death = True, told
    assert outcome(lambda: check(_session(module))) == "fail"


class _Remembers(_OddLabels):
    """A handle answers with the label of before, also when the object is gone or changed."""

    def __init__(self, habit: str) -> None:
        super().__init__(habit, done=True)
        self.answers_after_death = self.answers_as_before = True

    def C_DestroyObject(self, session: int, handle: int) -> int:
        self.after_death = self._shown(handle)[int(ck.CKA_LABEL)]
        return super().C_DestroyObject(session, handle)


@pytest.mark.parametrize("habit", ["plain", "pad", "store"])
@pytest.mark.parametrize(
    "check",
    [each for each, _ in _LABELLED_SITES if "copy" not in str(each)],
    ids=lambda each: each.__name__,
)
def test_a_handle_that_answers_as_before_proves_nothing(check: Any, habit: str) -> None:
    """The search does not find the object by its label any more, but it did before the call."""
    assert outcome(lambda: check(_session(_Remembers(habit)))) == "fail"
    assert [each.reason for each in C.get_records()] == ["self_contradiction"]


@pytest.mark.parametrize("ignores_template", [False, True], ids=["finds nothing", "finds all"])
@pytest.mark.parametrize("habit", ["plain", "pad"])
def test_a_search_that_shows_nothing_is_no_proof_of_an_effect(
    habit: str, ignores_template: bool
) -> None:
    """The label reads as before, and the search did not know the object before the call either."""

    class NoSearch(_OddLabels):
        def matches(self, wanted: dict[int, bytes]) -> list[int]:
            return super().matches(wanted) if ignores_template else []

    module = NoSearch(habit)
    module.ignores_template = ignores_template
    rs, label = _session(module), new_label()
    key = _key(module, label)
    before = wrong_refusal.label_before(rs, key, label)
    assert wrong_refusal.is_gone(rs, key, label, before) == ""
    change = (ck.CKA_LABEL, label.decode(), "after")
    assert wrong_refusal.shows_change(rs, key, *change, seen=before) == ""


def test_a_search_that_is_refused_now_is_no_answer() -> None:
    module = Module(ERROR)
    rs, label = _session(module), new_label()
    key = _key(module, label)
    before = wrong_refusal.label_before(rs, key, label)
    rs.raw._funcs["C_FindObjectsInit"] = lambda *_args: ERROR
    assert wrong_refusal.is_gone(rs, key, label, before) is None


def _sees(told: bytes | None, *finds: bytes) -> wrong_refusal.LabelBefore:
    return wrong_refusal.LabelBefore(told, finds)


def test_a_label_that_is_neither_the_old_nor_the_new_one() -> None:
    module = Module(ERROR)
    rs, label = _session(module), new_label()
    key = _key(module, label)

    def look(seen: wrong_refusal.LabelBefore | None) -> str | None:
        return wrong_refusal.shows_change(rs, key, ck.CKA_LABEL, label.decode(), "after", seen=seen)

    assert look(None) == look(_sees(label)) == look(_sees(label, label)) == ""
    module.objects[key][int(ck.CKA_LABEL)] = padded = label + b"  "
    assert (look(_sees(padded)), look(_sees(label)), look(None)) == ("", None, None)
    for now in (b"after", b"after   "):
        module.objects[key][int(ck.CKA_LABEL)] = now
        assert look(_sees(label)) == "CKA_LABEL reads as 'after' now"


def test_a_module_is_asked_once_before_and_once_after() -> None:
    module = Module(ERROR)
    rs, label = _session(module), new_label()
    key = _key(module, label)
    asked = module.searches
    before = wrong_refusal.label_before(rs, key, label)
    assert (before, module.searches) == (_sees(label, label), asked + 1)
    assert wrong_refusal.is_gone(rs, key, label, before) == ""
    assert module.searches == asked + 2


@pytest.mark.parametrize("habit", ["hidden", "empty"])
def test_an_object_found_by_a_label_that_only_the_refused_call_had(habit: str) -> None:
    module = _OddLabels(habit)
    rs, label = _session(module), new_label()
    assert wrong_refusal.made_with_label(rs, label) == ""
    made = _key(module, label)
    assert "finds an object" in str(wrong_refusal.made_with_label(rs, label))
    module.ignores_template = True
    assert wrong_refusal.made_with_label(rs, label) is None, "that may be any object"
    assert made in module.objects, "nothing shows that it is ours"


def test_an_object_with_blanks_behind_our_label_is_ours() -> None:
    module = _OddLabels("pad")
    rs, label = _session(module), new_label()
    source = _key(module, label)
    longer = _key(module, label + b"-2")
    assert wrong_refusal.left_with_label(rs, label, source, ck.CKA_CLASS) == ""
    _key(module, label)
    found = wrong_refusal.left_with_label(rs, label, source, ck.CKA_VALUE)
    assert found == "the object exists"
    assert set(module.objects) == {source, longer}, "only the copy is destroyed"


@pytest.mark.parametrize("habit", ["hidden", "empty"])
def test_a_copy_that_only_the_number_of_objects_shows(habit: str) -> None:
    """Each search may give new handles, so an unknown one may be an object of the test."""

    class NewHandles(_OddLabels):
        aliases: dict[int, int] = {}  # noqa: RUF012 - filled by one test

        def matches(self, wanted: dict[int, bytes]) -> list[int]:
            found = super().matches(wanted)
            return [self.aliases.get(each, each) for each in found]

        def C_GetAttributeValue(self, session: int, handle: int, *more: Any) -> int:
            back = {new: old for old, new in self.aliases.items()}
            return super().C_GetAttributeValue(session, back.get(handle, handle), *more)

    module = NewHandles(habit)
    rs, label = _session(module), new_label()
    source, other = _key(module, label), _key(module, label)
    module.aliases = {other: 9000}
    assert wrong_refusal.copied_from(rs, source, ck.CKA_CLASS, other) in ("", None)
    _key(module, label)
    assert "finds" in str(wrong_refusal.copied_from(rs, source, ck.CKA_CLASS, other))


_SILENT = [int(ck.CKR_FUNCTION_NOT_SUPPORTED), int(ck.CKR_DEVICE_ERROR)]


@pytest.mark.parametrize("code", _SILENT, ids=["not supported", "device error"])
@pytest.mark.parametrize("habit", ["pad", "empty", "hidden"])
@pytest.mark.parametrize(
    "check",
    [
        cve_regression.TestCKATrusted().test_create_trusted_data_object,
        access_control.TestCopyObject().test_non_copyable_key_rejected,
        _RO_OLD.test_copy_token_object_in_ro_as_token_fails,
    ],
    ids=lambda each: each.__name__,
)
def test_a_code_that_needs_no_answer_does_not_hide_a_proof(
    check: Any, habit: str, code: int
) -> None:
    assert outcome(lambda: check(_session(_OddLabels(habit, code, done=True)))) == "fail"
    assert C.get_records()[0].reason == "self_contradiction"


def test_a_hidden_key_is_used_again() -> None:
    def refuses() -> bytes:
        raise rv.CkrAssertionError("C_Encrypt", ERROR, operation="C_Encrypt")

    look = wrong_refusal.gives_another_result
    assert look(lambda: b"old", b"old") == ""
    assert look(lambda: b"new", b"old") == "the key gives another result now"
    assert look(refuses, b"old") is None


def test_a_number_and_a_list(monkeypatch: pytest.MonkeyPatch) -> None:
    told: list[Any] = [4, 5, None, 6, [2, 1], [1]]
    monkeypatch.setattr(wrong_refusal, "told_before_a_failure", lambda *_args: told.pop(0))

    def look(before: Any, after: Any) -> str | None:
        return wrong_refusal.told_as_number(None, 1, ck.CKA_CLASS, before, after)

    assert [look(4, 5) for _ in range(4)] == ["", "CKA_CLASS reads as 5 now", None, None]
    assert look([1, 2], [1]) == ""
    assert look([1, 2], [1]) == "CKA_CLASS reads as [1] now"


@pytest.mark.parametrize("code", [ERROR, VENDOR, int(ck.CKR_FUNCTION_NOT_SUPPORTED), _RIGHT])
def test_the_table_of_changes_asks_what_happened(code: int) -> None:
    def judge(found: str | None) -> str:
        return outcome(
            lambda: mutability.classify_forbidden_change_refusal(
                rv.CkrAssertionError("C_CopyObject", code, operation="C_CopyObject"),
                (_RIGHT,),
                label="x",
                operation="C_CopyObject",
                happened=lambda: found,
            )
        )

    right, unsupported = code == _RIGHT, code == ck.CKR_FUNCTION_NOT_SUPPORTED
    assert judge("") == ("pass" if right else "skip" if unsupported else "xfail")
    assert judge("the object exists") == "fail"
