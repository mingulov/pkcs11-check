"""A device error in a question that a test asks besides its own is not lost."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from ctypes import c_ulong
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification, compliance
from pkcs11_check.raw.rv import CkrAssertionError, SizeAsked
from pkcs11_check.raw.types_std import (
    CKA_CLASS,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_LABEL,
    CKA_VALUE,
    CKA_VALUE_LEN,
    CKF_ENCRYPT,
    CKF_SERIAL_SESSION,
    CKK_AES,
    CKM_AES_KEY_GEN,
    CKO_SECRET_KEY,
    CKR_ATTRIBUTE_SENSITIVE,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_GENERAL_ERROR,
    CKR_KEY_SIZE_RANGE,
    CKR_MECHANISM_INVALID,
    CKR_OK,
    CKR_USER_NOT_LOGGED_IN,
    CKR_VENDOR_DEFINED,
)
from pkcs11_check.testcases import (
    _announced_sizes,
    _capability,
    _further_session,
    _import_negotiation,
    _login_state,
    _mechanism_requirements,
    _usable_sizes,
    _wrong_refusal,
)
from pkcs11_check.testcases._key_strength import KeyStrength
from pkcs11_check.testcases._side_question import note_fault

UNDEFINED = 0x1234
FAULTS = [int(CKR_DEVICE_ERROR), int(CKR_GENERAL_ERROR), UNDEFINED]
NO_FAULTS = [int(CKR_FUNCTION_FAILED), int(CKR_VENDOR_DEFINED) + 5, int(CKR_MECHANISM_INVALID)]


@pytest.fixture(autouse=True)
def _clean() -> Iterator[None]:
    def forget() -> None:
        for each in (
            classification.clear,
            compliance.clear_notes,
            _capability.reset_capability_cache,
            _import_negotiation.reset_import_negotiation_cache,
        ):
            each()

    forget()
    yield
    forget()


def _always(code: int) -> Callable[..., int]:
    return lambda *_args: code


def _sizes(code: int) -> None:
    raw = SimpleNamespace(C_GetMechanismInfo=_always(code))
    rs = SimpleNamespace(raw=raw, slot_id=0, has_mechanism=lambda _name: True)
    asked = SizeAsked("C_GenerateKey", int(CKM_AES_KEY_GEN), int(CKK_AES), 256)
    assert _announced_sizes.why_never_offered(rs, int(CKR_KEY_SIZE_RANGE), asked) is None


def _flag(code: int) -> None:
    def ask(*_args: Any) -> bool:
        raise CkrAssertionError("C_GetMechanismInfo", code)

    rs = SimpleNamespace(has_mechanism_flag=ask)
    assert _mechanism_requirements.flag_is_set(rs, int(CKM_AES_KEY_GEN), int(CKF_ENCRYPT)) is None


def _normal_size(code: int) -> None:
    raw = SimpleNamespace(C_GetMechanismInfo=_always(code))
    assert (
        _usable_sizes.normal_size(SimpleNamespace(raw=raw, slot_id=0), _usable_sizes.AES, 192)
        == 192
    )


def _limits(code: int) -> None:
    raw = SimpleNamespace(C_GetTokenInfo=_always(code))
    _further_session.check_session_count_refusal(raw, 0, flags=int(CKF_SERIAL_SESSION))


def _token_flags(code: int) -> None:
    raw = SimpleNamespace(C_GetTokenInfo=_always(code))
    assert _login_state.login_required(SimpleNamespace(raw=raw, slot_id=0))


def _state(code: int) -> None:
    raw = SimpleNamespace(C_GetSessionInfo=_always(code))
    _login_state.judge_logout(SimpleNamespace(raw=raw, slot_id=0), 1, int(CKR_USER_NOT_LOGGED_IN))


def _import(code: int) -> None:
    template = {
        CKA_CLASS: CKO_SECRET_KEY,
        CKA_KEY_TYPE: CKK_AES,
        CKA_VALUE: bytes(16),
        CKA_EXTRACTABLE: True,
    }
    rs = SimpleNamespace(raw=SimpleNamespace(C_CreateObject=_always(code)), sh=1)
    assert not _import_negotiation._accepts_ordinary_key(rs, [template], 16)


def _in_use(code: int, monkeypatch: pytest.MonkeyPatch) -> None:
    from pkcs11_check.raw.types_std import CKU_USER

    monkeypatch.setattr(_import_negotiation, "session_state", lambda _sh: (0, True, int(CKU_USER)))
    rs = SimpleNamespace(raw=SimpleNamespace(C_FindObjectsInit=_always(code)), sh=1)
    assert _import_negotiation._may_be_in_use(rs, {CKA_LABEL: b"one"})


def _search(code: int) -> None:
    rs = SimpleNamespace(raw=SimpleNamespace(C_FindObjectsInit=_always(code)), sh=1)
    assert _wrong_refusal._is_found(rs, 1, 7, int(CKA_LABEL), b"one") is None
    assert not _wrong_refusal._search_obeys(rs)


_ASKS: dict[str, tuple[Callable[..., None], str]] = {
    "announced sizes": (_sizes, "C_GetMechanismInfo"),
    "mechanism flag": (_flag, "C_GetMechanismInfo"),
    "normal size": (_normal_size, "C_GetMechanismInfo"),
    "session limits": (_limits, "C_GetTokenInfo"),
    "login required": (_token_flags, "C_GetTokenInfo"),
    "login state": (_state, "C_GetSessionInfo"),
    "ordinary key": (_import, "C_CreateObject"),
    "object in use": (_in_use, "C_FindObjectsInit"),
    "search": (_search, "C_FindObjectsInit"),
}


def _ask(name: str, code: int, monkeypatch: pytest.MonkeyPatch) -> list[tuple[Any, ...]]:
    ask, _function = _ASKS[name]
    ask(code, monkeypatch) if ask is _in_use else ask(code)
    return [(each.outcome, each.operation) for each in classification.get_records()]


@pytest.mark.parametrize("name", _ASKS)
@pytest.mark.parametrize("code", FAULTS)
def test_a_fault_is_a_finding_of_its_own(
    name: str, code: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    records = _ask(name, code, monkeypatch)
    assert records and set(records) == {("fail", _ASKS[name][1])}


@pytest.mark.parametrize("name", _ASKS)
@pytest.mark.parametrize("code", NO_FAULTS)
def test_an_answer_that_may_have_a_reason_is_none(
    name: str, code: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    """No token and no session has a reason to refuse its own data with a code without a reason."""
    function = _ASKS[name][1]
    for_all = function in ("C_GetTokenInfo", "C_GetSessionInfo")
    wanted = [("fail", function)] if for_all and code != CKR_MECHANISM_INVALID else []
    assert _ask(name, code, monkeypatch) == wanted


class _Key:
    """A key whose length (``length``) and value (``value``) are told or refused with a code."""

    def __init__(self, length: int, value: int) -> None:
        self.answers = {int(CKA_VALUE_LEN): length, int(CKA_VALUE): value}
        self.reads: list[int] = []

    def C_GetAttributeValue(  # noqa: N802
        self, _sh: int, _key: int, template: Any, _count: int
    ) -> int:
        wanted = template[0]
        self.reads.append(int(wanted.type))
        if (code := self.answers[int(wanted.type)]) != CKR_OK:
            return code
        size = 8 if int(wanted.type) == CKA_VALUE_LEN else 16
        wanted.ulValueLen = min(size, _LONG) if int(wanted.type) == CKA_VALUE_LEN else size
        return int(CKR_OK)


_LONG = len(bytes(c_ulong(0)))


@pytest.mark.parametrize("code", FAULTS)
def test_a_failed_read_of_the_key_size_is_told_and_the_next_key_is_read(code: int) -> None:
    raw, strength = _Key(code, int(CKR_ATTRIBUTE_SENSITIVE)), KeyStrength()
    for _ in range(2):
        strength.made(raw, 1, 7, int(CKM_AES_KEY_GEN), int(CKA_VALUE_LEN), 32)
        (record,) = classification.get_records()
        assert (record.outcome, record.operation) == ("fail", "C_GetAttributeValue")
        classification.clear()
    assert len(raw.reads) == 4


def test_a_fault_of_the_second_read_is_told_too() -> None:
    raw = _Key(int(CKR_ATTRIBUTE_SENSITIVE), int(CKR_DEVICE_ERROR))
    KeyStrength().made(raw, 1, 7, int(CKM_AES_KEY_GEN), int(CKA_VALUE_LEN), 32)
    assert [each.outcome for each in classification.get_records()] == ["fail"]


def test_a_size_that_is_hidden_is_no_fault_and_is_asked_once() -> None:
    raw, strength = _Key(int(CKR_ATTRIBUTE_SENSITIVE), int(CKR_ATTRIBUTE_SENSITIVE)), KeyStrength()
    for _ in range(2):
        strength.made(raw, 1, 7, int(CKM_AES_KEY_GEN), int(CKA_VALUE_LEN), 32)
    assert classification.get_records() == [] and len(raw.reads) == 2


def test_the_same_fault_is_told_once_in_a_test() -> None:
    for _ in range(3):
        assert note_fault(int(CKR_DEVICE_ERROR), "C_GetTokenInfo", "for the limits")
    assert note_fault(UNDEFINED, "C_GetTokenInfo", "for the limits")
    assert not note_fault(int(CKR_OK), "C_GetTokenInfo", "for the limits")
    assert not note_fault(None, "C_GetTokenInfo", "for the limits")
    assert not note_fault(int(CKR_ATTRIBUTE_VALUE_INVALID), "C_GetTokenInfo", "for the limits")
    names = [each.actual_ckr for each in classification.get_records()]
    assert names == ["CKR_DEVICE_ERROR", "0x00001234"]
