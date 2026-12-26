"""Codes that the standard keeps for certain functions, in the counters of a test."""

from __future__ import annotations

from typing import Any

import pytest

from pkcs11_check import _misplaced_codes as subject
from pkcs11_check import compliance
from pkcs11_check.core import call_counters
from pkcs11_check.raw import types_std as ck

NO_SKIP_OR_XFAIL = True


@pytest.fixture
def notes(monkeypatch: pytest.MonkeyPatch) -> Any:
    """The notes of this test only."""
    monkeypatch.setattr(subject, "_told", set())
    before = list(compliance.get_notes())
    compliance.clear_notes()
    yield compliance.get_notes
    compliance.clear_notes()
    compliance._notes.extend(before)


def _entry(*answers: tuple[str, int]) -> dict[str, Any]:
    """The counters of a test with these answers, as the plugin makes them."""
    before = call_counters.take_snapshot()
    for function, code in answers:
        call_counters.record_call(function, bucket="test", module="module")
        call_counters.record_return(function, int(code), bucket="test", module="module")
    return call_counters.diff_snapshots(before, call_counters.take_snapshot())


@pytest.mark.parametrize(
    ("function", "code", "found"),
    [
        ("C_GenerateKey", ck.CKR_CANT_LOCK, True),
        ("C_Initialize", ck.CKR_CANT_LOCK, False),
        ("C_OpenSession", ck.CKR_CRYPTOKI_ALREADY_INITIALIZED, True),
        ("C_Initialize", ck.CKR_CRYPTOKI_ALREADY_INITIALIZED, False),
        ("C_EncryptInit", ck.CKR_WRAPPING_KEY_HANDLE_INVALID, True),
        ("C_WrapKey", ck.CKR_WRAPPING_KEY_HANDLE_INVALID, False),
        # The sentence names C_UnwrapKey only, the list of the newer function has the code too.
        ("C_UnwrapKeyAuthenticated", ck.CKR_WRAPPED_KEY_INVALID, False),
        ("C_DecapsulateKey", ck.CKR_WRAPPED_KEY_INVALID, False),
        ("C_LoginUser", ck.CKR_USER_ALREADY_LOGGED_IN, False),
        ("C_InitPIN", ck.CKR_USER_ALREADY_LOGGED_IN, True),
        # It tells the result of the function that runs behind it.
        ("C_AsyncComplete", ck.CKR_WRAPPED_KEY_INVALID, False),
        ("C_SignInit", ck.CKR_OPERATION_CANCEL_FAILED, False),
        ("C_Sign", ck.CKR_GENERAL_ERROR, False),
        ("C_Sign", ck.CKR_OK, False),
        ("C_Sign", 0x80000001, False),
    ],
)
def test_a_code_and_its_function(function: str, code: int, found: bool) -> None:
    wanted = {(function, int(code))} if found else set()
    assert subject.misplaced(_entry((function, code))) == wanted


def test_each_pair_is_told_once(notes: Any) -> None:
    first = _entry(("C_Sign", ck.CKR_NO_EVENT), ("C_Sign", ck.CKR_NO_EVENT), ("C_Sign", ck.CKR_OK))
    subject.note_misplaced(first)
    assert [each.description for each in notes()] == [
        "C_Sign returned CKR_NO_EVENT, which can only be returned by C_WaitForSlotEvent"
    ]
    subject.note_misplaced(_entry(("C_Sign", ck.CKR_NO_EVENT)))
    assert len(notes()) == 1
    subject.note_misplaced(_entry(("C_Verify", ck.CKR_NO_EVENT)))
    assert len(notes()) == 2


def test_a_test_without_calls(notes: Any) -> None:
    subject.note_misplaced(_entry())
    subject.note_misplaced({})
    assert not notes()
