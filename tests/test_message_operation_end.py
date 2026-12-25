"""A message operation that stays active after its Final is a finding of its own."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812 - existing classification convention
from pkcs11_check.raw import recipes
from pkcs11_check.raw.pack import mech_simple
from pkcs11_check.raw.types_std import (
    CKM_AES_GCM,
    CKR_DEVICE_ERROR,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OK,
    CKR_OPERATION_ACTIVE,
    CKR_OPERATION_NOT_INITIALIZED,
)
from pkcs11_check.testcases import _message_operation as operation

_INIT, _FINAL = "C_MessageEncryptInit", "C_MessageEncryptFinal"


@pytest.fixture(autouse=True)
def _fresh() -> Iterator[None]:
    def forget() -> None:
        C.clear()
        operation._ended.clear()
        recipes.consume_session_reopen_request()

    forget()
    yield
    forget()


class _Token:
    """One operation at a time. ``deaf`` names the functions that answer CKR_OK and do nothing."""

    def __init__(self, *deaf: str) -> None:
        self.deaf = deaf
        self.active = False
        self.calls: list[str] = []

    def _start(self, _session: int, _mechanism: Any, key: int) -> int:
        self.calls.append("start")
        if self.active:
            return int(CKR_OPERATION_ACTIVE)
        self.active = key != 0
        return int(CKR_OK if key else CKR_MECHANISM_PARAM_INVALID)

    def _final(self, _session: int) -> int:
        self.calls.append("final")
        if not self.active:
            return int(CKR_OPERATION_NOT_INITIALIZED)
        self.active = "final" in self.deaf
        return int(CKR_OK)

    C_MessageEncryptInit = C_MessageSignInit = _start
    C_MessageEncryptFinal = C_MessageSignFinal = _final

    def C_SessionCancel(self, _session: int, _flags: int) -> int:  # noqa: N802
        self.calls.append("cancel")
        self.active = self.active and "cancel" in self.deaf
        return int(CKR_OK)


def _start(token: _Token, *, function: str = _INIT, key: int = 7) -> int:
    return operation.start_message(token, 1, function, mech_simple(CKM_AES_GCM), key)


def test_a_correct_token_gets_no_other_call() -> None:
    token = _Token()
    for _ in range(2):
        assert _start(token) == CKR_OK
        assert operation.end_message(token, 1, _FINAL) == CKR_OK
    assert token.calls == ["start", "final"] * 2
    assert not C.get_records()


@pytest.mark.parametrize("function", [_INIT, "C_MessageSignInit"])
def test_an_operation_that_goes_on_is_reported_and_cancelled(function: str) -> None:
    token = _Token("final")
    _start(token)
    operation.end_message(token, 1, _FINAL)
    assert _start(token, function=function) == CKR_OK  # so the test keeps its own question
    (record,) = C.get_records()
    assert (record.reason, record.kind, record.operation) == (
        "self_contradiction",
        "lifecycle",
        _FINAL,
    )
    assert record.outcome == "fail"
    assert f"{_FINAL} answered CKR_OK, but the next {function}" in (record.summary or "")
    assert not recipes.session_reopen_requested()


def test_without_a_working_cancel_the_next_test_gets_a_new_session() -> None:
    token = _Token("final", "cancel")
    _start(token)
    operation.end_message(token, 1, _FINAL)
    assert _start(token) == CKR_OPERATION_ACTIVE
    assert recipes.session_reopen_requested()
    assert len(C.get_records()) == 1


def test_an_operation_that_nobody_ended_is_no_finding() -> None:
    token = _Token()
    _start(token)
    assert _start(token) == CKR_OK
    assert not C.get_records()


def test_a_refused_start_changes_nothing() -> None:
    token = _Token("final")
    _start(token)
    operation.end_message(token, 1, _FINAL)
    token.active = False
    assert _start(token, key=0) == CKR_MECHANISM_PARAM_INVALID
    token.active = True
    _start(token)
    assert len(C.get_records()) == 1


def test_a_refused_end_is_cancelled_and_no_contradiction() -> None:
    token = _Token()
    _start(token)
    setattr(token, _FINAL, lambda _session: int(CKR_DEVICE_ERROR))
    assert operation.end_message(token, 1, _FINAL) == CKR_DEVICE_ERROR
    assert token.calls == ["start", "cancel"]
    assert _start(token) == CKR_OK
    assert not C.get_records()
