"""The handle of a closed session is refused, by the functions for the session itself too."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw.types_std import (
    CKR_DEVICE_ERROR,
    CKR_OK,
    CKR_SESSION_CLOSED,
    CKR_SESSION_COUNT,
    CKR_SESSION_HANDLE_INVALID,
)
from pkcs11_check.testcases.test_session_state_machine import TestSessionCloseEffects as _Close
from tests.test_unnamed_refusals import outcome


def _session(answer: int, *, opened: int = int(CKR_OK)) -> tuple[Any, list[str]]:
    """The first close is right. Each later call with that handle gets ``answer``."""
    calls: list[str] = []

    def call(name: str) -> Any:
        def run(session: int, *_args: Any) -> int:
            assert session == 7
            calls.append(name)
            return int(CKR_OK) if len(calls) == 1 else answer

        return run

    def open_session(*args: Any) -> int:
        args[-1]._obj.value = 7
        return opened

    names = ("C_CloseSession", "C_GetSessionInfo")
    raw = SimpleNamespace(C_OpenSession=open_session, **{name: call(name) for name in names})
    return SimpleNamespace(raw=raw, slot_id=0, sh=1), calls


@pytest.mark.parametrize("function", ["C_CloseSession", "C_GetSessionInfo"])
@pytest.mark.parametrize(
    ("answer", "ends", "reason"),
    [
        (CKR_SESSION_HANDLE_INVALID, "pass", None),
        (CKR_SESSION_CLOSED, "pass", None),
        (CKR_OK, "fail", "accepted_invalid"),
        (CKR_DEVICE_ERROR, "xfail", "nonspec_reject"),
    ],
)
def test_the_answer_about_a_closed_session(
    function: str, answer: int, ends: str, reason: str | None
) -> None:
    rs, calls = _session(int(answer))
    assert outcome(lambda: _Close().test_a_closed_session_is_refused(rs, function)) == ends
    assert calls == ["C_CloseSession", function]
    records = [(r.reason, r.operation) for r in classification.get_records()]
    assert records == ([(reason, function)] if reason else [])


def test_a_token_with_one_session_is_skipped() -> None:
    rs, calls = _session(int(CKR_OK), opened=int(CKR_SESSION_COUNT))
    run = _Close().test_a_closed_session_is_refused
    assert outcome(lambda: run(rs, "C_CloseSession")) == "skip"
    assert calls == []
