"""A module that takes the handle of a closed session is found, whichever function takes it."""

from __future__ import annotations

from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification, compliance
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases import _well_formed
from pkcs11_check.testcases import test_session_state_machine as machine

INVALID = int(ck.CKR_SESSION_HANDLE_INVALID)
OK = int(ck.CKR_OK)


@pytest.fixture(autouse=True)
def _clean(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    classification.clear()
    compliance.clear_notes()
    monkeypatch.setattr(_well_formed, "_generator_flag", {})
    monkeypatch.setattr(machine, "raw_open_session", lambda *_a: 9)
    monkeypatch.setattr(machine, "close_session_quietly", lambda *_a: None)
    yield
    classification.clear()
    compliance.clear_notes()


def _run(monkeypatch: pytest.MonkeyPatch, info: int, random: int, *, generator: bool) -> None:
    raw = SimpleNamespace(C_GetSessionInfo=lambda *_a: info, C_GenerateRandom=lambda *_a: random)
    monkeypatch.setattr(machine, "get_session_info", lambda *_a: {"flags": int(ck.CKF_RW_SESSION)})
    monkeypatch.setattr(machine, "token_has_no_generator", lambda _rs: not generator)
    rs: Any = SimpleNamespace(raw=raw, slot_id=0, sh=1)
    machine.TestSessionContextManager().test_open_close_session_works(rs, None)


@pytest.mark.parametrize(
    ("info", "random", "function"),
    [(OK, INVALID, "C_GetSessionInfo"), (INVALID, OK, "C_GenerateRandom")],
)
def test_each_function_is_judged(
    monkeypatch: pytest.MonkeyPatch, info: int, random: int, function: str
) -> None:
    with pytest.raises(pytest.fail.Exception, match=function):
        _run(monkeypatch, info, random, generator=True)
    (record,) = classification.get_records()
    assert (record.reason, record.operation) == ("self_contradiction", function)


def test_a_module_that_refuses_the_handle_passes(monkeypatch: pytest.MonkeyPatch) -> None:
    _run(monkeypatch, INVALID, INVALID, generator=True)


@pytest.mark.parametrize("code", [ck.CKR_RANDOM_NO_RNG, ck.CKR_FUNCTION_NOT_SUPPORTED])
def test_a_token_without_a_generator_is_not_blamed(
    monkeypatch: pytest.MonkeyPatch, code: int
) -> None:
    _run(monkeypatch, INVALID, int(code), generator=False)
    with pytest.raises(AssertionError):
        _run(monkeypatch, INVALID, int(code), generator=True)
