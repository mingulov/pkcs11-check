"""The re-initialize checks must report what the module did, and leave it as they found it."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.classification import get_records
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKR_CRYPTOKI_ALREADY_INITIALIZED,
    CKR_CRYPTOKI_NOT_INITIALIZED,
    CKR_FUNCTION_FAILED,
    CKR_OK,
    CKR_SESSION_HANDLE_INVALID,
)
from pkcs11_check.testcases import test_reinitialize as subject


class _Module:
    """A module with real initialize/finalize state and a chosen answer once finalized."""

    def __init__(
        self,
        *,
        initialized: bool,
        finalized_rv: int,
        init_rv: int = int(CKR_OK),
        writes_count: bool = True,
    ) -> None:
        self.initialized = initialized
        self.finalized_rv = finalized_rv
        self.init_rv = init_rv
        self.writes_count = writes_count

    def C_Initialize(self, _args: Any) -> int:  # noqa: N802
        if self.initialized:
            return int(CKR_CRYPTOKI_ALREADY_INITIALIZED)
        self.initialized = self.init_rv == CKR_OK
        return self.init_rv

    def C_Finalize(self, _reserved: Any) -> int:  # noqa: N802
        if not self.initialized:
            return int(CKR_CRYPTOKI_NOT_INITIALIZED)
        self.initialized = False
        return int(CKR_OK)

    def C_GetSlotList(self, _present: int, _slots: Any, count: Any) -> int:  # noqa: N802
        if self.writes_count:
            count._obj.value = 0
        return int(CKR_OK) if self.initialized else self.finalized_rv


def test_not_initialized_answer_is_the_expected_state() -> None:
    module = _Module(initialized=False, finalized_rv=int(CKR_CRYPTOKI_NOT_INITIALIZED))
    subject._require_not_initialized_answer(module)


@pytest.mark.parametrize(
    ("rv", "reason"),
    [(CKR_OK, "honest_deviation"), (CKR_FUNCTION_FAILED, "nonspec_reject")],
)
def test_other_answer_after_finalize_is_a_recorded_deviation(rv: int, reason: str) -> None:
    module = _Module(initialized=False, finalized_rv=int(rv))
    before = len(get_records())
    with pytest.raises(pytest.xfail.Exception, match="C_GetSlotList after C_Finalize"):
        subject._require_not_initialized_answer(module)
    record = get_records()[before:][-1]
    assert record.reason == reason
    assert record.operation == "C_GetSlotList"


def test_unwritten_count_is_not_reported_as_zero_slots() -> None:
    module = _Module(initialized=False, finalized_rv=int(CKR_OK), writes_count=False)
    before = len(get_records())
    with pytest.raises(pytest.fail.Exception, match="did not write the slot count"):
        subject._require_not_initialized_answer(module)
    assert get_records()[before:][-1].reason == "wrong_result"


def test_undefined_answer_after_finalize_fails() -> None:
    module = _Module(initialized=False, finalized_rv=0xFFFF)
    before = len(get_records())
    with pytest.raises(pytest.fail.Exception):
        subject._require_not_initialized_answer(module)
    assert get_records()[before:][-1].reason == "self_contradiction"


@pytest.mark.parametrize("initialized", [True, False])
def test_library_is_left_initialized(initialized: bool) -> None:
    module = _Module(initialized=initialized, finalized_rv=int(CKR_OK))
    subject._ensure_initialized(module)
    assert module.initialized


def test_failed_restore_is_reported() -> None:
    module = _Module(initialized=False, finalized_rv=int(CKR_OK), init_rv=int(CKR_FUNCTION_FAILED))
    with pytest.raises(CkrAssertionError):
        subject._ensure_initialized(module)


class _StaleRaw:
    """Answers C_GetSessionInfo for a session from before C_Finalize."""

    def __init__(self, rv: int) -> None:
        self.rv = rv

    def C_GetSessionInfo(self, _session: int, _info: Any) -> int:  # noqa: N802
        return self.rv


def test_stale_session_rejection_passes() -> None:
    subject._check_stale_session(_StaleRaw(int(CKR_SESSION_HANDLE_INVALID)), 7)


def test_accepted_stale_session_fails() -> None:
    with pytest.raises(pytest.fail.Exception):
        subject._check_stale_session(_StaleRaw(int(CKR_OK)), 7)


def test_other_stale_session_error_is_an_expected_failure() -> None:
    with pytest.raises(pytest.xfail.Exception):
        subject._check_stale_session(_StaleRaw(int(CKR_FUNCTION_FAILED)), 7)


@pytest.mark.parametrize(
    ("rv", "outcome", "reason"),
    [
        (int(CKR_FUNCTION_FAILED), pytest.xfail.Exception, "not_operational"),
        (0xFFFF, pytest.fail.Exception, "self_contradiction"),
    ],
)
def test_refused_finalize_is_classified(rv: int, outcome: Any, reason: str) -> None:
    before = len(get_records())
    with pytest.raises(outcome), subject._then_finalize(SimpleNamespace(C_Finalize=lambda _r: rv)):
        pass
    (record,) = get_records()[before:]
    assert (record.reason, record.operation) == (reason, "C_Finalize")


@pytest.mark.parametrize(
    ("rv", "reasons"),
    [
        (int(CKR_OK), []),
        (int(CKR_FUNCTION_FAILED), ["not_operational"]),
        (0xFFFF, ["self_contradiction"]),
    ],
)
def test_refused_finalize_is_recorded_when_the_block_failed(rv: int, reasons: list[str]) -> None:
    before = len(get_records())
    with (
        pytest.raises(RuntimeError, match="first problem"),
        subject._then_finalize(SimpleNamespace(C_Finalize=lambda _r: rv)),
    ):
        raise RuntimeError("first problem")
    assert [r.reason for r in get_records()[before:]] == reasons


class _CountingModule:
    """Counts initializations, and answers repeated ones with ``repeated_rv``."""

    def __init__(self, repeated_rv: int) -> None:
        self.repeated_rv = repeated_rv
        self.initialized = False

    def C_Initialize(self, _args: Any) -> int:  # noqa: N802
        if self.initialized:
            return self.repeated_rv
        self.initialized = True
        return int(CKR_OK)

    def C_Finalize(self, _reserved: Any) -> int:  # noqa: N802
        self.initialized = False
        return int(CKR_OK)


def _run_stress(monkeypatch: pytest.MonkeyPatch, repeated_rv: int) -> None:
    module = _CountingModule(repeated_rv)
    monkeypatch.setattr(subject.RawPKCS11, "from_lib", lambda *_a, **_k: module)
    monkeypatch.setattr(subject, "_open_working_session", lambda *_a: 1)
    monkeypatch.setattr(subject, "close_session_quietly", lambda *_a: None)
    config = SimpleNamespace(module="m.so", interface="auto")
    subject.TestReinitialize().test_repeated_initialize_then_finalize(config)


def test_repeated_initialize_passes_when_already_initialized(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _run_stress(monkeypatch, int(CKR_CRYPTOKI_ALREADY_INITIALIZED))


def test_repeated_initialize_success_is_a_recorded_deviation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    before = len(get_records())
    with pytest.raises(pytest.xfail.Exception, match="9999 of 9999"):
        _run_stress(monkeypatch, int(CKR_OK))
    (record,) = get_records()[before:]
    assert (record.reason, record.operation) == ("honest_deviation", "C_Initialize")


def test_working_session_does_not_need_aes(monkeypatch: pytest.MonkeyPatch) -> None:
    asked: list[int] = []

    def no_keys(*_a: Any, **_k: Any) -> int:
        raise AssertionError("AES is not advertised")

    monkeypatch.setattr("pkcs11_check.fixtures.RawSession.has_mechanism", lambda *_a: False)
    monkeypatch.setattr(subject, "get_slot_ids", lambda _raw: [3])
    monkeypatch.setattr(subject, "raw_open_session", lambda *_a: 9)
    monkeypatch.setattr(subject, "get_pin_bytes", lambda _config: None)
    monkeypatch.setattr(subject, "get_session_info", lambda _raw, sh: asked.append(sh))
    monkeypatch.setattr(subject, "gen_aes_key_or_xfail", no_keys)
    config = SimpleNamespace(slot=0)
    assert subject._open_working_session(SimpleNamespace(), config) == 9
    assert asked == [9]
