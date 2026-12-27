"""The re-initialize checks must report what the module did, and leave it as they found it."""

from __future__ import annotations

from itertools import count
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
from pkcs11_check.testcases._probes import runner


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


def _run_stress(
    monkeypatch: pytest.MonkeyPatch, repeated_rv: int, *, open_session: Any = lambda *_a: 1
) -> None:
    module = _CountingModule(repeated_rv)
    monkeypatch.setattr(subject.RawPKCS11, "from_lib", lambda *_a, **_k: module)
    monkeypatch.setattr(subject, "_open_working_session", open_session)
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


def test_repeated_initialize_of_a_slow_module_ends_in_time(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The limit of the test must not make a hang of a module that is only slow."""
    clock = count(1, 1)
    monkeypatch.setattr(runner, "_clock", lambda: next(clock))
    monkeypatch.setattr(runner, "_test_started", 0.0)
    monkeypatch.setattr(runner, "_test_timeout", 180)
    with pytest.raises(pytest.xfail.Exception, match="for 91 of 91 calls"):
        _run_stress(monkeypatch, int(CKR_OK))
    _run_stress(monkeypatch, int(CKR_CRYPTOKI_ALREADY_INITIALIZED))


def test_repeated_initialize_deviation_survives_a_later_problem(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def broken(*_a: Any) -> int:
        raise RuntimeError("no session")

    before = len(get_records())
    with pytest.raises(RuntimeError, match="no session"):
        _run_stress(monkeypatch, int(CKR_OK), open_session=broken)
    assert [r.reason for r in get_records()[before:]] == ["honest_deviation"]


class _SessionModule:
    """Answers C_GetSessionInfo for slot 3 with chosen values."""

    def __init__(self, *, slot: int = 3, state: int = 2, flags: int = 6, rv: int = 0) -> None:
        self.values = (slot, state, flags)
        self.rv = rv

    def C_GetSessionInfo(self, _session: int, info: Any) -> int:  # noqa: N802
        info._obj.slotID, info._obj.state, info._obj.flags = self.values
        return self.rv


def _open_session_on(
    monkeypatch: pytest.MonkeyPatch,
    module: Any,
    *,
    key: int | None = None,
    pin: bytes | None = None,
    opened: Any = lambda *_a: 9,
    slot: int = 0,
) -> list[int]:
    destroyed: list[int] = []
    monkeypatch.setattr(
        "pkcs11_check.fixtures.RawSession.has_mechanism", lambda *_a: key is not None
    )
    monkeypatch.setattr(subject, "get_slot_ids", lambda _raw: [3])
    monkeypatch.setattr(subject, "raw_open_session", opened)
    monkeypatch.setattr(subject, "login_user", lambda *_a: None)
    monkeypatch.setattr(subject, "get_pin_bytes", lambda _config: pin)
    monkeypatch.setattr(subject, "gen_aes_key_or_xfail", lambda *_a, **_k: key)
    monkeypatch.setattr(subject, "destroy_quietly", lambda _r, _s, key: destroyed.append(key))
    assert subject._open_working_session(module, SimpleNamespace(slot=slot)) == 9
    return destroyed


def test_working_session_does_not_need_aes(monkeypatch: pytest.MonkeyPatch) -> None:
    assert _open_session_on(monkeypatch, _SessionModule()) == []


def test_token_without_login_may_report_a_user_session(monkeypatch: pytest.MonkeyPatch) -> None:
    _open_session_on(monkeypatch, _SessionModule(state=3))


def test_working_session_removes_its_key(monkeypatch: pytest.MonkeyPatch) -> None:
    assert _open_session_on(monkeypatch, _SessionModule(state=3), key=5, pin=b"x") == [5]


def test_key_generation_without_a_handle_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    before = len(get_records())
    with pytest.raises(pytest.fail.Exception, match="handle 0"):
        _open_session_on(monkeypatch, _SessionModule(), key=0)
    (record,) = get_records()[before:]
    assert (record.reason, record.operation) == ("self_contradiction", "C_GenerateKey")


@pytest.mark.parametrize(
    ("module", "pin", "outcome", "reason"),
    [
        (_SessionModule(slot=4), None, pytest.fail.Exception, "wrong_result"),
        (_SessionModule(flags=4), None, pytest.fail.Exception, "wrong_result"),
        (_SessionModule(state=2), b"x", pytest.fail.Exception, "wrong_result"),
        (_SessionModule(state=0), None, pytest.fail.Exception, "wrong_result"),
        (
            _SessionModule(rv=int(CKR_FUNCTION_FAILED)),
            None,
            pytest.xfail.Exception,
            "not_operational",
        ),
        (_SessionModule(rv=0xFFFF), None, pytest.fail.Exception, "self_contradiction"),
    ],
    ids=["slot", "read-only", "not-logged-in", "read-only-state", "refused", "undefined"],
)
def test_wrong_session_info_is_classified(
    monkeypatch: pytest.MonkeyPatch, module: Any, pin: bytes | None, outcome: Any, reason: str
) -> None:
    before = len(get_records())
    with pytest.raises(outcome):
        _open_session_on(monkeypatch, module, pin=pin)
    (record,) = get_records()[before:]
    assert (record.reason, record.operation) == (reason, "C_GetSessionInfo")


@pytest.mark.parametrize(
    ("rv", "outcome", "reason"),
    [
        (int(CKR_FUNCTION_FAILED), pytest.xfail.Exception, "not_operational"),
        (0xFFFF, pytest.fail.Exception, "self_contradiction"),
    ],
)
def test_refused_initialize_is_classified(rv: int, outcome: Any, reason: str) -> None:
    module = _Module(initialized=False, finalized_rv=0, init_rv=rv)
    before = len(get_records())
    with pytest.raises(outcome):
        subject._initialize(module)
    (record,) = get_records()[before:]
    assert (record.reason, record.operation) == (reason, "C_Initialize")


def test_finalize_without_effect_fails() -> None:
    """Success from C_Finalize is contradicted when the library is still initialized."""
    raw = SimpleNamespace(C_Initialize=lambda _args: int(CKR_CRYPTOKI_ALREADY_INITIALIZED))
    before = len(get_records())
    with pytest.raises(pytest.fail.Exception, match="C_Finalize"):
        subject._initialize(raw)
    (record,) = get_records()[before:]
    assert (record.reason, record.kind) == ("self_contradiction", "lifecycle")
    assert record.operation == "C_Finalize"


def test_first_initialize_accepts_an_initialized_library() -> None:
    subject._initialize(_Module(initialized=True, finalized_rv=0), or_already=True)


def _refuse(rv: int) -> Any:
    def opened(*_a: Any) -> int:
        raise CkrAssertionError("refused", rv=rv)

    return opened


@pytest.mark.parametrize(
    ("opened", "outcome", "reason"),
    [
        (lambda *_a: 0, pytest.fail.Exception, "self_contradiction"),
        (_refuse(int(CKR_FUNCTION_FAILED)), pytest.xfail.Exception, "not_operational"),
        (_refuse(0xFFFF), pytest.fail.Exception, "self_contradiction"),
    ],
    ids=["handle-0", "refused", "undefined"],
)
def test_unusable_session_is_classified(
    monkeypatch: pytest.MonkeyPatch, opened: Any, outcome: Any, reason: str
) -> None:
    before = len(get_records())
    with pytest.raises(outcome):
        _open_session_on(monkeypatch, _SessionModule(), opened=opened)
    (record,) = get_records()[before:]
    assert (record.reason, record.operation) == (reason, "C_OpenSession")


def test_missing_slot_is_not_replaced_by_another(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(IndexError, match="slot 4 not found"):
        _open_session_on(monkeypatch, _SessionModule(), slot=4)


def test_repeated_initialize_deviation_survives_a_refused_finalize(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(_CountingModule, "C_Finalize", lambda *_a: int(CKR_FUNCTION_FAILED))
    before = len(get_records())
    with pytest.raises(pytest.xfail.Exception, match="C_Finalize"):
        _run_stress(monkeypatch, int(CKR_OK))
    records = [(r.reason, r.operation) for r in get_records()[before:]]
    assert records == [("honest_deviation", "C_Initialize"), ("not_operational", "C_Finalize")]
