"""The re-initialize checks must report what the module did, and leave it as they found it."""

from __future__ import annotations

from ctypes import string_at
from typing import Any

import pytest

from pkcs11_check.classification import get_records
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_TOKEN,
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
    """Answers C_GenerateKey on a stale session and records the template."""

    def __init__(self, rv: int) -> None:
        self.rv = rv
        self.attributes: dict[int, bytes] = {}
        self.destroyed = 0

    def C_GenerateKey(  # noqa: N802
        self, _session: int, _mechanism: Any, attributes: Any, count: int, _key: Any
    ) -> int:
        for item in attributes[:count]:
            self.attributes[int(item.type)] = string_at(item.pValue, item.ulValueLen)
        return self.rv

    def C_DestroyObject(self, _session: int, _key: int) -> int:  # noqa: N802
        self.destroyed += 1
        return int(CKR_OK)


def test_stale_session_rejection_passes_and_asks_for_a_session_key() -> None:
    raw = _StaleRaw(int(CKR_SESSION_HANDLE_INVALID))
    subject._check_stale_session(raw, 7)
    assert raw.attributes[int(CKA_TOKEN)] == b"\x00"


def test_accepted_stale_session_fails_and_cleans_up() -> None:
    raw = _StaleRaw(int(CKR_OK))
    with pytest.raises(pytest.fail.Exception):
        subject._check_stale_session(raw, 7)
    assert raw.destroyed == 1


def test_other_stale_session_error_is_an_expected_failure() -> None:
    with pytest.raises(pytest.xfail.Exception):
        subject._check_stale_session(_StaleRaw(int(CKR_FUNCTION_FAILED)), 7)
