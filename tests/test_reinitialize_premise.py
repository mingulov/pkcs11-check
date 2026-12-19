"""The re-initialize checks must report what the module did, and leave it as they found it."""

from __future__ import annotations

from typing import Any

import pytest

from pkcs11_check.classification import get_records
from pkcs11_check.raw.types_std import (
    CKR_CRYPTOKI_ALREADY_INITIALIZED,
    CKR_CRYPTOKI_NOT_INITIALIZED,
    CKR_FUNCTION_FAILED,
    CKR_OK,
)
from pkcs11_check.testcases import test_reinitialize as subject


class _Module:
    """A module with real initialize/finalize state and a chosen answer once finalized."""

    def __init__(self, *, initialized: bool, finalized_rv: int) -> None:
        self.initialized = initialized
        self.finalized_rv = finalized_rv

    def C_Initialize(self, _args: Any) -> int:  # noqa: N802
        if self.initialized:
            return int(CKR_CRYPTOKI_ALREADY_INITIALIZED)
        self.initialized = True
        return int(CKR_OK)

    def C_Finalize(self, _reserved: Any) -> int:  # noqa: N802
        if not self.initialized:
            return int(CKR_CRYPTOKI_NOT_INITIALIZED)
        self.initialized = False
        return int(CKR_OK)

    def C_GetSlotList(self, _present: int, _slots: Any, _count: Any) -> int:  # noqa: N802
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


@pytest.mark.parametrize("initialized", [True, False])
def test_initialization_state_is_restored(initialized: bool) -> None:
    module = _Module(initialized=initialized, finalized_rv=int(CKR_OK))
    with subject._initialization_state_kept(module):
        module.C_Initialize(None)
        module.C_Finalize(None)
    assert module.initialized is initialized


def test_initialization_state_is_restored_after_a_failure() -> None:
    module = _Module(initialized=True, finalized_rv=int(CKR_OK))
    with pytest.raises(RuntimeError, match="boom"), subject._initialization_state_kept(module):
        module.C_Finalize(None)
        raise RuntimeError("boom")
    assert module.initialized
