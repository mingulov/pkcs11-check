"""Meta-tests for classify_discrimination (Pillar 2). No module needed."""

from __future__ import annotations

import pytest

from pkcs11_check.classification import get_records
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name
from pkcs11_check.raw.types_std import (
    CKR_DEVICE_ERROR,
    CKR_ENCRYPTED_DATA_INVALID,
    CKR_FUNCTION_FAILED,
    CKR_GENERAL_ERROR,
)
from pkcs11_check.testcases.conftest import classify_discrimination
from tests._skip_assert import assert_xfails


def _clean(rv: int) -> CkrAssertionError:
    return CkrAssertionError("rejected", rv)


def test_discriminated_passes_for_any_refusal() -> None:
    # valid accepted + tampered rejected -> returns (pass), no raise
    for rv in (CKR_ENCRYPTED_DATA_INVALID, CKR_FUNCTION_FAILED):
        classify_discrimination(valid_accepted=True, invalid_outcome=_clean(rv), label="t")


@pytest.mark.parametrize("rv", [CKR_DEVICE_ERROR, CKR_GENERAL_ERROR])
def test_an_error_without_a_reason_is_recorded(rv: int) -> None:
    assert_xfails(
        classify_discrimination,
        valid_accepted=True,
        invalid_outcome=_clean(rv),
        label="t",
        match=ckr_name(rv),
    )


def test_a_vendor_code_is_recorded_and_the_test_goes_on() -> None:
    classify_discrimination(valid_accepted=True, invalid_outcome=_clean(0x80000001), label="t")
    assert [(r.outcome, r.reason) for r in get_records()] == [("xfail", "nonspec_reject")]


def test_an_undefined_code_fails() -> None:
    with pytest.raises(pytest.fail.Exception):
        classify_discrimination(valid_accepted=True, invalid_outcome=_clean(0x1234), label="t")


def test_accepted_tampered_input_fails() -> None:
    # a produced handle (int) on the tampered input == acceptance == break
    with pytest.raises(pytest.fail.Exception):
        classify_discrimination(valid_accepted=True, invalid_outcome=12345, label="t")


def test_broken_valid_leg_fails() -> None:
    with pytest.raises(pytest.fail.Exception):
        classify_discrimination(
            valid_accepted=False, invalid_outcome=_clean(CKR_DEVICE_ERROR), label="t"
        )


def test_non_ckr_assertion_reraises_not_treated_as_reject() -> None:
    # Pillar-2 D2: a harness AssertionError (no .rv) must re-raise, NOT count as detection
    with pytest.raises(AssertionError):
        classify_discrimination(
            valid_accepted=True, invalid_outcome=AssertionError("ctypes bug"), label="t"
        )
