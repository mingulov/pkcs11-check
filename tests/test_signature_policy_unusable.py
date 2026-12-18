"""Meta-tests for the MODULE_VERIFY_UNUSABLE_RVS branch in signature_rejected_or_xfail.

Each CKR in MODULE_VERIFY_UNUSABLE_RVS must produce an xfail with reason
``not_operational`` when passed through ``signature_rejected_or_xfail``.
``CKR_SIGNATURE_INVALID`` (a SIGNATURE_REJECT_RVS member) must still return False
(no xfail) -- confirming the two sets do not overlap.

Detection pattern mirrors ``tests/test_verify_roundtrip.py``: xfail_as / fail_as
route through classification.classify which raises pytest.xfail (-> XFailed) or
pytest.fail (-> Failed); we catch the outcome exception and inspect
``get_records()[-1].reason``.
"""

from __future__ import annotations

from collections.abc import Iterator

import pytest
from _pytest.outcomes import XFailed

from pkcs11_check.classification import clear, get_records
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name
from pkcs11_check.raw.types_std import CKR_SIGNATURE_INVALID, CKR_SIGNATURE_LEN_RANGE
from pkcs11_check.testcases._signature_policy import (
    MODULE_VERIFY_UNUSABLE_RVS,
    signature_rejected_or_xfail,
)


def _ckr(rv: int) -> CkrAssertionError:
    """Construct a CkrAssertionError with a specific rv (message, rv)."""
    return CkrAssertionError(f"unexpected {rv}", int(rv))


@pytest.mark.parametrize("rv", MODULE_VERIFY_UNUSABLE_RVS)
def test_unusable_rvs_xfail_not_operational(rv: object) -> None:
    """Every MODULE_VERIFY_UNUSABLE_RVS member -> xfail with reason not_operational."""
    clear()
    exc = _ckr(int(rv))  # type: ignore[arg-type]
    with pytest.raises(XFailed):
        signature_rejected_or_xfail(exc, "test-label")
    rec = get_records()[-1]
    assert rec.reason == "not_operational"
    assert rec.kind == "lifecycle"
    assert rec.outcome == "xfail"


def test_signature_invalid_returns_false() -> None:
    """CKR_SIGNATURE_INVALID is a clean reject -> returns False, no xfail."""
    clear()
    exc = CkrAssertionError("fixture terminal disposition", int(CKR_SIGNATURE_INVALID), "C_Verify")
    result = signature_rejected_or_xfail(exc, "test-label")
    assert result is False
    assert get_records() == []


@pytest.fixture
def signature_receipts() -> Iterator[None]:
    clear()
    try:
        yield
    finally:
        clear()


@pytest.mark.usefixtures("signature_receipts")
@pytest.mark.parametrize("rv", [CKR_SIGNATURE_INVALID, CKR_SIGNATURE_LEN_RANGE])
@pytest.mark.parametrize("stage", ["C_VerifyInit", "C_VerifyUpdate"])
def test_signature_return_before_delivery_does_not_pass(stage: str, rv: int) -> None:
    receipt = CkrAssertionError("fixture pre-signature disposition", int(rv), stage)
    with pytest.raises(pytest.fail.Exception, match="signature comparison not run"):
        signature_rejected_or_xfail(receipt, "receipt")
    (record,) = get_records()
    assert (record.reason, record.kind, record.outcome) == (
        "self_contradiction",
        "lifecycle",
        "fail",
    )
    assert (record.operation, record.expected_ckr, record.actual_ckr) == (
        stage,
        ["CKR_OK"],
        ckr_name(rv),
    )


@pytest.mark.usefixtures("signature_receipts")
@pytest.mark.parametrize("stage", [None, "C_CreateObject"])
def test_unowned_signature_receipt_remains_hard(stage: str | None) -> None:
    receipt = CkrAssertionError("fixture unowned disposition", int(CKR_SIGNATURE_INVALID), stage)
    with pytest.raises(CkrAssertionError) as outcome:
        signature_rejected_or_xfail(receipt, "receipt")
    assert outcome.value is receipt
    assert not get_records()


@pytest.mark.usefixtures("signature_receipts")
@pytest.mark.parametrize("stage", ["C_Verify", "C_VerifyFinal"])
def test_terminal_signature_receipt_keeps_the_clean_result(stage: str) -> None:
    receipt = CkrAssertionError("fixture terminal disposition", int(CKR_SIGNATURE_LEN_RANGE), stage)
    assert signature_rejected_or_xfail(receipt, "receipt") is False
    assert not get_records()
