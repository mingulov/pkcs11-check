"""A return code that nobody defines is never an expected failure, whichever helper says so.

The standard lists its codes, and vendors have their own range. Any other value breaks the
contract of the function, so a record with an xfail reason about it becomes a failure.
"""

from __future__ import annotations

from typing import Any

import pytest
from _pytest.outcomes import Failed, XFailed

from pkcs11_check import classification as C
from pkcs11_check.raw.rv import CkrAssertionError, expect_rv, is_undefined_ckr
from pkcs11_check.raw.types_std import CKR_DEVICE_ERROR, CKR_GENERAL_ERROR, CKR_OK
from pkcs11_check.testcases import test_dual_function, test_sign_recover
from pkcs11_check.testcases.security import test_ffi_length_boundary as boundary

UNDEFINED = 0x1234
VENDOR = 0x80000010
XFAIL_REASONS = ("not_operational", "nonspec_reject", "honest_deviation", "undeclared_capability")


@pytest.fixture(autouse=True)
def _clean() -> Any:
    C.clear()
    yield
    C.clear()


def test_the_code_space() -> None:
    assert is_undefined_ckr(UNDEFINED)
    assert not any(is_undefined_ckr(rv) for rv in (0, 0x30, 0x200, VENDOR, 0xFFFFFFFF))


@pytest.mark.parametrize("reason", XFAIL_REASONS)
def test_an_undefined_code_is_a_failure(reason: str) -> None:
    rec = C.record_as(
        reason, kind="crypto", label="AES", operation="C_Encrypt", actual=UNDEFINED, summary="says"
    )

    assert (rec.outcome, rec.reason, rec.kind) == ("fail", "self_contradiction", "metadata")
    assert rec.actual_ckr == "0x00001234"
    assert "says" in rec.summary and "undefined CK_RV 0x00001234" in rec.summary


def test_classify_and_xfail_as_raise_the_failure() -> None:
    with pytest.raises(Failed, match="undefined CK_RV"):
        C.classify("nonspec_reject", label="AES", actual=UNDEFINED)
    with pytest.raises(Failed, match="undefined CK_RV"):
        C.xfail_as("not_operational", label="AES", actual=UNDEFINED)


@pytest.mark.parametrize("rv", [int(CKR_DEVICE_ERROR), int(CKR_GENERAL_ERROR), VENDOR, 0x70])
def test_a_defined_code_keeps_its_verdict(rv: int) -> None:
    with pytest.raises(XFailed):
        C.classify("not_operational", label="AES", actual=rv)


@pytest.mark.parametrize("actual", ["refused", "0x1234 bytes", True, None])
def test_a_value_that_is_no_code_keeps_its_verdict(actual: object) -> None:
    assert C.record_as("honest_deviation", label="AES", actual=actual).outcome == "xfail"


def test_a_failure_keeps_its_own_reason() -> None:
    rec = C.record_as("accepted_invalid", kind="policy", label="AES", actual=UNDEFINED)

    assert (rec.reason, rec.kind) == ("accepted_invalid", "policy")


def _refused(rv: int) -> CkrAssertionError:
    with pytest.raises(CkrAssertionError) as caught:
        expect_rv(rv, CKR_OK, operation="C_DecryptInit")
    return caught.value


def test_a_record_without_a_code_takes_it_from_the_refusal_it_is_about() -> None:
    """Many helpers only put the text of the refusal into the summary."""
    C.set_mechanism("AES_GCM", operation="C_Decrypt")
    try:
        raise _refused(UNDEFINED)
    except CkrAssertionError as exc:
        rec = C.record_as("not_operational", label="AES", summary=f"not operational: {exc}")

    assert (rec.outcome, rec.actual_ckr) == ("fail", "0x00001234")
    assert "C_DecryptInit returned the undefined CK_RV" in rec.summary


def test_a_defined_refusal_adds_nothing_to_a_record_without_a_code() -> None:
    try:
        raise _refused(int(CKR_DEVICE_ERROR))
    except CkrAssertionError:
        rec = C.record_as("not_operational", label="AES")

    assert (rec.outcome, rec.actual_ckr) == ("xfail", None)


@pytest.mark.parametrize("module", [test_dual_function, test_sign_recover])
def test_a_code_that_a_probe_reports_is_judged_the_same(module: Any) -> None:
    records = module._ckr_records("CKR:C_SignInit:0x1234\nCKR:C_SignInit:0x70\n", "probe")[0]

    assert [(r.outcome, r.reason) for r in records] == [
        ("fail", "self_contradiction"),
        ("xfail", "not_operational"),
    ]


@pytest.mark.parametrize("codes", ["INIT_RV:4660", "INIT_RV:0\nQUERY_RV:4660"])
def test_a_refused_step_of_an_update_probe(codes: str) -> None:
    with pytest.raises(Failed, match="undefined CK_RV"):
        boundary.TestUpdateOutputGuard._classify_update_guard(codes, "C_EncryptUpdate", "Encrypt")


@pytest.mark.parametrize(
    "codes",
    [
        "INIT_RV:4660",
        "INIT_RV:0\nUPDATE_RV:4660",
        "INIT_RV:0\nUPDATE_RV:0\nQUERY_RV:4660",
        "INIT_RV:0\nUPDATE_RV:0\nQUERY_RV:0\nCONTINUATION_RV:4660",
    ],
)
def test_a_refused_step_of_a_continuation_probe(codes: str) -> None:
    with pytest.raises(Failed, match="undefined CK_RV"):
        boundary.TestContinueAfterNullOutputQuery._classify_continuation(
            codes, "C_EncryptFinal", has_update_step=True
        )
