"""x942 readback/agreement tails characterization pins (W 46x6).

Lifetime: PERMANENT regression coverage (N-M4-3: pins are not scaffolding;
they stay alongside the shared x942 readback/agreement tails helper).
Consumer: the x942 readback/agreement tails shared helper (the readback + ``_assert_x942_bytes``
+ ``assert_correct`` + cleanup tail in the six two-party derive tests in
``src/pkcs11_check/testcases/test_x942_dh.py``) and the suite.

Characterization record (frozen): occurrences at 2466, 2661, 2772, 2967, 3165, 3278;
fp ``613db1860aad9108``; all IN-PLACE. The verdict calls stay REAL inside
the driver (``tests/_m4_x942_pin_drive.py``); only party import, derive,
and attribute readback are canned.
"""

from __future__ import annotations

from typing import Any

import pytest

from pkcs11_check.testcases import test_x942_dh as mod
from tests._m4_x942_pin_drive import CASE_IDS, CASES, _Case, drive, expect_pass

_AGREE = b"A" * 32
_BOB_DIFFERS = b"B" * 32
_SHORT = b"C" * 16
_ZERO = b"\x00" * 32

# Per-occurrence label variance (STR-normalized away by the scanner, concrete
# per call site): (readback side infix, agreement suffix).
_LABELS: dict[str, tuple[str, str]] = {
    "test_hybrid_derive_matches_between_parties": ("", ""),
    "test_hybrid_derive_concatenate_other_info": ("concat ", " (concat KDF)"),
    "test_hybrid_derive_asn1_other_info": ("ASN.1 ", " (CKD_SHA1_KDF_ASN1)"),
    "test_mqv_derive_matches_between_parties": ("", ""),
    "test_mqv_derive_concatenate_other_info": ("concat ", " (CKD_SHA1_KDF_CONCATENATE)"),
    "test_mqv_derive_asn1_other_info": ("ASN.1 ", " (CKD_SHA1_KDF_ASN1)"),
}


@pytest.mark.parametrize("case", CASES, ids=CASE_IDS)
def test_m4_r03_agreement_pass(monkeypatch: pytest.MonkeyPatch, case: _Case) -> None:
    """Matching 32-byte secrets pass, read back under per-side labels, all cleaned up."""
    _cls, method, _gate, stem = case
    infix, suffix = _LABELS[method]
    recorded = expect_pass(monkeypatch, case, alice_value=_AGREE, bob_value=_AGREE)
    assert [kw["label"] for _h, _a, kw in recorded["readbacks"]] == [
        f"{stem}:{infix}Alice secret CKA_VALUE readback",
        f"{stem}:{infix}Bob secret CKA_VALUE readback",
    ]
    assert len(recorded["byte_checks"]) == 2
    for value, kwargs in recorded["byte_checks"]:
        assert value == _AGREE
        assert kwargs["expected_len"] == 32
        assert kwargs["require_nonzero"] is True
    assert len(recorded["agreements"]) == 1
    args, kwargs = recorded["agreements"][0]
    assert args == ()
    assert kwargs["actual"] == _AGREE
    assert kwargs["expected"] == _AGREE
    assert kwargs["label"] == f"{stem}:shared-secret agreement{suffix}"
    assert sorted(recorded["destroys"]) == [11, 12, 13, 14, 21, 22, 23, 24, 101, 102]


@pytest.mark.parametrize("case", CASES, ids=CASE_IDS)
def test_m4_r03_mismatch_fails(monkeypatch: pytest.MonkeyPatch, case: _Case) -> None:
    """Differing party secrets fail the agreement check (never pass silently)."""
    with pytest.raises(pytest.fail.Exception, match="agreement"):
        drive(monkeypatch, case, alice_value=_AGREE, bob_value=_BOB_DIFFERS)


@pytest.mark.parametrize("case", CASES, ids=CASE_IDS)
def test_m4_r03_missing_attr_returns(monkeypatch: pytest.MonkeyPatch, case: _Case) -> None:
    """An unreadable secret returns early: no agreement verdict, still cleaned up."""
    recorded: dict[str, Any] = {}
    try:
        recorded = drive(
            monkeypatch, case, alice_value=getattr(mod, "MISSING_ATTRIBUTE"), bob_value=_AGREE
        )
    except (
        pytest.fail.Exception,
        pytest.xfail.Exception,
        pytest.skip.Exception,
    ) as exc:
        pytest.fail(f"regression: {case[1]} raised {type(exc).__name__}: {exc}")
    assert recorded["agreements"] == []
    assert sorted(recorded["destroys"]) == [11, 12, 13, 14, 21, 22, 23, 24, 101, 102]


@pytest.mark.parametrize("case", CASES, ids=CASE_IDS)
def test_m4_r03_short_secret_fails(monkeypatch: pytest.MonkeyPatch, case: _Case) -> None:
    """A 16-byte secret fails the 32-byte length check."""
    with pytest.raises(pytest.fail.Exception, match="unexpected byte length"):
        drive(monkeypatch, case, alice_value=_SHORT, bob_value=_SHORT)


@pytest.mark.parametrize("case", CASES, ids=CASE_IDS)
def test_m4_r03_zero_secret_fails(monkeypatch: pytest.MonkeyPatch, case: _Case) -> None:
    """An all-zero 32-byte secret fails the nonzero check."""
    with pytest.raises(pytest.fail.Exception, match="all-zero secret"):
        drive(monkeypatch, case, alice_value=_ZERO, bob_value=_ZERO)
