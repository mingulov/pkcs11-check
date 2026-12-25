"""CKR ``_check`` expectation tables characterization pins (CF 150x2).

Lifetime: PERMANENT regression coverage (N-M4-3: pins are not scaffolding;
they stay alongside the shared CKR ``_check`` expectation tables helper).
Consumer: the CKR ``_check`` expectation tables shared helper (the ``_check`` func-to-expectation
tables in ``test_ckr_v30_raw.py`` / ``test_ckr_v32_raw.py``) and the suite.

Characterization record (frozen): ``test_ckr_v30_raw.py:[115:265]`` +
``test_ckr_v32_raw.py:[133:283]``; both IN-PLACE. The span covers the tail
of ``_check`` (expected-phases / expected-RVs tables + delegation) and the
head of ``_check_protocol`` (record parsing). These pins drive ``_check``
end to end with synthetic probe records and pin each table row: the pass
RV(s), the default branch, the wrong-RV verdict, the CKR_OK direction, and
the deliberate FUNCTION_NOT_SUPPORTED exclusion (skip, never silent pass).
The protocol engine itself is pinned separately by the ``_check_protocol`` pins.
"""

from __future__ import annotations

from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.raw.types_std import (
    CKR_ARGUMENTS_BAD,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_KEY_HANDLE_INVALID,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
    CKR_OK,
    CKR_OPERATION_ACTIVE,
    CKR_OPERATION_NOT_INITIALIZED,
    CKR_UNWRAPPING_KEY_HANDLE_INVALID,
    CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT,
    CKR_WRAPPING_KEY_HANDLE_INVALID,
    CKR_WRAPPING_KEY_TYPE_INCONSISTENT,
)
from pkcs11_check.testcases.ckr import test_ckr_v30_raw as v30
from pkcs11_check.testcases.ckr import test_ckr_v32_raw as v32

_MODULES: dict[str, Any] = {"v30": v30, "v32": v32}

# (module, func, phases, expected RV names). RV names resolve against
# pkcs11_check.raw.types_std so the pins stay readable.
_NOT_FOR_THIS = ("CKR_MECHANISM_INVALID",)
_NO_KEY_FITS = ("CKR_MECHANISM_INVALID", "CKR_KEY_TYPE_INCONSISTENT")
_TABLE: tuple[tuple[str, str, tuple[str, ...], tuple[str, ...]], ...] = (
    ("v30", "C_MessageEncryptInit", ("C_MessageEncryptInit",), _NO_KEY_FITS),
    ("v30", "C_EncryptMessage", ("C_EncryptMessage",), ("CKR_OPERATION_NOT_INITIALIZED",)),
    ("v30", "C_MessageDecryptInit", ("C_MessageDecryptInit",), _NO_KEY_FITS),
    ("v30", "C_MessageSignInit", ("C_MessageSignInit",), _NOT_FOR_THIS),
    ("v30", "C_MessageVerifyInit", ("C_MessageVerifyInit",), _NOT_FOR_THIS),
    ("v30", "C_SessionCancel", ("C_SessionCancel",), ("CKR_OK",)),
    ("v32", "C_VerifySignatureInit", ("C_VerifySignatureInit",), _NOT_FOR_THIS),
    ("v32", "C_VerifySignature", ("C_VerifySignature",), ("CKR_OPERATION_NOT_INITIALIZED",)),
    ("v32", "C_EncapsulateKey", ("C_EncapsulateKey",), _NO_KEY_FITS),
    (
        "v32",
        "C_EncapsulateKey_NULLs",
        ("C_EncapsulateKey.pMechanism", "C_EncapsulateKey.pulCiphertextLen"),
        ("CKR_ARGUMENTS_BAD",),
    ),
    (
        "v32",
        "C_DecapsulateKey",
        ("C_DecapsulateKey",),
        ("CKR_MECHANISM_INVALID", "CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT"),
    ),
    (
        "v32",
        "C_DecapsulateKey_NULLs",
        (
            "C_DecapsulateKey.pMechanism",
            "C_DecapsulateKey.phKey",
            "C_DecapsulateKey.pCiphertext",
        ),
        ("CKR_ARGUMENTS_BAD",),
    ),
    ("v32", "C_AsyncGetID", ("C_AsyncGetID",), ("CKR_OPERATION_NOT_INITIALIZED",)),
    (
        "v32",
        "C_AsyncGetID_empty_selector",
        ("C_AsyncGetID.empty_selector",),
        ("CKR_ARGUMENTS_BAD", "CKR_OPERATION_NOT_INITIALIZED"),
    ),
    (
        "v32",
        "C_WrapKeyAuthenticated",
        ("C_WrapKeyAuthenticated",),
        ("CKR_MECHANISM_INVALID", "CKR_WRAPPING_KEY_TYPE_INCONSISTENT"),
    ),
)

_RV_BY_NAME: dict[str, int] = {
    "CKR_ARGUMENTS_BAD": int(CKR_ARGUMENTS_BAD),
    "CKR_FUNCTION_NOT_SUPPORTED": int(CKR_FUNCTION_NOT_SUPPORTED),
    "CKR_KEY_HANDLE_INVALID": int(CKR_KEY_HANDLE_INVALID),
    "CKR_KEY_TYPE_INCONSISTENT": int(CKR_KEY_TYPE_INCONSISTENT),
    "CKR_MECHANISM_INVALID": int(CKR_MECHANISM_INVALID),
    "CKR_OK": int(CKR_OK),
    "CKR_OPERATION_ACTIVE": int(CKR_OPERATION_ACTIVE),
    "CKR_OPERATION_NOT_INITIALIZED": int(CKR_OPERATION_NOT_INITIALIZED),
    "CKR_UNWRAPPING_KEY_HANDLE_INVALID": int(CKR_UNWRAPPING_KEY_HANDLE_INVALID),
    "CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT": int(CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT),
    "CKR_WRAPPING_KEY_HANDLE_INVALID": int(CKR_WRAPPING_KEY_HANDLE_INVALID),
    "CKR_WRAPPING_KEY_TYPE_INCONSISTENT": int(CKR_WRAPPING_KEY_TYPE_INCONSISTENT),
}

# Defined RVs, one of which is outside each row's expected set (drives nonspec_reject).
_WRONG_RVS = ("CKR_OPERATION_ACTIVE", "CKR_OPERATION_NOT_INITIALIZED")


def _record(phases: tuple[str, ...], rv: int, func: str) -> str:
    lines = [f"RESULT:{phase}:CKR:0x{rv:08x}" for phase in phases]
    lines.append(f"OK:{func}")
    return "\n".join(lines) + "\n"


def _expect_pass(module: str, out: str, func: str) -> None:
    """Call ``_check``; any non-None outcome (fail/xfail/skip) is a pin failure."""
    try:
        _MODULES[module]._check(0, out, "", func)
    except (
        pytest.fail.Exception,
        pytest.xfail.Exception,
        pytest.skip.Exception,
    ) as exc:
        pytest.fail(f"regression: {module}._check({func}) raised {type(exc).__name__}: {exc}")


def _pass_cases() -> list[tuple[str, str, tuple[str, ...], str]]:
    cases: list[tuple[str, str, tuple[str, ...], str]] = []
    for module, func, phases, expected in _TABLE:
        for rv_name in expected:
            cases.append((module, func, phases, rv_name))
    cases.append(("v30", "C_UnknownFunc", ("C_UnknownFunc",), "CKR_ARGUMENTS_BAD"))
    cases.append(("v32", "C_UnknownFunc", ("C_UnknownFunc",), "CKR_ARGUMENTS_BAD"))
    return cases


_PASS_IDS = [f"{m}:{f}:{r}" for m, f, _p, r in _pass_cases()]


@pytest.mark.parametrize("case", _pass_cases(), ids=_PASS_IDS)
def test_expected_pass(case: tuple[str, str, tuple[str, ...], str]) -> None:
    """Each table row passes on its expected RV(s); unknown funcs take the default."""
    module, func, phases, rv_name = case
    _expect_pass(module, _record(phases, _RV_BY_NAME[rv_name], func), func)
    assert C.get_records() == []


_ANY_KEY, _UNWRAPS = "CKR_KEY_HANDLE_INVALID", "CKR_UNWRAPPING_KEY_HANDLE_INVALID"
_HANDLE_CASES = [
    (module, func, phases, code)
    for module, func, phases, _expected in _TABLE
    for code in {
        "C_DecapsulateKey": (_ANY_KEY, _UNWRAPS),
        "C_DecapsulateKey_NULLs": (_ANY_KEY, _UNWRAPS),
        "C_WrapKeyAuthenticated": (_ANY_KEY, "CKR_WRAPPING_KEY_HANDLE_INVALID"),
    }.get(func, (_ANY_KEY,) if "Init" in func or "Encapsulate" in func else ())
]


@pytest.mark.parametrize(
    "case", _HANDLE_CASES, ids=[f"{m}:{f}:{r}" for m, f, _p, r in _HANDLE_CASES]
)
def test_the_code_for_a_bad_handle_fits_only_without_a_key(
    case: tuple[str, str, tuple[str, ...], str],
) -> None:
    module, func, phases, rv_name = case
    record = _record(phases, _RV_BY_NAME[rv_name], func)
    _expect_pass(module, f"NO_KEY:C_GenerateKey:0x00000070\n{record}", func)
    with pytest.raises(pytest.xfail.Exception, match="non-spec rejection"):
        _MODULES[module]._check(0, record, "", func)


def _wrong_cases() -> list[tuple[str, str, tuple[str, ...], str]]:
    cases: list[tuple[str, str, tuple[str, ...], str]] = []
    for module, func, phases, expected in _TABLE:
        for rv_name in _WRONG_RVS:
            if rv_name not in expected:
                cases.append((module, func, phases, rv_name))
    return cases


_WRONG_IDS = [f"{m}:{f}:{r}" for m, f, _p, r in _wrong_cases()]


@pytest.mark.parametrize("case", _wrong_cases(), ids=_WRONG_IDS)
def test_unexpected_rv_xfails(case: tuple[str, str, tuple[str, ...], str]) -> None:
    """A defined-but-unexpected RV is a nonspec_reject xfail, never a pass."""
    module, func, phases, rv_name = case
    with pytest.raises(pytest.xfail.Exception, match="non-spec rejection"):
        _MODULES[module]._check(0, _record(phases, _RV_BY_NAME[rv_name], func), "", func)
    assert C.get_records()[-1].reason == "nonspec_reject"


def _ok_cases() -> list[tuple[str, str, tuple[str, ...]]]:
    return [
        (module, func, phases)
        for module, func, phases, expected in _TABLE
        if "CKR_OK" not in expected
    ]


_OK_IDS = [f"{m}:{f}" for m, f, _p in _ok_cases()]


@pytest.mark.parametrize("case", _ok_cases(), ids=_OK_IDS)
def test_ok_accepted_invalid_fails(case: tuple[str, str, tuple[str, ...]]) -> None:
    """CKR_OK on an invalid op is accepted_invalid fail wherever the table lacks OK."""
    module, func, phases = case
    with pytest.raises(pytest.fail.Exception, match="accepted invalid operation"):
        _MODULES[module]._check(0, _record(phases, _RV_BY_NAME["CKR_OK"], func), "", func)
    assert C.get_records()[-1].reason == "accepted_invalid"


_UNSUPPORTED_CASES: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    ("v30", "C_MessageEncryptInit", ("C_MessageEncryptInit",)),
    ("v30", "C_SessionCancel", ("C_SessionCancel",)),
    ("v32", "C_VerifySignatureInit", ("C_VerifySignatureInit",)),
    (
        "v32",
        "C_EncapsulateKey_NULLs",
        ("C_EncapsulateKey.pMechanism", "C_EncapsulateKey.pulCiphertextLen"),
    ),
)

_UNSUPPORTED_IDS = [f"{m}:{f}" for m, f, _p in _UNSUPPORTED_CASES]


@pytest.mark.parametrize("case", _UNSUPPORTED_CASES, ids=_UNSUPPORTED_IDS)
def test_unimplemented_skips(case: tuple[str, str, tuple[str, ...]]) -> None:
    """FUNCTION_NOT_SUPPORTED is a named skip: the tables must never absorb it."""
    module, func, phases = case
    with pytest.raises(pytest.skip.Exception, match="not implemented"):
        _MODULES[module]._check(
            0,
            _record(phases, _RV_BY_NAME["CKR_FUNCTION_NOT_SUPPORTED"], func),
            "",
            func,
        )
