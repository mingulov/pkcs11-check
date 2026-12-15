"""CKR ``_check_protocol`` engine characterization pins (CF 121x2).

Lifetime: PERMANENT regression coverage (N-M4-3: pins are not scaffolding;
they stay alongside the shared CKR ``_check_protocol`` engine helper).
Consumer: the CKR ``_check_protocol`` engine shared helper (the ``_check_protocol`` verdict engine
shared by ``test_ckr_v30_raw.py`` / ``test_ckr_v32_raw.py``) and the suite.

Characterization record (frozen): ``test_ckr_v30_raw.py:[279:400]`` +
``test_ckr_v32_raw.py:[298:419]``; both IN-PLACE. Every case runs against
BOTH copies with identical stimuli and asserts identical outcomes, which
is exactly the unification premise the extraction will rely on. (The two
copies differ only in a docstring line and a loop-hoisting inside the
265-278 middle slice that sits between the expectation-table and protocol-engine spans.)
"""

from __future__ import annotations

import contextlib
import sys
from collections.abc import Iterator
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.raw.types_std import (
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_MECHANISM_INVALID,
    CKR_OK,
)
from pkcs11_check.testcases.ckr import test_ckr_v30_raw as v30
from pkcs11_check.testcases.ckr import test_ckr_v32_raw as v32

_MODULES: dict[str, Any] = {"v30": v30, "v32": v32}

_MECH = int(CKR_MECHANISM_INVALID)
_OK = int(CKR_OK)
_FNS = int(CKR_FUNCTION_NOT_SUPPORTED)
_DEVICE = int(CKR_DEVICE_ERROR)
_UNDEFINED_RV = 0x0000FFFF

# Per-module (func, valid skip token) for the skip-table-dependent case.
_VALID_SKIP: dict[str, tuple[str, str]] = {
    "v30": ("C_MessageEncryptInit", "v2.40_only"),
    "v32": ("C_VerifySignatureInit", "no_v32"),
}


def _result(phase: str, rv: int) -> str:
    return f"RESULT:{phase}:CKR:0x{rv:08x}\n"


def _call(
    module: str,
    out: str,
    func: str = "F",
    phases: tuple[str, ...] = ("F",),
    rvs: tuple[int, ...] = (_MECH,),
    rc: int = 0,
    err: str = "",
) -> None:
    _MODULES[module]._check_protocol(rc, out, err, func, phases, rvs)


def _expect_pass(module: str, *args: Any, **kwargs: Any) -> None:
    try:
        _call(module, *args, **kwargs)
    except (
        pytest.fail.Exception,
        pytest.xfail.Exception,
        pytest.skip.Exception,
    ) as exc:
        pytest.fail(f"regression: {module}._check_protocol raised {type(exc).__name__}: {exc}")


_PASS_CASES: tuple[tuple[str, str], ...] = (
    ("single", _result("F", _MECH) + "OK:F\n"),
    ("multi", _result("F.a", _MECH) + _result("F.b", _MECH) + "OK:F\n"),
)


@pytest.mark.parametrize("module", ["v30", "v32"])
@pytest.mark.parametrize("name,out", _PASS_CASES, ids=[c[0] for c in _PASS_CASES])
def test_engine_pass(module: str, name: str, out: str) -> None:
    """Complete expected records with a terminal marker pass on both copies."""
    phases = ("F",) if name == "single" else ("F.a", "F.b")
    _expect_pass(module, out, phases=phases)
    assert C.get_records() == []


@pytest.mark.parametrize("module", ["v30", "v32"])
def test_engine_harness_marker_returns(module: str) -> None:
    """An explicit HARNESS_ERROR marker is a handled return, not a raise."""
    _expect_pass(module, "", err="HARNESS_ERROR:synthetic\n")


_FAIL_CASES: tuple[tuple[str, str, str, tuple[str, ...]], ...] = (
    ("malformed_result", "RESULT:not-a-record\n", "malformed_result", ("F",)),
    (
        "result_after_terminal",
        _result("F", _MECH) + "OK:F\n" + _result("F", _MECH),
        "result_after_terminal",
        ("F",),
    ),
    ("duplicate_terminal", "OK:F\nOK:F\n", "duplicate_terminal_marker", ("F",)),
    ("unexpected_terminal", "OK:Other\n", "unexpected_terminal_phase", ("F",)),
    (
        "cardinality_many",
        _result("F", _MECH) + _result("G", _MECH) + "OK:F\n",
        "wrong_result_cardinality",
        ("F",),
    ),
    ("cardinality_few", _result("F.a", _MECH), "wrong_result_cardinality", ("F.a", "F.b")),
    ("missing_result", "", "missing_result", ("F",)),
    ("missing_terminal", _result("F", _MECH), "missing_terminal_marker", ("F",)),
    ("legacy_marker", "CKR:0x00000010\n", "legacy_result_marker", ("F",)),
    ("measurement_marker", "MEASUREMENT:x\n", "unexpected_result_marker", ("F",)),
    (
        # NOTE: rebuilt per module in the test (needs a listed skip token).
        "mixed_skip_result",
        "",
        "mixed_terminal_markers",
        ("F",),
    ),
    (
        "mixed_setup_result",
        "SETUP_XFAIL:C_Login rejected with CKR_DEVICE_ERROR\n" + _result("F", _MECH),
        "mixed_terminal_markers",
        ("F",),
    ),
    ("duplicate_marker", "SKIP:a\nSKIP:b\n", "duplicate_marker", ("F",)),
    ("invalid_skip_token", "SKIP:bogus\n", "invalid_skip_token", ("F",)),
    ("invalid_setup_marker", "SETUP_XFAIL:garbage\n", "invalid_setup_marker", ("F",)),
    (
        "impossible_setup",
        "SETUP_XFAIL:C_Login rejected with CKR_OK\n",
        "impossible_setup_result",
        ("F",),
    ),
    (
        "duplicate_result",
        _result("F", _MECH) + _result("F", _MECH),
        "duplicate_result",
        ("F", "F"),
    ),
    (
        "marker_after_terminal",
        "OK:F\nSETUP_XFAIL:C_Login rejected with CKR_DEVICE_ERROR\n",
        "marker_after_terminal",
        ("F",),
    ),
    (
        "setup_after_terminal",
        "OK:F\nSKIP:v2.40_only\n",
        "marker_after_terminal",
        ("F",),
    ),
    ("accepted_invalid", _result("F", _OK) + "OK:F\n", "accepted invalid operation", ("F",)),
    (
        "undefined_rv",
        _result("F", _UNDEFINED_RV) + "OK:F\n",
        "undefined CK_RV",
        ("F",),
    ),
    (
        "setup_undefined_rv",
        "SETUP_XFAIL:C_Login rejected with 0x0000ffff\n",
        "undefined CK_RV",
        ("F",),
    ),
)

_FAIL_IDS = [c[0] for c in _FAIL_CASES]


@pytest.mark.parametrize("module", ["v30", "v32"])
@pytest.mark.parametrize("name,out,match,phases", _FAIL_CASES, ids=_FAIL_IDS)
def test_engine_fail(module: str, name: str, out: str, match: str, phases: tuple[str, ...]) -> None:
    """Each malformed / contradictory record fails loudly with its own tag."""
    func = "F"
    if name == "mixed_skip_result":
        func, token = _VALID_SKIP[module]
        out = f"SKIP:{token}\n" + _result("F", _MECH) + f"OK:{func}\n"
    with pytest.raises(pytest.fail.Exception, match=match):
        _call(module, out, func=func, phases=phases)


@pytest.mark.parametrize("module", ["v30", "v32"])
def test_engine_crash_after_prefix_fails(module: str) -> None:
    """A valid prefix followed by a signal death is a crash fail, kept loud."""
    if sys.platform == "win32":
        # No signal deaths on Windows: feed the native AV code and expect
        # the native exception text (same crash-fail verdict path).
        rc, match = 0xC0000005, "crashed with Windows exception EXCEPTION_ACCESS_VIOLATION"
    else:
        rc, match = -11, "crashed with signal 11"
    with pytest.raises(pytest.fail.Exception, match=match):
        _call(module, _result("F.a", _MECH), phases=("F.a", "F.b"), rc=rc)


_XFAIL_CASES: tuple[tuple[str, str], ...] = (
    ("nonspec_reject", _result("F", _DEVICE) + "OK:F\n"),
    ("setup_not_operational", "SETUP_XFAIL:C_OpenSession rejected with CKR_DEVICE_ERROR\n"),
)

_XFAIL_IDS = [c[0] for c in _XFAIL_CASES]


@pytest.mark.parametrize("module", ["v30", "v32"])
@pytest.mark.parametrize("name,out", _XFAIL_CASES, ids=_XFAIL_IDS)
def test_engine_xfail(module: str, name: str, out: str) -> None:
    """Clean deviations xfail with the classified reason recorded."""
    with pytest.raises(pytest.xfail.Exception):
        _call(module, out)
    expected = "nonspec_reject" if name == "nonspec_reject" else "not_operational"
    assert C.get_records()[-1].reason == expected


@pytest.mark.parametrize("module", ["v30", "v32"])
def test_engine_valid_skip_skips(module: str) -> None:
    """A listed skip token skips under the caller's function identity."""
    func, token = _VALID_SKIP[module]
    with pytest.raises(pytest.skip.Exception, match=token):
        _call(module, f"SKIP:{token}\n", func=func)


@pytest.mark.parametrize("module", ["v30", "v32"])
def test_engine_unimplemented_skips(module: str) -> None:
    """FUNCTION_NOT_SUPPORTED observations skip with the function named."""
    with pytest.raises(pytest.skip.Exception, match="not implemented"):
        _call(module, _result("F", _FNS) + "OK:F\n")


# S108: the no_sha256 token is allowed only under the wrong-mechanism
# function identities whose children emit it (tier-2 Codex R11 / Claude R3).
_NO_SHA256_FN: dict[str, str] = {
    "v30": "C_MessageEncryptInit",
    "v32": "C_WrapKeyAuthenticated",
}


@pytest.mark.parametrize("module", ["v30", "v32"])
def test_engine_no_sha256_skip_skips(module: str) -> None:
    """A clean SKIP:no_sha256 under its owning function skips."""
    with pytest.raises(pytest.skip.Exception, match="no_sha256"):
        _call(module, "SKIP:no_sha256\n", func=_NO_SHA256_FN[module])


@contextlib.contextmanager
def _skip_is_failure() -> Iterator[None]:
    """A capability skip escaping a negative pin is a regression, not a
    silently-green skipped test (tier-2 Codex R12)."""
    try:
        yield
    except pytest.skip.Exception:
        pytest.fail("regression: SKIP:no_sha256 preempted provider evidence")


@pytest.mark.parametrize("module", ["v30", "v32"])
def test_engine_no_sha256_skip_with_abrupt_exit_fails(module: str) -> None:
    """exit(0) with the abrupt-exit sentinel is a crash, never this skip."""
    with _skip_is_failure(), pytest.raises(pytest.fail.Exception):
        _call(
            module,
            "SKIP:no_sha256\n",
            func=_NO_SHA256_FN[module],
            err="_P11CHECK_SUBPROCESS_ABRUPT_EXIT:0\n",
        )
    assert any(record.reason == "crash" for record in C.get_records())
