"""CKR compliance tests for general-purpose functions.

Covers C_Initialize, C_Finalize, C_GetInterfaceList.
All tests run in subprocess - these functions affect global library state.

Source: PKCS#11 v3.2-5.4.4.
"""

from __future__ import annotations

from typing import Any

import pytest

from pkcs11_check.classification import xfail_as
from pkcs11_check.raw.types_std import (
    CKR,
    CKR_CRYPTOKI_ALREADY_INITIALIZED,
    CKR_CRYPTOKI_NOT_INITIALIZED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_OK,
)
from pkcs11_check.testcases._probes.runner import ProbeResult, run_probe
from pkcs11_check.testcases.ckr._subprocess import assert_ckr_subprocess_ok, printed_rv
from pkcs11_check.testcases.conftest import classify_lifecycle_refusal, classify_negative_rv

pytestmark = [pytest.mark.access, pytest.mark.subprocess]


def _printed(result: ProbeResult, function: str) -> int:
    rv = printed_rv(result.stdout)
    assert rv is not None, f"{function}: unexpected output: {result.stdout}"
    return rv


def _judge(result: ProbeResult, function: str, expected: CKR, what: str) -> None:
    """Judge the code of ``what``, for which the standard has the code ``expected``.

    Versions 2.40, 3.1 and 3.2 say the same: the code "means that the library has already been
    initialized", or not yet, and it is in the list of ``function``. No version says that the
    call must fail, and CKR_OK breaks no promise here. So it is a deviation, as in
    test_reinitialize.py, and an undefined code is a failure.
    """
    rv = _printed(result, function)
    if rv == CKR_OK:
        xfail_as(
            "honest_deviation",
            kind="lifecycle",
            label=what,
            operation=function,
            expected=expected,
            actual=rv,
            summary=f"{what} in a row returned CKR_OK; expected {expected!s}",
        )
    classify_negative_rv(rv, (expected,), label=what, kind="lifecycle", operation=function)


class TestInitializeErrors:
    """Error conditions for C_Initialize (Sec.5.4.1)."""

    def test_double_initialize(self, p11_config: Any) -> None:
        """C_Initialize called twice -> CKR_CRYPTOKI_ALREADY_INITIALIZED."""
        result = run_probe(
            "ckr_general",
            {"module_path": str(p11_config.module), "probe": "double_initialize"},
            timeout=15,
            coverage="raw",
        )
        assert_ckr_subprocess_ok(
            result.returncode,
            result.stdout,
            result.stderr,
            context="C_Initialize double initialize",
        )
        _judge(result, "C_Initialize", CKR_CRYPTOKI_ALREADY_INITIALIZED, "a second C_Initialize")

    def test_finalize_not_initialized(self, p11_config: Any) -> None:
        """C_Finalize without C_Initialize -> CKR_CRYPTOKI_NOT_INITIALIZED."""
        result = run_probe(
            "ckr_general",
            {"module_path": str(p11_config.module), "probe": "finalize_not_initialized"},
            timeout=15,
            coverage="raw",
        )
        assert_ckr_subprocess_ok(
            result.returncode,
            result.stdout,
            result.stderr,
            context="C_Finalize after C_Finalize",
        )
        _judge(result, "C_Finalize", CKR_CRYPTOKI_NOT_INITIALIZED, "a second C_Finalize")

    def test_get_interface_list(self, p11_config: Any) -> None:
        """C_GetInterfaceList - should work or return FUNCTION_NOT_SUPPORTED."""
        result = run_probe(
            "ckr_general",
            {"module_path": str(p11_config.module), "probe": "get_interface_list"},
            timeout=15,
            coverage="raw",
        )
        assert_ckr_subprocess_ok(
            result.returncode,
            result.stdout,
            result.stderr,
            context="C_GetInterfaceList",
        )
        if "CKR:NO_METHOD" in result.stdout.splitlines():
            return  # a v2.40 module does not have it
        rv = _printed(result, "C_GetInterfaceList")
        if rv != CKR_FUNCTION_NOT_SUPPORTED:
            classify_lifecycle_refusal(rv, operation="C_GetInterfaceList")
