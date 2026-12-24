"""CKR NULL parameter tests via ctypes.

Tests that C_* functions properly validate NULL pointers and return
CKR_ARGUMENTS_BAD (0x00000007) instead of segfaulting.

All tests run in subprocess - modules may crash on NULL parameters.
A segfault (returncode < 0) is a provider crash finding and fails the test.

Source: PKCS#11 v3.2 (CKR_ARGUMENTS_BAD).
"""

from __future__ import annotations

from typing import Any

import pytest

from pkcs11_check.raw.types_std import CKR_ARGUMENTS_BAD, CKR_OK
from pkcs11_check.testcases._probes.runner import run_probe
from pkcs11_check.testcases._subprocess_preamble import pin_from_config
from pkcs11_check.testcases._subprocess_result import assert_subprocess_completed
from pkcs11_check.testcases._well_formed import require_generator, skip_if_no_generator
from pkcs11_check.testcases.ckr._subprocess import printed_rv
from pkcs11_check.testcases.conftest import classify_negative_rv

pytestmark = [pytest.mark.access, pytest.mark.subprocess]


def _null_result(func_name: str, rc: int, out: str, err: str) -> int:
    """The code that ``func_name`` gave for a NULL argument. A crash of the module is a failure."""
    assert_subprocess_completed(rc, out, err, context=f"{func_name}(NULL)")
    if any(line.startswith("CKR:") and line.endswith(":not_exported") for line in out.splitlines()):
        pytest.skip(f"{func_name} is not an exported symbol, so the call was not made")
    ckr = printed_rv(out)
    assert ckr is not None, f"{func_name}: unexpected output: {out} | stderr: {err}"
    return ckr


def _judge_null_result(func_name: str, ckr: int) -> None:
    """CKR_ARGUMENTS_BAD is right, CKR_OK is noted, and every other code is judged as such."""
    if ckr == CKR_OK:
        from pkcs11_check.compliance import ComplianceLevel, note

        note(
            f"{func_name}(NULL): accepted without error",
            ComplianceLevel.NOT_RECOMMENDED,
            reference="PKCS#11 v3.2: CKR_ARGUMENTS_BAD",
        )
        return
    classify_negative_rv(ckr, (CKR_ARGUMENTS_BAD,), label=f"{func_name}(NULL)", operation=func_name)


def _check_null_result(func_name: str, rc: int, out: str, err: str) -> None:
    """Judge the answer to a NULL argument, or the crash."""
    _judge_null_result(func_name, _null_result(func_name, rc, out, err))


class TestNullParameters:
    """NULL pointer parameter tests for C_* functions."""

    def test_get_info_null(self, p11_config: Any) -> None:
        """C_GetInfo(NULL) -> CKR_ARGUMENTS_BAD or segfault."""
        result = run_probe(
            "ckr_null_params",
            {"module_path": str(p11_config.module), "probe": "get_info"},
            timeout=10,
            coverage="raw",
        )
        _check_null_result("C_GetInfo", result.returncode, result.stdout, result.stderr)

    def test_get_slot_list_null_count(self, p11_config: Any) -> None:
        """C_GetSlotList(1, NULL, NULL) -> CKR_ARGUMENTS_BAD or segfault."""
        result = run_probe(
            "ckr_null_params",
            {"module_path": str(p11_config.module), "probe": "get_slot_list"},
            timeout=10,
            coverage="raw",
        )
        _check_null_result("C_GetSlotList", result.returncode, result.stdout, result.stderr)

    def test_open_session_null_handle(self, p11_config: Any) -> None:
        """C_OpenSession with NULL phSession -> CKR_ARGUMENTS_BAD or segfault.

        Most modules don't export C_OpenSession as a direct symbol - only via
        CK_FUNCTION_LIST. The probe runs at Level.SESSION (init + slot discovery,
        no login), then resolves the direct exported symbol and calls it with a
        NULL output handle; a module that doesn't export it emits ``:not_exported``.
        """
        module = str(p11_config.module)
        result = run_probe(
            "ckr_null_params_session",
            {
                "module_path": module,
                "slot_id": p11_config.slot,
                "extra": {"module_path": module},
            },
            timeout=15,
            coverage="session",
            interface=getattr(p11_config, "interface", "auto"),
        )
        _check_null_result("C_OpenSession", result.returncode, result.stdout, result.stderr)

    def test_generate_random_null_buffer(
        self, p11_config: Any, request: pytest.FixtureRequest
    ) -> None:
        """C_GenerateRandom with NULL buffer -> CKR_ARGUMENTS_BAD or segfault.

        Runs at Level.LOGIN: the probe infra opens a logged-in session (the PIN
        travels only via the ``_P11CHECK_PIN`` env var, never embedded in source or
        params -- Invariant I3), then the probe calls the direct exported symbol with
        a NULL buffer.
        """
        module = str(p11_config.module)
        result = run_probe(
            "ckr_null_params_login",
            {
                "module_path": module,
                "slot_id": p11_config.slot,
                "extra": {"module_path": module},
            },
            pin=pin_from_config(p11_config),
            timeout=15,
            coverage="session",
            interface=getattr(p11_config, "interface", "auto"),
        )
        rv = _null_result("C_GenerateRandom", result.returncode, result.stdout, result.stderr)
        skip_if_no_generator(request, rv)
        _judge_null_result("C_GenerateRandom", rv)
        require_generator(request, rv)
