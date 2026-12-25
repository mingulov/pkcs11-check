"""CKR tests for v3.0 functions via raw ctypes calls.

Tests C_MessageEncryptInit, C_MessageDecryptInit, C_MessageSignInit,
C_MessageVerifyInit, C_EncryptMessage, C_SessionCancel using RawPKCS11
with funclist3_ptr for v3.0 function access.

Requires v3.0+ module. Skips on v2.40 modules.

Each test launches the ``ckr_v30_raw`` probe module (``_probes/ckr_v30_raw.py``) via
``run_probe`` at ``Level.LOGIN``: the probe infra opens a session and -- only when a PIN is
configured -- logs in, with the PIN travelling solely through the ``_P11CHECK_PIN`` env var
(never embedded in source or params -- Invariant I3).  This CLOSES the legacy leak that
formatted the PIN literal into the generated child-script source.  The probe drives the
per-test v3.0 call and emits a phase-labelled result for the ``_check`` classifier.
"""

from __future__ import annotations

from typing import Any

import pytest

from pkcs11_check.raw.types_std import (
    CKR_ARGUMENTS_BAD,
    CKR_KEY_HANDLE_INVALID,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
    CKR_OK,
    CKR_OPERATION_NOT_INITIALIZED,
)
from pkcs11_check.testcases._probe_key import used_a_real_key
from pkcs11_check.testcases._probes.runner import run_probe
from pkcs11_check.testcases._subprocess_preamble import (
    pin_from_config,
)
from pkcs11_check.testcases.ckr._check_protocol import check_protocol

pytestmark = [pytest.mark.access, pytest.mark.subprocess]

_SKIP_TOKENS_BY_FUNCTION: dict[str, frozenset[str]] = {
    "C_MessageEncryptInit": frozenset({"v2.40_only", "no_v3_funcs", "no_sha256"}),
    "C_EncryptMessage": frozenset({"v2.40_only", "no_v3_funcs", "no_EncryptMessage"}),
    "C_MessageDecryptInit": frozenset({"v2.40_only", "no_v3_funcs", "no_sha256"}),
    "C_MessageSignInit": frozenset({"v2.40_only", "no_v3_funcs"}),
    "C_MessageVerifyInit": frozenset({"v2.40_only", "no_v3_funcs"}),
    "C_SessionCancel": frozenset({"v2.40_only", "no_v3_funcs", "no_SessionCancel"}),
}

# CKM_AES_ECB fits the key of the probe and only not the function. No key fits CKM_SHA256.
_NOT_FOR_THIS = (CKR_MECHANISM_INVALID,)
_NOT_WITH_A_KEY = (CKR_MECHANISM_INVALID, CKR_KEY_TYPE_INCONSISTENT)
# Without a key the probe gives handle 0. Then more than one thing is wrong with the request, and
# "any of the applicable error codes may be returned" (PKCS#11 v3.2, "More on relative priorities
# of Cryptoki errors").
_WITHOUT_KEY = (CKR_KEY_HANDLE_INVALID,)


def _run_probe(p11_config: Any, probe: str) -> tuple[int, str, str]:
    result = run_probe(
        "ckr_v30_raw",
        {"module_path": str(p11_config.module), "probe": probe},
        pin=pin_from_config(p11_config),
        coverage="session",
        interface=getattr(p11_config, "interface", "auto"),
    )
    return result.returncode, result.stdout, result.stderr


def _check(rc: int, out: str, err: str, func: str) -> None:
    expected_phases = {
        "C_MessageEncryptInit": ("C_MessageEncryptInit",),
        "C_EncryptMessage": ("C_EncryptMessage",),
        "C_MessageDecryptInit": ("C_MessageDecryptInit",),
        "C_MessageSignInit": ("C_MessageSignInit",),
        "C_MessageVerifyInit": ("C_MessageVerifyInit",),
        "C_SessionCancel": ("C_SessionCancel",),
    }.get(func, (func,))
    # CKR_FUNCTION_NOT_SUPPORTED is NOT listed here. It is the spec-defined way to say a
    # v3.0 function is unimplemented -- capability absence, so _check_protocol turns it
    # into a *skip* carrying the declining function's identity. Listing it as an expected
    # RV would turn "the module does not implement this at all" into a silent pass, which
    # both inflates PASS counts and erases the observation from the report.
    expected_rvs = {
        "C_MessageEncryptInit": _NOT_WITH_A_KEY,
        "C_EncryptMessage": (CKR_OPERATION_NOT_INITIALIZED,),
        "C_MessageDecryptInit": _NOT_WITH_A_KEY,
        "C_MessageSignInit": _NOT_FOR_THIS,
        "C_MessageVerifyInit": _NOT_FOR_THIS,
        "C_SessionCancel": (CKR_OK,),
    }.get(func, (CKR_ARGUMENTS_BAD,))
    if not used_a_real_key(out):
        expected_rvs = (*expected_rvs, *_WITHOUT_KEY)
    return _check_protocol(rc, out, err, func, expected_phases, expected_rvs)


def _check_protocol(
    rc: int,
    out: str,
    err: str,
    func: str,
    expected_phases: tuple[str, ...],
    expected_rvs: tuple[Any, ...],
) -> None:
    """Validate one complete probe record before applying process disposition."""
    check_protocol(rc, out, err, func, expected_phases, expected_rvs, _SKIP_TOKENS_BY_FUNCTION)


@pytest.mark.needs_function("C_MessageEncryptInit")
class TestMessageEncryptErrors:
    """v3.0 C_MessageEncryptInit error conditions."""

    def test_mechanism_invalid(self, p11_config: Any) -> None:
        """C_MessageEncryptInit with digest mechanism -> CKR_MECHANISM_INVALID."""
        rc, out, err = _run_probe(p11_config, "message_encrypt_mech_invalid")
        _check(rc, out, err, "C_MessageEncryptInit")

    def test_operation_not_initialized(self, p11_config: Any) -> None:
        """C_EncryptMessage without Init -> CKR_OPERATION_NOT_INITIALIZED."""
        rc, out, err = _run_probe(p11_config, "encrypt_message_no_init")
        _check(rc, out, err, "C_EncryptMessage")


@pytest.mark.needs_function("C_MessageDecryptInit")
class TestMessageDecryptErrors:
    """v3.0 C_MessageDecryptInit error conditions."""

    def test_mechanism_invalid(self, p11_config: Any) -> None:
        """C_MessageDecryptInit with digest mechanism."""
        rc, out, err = _run_probe(p11_config, "message_decrypt_mech_invalid")
        _check(rc, out, err, "C_MessageDecryptInit")


@pytest.mark.needs_function("C_MessageSignInit")
class TestMessageSignErrors:
    """v3.0 C_MessageSignInit error conditions."""

    def test_mechanism_invalid(self, p11_config: Any) -> None:
        """C_MessageSignInit with encrypt mechanism."""
        rc, out, err = _run_probe(p11_config, "message_sign_mech_invalid")
        _check(rc, out, err, "C_MessageSignInit")


@pytest.mark.needs_function("C_MessageVerifyInit")
class TestMessageVerifyErrors:
    """v3.0 C_MessageVerifyInit error conditions."""

    def test_mechanism_invalid(self, p11_config: Any) -> None:
        """C_MessageVerifyInit with encrypt mechanism."""
        rc, out, err = _run_probe(p11_config, "message_verify_mech_invalid")
        _check(rc, out, err, "C_MessageVerifyInit")


@pytest.mark.needs_function("C_SessionCancel")
class TestSessionCancelErrors:
    """v3.0 C_SessionCancel error conditions."""

    def test_cancel_no_operation(self, p11_config: Any) -> None:
        """C_SessionCancel with no flag and no active operation -> CKR_OK (v3.2 section 5.6.5)."""
        rc, out, err = _run_probe(p11_config, "session_cancel_no_operation")
        _check(rc, out, err, "C_SessionCancel")
