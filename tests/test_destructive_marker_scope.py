"""The ``destructive`` mark hides a test from every default run, so each use needs a reason.

Loading, initializing and finalizing a module, and temporary session objects,
leave nothing behind on the token. They are not a reason for the mark.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]

#: Every marked test class or module, with what its tests do to the token.
#: Add an entry only for one of these effects:
#: ``pin``: changes a PIN, or spends PIN attempts and can lock it.
#: ``token_init``: initializes a token.
#: ``so_login``: logs in as the security officer; a wrong SO PIN can lock the token for good.
#: ``stored_object``: creates objects that stay on the token if the test is interrupted.
#: ``switched_off``: skipped unconditionally; review the mark before enabling the test.
_REASONS = {
    "ckr/test_ckr_destructive.py::TestInitPINErrors": "pin",
    "ckr/test_ckr_destructive.py::TestInitTokenErrors": "token_init",
    "ckr/test_ckr_destructive.py::TestSacrificialResetSemantics": "token_init",
    "ckr/test_ckr_destructive.py::TestSetPINErrors": "pin",
    "security/test_crypto_weakness.py::TestPinTimingSideChannel": "pin",
    "security/test_ffi_null_pointer.py::TestNullInitToken": "token_init",
    "security/test_ffi_null_pointer.py::TestNullPinBuffer": "pin",
    "security/test_public_session_private_creation.py::TestSOPrivateCreation": "so_login",
    "test_access_levels.py::TestSOOnROSession": "so_login",
    "test_access_levels.py::TestSOSessionCapabilities": "so_login",
    "test_access_levels.py::TestTrustedAttribute": "so_login",
    "test_pin.py::TestCounterRestartPersistence": "pin",
    "test_pin.py::TestCounterSuccessReset": "pin",
    "test_pin.py::TestPINEdgeCases": "pin",
    "test_pin.py::TestRoleCounterIndependence": "pin",
    "test_pin.py::TestSOLockoutCountdown": "pin",
    "test_pin.py::TestUserLockoutCountdown": "pin",
    "test_pin.py::TestWrongPIN": "pin",
    "test_session_exhaustion.py::TestPinLengthPolicyOnDisposableToken": "pin",
    "test_session_state_machine.py::TestLogoutEffects": "token_init",
    "test_session_state_machine.py::TestSOLoginState": "so_login",
    "test_so_pin.py::TestSacrificialProvisioningJourney": "token_init",
    "test_so_pin.py::TestSetPIN": "pin",
    "test_so_pin.py::TestSOLogin": "so_login",
    "test_threading.py::TestConcurrentUnderOSLocking": "switched_off",
    "test_token_objects.py::TestTokenObjectAttributes": "stored_object",
    "test_token_objects.py::TestTokenObjectLifecycle": "stored_object",
    "x509/test_attributes.py::TestTrustedCertificateImportSO": "so_login",
}

#: Marked by mistake until 0.4.0; each must run by default.
_HARMLESS = (
    "test_finalize_live_threads.py::",
    "test_initialize_args.py::",
    "test_interface_negotiation.py::",
    "test_mutex_callback_safety.py::",
    "test_reinitialize.py::",
    "test_token_objects.py::TestTokenObjectLifecycle::test_session_object_not_visible_after_close",
)


def _marked() -> set[str]:
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "-o",
            "addopts=",
            "--co",
            "-q",
            "-p",
            "no:cacheprovider",
            "-m",
            "destructive",
            "src/pkcs11_check/testcases",
        ],
        capture_output=True,
        text=True,
        cwd=_ROOT,
        encoding="utf-8",
    )
    assert proc.returncode == 0, proc.stderr
    return {
        line.split("testcases/", 1)[1].split("[", 1)[0]
        for line in proc.stdout.splitlines()
        if "::" in line
    }


def test_every_destructive_mark_has_a_reviewed_reason() -> None:
    marked = _marked()
    assert marked
    assert sorted(n for n in marked if n.startswith(_HARMLESS)) == []
    assert {n.rsplit("::", 1)[0] for n in marked} == set(_REASONS)
