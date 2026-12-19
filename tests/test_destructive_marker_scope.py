"""The ``destructive`` mark hides a test from every default run, so each use needs a reason.

Loading, initializing and finalizing a module, and temporary session objects,
leave nothing behind on the token. They are not a reason for the mark.
"""

from __future__ import annotations

import ast
import subprocess
import sys
from collections import Counter
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.raw.types_std import CKR_FUNCTION_FAILED, CKR_OK
from pkcs11_check.testcases import test_finalize_live_threads, test_token_objects

_ROOT = Path(__file__).resolve().parents[1]

#: Every marked test class or module, with what its tests do to the token and how many are marked.
#: Add an entry only for one of these effects:
#: ``pin``: changes a PIN, or spends PIN attempts and can lock it.
#: ``token_init``: initializes a token.
#: ``so_login``: logs in as the security officer; a wrong SO PIN can lock the token for good.
#: ``stored_object``: creates objects that stay on the token if the test is interrupted.
#: ``switched_off``: skipped unconditionally; review the mark before enabling the test.
_REASONS = {
    "ckr/test_ckr_destructive.py::TestInitPINErrors": ("pin", 3),
    "ckr/test_ckr_destructive.py::TestInitTokenErrors": ("token_init", 2),
    "ckr/test_ckr_destructive.py::TestSacrificialResetSemantics": ("token_init", 1),
    "ckr/test_ckr_destructive.py::TestSetPINErrors": ("pin", 1),
    "security/test_crypto_weakness.py::TestPinTimingSideChannel": ("pin", 1),
    "security/test_ffi_null_pointer.py::TestNullInitToken": ("token_init", 2),
    "security/test_ffi_null_pointer.py::TestNullPinBuffer": ("pin", 3),
    "security/test_public_session_private_creation.py::TestSOPrivateCreation": ("so_login", 5),
    "test_access_levels.py::TestSOOnROSession": ("so_login", 1),
    "test_access_levels.py::TestSOSessionCapabilities": ("so_login", 4),
    "test_access_levels.py::TestTrustedAttribute": ("so_login", 1),
    "test_pin.py::TestCounterRestartPersistence": ("pin", 4),
    "test_pin.py::TestCounterSuccessReset": ("pin", 2),
    "test_pin.py::TestPINEdgeCases": ("pin", 3),
    "test_pin.py::TestRoleCounterIndependence": ("pin", 2),
    "test_pin.py::TestSOLockoutCountdown": ("pin", 2),
    "test_pin.py::TestUserLockoutCountdown": ("pin", 2),
    "test_pin.py::TestWrongPIN": ("pin", 4),
    "test_session_exhaustion.py::TestPinLengthPolicyOnDisposableToken": ("pin", 2),
    "test_session_state_machine.py::TestLogoutEffects": ("token_init", 1),
    "test_session_state_machine.py::TestSOLoginState": ("so_login", 2),
    "test_so_pin.py::TestSacrificialProvisioningJourney": ("token_init", 2),
    "test_so_pin.py::TestSetPIN": ("pin", 1),
    "test_so_pin.py::TestSOLogin": ("so_login", 3),
    "test_threading.py::TestConcurrentUnderOSLocking": ("switched_off", 1),
    "test_token_objects.py::TestTokenObjectAttributes": ("stored_object", 1),
    "test_token_objects.py::TestTokenObjectLifecycle": ("stored_object", 4),
    "x509/test_attributes.py::TestTrustedCertificateImportSO": ("so_login", 1),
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
    assert Counter(n.rsplit("::", 1)[0] for n in marked) == {
        name: count for name, (_reason, count) in _REASONS.items()
    }


def test_unmarked_tests_ask_for_session_keys() -> None:
    """A module with the wrong CKA_TOKEN default must not store keys in a default run."""
    root = _ROOT / "src/pkcs11_check/testcases"
    files = ("test_reinitialize.py", "test_interface_negotiation.py", "test_token_objects.py")
    checked = 0
    for path in [*(root / name for name in files), root / "_probes/finalize_live_threads.py"]:
        tree = ast.parse(path.read_text(encoding="utf-8"))
        marked = {
            id(child)
            for node in ast.walk(tree)
            if isinstance(node, ast.FunctionDef)
            and any("destructive" in ast.unparse(d) for d in node.decorator_list)
            for child in ast.walk(node)
        }
        for node in ast.walk(tree):
            if (
                id(node) not in marked
                and isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id in {"gen_aes_key", "gen_rsa_keypair"}
            ):
                names = {"attrs"} if node.func.id == "gen_aes_key" else set()
                names = names or {"public_attrs", "private_attrs"}
                stated = {k.arg for k in node.keywords if "CKA_TOKEN" in ast.unparse(k.value)}
                assert names <= stated, f"{path.name}:{node.lineno} leaves CKA_TOKEN to the module"
                checked += 1
    assert checked == 8


@pytest.mark.parametrize("destructive", [False, True])
def test_live_thread_check_provisions_a_token_only_when_destructive(
    monkeypatch: pytest.MonkeyPatch, destructive: bool
) -> None:
    minted: list[str] = []
    probed: list[bool] = []

    def admin_session(_cap: Any, *, prefix: str) -> Any:
        minted.append(prefix)
        return nullcontext(SimpleNamespace(module_path="sacrificial.so"))

    monkeypatch.setattr(test_finalize_live_threads, "throwaway_capability", object)
    monkeypatch.setattr(test_finalize_live_threads, "admin_session", admin_session)
    monkeypatch.setattr(
        test_finalize_live_threads,
        "run_probe",
        lambda _name, case, **_kw: probed.append(case["throwaway"]),
    )
    monkeypatch.setattr(test_finalize_live_threads, "_verdict_from_result", lambda *_a, **_k: None)
    config = SimpleNamespace(module="m.so", slot=0, pin=None, destructive=destructive)
    test_finalize_live_threads._run_finalize_case(config, workers=4, join_first=False, context="c")
    assert (bool(minted), probed) == (destructive, [destructive])


def _run_visibility_check(
    monkeypatch: pytest.MonkeyPatch, *, close_rv: int, survives: bool, destroyed: list[int]
) -> None:
    finds = iter([[5], [5] if survives else []])
    subject = test_token_objects
    monkeypatch.setattr(subject, "get_pin_bytes", lambda _config: b"1")
    monkeypatch.setattr(subject, "raw_open_session", lambda *_a: 1)
    monkeypatch.setattr(subject, "login_user", lambda *_a: None)
    monkeypatch.setattr(subject, "gen_aes_key", lambda *_a, **_k: 5)
    monkeypatch.setattr(subject, "find_objects", lambda *_a: next(finds))
    monkeypatch.setattr(subject, "destroy_quietly", lambda _raw, _sh, key: destroyed.append(key))
    session = SimpleNamespace(raw=SimpleNamespace(C_CloseSession=lambda _sh: close_rv), slot_id=0)
    subject.TestTokenObjectLifecycle().test_session_object_not_visible_after_close(session, None)


def test_visibility_check_passes_when_the_object_is_gone(monkeypatch: pytest.MonkeyPatch) -> None:
    destroyed: list[int] = []
    _run_visibility_check(monkeypatch, close_rv=int(CKR_OK), survives=False, destroyed=destroyed)
    assert destroyed == []


@pytest.mark.parametrize("survives", [False, True])
def test_visibility_check_reports_a_failed_close(
    monkeypatch: pytest.MonkeyPatch, survives: bool
) -> None:
    rv = int(CKR_FUNCTION_FAILED)
    with pytest.raises(AssertionError, match="CKR_FUNCTION_FAILED"):
        _run_visibility_check(monkeypatch, close_rv=rv, survives=survives, destroyed=[])


def test_visibility_check_removes_a_surviving_object(monkeypatch: pytest.MonkeyPatch) -> None:
    destroyed: list[int] = []
    with pytest.raises(AssertionError, match="survived session close"):
        _run_visibility_check(monkeypatch, close_rv=int(CKR_OK), survives=True, destroyed=destroyed)
    assert destroyed == [5]
