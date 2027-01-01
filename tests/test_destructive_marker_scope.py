"""The ``destructive`` mark hides a test from every default run, so each use needs a reason.

Loading, initializing and finalizing a module, and temporary session objects,
leave nothing behind on the token. They are not a reason for the mark.
"""

from __future__ import annotations

import ast
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.classification import get_records
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import CKA_LABEL, CKR_FUNCTION_FAILED, CKR_OK
from pkcs11_check.testcases import test_finalize_live_threads, test_token_objects

_ROOT = Path(__file__).resolve().parents[1]

#: Every marked test class or module, with what its tests do to the token and which ones are marked.
#: Add an entry only for one of these effects:
#: ``pin``: changes a PIN, or spends PIN attempts and can lock it.
#: ``token_init``: initializes a token.
#: ``so_login``: logs in as the security officer; a wrong SO PIN can lock the token for good.
#: ``stored_object``: creates objects that stay on the token if the test is interrupted.
_REASONS = {
    "ckr/test_ckr_destructive.py::TestInitPINErrors": (
        "pin",
        (
            "test_init_pin_not_logged_in",
            "test_init_pin_short_pin",
            "test_init_pin_token_not_initialized",
        ),
    ),
    "ckr/test_ckr_destructive.py::TestInitTokenErrors": (
        "token_init",
        (
            "test_init_token_session_exists",
            "test_init_token_wrong_so_pin",
        ),
    ),
    "ckr/test_ckr_destructive.py::TestSacrificialResetSemantics": (
        "token_init",
        ("test_reset_destroys_only_resettable_data",),
    ),
    "ckr/test_ckr_destructive.py::TestSetPINErrors": (
        "pin",
        ("test_set_pin_wrong_old",),
    ),
    "ckr/test_ckr_session.py::TestOpenSessionErrors": (
        "so_login",
        ("test_read_only_beside_the_security_officer",),
    ),
    "security/test_crypto_weakness.py::TestPinTimingSideChannel": (
        "pin",
        ("test_pin_timing_side_channel",),
    ),
    "security/test_ffi_null_pointer.py::TestNullInitToken": (
        "token_init",
        (
            "test_init_token_null_label",
            "test_init_token_null_pin",
        ),
    ),
    "security/test_ffi_null_pointer.py::TestNullPinBuffer": (
        "pin",
        (
            "test_init_pin_null_with_length",
            "test_set_pin_null_new_pin",
            "test_set_pin_null_old_pin",
        ),
    ),
    "security/test_public_session_private_creation.py::TestSOPrivateCreation": (
        "so_login",
        (
            "test_so_cannot_copy_to_private_object",
            "test_so_cannot_create_private_object",
            "test_so_cannot_derive_private_key",
            "test_so_cannot_generate_private_key",
            "test_so_cannot_unwrap_private_key",
        ),
    ),
    "test_private_object_access.py": (
        "so_login",
        ("test_private_object_is_closed_to",),
    ),
    "test_access_levels.py::TestSOOnROSession": (
        "so_login",
        ("test_so_login_rejected_on_ro_session",),
    ),
    "test_access_levels.py::TestSOSessionCapabilities": (
        "so_login",
        (
            "test_so_can_init_pin",
            "test_so_cannot_use_private_crypto_keys",
            "test_so_login_succeeds_on_rw_session",
            "test_so_user_mutual_exclusion",
        ),
    ),
    "test_access_levels.py::TestTrustedAttribute": (
        "so_login",
        ("test_so_can_set_trusted",),
    ),
    "test_pin.py::TestCounterRestartPersistence": (
        "pin",
        (
            "test_so_counter_restart_persistence",
            "test_so_counter_same_process_restart",
            "test_user_counter_restart_persistence",
            "test_user_counter_same_process_restart",
        ),
    ),
    "test_pin.py::TestCounterSuccessReset": (
        "pin",
        (
            "test_so_success_resets_counter",
            "test_user_success_resets_counter",
        ),
    ),
    "test_pin.py::TestPINEdgeCases": (
        "pin",
        (
            "test_null_bytes_in_pin",
            "test_pin_with_an_extra_character",
            "test_unicode_pin",
            "test_very_long_pin",
        ),
    ),
    "test_pin.py::TestRoleCounterIndependence": (
        "pin",
        (
            "test_so_failures_leave_user_usable",
            "test_user_failures_leave_so_usable",
        ),
    ),
    "test_pin.py::TestSOLockoutCountdown": (
        "pin",
        (
            "test_so_countdown_consistent",
            "test_so_lockout_enforced",
        ),
    ),
    "test_pin.py::TestUserLockoutCountdown": (
        "pin",
        (
            "test_user_countdown_consistent",
            "test_user_lockout_enforced",
            "test_user_pin_set_after_lockout",
        ),
    ),
    "test_pin.py::TestWrongPIN": (
        "pin",
        (
            "test_correct_pin_after_wrong_attempt",
            "test_empty_pin_rejected",
            "test_wrong_pin_does_not_reveal_objects",
        ),
    ),
    "test_session_exhaustion.py::TestPinLengthPolicyOnDisposableToken": (
        "pin",
        (
            "test_init_pin_length_policy",
            "test_set_pin_length_policy",
        ),
    ),
    "test_session_state_machine.py::TestLogoutEffects": (
        "token_init",
        ("test_logout_cross_token_control_usable",),
    ),
    "test_session_state_machine.py::TestSOLoginState": (
        "so_login",
        ("test_so_logout_returns_to_public",),
    ),
    "test_several_processes.py::TestPinOfSeveralProcesses": (
        "pin",
        ("test_a_new_pin_stays_when_another_process_writes",),
    ),
    "test_so_pin.py::TestSOLogin": (
        "so_login",
        (
            "test_so_empty_pin_must_not_fail_open",
            "test_so_login_wrong_pin",
            "test_user_and_so_cannot_coexist",
        ),
    ),
    "test_so_pin.py::TestSacrificialProvisioningJourney": (
        "token_init",
        (
            "test_concurrent_pin_linearization",
            "test_sacrificial_provisioning_journey",
        ),
    ),
    "test_so_pin.py::TestSetPIN": (
        "pin",
        ("test_set_pin_changes_pin",),
    ),
    "test_token_objects.py::TestTokenObjectAttributes": (
        "stored_object",
        ("test_token_flag_readable",),
    ),
    "test_token_objects.py::TestTokenObjectLifecycle": (
        "stored_object",
        (
            "test_create_token_aes_key",
            "test_destroy_token_object",
            "test_token_key_usable_across_sessions",
            "test_token_object_survives_session",
        ),
    ),
    # The first of these changes the PIN of the second token; the second one initializes it.
    "test_two_slots.py::TestAdministration": (
        "token_init",
        (
            "test_a_new_pin_of_the_second_token_is_none_of_the_tested_one",
            "test_a_new_second_token_leaves_the_tested_one_as_it_was",
        ),
    ),
    # One wrong try of the user PIN of the second token, then a good login.
    "test_two_slots.py::TestLogin": (
        "pin",
        ("test_a_wrong_pin_on_the_second_token_leaves_the_login_on_the_tested_one",),
    ),
    "x509/test_attributes.py::TestTrustedCertificateImportSO": (
        "so_login",
        ("test_so_import_trusted_cert",),
    ),
    "test_v30_session.py::TestCLoginUser": (
        "pin",
        (
            "test_c_login_user_long_username",
            "test_c_login_user_non_empty_username",
            "test_c_login_user_username_with_embedded_nul",
            "test_c_login_user_utf8_multibyte_username",
            "test_c_login_user_wrong_pin",
        ),
    ),
    "test_v30_session.py::TestLoginUserWithNameRecipe": (
        "pin",
        (
            "test_login_user_with_name_empty_username",
            "test_login_user_with_name_nonempty_username",
        ),
    ),
    "test_v30_session.py::TestLoginLogoutCycle": (
        "pin",
        ("test_c_login_user_then_logout",),
    ),
    "security/test_api_boundary.py::TestLoginNullPin": (
        "pin",
        ("test_login_null_pin_nonzero_length",),
    ),
}

#: Marked by mistake until 0.4.0; each must run by default.
_HARMLESS = (
    "test_finalize_live_threads.py::",
    "test_initialize_args.py::",
    "test_interface_negotiation.py::",
    "test_mutex_callback_safety.py::",
    "test_reinitialize.py::",
    "test_threading.py::",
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
    assert marked == {
        f"{owner}::{name}" for owner, (_reason, names) in _REASONS.items() for name in names
    }


_KEY_ATTRIBUTES = {
    "gen_aes_key": {"attrs"},
    "gen_aes_key_or_xfail": {"attrs"},
    "gen_rsa_keypair": {"public_attrs", "private_attrs"},
}


def _asks_for_session_object(value: ast.expr) -> bool:
    return isinstance(value, ast.Dict) and any(
        isinstance(key, ast.Name)
        and key.id == "CKA_TOKEN"
        and isinstance(item, ast.Constant)
        and item.value is False
        for key, item in zip(value.keys, value.values, strict=True)
    )


def _unsafe_key_calls(source: str) -> tuple[int, list[int]]:
    """Count key generations outside marked tests; list lines not asking for session keys."""
    tree = ast.parse(source)
    marked = {
        id(child)
        for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef)
        and any("destructive" in ast.unparse(d) for d in node.decorator_list)
        for child in ast.walk(node)
    }
    calls = [
        (node, _KEY_ATTRIBUTES[name])
        for node in ast.walk(tree)
        if id(node) not in marked and isinstance(node, ast.Call)
        for name in [ast.unparse(node.func).rsplit(".", 1)[-1]]
        if name in _KEY_ATTRIBUTES
    ]
    return len(calls), [
        node.lineno
        for node, names in calls
        if not names <= {k.arg for k in node.keywords if _asks_for_session_object(k.value)}
    ]


def test_unmarked_tests_ask_for_session_keys() -> None:
    """A module with the wrong CKA_TOKEN default must not store keys in a default run."""
    root = _ROOT / "src/pkcs11_check/testcases"
    for name in (
        "test_reinitialize.py",
        "test_interface_negotiation.py",
        "test_token_objects.py",
        "_probes/finalize_live_threads.py",
    ):
        calls, unsafe = _unsafe_key_calls((root / name).read_text(encoding="utf-8"))
        assert calls, f"{name} no longer makes keys; drop it from this list"
        assert unsafe == [], f"{name}: these lines leave CKA_TOKEN to the module"


@pytest.mark.parametrize(
    ("call", "unsafe"),
    [
        ("gen_aes_key(raw, sh, attrs={CKA_TOKEN: False})", []),
        ("gen_aes_key(raw, sh, attrs={CKA_TOKEN: True})", [1]),
        ("recipes.gen_aes_key(raw, sh)", [1]),
        ("gen_rsa_keypair(raw, sh, 2048, public_attrs={CKA_TOKEN: False})", [1]),
    ],
)
def test_session_key_guard_checks_the_value(call: str, unsafe: list[int]) -> None:
    assert _unsafe_key_calls(call) == (1, unsafe)


@pytest.mark.parametrize("destructive", [False, True])
def test_live_thread_check_always_measures_the_configured_module(
    monkeypatch: pytest.MonkeyPatch, destructive: bool
) -> None:
    probed: list[tuple[str, bool]] = []

    def probe(_name: str, case: dict[str, Any], **_kw: Any) -> SimpleNamespace:
        probed.append((case["module_path"], case["throwaway"]))
        return SimpleNamespace(returncode=0, stdout="OK\n", stderr="")

    monkeypatch.setattr(test_finalize_live_threads, "run_probe", probe)
    monkeypatch.setattr(test_finalize_live_threads, "_verdict_from_result", lambda *_a, **_k: None)
    config = SimpleNamespace(module="m.so", slot=0, pin=None, destructive=destructive)
    test_finalize_live_threads._run_finalize_case(config, workers=4, join_first=False, context="c")
    assert probed == [("m.so", False)]
    assert not hasattr(test_finalize_live_threads, "admin_session")


def _run_visibility_check(
    monkeypatch: pytest.MonkeyPatch,
    *,
    close_rv: int,
    survives: bool,
    destroyed: list[int],
    others: tuple[int, ...] = (),
    key: int = 5,
    ours: tuple[int, ...] = (5,),
) -> None:
    finds = iter([[5], [*others, 5] if survives else list(others)])
    subject = test_token_objects
    monkeypatch.setattr(subject, "get_pin_bytes", lambda _config: b"1")
    monkeypatch.setattr(subject, "raw_open_session", lambda *_a: 1)
    monkeypatch.setattr(subject, "login_user", lambda *_a: None)
    monkeypatch.setattr(subject, "new_object_label", lambda: "ours")
    monkeypatch.setattr(subject, "gen_aes_key_or_xfail", lambda *_a, **_k: key)
    monkeypatch.setattr(
        subject,
        "read_attributes",
        lambda _raw, _sh, handle, _types: {CKA_LABEL: "ours" if handle in ours else "theirs"},
    )
    monkeypatch.setattr(subject, "find_objects", lambda *_a: next(finds))
    monkeypatch.setattr(subject, "destroy_quietly", lambda _raw, _sh, key: destroyed.append(key))
    session = SimpleNamespace(raw=SimpleNamespace(C_CloseSession=lambda _sh: close_rv), slot_id=0)
    subject.TestTokenObjectLifecycle().test_session_object_not_visible_after_close(session, None)


def test_visibility_check_passes_when_the_object_is_gone(monkeypatch: pytest.MonkeyPatch) -> None:
    destroyed: list[int] = []
    _run_visibility_check(monkeypatch, close_rv=int(CKR_OK), survives=False, destroyed=destroyed)
    assert destroyed == []


@pytest.mark.parametrize("survives", [False, True])
@pytest.mark.parametrize(
    ("rv", "outcome", "reason"),
    [
        (int(CKR_FUNCTION_FAILED), pytest.xfail.Exception, "not_operational"),
        (0xFFFF, pytest.fail.Exception, "self_contradiction"),
    ],
)
def test_visibility_check_classifies_a_failed_close(
    monkeypatch: pytest.MonkeyPatch, survives: bool, rv: int, outcome: Any, reason: str
) -> None:
    before = len(get_records())
    with pytest.raises(outcome, match="C_CloseSession"):
        _run_visibility_check(monkeypatch, close_rv=rv, survives=survives, destroyed=[])
    (record,) = get_records()[before:]
    assert (record.reason, record.operation) == (reason, "C_CloseSession")


def test_visibility_check_removes_a_surviving_object(monkeypatch: pytest.MonkeyPatch) -> None:
    destroyed: list[int] = []
    before = len(get_records())
    with pytest.raises(pytest.fail.Exception, match="survived"):
        _run_visibility_check(monkeypatch, close_rv=int(CKR_OK), survives=True, destroyed=destroyed)
    (record,) = get_records()[before:]
    assert (record.reason, record.kind) == ("self_contradiction", "lifecycle")
    assert destroyed == [5]


def test_visibility_check_leaves_other_objects_alone(monkeypatch: pytest.MonkeyPatch) -> None:
    """A search that ignores the label must not make the check delete what it returns."""
    destroyed: list[int] = []
    before = len(get_records())
    with pytest.raises(pytest.fail.Exception, match="survived"):
        _run_visibility_check(
            monkeypatch, close_rv=int(CKR_OK), survives=True, destroyed=destroyed, others=(98, 99)
        )
    assert destroyed == [5]
    assert [r.reason for r in get_records()[before:]] == ["wrong_result", "self_contradiction"]
    with pytest.raises(pytest.fail.Exception, match="another label"):
        _run_visibility_check(
            monkeypatch, close_rv=int(CKR_OK), survives=False, destroyed=destroyed, others=(99,)
        )
    assert destroyed == [5]
    record = get_records()[before:][-1]
    assert (record.reason, record.operation) == ("wrong_result", "C_FindObjects")


def test_visibility_check_needs_a_real_key_handle(monkeypatch: pytest.MonkeyPatch) -> None:
    before = len(get_records())
    with pytest.raises(pytest.fail.Exception, match="handle 0"):
        _run_visibility_check(
            monkeypatch, close_rv=int(CKR_OK), survives=False, destroyed=[], key=0
        )
    (record,) = get_records()[before:]
    assert (record.reason, record.operation) == ("self_contradiction", "C_GenerateKey")


def test_refused_label_read_is_recorded_and_not_ours(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_a: Any) -> None:
        raise CkrAssertionError("refused", rv=int(CKR_FUNCTION_FAILED))

    monkeypatch.setattr(test_token_objects, "read_attributes", refuse)
    before = len(get_records())
    assert test_token_objects._has_label(object(), 1, 5, "ours") is False
    (record,) = get_records()[before:]
    assert (record.reason, record.operation) == ("not_operational", "C_GetAttributeValue")


def test_visibility_check_does_not_delete_on_the_label_alone(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An object with our label but another handle is reported, not deleted."""
    destroyed: list[int] = []
    with pytest.raises(pytest.fail.Exception, match="survived"):
        _run_visibility_check(
            monkeypatch,
            close_rv=int(CKR_OK),
            survives=False,
            destroyed=destroyed,
            others=(99,),
            ours=(99,),
        )
    assert destroyed == []
