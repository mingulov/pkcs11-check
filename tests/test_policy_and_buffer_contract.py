"""Verdict contracts of the policy, object-lifetime and short-buffer provider tests.

Every production test runs against ``FakeToken``: the correct token must pass, a token with
one defect must fail, and an honest refusal must xfail.
"""

from __future__ import annotations

import contextlib
import io
from collections.abc import Callable, Iterator
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.raw.types_std import CKA_UNWRAP_TEMPLATE, CKA_WRAP_TEMPLATE
from pkcs11_check.testcases import test_access_control as access_tests
from pkcs11_check.testcases import test_attribute_fuzz as fuzz_tests
from pkcs11_check.testcases import test_nested_template_enforcement_extended as template_tests
from pkcs11_check.testcases import test_session_state_machine as session_tests
from pkcs11_check.testcases._probes import ckr_raw_buffer as buffer_probe
from pkcs11_check.testcases._probes import operation_state_uaf as lifetime_probe
from pkcs11_check.testcases._probes.runner import ProbeResult
from pkcs11_check.testcases.ckr import test_ckr_object as object_tests
from pkcs11_check.testcases.ckr import test_ckr_raw_buffer as buffer_tests
from tests._fake_token import FakeToken
from tests._skip_assert import assert_skips

_CONFIG = SimpleNamespace(module="fake", slot=0, pin=None)


@pytest.fixture(autouse=True)
def _clean_records() -> Iterator[None]:
    C.clear()
    yield
    C.clear()


def _outcome(test: Callable[..., None], *args: Any) -> str:
    """Run one production test and return the outcome that the plugin would report."""
    C.clear()
    try:
        test(*args)
    except pytest.fail.Exception as exc:
        # pytest.xfail.Exception is a subclass of pytest.fail.Exception.
        return "xfail" if isinstance(exc, pytest.xfail.Exception) else "fail"
    strongest = C.strongest_record(C.get_records())
    return strongest.outcome if strongest is not None else "pass"


def _run_child(probe: Callable[[Any, dict[str, Any]], None], token: FakeToken, name: str) -> Any:
    """Run a child body in this process and return what a parent reads: (rc, out, err)."""
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        probe(token, {"probe": name})
    return 0, out.getvalue(), ""


# --- HMAC with a too-small output buffer ---


@pytest.mark.parametrize("operation", ["C_Sign", "C_SignFinal"])
@pytest.mark.parametrize(
    "mechanism", [buffer_tests.CKM_SHA256_HMAC, buffer_tests.CKM_SHA256_HMAC_GENERAL], ids=str
)
@pytest.mark.parametrize(
    ("bug", "expected"),
    [
        (None, "pass"),
        ("short_buffer_overflow", "fail"),
        ("short_buffer_truncates", "fail"),
        ("short_buffer_claims_full_length", "fail"),
        ("short_buffer_keeps_length", "fail"),
        ("short_buffer_ends_operation", "fail"),
        ("wrong_mac", "fail"),
        ("short_buffer_other_code", "xfail"),
        ("hmac_refused", "xfail"),
    ],
)
def test_hmac_short_buffer_verdicts(
    monkeypatch: pytest.MonkeyPatch, bug: str | None, expected: str, mechanism: Any, operation: str
) -> None:
    token = FakeToken(*([bug] if bug else []))
    monkeypatch.setattr(
        buffer_tests,
        "_run_probe",
        lambda _config, name, **_kw: _run_child(buffer_probe._run, token, name),
    )
    test = buffer_tests.TestBufferTooSmall().test_hmac_buffer_too_small
    assert _outcome(test, token, _CONFIG, mechanism, operation) == expected


def test_hmac_short_buffer_skips_only_without_the_mechanism() -> None:
    token = FakeToken(absent=("SHA256_HMAC",))
    test = buffer_tests.TestBufferTooSmall().test_hmac_buffer_too_small
    assert_skips(test, token, _CONFIG, buffer_tests.CKM_SHA256_HMAC, "C_Sign", match="CKF_SIGN")


# --- a copied key keeps the restrictions of its source ---

_COPY_TESTS: dict[str, tuple[str, tuple[Any, ...]]] = {
    "flags": ("test_copy_keeps_usage_flags", ()),
    "mechanisms": ("test_copy_keeps_allowed_mechanisms", ()),
    "wrap_template": ("test_copy_keeps_nested_template", (CKA_WRAP_TEMPLATE,)),
    "unwrap_template": ("test_copy_keeps_nested_template", (CKA_UNWRAP_TEMPLATE,)),
}


@pytest.mark.parametrize("change", ["label", "session-object"])
@pytest.mark.parametrize(
    ("restriction", "bug", "expected"),
    [
        *((name, None, "pass") for name in _COPY_TESTS),
        *((name, "copy_not_enforced", "fail") for name in _COPY_TESTS),
        *((name, "copy_refused", "xfail") for name in _COPY_TESTS),
        *((name, "source_not_enforced", "xfail") for name in _COPY_TESTS),
        ("flags", "copy_resets_flags", "fail"),
        ("flags", "copy_loses_a_permission", "fail"),
        ("flags", "copy_changes_value", "fail"),
        ("mechanisms", "copy_drops_lists", "fail"),
        ("wrap_template", "copy_drops_lists", "fail"),
        ("unwrap_template", "copy_drops_lists", "fail"),
    ],
)
def test_copied_restriction_verdicts(
    restriction: str, bug: str | None, expected: str, change: str
) -> None:
    token = FakeToken(*([bug] if bug else []))
    name, extra = _COPY_TESTS[restriction]
    test = getattr(access_tests.TestCopyKeepsRestrictions(), name)
    assert _outcome(test, token, change, *extra) == expected
    assert not token.objects, "the test left objects behind"


# --- one attribute given twice with different values ---


@pytest.mark.parametrize(
    ("bug", "conflict_last", "conflict_first"),
    [
        (None, "pass", "pass"),
        ("unwrap_wants_template_repeated", "pass", "pass"),
        ("unwrap_checks_first_keeps_last", "fail", "pass"),
        ("unwrap_checks_last_keeps_first", "pass", "fail"),
        ("unwrap_ignores_template", "fail", "fail"),
        ("unwrap_template_wins_silently", "xfail", "xfail"),
        ("unwrap_conflict_other_code", "xfail", "xfail"),
    ],
)
def test_repeated_attribute_unwrap_verdicts(
    bug: str | None, conflict_last: str, conflict_first: str
) -> None:
    test = template_tests.TestUnwrapTemplateRepeatedAttributes()
    for conflict, expected in (("last", conflict_last), ("first", conflict_first)):
        token = FakeToken(*([bug] if bug else []))
        outcome = _outcome(test.test_unwrap_template_with_repeated_attributes, token, conflict)
        assert outcome == expected, conflict
        assert not token.objects, "the test left objects behind"


@pytest.mark.parametrize("last", [False, True])
@pytest.mark.parametrize(
    ("bug", "expected"),
    [
        (None, "pass"),
        ("create_says_sensitive_but_leaks", "fail"),
        ("create_keeps_last_value", "xfail"),
        ("create_conflict_other_code", "xfail"),
        ("create_refused", "xfail"),
    ],
)
def test_repeated_attribute_create_verdicts(bug: str | None, expected: str, last: bool) -> None:
    token = FakeToken(*([bug] if bug else []))
    test = fuzz_tests.TestDuplicateAttributes().test_create_object_with_conflicting_values
    assert _outcome(test, token, last) == expected
    assert not token.objects, "the test left objects behind"


# --- a key with CKA_DERIVE=FALSE as a derivation parameter ---


@pytest.mark.parametrize("use", ["concatenated-key", "hkdf-salt-key"])
@pytest.mark.parametrize(
    ("bug", "expected"),
    [
        (None, "pass"),
        ("derive_ignores_parameter_permission", "fail"),
        ("derive_parameter_other_code", "xfail"),
        ("derive_refused", "xfail"),
        ("derive_flag_not_kept", "xfail"),
        ("create_refused", "xfail"),
    ],
)
def test_parameter_key_permission_verdicts(bug: str | None, expected: str, use: str) -> None:
    token = FakeToken(*([bug] if bug else []))
    test = object_tests.TestDerivePermissionOfParameterKey()
    assert _outcome(test.test_parameter_key_without_derive_is_refused, token, use) == expected
    assert not token.objects, "the test left objects behind"


def test_parameter_key_permission_control_checks_the_derived_value() -> None:
    test = object_tests.TestDerivePermissionOfParameterKey()
    outcome = _outcome(
        test.test_parameter_key_without_derive_is_refused,
        FakeToken("derive_wrong_value"),
        "concatenated-key",
    )
    assert outcome == "fail"
    assert [record.reason for record in C.get_records()] == ["wrong_result"]


# --- a session key after its session is closed ---


def _closed_session_outcome(monkeypatch: pytest.MonkeyPatch, token: FakeToken, rc: int = 0) -> str:
    def run_probe(_name: str, params: dict[str, Any], **_kw: Any) -> ProbeResult:
        _rc, out, err = _run_child(lifetime_probe._main, token, params["probe"])
        return ProbeResult(rc, out, err)

    monkeypatch.setattr(session_tests, "run_probe", run_probe)
    test = session_tests.TestSessionCloseEffects().test_closed_session_object_handle_is_refused
    return _outcome(test, token, _CONFIG)


@pytest.mark.parametrize(
    ("bug", "expected"),
    [
        (None, "pass"),
        ("close_keeps_objects", "fail"),
        ("close_leaves_usable_key", "fail"),
        ("close_other_code", "xfail"),
        ("close_refuses_late", "xfail"),
        ("close_refused", "xfail"),
        ("second_session_refused", "xfail"),
    ],
)
def test_closed_session_key_verdicts(
    monkeypatch: pytest.MonkeyPatch, bug: str | None, expected: str
) -> None:
    token = FakeToken(*([bug] if bug else []))
    assert _closed_session_outcome(monkeypatch, token) == expected


def test_closed_session_key_crash_is_a_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    assert _closed_session_outcome(monkeypatch, FakeToken(), rc=-11) == "fail"
