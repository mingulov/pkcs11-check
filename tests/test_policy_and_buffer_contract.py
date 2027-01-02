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
from pkcs11_check.raw.types_std import (
    CKA_UNWRAP_TEMPLATE,
    CKA_WRAP_TEMPLATE,
    CKR_KEY_HANDLE_INVALID,
    CKR_OK,
)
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
from tests._note_assert import notes_of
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
    except pytest.skip.Exception:
        # An escaped skip would mark the contract test itself as skipped.
        return "skip"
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
        ("wrong_control_mac", "fail"),
        ("wrong_retry_mac", "fail"),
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


@pytest.mark.parametrize(
    ("bug", "text"),
    [
        ("wrong_control_mac", "large enough buffer differs from a local HMAC"),
        ("wrong_retry_mac", "the retry with a large enough buffer gave a wrong output"),
        ("short_buffer_truncates", "returned CKR_OK, but the output does not fit"),
    ],
)
def test_hmac_failure_names_its_cause(monkeypatch: pytest.MonkeyPatch, bug: str, text: str) -> None:
    token = FakeToken(bug)
    monkeypatch.setattr(
        buffer_tests,
        "_run_probe",
        lambda _config, name, **_kw: _run_child(buffer_probe._run, token, name),
    )
    test = buffer_tests.TestBufferTooSmall().test_hmac_buffer_too_small
    with pytest.raises(pytest.fail.Exception, match=text):
        test(token, _CONFIG, buffer_tests.CKM_SHA256_HMAC, "C_Sign")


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


@pytest.mark.parametrize(
    ("restriction", "bug", "expected"),
    [
        *((name, None, "pass") for name in _COPY_TESTS),
        *((name, "copy_not_enforced", "fail") for name in _COPY_TESTS),
        *((name, "copy_refused", "xfail") for name in _COPY_TESTS),
        *((name, "source_not_enforced", "xfail") for name in _COPY_TESTS if name != "mechanisms"),
        # The source names the only mechanism it allows, and another one completes.
        ("mechanisms", "source_not_enforced", "fail"),
        ("mechanisms", "source_not_enforced+list_read_refused", "xfail"),
        ("flags", "copy_resets_flags", "fail"),
        ("flags", "copy_loses_a_permission", "fail"),
        ("flags", "copy_changes_value", "fail"),
        ("mechanisms", "copy_drops_lists", "fail"),
        ("wrap_template", "copy_drops_lists", "fail"),
        ("unwrap_template", "copy_drops_lists", "fail"),
        # Same type and length in the nested template, so only the effect shows it.
        ("wrap_template", "copy_inverts_template", "fail"),
        ("unwrap_template", "copy_inverts_template", "fail"),
        # test_registry_decrypt_without_flag reports this code of the source key.
        ("flags", "flags_other_code", "pass"),
        ("wrap_template", "template_other_code", "xfail"),
        # Kryoptic 1.5.5: without the attributes the effect still decides.
        ("wrap_template", "nested_read_refused", "xfail"),
        ("unwrap_template", "nested_read_refused", "xfail"),
        ("wrap_template", "nested_read_refused+copy_not_enforced", "fail"),
        ("unwrap_template", "nested_read_refused+copy_not_enforced", "fail"),
        # The refusal proves nothing when an unrestricted key is refused too.
        ("flags", "use_never_works", "xfail"),
        ("mechanisms", "use_never_works", "xfail"),
        # The missing control excuses a refusal, not a copy that completes the use.
        ("flags", "use_never_works+copy_not_enforced", "fail"),
        ("mechanisms", "use_never_works+copy_not_enforced", "fail"),
        ("wrap_template", "ordinary_attribute_refused", "xfail"),
        ("flags", "ordinary_attribute_refused", "xfail"),
    ],
)
def test_copied_restriction_verdicts(restriction: str, bug: str | None, expected: str) -> None:
    token = FakeToken(*(bug.split("+") if bug else []))
    name, extra = _COPY_TESTS[restriction]
    test = getattr(access_tests.TestCopyKeepsRestrictions(), name)
    assert _outcome(test, token, *extra) == expected
    assert not token.objects, "the test left objects behind"


@pytest.mark.parametrize("restriction", ["mechanisms", "wrap_template", "unwrap_template"])
def test_copied_restriction_skips_when_the_module_has_no_such_attribute(restriction: str) -> None:
    name, extra = _COPY_TESTS[restriction]
    test = getattr(access_tests.TestCopyKeepsRestrictions(), name)
    assert_skips(test, FakeToken("lists_unknown"), *extra, match="does not know")


def test_source_refusal_code_is_reported_once_and_not_for_the_copy() -> None:
    test = access_tests.TestCopyKeepsRestrictions().test_copy_keeps_nested_template
    assert _outcome(test, FakeToken("template_other_code"), CKA_WRAP_TEMPLATE) == "xfail"
    (record,) = C.get_records()
    assert record.label == "key with CKA_WRAP_TEMPLATE: forbidden use"
    assert (record.operation, record.actual_ckr) == ("C_WrapKey", "CKR_KEY_NOT_WRAPPABLE")


# --- one attribute given twice with different values ---


_UNWRAP_CASES = (
    "conflicting values alone",
    "repeated attributes, conflict last",
    "repeated attributes, conflict first",
)


@pytest.mark.parametrize(
    ("bug", "expected", "failed_cases"),
    [
        (None, "pass", ()),
        ("unwrap_wants_template_repeated", "pass", ()),
        ("sealed_value_reads_empty", "pass", ()),
        ("unwrap_checks_first_keeps_last", "fail", _UNWRAP_CASES[1:2]),
        ("unwrap_checks_last_keeps_first", "fail", _UNWRAP_CASES[2:]),
        ("unwrap_conflict_opens_extractable", "fail", _UNWRAP_CASES),
        ("unwrap_conflict_opens_sensitive", "fail", _UNWRAP_CASES),
        ("sealed_value_reads_half", "fail", ("request without a conflict",)),
        ("unwrap_ignores_template", "fail", ("request without a conflict",)),
        ("unwrap_template_wins_silently", "xfail", ()),
        ("unwrap_conflict_other_code", "xfail", ()),
    ],
)
def test_repeated_attribute_unwrap_verdicts(
    bug: str | None, expected: str, failed_cases: tuple[str, ...]
) -> None:
    token = FakeToken(*([bug] if bug else []))
    test = template_tests.TestUnwrapTemplateRepeatedAttributes()
    assert _outcome(test.test_unwrap_template_with_repeated_attributes, token) == expected
    failed = [record.label for record in C.get_records() if record.outcome == "fail"]
    assert failed == [f"CKA_UNWRAP_TEMPLATE, {case}" for case in failed_cases]
    assert not token.objects, "the test left objects behind"


@pytest.mark.parametrize("last", [False, True])
@pytest.mark.parametrize(
    ("bug", "expected"),
    [
        (None, "pass"),
        ("create_says_sensitive_but_leaks", "fail"),
        ("create_keeps_last_value", "xfail"),
        ("create_says_sensitive_and_reads_empty", "xfail"),
        ("create_says_sensitive_and_reads_half", "fail"),
        ("create_conflict_other_code", "xfail"),
        ("create_refused", "xfail"),
    ],
)
def test_repeated_attribute_create_verdicts(bug: str | None, expected: str, last: bool) -> None:
    token = FakeToken(*([bug] if bug else []))
    test = fuzz_tests.TestDuplicateAttributes().test_create_object_with_conflicting_values
    assert _outcome(test, token, last) == expected
    assert not token.objects, "the test left objects behind"


# --- a key with CKA_DERIVE=FALSE in a derivation ---

_DERIVE_USES = ("hkdf-base-key", "concatenated-key", "hkdf-salt-key")


@pytest.mark.parametrize(
    ("bug", "base_key", "concatenated_key", "salt_key"),
    [
        (None, "pass", "pass", "pass"),
        # The standard does not name the salt key, so using it is only a note.
        ("derive_ignores_permission", "fail", "fail", "pass"),
        ("derive_calls_it_a_bad_parameter", "xfail", "pass", "pass"),
        ("derive_permission_other_code", "xfail", "xfail", "xfail"),
        ("derive_refused", "xfail", "xfail", "xfail"),
        ("derive_flag_not_kept", "xfail", "xfail", "xfail"),
        ("create_refused", "xfail", "xfail", "xfail"),
        ("salt_key_unsupported", "pass", "pass", "skip"),
    ],
)
def test_derive_permission_verdicts(
    bug: str | None, base_key: str, concatenated_key: str, salt_key: str
) -> None:
    test = object_tests.TestDerivePermission().test_key_without_derive_is_refused
    for use, expected in zip(_DERIVE_USES, (base_key, concatenated_key, salt_key), strict=True):
        C.clear()
        token = FakeToken(*([bug] if bug else []))
        if expected == "skip":
            assert_skips(test, token, use, match="does not support a salt key")
        else:
            assert _outcome(test, token, use) == expected, use
        assert not token.objects, "the test left objects behind"


def test_the_use_of_a_salt_key_without_cka_derive_is_noted() -> None:
    test = object_tests.TestDerivePermission().test_key_without_derive_is_refused
    (text,) = notes_of(test, FakeToken("derive_ignores_permission"), "hkdf-salt-key")
    assert "does not name the salt key" in text


def test_derive_permission_control_checks_the_derived_value() -> None:
    test = object_tests.TestDerivePermission().test_key_without_derive_is_refused
    assert _outcome(test, FakeToken("derive_wrong_value"), "concatenated-key") == "fail"
    assert [record.reason for record in C.get_records()] == ["wrong_result"]


class _DerivedUnreadable(FakeToken):
    """C_DeriveKey works; the keys it makes refuse to be read."""

    def __init__(self, *bugs: str, after: int) -> None:
        super().__init__(*bugs)
        self.after, self.derived = after, set()

    def C_DeriveKey(self, *args: Any) -> int:  # noqa: N802
        rv = super().C_DeriveKey(*args)
        if rv == CKR_OK:
            self.derived.add(args[-1]._obj.value)
        return rv

    def C_GetAttributeValue(self, sh: int, handle: int, tmpl: Any, count: int) -> int:  # noqa: N802
        if handle in self.derived and len(self.derived) > self.after:
            return int(CKR_KEY_HANDLE_INVALID)
        return super().C_GetAttributeValue(sh, handle, tmpl, count)


@pytest.mark.parametrize(
    ("use", "expected"),
    [("hkdf-base-key", "fail"), ("concatenated-key", "fail"), ("hkdf-salt-key", "xfail")],
)
def test_a_refused_readback_does_not_hide_a_derivation(use: str, expected: str) -> None:
    token = _DerivedUnreadable("derive_ignores_permission", after=1)
    test = object_tests.TestDerivePermission().test_key_without_derive_is_refused
    assert _outcome(test, token, use) == expected
    assert not token.objects, "the test left objects behind"


def test_a_refused_control_readback_is_not_a_clean_pass() -> None:
    test = object_tests.TestDerivePermission().test_key_without_derive_is_refused
    assert _outcome(test, _DerivedUnreadable(after=0), "concatenated-key") == "xfail"
    assert C.get_records()[-1].operation == "C_GetAttributeValue"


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
        ("close_keeps_attributes", "fail"),
        ("close_other_code", "xfail"),
        ("close_refuses_late", "xfail"),
        ("close_refused", "xfail"),
        ("second_session_refused", "skip"),
    ],
)
def test_closed_session_key_verdicts(
    monkeypatch: pytest.MonkeyPatch, bug: str | None, expected: str
) -> None:
    token = FakeToken(*([bug] if bug else []))
    assert _closed_session_outcome(monkeypatch, token) == expected


def test_closed_session_key_crash_is_a_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    assert _closed_session_outcome(monkeypatch, FakeToken(), rc=-11) == "fail"
