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
from pkcs11_check.testcases._probes import ckr_raw_buffer as buffer_probe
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
