"""Answers that a probe prints before or after its call under test reach a verdict."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw import types_std as t
from pkcs11_check.testcases._probes import ffi_null_pointer as pin_probe
from pkcs11_check.testcases._probes.runner import ProbeResult
from pkcs11_check.testcases.security import test_ffi_length_boundary as length
from pkcs11_check.testcases.security import test_ffi_null_pointer as pointer
from tests._skip_assert import assert_runs, assert_xfails

NO_SKIP_OR_XFAIL = True

_RS = SimpleNamespace(has_mechanism=lambda _name: True)
_CFG = SimpleNamespace(module="module", slot=0, pin=None)


@pytest.fixture(autouse=True)
def _clean() -> None:
    classification.clear()


def _answer(monkeypatch: pytest.MonkeyPatch, module: Any, stdout: str) -> None:
    monkeypatch.setattr(module, "run_probe", lambda *_a, **_k: ProbeResult(0, stdout, ""))


def _empty_context() -> None:
    test = length.TestMlDsaExplicitEmptyContext()
    assert_runs(test.test_mldsa_verify_empty_context_nonnull_pointer, _RS, _CFG)


def test_empty_context_that_verifies_passes(monkeypatch: pytest.MonkeyPatch) -> None:
    _answer(monkeypatch, length, "init_rv=0\nverify_rv=0\n")
    _empty_context()
    assert classification.get_records() == []


@pytest.mark.parametrize("rv", [t.CKR_SIGNATURE_INVALID, t.CKR_SIGNATURE_LEN_RANGE])
def test_own_signature_rejected_with_an_empty_context_fails(
    monkeypatch: pytest.MonkeyPatch, rv: int
) -> None:
    _answer(monkeypatch, length, f"init_rv=0\nverify_rv={int(rv)}\n")
    with pytest.raises(pytest.fail.Exception, match="C_Verify"):
        _empty_context()
    (record,) = classification.get_records()
    assert (record.reason, record.kind) == ("wrong_result", "crypto")


def test_refused_or_missing_answers_with_an_empty_context(monkeypatch: pytest.MonkeyPatch) -> None:
    test = length.TestMlDsaExplicitEmptyContext()
    _answer(monkeypatch, length, f"init_rv={int(t.CKR_MECHANISM_PARAM_INVALID)}\n")
    assert_xfails(test.test_mldsa_verify_empty_context_nonnull_pointer, _RS, _CFG)
    for stdout in ("", "init_rv=0\n", "init_rv=4660\n", "init_rv=0\nverify_rv=4660\n"):
        _answer(monkeypatch, length, stdout)
        with pytest.raises(AssertionError):
            _empty_context()


def _init_pin() -> None:
    assert_runs(pointer.TestNullPinBuffer().test_init_pin_null_with_length, _CFG)


@pytest.mark.parametrize(
    ("path", "accepted"), [(0, True), (1, False)], ids=["own-pin-path", "protected-path"]
)
def test_login_without_a_pin(monkeypatch: pytest.MonkeyPatch, path: int, accepted: bool) -> None:
    monkeypatch.setattr(pointer, "_need_so_pin", lambda _config: None)
    refused = f"rv={int(t.CKR_ARGUMENTS_BAD)}\n"
    _answer(monkeypatch, pointer, f"so_login_rv=0\nprotected_path={path}\n{refused}")
    if not accepted:
        _init_pin()
        return
    with pytest.raises(pytest.fail.Exception, match="C_Login"):
        _init_pin()
    assert classification.get_records()[-1].reason == "accepted_invalid"


def test_refused_login_leaves_the_verdict_to_the_call_under_test(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(pointer, "_need_so_pin", lambda _config: None)
    login = f"so_login_rv={int(t.CKR_PIN_INCORRECT)}\n"
    _answer(monkeypatch, pointer, f"{login}rv={int(t.CKR_USER_NOT_LOGGED_IN)}\n")
    _init_pin()


def test_probe_tells_the_pin_path_after_an_accepted_login(
    capsys: pytest.CaptureFixture[str],
) -> None:
    raw = SimpleNamespace(
        C_Login=lambda *_a: 0,
        C_InitPIN=lambda *_a: int(t.CKR_ARGUMENTS_BAD),
        C_GetTokenInfo=lambda *_a: 0,
    )
    context: Any = SimpleNamespace(raw=raw, sh=1, slot_id=0)
    pin_probe._run_init_pin_null(context, {})
    assert capsys.readouterr().out.splitlines() == [
        "so_login_rv=0",
        "protected_path=0",
        f"rv={int(t.CKR_ARGUMENTS_BAD)}",
    ]
