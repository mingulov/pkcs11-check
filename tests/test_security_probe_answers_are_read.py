"""Answers that a probe prints before or after its call under test reach a verdict."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any, cast

import pytest
from pydantic import SecretStr

from pkcs11_check import classification
from pkcs11_check.raw import types_std as t
from pkcs11_check.testcases import _changed_pin
from pkcs11_check.testcases._probes import ffi_null_pointer as pin_probe
from pkcs11_check.testcases._probes import secret_key_value_len as value_len_probe
from pkcs11_check.testcases._probes.runner import ProbeResult
from pkcs11_check.testcases.security import test_ffi_length_boundary as length
from pkcs11_check.testcases.security import test_ffi_null_pointer as pointer
from pkcs11_check.testcases.security import test_secret_key_value_len as value_len
from tests._skip_assert import assert_runs, assert_skips, assert_xfails

NO_SKIP_OR_XFAIL = True

_RS = SimpleNamespace(has_mechanism=lambda _name: True)
_CFG = SimpleNamespace(module="module", slot=0, pin=None)
_WITH_PIN = SimpleNamespace(module="module", slot=0, pin=SecretStr("1234"))
_LOGINS = "user_login_after=0\nlogins_done=1\n"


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
    assert_runs(pointer.TestNullPinBuffer().test_init_pin_null_with_length, _WITH_PIN)


@pytest.mark.parametrize(
    ("path", "accepted"), [(0, True), (1, False)], ids=["own-pin-path", "protected-path"]
)
def test_login_without_a_pin(monkeypatch: pytest.MonkeyPatch, path: int, accepted: bool) -> None:
    monkeypatch.setattr(pointer, "_need_so_pin", lambda _config: None)
    refused = f"rv={int(t.CKR_ARGUMENTS_BAD)}\n"
    answer = f"so_login_rv=0\nprotected_path={path}\n{refused}{_LOGINS}"
    _answer(monkeypatch, _changed_pin, answer)
    if not accepted:
        _init_pin()
        return
    with pytest.raises(pytest.fail.Exception, match="C_Login"):
        _init_pin()
    assert classification.get_records()[-1].reason == "accepted_invalid"


@pytest.mark.parametrize("so_pin", [None, ""])
def test_no_login_without_a_pin_is_judged_when_the_so_pin_is_empty(
    monkeypatch: pytest.MonkeyPatch, so_pin: str | None
) -> None:
    """C_Login(CKU_SO, NULL, 0) is the right login for an empty SO PIN: nothing is sent."""
    monkeypatch.setattr(_changed_pin, "run_probe", lambda *_a, **_k: pytest.fail("a probe ran"))
    config = SimpleNamespace(module="module", slot=0, pin=SecretStr("1234"), so_pin=so_pin)
    assert_skips(pointer.TestNullPinBuffer().test_init_pin_null_with_length, config)


def test_refused_login_leaves_the_verdict_to_the_call_under_test(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The login without a PIN is refused, as it must be. The officer has logged in before."""
    monkeypatch.setattr(pointer, "_need_so_pin", lambda _config: None)
    login = f"so_login_rv={int(t.CKR_PIN_INCORRECT)}\n"
    answer = f"{login}rv={int(t.CKR_ARGUMENTS_BAD)}\n{_LOGINS}"
    _answer(monkeypatch, _changed_pin, answer)
    _init_pin()


def test_probe_tells_the_pin_path_after_an_accepted_login(
    capsys: pytest.CaptureFixture[str],
) -> None:
    raw = SimpleNamespace(
        C_Login=lambda *_a: 0,
        C_Logout=lambda *_a: 0,
        C_InitPIN=lambda *_a: int(t.CKR_ARGUMENTS_BAD),
        C_GetTokenInfo=lambda *_a: 0,
    )
    context: Any = SimpleNamespace(raw=raw, sh=1, slot_id=0)
    pin_probe._run_init_pin_null(context, {})
    assert capsys.readouterr().out.splitlines() == [
        "so_login_rv=0",
        "protected_path=0",
        f"rv={int(t.CKR_ARGUMENTS_BAD)}",
        "logins_done=1",
    ]


def _value_len(case: str) -> None:
    existing = value_len.TestExistingSecretKeyValueLen()
    if case == "copy":
        existing.test_copy_secret_key_with_oversized_value_len_does_not_crash(_CFG)
    elif case == "set":
        existing.test_set_secret_key_oversized_value_len_does_not_crash(_CFG)
    elif case == "digest":
        digest = value_len.TestDigestKeySecretKeyValueLen()
        digest.test_digest_key_after_oversized_value_len_import_does_not_crash(
            _RS, _CFG, cast(Any, None)
        )
    elif case == "unwrap":
        unwrap = value_len.TestUnwrapSecretKeyValueLen()
        unwrap.test_aes_ecb_unwrap_oversized_value_len_does_not_crash(_RS, _CFG)
    else:
        size = 255 * 32 if case == "derive-max" else value_len._ULONG_MAX
        derive = value_len.TestDeriveKeySecretKeyValueLen()
        derive.test_hkdf_derive_max_output_value_len_does_not_crash(_RS, _CFG, size)


_CASES = ("copy", "set", "digest", "unwrap", "derive-max", "derive-impossible")


@pytest.mark.parametrize("case", _CASES)
def test_impossible_key_length_refused(monkeypatch: pytest.MonkeyPatch, case: str) -> None:
    _answer(monkeypatch, value_len, f"TARGET_RV:0x{int(t.CKR_ATTRIBUTE_VALUE_INVALID):08x}\n")
    assert_runs(_value_len, case)
    assert classification.get_records() == []


@pytest.mark.parametrize("case", _CASES)
def test_error_of_the_module_for_an_impossible_key_length(
    monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    _answer(monkeypatch, value_len, f"TARGET_RV:0x{int(t.CKR_DEVICE_ERROR):08x}\n")
    assert_xfails(_value_len, case)
    for stdout in ("TARGET_RV:0x00001234\n", ""):
        _answer(monkeypatch, value_len, stdout)
        with pytest.raises((AssertionError, pytest.fail.Exception)):
            _value_len(case)


@pytest.mark.parametrize("case", _CASES)
def test_impossible_key_length_accepted(monkeypatch: pytest.MonkeyPatch, case: str) -> None:
    """A key that can exist passes. No module can give 2**32 - 1 bytes of HKDF output."""
    _answer(monkeypatch, value_len, "TARGET_RV:0x00000000\n")
    if case != "derive-impossible":
        assert_runs(_value_len, case)
        return
    with pytest.raises(pytest.fail.Exception):
        _value_len(case)
    assert classification.get_records()[-1].reason == "accepted_invalid"


def test_wrong_digest_of_an_accepted_key_is_a_wrong_result(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The probe reports it as a finding, and the parent takes the finding."""

    class Module:
        def available_function_names(self) -> set[str]:
            return {"C_DigestKey"}

        def C_CreateObject(self, _sh: int, _attrs: Any, _count: int, handle: Any) -> int:  # noqa: N802
            handle._obj.value = 5
            return 0

        def C_GetAttributeValue(self, *_args: Any) -> int:  # noqa: N802
            return int(t.CKR_ATTRIBUTE_SENSITIVE)

        def C_DigestFinal(self, _sh: int, out: Any, size: Any) -> int:  # noqa: N802
            if out is not None and self.final:
                return self.final
            size._obj.value = 32
            return 0

        def __init__(self, final: int = 0) -> None:
            self.final = final
            self.C_DigestInit = self.C_DigestKey = self.C_DestroyObject = lambda *_a: 0

    def run(final: int = 0) -> str:
        context: Any = SimpleNamespace(raw=Module(final), sh=1)
        value_len_probe._run_digest_key(context, {})
        return capsys.readouterr().out

    _answer(monkeypatch, value_len, run())
    with pytest.raises(pytest.fail.Exception):
        _value_len("digest")
    (record,) = classification.get_records()
    assert (record.reason, record.kind) == ("wrong_result", "crypto")
    assert (record.operation, record.mechanism) == ("C_DigestKey", "CKM_SHA256")

    classification.clear()
    _answer(monkeypatch, value_len, run(int(t.CKR_DEVICE_ERROR)))
    with pytest.raises((AssertionError, pytest.xfail.Exception)) as caught:
        _value_len("digest")
    assert "C_DigestFinal" in str(caught.value)
