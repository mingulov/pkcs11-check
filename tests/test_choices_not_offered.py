"""A refusal of something that the token never offered is a skip that names it.

PKCS#11 has no flag for a curve or for a function that derives a key, so a module can only say it
when it is asked. For both the standard has a code that says just that.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases import test_ec_known_answers as known
from pkcs11_check.testcases import test_session_state_machine as state_machine
from tests.test_forbidden_changes_that_happen import _CONFIG, Module, _fresh, _session, outcome

__all__ = ["_fresh"]

SESSION: Any = SimpleNamespace(raw=None, sh=1, has_mechanism=lambda *_: True)
ROW = known.acvp_selection("ecdh_cofactor")[0]


def _refused(code: int, function: str) -> CkrAssertionError:
    exc = CkrAssertionError("refused", int(code), function)
    exc.wanted_ok = True
    return exc


def _ecdh(monkeypatch: pytest.MonkeyPatch, kdf: int, refusal: CkrAssertionError) -> None:
    """Run the test of the function ``kdf`` with a module that ends it with ``refusal``."""

    def derive(*_args: Any, **_more: Any) -> int:
        raise refusal

    monkeypatch.setattr(known, "_import_private", lambda *_: 7)
    monkeypatch.setattr(known, "destroy_quietly", lambda *_: None)
    monkeypatch.setattr(known, "derive_key", derive)
    _, function, hash_alg = next(row for row in known.KDFS if row[0] == kdf)
    known.test_ecdh_with_a_key_derivation_function(SESSION, None, "3.2", kdf, function, hash_alg)


@pytest.mark.parametrize("code", [ck.CKR_MECHANISM_PARAM_INVALID, ck.CKR_ARGUMENTS_BAD])
@pytest.mark.parametrize("kdf", [ck.CKD_SHA1_KDF, ck.CKD_SHA3_256_KDF_SP800])
def test_a_function_that_the_module_does_not_take_is_a_skip(
    monkeypatch: pytest.MonkeyPatch, kdf: int, code: int
) -> None:
    """Which values of a parameter are supported can vary from token to token (v3.2, 5.1.6)."""
    with pytest.raises(pytest.skip.Exception, match=str(kdf)) as skipped:
        _ecdh(monkeypatch, kdf, _refused(code, "C_DeriveKey"))
    assert str(code) in str(skipped.value)


@pytest.mark.parametrize(
    "code",
    [ck.CKR_MECHANISM_INVALID, ck.CKR_FUNCTION_FAILED, ck.CKR_GENERAL_ERROR],
)
def test_another_code_for_a_function_stays_an_expected_failure(
    monkeypatch: pytest.MonkeyPatch, code: int
) -> None:
    with pytest.raises(pytest.xfail.Exception):
        _ecdh(monkeypatch, ck.CKD_SHA256_KDF, _refused(code, "C_DeriveKey"))


def test_a_function_that_worked_before_is_no_skip(monkeypatch: pytest.MonkeyPatch) -> None:
    refusal = _refused(ck.CKR_MECHANISM_PARAM_INVALID, "C_DeriveKey")
    refusal.accepted_before = True
    assert outcome(lambda: _ecdh(monkeypatch, ck.CKD_SHA256_KDF, refusal)) != "skip"


def test_the_plain_shared_secret_is_no_choice(monkeypatch: pytest.MonkeyPatch) -> None:
    """Each module with the mechanism has to give it, so its refusal is not excused."""
    refusal = _refused(ck.CKR_MECHANISM_PARAM_INVALID, "C_DeriveKey")

    def derive(*_args: Any, **_more: Any) -> int:
        raise refusal

    monkeypatch.setattr(known, "_import_private", lambda *_: 7)
    monkeypatch.setattr(known, "destroy_quietly", lambda *_: None)
    monkeypatch.setattr(known, "derive_key", derive)
    with pytest.raises(pytest.xfail.Exception):
        known.test_cofactor_ecdh_on_a_prime_curve(SESSION, None, "secp256r1")


def _binary_curve(monkeypatch: pytest.MonkeyPatch, code: int) -> None:
    def refuse(*_args: Any, **_more: Any) -> int:
        raise _refused(code, "C_CreateObject")

    monkeypatch.setattr(known, "provision_ec_private_key", refuse)
    known.test_cofactor_ecdh_on_a_curve_with_the_cofactor_2(SESSION, None, ROW)


def test_a_binary_curve_that_the_module_does_not_have(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(pytest.skip.Exception, match="CKR_CURVE_NOT_SUPPORTED"):
        _binary_curve(monkeypatch, ck.CKR_CURVE_NOT_SUPPORTED)


@pytest.mark.parametrize("code", [ck.CKR_ATTRIBUTE_VALUE_INVALID, ck.CKR_TEMPLATE_INCONSISTENT])
def test_another_code_for_a_curve_is_left_to_the_common_rule(
    monkeypatch: pytest.MonkeyPatch, code: int
) -> None:
    with pytest.raises(CkrAssertionError):
        _binary_curve(monkeypatch, code)


@pytest.mark.parametrize("listed", [True, False])
@pytest.mark.parametrize("code", [ck.CKR_MECHANISM_INVALID, ck.CKR_FUNCTION_FAILED])
def test_a_token_without_the_generator_is_not_called_inoperative(code: int, listed: bool) -> None:
    """The test of read-only sessions generates an AES key, which not every token does."""
    rs = _session(Module(int(code)))
    rs.has_mechanism = lambda name: listed or name != "AES_KEY_GEN"
    check = state_machine.TestROvsRWSessionState().test_ro_session_cannot_create_token_objects
    assert outcome(lambda: check(rs, _CONFIG)) == ("xfail" if listed else "skip")


@pytest.mark.parametrize("code", [ck.CKR_DEVICE_ERROR, ck.CKR_GENERAL_ERROR])
def test_an_error_is_no_answer_about_the_generator(code: int) -> None:
    rs = _session(Module(int(code)))
    rs.has_mechanism = lambda _name: False
    check = state_machine.TestROvsRWSessionState().test_ro_session_cannot_create_token_objects
    assert outcome(lambda: check(rs, _CONFIG)) != "skip"


def test_a_token_object_made_on_a_read_only_session_fails_without_the_generator() -> None:
    rs = _session(Module(int(ck.CKR_FUNCTION_FAILED), done=True))
    rs.has_mechanism = lambda _name: False
    check = state_machine.TestROvsRWSessionState().test_ro_session_cannot_create_token_objects
    assert outcome(lambda: check(rs, _CONFIG)) == "fail"
