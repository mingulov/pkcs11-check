"""Negative tests must reach what they check on every token, and judge any clean code."""

from __future__ import annotations

from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812 - existing classification convention
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases._error_tuples import NO_ROOM_RVS
from pkcs11_check.testcases._probes import ckr_raw_args_bad as probe
from pkcs11_check.testcases._subprocess_preamble import wrong_pin_like
from pkcs11_check.testcases.ckr import test_ckr_raw_args_bad as parent


@pytest.mark.parametrize(
    "pin", ["1234", "9999", "Secret-Pin", "zzz", "9999999912", "....", "\u00e4\u00f6", "0"]
)
def test_a_wrong_pin_looks_like_the_right_one(pin: str) -> None:
    right = pin.encode()
    wrong = wrong_pin_like(pin)
    assert wrong[0] != right[0] and len(wrong) == len(right)
    assert wrong == wrong_pin_like(right)
    if any(char.isalnum() and char.isascii() for char in pin):
        for before, after in zip(right, wrong, strict=True):
            assert chr(before).isdigit() == chr(after).isdigit()
            assert chr(before).isupper() == chr(after).isupper()


def test_a_wrong_pin_tells_only_the_shape_of_the_right_one() -> None:
    assert wrong_pin_like("1234") == wrong_pin_like("8071") == b"9999"
    assert wrong_pin_like("aB3!") == wrong_pin_like("xQ7?")


@pytest.mark.parametrize(
    ("flags", "spent"),
    [(0, True), (int(ck.CKF_USER_PIN_COUNT_LOW), True)]
    + [(int(flag), False) for flag in (ck.CKF_USER_PIN_FINAL_TRY, ck.CKF_USER_PIN_LOCKED)],
)
def test_the_last_try_is_not_spent_on_a_wrong_pin(flags: int, spent: bool) -> None:
    if spent:
        _guard(flags)
    else:
        with pytest.raises(pytest.skip.Exception, match="one try left|is locked"):
            _guard(flags, login=ck.CKR_PIN_LOCKED)


def _guard(*flags: int, login: int = ck.CKR_OK, info: int = ck.CKR_OK) -> None:
    """Run the guard on a token that reports ``flags`` in turn; the last ones stay."""
    from types import SimpleNamespace

    from pydantic import SecretStr

    from pkcs11_check.testcases._so_login import guard_user_lockout

    left = list(flags)

    def token_info(_slot: int, token: Any) -> int:
        token._obj.flags = left.pop(0) if len(left) > 1 else left[0]
        return int(info)

    raw = SimpleNamespace(
        C_GetTokenInfo=token_info,
        C_Logout=lambda _sh: int(ck.CKR_OK),
        C_Login=lambda *_args: int(login),
    )
    config = SimpleNamespace(pin=SecretStr("1234"))
    guard_user_lockout(SimpleNamespace(raw=raw, sh=1, slot_id=0), config)


def test_a_pin_that_is_called_locked_but_works_is_a_finding() -> None:
    """Otherwise a module that always sets the flag would hide that it accepts any PIN."""
    with pytest.raises(pytest.fail.Exception, match="CKF_USER_PIN_LOCKED"):
        _guard(int(ck.CKF_USER_PIN_LOCKED))
    _guard(int(ck.CKF_USER_PIN_LOCKED), 0)  # the login with the right PIN cleared it


def test_a_fault_in_the_check_of_a_locked_pin_is_not_skipped() -> None:
    with pytest.raises(AssertionError, match="CKR_DEVICE_ERROR"):
        _guard(int(ck.CKF_USER_PIN_LOCKED), login=ck.CKR_DEVICE_ERROR)


@pytest.mark.parametrize(
    ("code", "outcome"),
    [
        (0x1234, pytest.fail.Exception),
        (ck.CKR_DEVICE_ERROR, pytest.xfail.Exception),
        (ck.CKR_GENERAL_ERROR, pytest.xfail.Exception),
        (ck.CKR_HOST_MEMORY, pytest.xfail.Exception),
    ],
)
def test_the_refused_token_info_before_a_wrong_pin_is_judged(code: int, outcome: Any) -> None:
    """No try is spent on a token whose counter cannot be read because of a fault."""
    with pytest.raises(outcome, match="C_GetTokenInfo") as caught:
        _guard(0, info=code)
    assert type(caught.value) is outcome


def test_a_token_without_that_information_is_not_blamed() -> None:
    with pytest.raises(pytest.skip.Exception, match="tries left are not known"):
        _guard(0, info=ck.CKR_FUNCTION_NOT_SUPPORTED)


def test_without_a_pin_there_is_still_a_wrong_one() -> None:
    assert wrong_pin_like(None) and wrong_pin_like("")


def _judge(code: int, capsys: pytest.CaptureFixture[str]) -> None:
    probe._judge(code, int(ck.CKR_ARGUMENTS_BAD))
    parent._assert_ok(0, capsys.readouterr().out, "", "C_WrapKey(NULL mech)")


def test_the_expected_code_passes(capsys: pytest.CaptureFixture[str]) -> None:
    _judge(int(ck.CKR_ARGUMENTS_BAD), capsys)


@pytest.mark.parametrize(
    ("code", "outcome"),
    [
        (ck.CKR_FUNCTION_NOT_SUPPORTED, pytest.xfail.Exception),
        (ck.CKR_KEY_TYPE_INCONSISTENT, pytest.xfail.Exception),
        (ck.CKR_GENERAL_ERROR, pytest.xfail.Exception),  # a poor code for a right refusal
        (ck.CKR_OK, pytest.fail.Exception),
    ],
)
def test_another_code_is_judged_and_named(
    code: int, outcome: type[BaseException], capsys: pytest.CaptureFixture[str]
) -> None:
    C.clear()
    with pytest.raises(outcome):
        _judge(int(code), capsys)
    (record,) = C.get_records()
    C.clear()
    assert record.operation == "C_WrapKey"


@pytest.mark.parametrize("code", [ck.CKR_DEVICE_ERROR, *NO_ROOM_RVS])
def test_a_fault_of_the_module_is_no_answer(code: int, capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(AssertionError, match="fault of its own"):
        _judge(int(code), capsys)


def test_a_crashed_probe_is_never_excused() -> None:
    with pytest.raises(pytest.fail.Exception):
        parent._assert_ok(-11, "OTHER_CKR:84\n", "", "C_WrapKey(NULL mech)")
    C.clear()
