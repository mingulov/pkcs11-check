"""Negative tests must reach what they check on every token, and judge any clean code."""

from __future__ import annotations

import pytest

from pkcs11_check import classification as C  # noqa: N812 - existing classification convention
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases._probes import ckr_raw_args_bad as probe
from pkcs11_check.testcases._subprocess_preamble import wrong_pin_like
from pkcs11_check.testcases.ckr import test_ckr_raw_args_bad as parent


@pytest.mark.parametrize("pin", ["1234", "9999", "Secret-Pin", "zzz", "....", "\u00e4\u00f6", "0"])
def test_a_wrong_pin_looks_like_the_right_one(pin: str) -> None:
    right = pin.encode()
    wrong = wrong_pin_like(pin)
    assert wrong != right and len(wrong) == len(right)
    assert wrong == wrong_pin_like(right)
    if any(char.isalnum() and char.isascii() for char in pin):
        for before, after in zip(right, wrong, strict=True):
            assert chr(before).isdigit() == chr(after).isdigit()
            assert chr(before).isupper() == chr(after).isupper()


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


def test_a_crashed_probe_is_never_excused() -> None:
    with pytest.raises(pytest.fail.Exception):
        parent._assert_ok(-11, "OTHER_CKR:84\n", "", "C_WrapKey(NULL mech)")
    C.clear()
