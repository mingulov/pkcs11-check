"""A module may refuse a wrong request with each code that the standard has for it."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name
from pkcs11_check.testcases._error_tuples import Exactly, fits
from pkcs11_check.testcases._probes.runner import ProbeResult
from pkcs11_check.testcases.ckr._ckr_spec import CKR_DECRYPT, CKR_SIGN, assert_ckr
from pkcs11_check.testcases.conftest import classify_negative_rv, reject_or_classify
from pkcs11_check.testcases.security import test_recover_length_boundary as recover_length

ARGUMENTS, PARAMETER = ck.CKR_ARGUMENTS_BAD, ck.CKR_MECHANISM_PARAM_INVALID

_FITS = [
    (ARGUMENTS, (PARAMETER,)),
    (ARGUMENTS, (ck.CKR_PUBLIC_KEY_INVALID, PARAMETER)),
    (ARGUMENTS, (ck.CKR_DATA_LEN_RANGE,)),
    (ck.CKR_DATA_INVALID, (ck.CKR_DATA_LEN_RANGE,)),
    (ck.CKR_DATA_LEN_RANGE, (ck.CKR_DATA_INVALID,)),
    (ck.CKR_ENCRYPTED_DATA_INVALID, (ck.CKR_ENCRYPTED_DATA_LEN_RANGE,)),
    (ck.CKR_WRAPPED_KEY_LEN_RANGE, (ck.CKR_WRAPPED_KEY_INVALID,)),
]
_STAYS = [
    (ARGUMENTS, (ck.CKR_SIGNATURE_INVALID,)),
    (ARGUMENTS, (ck.CKR_SIGNATURE_LEN_RANGE, ck.CKR_DATA_LEN_RANGE)),
    (ARGUMENTS, (ck.CKR_ENCRYPTED_DATA_INVALID, ck.CKR_ENCRYPTED_DATA_LEN_RANGE)),
    (ARGUMENTS, (ck.CKR_AEAD_DECRYPT_FAILED, PARAMETER)),
    (ARGUMENTS, (ck.CKR_KEY_TYPE_INCONSISTENT,)),
    (ARGUMENTS, (ck.CKR_PUBLIC_KEY_INVALID,)),
    (ARGUMENTS, Exactly((ck.CKR_DATA_LEN_RANGE,))),
    (ck.CKR_DATA_INVALID, Exactly((ck.CKR_DATA_LEN_RANGE,))),
    (ck.CKR_GENERAL_ERROR, (PARAMETER,)),
    (ck.CKR_FUNCTION_FAILED, (PARAMETER,)),
    (ck.CKR_MECHANISM_INVALID, (PARAMETER,)),
    (ck.CKR_DATA_INVALID, (PARAMETER,)),
    (ck.CKR_SIGNATURE_INVALID, (ck.CKR_SIGNATURE_LEN_RANGE,)),
]


def _name(value: Any) -> str:
    return "-".join(map(ckr_name, value)) if isinstance(value, tuple) else ckr_name(value)


def _judge(rv: int, expected: tuple[Any, ...]) -> None:
    """Both forms of the shared rule give the same verdict."""
    ends = []
    for judge in (
        lambda: classify_negative_rv(rv, expected, label="a wrong request"),
        lambda: reject_or_classify(
            CkrAssertionError("refused", rv), expected, label="a wrong request"
        ),
    ):
        try:
            judge()
        except pytest.xfail.Exception as end:
            ends.append(str(end))
    assert len(ends) in (0, 2)
    if ends:
        pytest.xfail(ends[0])


@pytest.mark.parametrize(("rv", "expected"), _FITS, ids=_name)
def test_a_code_with_the_same_meaning_is_right(rv: int, expected: tuple[Any, ...]) -> None:
    assert fits(rv, expected)
    _judge(rv, expected)


@pytest.mark.parametrize(("rv", "expected"), _STAYS, ids=_name)
def test_a_code_with_another_meaning_stays_a_deviation(rv: int, expected: tuple[Any, ...]) -> None:
    assert not fits(rv, expected)
    with pytest.raises(pytest.xfail.Exception, match=ckr_name(rv)):
        _judge(rv, expected)


@pytest.mark.parametrize(
    ("table", "condition", "rv", "right"),
    [
        (CKR_SIGN, "mechanism_param_invalid", ARGUMENTS, True),
        (CKR_SIGN, "mechanism_param_invalid", ck.CKR_GENERAL_ERROR, False),
        (CKR_SIGN, "mechanism_param_invalid", ck.CKR_FUNCTION_FAILED, False),
        (CKR_DECRYPT, "encrypted_data_len_range", ck.CKR_ENCRYPTED_DATA_INVALID, True),
        (CKR_DECRYPT, "encrypted_data_len_range", ARGUMENTS, False),
    ],
)
def test_the_table_has_the_same_rule(table: Any, condition: str, rv: int, right: bool) -> None:
    entry = next(each for key, each in table.items() if condition in str(key))
    if right:
        assert_ckr(entry, int(rv), strict=False)
    else:
        with pytest.raises(pytest.xfail.Exception):
            assert_ckr(entry, int(rv), strict=False)


def test_an_accepted_request_still_fails() -> None:
    with pytest.raises(pytest.fail.Exception):
        classify_negative_rv(int(ck.CKR_OK), (PARAMETER,), label="a wrong request")
    with pytest.raises(pytest.fail.Exception):
        reject_or_classify(None, (PARAMETER,), label="a wrong request")


@pytest.mark.parametrize("wrong", ["data", "signature", "output"])
@pytest.mark.parametrize(("rv", "right"), [(ARGUMENTS, True), (ck.CKR_GENERAL_ERROR, False)])
def test_a_length_that_the_memory_does_not_have(
    monkeypatch: pytest.MonkeyPatch, wrong: str, rv: int, right: bool
) -> None:
    answer = ProbeResult(0, f"INIT_RV:0\nCKR:{int(rv)}\n", "")
    monkeypatch.setattr(recover_length, "run_probe", lambda *_args, **_kwargs: answer)
    rs = SimpleNamespace(has_mechanism=lambda _name: True)
    config = SimpleNamespace(module="module", slot=0, pin=None)
    given = recover_length.TestRecoverInputLengthBoundary()
    room = recover_length.TestRecoverOutputLengthBoundary()
    probe: Any = {
        "data": lambda: given.test_sign_recover_huge_data_len_does_not_crash(rs, config, 1 << 63),
        "signature": lambda: given.test_verify_recover_huge_signature_len_does_not_crash(
            rs, config, 1 << 63
        ),
        "output": lambda: room.test_verify_recover_inflated_pul_data_len_does_not_crash(rs, config),
    }[wrong]
    if right:
        probe()
    else:
        with pytest.raises(pytest.xfail.Exception):
            probe()
