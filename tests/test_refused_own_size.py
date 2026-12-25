# ruff: noqa: N802 - the functions of a module
"""A module that refuses a buffer of the size that it asked for contradicts itself.

``CKR_ARGUMENTS_BAD`` does not say what is wrong, so the signing recipe finds out: the same
request with a buffer of the real length works only if nothing but the size was refused.
"""

from __future__ import annotations

import ctypes
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw import recipes
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKM_ECDSA,
    CKM_EDDSA,
    CKM_SHA256_HMAC,
    CKR_ARGUMENTS_BAD,
    CKR_DATA_LEN_RANGE,
    CKR_OK,
    CKR_OPERATION_NOT_INITIALIZED,
)
from pkcs11_check.testcases import conftest, test_eddsa
from tests._scripted_objects import ObjectStore, session, through_the_call_layer


class _Signer(ObjectStore):
    """Signs with ``real`` bytes, and says ``asks`` when it is asked for the length."""

    def __init__(self, real: int, asks: int, *, code: int = int(CKR_ARGUMENTS_BAD)) -> None:
        super().__init__()
        self.real, self.asks, self.code = real, asks, code
        #: The module takes only buffers of the real length, or no data at all.
        self.takes_data = True
        self.active = False
        self.starts = 0

    def C_SignInit(self, *_args: Any) -> int:
        self.active = True
        self.starts += 1
        return int(CKR_OK)

    def C_SessionCancel(self, *_args: Any) -> int:
        self.active = False
        return int(CKR_OK)

    def C_Sign(self, _session: int, _data: Any, _size: int, out: Any, length: Any) -> int:
        if not self.active:
            return int(CKR_OPERATION_NOT_INITIALIZED)
        if not out:
            length._obj.value = self.asks
            return int(CKR_OK)
        self.active = False
        if length._obj.value != self.real or not self.takes_data:
            return self.code
        ctypes.memset(out, 7, self.real)
        length._obj.value = self.real
        return int(CKR_OK)


def _refusal(module: _Signer, mechanism: int) -> CkrAssertionError:
    raw = through_the_call_layer(module)
    with pytest.raises(CkrAssertionError) as caught:
        recipes.sign_single(raw, 1, 5, mechanism, b"data")
    assert not module.active, "an operation of the check was left active"
    return caught.value


@pytest.mark.parametrize(
    ("mechanism", "real"), [(CKM_EDDSA, 64), (CKM_EDDSA, 114), (CKM_ECDSA, 96), (CKM_ECDSA, 132)]
)
def test_a_size_that_the_module_asked_for(mechanism: int, real: int) -> None:
    exc = _refusal(_Signer(real, 144), int(mechanism))
    assert exc.rv == CKR_ARGUMENTS_BAD
    assert exc.contradicts
    assert "asked for a buffer of 144 bytes" in exc.did_before
    assert f"signed into one of {real} bytes" in exc.did_before


def test_the_verdict_names_both_sizes() -> None:
    classification.clear()
    module = _Signer(64, 144)
    with pytest.raises(pytest.fail.Exception):
        test_eddsa._sign_eddsa(session(through_the_call_layer(module)), 5, b"message")
    record = classification.get_records()[-1]
    assert (record.reason, record.outcome) == ("self_contradiction", "fail")
    assert "144 bytes" in record.summary and "64 bytes" in record.summary
    classification.clear()


def test_data_that_the_module_does_not_take() -> None:
    """Nothing shows that the size was wrong, so it stays a refusal like any other."""
    classification.clear()
    module = _Signer(64, 144)
    module.takes_data = False
    exc = _refusal(module, int(CKM_EDDSA))
    assert not exc.contradicts
    with pytest.raises(pytest.xfail.Exception):
        try:
            raise exc
        except CkrAssertionError as error:
            conftest.xfail_if_known_ckr(error, (CKR_ARGUMENTS_BAD,), "refused")
    classification.clear()


@pytest.mark.parametrize(
    ("mechanism", "code"),
    [(CKM_EDDSA, CKR_DATA_LEN_RANGE), (CKM_SHA256_HMAC, CKR_ARGUMENTS_BAD)],
)
def test_no_further_call_without_a_need(mechanism: int, code: int) -> None:
    """The code names the data, or nobody knows the real length."""
    module = _Signer(32, 144, code=int(code))
    assert not _refusal(module, int(mechanism)).contradicts
    assert module.starts == 1


def test_a_module_that_is_right() -> None:
    module = _Signer(64, 64)
    raw = through_the_call_layer(module)
    assert recipes.sign_single(raw, 1, 5, CKM_EDDSA, b"data") == b"\7" * 64
    assert module.starts == 1
