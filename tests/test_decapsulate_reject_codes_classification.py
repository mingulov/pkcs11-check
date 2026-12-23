"""Every C_DecapsulateKey bad-ciphertext check takes the codes of section 5.18.9."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKR_ARGUMENTS_BAD,
    CKR_ENCRYPTED_DATA_INVALID,
    CKR_ENCRYPTED_DATA_LEN_RANGE,
    CKR_OK,
    CKR_WRAPPED_KEY_INVALID,
    CKR_WRAPPED_KEY_LEN_RANGE,
)
from pkcs11_check.testcases import test_kem
from pkcs11_check.testcases._error_tuples import DECAPSULATE_BAD_CIPHERTEXT_RVS
from pkcs11_check.testcases.ckr._ckr_spec import assert_ckr
from pkcs11_check.testcases.ckr._ckr_spec_tables import CKR_KEM

NO_SKIP_OR_XFAIL = True

_LISTED = [CKR_WRAPPED_KEY_LEN_RANGE, CKR_WRAPPED_KEY_INVALID, CKR_ARGUMENTS_BAD]
_UNLISTED = [CKR_ENCRYPTED_DATA_LEN_RANGE, CKR_ENCRYPTED_DATA_INVALID]


def _invalid_length(monkeypatch: pytest.MonkeyPatch, rv: int) -> None:
    monkeypatch.setattr(test_kem, "_skip_if_no_ml_kem", lambda _rs: None)
    monkeypatch.setattr(test_kem, "_generate_ml_kem_keypair", lambda _rs: (1, 2))
    monkeypatch.setattr(test_kem, "_encapsulate_ml_kem_or_xfail", lambda *_a: (3, b"\x22" * 1088))
    monkeypatch.setattr(test_kem, "destroy_quietly", lambda *_a: None)
    rs = SimpleNamespace(raw=SimpleNamespace(C_DecapsulateKey=lambda *_a: int(rv)), sh=1)
    test_kem.TestMLKEMNegative().test_decapsulate_invalid_ciphertext_length(rs)


def _wrong_key(monkeypatch: pytest.MonkeyPatch, rv: int) -> None:
    def refuse(*_a: Any, **_k: Any) -> int:
        raise CkrAssertionError("refused", int(rv))

    monkeypatch.setattr(test_kem, "_skip_if_no_ml_kem", lambda _rs: None)
    monkeypatch.setattr(test_kem, "_generate_ml_kem_keypair", lambda _rs: (1, 2))
    monkeypatch.setattr(test_kem, "_encapsulate_ml_kem_or_xfail", lambda *_a: (3, b"\x22"))
    monkeypatch.setattr(test_kem, "decapsulate_key", refuse)
    monkeypatch.setattr(test_kem, "destroy_quietly", lambda *_a: None)
    rs = SimpleNamespace(raw=object(), sh=1)
    test_kem.TestMLKEMEncapsulateDecapsulate().test_decapsulate_with_wrong_key_fails_or_differs(rs)


def _garbage(_monkeypatch: pytest.MonkeyPatch, rv: int) -> None:
    assert_ckr(CKR_KEM["decap_ciphertext_invalid"], int(rv), False)


_CHECKS = pytest.mark.parametrize("check", [_invalid_length, _wrong_key, _garbage])


@_CHECKS
@pytest.mark.parametrize("rv", _LISTED)
def test_a_listed_code_passes(monkeypatch: pytest.MonkeyPatch, check: Any, rv: int) -> None:
    classification.clear()
    check(monkeypatch, rv)
    assert classification.get_records() == []


@_CHECKS
@pytest.mark.parametrize("rv", _UNLISTED)
def test_an_unlisted_code_is_visible(monkeypatch: pytest.MonkeyPatch, check: Any, rv: int) -> None:
    classification.clear()
    with pytest.raises(pytest.xfail.Exception):
        check(monkeypatch, rv)
    assert classification.get_records()[-1].reason == "nonspec_reject"


def test_an_accepted_short_ciphertext_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    classification.clear()
    with pytest.raises(pytest.fail.Exception):
        _invalid_length(monkeypatch, CKR_OK)


def test_the_shared_codes() -> None:
    assert sorted(DECAPSULATE_BAD_CIPHERTEXT_RVS) == sorted(_LISTED)
