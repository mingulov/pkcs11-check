"""Regression tests for DES runtime reject classification."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKM_DES_CFB64,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
)
from pkcs11_check.testcases import test_des


def test_des_encrypt_key_type_inconsistent_is_xfail(monkeypatch: pytest.MonkeyPatch) -> None:
    def _encrypt_reject(*_args: Any, **_kwargs: Any) -> bytes:
        raise CkrAssertionError(
            "Unexpected CK_RV CKR_KEY_TYPE_INCONSISTENT",
            int(CKR_KEY_TYPE_INCONSISTENT),
        )

    monkeypatch.setattr(test_des, "encrypt_single", _encrypt_reject)

    with pytest.raises(pytest.xfail.Exception, match="advertised but not operational"):
        test_des._encrypt_or_xfail(object(), 1, 2, CKM_DES_CFB64, b"12345678")


@pytest.mark.parametrize(
    ("name", "mechanism"),
    [
        ("test_des_mac_sign_verify", "CKM_DES_MAC"),
        ("test_des_mac_general_sign_verify", "CKM_DES_MAC_GENERAL"),
        ("test_des_mac_different_keys", "CKM_DES_MAC"),
    ],
)
def test_a_listed_mac_that_is_refused_is_an_expected_failure(
    monkeypatch: pytest.MonkeyPatch, name: str, mechanism: str
) -> None:
    def refuse(*_args: Any, **_kwargs: Any) -> bytes:
        raise CkrAssertionError(
            "Unexpected CK_RV CKR_MECHANISM_INVALID", int(CKR_MECHANISM_INVALID)
        )

    monkeypatch.setattr(test_des, "gen_secret_key", lambda *_a: 2)
    monkeypatch.setattr(test_des, "destroy_quietly", lambda *_a: None)
    monkeypatch.setattr(test_des, "sign_single", refuse)
    session = SimpleNamespace(raw=None, sh=1, has_mechanism=lambda _name: True)
    with pytest.raises(
        pytest.xfail.Exception,
        match=f"^{mechanism} is in the mechanism list, but refused: CKR_MECHANISM_INVALID$",
    ):
        getattr(test_des.TestDESMAC(), name)(session)
