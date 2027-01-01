"""CKR_MECHANISM_INVALID for a mechanism that CKA_ALLOWED_MECHANISMS of the key does not name."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKR_DEVICE_ERROR,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_MECHANISM_INVALID,
)
from pkcs11_check.testcases import _allowed_mechanisms
from pkcs11_check.testcases._block_cipher import AES_ECB

_RS: Any = SimpleNamespace(raw=object(), sh=1)


@pytest.mark.parametrize(
    ("rv", "works", "shown"),
    [
        (CKR_KEY_FUNCTION_NOT_PERMITTED, False, True),
        (CKR_MECHANISM_INVALID, True, True),
        (CKR_MECHANISM_INVALID, False, False),  # the token has it for no key
        (CKR_DEVICE_ERROR, True, False),
        (None, True, False),
    ],
)
def test_the_list_of_the_key_is_the_reason(
    monkeypatch: pytest.MonkeyPatch, rv: int | None, works: bool, shown: bool
) -> None:
    destroyed: list[int] = []

    def encrypt(*_args: Any, **_more: Any) -> bytes:
        if not works:
            raise CkrAssertionError("", int(CKR_MECHANISM_INVALID), "C_EncryptInit")
        return bytes(16)

    monkeypatch.setattr(_allowed_mechanisms, "gen_aes_key", lambda *_a, **_k: 7)
    monkeypatch.setattr(_allowed_mechanisms, "encrypt_single", encrypt)
    monkeypatch.setattr(
        _allowed_mechanisms, "destroy_quietly", lambda _raw, _sh, key: destroyed.append(key)
    )
    assert _allowed_mechanisms.refused_by_the_list(_RS, rv, AES_ECB) is shown
    assert destroyed == ([7] if rv == CKR_MECHANISM_INVALID else [])
