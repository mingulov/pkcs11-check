"""Token cert write protected: a correct and a wrong fake module."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKF_WRITE_PROTECTED,
    CKR_OK,
    CKR_TOKEN_WRITE_PROTECTED,
)
from pkcs11_check.testcases.x509 import test_cert_storage
from tests._skip_assert import assert_skips


def _refused(rv: int, operation: str) -> CkrAssertionError:
    return CkrAssertionError(f"{operation} refused", int(rv), operation)


# --- token certificate on a write-protected token ---


def _cert_rs(flags: int) -> SimpleNamespace:
    def token_info(_slot: int, info: Any) -> int:
        info._obj.flags = flags
        return int(CKR_OK)

    return SimpleNamespace(raw=SimpleNamespace(C_GetTokenInfo=token_info), sh=1, slot_id=1)


def _store_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_a: Any) -> Any:
        raise _refused(CKR_TOKEN_WRITE_PROTECTED, "C_CreateObject")

    monkeypatch.setattr(test_cert_storage, "attempt_store_cert", refuse)


@pytest.mark.parametrize(
    ("flags", "token_object", "skips"),
    [
        (int(CKF_WRITE_PROTECTED), True, True),
        (0, True, False),
        (int(CKF_WRITE_PROTECTED), False, False),
    ],
    ids=["declared-read-only", "writable-token-refuses", "session-object-refused"],
)
def test_token_cert_on_write_protected_token(
    monkeypatch: pytest.MonkeyPatch, flags: int, token_object: bool, skips: bool
) -> None:
    from pkcs11_check.raw.types_std import CKA_TOKEN

    _store_refused(monkeypatch)
    args = (_cert_rs(flags), "full", {CKA_TOKEN: token_object})
    if skips:
        assert_skips(test_cert_storage.test_cert_storage_template, *args, match="write-protected")
    else:
        with pytest.raises(CkrAssertionError):
            test_cert_storage.test_cert_storage_template(*args)
