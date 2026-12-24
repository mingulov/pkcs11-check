"""Login user name: a correct and a wrong fake module."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKR_ARGUMENTS_BAD,
    CKR_DEVICE_ERROR,
    CKR_OK,
    CKR_OPERATION_NOT_INITIALIZED,
)
from pkcs11_check.testcases import (
    _login_state,
    test_v30_session,
)
from tests._skip_assert import assert_xfails


def _refused(rv: int, operation: str) -> CkrAssertionError:
    return CkrAssertionError(f"{operation} refused", int(rv), operation)


# --- C_LoginUser with a user name ---


def _login(monkeypatch: pytest.MonkeyPatch, rv: int) -> None:
    def login_user_with_name(*_a: Any, **_k: Any) -> None:
        raise _refused(rv, "C_LoginUser")

    monkeypatch.setattr(test_v30_session, "login_user_with_name", login_user_with_name)
    raw = SimpleNamespace(
        C_LoginUser=None, C_Logout=lambda _sh: CKR_OK, C_GetTokenInfo=lambda *_a: CKR_ARGUMENTS_BAD
    )
    monkeypatch.setattr(_login_state, "login_user", lambda *_a: None)
    rs = SimpleNamespace(raw=raw, sh=1, slot_id=0)
    test_v30_session.TestLoginUserWithNameRecipe().test_login_user_with_name_nonempty_username(
        rs, SimpleNamespace(pin=SimpleNamespace(get_secret_value=lambda: "1234"))
    )


def test_login_user_name_clean_refusal_is_xfail(monkeypatch: pytest.MonkeyPatch) -> None:
    assert_xfails(_login, monkeypatch, CKR_OPERATION_NOT_INITIALIZED)


def test_login_user_name_device_error_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(CkrAssertionError):
        _login(monkeypatch, CKR_DEVICE_ERROR)
