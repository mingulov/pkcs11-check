"""Login user name: a correct and a wrong fake module."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKR_DEVICE_ERROR,
    CKR_OPERATION_NOT_INITIALIZED,
)
from pkcs11_check.testcases import (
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
    rs = SimpleNamespace(raw=SimpleNamespace(C_LoginUser=None), sh=1)
    test_v30_session.TestLoginUserWithNameRecipe().test_login_user_with_name_nonempty_username(
        rs, SimpleNamespace(pin=None)
    )


def test_login_user_name_clean_refusal_is_xfail(monkeypatch: pytest.MonkeyPatch) -> None:
    assert_xfails(_login, monkeypatch, CKR_OPERATION_NOT_INITIALIZED)


def test_login_user_name_device_error_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(CkrAssertionError):
        _login(monkeypatch, CKR_DEVICE_ERROR)
