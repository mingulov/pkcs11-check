"""One shared reject set for user-sets-TRUSTED refusals (fw#124).

A USER session may not set CKA_TRUSTED (SO-only). Both TRUSTED tests must
accept the same boundary refusals -- notably CKR_ATTRIBUTE_READ_ONLY, the
code for "may not be set by the application". The shared core lives in
conftest (single owner); each test keeps its path-specific extras.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest
from _pytest.outcomes import Failed, XFailed

from pkcs11_check import classification
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKR_ATTRIBUTE_READ_ONLY,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_OK,
)


@pytest.fixture(autouse=True)
def _isolated() -> Any:
    classification.clear()
    yield
    classification.clear()


def _refuse(rv: int):  # type: ignore[no-untyped-def]
    def _raise(*args: Any, **kwargs: Any) -> Any:
        raise CkrAssertionError(f"refused: {rv:#x}", int(rv))

    return _raise


def _assert_passes(fn: Any, *args: Any) -> None:
    """Run fn: xfail/fail outcomes become hard failures (must truly pass)."""
    try:
        fn(*args)
    except XFailed as exc:
        pytest.fail(f"expected pass, got xfail: {exc}")
    except Failed as exc:
        pytest.fail(f"expected pass, got fail: {exc}")


def _cve_rs() -> Any:
    """A session of a module that takes every import the test does not script."""
    taken = {"C_CreateObject": lambda *_a: int(CKR_OK), "C_DestroyObject": lambda *_a: int(CKR_OK)}
    return SimpleNamespace(raw=SimpleNamespace(**taken), sh=1)


def test_trusted_data_object_accepts_read_only(monkeypatch: pytest.MonkeyPatch) -> None:
    """fw#124: READ_ONLY refusal on the CVE path passes (was xfail)."""
    from pkcs11_check.testcases.security import test_cve_regression as cve

    monkeypatch.setattr(cve, "skip_unless_create_object_supported", lambda *_a: None)
    monkeypatch.setattr(cve, "create_object", _refuse(int(CKR_ATTRIBUTE_READ_ONLY)))
    monkeypatch.setattr(cve, "destroy_quietly", lambda *_a: None)
    _assert_passes(cve.TestCKATrusted().test_create_trusted_data_object, _cve_rs())
    assert classification.get_records() == []


def test_trusted_data_object_accepts_action_prohibited(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """fw#124: ACTION_PROHIBITED on the CVE path passes (specific refusal)."""
    from pkcs11_check.raw.types_std import CKR_ACTION_PROHIBITED
    from pkcs11_check.testcases.security import test_cve_regression as cve

    monkeypatch.setattr(cve, "skip_unless_create_object_supported", lambda *_a: None)
    monkeypatch.setattr(cve, "create_object", _refuse(int(CKR_ACTION_PROHIBITED)))
    monkeypatch.setattr(cve, "destroy_quietly", lambda *_a: None)
    _assert_passes(cve.TestCKATrusted().test_create_trusted_data_object, _cve_rs())


def test_trusted_data_object_keeps_path_extras(monkeypatch: pytest.MonkeyPatch) -> None:
    """fw#124 pin: FUNCTION_FAILED stays accepted on the CreateObject path."""
    from pkcs11_check.testcases.security import test_cve_regression as cve

    monkeypatch.setattr(cve, "skip_unless_create_object_supported", lambda *_a: None)
    monkeypatch.setattr(cve, "create_object", _refuse(int(CKR_FUNCTION_FAILED)))
    monkeypatch.setattr(cve, "destroy_quietly", lambda *_a: None)
    _assert_passes(cve.TestCKATrusted().test_create_trusted_data_object, _cve_rs())


def test_trusted_data_object_other_codes_still_xfail(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """fw#124 pin: codes outside the set still xfail; acceptance still fails."""
    from pkcs11_check.testcases.security import test_cve_regression as cve

    monkeypatch.setattr(cve, "skip_unless_create_object_supported", lambda *_a: None)
    monkeypatch.setattr(cve, "create_object", _refuse(int(CKR_DEVICE_ERROR)))
    monkeypatch.setattr(cve, "destroy_quietly", lambda *_a: None)
    with pytest.raises(XFailed):
        cve.TestCKATrusted().test_create_trusted_data_object(_cve_rs())

    monkeypatch.setattr(cve, "create_object", lambda *_a: 55)
    with pytest.raises(Failed):
        cve.TestCKATrusted().test_create_trusted_data_object(_cve_rs())


def test_trusted_sets_share_one_core() -> None:
    """fw#124: all TRUSTED sets equal core + exact documented extras."""
    from pkcs11_check.raw.types_std import (
        CKR_ARGUMENTS_BAD,
        CKR_FUNCTION_FAILED,
        CKR_USER_NOT_LOGGED_IN,
    )
    from pkcs11_check.testcases import conftest as tc_conftest
    from pkcs11_check.testcases import test_access_levels as tal
    from pkcs11_check.testcases.security import test_cve_regression as cve
    from pkcs11_check.testcases.x509 import test_attributes as x509

    core = set(tc_conftest.TRUSTED_USER_SET_REJECT_RVS)
    assert len(core) == 6
    assert set(cve._TRUSTED_TEMPLATE_REJECT_RVS) == core | {
        CKR_ARGUMENTS_BAD,
        CKR_FUNCTION_FAILED,
    }
    assert set(tal._TRUSTED_CREATE_REJECT_RVS) == core | {CKR_USER_NOT_LOGGED_IN}
    assert set(x509._TRUSTED_CREATE_REJECT_RVS) == core | {CKR_USER_NOT_LOGGED_IN}
