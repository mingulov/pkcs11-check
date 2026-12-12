"""Offline v3.2 selector contract: only the returned word is a bitmap."""

from __future__ import annotations

from ctypes import cast
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CK_FLAGS_PTR,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_OK,
    CKS_LAST_VALIDATION_OK,
)
from pkcs11_check.testcases import test_session_validation_flags as probe

_NAME = "C_GetSessionValidationFlags"


def _invoke(
    calls: list[tuple[int, int]], *, offered: bool = True, rv: int = CKR_OK, bits: int = 0
) -> None:
    def get_flags(session: int, selector: int, out: Any) -> int:
        calls.append((session, int(getattr(selector, "value", selector))))
        if rv == CKR_OK:
            cast(out, CK_FLAGS_PTR)[0] = bits
        return rv

    raw = SimpleNamespace(
        available_function_names=lambda: {_NAME} if offered else set(),
        C_GetSessionValidationFlags=get_flags,
    )
    case = probe.TestSessionValidationFlags()
    case.test_get_session_validation_flags_returns_flags(SimpleNamespace(raw=raw, sh=17))


@pytest.mark.parametrize("bits", [0, 4, 13])
def test_probe_requests_last_operation_flags(bits: int) -> None:
    # Validate what the caller sent even if a permissive module returns CKR_OK.
    calls: list[tuple[int, int]] = []
    _invoke(calls, bits=bits)
    assert int(CKS_LAST_VALIDATION_OK) == 1  # OASIS 3.2 OS pkcs11t.h
    assert calls == [(17, int(CKS_LAST_VALIDATION_OK))]


def test_no_entry_point_is_not_an_operation() -> None:
    calls: list[tuple[int, int]] = []
    with pytest.raises(pytest.skip.Exception):
        _invoke(calls, offered=False)
    assert not calls


def test_advertised_stub_is_not_approval() -> None:
    calls: list[tuple[int, int]] = []
    with pytest.raises(pytest.skip.Exception):
        _invoke(calls, rv=CKR_FUNCTION_NOT_SUPPORTED)
    assert len(calls) == 1


def test_other_query_error_stays_observable() -> None:
    calls: list[tuple[int, int]] = []
    with pytest.raises(CkrAssertionError) as err:
        _invoke(calls, rv=CKR_GENERAL_ERROR)
    assert err.value.rv == CKR_GENERAL_ERROR
    assert len(calls) == 1
