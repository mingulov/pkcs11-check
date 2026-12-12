"""C_GetSessionValidationFlags tests -- v3.2 session validation bitmask."""

from __future__ import annotations

from ctypes import byref, c_ulong
from typing import Any

import pytest

from pkcs11_check.raw.rv import expect_rv
from pkcs11_check.raw.types_std import (
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_OK,
    CKS_LAST_VALIDATION_OK,
)

pytestmark = [pytest.mark.needs_function("C_GetSessionValidationFlags")]


class TestSessionValidationFlags:
    def test_get_session_validation_flags_returns_flags(self, p11_raw_session: Any) -> None:
        """C_GetSessionValidationFlags should return a CK_FLAGS bitmask."""
        rs = p11_raw_session
        if "C_GetSessionValidationFlags" not in rs.raw.available_function_names():
            pytest.skip("C_GetSessionValidationFlags not available")
        flags = c_ulong(0)
        rv = rs.raw.C_GetSessionValidationFlags(rs.sh, int(CKS_LAST_VALIDATION_OK), byref(flags))
        if rv == CKR_FUNCTION_NOT_SUPPORTED:
            pytest.skip("C_GetSessionValidationFlags returns CKR_FUNCTION_NOT_SUPPORTED")
        expect_rv(rv, CKR_OK)
        assert flags.value >= 0
