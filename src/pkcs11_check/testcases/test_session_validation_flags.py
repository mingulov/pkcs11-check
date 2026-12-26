"""C_GetSessionValidationFlags tests -- v3.2 session validation bitmask."""

from __future__ import annotations

from ctypes import byref, sizeof
from typing import Any

import pytest

from pkcs11_check.classification import fail_as, xfail_as
from pkcs11_check.raw.pack import attr_ulong, template
from pkcs11_check.raw.recipes import find_objects_exhaustive, read_attributes
from pkcs11_check.raw.rv import expect_rv
from pkcs11_check.raw.types_std import (
    CK_FLAGS,
    CKA_CLASS,
    CKA_VALIDATION_FLAG,
    CKO_VALIDATION,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_OK,
    CKS_LAST_VALIDATION_OK,
)
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE, attr_or_record

pytestmark = [pytest.mark.fips, pytest.mark.needs_function("C_GetSessionValidationFlags")]

_FUNCTION = "C_GetSessionValidationFlags"


def _last_operation_flags(rs: Any, prefill: int) -> int | None:
    """The flags of the last operation, or None if ``prefill`` is still in the variable."""
    pattern = int.from_bytes(bytes([prefill]) * sizeof(CK_FLAGS))
    flags = CK_FLAGS(pattern)
    rv = rs.raw.C_GetSessionValidationFlags(rs.sh, int(CKS_LAST_VALIDATION_OK), byref(flags))
    if rv == CKR_FUNCTION_NOT_SUPPORTED:
        pytest.skip(f"{_FUNCTION} returns CKR_FUNCTION_NOT_SUPPORTED")
    expect_rv(rv, CKR_OK, operation=_FUNCTION)
    return None if flags.value == pattern else int(flags.value)


def _named_flags(rs: Any) -> tuple[int, int, int]:
    """Bits that the validation objects name, how many did not tell theirs, and how many exist."""
    named = untold = 0
    objects = template(attr_ulong(CKA_CLASS, CKO_VALIDATION))
    handles = find_objects_exhaustive(rs.raw, rs.sh, objects)
    for handle in handles:
        value = attr_or_record(
            # A value that the module did not write must not name a bit: the bytes left
            # in the buffer have bits set.
            read_attributes(rs.raw, rs.sh, handle, [CKA_VALIDATION_FLAG], verify_delivery=True),
            CKA_VALIDATION_FLAG,
            label="CKO_VALIDATION:CKA_VALIDATION_FLAG",
            inherit_mechanism=False,
            strict_delivery=True,
        )
        if value is not MISSING_ATTRIBUTE and isinstance(value, int):
            named |= value
        else:
            untold += 1
    return named, untold, len(handles)


class TestSessionValidationFlags:
    def test_get_session_validation_flags_returns_flags(self, p11_raw_session: Any) -> None:
        """The flags are written, and each set bit is the one of a validation of the module.

        PKCS#11 v3.2 section 4.16: CKA_VALIDATION_FLAG of a CKO_VALIDATION object holds the
        "flags identifying this validation in sessions and objects". An application cannot
        know what any other bit means.
        """
        rs = p11_raw_session
        if _FUNCTION not in rs.raw.available_function_names():
            pytest.skip(f"{_FUNCTION} not available")
        flags = _last_operation_flags(rs, 0xA5)
        if flags is None:  # no module means this pattern, but a second one leaves no doubt
            flags = _last_operation_flags(rs, 0x5A)
        if flags is None:
            fail_as(
                "self_contradiction",
                kind="metadata",
                label=f"{_FUNCTION}:output-not-written",
                operation=_FUNCTION,
                inherit_mechanism=False,
                actual=CKR_OK,
                summary=f"{_FUNCTION} returned CKR_OK without writing the flags",
            )
        if flags == 0:
            return
        named, untold, objects = _named_flags(rs)
        unknown = flags & ~named
        if unknown:
            if untold:
                reason = (
                    f"the mapping is incomplete: {untold} of {objects} CKO_VALIDATION objects "
                    f"did not tell their CKA_VALIDATION_FLAG, so the bits 0x{unknown:x} "
                    "could not be matched"
                )
            else:
                reason = (
                    "no CKO_VALIDATION object has a CKA_VALIDATION_FLAG with the bits "
                    f"0x{unknown:x}"
                )
            xfail_as(
                "honest_deviation",
                kind="metadata",
                label=f"{_FUNCTION}:unknown-bits",
                operation=_FUNCTION,
                inherit_mechanism=False,
                summary=f"{_FUNCTION} returned 0x{flags:x}, but {reason}",
            )
