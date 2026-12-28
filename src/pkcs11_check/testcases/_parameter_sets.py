"""A parameter set that the token does not have.

PKCS#11 has no list of the parameter sets of a mechanism. CKR_PARAMETER_SET_NOT_SUPPORTED is the
answer of a token that has the mechanism, but not this set. That is a missing capability, so a
test that needs this very set is skipped, whatever it wanted to do with the key. If the token has
none of the sets, it offers a mechanism that it cannot use: that is an expected failure.
"""

from __future__ import annotations

from collections.abc import Collection
from typing import Any

import pytest

from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_KEY_SIZE_RANGE,
    CKR_PARAMETER_SET_NOT_SUPPORTED,
    CKR_TEMPLATE_INCONSISTENT,
)

#: The calls that make a key of a set. A later call is too late to say that there is no such set.
_MAKES_KEY = frozenset(
    {"C_CreateObject", "C_GenerateKey", "C_GenerateKeyPair", "C_UnwrapKey", "C_DeriveKey"}
)
_NONE_WORKS = "no_parameter_set_works"


def note_none_works(exc: CkrAssertionError) -> None:
    """Every set was tried for the request that ``exc`` refused, and none of them works."""
    setattr(exc, _NONE_WORKS, True)


def skip_reason(exc: BaseException) -> str | None:
    """Why a test that needs a key of one parameter set is skipped, or None if it is not."""
    if not isinstance(exc, CkrAssertionError) or exc.rv != CKR_PARAMETER_SET_NOT_SUPPORTED:
        return None
    function = exc.called or exc.operation
    if function not in _MAKES_KEY or getattr(exc, _NONE_WORKS, False) or exc.accepted_before:
        return None
    return (
        f"{function}: the token does not have this parameter set (CKR_PARAMETER_SET_NOT_SUPPORTED)"
    )


def skip_if_never_offered(
    rs: Any, mechanism: int, exc: BaseException, size: int, family: Collection[int]
) -> None:
    """Skip if the token refused a key and announces only other sizes for ``mechanism``.

    ``size`` is that of the public key in bytes, as C_GetMechanismInfo gives it for ML-DSA and
    SLH-DSA (PKCS#11 v3.2, 6.67.5 and 6.69.5), and ``family`` has the sizes of all parameter
    sets. A range with other ends is in another unit and says nothing. A size in the range stays
    a refusal of something offered: for a missing set of that size there is a code of its own.
    """
    from pkcs11_check.raw.recipes import get_mechanism_info

    codes = (CKR_KEY_SIZE_RANGE, CKR_ATTRIBUTE_VALUE_INVALID, CKR_TEMPLATE_INCONSISTENT)
    if not isinstance(exc, CkrAssertionError) or exc.rv not in codes or exc.accepted_before:
        return
    info = get_mechanism_info(rs.raw, rs.slot_id, mechanism)
    low, high = info["min_key_size"], info["max_key_size"]
    if low in family and high in family and not low <= size <= high:
        pytest.skip(f"the token announces public keys of {low} to {high} bytes, not {size} bytes")
