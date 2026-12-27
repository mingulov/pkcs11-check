"""A parameter set that the token does not have.

PKCS#11 has no list of the parameter sets of a mechanism. CKR_PARAMETER_SET_NOT_SUPPORTED is the
answer of a token that has the mechanism, but not this set. That is a missing capability, so a
test that needs this very set is skipped, whatever it wanted to do with the key. If the token has
none of the sets, it offers a mechanism that it cannot use: that is an expected failure.
"""

from __future__ import annotations

from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import CKR_PARAMETER_SET_NOT_SUPPORTED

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
