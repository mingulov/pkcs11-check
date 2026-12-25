"""A forbidden request that is refused with a code that does not fit.

The protection holds then, and only the code is wrong, so it is an expected failure like every
other refusal of this kind. CKR_GENERAL_ERROR belongs to these: modules without a better code
give it. Other codes are no refusal. They say that the device or its memory fails, that the
session or the token is gone, or that the object of the request does not exist.
"""

from __future__ import annotations

from typing import Any

from pkcs11_check.raw.rv import CkrAssertionError, ckr_name, is_undefined_ckr
from pkcs11_check.raw.types_std import (
    CKR_CRYPTOKI_NOT_INITIALIZED,
    CKR_DEVICE_ERROR,
    CKR_DEVICE_MEMORY,
    CKR_DEVICE_REMOVED,
    CKR_HOST_MEMORY,
    CKR_KEY_HANDLE_INVALID,
    CKR_OBJECT_HANDLE_INVALID,
    CKR_OK,
    CKR_SESSION_CLOSED,
    CKR_SESSION_HANDLE_INVALID,
    CKR_TOKEN_NOT_PRESENT,
)

_NO_REFUSAL = frozenset(
    int(rv)
    for rv in (
        CKR_OK,
        CKR_CRYPTOKI_NOT_INITIALIZED,
        CKR_DEVICE_ERROR,
        CKR_DEVICE_MEMORY,
        CKR_DEVICE_REMOVED,
        CKR_HOST_MEMORY,
        CKR_KEY_HANDLE_INVALID,
        CKR_OBJECT_HANDLE_INVALID,
        CKR_SESSION_CLOSED,
        CKR_SESSION_HANDLE_INVALID,
        CKR_TOKEN_NOT_PRESENT,
    )
)


def refuses_the_request(rv: int) -> bool:
    """Whether ``rv`` refuses what was asked for, with a right code or a wrong one."""
    return int(rv) not in _NO_REFUSAL and not is_undefined_ckr(rv)


def judge_wrong_refusal(
    exc: BaseException, expected: tuple[Any, ...], *, function: str, label: str
) -> None:
    """Judge ``exc`` as the refusal of a forbidden ``function``. Return if it is none."""
    from pkcs11_check.testcases.conftest import classify_negative_rv

    if not isinstance(exc, CkrAssertionError) or function not in (exc.called, exc.operation):
        return
    if refuses_the_request(exc.rv):
        classify_negative_rv(exc.rv, expected, label=label, kind="policy", operation=function)


def judge_refused_call(
    rv: int, expected: tuple[Any, ...], *, function: str, label: str, kind: str | None = None
) -> None:
    """Judge the answer of a call that has to give one of ``expected``."""
    from pkcs11_check.testcases.conftest import classify_negative_rv

    if rv == CKR_OK or refuses_the_request(rv) or is_undefined_ckr(rv):
        classify_negative_rv(
            rv, expected, label=label, allow_ok=CKR_OK in expected, operation=function, kind=kind
        )
        return
    assert rv in expected, f"{label}: {function} returned {ckr_name(rv)}"
