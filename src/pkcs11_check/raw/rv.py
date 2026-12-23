"""Helpers for checking and describing raw CK_RV return values."""

from __future__ import annotations

import threading

from . import metadata_std
from .extensions import lookup_symbol_name
from .types_std import (
    CKR,
    CKR_CURVE_NOT_SUPPORTED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_KEY_SIZE_RANGE,
    CKR_MECHANISM_INVALID,
    CKR_OK,
    CKR_VENDOR_DEFINED,
)

_RV_NAMES = dict(metadata_std.RV_NAMES)
_VENDOR_DEFINED_RV_START = int(CKR_VENDOR_DEFINED)


class CkrAssertionError(AssertionError):
    """AssertionError raised by ``expect_rv`` carrying the offending CKR int.

    ``except AssertionError`` keeps working (CkrAssertionError is a subclass),
    but callers that want exact CKR equality — rather than substring matching
    on the message — can read ``exc.rv`` directly.  Useful because some CKR
    names are prefixes of others (``CKR_MECHANISM_INVALID`` vs.
    ``CKR_MECHANISM_PARAM_INVALID``).
    """

    rv: int
    operation: str | None
    #: Function and mechanism of the module call that returned ``rv``, when the call layer
    #: saw it. Unlike ``operation`` it is a fact of the call, not the choice of a caller.
    called: str | None = None
    mechanism: int | None = None
    #: The caller asked for CKR_OK: a valid request, not a check that something is refused.
    wanted_ok: bool = False
    #: The module accepted the same request earlier (see ``accepted``).
    accepted_before: bool = False

    def __init__(self, message: str, rv: int, operation: str | None = None) -> None:
        super().__init__(message)
        self.rv = rv
        self.operation = operation


class _LastCall(threading.local):
    """The last module call of this thread: function, mechanism and return value."""

    seen: tuple[str, int | None, int] | None = None


last_call = _LastCall()

#: Functions with their mechanism that returned CKR_OK in this test. The call layer fills it.
accepted: set[tuple[str, object]] = set()

#: The same for the whole process, and requests that a recipe described in full. A module
#: that accepted a request once and refuses the same one later contradicts itself, however
#: many tests lie between.
ever_accepted: set[tuple[object, ...]] = set()

#: Codes about the mechanism as a whole. The others may be about the key or a parameter,
#: which the call layer does not know.
_ABOUT_THE_MECHANISM = frozenset({int(CKR_MECHANISM_INVALID), int(CKR_FUNCTION_NOT_SUPPORTED)})
_ABOUT_THE_KEY = frozenset({int(CKR_KEY_SIZE_RANGE), int(CKR_CURVE_NOT_SUPPORTED)})


def was_accepted(function: str, mechanism: object, rv: int) -> bool:
    """Whether a refusal with ``rv`` contradicts an earlier success of the same call."""
    call = (function, mechanism)
    if int(rv) in _ABOUT_THE_MECHANISM:
        return call in ever_accepted
    return int(rv) not in _ABOUT_THE_KEY and call in accepted


def ckr_name(rv: int) -> str:
    """Return a symbolic CKR_* name for a CK_RV integer when known."""
    return lookup_symbol_name("rvs", rv) or _RV_NAMES.get(rv, f"0x{rv:08x}")


def is_standard_ckr(rv: int) -> bool:
    """Return True for CK_RV values defined by the base PKCS#11 standard."""
    return int(rv) in _RV_NAMES


def is_vendor_defined_ckr(rv: int) -> bool:
    """Return True for CK_RV values in the vendor-defined range."""
    return int(rv) >= _VENDOR_DEFINED_RV_START


def expect_rv(
    rv: int,
    *allowed: CKR,
    context: str | None = None,
    operation: str | None = None,
    request: tuple[object, ...] | None = None,
) -> int:
    """Return rv if allowed, otherwise raise ``CkrAssertionError`` (an AssertionError).

    ``operation`` (a C_* stage name) rides the exception for exact
    attribution; ``context`` stays message-only and unchanged. ``request``
    describes the whole request, so that its refusal can be told from the
    refusal of a similar one, such as another key size.
    """
    if rv in allowed:
        if request is not None and rv == CKR_OK:
            ever_accepted.add(request)
        return rv
    msg = f"Unexpected CK_RV {ckr_name(rv)}"
    if context:
        msg = f"{context}: {msg}"
    allowed_names = ", ".join(ckr_name(value) for value in allowed)
    error = CkrAssertionError(f"{msg}; expected one of: {allowed_names}", rv, operation)
    error.wanted_ok = CKR_OK in allowed
    seen, last_call.seen = last_call.seen, None
    if seen is not None and seen[2] == int(rv):
        error.called, error.mechanism = seen[0], seen[1]
        error.accepted_before = was_accepted(seen[0], seen[1], rv)
    if request is not None:
        error.accepted_before = request in ever_accepted
    raise error


__all__ = [
    "CkrAssertionError",
    "accepted",
    "ckr_name",
    "ever_accepted",
    "expect_rv",
    "is_standard_ckr",
    "last_call",
    "is_vendor_defined_ckr",
    "was_accepted",
]
