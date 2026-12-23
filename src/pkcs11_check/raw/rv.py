"""Helpers for checking and describing raw CK_RV return values."""

from __future__ import annotations

import threading
from typing import NamedTuple

from . import metadata_std
from .extensions import lookup_symbol_name
from .types_std import (
    CKR,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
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
    #: The module accepted the same kind of request earlier (see ``ever_accepted``).
    accepted_before: bool = False

    def __init__(self, message: str, rv: int, operation: str | None = None) -> None:
        super().__init__(message)
        self.rv = rv
        self.operation = operation


class Asked(NamedTuple):
    """What a call asked for, as far as the call layer can tell."""

    function: str
    mechanism: int | None
    #: ``key_facts`` of the keys it used, None for a key that no recipe made.
    keys: tuple[object, ...] = ()
    #: Lengths and the like from the mechanism parameter.
    params: tuple[object, ...] = ()


class _LastCall(threading.local):
    """The last module call of this thread and its return value."""

    seen: tuple[Asked, int] | None = None


last_call = _LastCall()

#: Type and size of the keys that exist, by handle. The recipes fill it.
key_facts: dict[int, tuple[object, ...]] = {}

#: Every kind of request that the module accepted in this process. A module that accepted
#: a request once and refuses the same kind later contradicts itself, however many tests
#: lie between. Kinds differ in key size, so a refused size contradicts nothing.
ever_accepted: set[tuple[object, ...]] = set()

#: Codes about the mechanism as a whole, whatever the key.
_ABOUT_THE_MECHANISM = frozenset({int(CKR_MECHANISM_INVALID), int(CKR_FUNCTION_NOT_SUPPORTED)})


def note_accepted(asked: Asked) -> None:
    """Note that a call returned CKR_OK."""
    ever_accepted.update({asked[:2], asked[:3], tuple(asked)})


def was_accepted(asked: Asked, rv: int) -> bool:
    """Whether a refusal with ``rv`` contradicts an earlier success.

    What is not known, such as the template of a call without a recipe, counts as equal:
    the refusal is then not excused.
    """
    if int(rv) in _ABOUT_THE_MECHANISM:
        return asked[:2] in ever_accepted
    if int(rv) == int(CKR_MECHANISM_PARAM_INVALID):
        return tuple(asked) in ever_accepted
    return asked[:3] in ever_accepted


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
    if seen is not None and seen[1] == int(rv):
        error.called, error.mechanism = seen[0][:2]
        error.accepted_before = was_accepted(seen[0], rv)
    if request is not None:
        error.accepted_before = request in ever_accepted
    raise error


__all__ = [
    "CkrAssertionError",
    "Asked",
    "ckr_name",
    "ever_accepted",
    "expect_rv",
    "is_standard_ckr",
    "key_facts",
    "last_call",
    "note_accepted",
    "is_vendor_defined_ckr",
    "was_accepted",
]
