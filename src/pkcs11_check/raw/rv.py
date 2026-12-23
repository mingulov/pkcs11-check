"""Helpers for checking and describing raw CK_RV return values."""

from __future__ import annotations

import hashlib
import json
import threading
import warnings
from pathlib import Path
from typing import NamedTuple

from . import metadata_std
from .extensions import lookup_symbol_name
from .types_std import (
    CKA_ID,
    CKA_LABEL,
    CKR,
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_READ_ONLY,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_CURVE_NOT_SUPPORTED,
    CKR_DOMAIN_PARAMS_INVALID,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_KEY_SIZE_RANGE,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OK,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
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
    #: The module accepted the same kind of request earlier (see ``ever_accepted``), or
    #: there is not enough known about the request to rule that out.
    accepted_before: bool = False
    #: The module accepted exactly this request earlier in the run, as far as it matters
    #: to a module, and now says that it does not offer it.
    contradicts: bool = False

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


#: Codes that say "I do not do this". Device, memory and general errors, invalid handles,
#: and verdicts about data or signatures say something else. So does
#: CKR_KEY_FUNCTION_NOT_PERMITTED: the module made that key for this use.
REFUSAL_RVS = frozenset(
    int(code)
    for code in (
        CKR_ARGUMENTS_BAD,
        CKR_ATTRIBUTE_READ_ONLY,
        CKR_ATTRIBUTE_TYPE_INVALID,
        CKR_ATTRIBUTE_VALUE_INVALID,
        CKR_CURVE_NOT_SUPPORTED,
        CKR_DOMAIN_PARAMS_INVALID,
        CKR_FUNCTION_NOT_SUPPORTED,
        CKR_KEY_SIZE_RANGE,
        CKR_KEY_TYPE_INCONSISTENT,
        CKR_MECHANISM_INVALID,
        CKR_MECHANISM_PARAM_INVALID,
        CKR_TEMPLATE_INCOMPLETE,
        CKR_TEMPLATE_INCONSISTENT,
    )
)


class _RunMemory:
    """Requests that the module accepted in any process of this run, in one shared file.

    Every test file runs in its own process, and a module may stop working between two of
    them. Each new kind of request is added as one short line when it is accepted. The file
    is read only when a refusal has to be judged.
    """

    def __init__(self, path: Path) -> None:
        self._path = path
        self._seen: set[str] = set()
        self._read = 0

    @staticmethod
    def _line(kind: tuple[object, ...]) -> str:
        text = json.dumps(kind, default=repr)
        return hashlib.sha256(text.encode()).hexdigest()[:24]

    def add(self, kind: tuple[object, ...]) -> None:
        try:
            with open(self._path, "ab", buffering=0) as file:
                file.write(self._line(kind).encode() + b"\n")
        except OSError as exc:
            warnings.warn(f"accepted requests are not shared: {exc}", UserWarning, stacklevel=2)

    def has(self, kind: tuple[object, ...]) -> bool:
        try:
            with open(self._path, "rb") as file:
                file.seek(self._read)
                new = file.read()
        except OSError:
            new = b""
        whole = new[: new.rfind(b"\n") + 1]  # another process may be writing the last line
        self._read += len(whole)
        self._seen.update(whole.decode("ascii", "replace").split())
        return self._line(kind) in self._seen


_run_memory: _RunMemory | None = None


def share_accepted(folder: Path | None) -> None:
    """Share what the module accepts with the other processes that use ``folder``."""
    global _run_memory
    _run_memory = None if folder is None else _RunMemory(folder / "accepted-requests.txt")


def _is_known(asked: Asked) -> bool:
    """Whether ``asked`` says all that matters: an operation, and the type and size of its keys.

    Calls that take a template are known only by the description that a recipe gives.
    """
    if asked.mechanism is None or not asked.function.endswith("Init"):
        return False
    return all(
        isinstance(facts, tuple) and facts[0] is not None and any(f is not None for f in facts[1:4])
        for facts in asked.keys
    )


def _is_accepted_kind(kind: tuple[object, ...]) -> bool:
    return kind in ever_accepted or (_run_memory is not None and _run_memory.has(kind))


def _names_the_object(request: tuple[object, ...]) -> bool:
    """Whether a template in ``request`` gives a label or ID, of which some modules allow one."""
    templates = request[-1] if request and isinstance(request[-1], tuple) else ()
    return any(
        isinstance(pair, tuple) and pair and pair[0] in (int(CKA_LABEL), int(CKA_ID))
        for each in templates
        if isinstance(each, tuple)
        for pair in each
    )


def note_accepted(asked: Asked) -> None:
    """Note that a call returned CKR_OK."""
    kind = tuple(asked)
    if kind in ever_accepted:
        return
    ever_accepted.update({asked[:2], asked[:3], kind})
    if _run_memory is not None and _is_known(asked):
        _run_memory.add(kind)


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
    details: tuple[object, ...] = (),
) -> int:
    """Return rv if allowed, otherwise raise ``CkrAssertionError`` (an AssertionError).

    ``operation`` (a C_* stage name) rides the exception for exact
    attribution; ``context`` stays message-only and unchanged. ``request``
    describes the whole request, so that its refusal can be told from the
    refusal of a similar one, such as another key size. ``details`` are what a module may
    also dislike, such as the data in a mechanism parameter: only a request with the same
    details is the same one.
    """
    if rv in allowed:
        if request is not None and rv == CKR_OK:
            for kind in {request, (*request, *details)} - ever_accepted:
                ever_accepted.add(kind)
                if _run_memory is not None:
                    _run_memory.add(kind)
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
        if request is None and int(rv) in REFUSAL_RVS and _is_known(seen[0]):
            error.contradicts = _is_accepted_kind(tuple(seen[0]))
    if request is not None:
        whole = int(rv) in _ABOUT_THE_MECHANISM and error.accepted_before
        same = int(rv) in REFUSAL_RVS and _is_accepted_kind(request)
        error.accepted_before = whole or same
        # A refused import may be about a duplicate: its negotiation finds out.
        named = request[0] == "C_CreateObject" or _names_the_object(request)
        error.contradicts = same and not named and _is_accepted_kind((*request, *details))
    error.accepted_before = error.accepted_before or error.contradicts
    raise error


__all__ = [
    "CkrAssertionError",
    "Asked",
    "REFUSAL_RVS",
    "share_accepted",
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
