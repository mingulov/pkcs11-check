"""Helpers for checking and describing raw CK_RV return values."""

from __future__ import annotations

import hashlib
import json
import os
import sys
import threading
from pathlib import Path
from typing import NamedTuple

from . import metadata_std
from .extensions import lookup_symbol_name
from .known_state import is_known_key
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
    #: The kinds of the keys it used, None for a key that no recipe made.
    keys: tuple[object, ...] = ()
    #: Lengths and the like from the mechanism parameter.
    params: tuple[object, ...] = ()
    #: Everything else that a module may judge: the whole keys, and the state of the session.
    #: Empty if one of them is not known.
    whole: tuple[object, ...] = ()
    #: A key that it used has a list of allowed mechanisms without this one.
    forbidden: bool = False
    #: The mechanism parameter has data that is not compared, such as an IV.
    has_data: bool = False


class _LastCall(threading.local):
    """The last module call of this thread and its return value."""

    seen: tuple[Asked, int] | None = None


last_call = _LastCall()

#: Every kind of request that the module accepted in this process. A module that accepted
#: a request once and refuses the same kind later contradicts itself, however many tests
#: lie between. Kinds differ in key size, so a refused size contradicts nothing.
ever_accepted: set[tuple[object, ...]] = set()

#: Codes about the mechanism as a whole, whatever the key.
_ABOUT_THE_MECHANISM = frozenset({int(CKR_MECHANISM_INVALID), int(CKR_FUNCTION_NOT_SUPPORTED)})


#: Codes that say "I do not do this". Device, memory and general errors, invalid handles,
#: and verdicts about data or signatures say something else. So does
#: CKR_KEY_FUNCTION_NOT_PERMITTED: the module made that key for this use. The judge of
#: refusals (testcases/_unjudged_refusal.py) excuses it only while it is the only answer.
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


def _only_for_us(path: str, flags: int) -> int:
    return os.open(path, flags, 0o600)


class _RunMemory:
    """Requests that the module accepted in any process of this run, in one shared file.

    Every test file runs in its own process, and a module may stop working between two of
    them. Each new kind of request is added as one short line when it is accepted. The file
    is read only when a refusal has to be judged. Every worker has files of its own, because
    it has a token of its own.
    """

    def __init__(self, folder: Path, worker: str) -> None:
        name = hashlib.sha256(worker.encode()).hexdigest()[:8] if worker else "run"
        self._path = folder / f"accepted-requests-{name}.txt"
        self._objects = folder / f"accepted-objects-{name}.jsonl"
        self._seen: set[str] = set()
        self._read = 0
        self._lock = threading.Lock()
        self._warned = False

    @staticmethod
    def _line(kind: tuple[object, ...]) -> str:
        text = json.dumps(kind, default=repr)
        return hashlib.sha256(text.encode()).hexdigest()[:24]

    def _append(self, path: Path, line: str) -> None:
        try:
            with open(path, "ab", buffering=0, opener=_only_for_us) as file:
                file.write(line.encode() + b"\n")
        except OSError as exc:
            # Never an exception: the module did nothing wrong.
            if not self._warned:
                print(f"pkcs11-check: accepted requests are not shared: {exc}", file=sys.stderr)
            self._warned = True

    def add(self, kind: tuple[object, ...]) -> None:
        self._append(self._path, self._line(kind))

    def has(self, kind: tuple[object, ...]) -> bool:
        with self._lock:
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

    def add_object(self, entry: str) -> None:
        self._append(self._objects, entry)

    def objects(self) -> list[str]:
        try:
            data = self._objects.read_bytes()
        except OSError:
            return []
        return data[: data.rfind(b"\n") + 1].decode("utf-8", "replace").splitlines()


_run_memory: _RunMemory | None = None


def share_accepted(folder: Path | None, worker: str = "") -> None:
    """Share what the module accepts with the other processes of ``worker`` in ``folder``."""
    global _run_memory
    _run_memory = None if folder is None else _RunMemory(folder, worker)


def share_object(entry: str) -> None:
    """Keep a line that describes an accepted object for the later processes of the run."""
    if _run_memory is not None:
        _run_memory.add_object(entry)


def run_objects() -> list[str]:
    """What `share_object` was given in this run so far."""
    return [] if _run_memory is None else _run_memory.objects()


def objects_are_shared() -> bool:
    """Whether `share_object` keeps anything."""
    return _run_memory is not None


def _is_operation(asked: Asked) -> bool:
    """Whether the arguments of the call say all that matters.

    Calls that take a template are known only by the description that a recipe gives.
    """
    return asked.mechanism is not None and (
        asked.function.endswith("Init") or asked.function == "C_WrapKey"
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


def _add(kind: tuple[object, ...]) -> None:
    ever_accepted.add(kind)
    if _run_memory is not None:
        _run_memory.add(kind)


def note_accepted(asked: Asked) -> None:
    """Note that a call returned CKR_OK."""
    kind = tuple(asked)
    if kind in ever_accepted:
        return
    ever_accepted.update({kind, asked[:3]})
    if asked.mechanism is not None and asked[:2] not in ever_accepted:
        _add(asked[:2])
    ever_accepted.add(asked[:2])
    if _is_operation(asked) and all(is_known_key(facts) for facts in asked.keys):
        if asked[:4] not in ever_accepted:
            _add(asked[:4])
        if asked.whole and _run_memory is not None:
            _run_memory.add(kind)
    ever_accepted.add(asked[:4])


def is_refusal(rv: int) -> bool:
    """Whether ``rv`` can say "I do not do this": one of `REFUSAL_RVS`, or a vendor code.

    Only the vendor knows what a code of its own means. It is taken for a refusal, and
    never for more: it excuses nothing that a standard refusal would not excuse.
    """
    return int(rv) in REFUSAL_RVS or is_vendor_defined_ckr(rv)


def _may_be_about_the_parameter(rv: int) -> bool:
    return int(rv) == int(CKR_MECHANISM_PARAM_INVALID) or is_vendor_defined_ckr(rv)


def was_accepted(asked: Asked, rv: int) -> bool:
    """Whether the module accepted a request of the kind that it refused with ``rv``.

    What is not known, such as the template of a call without a recipe, counts as equal:
    the refusal is then not excused.
    """
    if int(rv) in _ABOUT_THE_MECHANISM:
        return not asked.forbidden and _is_accepted_kind(asked[:2])
    if not _may_be_about_the_parameter(rv) and asked[:3] in ever_accepted:
        return True
    return is_refusal(rv) and _is_operation(asked) and _is_accepted_kind(asked[:4])


def ckr_name(rv: int) -> str:
    """Return a symbolic CKR_* name for a CK_RV integer when known."""
    return lookup_symbol_name("rvs", rv) or _RV_NAMES.get(rv, f"0x{rv:08x}")


def refusal_name(rv: int) -> str:
    """`ckr_name`, or for a vendor-defined code a text that says that it is one."""
    if is_vendor_defined_ckr(rv):
        return f"vendor code 0x{int(rv):08x}, meaning unknown to this framework"
    return ckr_name(rv)


def is_standard_ckr(rv: int) -> bool:
    """Return True for CK_RV values defined by the base PKCS#11 standard."""
    return int(rv) in _RV_NAMES


def is_vendor_defined_ckr(rv: int) -> bool:
    """Return True for CK_RV values in the vendor-defined range."""
    return int(rv) >= _VENDOR_DEFINED_RV_START


def is_undefined_ckr(rv: int) -> bool:
    """Return True for a value that neither the standard nor the vendor range defines."""
    return not is_standard_ckr(rv) and not is_vendor_defined_ckr(rv)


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
    also dislike, such as the data in a mechanism parameter.

    ``contradicts`` of the error needs a request that is the same in every respect, see
    `known_state`.
    """
    seen = last_call.seen
    whole: tuple[object, ...] | None = ()
    if request is not None and seen is not None and seen[0].function == request[0]:
        whole = seen[0].whole or None  # None: something is not known, so nothing is the same
    if rv in allowed:
        if request is not None and rv == CKR_OK:
            kinds = {request} if whole is None else {request, (*request, details, whole)}
            for kind in kinds - ever_accepted:
                _add(kind)
        return rv
    msg = f"Unexpected CK_RV {ckr_name(rv)}"
    if context:
        msg = f"{context}: {msg}"
    allowed_names = ", ".join(ckr_name(value) for value in allowed)
    error = CkrAssertionError(f"{msg}; expected one of: {allowed_names}", rv, operation)
    error.wanted_ok = CKR_OK in allowed
    last_call.seen = None
    if seen is not None and seen[1] == int(rv):
        error.called, error.mechanism = seen[0][:2]
        error.accepted_before = was_accepted(seen[0], rv)
        if request is None and is_refusal(rv) and _is_operation(seen[0]):
            # The module may dislike an IV, for example because it was used before.
            of_the_data = seen[0].has_data and _may_be_about_the_parameter(rv)
            if seen[0].whole and not of_the_data:
                error.contradicts = _is_accepted_kind(tuple(seen[0]))
    if request is not None:
        gone = int(rv) in _ABOUT_THE_MECHANISM and error.accepted_before
        same = is_refusal(rv) and _is_accepted_kind(request)
        error.accepted_before = gone or same
        # A refused import may be about a duplicate: its negotiation finds out.
        named = request[0] == "C_CreateObject" or _names_the_object(request)
        if same and not named and whole is not None:
            error.contradicts = _is_accepted_kind((*request, details, whole))
    error.accepted_before = error.accepted_before or error.contradicts
    raise error


__all__ = [
    "CkrAssertionError",
    "Asked",
    "REFUSAL_RVS",
    "share_accepted",
    "share_object",
    "run_objects",
    "objects_are_shared",
    "ckr_name",
    "ever_accepted",
    "expect_rv",
    "is_refusal",
    "is_standard_ckr",
    "last_call",
    "note_accepted",
    "is_undefined_ckr",
    "is_vendor_defined_ckr",
    "refusal_name",
    "was_accepted",
]
