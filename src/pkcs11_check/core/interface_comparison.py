"""Use each listed standard interface of a module once, and say what every step did.

Two entries of the interface list can have the same name and version. `selectors` says which
entries a request to C_GetInterface can name. `exercise` runs in a process of its own for one
entry: it reads the list again, asks for the entry and calls a function only if the module gave
exactly that entry. The function list of C_GetFunctionList is one more row, never a fallback.

There is no login, and nothing is made on the token.
"""

from __future__ import annotations

import ctypes
import hashlib
import os
import sys
from collections import Counter
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from ctypes import byref
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Any

from pkcs11_check.core import process_log
from pkcs11_check.core.call_counters import current_bucket, record_call, record_return
from pkcs11_check.core.loader import (
    InterfaceDiscovery,
    P11Module,
    positioned_slots,
    read_interface_name,
)
from pkcs11_check.core.target_binding import TokenRead, read_token
from pkcs11_check.raw._platform import windows_dll_directory
from pkcs11_check.raw.api import RawPKCS11
from pkcs11_check.raw.bootstrap import UnconfirmedSlotListError, open_session
from pkcs11_check.raw.pack import mech_simple
from pkcs11_check.raw.recipes import to_ubyte_buf
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name
from pkcs11_check.raw.types_std import (
    CK_BYTE,
    CK_FLAGS,
    CK_FUNCTION_LIST_PTR,
    CK_FUNCTION_LIST_PTR_PTR,
    CK_INTERFACE_PTR,
    CK_INTERFACE_PTR_PTR,
    CK_RV,
    CK_ULONG,
    CK_ULONG_PTR,
    CK_UTF8CHAR_PTR,
    CK_VERSION,
    CK_VERSION_PTR,
    CKF_SERIAL_SESSION,
    CKM_SHA256,
    CKM_SHA_1,
    CKR_OK,
    CKR_OPERATION_NOT_VALIDATED,
    CKR_SESSION_COUNT,
    CKR_USER_NOT_LOGGED_IN,
)

STANDARD_NAME = b"PKCS 11"
#: The versions whose function list has a layout that this project knows.
_LAYOUTS = ((2, 40), (3, 0), (3, 1), (3, 2))
STEPS = ("look-up", "initialization", "same token", "digest", "clean-up")
#: The mechanisms of the digest check, by the names that `info` shows: the first that is offered.
DIGESTS = {"SHA256": (int(CKM_SHA256), "sha256"), "SHA_1": (int(CKM_SHA_1), "sha1")}
_MESSAGE = b"pkcs11-check"
#: Answers of a correct module to the digest check, which then says nothing about the interface.
_PERMITTED = {
    int(CKR_USER_NOT_LOGGED_IN): "this command makes no login",
    int(CKR_OPERATION_NOT_VALIDATED): "the policy of the module does not allow it",
    int(CKR_SESSION_COUNT): "the token has no free session",
}


class Outcome(StrEnum):
    PASSED = "passed"
    FAILED = "failed"
    UNKNOWN = "unknown"
    AMBIGUOUS = "ambiguous"
    NOT_TRIED = "not tried"


@dataclass(frozen=True)
class Selector:
    """What C_GetInterface is asked for. The name is as the module wrote it."""

    name: bytes
    version: tuple[int, int]
    flags: int


@dataclass(frozen=True)
class Step:
    name: str
    outcome: Outcome
    detail: str = ""


type Tell = Callable[[str, Any], None]


@dataclass
class Progress:
    """The steps of one row, as its process tells them."""

    done: dict[str, Step] = field(default_factory=dict)
    begun: str = STEPS[0]
    #: A digest of the token fields, to compare the rows. It is not shown.
    identity: str | None = None

    def observe(self, kind: str, payload: Any) -> None:
        if kind == "begin":
            self.begun = payload
        if kind == "step":
            self.done[payload.name] = payload
        if kind == "identity":
            self.identity = payload

    def interrupted(self, why: str) -> None:
        """The process ended: this belongs to the step that had begun."""
        name = self.begun
        if name in self.done:
            name = next((each for each in STEPS if each not in self.done), name)
        self.done[name] = Step(name, Outcome.FAILED, why)

    def steps(self) -> list[Step]:
        return [self.done.get(each, Step(each, Outcome.NOT_TRIED)) for each in STEPS]


def selectors(seen: InterfaceDiscovery) -> list[Selector | Step]:
    """For each listed entry the request that names it, or why it is not asked for."""
    wanted = [
        Selector(name, (major, minor), -1 if flags is None else flags)
        for name, (_, major, minor), flags in zip(seen.names, seen.entries, seen.flags, strict=True)
    ]
    alike = Counter(wanted)
    return [_why_not(seen, each, alike[each]) or each for each in wanted]


def _why_not(seen: InterfaceDiscovery, wanted: Selector, alike: int) -> Step | None:
    if wanted.name != STANDARD_NAME:
        reason = "this is no interface of the standard, so its functions are not known"
        return Step(STEPS[0], Outcome.NOT_TRIED, reason)
    if wanted.version not in _LAYOUTS:
        reason = "the function list of this version is not known"
        return Step(STEPS[0], Outcome.NOT_TRIED, reason)
    if seen.status != "returned":
        reason = "the list is not complete, so another entry may be the same"
    elif wanted.flags < 0:
        reason = "the flags of the entry are not known"
    elif alike > 1:
        reason = f"{alike} entries have the same name, version and flags"
    else:
        return None
    return Step(STEPS[0], Outcome.AMBIGUOUS, reason)


class Exports:
    """The functions that a library exports, which may be called before C_Initialize."""

    def __init__(self, path: str) -> None:
        self._path = path = str(Path(path).absolute())
        directory = windows_dll_directory(path)
        if directory is not None and sys.platform == "win32":
            self._directory = os.add_dll_directory(directory)
        self._library = ctypes.CDLL(path)

    def _call(self, name: str, types: tuple[Any, ...], *arguments: Any) -> int:
        function = getattr(self._library, name)
        function.restype, function.argtypes = CK_RV, list(types)
        bucket = current_bucket()
        record_call(name, bucket=bucket, module=self._path)
        process_log.note_module(self._path)
        rv = int(process_log.call(name, function, arguments))
        record_return(name, rv, bucket=bucket, module=self._path)
        return rv

    def available_function_names(self) -> set[str]:
        name = "C_GetInterfaceList"
        return {name} if hasattr(self._library, name) else set()

    def C_GetInterfaceList(self, out: Any, count: Any) -> int:  # noqa: N802
        return self._call("C_GetInterfaceList", (CK_INTERFACE_PTR, CK_ULONG_PTR), out, count)

    def C_GetInterface(self, name: Any, version: Any, out: Any, flags: int) -> int:  # noqa: N802
        types = (CK_UTF8CHAR_PTR, CK_VERSION_PTR, CK_INTERFACE_PTR_PTR, CK_FLAGS)
        text = ctypes.cast(name, CK_UTF8CHAR_PTR)
        return self._call("C_GetInterface", types, text, version, out, flags)

    def C_GetFunctionList(self, out: Any) -> int:  # noqa: N802
        return self._call("C_GetFunctionList", (CK_FUNCTION_LIST_PTR_PTR,), out)


class _StepError(Exception):
    """A step without a result to go on with."""

    def __init__(self, detail: str, outcome: Outcome = Outcome.FAILED) -> None:
        super().__init__(detail)
        self.detail, self.outcome = detail, outcome


def _version(table: int) -> tuple[int, int]:
    """Every function list begins with its version."""
    version = ctypes.cast(table, CK_VERSION_PTR).contents
    return int(version.major), int(version.minor)


def _require_ok(function: str, rv: int) -> None:
    if rv != CKR_OK:
        raise _StepError(f"{function} returned {ckr_name(rv)}")


def _legacy_table(exports: Any) -> tuple[RawPKCS11, str]:
    found = CK_FUNCTION_LIST_PTR()
    try:
        rv = exports.C_GetFunctionList(byref(found))
    except AttributeError:
        raise _StepError("C_GetFunctionList is not exported") from None
    _require_ok("C_GetFunctionList", rv)
    table = ctypes.cast(found, ctypes.c_void_p).value
    if not table:
        raise _StepError("C_GetFunctionList returned CKR_OK and no function list")
    version = _version(table)
    if version[0] not in (2, 3):
        raise _StepError(f"the function list has the unknown version {version[0]}.{version[1]}")
    # Only the functions of version 2.40, also if the version says more.
    return RawPKCS11(table), f"version {version[0]}.{version[1]}"


def _position(seen: InterfaceDiscovery, wanted: Selector) -> int:
    """The one entry of the list, as it is read in this process, that ``wanted`` names."""
    answers = selectors(seen)
    if wanted in answers:
        return answers.index(wanted)
    if seen.status != "returned":
        reason = f"the list was not read completely this time ({seen.status})"
    else:
        reason = "the list has changed, or names this entry twice now"
    raise _StepError(reason, Outcome.AMBIGUOUS)


def _selected_table(exports: Any, wanted: Selector) -> tuple[RawPKCS11, str]:
    seen = P11Module(Path(), exports).inspect_interfaces()
    position = _position(seen, wanted)
    name = ctypes.create_string_buffer(wanted.name)
    found = CK_INTERFACE_PTR()
    try:
        rv = exports.C_GetInterface(
            name, byref(CK_VERSION(*wanted.version)), byref(found), wanted.flags
        )
    except AttributeError:
        raise _StepError("C_GetInterface is not exported") from None
    request = f"C_GetInterface with flags 0x{wanted.flags:x}"
    _require_ok(request, rv)
    if not found:
        raise _StepError(f"{request} returned CKR_OK and no interface")
    given = found.contents
    table = ctypes.cast(given.pFunctionList, ctypes.c_void_p).value
    if not table:
        raise _StepError(f"{request} returned CKR_OK and no function list")
    given_name = read_interface_name(ctypes.cast(given.pInterfaceName, ctypes.c_void_p).value)
    if given_name != wanted.name:
        raise _StepError(f"{request} gives an interface with another name")
    version, flags = _version(table), int(given.flags)
    if version != wanted.version:
        raise _StepError(f"{request} gives a list of version {version[0]}.{version[1]}")
    if flags & wanted.flags != wanted.flags:
        raise _StepError(f"{request} gives an interface with flags 0x{flags:x}")
    row = (given_name, version, table, flags)
    listed = [
        (name, entry[1:], address, entry_flags)
        for name, entry, address, entry_flags in zip(
            seen.names, seen.entries, seen.tables, seen.flags, strict=True
        )
    ]
    if row != listed[position]:
        other = f"entry {listed.index(row) + 1}" if row in listed else "one that is not in the list"
        # Right for the module: more flags than asked for are allowed.
        raise _StepError(f"{request} gives {other}, not this entry", Outcome.AMBIGUOUS)
    extended = table if version >= (3, 0) else 0
    newest = table if version >= (3, 2) else 0
    raw = RawPKCS11(table, funclist3_ptr=extended, funclist32_ptr=newest)
    return raw, f"{request} gives this entry"


def _require_functions(raw: RawPKCS11, *names: str) -> None:
    if absent := [each for each in names if each not in raw.available_function_names()]:
        raise _StepError(f"the function list has no function {', '.join(absent)}")


def _initialize(raw: RawPKCS11) -> str:
    _require_functions(raw, "C_Initialize")
    _require_ok("C_Initialize", int(raw.C_Initialize(None)))
    return "C_Initialize returned CKR_OK"


def _token_at(raw: RawPKCS11, slot_index: int) -> tuple[int, TokenRead]:
    _require_functions(raw, "C_GetSlotList", "C_GetTokenInfo")
    try:
        slots = positioned_slots(P11Module(Path(), raw), token_present=True)
    except UnconfirmedSlotListError as exc:
        raise _StepError(f"C_GetSlotList: {exc}") from None
    slot = slots[slot_index] if slot_index < len(slots) else None
    if slot is None:
        raise _StepError(f"slot {slot_index} has no token now")
    read = read_token(raw, slot.slot_id, with_slot_info=False)
    for rv in read.token_ckrs:
        _require_ok("C_GetTokenInfo", rv)
    return slot.slot_id, read


def _compared(read: TokenRead, slot_index: int, reference: str | None) -> tuple[Outcome, str]:
    if read.identity is None or read.changed:
        return Outcome.UNKNOWN, "label and serial number cannot be confirmed"
    if reference is None:
        return Outcome.PASSED, "the next rows are compared with this token"
    if reference != read.identity:
        raise _StepError(f"slot {slot_index} has another token")
    return Outcome.PASSED, "label, serial number, manufacturer and model are the same"


def _require_use(function: str, rv: int) -> None:
    if (reason := _PERMITTED.get(rv)) is not None:
        raise _StepError(f"{function} returned {ckr_name(rv)}: {reason}", Outcome.UNKNOWN)
    _require_ok(function, rv)


def _open(raw: RawPKCS11, slot_id: int) -> int:
    try:
        return open_session(raw, slot_id, int(CKF_SERIAL_SESSION))
    except CkrAssertionError as exc:
        _require_use("C_OpenSession", int(exc.rv))
        raise


def _digest(raw: RawPKCS11, session: int, name: str) -> str:
    """Digest a short public text."""
    mechanism, algorithm = DIGESTS[name]
    _require_use("C_DigestInit", int(raw.C_DigestInit(session, mech_simple(mechanism).byref())))
    room, length = (CK_BYTE * 64)(), CK_ULONG(64)
    text = to_ubyte_buf(_MESSAGE)
    rv = int(raw.C_Digest(session, text, len(_MESSAGE), room, byref(length)))
    _require_use("C_Digest", rv)
    if bytes(room)[: length.value] != hashlib.new(algorithm, _MESSAGE).digest():
        raise _StepError(f"C_Digest with CKM_{name} gave another value than it should")
    return f"CKM_{name} gives the right value"


def _clean(raw: RawPKCS11, session: int | None) -> str:
    """Make every call, also after a refused one."""
    calls = [] if session is None else [("C_CloseSession", session)]
    problems, done = [], []
    for name, argument in [*calls, ("C_Finalize", None)]:
        try:
            _require_functions(raw, name)
            _require_ok(name, int(getattr(raw, name)(argument)))
            done.append(name)
        except _StepError as exc:
            problems.append(exc.detail)
    if problems:
        raise _StepError("; ".join(problems))
    return f"{' and '.join(done)} returned CKR_OK"


def exercise(
    exports: Any,
    selector: Selector | None,
    slot_index: int | None,
    digest: str | None,
    reference: str | None,
    tell: Tell,
) -> None:
    """Take the steps of one row, and ``tell`` when each begins and how it ends.

    ``selector`` is None for the function list of C_GetFunctionList. ``slot_index`` counts the
    slots with a token, None if there is no token to use. ``digest`` is a name in `DIGESTS`.
    ``reference`` is the token that an earlier row has seen.
    """

    @contextmanager
    def step(name: str) -> Iterator[None]:
        tell("begin", name)
        try:
            yield
        except _StepError as exc:
            tell("step", Step(name, exc.outcome, exc.detail))
        except CkrAssertionError as exc:
            function = exc.operation or exc.called or name
            tell("step", Step(name, Outcome.FAILED, f"{function} returned {ckr_name(exc.rv)}"))

    look_up, initialization, same_token, digest_check, clean_up = STEPS
    raw: RawPKCS11 | None = None
    initialized = False
    slot_id: int | None = None
    session: int | None = None
    with step(look_up):
        raw, detail = (
            _legacy_table(exports) if selector is None else _selected_table(exports, selector)
        )
        tell("step", Step(look_up, Outcome.PASSED, detail))
    if raw is None:
        return
    with step(initialization):
        detail = _initialize(raw)
        initialized = True
        tell("step", Step(initialization, Outcome.PASSED, detail))
    if not initialized:
        return
    if slot_index is None:
        tell("step", Step(same_token, Outcome.NOT_TRIED, "no slot has an initialized token"))
    else:
        with step(same_token):
            seen, read = _token_at(raw, slot_index)
            outcome, detail = _compared(read, slot_index, reference)
            slot_id = seen
            if outcome is Outcome.PASSED:
                tell("identity", read.identity)
            tell("step", Step(same_token, outcome, detail))
    if digest is None and slot_id is not None:
        reason = "the token lists neither SHA-256 nor SHA-1"
        tell("step", Step(digest_check, Outcome.NOT_TRIED, reason))
    elif digest is not None and slot_id is not None:
        with step(digest_check):
            _require_functions(raw, "C_OpenSession", "C_DigestInit", "C_Digest")
            session = _open(raw, slot_id)
            tell("step", Step(digest_check, Outcome.PASSED, _digest(raw, session, digest)))
    with step(clean_up):
        tell("step", Step(clean_up, Outcome.PASSED, _clean(raw, session)))
