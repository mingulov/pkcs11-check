"""A token that can only be read.

"If the token is write-protected [...], then only read-only sessions may be opened with it"
(PKCS#11 v3.2, C_OpenSession). Such a session still makes, uses, changes and destroys session
objects, so most tests run in it. The flag ``CKF_WRITE_PROTECTED`` does not decide: the
standard leaves its meaning open, and a token may change it with the login. What decides is
that a read/write session is refused with ``CKR_TOKEN_WRITE_PROTECTED``.

From then on every call that needs a writable token is watched, see `_codes_for_a_write`:

* refused with a code that says so: the test that ends there is skipped, see `excuse`;
* accepted in a read-only session: a finding, see `take_accepted`;
* any other answer, a device error for example, keeps the verdict of the test.

A session object that is refused with one of these codes is never excused. Nothing here
costs a call on a token that opens read/write sessions.
"""

from __future__ import annotations

import ctypes
import json
import re
from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, NamedTuple

from . import known_state
from .rv import CkrAssertionError, ckr_name
from .types_std import (
    CK_ATTRIBUTE,
    CK_TOKEN_INFO,
    CKA_TOKEN,
    CKF_RW_SESSION,
    CKF_SERIAL_SESSION,
    CKF_WRITE_PROTECTED,
    CKR_OK,
    CKR_SESSION_READ_ONLY,
    CKR_SESSION_READ_ONLY_EXISTS,
    CKR_TOKEN_WRITE_PROTECTED,
    CKU_SO,
)

if TYPE_CHECKING:
    from .api import RawPKCS11

REASON = "the token is write-protected"
FLAG_MISSING = ", but CKF_WRITE_PROTECTED is not set in its token info"

_PROTECTED = frozenset({int(CKR_TOKEN_WRITE_PROTECTED)})
_NO_WRITE = _PROTECTED | {int(CKR_SESSION_READ_ONLY)}
_NOT_A_WRITE: frozenset[int] = frozenset()

#: Where the calls that make objects, or turn them into token objects, have their templates.
_TEMPLATES: dict[str, tuple[int, ...]] = {
    "C_CopyObject": (2,),
    "C_CreateObject": (1,),
    "C_DecapsulateKey": (3,),
    "C_DeriveKey": (3,),
    "C_EncapsulateKey": (3,),
    "C_GenerateKey": (2,),
    "C_GenerateKeyPair": (2, 4),
    "C_SetAttributeValue": (2,),
    "C_UnwrapKey": (5,),
    "C_UnwrapKeyAuthenticated": (5,),
}


class Refusal(NamedTuple):
    function: str
    rv: int


class Accepted(NamedTuple):
    """A call that a write-protected token must refuse, and did not."""

    function: str
    #: Whether the module refused the same request before, rather than broke a rule.
    contradicts: bool


@dataclass
class _State:
    #: The write-protected slots: whether the token info says so (None: not readable), and
    #: who was logged in when the read/write session was refused.
    slots: dict[int, tuple[bool | None, int | None]] = field(default_factory=dict)
    #: Objects that were there before, as far as a search returned them.
    old_objects: set[int] = field(default_factory=set)
    #: What the token info said to probe processes, which may use another token.
    told: list[bool | None] = field(default_factory=list)
    #: This is a probe process: its parent judges.
    telling: bool = False
    # What happened in the current test.
    refused: list[Refusal] = field(default_factory=list)
    accepted: list[Accepted] = field(default_factory=list)
    #: Calls that need no write, but were refused as if they did.
    unfounded: list[Refusal] = field(default_factory=list)

    @property
    def flag_missing(self) -> bool:
        """Whether a write-protected token does not say so in its token info."""
        return False in self.told or any(flagged is False for flagged, _ in self.slots.values())


_state = _State()


def state() -> _State:
    return _state


def is_known(slot_id: int | None = None) -> bool:
    """Whether the token of ``slot_id``, or any one, refused a session as write-protected."""
    if slot_id is None:
        return bool(_state.slots or _state.told)
    return slot_id in _state.slots


def found(raw: RawPKCS11, slot_id: int) -> None:
    """The token refused a read/write session with ``CKR_TOKEN_WRITE_PROTECTED``."""
    if slot_id not in _state.slots:
        info = CK_TOKEN_INFO()
        read = getattr(raw, "C_GetTokenInfo", None)
        known = read is not None and read(slot_id, ctypes.byref(info)) == CKR_OK
        flagged = bool(info.flags & CKF_WRITE_PROTECTED) if known else None
        _state.slots[slot_id] = (flagged, known_state.logins.get(slot_id))
        _tell(token=[slot_id, flagged])
        _refused("C_OpenSession", int(CKR_TOKEN_WRITE_PROTECTED))
    watch(raw)


def watch(raw: RawPKCS11) -> None:
    """Look at every further call of ``raw``. Only done for a write-protected token."""
    call = getattr(raw, "_call", None)
    if call is None or getattr(raw, "_writes_are_watched", False):
        return

    def watched(name: str, *args: Any) -> Any:
        codes = _codes_for_a_write(name, args)
        rv = call(name, *args)
        _note(name, args, int(rv), codes)
        return rv

    setattr(raw, "_call", watched)
    setattr(raw, "_writes_are_watched", True)


def _codes_for_a_write(name: str, args: tuple[Any, ...]) -> frozenset[int]:
    """The codes that say "no write here", if this call needs a writable token."""
    if any(_asks_for_a_token_object(args[i : i + 2]) for i in _TEMPLATES.get(name, ())):
        return _NO_WRITE
    if name in ("C_CopyObject", "C_DestroyObject", "C_SetAttributeValue"):
        # A copy is on the token like its original, unless the template says otherwise.
        return _NO_WRITE if _is_old(args[1]) else _NOT_A_WRITE
    if name in ("C_SetPIN", "C_InitPIN"):
        return _NO_WRITE
    if name == "C_InitToken":
        return _PROTECTED
    if name == "C_OpenSession":
        both = int(CKF_SERIAL_SESSION | CKF_RW_SESSION)
        return _PROTECTED if _number(args[1]) & both == both else _NOT_A_WRITE
    if name in ("C_Login", "C_LoginUser") and _number(args[1]) == int(CKU_SO):
        # The SO has read/write sessions only.
        return frozenset({int(CKR_SESSION_READ_ONLY_EXISTS)})
    return _NOT_A_WRITE


def _number(value: Any) -> int:
    value = getattr(value, "value", value)
    return value if isinstance(value, int) else -1


def _is_old(handle: Any) -> bool:
    return _number(handle) in _state.old_objects


def _asks_for_a_token_object(template: tuple[Any, ...]) -> bool:
    """Whether ``CKA_TOKEN`` is true in a template that was packed here."""
    if len(template) != 2 or getattr(template[0], "_type_", None) is not CK_ATTRIBUTE:
        return False
    attributes, count = template
    for each in _array_of(attributes)[: max(_number(count), 0)]:
        # Some tests give the flag a wrong length; the write protection may still come first.
        if each.type == int(CKA_TOKEN) and 0 < each.ulValueLen <= 8 and each.pValue:
            return ctypes.string_at(each.pValue, 1) != b"\0"
    return False


def _array_of(attributes: Any) -> Any:
    """The array that was passed, itself or cast to a pointer; tests give wrong counts for it."""
    if isinstance(attributes, ctypes.Array):
        return attributes
    if attributes:
        for kept in (attributes._objects or {}).values():  # what ctypes.cast keeps alive
            if isinstance(kept, ctypes.Array) and kept._type_ is CK_ATTRIBUTE:
                if ctypes.addressof(kept) == ctypes.addressof(attributes.contents):
                    return kept
    return ()


def _note(name: str, args: tuple[Any, ...], rv: int, codes: frozenset[int]) -> None:
    if rv in codes:
        _refused(name, rv)
    elif rv in _NO_WRITE:
        _state.unfounded.append(Refusal(name, rv))
        _tell(unfounded=[name, rv])
    elif rv != CKR_OK:
        return
    elif name == "C_InitToken":
        _state.slots.pop(_number(args[0]), None)  # a new token: ask it again
    elif name == "C_FindObjects":
        _note_old_objects(args)
    elif name == "C_OpenSession" and codes:
        slot = _number(args[0])
        # The token may lift the protection for a user, and may be another one meanwhile.
        if _state.slots.get(slot, (None, -1))[1] == known_state.logins.get(slot):
            _accepted(name, contradicts=True)
    elif codes and name not in ("C_Login", "C_LoginUser"):
        session = known_state.sessions.get(_number(args[0]))
        if session is not None and not session[1]:
            _accepted(name, contradicts=False)


def _note_old_objects(args: tuple[Any, ...]) -> None:
    out, count = args[1], getattr(args[3], "_obj", None)
    if isinstance(out, ctypes.Array) and count is not None:
        handles = {_number(each) for each in out[: _number(count)]}
        _state.old_objects |= {each for each in handles if not known_state.made_here(each)}


def _refused(function: str, rv: int) -> None:
    _state.refused.append(Refusal(function, rv))
    _tell(refused=[function, rv])


def _accepted(function: str, *, contradicts: bool) -> None:
    _state.accepted.append(Accepted(function, contradicts))
    _tell(accepted=[function, contradicts])


# -- the verdict --------------------------------------------------------------------------


def excuse(exc: BaseException | None) -> str | None:
    """Why the test that ended with ``exc`` is skipped, or None if it is not.

    The codes in question were given to writes only, or nothing is excused. So a test that
    ended with one of them, in an error or in its own verdict, ended at a write.
    """
    while exc is not None:
        if (text := getattr(exc, "_needs_a_write", None)) is not None:
            return str(text)
        record = getattr(exc, "_pkcs11_check_classification", None)
        if isinstance(exc, CkrAssertionError):
            code: str | None = ckr_name(int(exc.rv))
        else:
            code = getattr(record, "actual_ckr", None)
            # What a probe process reports about its setup is a text that ends with the code.
            if code is None and (said := re.search(r"\bCKR_\w+$", getattr(record, "summary", ""))):
                code = said[0]
        if code is not None:
            return _excuse(exc, code)
        if isinstance(exc, AssertionError) or not isinstance(exc, _outcomes()):
            return None
        exc = exc.__context__  # a verdict that does not name the code it is about
    return None


def _outcomes() -> tuple[type[BaseException], ...]:
    import pytest

    return (pytest.fail.Exception, pytest.skip.Exception, pytest.xfail.Exception)


def _excuse(exc: BaseException, code: str) -> str | None:
    if not refused_only_writes():
        return None
    for refusal in reversed(_state.refused):
        if ckr_name(refusal.rv) == code:
            text = f"{REASON}{FLAG_MISSING if _state.flag_missing else ''}"
            text += f" ({refusal.function}: {code})"
            # pytest raises the error of a shared fixture again for its other tests.
            setattr(exc, "_needs_a_write", text)
            return text
    return None


def refused_only_writes() -> bool:
    """Whether the current test met a refused write, and no refusal of anything else."""
    return bool(_state.refused) and not _state.unfounded


def describe_skips(units: Iterable[Mapping[str, Any]]) -> str | None:
    """What a run did not test because of the write protection, from its skip reasons."""
    calls: Counter[str] = Counter()
    flag_missing = False
    for unit in units:
        for reason, count in (unit.get("skip_reasons") or {}).items():
            if reason.startswith(REASON):
                called = re.search(r"\((C_\w+): ", reason)
                calls[called[1] if called else "said by its token info"] += count
                flag_missing = flag_missing or FLAG_MISSING in reason
    if not (total := calls.total()):
        return None
    one = total == 1
    were, need = ("1 test was", "it needs") if one else (f"{total} tests were", "they need")
    return (
        f"{REASON}{FLAG_MISSING if flag_missing else ''}: {were} skipped, because {need}"
        " token objects, a read/write session, a PIN change or C_InitToken"
        f" ({', '.join(f'{call} {count}' for call, count in calls.most_common())})."
        " The other tests ran in read-only sessions. Use a writable token for the rest."
    )


def take_accepted() -> list[Accepted]:
    """The writes that the token accepted since the last call."""
    taken, _state.accepted = _state.accepted, []
    return taken


def end_of_test() -> None:
    """The next test starts with nothing refused."""
    _state.refused, _state.accepted, _state.unfounded, _state.told = [], [], [], []


def forget_everything() -> None:
    """Test hook: behave like a new process."""
    global _state
    _state = _State()


# -- probe processes: the child tells what happened, the parent judges --------------------

_LINE = "WRITE_PROTECTION:"
_END_LINE = "ENDED_AT_A_WRITE:"


def tell_parent() -> None:
    """This is a probe process. Its parent removes the lines with `take_from_probe`."""
    _state.telling = True


def _tell(**what: object) -> None:
    if _state.telling:
        # One write, so that threads do not mix their lines.
        print(f"{_LINE}{json.dumps(what)}\n", end="", flush=True)


def tell_the_end(exc: BaseException) -> bool:
    """Tell the parent that the probe stopped at a write, if it did."""
    if excuse(exc) is None or not isinstance(exc, CkrAssertionError):
        return False
    print(_END_LINE + json.dumps([exc.called or exc.operation, int(exc.rv)]), flush=True)
    return True


def take_from_probe(stdout: str) -> str:
    """Note what a probe process told. Returns its output without those lines."""
    kept = []
    for line in stdout.splitlines(keepends=True):
        if not line.startswith(_LINE):
            kept.append(line)
            continue
        try:
            ((what, value),) = json.loads(line.removeprefix(_LINE)).items()
            first, second = value
        except (ValueError, TypeError, AttributeError):
            continue  # cut off by a crash, which has its own verdict
        if what == "token":
            _state.told.append(second)
        elif what == "refused":
            _state.refused.append(Refusal(first, second))
        elif what == "unfounded":
            _state.unfounded.append(Refusal(first, second))
        elif what == "accepted":
            _state.accepted.append(Accepted(first, second))
    return "".join(kept)


def refused_write_from(stdout: str) -> CkrAssertionError | None:
    """The refused write that ended a probe process, if that is all it reported."""
    lines = [line for line in stdout.splitlines() if line.strip()]
    if len(lines) != 1 or not lines[0].startswith(_END_LINE):
        return None
    try:
        function, rv = json.loads(lines[0].removeprefix(_END_LINE))
    except (ValueError, TypeError):
        return None
    return CkrAssertionError(f"probe process: {function} returned {ckr_name(rv)}", rv, function)


__all__ = [
    "FLAG_MISSING",
    "REASON",
    "Accepted",
    "Refusal",
    "describe_skips",
    "end_of_test",
    "excuse",
    "forget_everything",
    "found",
    "is_known",
    "refused_only_writes",
    "refused_write_from",
    "state",
    "take_accepted",
    "take_from_probe",
    "tell_parent",
    "tell_the_end",
    "watch",
]
