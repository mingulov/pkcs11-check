"""How much data the module handled in each kind of operation, to judge a later error by it.

``C_Sign`` and the other calls that carry out an operation do not name the mechanism or the
key. So the start of each operation is remembered by session, and a call that worked is noted
with its function, its start (mechanism, kind of key and numbers of the parameter, see
`rv.Asked`) and the most data that it worked with. If the module then gives an error without a
reason for no more data than that, it contradicts itself. More data may be beyond a limit.

This makes no call to the module, and keeps one entry for each kind.
"""

from __future__ import annotations

from typing import Any, NamedTuple

from .known_state import asks_for_login, is_known_key
from .rv import Asked, Work
from .types_std import CKR_BUFFER_TOO_SMALL, CKR_OK

_OK, _TOO_SMALL = int(CKR_OK), int(CKR_BUFFER_TOO_SMALL)


class _Does(NamedTuple):
    """What a call does with the operation, or the two operations, of its session."""

    starts: tuple[str, ...]
    #: Where the lengths of its data are among the arguments.
    lengths: tuple[int, ...] = ()
    #: Where its output buffer is. Without a buffer the call asks only for the length.
    output: int | None = None
    #: The data belong to those of the calls before.
    adds: bool = False
    ends: bool = False
    #: Where a message function has its own parameter.
    parameter: int | None = None


def _classic() -> dict[str, _Does]:
    found = {}
    for name in ("Digest", "Encrypt", "Decrypt", "Sign", "Verify", "SignRecover", "VerifyRecover"):
        start = (f"C_{name}Init",)
        output = None if name == "Verify" else 3
        found[f"C_{name}"] = _Does(start, (2,), output, ends=True)
        if name.endswith("Recover"):
            continue
        part = 3 if name in ("Encrypt", "Decrypt") else None
        found[f"C_{name}Update"] = _Does(start, (2,), part, adds=True)
        last = None if name == "Verify" else 1
        found[f"C_{name}Final"] = _Does(start, (), last, adds=True, ends=True)
    for name, one, two in (
        ("C_DigestEncryptUpdate", "C_DigestInit", "C_EncryptInit"),
        ("C_DecryptDigestUpdate", "C_DecryptInit", "C_DigestInit"),
        ("C_SignEncryptUpdate", "C_SignInit", "C_EncryptInit"),
        ("C_DecryptVerifyUpdate", "C_DecryptInit", "C_VerifyInit"),
    ):
        found[name] = _Does((one, two), (2,), 3, adds=True)
    return found


def _message() -> dict[str, _Does]:
    found = {}
    for name in ("Encrypt", "Decrypt", "Sign", "Verify"):
        start = (f"C_Message{name}Init",)
        hides = name in ("Encrypt", "Decrypt")
        lengths, output = ((4, 6), 7) if hides else ((4,), 5 if name == "Sign" else None)
        found[f"C_{name}Message"] = _Does(start, lengths, output, parameter=1)
        # Only the last part of a signature has an output, and the others give no buffer. So
        # a call for the length looks like a part: both are of the kind without a buffer.
        found[f"C_{name}MessageBegin"] = _Does(start, (4,) if hides else (), parameter=1)
        part = None if name == "Verify" else 5
        found[f"C_{name}MessageNext"] = _Does(start, (4,), part, adds=True, parameter=1)
        found[f"C_Message{name}Final"] = _Does(start, ends=True)
    return found


#: The calls that carry out an operation.
DOES = {
    **_classic(),
    **_message(),
    "C_VerifySignature": _Does(("C_VerifySignatureInit",), (2,), ends=True),
    "C_VerifySignatureUpdate": _Does(("C_VerifySignatureInit",), (2,), adds=True),
    "C_VerifySignatureFinal": _Does(("C_VerifySignatureInit",), adds=True, ends=True),
    "C_DigestXof": _Does(("C_DigestXofInit",), (2, 4), ends=True),
    "C_DigestXofUpdate": _Does(("C_DigestXofInit",), (2,), adds=True),
}
STARTS = frozenset(start for does in DOES.values() for start in does.starts)
#: These can end every operation of a session, or replace it.
_ENDS_ALL = frozenset({"C_CloseSession", "C_SessionCancel", "C_SetOperationState"})

#: The calls that `follow` needs to see.
CHANGES = STARTS | _ENDS_ALL | DOES.keys() | {"C_CloseAllSessions", "C_Finalize"}


class _Operation:
    """An operation that a session has started, and how much data it has got."""

    __slots__ = ("start", "total")

    def __init__(self, start: tuple[object, ...]) -> None:
        self.start = start
        self.total = 0


_running: dict[tuple[int, str], _Operation] = {}


def _number(value: Any) -> int:
    value = getattr(value, "value", value)
    return value if isinstance(value, int) else -1


def work_of(name: str, args: tuple[Any, ...]) -> Work | None:
    """What this call is about to do, or None if its operation is not known."""
    does = DOES.get(name)
    if does is None or not args:
        return None
    session = _number(args[0])
    running = [_running.get((session, start)) for start in does.starts]
    places = (*does.lengths, does.output or 0, does.parameter or 0)
    if None in running or max(places) >= len(args):
        return None
    lengths = [_number(args[place]) for place in does.lengths]
    if any(length < 0 for length in lengths):
        return None
    size = sum(lengths)
    operations = [each for each in running if each is not None]
    total = size + (max(each.total for each in operations) if does.adds else 0)
    parameter = None if does.parameter is None else args[does.parameter]
    kind = (
        name,
        does.output is not None and not args[does.output],
        # Some modules cannot take no data at all: that says nothing about other data.
        size == 0 if does.lengths else total == 0,
        getattr(getattr(parameter, "_obj", None), "_numbers", None),
        *(each.start for each in operations),
    )
    return Work(kind, total)


def follow(name: str, args: tuple[Any, ...], asked: Asked, work: Work | None, rv: int) -> None:
    """Keep up with the operations of the session after the call returned ``rv``."""
    if name in STARTS:
        if rv != _OK or not args:
            return
        key = (_number(args[0]), name)
        # Without its login, an operation of such a key has to be refused.
        waits = len(args) > 2 and asks_for_login(_number(args[2]))
        known = asked.mechanism is not None and all(is_known_key(facts) for facts in asked.keys)
        if known and not waits:
            _running[key] = _Operation(tuple(asked[:4]))
        else:
            _running.pop(key, None)
    elif (does := DOES.get(name)) is not None:
        if not args or rv == _TOO_SMALL:
            return
        session = _number(args[0])
        asks = work is not None and work.kind[1]
        if rv == _OK and asks and name != "C_SignMessageNext":
            return
        for start in does.starts:
            if rv != _OK or does.ends or work is None:
                _running.pop((session, start), None)
            elif (operation := _running.get((session, start))) is not None:
                operation.total = work.size if does.adds or name.endswith("Begin") else 0
    elif rv == _OK and name in _ENDS_ALL and args:
        session = _number(args[0])
        for key in [key for key in list(_running) if key[0] == session]:
            _running.pop(key, None)
    elif name in ("C_CloseAllSessions", "C_Finalize"):
        _running.clear()


def forget_operations() -> None:
    """Test hook: behave like a new process."""
    _running.clear()
