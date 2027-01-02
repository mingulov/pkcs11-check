"""How much data the module handled in each kind of operation, to judge a later error by it.

``C_Sign`` and the other calls that carry out an operation do not name the mechanism or the
key. So the start of each operation is remembered by session, and a call that worked is noted
with its function, its start (mechanism, kind of key and numbers of the parameter, see
`rv.Asked`) and the most data that it worked with. If the module then gives an error without a
reason for no more data than that, it contradicts itself. More data may be beyond a limit.

A call that opens or checks data is different: many tests send it changed data, another key or
another context, which it has to refuse. The arguments do not show that, and a test can forget
to say it. So a refusal counts only if the data are known to be good (`_is_good`): the module
made them itself with the same mechanism, parameter and key, or it took the very same before in
this test. A test vector says it with `classification.set_mechanism`.

C_EncapsulateKey, C_DecapsulateKey, C_UnwrapKey and C_DeriveKey do all in one call, which names the
mechanism and the key. Here only the same request counts, apart from the label and the ID of the
new key: a token can have a policy for the attributes of a new key, and a limit for its size has
two ends. The parameter of a derivation has to be the same too, because it may be wrong.

This makes no call to the module, and keeps one entry for each kind.
"""

from __future__ import annotations

import ctypes
import hashlib
from typing import Any, NamedTuple

from . import key_login, known_state
from .known_state import asks_for_login, is_known_key
from .rv import NO_REASON_RVS, Asked, Work, last_call, this_test
from .types_std import (
    CKA_ID,
    CKA_LABEL,
    CKF_DECRYPT,
    CKF_DIGEST,
    CKF_ENCRYPT,
    CKF_MESSAGE_DECRYPT,
    CKF_MESSAGE_ENCRYPT,
    CKF_MESSAGE_SIGN,
    CKF_MESSAGE_VERIFY,
    CKF_SIGN,
    CKF_SIGN_RECOVER,
    CKF_VERIFY,
    CKF_VERIFY_RECOVER,
    CKM_RSA_X_509,
    CKR_BUFFER_TOO_SMALL,
    CKR_OK,
)

_OK, _TOO_SMALL = int(CKR_OK), int(CKR_BUFFER_TOO_SMALL)
_RAW_RSA = int(CKM_RSA_X_509)
#: Names of an object. Everything else in a template can be the reason for a refusal.
_ONLY_NAMES = frozenset({int(CKA_LABEL), int(CKA_ID)})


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
        # Only the last part of a signature has an output, see `_asks_for_a_length`.
        found[f"C_{name}MessageBegin"] = _Does(start, (4,) if hides else (), parameter=1)
        part = None if name == "Verify" else 5
        found[f"C_{name}MessageNext"] = _Does(start, (4,), part, adds=True, parameter=1)
        found[f"C_Message{name}Final"] = _Does(start, ends=True)
    return found


#: The calls that carry out a whole operation with a key: they have no start.
WHOLE_CALLS = {
    "C_EncapsulateKey": _Does((), output=5),
    "C_DecapsulateKey": _Does((), (6,)),
    "C_UnwrapKey": _Does((), (4,)),
    "C_DeriveKey": _Does(()),
}
#: Where they have the template of the new key.
_NEW_KEY = {"C_EncapsulateKey": 3, "C_DecapsulateKey": 3, "C_UnwrapKey": 5, "C_DeriveKey": 3}
#: Those that make a sealed key, and those that open one, with the place of its buffer. The two
#: that belong together have the same name here.
_MAKES_A_SEALED_KEY = {"C_WrapKey": ("wrap", 4), "C_EncapsulateKey": ("encapsulate", 5)}
_OPENS_A_SEALED_KEY = {"C_UnwrapKey": ("wrap", 3), "C_DecapsulateKey": ("encapsulate", 5)}

#: The calls that carry out an operation.
DOES = {
    **WHOLE_CALLS,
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
_ENDS_ALL = frozenset({"C_CloseSession", "C_SetOperationState"})
#: The flag of C_SessionCancel for the operation of each start (v3.2, section 5.6.5).
_CANCELED_BY = {
    "C_DigestInit": int(CKF_DIGEST),
    "C_DigestXofInit": int(CKF_DIGEST),
    "C_EncryptInit": int(CKF_ENCRYPT),
    "C_DecryptInit": int(CKF_DECRYPT),
    "C_SignInit": int(CKF_SIGN),
    "C_SignRecoverInit": int(CKF_SIGN_RECOVER),
    "C_VerifyInit": int(CKF_VERIFY),
    "C_VerifySignatureInit": int(CKF_VERIFY),
    "C_VerifyRecoverInit": int(CKF_VERIFY_RECOVER),
    "C_MessageEncryptInit": int(CKF_MESSAGE_ENCRYPT),
    "C_MessageDecryptInit": int(CKF_MESSAGE_DECRYPT),
    "C_MessageSignInit": int(CKF_MESSAGE_SIGN),
    "C_MessageVerifyInit": int(CKF_MESSAGE_VERIFY),
}

_CHANGE_A_PIN = frozenset({"C_InitPIN", "C_InitToken", "C_SetPIN"})

#: The calls that `follow` needs to see.
CHANGES = (
    STARTS
    | _ENDS_ALL
    | DOES.keys()
    | {"C_CloseAllSessions", "C_Finalize", "C_GenerateKeyPair", "C_SessionCancel", "C_WrapKey"}
    | _CHANGE_A_PIN
)


class _Uses(NamedTuple):
    """What a call says about data that another call makes or checks.

    Each is the place of a buffer among the arguments; its length is the next argument. The
    ``sealed`` data are the signature or the ciphertext, the ``plain`` ones belong to it.
    """

    #: The two calls that belong together have the same name here.
    about: str
    sealed: int | None = None
    plain: int | None = None
    #: The sealed data are an output of the call.
    makes: bool = False
    #: A message function has its parameter in each call.
    parameter: int | None = None


#: The calls that end with a signature or ciphertext, and those that judge one. Of the functions
#: that open or check data, those that are not here are never compared: see `_NOT_JUDGED`.
_USES = {
    "C_Sign": _Uses("sign", 3, 1, makes=True),
    "C_SignFinal": _Uses("sign", 1, makes=True),
    "C_Verify": _Uses("sign", 3, 1),
    "C_VerifyFinal": _Uses("sign", 1),
    "C_VerifySignature": _Uses("sign", None, 1),
    "C_VerifySignatureFinal": _Uses("sign"),
    "C_SignRecover": _Uses("recover", 3, makes=True),
    "C_VerifyRecover": _Uses("recover", 1),
    "C_Encrypt": _Uses("encrypt", 3, makes=True),
    "C_EncryptFinal": _Uses("encrypt", 1, makes=True),
    "C_Decrypt": _Uses("encrypt", 1),
    "C_DecryptFinal": _Uses("encrypt"),
    "C_SignMessage": _Uses("message sign", 5, 3, makes=True, parameter=1),
    "C_VerifyMessage": _Uses("message sign", 5, 3, parameter=1),
    "C_EncryptMessage": _Uses("message encrypt", 7, 3, makes=True, parameter=1),
    "C_DecryptMessage": _Uses("message encrypt", 5, 3, parameter=1),
}
#: These get data in parts before the module can know whether they are right, or none at all. So
#: an error of theirs is no verdict about the data.
_NO_VERDICT = frozenset(
    {"C_VerifyUpdate", "C_VerifySignatureUpdate", "C_DecryptUpdate"}
    | {"C_DecryptDigestUpdate", "C_DecryptVerifyUpdate"}
    | {"C_DecryptMessageBegin", "C_VerifyMessageBegin"}
    | {"C_MessageDecryptFinal", "C_MessageVerifyFinal"}
)
#: The last part has the tag or signature, and nothing puts the parts of a message together.
_NOT_JUDGED = frozenset(
    name
    for name in DOES
    if ("Verify" in name or "Decrypt" in name) and name not in _NO_VERDICT | _USES.keys()
)


class _Operation:
    """An operation that a session has started, and how much data it has got."""

    __slots__ = ("about", "key", "parts", "sealed", "start", "total")

    def __init__(self, start: tuple[object, ...]) -> None:
        self.start = start
        self.total = 0
        #: Mechanism and data of its parameter, None if that is not known.
        self.about: tuple[object, ...] | None = None
        self.key: int | None = None
        #: The data so far, None if a part could not be read: those that are signed, or the
        #: ciphertext, which the parts of an encryption return.
        self.parts: Any = None
        #: The signature, if the start gave it.
        self.sealed: bytes | None = None


_running: dict[tuple[int, str], _Operation] = {}
#: The start of the last operation in each session.
_last_start: dict[int, str] = {}


#: Signatures and ciphertexts that the module made, or took in this test: with the numbers of
#: the keys that did it. Only the newest are kept.
_good: dict[tuple[object, ...], set[int]] = {}
_MOST_GOOD = 4096
#: So many bytes of a call or an operation are compared. To read the 4 GiB of some tests takes
#: seconds, and no test gives them to the module a second time. Of more data nothing is known, so
#: an error for them counts as one for data that may be wrong.
_MOST_DATA = 1 << 26
#: The other key of a pair, by number. Of an imported pair it is known once one of them opened
#: what the other had made.
_partner: dict[int, int] = {}
#: The test in which `_taken` and `_met` were learned. A run may give each test a process of its
#: own, and the verdict must not depend on that.
_learned_in = ""
_taken: set[tuple[tuple[object, ...], int]] = set()
_met: set[tuple[int, int]] = set()


def _number(value: Any) -> int:
    value = getattr(value, "value", value)
    return value if isinstance(value, int) else -1


def _bytes_at(args: tuple[Any, ...], place: int | None) -> bytes | ctypes.Array[Any] | None:
    """The buffer at ``place`` with the length after it.

    None if it is not surely readable, or too long to compare it.
    This is a view of the buffer and no copy, because it may be very large. It is only good
    during the call.
    """
    if place is None or place + 1 >= len(args):
        return None
    buffer, given = args[place], args[place + 1]
    length = _number(getattr(given, "_obj", given))
    if length == 0:
        return b""
    if length > _MOST_DATA:
        return None
    if isinstance(buffer, bytes):
        return buffer[:length] if 0 < length <= len(buffer) else None
    if not isinstance(buffer, ctypes.Array) or not 0 < length <= ctypes.sizeof(buffer):
        return None
    return (ctypes.c_ubyte * length).from_address(ctypes.addressof(buffer))


def _parts_of(value: Any) -> list[Any]:
    """The arrays and structures that a ctypes object keeps alive, itself first."""
    found: list[Any] = []
    seen: set[int] = set()
    waiting = [value]
    while waiting:
        each = waiting.pop(0)
        if id(each) in seen:  # a pointer keeps itself
            continue
        seen.add(id(each))
        if isinstance(each, ctypes.Array | ctypes.Structure):
            found.append(each)
        kept = each if isinstance(each, dict) else getattr(each, "_objects", None)
        if isinstance(kept, dict):
            waiting += list(kept.values())
    return found


def _pointers_in(value: ctypes.Structure) -> int:
    found = 0
    for name, *_ in value._fields_:
        field = getattr(value, name)
        if isinstance(field, ctypes.Structure):
            found += _pointers_in(field)
        elif isinstance(field, ctypes._Pointer):
            found += bool(field)
    return found + sum(
        1 for name, kind, *_ in value._fields_ if kind is ctypes.c_void_p and getattr(value, name)
    )


def _numbers_in(value: ctypes.Structure) -> tuple[object, ...]:
    """Numbers and arrays in a structure, but no address."""
    found: list[object] = []
    for name, kind, *_ in value._fields_:
        field = getattr(value, name)
        if isinstance(field, ctypes.Structure):
            found.append(_numbers_in(field))
        elif isinstance(field, ctypes.Array):
            found.append(bytes(field))
        elif isinstance(field, int) and kind is not ctypes.c_void_p:
            found.append(field)
    return tuple(found)


def _data_of(argument: Any) -> tuple[object, ...] | None:
    """All data of a parameter that is given with ``byref``, or None if some are not known.

    Nothing is read through a pointer: tests also send wild ones. A structure of ctypes keeps
    the buffers that it points to, and one that has more pointers than buffers is not known.
    """
    if argument is None:
        return ()
    given = getattr(argument, "_obj", None)
    if not isinstance(given, ctypes.Structure):
        return None
    parts = _parts_of(given)
    structures = [part for part in parts if isinstance(part, ctypes.Structure)]
    if sum(map(_pointers_in, structures)) > len(parts) - 1:
        return None
    return tuple(
        _numbers_in(part) if isinstance(part, ctypes.Structure) else bytes(part) for part in parts
    )


def _of_key(handle: int) -> int | None:
    """The number of the object with ``handle``: a later object may get the same handle."""
    home = known_state._key_sessions.get(handle)
    return None if home is None else home[1]


def _begun(name: str, args: tuple[Any, ...], start: tuple[object, ...]) -> _Operation:
    """The operation that ``name`` started."""
    operation = _Operation(start)
    if len(args) > 2 and "Digest" not in name:
        operation.key = _of_key(_number(args[2]))
        if (data := _data_of(args[1])) is not None:
            operation.about = data
        operation.parts = hashlib.blake2b(digest_size=16)
        if name == "C_VerifySignatureInit":
            sealed = _bytes_at(args, 3)
            operation.sealed = None if sealed is None else bytes(sealed)
    return operation


def _add_part(name: str, args: tuple[Any, ...], does: _Does, operation: _Operation) -> None:
    """Add what a call for a part of the data gave, or for an encryption what it returned."""
    if operation.parts is None:
        return
    encrypts = name == "C_EncryptUpdate"
    part = _bytes_at(args, does.output if encrypts else does.lengths[0] - 1)
    if part is None or operation.total + len(part) > _MOST_DATA:
        operation.parts = None
    else:
        operation.parts.update(part)


def _what(name: str, args: tuple[Any, ...], operation: _Operation) -> tuple[object, ...] | None:
    """The sealed data of a call with all that has to fit them, or None if it is not known."""
    uses = _USES[name]
    if operation.about is None or operation.key is None:
        return None
    parameter = () if uses.parameter is None else _data_of(args[uses.parameter])
    in_parts = name.endswith("Final")
    if parameter is None or (in_parts and operation.parts is None):
        return None
    parts = operation.parts.copy() if in_parts else hashlib.blake2b(digest_size=16)
    if uses.about == "encrypt":  # one ciphertext, however it was cut
        last = b"" if uses.sealed is None else _bytes_at(args, uses.sealed)
        if last is None:
            return None
        parts.update(last)
        return uses.about, operation.about, parts.digest()
    plain = b"" if uses.plain is None else _bytes_at(args, uses.plain)
    sealed = operation.sealed if uses.sealed is None else _bytes_at(args, uses.sealed)
    if plain is None or sealed is None:
        return None
    parts.update(plain)
    signed = hashlib.blake2b(sealed, digest_size=16).digest()
    return uses.about, operation.about, parameter, parts.digest(), signed


def _this_test_only() -> None:
    global _learned_in
    if (test := this_test()) != _learned_in:
        _taken.clear()
        _met.clear()
        _learned_in = test


def _note_good(name: str, args: tuple[Any, ...], operation: _Operation) -> None:
    """Remember what the module made, or that it took data and with which key."""
    if (what := _what(name, args, operation)) is None or operation.key is None:
        return
    _remember_good(what, operation.key, made=_USES[name].makes)


def _remember_good(what: tuple[object, ...], key: int, *, made: bool) -> None:
    if made:
        _good.setdefault(what, set()).add(key)
        if len(_good) > _MOST_GOOD:
            _good.pop(next(iter(_good)), None)
        return
    _this_test_only()
    _taken.add((what, key))
    _met.update((key, maker) for maker in _good.get(what, ()))


def _is_good(name: str, args: tuple[Any, ...], operation: _Operation) -> bool:
    """Whether the data of a call that opens or checks them are right, as far as is known."""
    if (what := _what(name, args, operation)) is None or operation.key is None:
        return False
    return _is_known_good(what, operation.key)


def _is_known_good(what: tuple[object, ...], key: int) -> bool:
    _this_test_only()
    makers = _good.get(what, set())
    return (
        (what, key) in _taken
        or key in makers
        or _partner.get(key) in makers
        or any((key, maker) in _met for maker in makers)
    )


def _note_data(name: str, args: tuple[Any, ...], operation: _Operation, rv: int) -> None:
    """Learn from a call that worked, or tell the judge whether one that failed may count."""
    uses = _USES.get(name)
    if rv != _OK:
        if name in _NOT_JUDGED:
            last_call.may_be_wrong = True
        elif uses is not None and not uses.makes and rv in NO_REASON_RVS:
            last_call.may_be_wrong = not _is_good(name, args, operation)
    elif uses is not None:
        _note_good(name, args, operation)
    elif len(DOES[name].starts) > 1:
        # Each operation gets the output of the other one, or its input.
        for start in DOES[name].starts:
            _running[(_number(args[0]), start)].parts = None
    elif DOES[name].adds and DOES[name].lengths and DOES[name].parameter is None:
        _add_part(name, args, DOES[name], operation)


def _sealed_key(name: str, args: tuple[Any, ...]) -> tuple[tuple[object, ...], int] | None:
    """The wrapped key or KEM ciphertext of a call with what has to fit it, and its key."""
    about, place = {**_MAKES_A_SEALED_KEY, **_OPENS_A_SEALED_KEY}[name]
    if len(args) <= place + 1 or not args[place]:
        return None
    sealed, parameter, key = _bytes_at(args, place), _data_of(args[1]), _of_key(_number(args[2]))
    if not sealed or parameter is None or key is None:
        return None
    return (about, parameter, hashlib.blake2b(sealed, digest_size=16).digest()), key


def _new_key(template: Any, count: Any) -> dict[int, bytes] | None:
    """What a template asks for, without the names of the key, or None if it is not known."""
    if template is None and _number(count) == 0:
        return {}
    parts = getattr(template, "_parts", None)
    if parts is None or len(parts) != _number(count):
        return None
    return {
        int(part.attribute.type): b"" if part.storage is None else bytes(part.storage)
        for part in parts
        if int(part.attribute.type) not in _ONLY_NAMES
    }


def _work_of_whole(name: str, args: tuple[Any, ...]) -> Work | None:
    """`work_of` for one of `WHOLE_CALLS`."""
    does, place = WHOLE_CALLS[name], _NEW_KEY[name]
    if len(args) <= max(place + 1, does.output or 0, *does.lengths):
        return None
    given, key = getattr(args[1], "_obj", None), _number(args[2])
    mechanism, facts = getattr(given, "mechanism", None), known_state.key_for(name, key)
    if not isinstance(mechanism, int) or not is_known_key(facts):
        return None
    if asks_for_login(key) or known_state.forbids(key, mechanism):
        return None  # it has to be refused
    new, data = _new_key(args[place], args[place + 1]), _data_of(args[1])
    if new is None or data is None:
        return None
    if name in _OPENS_A_SEALED_KEY:
        data = ()  # `_note_whole` compares it, together with the sealed key
    asks = does.output is not None and not args[does.output]  # it proves nothing about the call
    # A token can have a policy for the new key, and a limit for its size at both ends. So
    # another template or length is another request, and not more or less of the same.
    lengths = tuple(_number(args[each]) for each in does.lengths)
    return Work((name, asks, mechanism, facts, data, lengths, *sorted(new.items())), 0)


def _note_whole(name: str, args: tuple[Any, ...], rv: int) -> None:
    """`_note_data` for a call that has no start."""
    last_call.may_be_wrong = False
    if name not in _MAKES_A_SEALED_KEY and name not in _OPENS_A_SEALED_KEY:
        return
    sealed = _sealed_key(name, args) if rv == _OK or name in _OPENS_A_SEALED_KEY else None
    if rv != _OK:
        opens = name in _OPENS_A_SEALED_KEY
        last_call.may_be_wrong = opens and (sealed is None or not _is_known_good(*sealed))
    elif sealed is not None:
        _remember_good(*sealed, made=name in _MAKES_A_SEALED_KEY)


def _asks_for_a_length(name: str, does: _Does, args: tuple[Any, ...]) -> bool | None:
    """Whether the call gives no buffer for its output, only to learn the length of that.

    None for a part of a message to sign that is not the last one: it has no output at all, and
    says so without a place for the length (PKCS#11 v3.2, section 5.14.4).
    """
    if name == "C_SignMessageNext" and not (len(args) > 6 and args[6]):
        return None
    return does.output is not None and not args[does.output]


def work_of(name: str, args: tuple[Any, ...]) -> Work | None:
    """What this call is about to do, or None if its operation is not known."""
    does = DOES.get(name)
    if does is None or not args:
        return None
    if name in WHOLE_CALLS:
        return _work_of_whole(name, args)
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
    # Some modules cannot take no data at all: that says nothing about other data. Raw RSA needs
    # zeros before a short block (v3.2, section 6.1.12), so there only the same length counts.
    alike: int = size == 0 if does.lengths else total == 0
    if any(each.start[1:2] == (_RAW_RSA,) for each in operations):
        alike = total
    kind = (
        name,
        _asks_for_a_length(name, does, args),
        alike,
        getattr(getattr(parameter, "_obj", None), "_numbers", None),
        *(each.start for each in operations),
    )
    return Work(kind, total)


def follow(name: str, args: tuple[Any, ...], asked: Asked, work: Work | None, rv: int) -> None:
    """Keep up with the operations of the session after the call returned ``rv``."""
    if name in _MAKES_A_SEALED_KEY or name in WHOLE_CALLS:
        _note_whole(name, args, rv)
    elif name in STARTS:
        if rv != _OK or not args:
            return
        _last_start[_number(args[0])] = name
        key = (_number(args[0]), name)
        # Without its login, an operation of such a key has to be refused.
        waits = len(args) > 2 and asks_for_login(_number(args[2]))
        known = asked.mechanism is not None and all(is_known_key(facts) for facts in asked.keys)
        if known and not waits:
            _running[key] = _begun(name, args, tuple(asked[:4]))
        else:
            _running.pop(key, None)
    elif (does := DOES.get(name)) is not None:
        if not args or rv == _TOO_SMALL:
            return
        session = _number(args[0])
        asks = work is not None and work.kind[1]
        last_call.may_be_wrong = False
        if work is not None and not (rv == _OK and asks):
            _note_data(name, args, _running[(session, does.starts[0])], rv)
        if rv == _OK and asks:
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
    elif rv == _OK and name == "C_SessionCancel" and len(args) > 1:
        session, flags = _number(args[0]), _number(args[1])
        for start, flag in _CANCELED_BY.items():
            if flags & flag:
                _running.pop((session, start), None)
    elif name == "C_CloseAllSessions" and args:
        slot = _number(args[0])
        for key in list(_running):
            # A session that nobody saw being opened may be one of this slot.
            if known_state.sessions.get(key[0], (slot, False))[0] == slot:
                _running.pop(key, None)
    elif name == "C_Finalize":
        _running.clear()
    elif name in _CHANGE_A_PIN:
        key_login.pin_changed()
    elif rv == _OK and name == "C_GenerateKeyPair" and len(args) > 7:
        one, other = (_of_key(_number(getattr(args[n], "_obj", None))) for n in (6, 7))
        if one is not None and other is not None:
            _partner[one], _partner[other] = other, one


def mechanism_of(name: str, args: tuple[Any, ...]) -> int | None:
    """The mechanism of the operation that this call goes on with, if that is known."""
    does = DOES.get(name)
    if does is None or not args:
        return None
    for start in does.starts:
        running = _running.get((_number(args[0]), start))
        if running is not None and isinstance(running.start[1], int):
            return running.start[1]
    return None


def last_start(session: int) -> str | None:
    """The call that started the last operation of the session, if one was seen."""
    return _last_start.get(session)


def forget_operations() -> None:
    """Test hook: behave like a new process."""
    for each in (_running, _last_start, _good, _partner, _taken, _met):
        each.clear()
