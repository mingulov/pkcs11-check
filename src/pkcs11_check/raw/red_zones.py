"""Every buffer that a module may write to stands between two zones with a known pattern.

A module that writes one byte behind an output buffer damages the memory of the application.
Most tests do not see that: the result is right, and a later test pays for the damage. So the
call layer gives the module a copy of each output buffer, with a zone in front of it and one
behind it, and looks at both after every call. Then the result goes back to the caller. No test
has to do anything for it, and what lands in a zone does not harm this process.

What only goes to the module is compared before and after the call: data, PINs, templates and
mechanism parameters. The standard names each location that "receives" something (`_WRITTEN` has
those that are not arguments), and the functions that may change the whole mechanism
(`_MAY_CHANGE_MECHANISM`). Nothing else may change: section 5.2 lets an application make the same
call twice, first for the length and then for the output.

`watch_memory` adds more. What the module only reads gets a copy as well, next to a page that
nobody may touch (`forbidden_pages`). So a module that reads behind its data, or in front of it, is
found too. The copy of a structure points to copies, see `pointer_fields`. These copies are gone
after the call, and their memory stays under watch for some calls more: a module that has kept a
pointer and uses it later is found. `_USED_LATER` says where the standard lets it do that. And an
output buffer has another pattern in it before each call, so output that is reported and was not
written is known. The caller finds its own bytes wherever the module wrote nothing.

A copy must never change what the module gets or what the test sees, so only plain shapes have
one: numbers, lists of numbers, structures and buffers without pointers, and the values of
attributes. If anything about a call is not known for certain, the module gets the arguments of the
test as they are, and this call is not looked at (`_NotPlainError`, `_why_not`). Two examples are an
output with pointers to itself, and two pointers of a call that lead to the same memory: what the
module writes through one of them it must find through the other.

A test may lie about a buffer on purpose, or pass an address that is not valid. So only memory
that Python has allocated itself is touched here, and only as far as it reaches. `left_out`
counts what was not looked at, and why.

The values stay here: a finding has only sizes and positions.
"""

from __future__ import annotations

import ctypes
import re
import sys
import threading
import time
from collections import Counter
from collections.abc import Callable, Iterator
from contextlib import suppress
from ctypes import addressof, alignment, byref, sizeof
from dataclasses import dataclass, field
from functools import cache
from hashlib import shake_128
from sys import byteorder
from typing import Any, Literal, NamedTuple
from zlib import crc32

from pkcs11_check.core import process_log

from . import call_checks, forbidden_pages, metadata_std, operations, types_std
from .call_checks import CallChecks, Name
from .draft33 import DRAFT_MECHANISMS
from .forbidden_pages import Hit, Lent, Region
from .nonce_units import sends_bytes
from .pointer_fields import POINTER, ULONG, PointerField, pointer_fields
from .probe_lines import take, tell
from .rv import ckr_name, this_test
from .types_std import (
    CK_AES_GCM_PARAMS,
    CK_ATTRIBUTE,
    CK_CCM_MESSAGE_PARAMS,
    CK_CCM_WRAP_PARAMS,
    CK_CMS_SIG_PARAMS,
    CK_DERIVED_KEY,
    CK_DSA_PARAMETER_GEN_PARAM,
    CK_GCM_MESSAGE_PARAMS,
    CK_GCM_PARAMS,
    CK_GCM_WRAP_PARAMS,
    CK_KEA_DERIVE_PARAMS,
    CK_MECHANISM,
    CK_PBE_PARAMS,
    CK_SALSA20_CHACHA20_POLY1305_MSG_PARAMS,
    CK_SSL3_KEY_MAT_OUT,
    CK_SSL3_KEY_MAT_PARAMS,
    CK_SSL3_MASTER_KEY_DERIVE_PARAMS,
    CK_TLS12_EXTENDED_MASTER_KEY_DERIVE_PARAMS,
    CK_TLS12_KEY_MAT_PARAMS,
    CK_TLS12_MASTER_KEY_DERIVE_PARAMS,
    CK_TLS_PRF_PARAMS,
    CK_UNAVAILABLE_INFORMATION,
    CK_WTLS_KEY_MAT_OUT,
    CK_WTLS_KEY_MAT_PARAMS,
    CK_WTLS_MASTER_KEY_DERIVE_PARAMS,
    CK_WTLS_PRF_PARAMS,
    CKA_ALLOWED_MECHANISMS,
    CKA_VENDOR_DEFINED,
    CKF_ARRAY_ATTRIBUTE,
    CKF_ASYNC_SESSION,
    CKG_NO_GENERATE,
    CKM_ACTI,
    CKM_HOTP,
    CKM_SECURID,
    CKM_VENDOR_DEFINED,
    CKR_OK,
    CKR_PENDING,
)

#: Bytes in a zone.
ZONE = 256
#: Larger buffers are not copied. Of them only the bytes behind the declared length are compared.
LARGEST = 1 << 20
#: So much of the caller's own memory behind a declared length is copied too, for tests that
#: declare less than there is and look at the rest themselves.
_REST = 1024
#: Of larger data only the two ends are compared.
_END = 4096

_LABEL_SIZE = 32  # "This string MUST be padded with blank characters", C_InitToken
_OK, _PENDING = int(CKR_OK), int(CKR_PENDING)
_CArg = type(byref(ctypes.c_int()))
_Data: Any = ctypes.c_int.__mro__[2]
_Function: Any = ctypes.CFUNCTYPE(None).__mro__[1]
_MOST = int(CK_UNAVAILABLE_INFORMATION)  # all bits of a CK_ULONG
#: All bits of a pointer.
_HIGHEST = (1 << 8 * POINTER) - 1
_POINTERS = (ctypes._Pointer, ctypes.c_void_p, ctypes.c_char_p)
_NUMBERS = tuple("bBhHiIlLqQ")
#: From where to where.
_Range = tuple[int, int]


# -- what each argument is ----------------------------------------------------------------


class Output(NamedTuple):
    """A buffer or list for the result. The length is a number or, with ``by_pointer``, at one."""

    place: int
    length: int
    item: int
    by_pointer: bool
    #: Where the module says how much it has written. None: it writes all that was asked for.
    reported: int | None = None


class One(NamedTuple):
    """One number, pointer or information structure that the module writes."""

    place: int
    size: int


class Input(NamedTuple):
    """Data for the module: of the length at ``length``, or of a fixed or its own size."""

    place: int
    length: int | None
    size: int | None = None


class Template(NamedTuple):
    """Attributes for the module, with their values."""

    place: int


class Values(NamedTuple):
    """The template of C_GetAttributeValue, with a buffer for each value."""

    place: int
    length: int


class Parameter(NamedTuple):
    """A mechanism, or the parameter of a message function. `_WRITTEN` says what is output."""

    place: int


class LeftOut(NamedTuple):
    place: int
    why: str


class Unknown(NamedTuple):
    """An argument because of which the whole call is left alone."""

    place: int
    why: str


Role = Output | One | Input | Template | Values | Parameter | LeftOut | Unknown

_SPECIAL: dict[tuple[str, int], Role] = {
    ("C_AsyncComplete", 1): Input(1, None),
    ("C_AsyncGetID", 1): Input(1, None),
    ("C_AsyncJoin", 1): Input(1, None),
    ("C_AsyncJoin", 3): Unknown(3, "the module writes there until C_AsyncComplete"),
    ("C_DigestXof", 3): Output(3, 4, 1, False),
    ("C_DigestXofExtract", 1): Output(1, 2, 1, False),
    ("C_DigestXofFinal", 1): Output(1, 2, 1, False),
    ("C_Finalize", 0): LeftOut(0, "reserved"),
    ("C_FindObjects", 1): Output(1, 2, sizeof(types_std.CK_OBJECT_HANDLE), False, 3),
    ("C_FindObjectsAtomic", 3): Output(3, 4, sizeof(types_std.CK_OBJECT_HANDLE), False, 5),
    ("C_GenerateRandom", 1): Output(1, 2, 1, False),
    ("C_GetAttributeValue", 2): Values(2, 3),
    ("C_GetInterface", 0): Input(0, None),
    ("C_GetInterface", 1): Input(1, None),
    ("C_InitToken", 3): Input(3, None, _LABEL_SIZE),
    ("C_Initialize", 0): Input(0, None),
    ("C_OpenSession", 2): LeftOut(2, "an address that only the callback gets"),
    ("C_WaitForSlotEvent", 2): LeftOut(2, "reserved"),
}
_BYTES = ("CK_BYTE_PTR", "CK_UTF8CHAR_PTR")


def _target(kind: str) -> Any:
    """What a pointer of the type with this name points to."""
    return getattr(types_std, kind)._type_


@cache
def _has_pointer(kind: Any) -> bool:
    """Whether this type has a pointer in it, or something else than numbers."""
    if issubclass(kind, ctypes.Array):
        return _has_pointer(kind._type_)
    if issubclass(kind, ctypes.Structure):
        return any(_has_pointer(field[1]) for field in kind._fields_)
    return getattr(kind, "_type_", None) not in _NUMBERS


def _role(name: str, place: int) -> Role | None:
    """What a pointer argument is for, or None if nobody has decided that."""
    signature = metadata_std.FUNCTION_SIGNATURES[name]
    kind = signature[place]
    after = signature[place + 1] if place + 1 < len(signature) else None
    if (name, place) in _SPECIAL:
        return _SPECIAL[name, place]
    if kind == "CK_MECHANISM_PTR" or (kind == "CK_VOID_PTR" and "Message" in name):
        return Parameter(place)
    if kind == "CK_VOID_PTR":
        return None
    if not kind.startswith("CK_ATTRIBUTE") and _has_pointer(_target(kind)):
        return Unknown(place, "an output with pointers")
    if after == "CK_ULONG_PTR":
        return Output(place, place + 1, sizeof(_target(kind)), True, place + 1)
    if after == "CK_ULONG" and kind == "CK_ATTRIBUTE_PTR":
        return Template(place)
    if after == "CK_ULONG" and kind in _BYTES:
        return Input(place, place + 1)
    if kind in _BYTES or kind == "CK_ATTRIBUTE_PTR":
        return None
    return One(place, sizeof(_target(kind)))


def roles(name: str) -> dict[int, Role | None]:
    """The role of each pointer argument of a function."""
    signature = metadata_std.FUNCTION_SIGNATURES[name]
    return {i: _role(name, i) for i, kind in enumerate(signature) if kind.endswith("_PTR")}


class _Plan:
    """The roles of the arguments of one function, by kind."""

    __slots__ = (
        "has_mechanism",
        "inputs",
        "ones",
        "outputs",
        "parameter",
        "size",
        "targets",
        "templates",
        "values",
        "why_not",
    )

    def __init__(self, name: str) -> None:
        found = [role for role in roles(name).values() if role is not None]
        signature = metadata_std.FUNCTION_SIGNATURES[name]
        self.size = len(signature)
        self.outputs = tuple(each for each in found if isinstance(each, Output))
        self.ones = tuple(each for each in found if isinstance(each, One))
        self.inputs = tuple(each for each in found if isinstance(each, Input))
        self.templates = tuple(each for each in found if isinstance(each, Template))
        self.parameter = next((each.place for each in found if isinstance(each, Parameter)), None)
        self.values = next((each for each in found if isinstance(each, Values)), None)
        self.has_mechanism = "CK_MECHANISM_PTR" in signature
        self.why_not = next((each.why for each in found if isinstance(each, Unknown)), "")
        self.targets = {
            each.place: ctypes.c_ubyte
            if signature[each.place] == "CK_VOID_PTR"
            else _target(signature[each.place])
            for each in found
            if not isinstance(each, LeftOut | Unknown)
        }


#: Only of the functions that get a pointer.
_PLANS = {name: _Plan(name) for name in metadata_std.FUNCTION_SIGNATURES if roles(name)}

_TAG_LATER = "the tag of a message comes with its last part"
#: Arguments that the module gets where the application has them, because the standard lets it use
#: them after the call or does not say. Besides these there are `LeftOut`, the fields in
#: `_WRITTEN`, and sessions with CKF_ASYNC_SESSION. The quotes are from PKCS#11 v3.2.
_USED_LATER: dict[tuple[str, int], str] = {
    # 5.4.1: "a CK_C_INITIALIZE_ARGS structure containing information on how the library should
    # deal with multi-threaded access". For how long is not said, and pReserved is for vendors.
    ("C_Initialize", 0): "for how long the library may use it is not said",
    # 6.13.2: "Set pTag to hold the tag data returned from C_EncryptMessage or the final
    # C_EncryptMessageNext." and "Set the tag data pTag in the parameter block before
    # C_DecryptMessage or the final C_DecryptMessageNext."
    ("C_EncryptMessageBegin", 1): _TAG_LATER,
    ("C_EncryptMessageNext", 1): _TAG_LATER,
    ("C_DecryptMessageBegin", 1): _TAG_LATER,
    ("C_DecryptMessageNext", 1): _TAG_LATER,
    # 5.14.3: "pParameter may be either an input or an output parameter."
    ("C_SignMessageBegin", 1): "it may be an output",
    ("C_SignMessageNext", 1): "it may be an output",
    ("C_VerifyMessageBegin", 1): "it may be an output",
    ("C_VerifyMessageNext", 1): "it may be an output",
}


# -- the memory of the caller -------------------------------------------------------------


def _number(value: Any) -> int | None:
    """A CK_ULONG as the module gets it: a test may give -1 for the largest."""
    value = getattr(value, "value", value)
    return value & _MOST if isinstance(value, int) else None


def _is_own(thing: Any) -> bool:
    """Whether Python has allocated the memory of ``thing`` for it.

    Objects made with ``from_address`` or ``from_buffer`` can be a page without access, or
    gigabytes of the same few pages.
    """
    while not thing._b_needsfree_:
        start, size = addressof(thing), sizeof(thing)
        thing = thing._b_base_
        # The base of what a pointer points to is that pointer, and not the memory there.
        if thing is None or not 0 <= start - addressof(thing) <= sizeof(thing) - size:
            return False
    return True


def _owner(thing: Any) -> _Range:
    """From where to where the memory goes that ``thing`` is a part of."""
    while not thing._b_needsfree_:
        thing = thing._b_base_
    start = addressof(thing)
    return start, start + (sizeof(thing) or 1)


def _kept(thing: Any) -> list[Any]:
    """The objects with data that a ctypes object keeps alive, as it points to them."""
    found: list[Any] = []
    waiting = [thing._objects]
    seen = {id(thing)}
    while waiting:
        each = waiting.pop()
        if id(each) in seen:
            continue
        seen.add(id(each))
        if isinstance(each, dict):
            waiting += each.values()
        elif isinstance(each, _Data):
            if not isinstance(each, _POINTERS) and _is_own(each):
                found.append(each)
            waiting.append(each._objects)
    return found


def _address(argument: Any) -> int:
    """The address that a pointer argument has for the module, 0 if it is not known."""
    if type(argument) is _CArg:
        return int(repr(argument).rpartition("(")[2][:-2], 16)
    if isinstance(argument, _POINTERS):
        return ctypes.c_void_p.from_buffer(argument).value or 0
    return addressof(argument) if isinstance(argument, _Data) else 0


def is_null(argument: Any) -> bool | None:
    """Whether the module gets NULL for this pointer argument. None: not known."""
    if argument is None or isinstance(argument, int):
        return not argument
    known = type(argument) is _CArg or isinstance(argument, (*_POINTERS, _Data))
    return not _address(argument) if known else None


def _memory(argument: Any) -> tuple[Any, int, int] | None:
    """The object at the address of ``argument``, its address, and the offset into it.

    None if that is not known, or no memory that may be touched.
    """
    if type(argument) is _CArg:
        thing = argument._obj  # type: ignore[attr-defined]
        start = addressof(thing)
        offset = 0
        # The only way to see an offset. To compare the text is quicker than to read it.
        if repr(argument) != f"<cparam 'P' ({start:#x})>":
            offset = _address(argument) - start
    elif isinstance(argument, _POINTERS):
        address = _address(argument)
        for thing in _kept(argument):
            start = addressof(thing)
            if start <= address < start + sizeof(thing):
                offset = address - start
                break
        else:
            return None
    elif isinstance(argument, _Data):
        thing, start, offset = argument, addressof(argument), 0
    else:
        return None
    return (thing, start, offset) if _is_own(thing) and offset >= 0 else None


def ulong_at(argument: Any) -> int | None:
    """The CK_ULONG that a pointer argument leads to, whatever object it is in."""
    found = None if argument is None else _memory(argument)
    data = b"" if found is None else _contents(found[0], found[2], ULONG)
    return int.from_bytes(data, byteorder) if len(data) == ULONG else None


def ulongs_at(argument: Any, count: int) -> list[int]:
    """The first ``count`` numbers of a list that a pointer argument leads to.

    Fewer if its memory ends before, and none if the memory is not known.
    """
    found = None if argument is None or count <= 0 else _memory(argument)
    if found is None:
        return []
    thing, _, offset = found
    size = min(count, max(0, sizeof(thing) - offset) // ULONG) * ULONG
    data = _contents(thing, offset, size)
    return [int.from_bytes(data[at : at + ULONG], byteorder) for at in range(0, size, ULONG)]


def _pointers_in(thing: Any) -> list[int]:
    """The addresses in a structure or an array of them, apart from NULL."""
    item: Any = thing._type_ if isinstance(thing, ctypes.Array) else type(thing)
    if not (offsets := _pointer_offsets(item)):
        return []
    data = bytes(thing)
    found = [
        int.from_bytes(data[start + offset : start + offset + POINTER], byteorder)
        for start in range(0, len(data), sizeof(item))
        for offset in offsets
    ]
    return [address for address in found if address]


@cache
def _pointer_offsets(kind: Any) -> tuple[int, ...]:
    if not issubclass(kind, ctypes.Structure):
        return ()
    found: list[int] = []
    for name, target, *_bits in kind._fields_:
        offset = getattr(kind, name).offset
        if issubclass(target, ctypes.Structure):
            found += [offset + each for each in _pointer_offsets(target)]
        elif issubclass(target, _POINTERS):
            found.append(offset)
    return tuple(found)


def _contents(thing: Any, offset: int, size: int) -> bytes:
    if offset == 0 and size == sizeof(thing):
        return bytes(thing)
    return bytes(memoryview(thing).cast("B")[offset : offset + size]) if size else b""


class _NotPlainError(Exception):
    """Something about this call is not known for certain. The text says what."""


class _Copy:
    """Memory of the caller of which the module gets a copy between two zones."""

    __slots__ = (
        "address",
        "before",
        "declared",
        "filled",
        "offset",
        "reported",
        "size",
        "start",
        "thing",
        "what",
    )

    def __init__(self, what: Any, thing: Any, start: int, offset: int, declared: int) -> None:
        #: The place of the argument, or the type of an attribute.
        self.what = what
        self.thing = thing
        self.offset = offset
        self.address = start + offset
        self.declared = declared
        #: With the memory of the caller behind the declared length, see `_REST`.
        self.size = min(sizeof(thing) - offset, declared + _REST)
        self.start = 0
        self.before = b""
        #: For an output that gets a pattern: how much of it was written, see `_Reported`.
        self.reported: _Reported | None = None
        self.filled = b""

    def give_back(self, start: int, end: int, now: bytes | memoryview) -> None:
        """Give the caller what the module has changed in this part of the copy.

        The other bytes are not touched: another copy or another thread can have written there.
        """
        new, old = bytes(now[start:end]), self.before[start:end]
        if new == old:
            return
        target = memoryview(self.thing).cast("B")
        start, end = self.offset + start, self.offset + end
        if target[start:end] == old:
            target[start:end] = new
            return
        for i, byte in enumerate(new):
            if byte != old[i]:
                target[start + i] = byte


class _Reported(NamedTuple):
    """Where the module says how much it has written."""

    #: The copy that has the number. None: all that was asked for.
    copy: _Copy | None
    offset: int = 0
    item: int = 1


class _Same:
    """Memory of the caller that must be the same after the call."""

    __slots__ = ("before", "offset", "size", "thing", "what")

    def __init__(self, what: Any, thing: Any, offset: int, size: int) -> None:
        self.what, self.thing, self.offset, self.size = what, thing, offset, size
        self.before = self.now()

    def is_in(self, places: list[_Range]) -> bool:
        """Whether some of it is in one of these pieces of memory."""
        start = addressof(self.thing) + self.offset
        end = start + (self.size or 1)
        return any(start < stop and begin < end for begin, stop in places)

    def now(self) -> bytes:
        if self.size <= LARGEST:
            return _contents(self.thing, self.offset, self.size)
        end = self.offset + self.size - _END
        return _contents(self.thing, self.offset, _END) + _contents(self.thing, end, _END)


# -- the copies, one arena for each thread ------------------------------------------------


def _pattern(first: int) -> bytes:
    return bytes((first + 73 * i) % 251 + 2 for i in range(ZONE))


#: Neither has 0, 1 or 255. No byte is the same in both, and they take turns: a byte that a
#: module always writes is found in the second call at the latest.
_ZONES = (_pattern(101), _pattern(17))


class _Arena:
    """Memory for the copies of one call."""

    __slots__ = ("base", "memory", "size", "turn", "view")

    def __init__(self, size: int) -> None:
        self.size = size
        self.memory = bytearray(size + _SPARE)
        self.base = addressof(ctypes.c_ubyte.from_buffer(self.memory))
        self.view = memoryview(self.memory)
        self.turn = 0


def _pointer(target: Any, address: int) -> Any:
    """An argument that points to this address. Not ``byref`` with a distance: in a process with 32
    bits that can be too large, and is then cut off without an error."""
    return byref(target.from_address(address))


_SMALLEST_ARENA = 1 << 16
#: Behind the last zone, where a write does no harm either.
_SPARE = 1 << 12
_local = threading.local()
#: Arenas that a module may still write to, because it answered CKR_PENDING.
_given_away: list[_Arena | Lent] = []
#: After so many of these answers from a function it gets the memory of the caller. The session is
#: not asynchronous then, and each of them would keep its memory until the process ends.
_MOST_PENDING = 32


def _lay_out(copies: list[_Copy]) -> _Arena:
    """Put the copies into the arena of this thread, each with the alignment of its original.

    The arena is then taken: a callback of the module may make another call.
    """
    needed = sum(copy.size for copy in copies) + len(copies) * (2 * ZONE + 16)
    arena: _Arena | None = getattr(_local, "arena", None)
    if arena is None or arena.size < needed:
        arena = _Arena(max(_SMALLEST_ARENA, 2 * needed))
    _local.arena = None
    arena.turn ^= 1
    zone = _ZONES[arena.turn]
    parts: list[bytes] = []
    end = 0
    for copy in copies:
        gap = (copy.address - arena.base - end - ZONE) % 16
        copy.start = end + gap + ZONE
        copy.before = _contents(copy.thing, copy.offset, copy.size)
        if copy.filled:
            copy.before = copy.filled + copy.before[copy.declared :]
        parts += (zone[:gap], zone, copy.before, zone)
        end = copy.start + copy.size + ZONE
    arena.memory[:end] = b"".join(parts)
    return arena


# -- parameters that the module writes ----------------------------------------------------

_MAKES_IV = frozenset(
    {"C_EncryptInit", "C_WrapKey", "C_WrapKeyAuthenticated", "C_MessageEncryptInit"}
    | {"C_EncryptMessage", "C_EncryptMessageBegin", "C_EncryptMessageNext"}
    | {"C_SignInit"}  # AES-GMAC
    | {"C_EncryptAtomic", "C_SignAtomic"}  # of the draft of PKCS#11 3.3
)


def _always(_name: str, _structure: Any) -> bool:
    return True


def _encrypts(name: str, _structure: Any) -> bool:
    return name in _MAKES_IV


def _makes_iv(name: str, structure: Any) -> bool:
    """ "If ivGenerator is set to CKG_NO_GENERATE, pIv is an input parameter with the full IV." """
    generator = getattr(structure, "ivGenerator", None)
    if generator is None:
        generator = structure.nonceGenerator
    return name in _MAKES_IV and generator != CKG_NO_GENERATE


def _leaves_iv_to_token(name: str, structure: Any) -> bool:
    return name in _MAKES_IV and structure.ulIvLen == 0


#: The field with the address, None for the structure itself, and whether the rule applies.
_Rule = tuple[str | None, Callable[[str, Any], bool]]
_VERSION: tuple[_Rule, ...] = (("pVersion", _always),)
_KEY_MATERIAL: tuple[_Rule, ...] = (("pReturnedKeyMaterial", _always),)
_PRF_OUTPUT: tuple[_Rule, ...] = (("pOutput", _always), ("pulOutputLen", _always))
#: No standard says it of this one, but tokens that must make each IV themselves put it there.
_OWN_IV: tuple[_Rule, ...] = (("pIv", _encrypts), (None, _leaves_iv_to_token))

#: The fields of mechanism parameters that point to an output, and when. The quotes are from
#: PKCS#11 v3.2, or from the historical mechanisms v3.0.
_WRITTEN: dict[Any, tuple[_Rule, ...]] = {
    # "pointer to a CK_VERSION structure which receives the SSL protocol version information"
    CK_SSL3_MASTER_KEY_DERIVE_PARAMS: _VERSION,
    CK_TLS12_MASTER_KEY_DERIVE_PARAMS: _VERSION,
    CK_TLS12_EXTENDED_MASTER_KEY_DERIVE_PARAMS: _VERSION,
    # "pointer to a CK_BYTE which receives the WTLS protocol version information"
    CK_WTLS_MASTER_KEY_DERIVE_PARAMS: _VERSION,
    # "points to a CK_SSL3_KEY_MAT_OUT structures which receives the handles for the keys
    # generated and the IVs"
    CK_SSL3_KEY_MAT_PARAMS: _KEY_MATERIAL,
    CK_TLS12_KEY_MAT_PARAMS: _KEY_MATERIAL,
    CK_WTLS_KEY_MAT_PARAMS: _KEY_MATERIAL,
    # "pointer to a location which receives the initialization vector (IV) created"
    CK_SSL3_KEY_MAT_OUT: ((None, _always), ("pIVClient", _always), ("pIVServer", _always)),
    CK_WTLS_KEY_MAT_OUT: ((None, _always), ("pIV", _always)),
    # "pointer receiving the output of the operation", "will receive the calculated length"
    CK_TLS_PRF_PARAMS: _PRF_OUTPUT,
    CK_WTLS_PRF_PARAMS: _PRF_OUTPUT,
    # "pointer to the location that receives the 8-byte initialization vector (IV)"
    CK_PBE_PARAMS: (("pInitVector", _always),),
    # "pointer to receive the handle for a derived key"
    CK_DERIVED_KEY: (("phKey", _always),),
    # "Compute KEA Ra value, store it in pRandomA"
    CK_KEA_DERIVE_PARAMS: (("RandomA", _always),),
    # "returns the seed (pSeed) and the length (ulSeedLen)"
    CK_DSA_PARAMETER_GEN_PARAM: ((None, _always), ("pSeed", _always)),
    # "Set pIv to hold the IV data returned from C_WrapKey." The same for the message functions,
    # where also "the tag is returned in the pTag field".
    CK_GCM_WRAP_PARAMS: (("pIv", _makes_iv),),
    CK_CCM_WRAP_PARAMS: (("pNonce", _makes_iv),),
    CK_GCM_MESSAGE_PARAMS: (("pIv", _makes_iv), ("pTag", _encrypts)),
    CK_CCM_MESSAGE_PARAMS: (("pNonce", _makes_iv), ("pMAC", _encrypts)),
    CK_SALSA20_CHACHA20_POLY1305_MSG_PARAMS: (("pTag", _encrypts),),
    CK_GCM_PARAMS: _OWN_IV,
    CK_AES_GCM_PARAMS: _OWN_IV,
    # "Token may freely ignore this list or modify any supplied values."
    CK_CMS_SIG_PARAMS: (("pRequestedAttributes", _always),),
}
#: "Some mechanisms may modify, or attempt to modify, the contents of the pMechanism structure at
#: the same time that the key is unwrapped" (or "decapsulated"). CKM_KEY_WRAP_SET_OAEP does, and
#: returns data where the parameter points to. So all of it is an output.
_MAY_CHANGE_MECHANISM = frozenset({"C_UnwrapKey", "C_UnwrapKeyAuthenticated", "C_DecapsulateKey"})
#: "During an encryption operation, this IV is set to some value generated by the token": the
#: parameter of these mechanisms is the IV itself.
_IV_FROM_TOKEN = frozenset(
    int(getattr(types_std, name))
    for name in dir(types_std)
    if name.startswith(("CKM_SKIPJACK_", "CKM_BATON_", "CKM_JUNIPER_"))
)


def _addresses_written(name: str, parts: list[Any]) -> list[int]:
    """Where the module may write, of what the structures in ``parts`` point to."""
    if name in _MAY_CHANGE_MECHANISM:
        return [addressof(part) for part in parts]
    found = []
    for part in parts:
        kind: Any = type(part)
        structures: tuple[Any, ...] = (part,)
        if kind not in _WRITTEN:
            kind = getattr(kind, "_type_", None)
            if kind not in _WRITTEN:
                continue
            structures = tuple(part)
        for structure in structures:
            for field_name, applies in _WRITTEN[kind]:
                if not applies(name, structure):
                    continue
                if field_name is None:
                    found.append(addressof(structure))
                    continue
                place = getattr(kind, field_name).offset
                if address := ctypes.c_void_p.from_buffer_copy(structure, place).value:
                    found.append(address)
    return found


#: The parameters of the message functions, apart from those that only a vendor knows.
_MESSAGE_PARAMETERS = (
    CK_CCM_MESSAGE_PARAMS,
    CK_GCM_MESSAGE_PARAMS,
    CK_SALSA20_CHACHA20_POLY1305_MSG_PARAMS,
)
#: "the output is a CK_OTP_SIGNATURE_INFO structure", which has pointers into the same buffer.
_ONE_TIME_PASSWORDS = {int(CKM_ACTI), int(CKM_HOTP), int(CKM_SECURID)}


def _names(prefix: str) -> set[int]:
    return {int(getattr(types_std, name)) for name in dir(types_std) if name.startswith(prefix)}


#: Of these the standard, or the draft of its next version, says what each output and parameter is.
_PLAIN_MECHANISMS = frozenset(
    number
    for number in (_names("CKM_") | DRAFT_MECHANISMS.keys()) - _ONE_TIME_PASSWORDS - _IV_FROM_TOKEN
    if not number & CKM_VENDOR_DEFINED
)
#: And of these that the value has no pointers.
_PLAIN_ATTRIBUTES = frozenset(
    number
    for number in _names("CKA_")
    if not number & CKA_VENDOR_DEFINED
    and (not number & CKF_ARRAY_ATTRIBUTE or number == CKA_ALLOWED_MECHANISMS)
)


def _parameter_parts(thing: Any) -> list[Any]:
    """The mechanism, or message parameter, and all that belongs to it."""
    owned = getattr(thing, "_owned", None)
    if owned is None:
        return [thing, *_kept(thing)]
    packed = (getattr(thing, "_storage", None), *owned)
    return [thing, *(each for each in packed if isinstance(each, _Data) and _is_own(each))]


def _template_parts(array: Any) -> Iterator[Any]:
    """The array of a template and its values, also of the templates inside."""
    yield array
    packed = getattr(array, "_parts", None)
    if packed is None:
        yield from _kept(array)
        return
    for each in packed:
        storage = each.storage
        inner = getattr(storage, "array", None)
        if inner is not None:
            yield from _template_parts(inner)
        elif isinstance(storage, _Data) and _is_own(storage):
            yield storage


# -- one call -----------------------------------------------------------------------------


def call(name: str, function: Any, args: tuple[Any, ...], mechanism: int | None) -> int:
    """Call ``function`` of the module, and note what it wrote where it must not."""
    _state.was_called = True
    plan, note = _PLANS.get(name), call_checks.begin(name)
    # Something else than a function of a library is a stand-in of a unit test.
    if plan is None or not isinstance(function, _Function) or len(args) != plan.size:
        if note is not None and not isinstance(function, _Function):
            note.is_unknown("no function of a library")
        elif note is not None and plan is not None:
            note.left_out("another number of arguments")
        rv = int(process_log.call(name, function, args))
        if note is not None:
            note.rv = rv
        return rv
    is_plain = mechanism in _PLAIN_MECHANISMS or not plan.has_mechanism
    is_plain = is_plain or args[plan.parameter or 0] is None
    if name in operations.STARTS and not is_plain:
        _state.unusual.add((_number(args[0]), name))
    if why := plan.why_not or ("" if is_plain else "mechanism") or _why_not(name, args):
        _leave_out(name, why, note)
        rv = int(process_log.run(name, function, args, mechanism))
    else:
        rv = _call(name, function, args, mechanism, plan, note)
    if note is not None:
        _note_what_is_off(note)
        note.rv = rv
    if rv == _OK and name in _CHANGES_A_SESSION:
        _follow(name, args, is_plain)
    process_log.follow(name, args, rv)
    return rv


def _leave_out(
    name: str, why: str, note: CallChecks | None, checks: tuple[Name, ...] = call_checks.NAMES
) -> None:
    """Count what is not looked at, and tell it to a program that observes this call."""
    _state.left_out[name, why] += 1
    if note is not None:
        note.left_out(why, checks)


def _note_what_is_off(note: CallChecks) -> None:
    if not _state.fills_outputs:
        note.is_off("written")
    if not _state.watches_pages:
        note.is_off("neighbours")


_CHANGES_A_SESSION = operations.STARTS | {"C_OpenSession", "C_SetOperationState"}


def _why_not(name: str, args: tuple[Any, ...]) -> str:
    """Why this call gets the memory of the caller, because of the calls before it."""
    if _state.asynchronous or _state.unusual:
        session = _number(args[0])
        if _state.asynchronous and (
            session is None or not _state.asynchronous.isdisjoint((session, None))
        ):
            # "After a successful call to C_CloseSession the caller should free any memory passed
            # into functions that returned CKR_PENDING": until then the module writes to it.
            return "asynchronous session"
        does = operations.DOES.get(name)
        if does is not None and any((session, start) in _state.unusual for start in does.starts):
            return "mechanism"
    if _state.pending.get(name, 0) >= _MOST_PENDING:
        return "too many answers of CKR_PENDING"
    return ""


def _follow(name: str, args: tuple[Any, ...], is_plain: bool) -> None:
    """Remember what later calls in the same session need."""
    if name == "C_OpenSession":
        handle, flags = ulong_at(args[4]), _number(args[1])
        if flags is None or flags & CKF_ASYNC_SESSION:
            _state.asynchronous.add(handle)  # None: then it can be any session
        elif handle is not None:
            _state.asynchronous.discard(handle)
    elif name == "C_SetOperationState":
        _state.unusual |= {(_number(args[0]), start) for start in operations.STARTS}
    elif is_plain:
        _state.unusual.discard((_number(args[0]), name))


_OF_AN_OUTPUT: tuple[Name, ...] = ("outputs", "written")
_OF_AN_INPUT: tuple[Name, ...] = ("inputs", "neighbours")


class _Call:
    """What is looked at in one call."""

    __slots__ = (
        "args",
        "attributes",
        "copies",
        "groups",
        "moved",
        "name",
        "note",
        "places",
        "same",
        "written",
    )

    def __init__(self, name: str, args: tuple[Any, ...], note: CallChecks | None = None) -> None:
        self.name = name
        self.args = args
        self.note = note
        self.copies: list[_Copy] = []
        #: The arguments that then point to a copy.
        self.moved: dict[int, _Copy] = {}
        self.attributes: _Attributes | None = None
        self.same: list[_Same] = []
        #: Of a template or parameter: where in its object it starts, and its size.
        self.groups: dict[int, tuple[int, int]] = {}
        #: All memory that the call leads to, and whether the module gets a copy of it.
        self.places: list[tuple[int, int, bool]] = []
        #: From where to where the module may write without a copy.
        self.written: list[_Range] = []

    def leave_out(self, why: str, checks: tuple[Name, ...] = call_checks.NAMES) -> None:
        _leave_out(self.name, why, self.note, checks)

    def look_at(self, plan: _Plan) -> None:
        """Find out what each argument is. Raises `_NotPlainError` if that is not certain."""
        # The buffer comes last, before the spare memory: a long write behind it must not reach
        # the length, which the test uses.
        for one in plan.ones:
            self.add_one(one)
        for output in plan.outputs:
            self.add_output(output)
        for data in plan.inputs:
            self.add_input(data)
        if plan.values is not None:
            self.attributes = _Attributes.of(self, plan.values)
        for template in plan.templates:
            self.add_template(template.place)
        if plan.parameter is not None:
            self.add_parameter(plan.parameter, plan.has_mechanism)
        self.check_overlap()
        if self.written:
            kept = [each for each in self.same if not each.is_in(self.written)]
            if any(not isinstance(each.what, _Behind) for each in self.same if each not in kept):
                is_unknown = any(stop - start >= LARGEST for start, stop in self.written)
                self.leave_out("unknown memory" if is_unknown else "overlap", ("inputs",))
            self.same = kept

    def check_overlap(self) -> None:
        """No copy if anything else in the call leads to the same memory."""
        end = end_of_copies = 0
        for start, stop, is_copy in sorted(self.places):
            if start < (end if is_copy else end_of_copies):
                raise _NotPlainError("overlap")
            end = max(end, stop)
            if is_copy:
                end_of_copies = max(end_of_copies, stop)

    def add_place(self, address: int, size: int, is_copy: bool = False) -> None:
        self.places.append((address, address + (size or 1), is_copy))

    def copy(self, what: Any, found: tuple[Any, int, int], declared: int) -> _Copy:
        copy = _Copy(what, *found, declared)
        self.copies.append(copy)
        self.add_place(copy.address, declared, is_copy=True)
        return copy

    def leave(
        self,
        argument: Any,
        size: int,
        found: tuple[Any, int, int] | None,
        checks: tuple[Name, ...],
    ) -> int:
        """The module gets this argument as it is: it is not known, or the test lies about it."""
        why = "unknown memory" if found is None else "declared more than there is"
        self.leave_out(why, checks)
        if not (address := _address(argument)):
            raise _NotPlainError("unknown address")
        room = LARGEST if found is None else _owner(found[0])[1] - address
        self.add_place(address, min(size, room))
        return address

    def add_one(self, one: One) -> None:
        argument = self.args[one.place]
        if argument is None:
            return
        found = _memory(argument)
        if found is None or sizeof(found[0]) - found[2] < one.size:
            address = self.leave(argument, one.size, found, _OF_AN_OUTPUT)
            self.written.append((address, address + one.size))
        else:
            self.moved[one.place] = self.copy(one.place, found, one.size)

    def add_output(self, output: Output) -> None:
        place, length, item, by_pointer, _reported = output
        argument, given = self.args[place], self.args[length]
        if argument is None:
            return
        count = ulong_at(given) if by_pointer else _number(given)
        if count is None:
            raise _NotPlainError("unknown length")
        declared, found = count * item, _memory(argument)
        room = 0 if found is None else sizeof(found[0]) - found[2]
        if found is not None and declared <= min(room, LARGEST):
            copy = self.moved[place] = self.copy(place, found, declared)
            if output.reported is None:
                copy.reported = _Reported(None)
            elif there := self.moved.get(output.reported):
                copy.reported = _Reported(there, 0, item)
            return
        if found is None or declared > room:
            address = self.leave(argument, declared, found, _OF_AN_OUTPUT)
        else:
            self.leave_out("large", _OF_AN_OUTPUT)
            address = found[1] + found[2]
            self.add_place(address, declared)
            if declared < room:
                rest = min(room - declared, ZONE)
                self.add_place(address + declared, rest, is_copy=True)
                behind = _Behind(place, declared)
                self.same.append(_Same(behind, found[0], found[2] + declared, rest))
        self.written.append((address, address + (declared if declared <= room else LARGEST)))

    def add_input(self, data: Input) -> None:
        place, length, size = data
        argument = self.args[place]
        if argument is None:
            return
        found = _memory(argument)
        room = 0 if found is None else sizeof(found[0]) - found[2]
        if length is not None:
            size = _number(self.args[length])
            if size is None:
                raise _NotPlainError("unknown length")
        elif size is None:
            size = room
        if found is None or size > room:
            self.leave(argument, size, found, _OF_AN_INPUT)
            return
        self.add_place(found[1] + found[2], size)
        self.same.append(_Same(place, found[0], found[2], size))

    def add_template(self, place: int) -> None:
        if self.args[place] is None:
            return
        found = self.structure(place, (_number(self.args[place + 1]) or 0) * sizeof(CK_ATTRIBUTE))
        parts = list(_template_parts(found[0]))
        for part in parts:
            if isinstance(part, ctypes.Array) and part._type_ is CK_ATTRIBUTE:
                for row in part:
                    if int(row.type) not in _PLAIN_ATTRIBUTES and row.pValue:
                        self.check_known([row.pValue], parts)
        self.add_parts(place, parts, [])

    def add_parameter(self, place: int, is_mechanism: bool) -> None:
        if self.args[place] is None:
            return
        size = sizeof(CK_MECHANISM) if is_mechanism else _number(self.args[place + 1]) or 0
        thing = self.structure(place, size)[0]
        if not is_mechanism and not isinstance(thing, _MESSAGE_PARAMETERS):
            # 5.14: "pParameter may be either an input or an output parameter."
            raise _NotPlainError("parameter that may be an output")
        parts = _parameter_parts(thing)
        self.check_known([each for part in parts for each in _pointers_in(part)], parts)
        self.add_parts(place, parts, _addresses_written(self.name, parts))

    def check_known(self, addresses: list[int], parts: list[Any]) -> None:
        """Behind a pointer to other memory there could be a pointer to one of the outputs."""
        known = [(addressof(part), addressof(part) + (sizeof(part) or 1)) for part in parts]
        for address in addresses:
            if not any(start <= address < end for start, end in known):
                raise _NotPlainError("unknown memory")

    def structure(self, place: int, size: int) -> tuple[Any, int, int]:
        """The memory of a template or parameter."""
        if (found := _memory(self.args[place])) is None:
            raise _NotPlainError("unknown memory")
        self.add_place(found[1] + found[2], min(size, sizeof(found[0]) - found[2]))
        self.groups[place] = found[2], size
        return found

    def add_parts(self, place: int, parts: list[Any], written: list[int]) -> None:
        """A structure and all that it points to. Nothing in it may lead to a copy."""
        contents = []
        for number, part in enumerate(parts):
            start = addressof(part)
            end = start + (sizeof(part) or 1)
            there = [address for address in written if start <= address < end]
            if there:
                self.written.append((min(there), end))
                contents.append(bytes(part))
            else:
                same = _Same(_PointedTo(place) if number else place, part, 0, sizeof(part))
                self.same.append(same)
                contents.append(same.before)
        if self.copies:
            data = b"".join(contents)
            if any(_leads_into(data, *_owner(copy.thing)) for copy in self.copies):
                raise _NotPlainError("overlap")


def _leads_into(data: bytes, start: int, end: int) -> bool:
    """Whether an address between these two is somewhere in ``data``.

    It does not matter what the data is: a test may have packed a structure into bytes itself.
    """
    # The lowest bytes are not the same in all these addresses. The others are searched for.
    low = ((start ^ (end - 1)).bit_length() + 7) // 8
    is_little = byteorder == "little"
    address = start.to_bytes(POINTER, byteorder)
    needle = address[low:] if is_little else address[: POINTER - low]
    at = data.find(needle)
    while at >= 0:
        first = at - low if is_little else at
        word = data[max(first, 0) : first + POINTER]
        if len(word) == POINTER and start <= int.from_bytes(word, byteorder) < end:
            return True
        at = data.find(needle, at + 1)
    return False


def _call(
    name: str,
    function: Any,
    args: tuple[Any, ...],
    mechanism: int | None,
    plan: _Plan,
    note: CallChecks | None,
) -> int:
    this = _Call(name, args, note)
    try:
        this.look_at(plan)
    except _NotPlainError as error:
        this.leave_out(str(error))
        return int(process_log.run(name, function, args, mechanism))
    given = list(args)
    inputs = _Inputs.of(this, mechanism, plan, given) if _state.watches_pages else None
    if _state.fills_outputs:
        for copy in this.copies:
            copy.filled = _fill(name, copy)
            if note is not None and copy.reported is not None and not copy.filled:
                is_short = copy.declared < _JUDGED
                note.left_out(
                    _TOO_SHORT if is_short else "the output of a decryption", ("written",)
                )
    arena = _lay_out(this.copies) if this.copies else None
    if arena is not None:
        for place, copy in this.moved.items():
            given[place] = _pointer(plan.targets[place], arena.base + copy.start)
        if this.attributes is not None:
            given[this.attributes.place] = this.attributes.point_to_copies(arena)
    rv = int(process_log.run(name, function, given, mechanism))
    found: list[_Found] = []
    if note is not None:
        if arena is not None:
            note.did("outputs")
        if this.same or (inputs is not None and inputs.placed):
            note.did("inputs")
        if rv == _PENDING:
            note.left_out("CKR_PENDING")
    _compare(this.same, found)
    if inputs is not None:
        inputs.judge(found)
    if arena is not None:
        _take_back(this, arena, rv, found)
    if rv == _PENDING:
        _state.pending[name] += 1
        if arena is not None:
            _given_away.append(arena)
        if inputs is not None:
            _given_away.append(inputs.lent)
    else:
        if arena is not None:
            _local.arena = arena
        if inputs is not None:
            _look_at_pages(name, inputs, rv, found)
    if found:
        _note(name, args, mechanism, found, rv, note)
    return rv


def _take_back(this: _Call, arena: _Arena, rv: int, found: list[_Found]) -> None:
    """Compare the zones, and give the caller what the module has written."""
    contents = []
    for copy in this.copies:
        _judge_copy(arena, copy, found)
        contents.append((copy, arena.view[copy.start : copy.start + copy.size]))
    for copy, now in contents:
        # The caller may have another buffer of the call there. What that has comes later.
        copy.give_back(copy.declared, copy.size, now)
    for copy, now in contents:
        if copy.filled:
            _give_back_output(arena, copy, now, rv, found, this.note)
        elif this.attributes is None or copy is not this.attributes.template:
            copy.give_back(0, copy.declared, now)
    if this.attributes is not None:
        this.attributes.give_back(arena, found)


class _Attributes:
    """The template of C_GetAttributeValue: the module gets a copy that points to copies."""

    __slots__ = ("copied", "count", "place", "rows", "template", "values")

    def __init__(self, place: int, count: int, rows: Any, template: _Copy) -> None:
        self.place, self.count, self.rows, self.template = place, count, rows, template
        self.values: list[tuple[int, _Copy]] = []
        self.copied: Any = None

    @classmethod
    def of(cls, this: _Call, values: Values) -> _Attributes | None:
        argument = this.args[values.place]
        if argument is None:
            return None
        found, count = _memory(argument), _number(this.args[values.length])
        if found is None or count is None:
            raise _NotPlainError("unknown memory" if found is None else "unknown length")
        thing, start, offset = found
        if count * sizeof(CK_ATTRIBUTE) > sizeof(thing) - offset:
            raise _NotPlainError("declared more than there is")
        rows = (CK_ATTRIBUTE * count).from_address(start + offset)
        self = cls(
            values.place, count, rows, this.copy(values.place, found, count * sizeof(CK_ATTRIBUTE))
        )
        buffers = getattr(thing, "_buffers", None) or _kept(thing)
        for i in range(count):
            row = rows[i]
            kind, address, size = int(row.type), row.pValue, row.ulValueLen
            if not address:
                continue
            if kind not in _PLAIN_ATTRIBUTES:
                raise _NotPlainError("a value that can have pointers")
            for buffer in buffers:
                if buffer is None or not (
                    0 <= address - addressof(buffer) < max(sizeof(buffer), 1)
                ):
                    continue
                if _is_own(buffer):
                    break
            else:
                this.leave_out("unknown memory", _OF_AN_OUTPUT)
                this.add_place(address, min(size, LARGEST))
                continue
            offset = address - addressof(buffer)
            if size <= min(sizeof(buffer) - offset, LARGEST):
                value = this.copy(_Value(kind), (buffer, addressof(buffer), offset), size)
                number = i * sizeof(CK_ATTRIBUTE) + CK_ATTRIBUTE.ulValueLen.offset
                value.reported = _Reported(self.template, number)
                self.values.append((i, value))
            else:
                is_lie = size > sizeof(buffer) - offset
                why = "declared more than there is" if is_lie else "large"
                this.leave_out(why, _OF_AN_OUTPUT)
                this.add_place(address, min(size, _owner(buffer)[1] - address))
        return self

    def point_to_copies(self, arena: _Arena) -> Any:
        self.copied = (CK_ATTRIBUTE * self.count).from_address(arena.base + self.template.start)
        for i, copy in self.values:
            self.copied[i].pValue = arena.base + copy.start
        return self.copied

    def give_back(self, arena: _Arena, found: list[_Found]) -> None:
        """Only ``ulValueLen`` "is modified". The rest of the caller's template stays."""
        moved = {i: arena.base + copy.start for i, copy in self.values}
        for i in range(self.count):
            row, copied = self.rows[i], self.copied[i]
            row.ulValueLen = copied.ulValueLen
            if copied.type != row.type:
                found.append(_Found("changed", _Field(int(row.type), "type"), 0, 0, 0, 0))
                row.type = copied.type
            if copied.pValue != (given := moved.get(i, row.pValue)):
                found.append(_Found("changed", _Field(int(row.type), "pValue"), 0, 0, 0, 0))
                address = copied.pValue or 0
                if arena.base <= address < arena.base + arena.size:  # it still leads into the copy
                    address += (row.pValue or 0) - (given or 0)
                row.pValue = address


# -- after the call -----------------------------------------------------------------------


class _Behind(NamedTuple):
    """The memory behind the declared length of a large output buffer."""

    place: int
    declared: int


class _PointedTo(NamedTuple):
    """Something that a template or a mechanism points to."""

    place: int
    #: The field with the pointer, or the type of the attribute. None if it was not placed.
    field: str | int | None = None


class _Value(NamedTuple):
    """The buffer for the value of an attribute."""

    attribute: int


class _Field(NamedTuple):
    """A field of a row in the template of C_GetAttributeValue."""

    attribute: int
    name: str


class _Found(NamedTuple):
    how: str
    what: Any
    size: int
    #: Bytes that have changed, and the first and last of them. Next to a buffer they are
    #: numbered from it, and the nearest is 1.
    changed: int
    first: int
    last: int
    #: The change reaches to the end of what was looked at.
    further: bool = False
    #: A page nobody may touch has told it. Then the number of the bytes is not known, and their
    #: place only if something else than zeros was written.
    page: Hit | None = None


def _changes(before: bytes, after: bytes) -> tuple[int, int, int]:
    places = [i for i, (one, other) in enumerate(zip(before, after, strict=True)) if one != other]
    return (len(places), places[0], places[-1]) if places else (0, 0, 0)


def _compare(same: list[_Same], found: list[_Found]) -> None:
    for each in same:
        if (now := each.now()) == each.before:
            continue
        count, first, last = _changes(each.before, now)
        if isinstance(each.what, _Behind):
            further = last + 1 == each.size
            size = each.what.declared
            found.append(_Found("behind", each.what, size, count, first + 1, last + 1, further))
        else:
            found.append(_Found("changed", each.what, each.size, count, first, last))


def _judge_copy(arena: _Arena, copy: _Copy, found: list[_Found]) -> None:
    memory, zone = arena.memory, _ZONES[arena.turn]
    end = copy.start + copy.size
    if not memory.startswith(zone, copy.start - ZONE):
        count, first, last = _changes(zone, bytes(memory[copy.start - ZONE : copy.start]))
        found.append(
            _Found(
                "in front of",
                copy.what,
                copy.declared,
                count,
                ZONE - last,
                ZONE - first,
                first == 0,
            )
        )
    before = copy.before[copy.declared :] + zone
    if not memory.startswith(before, copy.start + copy.declared):
        after = bytes(memory[copy.start + copy.declared : end + ZONE])
        count, first, last = _changes(before, after)
        further = last + 1 == len(before)
        found.append(
            _Found("behind", copy.what, copy.declared, count, first + 1, last + 1, further)
        )


# -- what the module only reads, next to pages that nobody may touch ----------------------


class _Tag(NamedTuple):
    """What a region is for, or was for."""

    function: str
    mechanism: int | None
    #: The number of the test.
    test: int
    what: Any
    size: int
    #: Bytes between its end and the end of the region.
    gap: int


class _Moved(NamedTuple):
    """A pointer in a structure that has to point to a copy."""

    at: int
    part: _Same
    inside: int
    size: int
    name: str | int


class _Placed(NamedTuple):
    """Something that the module only reads, and that it got in a region."""

    what: Any
    region: Region
    #: Where it is in the region.
    start: int
    data: bytes
    same: _Same
    offset: int
    #: Where in the data an address of the caller was changed.
    pointers: list[int]
    #: So many zeros are behind it in the region.
    gap: int


#: A template in a template in a parameter.
_DEEPEST = 5
#: Of a template with more values than this, one of so many stands alone when it comes often.
_ALONE = 4
#: So many templates are remembered.
_SHAPES = 4096
#: One call of so many has its buffers directly behind such a page, all others in front of one.
_START_EVERY = 8


def _next_turn() -> int:
    """The number of the call in its test, not from 0 but from a number that each test has.

    So a buffer is at the same side when a test is repeated, alone or after others.
    """
    if _state.turn is None:
        path, _, test = this_test().partition("::")
        _state.turn = crc32(f"{path.rpartition('/')[2]}::{test}".encode())
    _state.turn += 1
    return _state.turn


class _Inputs:
    """Copies of all that a call only reads.

    Nobody writes to the originals during the call. So for each of them the module can get the
    copy or the original: if something is not known, the original stays, and only the check is
    missing.
    """

    __slots__ = ("lent", "mechanism", "name", "note", "placed", "pools", "regions", "side", "turn")

    def __init__(
        self, name: str, mechanism: int | None, lent: Lent, note: CallChecks | None = None
    ) -> None:
        self.name = name
        self.note = note
        self.mechanism = mechanism
        self.lent = lent
        self.pools = lent.pools
        self.turn = _next_turn()
        #: Mostly a read behind a buffer is looked for, and now and then one in front of it.
        self.side: Literal["start", "end"] = "end" if self.turn % _START_EVERY else "start"
        self.regions: list[Region] = []
        self.placed: list[_Placed] = []

    @classmethod
    def of(
        cls, this: _Call, mechanism: int | None, plan: _Plan, given: list[Any]
    ) -> _Inputs | None:
        """Place what is in ``this.same``, and change the arguments in ``given``."""
        tops = [
            each
            for each in this.same
            if isinstance(each.what, int) and (this.name, each.what) not in _USED_LATER
        ]
        if this.note is not None and any(
            (this.name, each.what) in _USED_LATER for each in this.same
        ):
            this.note.left_out("the module may use it after the call", ("neighbours",))
        if not tops:
            return None
        try:
            self = cls(this.name, mechanism, forbidden_pages.take(), this.note)
        except OSError as error:
            _stop_watching(error)
            return None
        for top in tops:
            place = top.what
            parts: dict[int, _Same] = {}
            offset, size = this.groups.get(place, (top.offset, top.size))
            if place in this.groups:
                for each in this.same:
                    if each is top or each.what == _PointedTo(place):
                        start = addressof(each.thing)
                        if start not in parts or each.size > parts[start].size:
                            parts[start] = each
                if offset + size > top.size:
                    continue  # the test declares more than there is
            before = len(self.placed)
            if address := self.place(place, top, offset, size, parts):
                given[place] = _pointer(plan.targets[place], address)
                copied = {id(each.same) for each in self.placed[before:]}
                this.same = [each for each in this.same if id(each) not in copied]
            else:
                del self.placed[before:]
        return self

    def leave_out(self, why: str) -> None:
        _leave_out(self.name, why, self.note, ("neighbours",))

    def place(
        self,
        what: int | _PointedTo,
        same: _Same,
        offset: int,
        size: int,
        parts: dict[int, _Same],
        depth: int = 0,
    ) -> int:
        """Put a copy next to a page that nobody may touch. Returns its address, or 0.

        A pointer in it is changed only if it points to one of ``parts``, which are objects of
        the caller by their address, and if all that the structure declares is there. Everything
        else in the copy is as the caller has it: a test may lie about a pointer or a length on
        purpose.
        """
        start = addressof(same.thing) + offset
        if start % ULONG and not size % ULONG and size:
            self.leave_out("not aligned")  # on purpose, and a copy at the end of a page would be
            return 0
        if size > forbidden_pages.LARGEST or same.size > LARGEST:  # of this only the ends are known
            self.leave_out("large")
            return 0
        data = same.before[offset - same.offset :][:size]
        layout = _layout(same.thing.__class__)
        pointers: list[int] = []
        if parts and not offset and depth < _DEEPEST and layout[0]:
            argument = what if isinstance(what, int) else what.place
            changed = bytearray(data)
            moved: list[_Moved] = []
            for at, length, name in _sized_pointers(layout, data):
                if found := _part_at(parts, _word(data, at), length):
                    moved.append(_Moved(at, *found, length, name))
            if len(moved) > _ALONE and layout[2]:
                moved = self.place_together(argument, moved, changed, pointers)
            for at, part, inside, length, name in moved:
                inner = _PointedTo(argument, name)
                if there := self.place(inner, part, inside, length, parts, depth + 1):
                    changed[at : at + POINTER] = there.to_bytes(POINTER, byteorder)
                    pointers.append(at)
            data = bytes(changed)
        # A test may declare an odd length for a number or a structure. At the end of a page it
        # would then not be aligned, so there are a few bytes behind it.
        gap = -size % alignment(same.thing.__class__) if start % ULONG == 0 else 0
        tag = _Tag(self.name, self.mechanism, _state.tests, what, size, gap)
        region = self.pools.place(data + bytes(gap), tag, self.side)
        if region is None:
            self.leave_out("no free region")
            return 0
        self.regions.append(region)
        self.placed.append(_Placed(what, region, 0, data, same, offset, pointers, gap))
        return region.address

    def place_together(
        self, place: int, values: list[_Moved], changed: bytearray, pointers: list[int]
    ) -> list[_Moved]:
        """Put copies of most values of a template into one region. Returns the rest of them.

        A page beside each of them costs time, and vectors make the same kind of object thousands
        of times. The first times all values of such a template stand alone, and then they take
        turns. A test that is repeated alone makes it for the first time, so it finds no less.
        """
        shape = (self.name, *[(each.name, each.size) for each in values])
        if len(_state.shapes) >= _SHAPES:
            _state.shapes.clear()
        _state.shapes[shape] += 1
        if _state.shapes[shape] <= _START_EVERY:
            return values
        alone: list[_Moved] = []
        together: list[_Moved] = []
        for i, each in enumerate(values, self.turn):
            is_simple = each.size <= ZONE and not _layout(each.part.thing.__class__)[0]
            (together if i % _ALONE and is_simple else alone).append(each)
        contents = [each.part.before[each.inside :][: each.size] for each in together]
        starts = [0]
        for data in contents:
            starts.append(starts[-1] + len(data) // 16 * 16 + 16)  # aligned, and a gap
        blob = bytearray(starts.pop())
        for start, data in zip(starts, contents, strict=True):
            blob[start : start + len(data)] = data
        tag = _Tag(self.name, self.mechanism, _state.tests, _PointedTo(place), len(blob), 0)
        region = self.pools.place(bytes(blob), tag, self.side)
        if region is None:
            return values
        self.regions.append(region)
        ends = [*starts[1:], len(blob)]
        for each, start, end, data in zip(together, starts, ends, contents, strict=True):
            address = region.address + start
            changed[each.at : each.at + POINTER] = address.to_bytes(POINTER, byteorder)
            pointers.append(each.at)
            what, gap = _PointedTo(place, each.name), end - start - len(data)
            self.placed.append(_Placed(what, region, start, data, each.part, each.inside, [], gap))
        return alone

    def judge(self, found: list[_Found]) -> None:
        """The module changed what it only has to read. The caller sees that as without a copy."""
        for number, placed in enumerate(self.placed):
            what, region, start, before, same, offset, pointers, gap = placed
            content = self.pools.content(region)
            now = content[start : start + len(before)]
            if gap and any(content[start + len(before) :][:gap]):
                self.judge_gap(number, content[start + len(before) :][:gap], found)
            if now == before:
                continue
            found.append(_Found("changed", what, len(now), *_changes(before, now)))
            target = memoryview(same.thing).cast("B")
            for at in pointers:
                place, given = slice(offset + at, offset + at + POINTER), _word(before, at)
                if (address := _word(now, at)) != given:
                    if abs(address - given) < forbidden_pages.PAGE:  # it still leads into the copy
                        address += int.from_bytes(target[place], byteorder) - given
                    target[place] = (address % (_HIGHEST + 1)).to_bytes(POINTER, byteorder)
                now = now[:at] + before[at : at + POINTER] + now[at + POINTER :]
            for i, byte in enumerate(now):
                if byte != before[i]:
                    target[offset + i] = byte

    def judge_gap(self, number: int, gap: bytes, found: list[_Found]) -> None:
        """The module wrote behind this value, or in front of the next one if that is nearer."""
        placed = self.placed[number]
        first, last = len(gap) - len(gap.lstrip(b"\0")) + 1, len(gap.rstrip(b"\0"))
        side, count = "behind", len(gap) - gap.count(0)
        following = self.placed[number + 1] if number + 1 < len(self.placed) else placed
        if following.region is placed.region and len(gap) - last + 1 < first:
            side, placed = "in front of", following
            first, last = len(gap) - last + 1, len(gap) - first + 1
        found.append(_Found(side, placed.what, len(placed.data), count, first, last))


#: The pointers in an object, or in each item of an array, its size, and whether it is an attribute.
_Layout = tuple[tuple[PointerField, ...], int, bool]


@cache
def _layout(kind: Any) -> _Layout:
    """What an object of this type has of the pointers that a copy has to change."""
    item = kind._type_ if issubclass(kind, ctypes.Array) else kind
    return pointer_fields(item), sizeof(item), item is CK_ATTRIBUTE


def _word(data: bytes, at: int) -> int:
    return int.from_bytes(data[at : at + POINTER], byteorder)


def _size_there(pointer: PointerField, data: bytes, start: int) -> int | None:
    """How many bytes a structure says a pointer has.

    None if so little of the structure is declared that the length is not in it.
    """
    size = pointer.size
    for place, bits in pointer.lengths:
        number = data[start + place : start + place + ULONG]
        if len(number) < ULONG:
            return None
        value = int.from_bytes(number, byteorder)
        in_bytes = value <= pointer.in_bytes_up_to or (pointer.in_bytes_up_to and sends_bytes())
        size = max(size, value if in_bytes else (value * bits + 7) // 8)
    return size


def _sized_pointers(layout: _Layout, data: bytes) -> Iterator[tuple[int, int, str | int]]:
    """Where a pointer is, how many bytes should be there, and the name of the field.

    In a template it is the type of the attribute instead of a name.
    """
    fields, step, is_attribute = layout
    for start in range(0, len(data) if fields else 0, step):
        for pointer in fields:
            at = start + pointer.offset
            if at + POINTER > len(data) or not any(data[at : at + POINTER]):
                continue
            size = _size_there(pointer, data, start)
            if size is not None:
                attribute = int.from_bytes(data[start : start + ULONG], byteorder)
                yield at, size, attribute if is_attribute else pointer.name


def _part_at(parts: dict[int, _Same], address: int, size: int) -> tuple[_Same, int] | None:
    """The object that has all of this memory, if there is one, and where in it."""
    part = parts.get(address)
    if part is not None and size <= part.size:
        return part, 0
    for start, part in parts.items():
        if start <= address < start + part.size >= address + size:
            return part, address - start
    return None


def _has_reader() -> bool:
    """Whether another process read the memory since the last look. The end of the run says so."""
    if not forbidden_pages.take_reader():
        return False
    if not _state.told_of_reader:
        _state.told_of_reader = True
        _tell(HAS_READER)
    return True


def _is_only_zeros(hit: Hit) -> bool:
    """A module may have locked its data in memory (mlock), and a page more. That is no fault."""
    tag: Any = hit.region.tag
    if hit.access == "zeros":
        _state.left_out[tag.function, "zeros or a lock in the page next to it"] += 1
    return hit.access == "zeros"


def _look_at_pages(name: str, inputs: _Inputs, rv: int, found: list[_Found]) -> None:
    """Take what the pages next to the data of this call tell. The copies are gone then."""
    try:
        hits = inputs.pools.give_back(inputs.regions)
    except OSError as error:
        _stop_watching(error)
        return  # what is in it now, nobody knows
    forbidden_pages.put_back(inputs.lent)
    if inputs.note is not None and inputs.regions:
        inputs.note.did("neighbours")
    if _has_reader():
        _leave_out(name, "another process read the memory", inputs.note, ("neighbours",))
    for hit in hits:
        if hit.where == "after the call":
            _add_late_use(hit, name, rv, inputs.note)
            continue
        if _is_only_zeros(hit):
            continue
        tag: Any = hit.region.tag
        away = tag.gap if hit.where == "behind" else 0
        first, last = (hit.first or 0) + away, (hit.last or 0) + away
        found.append(_Found(hit.where, tag.what, tag.size, 0, first, last, page=hit))


def _stop_watching(error: OSError) -> None:
    """The system has refused something that it did before. That is no fault of the module's call.

    It can have closed its own process (seccomp), or there is a limit for the memory.
    """
    if not _state.watches_pages:
        return
    _state.watches_pages = False
    _tell(f"{NOT_WATCHED} in a part of the run, because the system refused it: {error}.")


def _tell(text: str) -> None:
    """Something for the end of the run."""
    if not _state.tell(text):
        _state.remark = " ".join(filter(None, [_state.remark, text]))


def _add_late_use(hit: Hit, name: str | None, rv: int, note: CallChecks | None = None) -> None:
    """The memory of an earlier call was used, which the application may have freed since then.

    ``name`` is the function that has just returned. A look costs time, so there is none after a
    function without buffers, and it may also have been one of those before it.
    """
    from .api import ckm_name

    tag: Any = hit.region.tag
    if tag is None or _is_only_zeros(hit):  # None: nobody has had this memory yet
        return
    where = _where(tag.function, tag.what)
    used = None if tag.mechanism is None else ckm_name(tag.mechanism)
    how: _How = "wrote later" if hit.access == "write" else "read later"
    text = (
        f"{tag.function}{f' ({used})' if used else ''} has returned, and later"
        f"{f', at the latest in {name},' if name else ''} the module "
        f"{_did(hit, '', where)}: the application may have freed it"
    )
    if tag.test != _state.tests:
        text += ". The first call was in an earlier test"
    _add_finding(Finding(tag.function, used, how, where, text, rv), note)


# -- output that the module does not write -------------------------------------------------


#: As random as an output can be, but without the two bytes that memory is cleared with. Each call
#: begins at another place in it.
_RANDOM = (
    shake_128(b"the output of a call")
    .digest(1 << 16)
    .translate(bytes.maketrans(b"\0\xff", b"\x5b\xa6"))
)
#: So many bytes of it in a row are not in an output by accident, or between two bytes behind it.
_NO_OUTPUT, _NOT_WRITTEN = re.compile(rb"\0{8,}"), re.compile(rb"\0{3,}")
#: Less output than this could be equal to the pattern by accident.
_JUDGED = 4
_TOO_SHORT = "too short to judge"
#: And of longer output so much in a row.
_IN_A_ROW = 8


def _fill(name: str, copy: _Copy) -> bytes:
    """What an output buffer has in it before the call, or nothing if it must stay as it is.

    After an error the output of a decryption must be exact: it can be data that the module must
    not give away. And the tests know what comes from a right one.
    """
    size = copy.declared
    if copy.reported is None or size < _JUDGED or name.startswith("C_Decrypt"):
        return b""
    _state.fillings += 1
    first = _state.fillings * 4099 % len(_RANDOM)
    enough = _RANDOM if first + size <= len(_RANDOM) else _RANDOM * (size // len(_RANDOM) + 2)
    return enough[first : first + size]


def _give_back_output(
    arena: _Arena,
    copy: _Copy,
    now: bytes | memoryview,
    rv: int,
    found: list[_Found],
    note: CallChecks | None,
) -> None:
    """Give back what the module has written, and note if that is less than it says."""
    assert copy.reported is not None
    source, offset, item = copy.reported
    size = declared = copy.declared
    if source is not None:
        start = source.start + offset
        size = int.from_bytes(arena.view[start : start + ULONG], byteorder) * item
    if note is not None and rv == _OK:
        if size > declared:
            note.left_out("reported more than there is", ("written",))
        elif 0 < size < _JUDGED:
            note.left_out(_TOO_SHORT, ("written",))
        elif size:
            note.did("written")
    if size > declared or (rv != _OK and not isinstance(copy.what, _Value)):
        size = 0
    changed = _difference(now[:declared], copy.filled)
    missing = [gap.span() for gap in _NO_OUTPUT.finditer(changed, 0, size)]
    if _JUDGED <= size < _IN_A_ROW and not any(changed[:size]):
        missing = [(0, size)]
    if missing and rv == _OK:
        count = sum(end - start for start, end in missing)
        found.append(_Found("not written", copy.what, size, count, missing[0][0], 0))
    # A byte of the output can be equal to the pattern, so it has to go back. The rest is no
    # output: there a test looks for its own bytes, and must not find the pattern.
    end = size + len(changed[size:].rstrip(b"\0"))
    missing += [gap.span() for gap in _NOT_WRITTEN.finditer(changed, size, end)]
    target = memoryview(copy.thing).cast("B")
    start = 0
    for stop, after in [*missing, (end, end)]:
        target[copy.offset + start : copy.offset + stop] = now[start:stop]
        start = after


def _difference(now: bytes | memoryview, filled: bytes) -> bytes:
    """Zeros where a buffer still has the pattern."""
    changed = int.from_bytes(now, "little") ^ int.from_bytes(filled, "little")
    return changed.to_bytes(len(filled), "little")


# -- findings -----------------------------------------------------------------------------


#: It wrote next to a buffer, it changed what it only had to read, it read next to a buffer, it did
#: not write output that it reported, or it used a buffer after the call.
_How = Literal["wrote", "changed", "read", "not written", "read later", "wrote later"]


class Finding(NamedTuple):
    """What a call did to memory that is not its output, or did not do to its output."""

    function: str
    mechanism: str | None
    how: _How
    #: The argument or attribute.
    where: str
    text: str
    rv: int

    @property
    def outside(self) -> bool:
        """It wrote to memory that is not a buffer for it."""
        return self.how in ("wrote", "wrote later")


def _nobody(_text: str) -> bool:
    return False


@dataclass
class _State:
    #: This is a probe process: its parent judges.
    telling: bool = False
    findings: list[Finding] = field(default_factory=list)
    #: The function, mechanism and place of the findings of this test.
    seen: set[tuple[object, ...]] = field(default_factory=set)
    #: The sessions that were opened with CKF_ASYNC_SESSION.
    asynchronous: set[int | None] = field(default_factory=set)
    #: The sessions with an operation of which only a vendor knows the output, or that is a one-time
    #: password, and the function that started it.
    unusual: set[tuple[int | None, str]] = field(default_factory=set)
    #: How often each function answered CKR_PENDING.
    pending: Counter[str] = field(default_factory=Counter)
    left_out: Counter[tuple[str, str]] = field(default_factory=Counter)
    #: What is only read stands next to pages that nobody may touch.
    watches_pages: bool = False
    told_of_reader: bool = False
    waited_for_reader: bool = False
    #: The number of the last call, see `_next_turn`.
    turn: int | None = None
    #: Outputs have a pattern in them before the call, and how many had one in this test.
    fills_outputs: bool = False
    fillings: int = 0
    #: The tests that have ended.
    tests: int = 0
    #: How often there was a template with these attributes and sizes.
    shapes: Counter[tuple[object, ...]] = field(default_factory=Counter)
    #: There was a call since the last look at the memory of all calls before.
    was_called: bool = False
    #: Takes what has to be said at the end of the run. False: nobody does, so it is kept here.
    tell: Callable[[str], bool] = _nobody
    remark: str = ""


_state = _State()


def left_out() -> dict[tuple[str, str], int]:
    """How often a buffer of each function was not looked at, and why."""
    return dict(_state.left_out)


def _where(name: str, what: Any) -> str:
    from .api import constant_name

    if isinstance(what, _Value):
        return f"the buffer for {constant_name(what.attribute, 'CKA_')}"
    if isinstance(what, _Field):
        return f"{what.name} of {constant_name(what.attribute, 'CKA_')} in its template"
    place = what.place if isinstance(what, _Behind | _PointedTo) else what
    where = f"argument {place + 1} ({metadata_std.FUNCTION_SIGNATURES[name][place]})"
    if not isinstance(what, _PointedTo):
        return where
    where = f"data that {where} points to"
    if what.field is None:
        return where
    if isinstance(what.field, int):
        return f"{where} for {constant_name(what.field, 'CKA_')}"
    return f"{where} with {what.field}"


#: Arguments that are a PIN: their length is a secret as well, and reports are published.
_PINS = {
    ("C_InitPIN", 1),
    ("C_InitToken", 1),
    ("C_Login", 2),
    ("C_LoginUser", 2),
    ("C_SetPIN", 1),
    ("C_SetPIN", 3),
}


def _did(hit: Hit, side: str, where: str) -> str:
    """What an access was, as far as a page tells it. ``side`` is "" for the buffer itself."""
    if hit.access == "read":
        return f"read {side} {where}" if side else f"read {where}"
    return f"wrote {side or 'to'} {where}"


def _describe(found: _Found, where: str, is_pin: bool) -> str:
    how, what, size, count, first, last, further, page = found
    has = "" if is_pin else f", which has {size} byte{'' if size == 1 else 's'}"
    if page is not None:
        did = _did(page, how, f"{where}{has}")
        if page.access != "write":
            return f"{did}: the application may have no memory there"
        if first == last:
            return f"{did}: byte {first} {how} it changed"
        return f"{did}: bytes {how} it, between byte {first} and byte {last}, changed"
    if isinstance(what, _Field):
        return f"changed {where}, and may only change ulValueLen there"
    if how == "changed":
        text = f"changed {where}, which is no output of this call"
        return text if is_pin else f"{text}: {count} of {size} bytes, the first at offset {first}"
    if how == "not written":
        missing = f"{count} of them"
        if count == size:
            missing = "any of them"
        elif count == size - first:
            missing = f"the last {missing}"
        else:
            missing += f", the first at offset {first}"
        return f"reported {size} bytes of output in {where} and did not write {missing}"
    changed = f"byte {first} {how} it" if count == 1 else f"{count} bytes {how} it"
    if count > 1:
        changed += f", between byte {first} and byte {last}{' or further' if further else ''},"
    return f"wrote {how} {where}{has}: {changed} changed"


def _note(
    name: str,
    args: tuple[Any, ...],
    mechanism: int | None,
    found: list[_Found],
    rv: int,
    note: CallChecks | None,
) -> None:
    from .api import ckm_name

    if mechanism is None:
        mechanism = operations.mechanism_of(name, args)
    used = None if mechanism is None else ckm_name(mechanism)
    for each in found:
        where = _where(name, each.what)
        how: _How = "wrote"
        if each.how == "changed":
            how = "changed"
        elif each.how == "not written":
            how = "not written"
        elif each.page is not None and each.page.access != "write":
            how = "read"
        is_pin = (name, each.what) in _PINS
        text = f"{name}{f' ({used})' if used else ''} {_describe(each, where, is_pin)}"
        text += f"; it returned {ckr_name(rv)}"
        _add_finding(Finding(name, used, how, where, text, rv), note)


def _add_finding(finding: Finding, note: CallChecks | None = None) -> None:
    """Note it, once for each function, mechanism and place in a test. ``note``: for each call."""
    if note is not None:
        note.found(finding)
    key = finding[:4]
    if key in _state.seen:
        return
    _state.seen.add(key)
    if _state.telling:
        tell(LINE, list(finding))
    else:
        _state.findings.append(finding)


def take_findings() -> list[Finding]:
    """The findings since the last call."""
    _look_for_late_uses()
    taken, _state.findings = _state.findings, []
    return taken


def _look_for_late_uses() -> None:
    """Note what touched the pages since the last call, and forget it."""
    if not (_state.was_called and _state.watches_pages):
        return
    _state.was_called = False
    try:
        hits = forbidden_pages.take_late_hits()
    except OSError as error:
        _stop_watching(error)
        return
    for hit in hits:
        _add_late_use(hit, None, _OK)
    _has_reader()


def end_of_test() -> None:
    """The next test may have the same finding again."""
    _state.seen.clear()
    _state.turn = None
    _state.fillings = 0
    _state.tests += 1


def watch_memory(wanted: bool = True, tell: Callable[[str], bool] = _nobody) -> None:
    """From now on look for more: output that is missing, and accesses next to data.

    The second only if this system can tell. ``tell`` gets the text if it stops to do so.
    """
    if _state.remark:
        print(_state.remark, file=sys.stderr)
        _state.remark = ""
    _state.tell = tell
    _state.fills_outputs = wanted
    _state.watches_pages = wanted and forbidden_pages.available()


def let_a_reader_finish() -> None:
    """After the first request of this process for 1 GiB or more, before the next call.

    On the runners of GitHub a program then reads the memory of the process, once, and is ready
    after 10 to 30 ms (measured in 120 processes). Without the wait, the check of the very call
    that gets the large block would be uncertain there.
    """
    if _state.watches_pages and not _state.waited_for_reader:
        _state.waited_for_reader = True
        time.sleep(0.05)
        _look_for_late_uses()


#: For the end of a run, which says why.
NOT_WATCHED = "Reads and writes next to data and later uses of it were not looked for"
HAS_READER = (
    "Another process read the memory of the tests in a part of the run. That is no fault of the "
    "module, but PINs and keys of the token are in this memory."
)
#: Set for a probe process if its parent does `watch_memory`.
WATCH_ENV = "_P11CHECK_WATCH_MEMORY"


def environment() -> dict[str, str]:
    """What a probe process has to know, as environment variables."""
    return {WATCH_ENV: "1"} if _state.fills_outputs else {}


def forget_everything() -> None:
    """Test hook: behave like a new process."""
    global _state
    with suppress(OSError):
        forbidden_pages.take_late_hits()
    forbidden_pages.take_reader()
    _state = _State()


# -- probe processes: the child tells what happened, the parent judges --------------------

LINE = "RED_ZONE:"


def tell_parent() -> None:
    """This is a probe process. Its parent removes the lines with `take_from_probe`."""
    _state.telling = True


def take_from_probe(stdout: str) -> str:
    """Note what a probe process told. Returns its output without those lines."""
    told, rest = take(LINE, stdout)
    for line in told:
        _add_finding(Finding(*line))
    return rest


__all__ = [
    "NOT_WATCHED",
    "WATCH_ENV",
    "Finding",
    "call",
    "end_of_test",
    "environment",
    "forget_everything",
    "left_out",
    "roles",
    "take_findings",
    "take_from_probe",
    "tell_parent",
    "watch_memory",
]
