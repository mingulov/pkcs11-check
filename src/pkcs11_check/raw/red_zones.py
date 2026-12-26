"""Every buffer that a module may write to stands between two zones with a known pattern.

A module that writes one byte behind an output buffer damages the memory of the application.
Most tests do not see that: the result is right, and a later test pays for the damage. So the
call layer gives the module a copy of each output buffer, with a zone in front of it and one
behind it, and looks at both after every call. Then the result goes back to the caller. No test
has to do anything for it, and what lands in a zone does not harm this process.

What only goes to the module is compared before and after the call: data, PINs, templates and
mechanism parameters. The standard names each location that "receives" something (`_WRITTEN` has
those that are not arguments), and it allows a function to use one buffer for its data and its
output. No other call may change its data: section 5.2 lets an application make the same call
twice, first for the length and then for the output.

`watch_memory` adds more. The module gets copies of these as well, and all buffers stand next to a
page that nobody may touch (`forbidden_pages`). So a module that reads behind a buffer, or in front
of one, is found too. The copy of a structure points to copies, see `pointer_fields`. And an output
buffer has another pattern in it before each call, so output that is reported and was not written
is known. The caller finds its own bytes wherever the module wrote nothing. The copies are gone
after the call, and their memory stays under watch for some calls more: a module that has kept a
pointer and uses it later is found. `_USED_LATER` says where the standard lets it do that.

Two pointers of a call may lead to the same memory: data and output, or an output and the tag of a
message in it. What the module writes through one of them it must find through the other, so both
lead to the same copy, or there is no copy for this call. And only the bytes that the module has
changed go back to the caller.

A test may lie about a buffer on purpose, or pass an address that is not valid. So only memory
that Python has allocated itself is touched here, and only as far as it reaches. `left_out`
counts the buffers that were not looked at, and why.

The values stay here: a finding has only sizes and positions.
"""

from __future__ import annotations

import ctypes
import re
import threading
import warnings
from collections import Counter
from collections.abc import Callable, Iterator
from contextlib import suppress
from ctypes import addressof, byref, sizeof
from dataclasses import dataclass, field
from functools import cache
from hashlib import shake_128
from sys import byteorder
from typing import Any, Literal, NamedTuple
from zlib import crc32

from . import forbidden_pages, metadata_std, operations, types_std
from .forbidden_pages import Hit, Pools, Region
from .pointer_fields import POINTER, ULONG, PointerField, other_pointers, pointer_fields
from .probe_lines import take, tell
from .rv import ckr_name, this_test
from .types_std import (
    CK_AES_GCM_PARAMS,
    CK_ATTRIBUTE,
    CK_CCM_MESSAGE_PARAMS,
    CK_CCM_WRAP_PARAMS,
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
    CKA_VENDOR_DEFINED,
    CKF_ARRAY_ATTRIBUTE,
    CKF_ASYNC_SESSION,
    CKG_NO_GENERATE,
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
_POINTERS = (ctypes._Pointer, ctypes.c_void_p, ctypes.c_char_p)
_MESSAGE_STARTS = frozenset(name for name in operations.STARTS if name.startswith("C_Message"))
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


Role = Output | One | Input | Template | Values | Parameter | LeftOut

_SPECIAL: dict[tuple[str, int], Role] = {
    ("C_AsyncComplete", 1): Input(1, None),
    ("C_AsyncGetID", 1): Input(1, None),
    ("C_AsyncJoin", 1): Input(1, None),
    ("C_AsyncJoin", 3): LeftOut(3, "the module writes there until C_AsyncComplete"),
    ("C_DigestXof", 3): Output(3, 4, 1, False),
    ("C_DigestXofExtract", 1): Output(1, 2, 1, False),
    ("C_DigestXofFinal", 1): Output(1, 2, 1, False),
    ("C_Finalize", 0): LeftOut(0, "reserved"),
    ("C_FindObjects", 1): Output(1, 2, sizeof(types_std.CK_OBJECT_HANDLE), False, 3),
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
        "has_buffers",
        "inputs",
        "ones",
        "outputs",
        "parameter",
        "size",
        "targets",
        "templates",
        "values",
    )

    def __init__(self, name: str) -> None:
        found = [role for role in roles(name).values() if role is not None]
        self.size = len(metadata_std.FUNCTION_SIGNATURES[name])
        self.outputs = tuple(each for each in found if isinstance(each, Output))
        self.ones = tuple(each for each in found if isinstance(each, One))
        self.inputs = tuple(each for each in found if isinstance(each, Input))
        self.templates = tuple(each for each in found if isinstance(each, Template))
        self.parameter = next((each.place for each in found if isinstance(each, Parameter)), None)
        self.values = next((each for each in found if isinstance(each, Values)), None)
        #: Not only single numbers and structures for the answer.
        self.has_buffers = len(found) > len(self.ones)
        signature = metadata_std.FUNCTION_SIGNATURES[name]
        self.targets = {
            each.place: ctypes.c_ubyte
            if signature[each.place] == "CK_VOID_PTR"
            else _target(signature[each.place])
            for each in found
            if not isinstance(each, LeftOut)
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


def _ulong(found: tuple[Any, int, int] | None) -> int | None:
    """The CK_ULONG there."""
    if found is None:
        return None
    thing, _start, offset = found
    if offset or not isinstance(thing, types_std.CK_ULONG):
        data = _contents(thing, offset, ULONG)
        return int.from_bytes(data, byteorder) if len(data) == ULONG else None
    return int(thing.value)


def _contents(thing: Any, offset: int, size: int) -> bytes:
    if offset == 0 and size == sizeof(thing):
        return bytes(thing)
    return bytes(memoryview(thing).cast("B")[offset : offset + size]) if size else b""


class _OverlapError(Exception):
    """Buffers of this call overlap in a way that a copy cannot have."""


class _Copy:
    """Memory of the caller of which the module gets a copy between two zones."""

    __slots__ = (
        "address",
        "at",
        "before",
        "declared",
        "filled",
        "given",
        "is_long",
        "is_shared",
        "offset",
        "region",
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
        #: So much of it is also data or another output of the call. The module may use it, also
        #: behind the length.
        self.given = 0
        #: An output buffer or template, and not one number or structure.
        self.is_long = False
        #: The output that it is for, or the number of a row in the template of values.
        self.reported: Output | int | None = None
        #: Two pointers of the call lead into it.
        self.is_shared = False
        #: Where the module gets it: at this address, which is in the arena or in a region.
        self.at = 0
        self.start = 0
        self.region: Region | None = None
        self.before = b""
        #: What the module finds in the declared part instead, see `_fill`.
        self.filled = b""

    @property
    def used(self) -> int:
        """So much of it the module may use. The rest is only here because it is the caller's."""
        return max(self.declared, self.given)

    def content(self) -> bytes:
        """What the module gets."""
        self.before = _contents(self.thing, self.offset, self.size)
        self.filled = _fill(self)
        return self.filled + self.before[len(self.filled) :]

    def give_back(self, start: int, end: int, now: bytes | memoryview) -> None:
        """Give the caller what the module has changed in this part of the copy.

        The other bytes are not touched. They may be new: another copy or another thread can have
        written there, or the module itself through a pointer that nobody knows.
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


def _is_in(start: int, size: int, places: list[_Range]) -> bool:
    """Whether some of this memory is in one of these places."""
    behind = start + (size or 1)
    for begin, end in places:
        if start < end and begin < behind:
            return True
    return False


class _Same:
    """Memory of the caller that must be the same after the call."""

    __slots__ = ("before", "offset", "size", "thing", "what")

    def __init__(self, what: Any, thing: Any, offset: int, size: int) -> None:
        self.what, self.thing, self.offset, self.size = what, thing, offset, size
        self.before = self.now()

    def is_in(self, places: list[_Range]) -> bool:
        return _is_in(addressof(self.thing) + self.offset, self.size, places)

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


#: One object of each type, and its address.
_anchors: dict[Any, tuple[Any, int]] = {}


def _pointer(target: Any, address: int) -> Any:
    """An argument that points to this address."""
    if target not in _anchors:
        anchor = target()
        _anchors[target] = anchor, addressof(anchor)
    anchor, start = _anchors[target]
    return byref(anchor, address - start)


_SMALLEST_ARENA = 1 << 16
#: Behind the last zone, where a write does no harm either.
_SPARE = 1 << 12
_local = threading.local()
#: Memory that a module may still use, because it answered CKR_PENDING.
_given_away: list[_Arena | Pools | _Heap] = []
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
        copy.at = arena.base + copy.start
        parts += (zone[:gap], zone, copy.content(), zone)
        end = copy.start + copy.size + ZONE
    arena.memory[:end] = b"".join(parts)
    return arena


# -- parameters that the module writes ----------------------------------------------------

_MAKES_IV = frozenset(
    {"C_EncryptInit", "C_WrapKey", "C_WrapKeyAuthenticated", "C_MessageEncryptInit"}
    | {"C_EncryptMessage", "C_EncryptMessageBegin", "C_EncryptMessageNext"}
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
}
#: "During an encryption operation, this IV is set to some value generated by the token": the
#: parameter of these mechanisms is the IV itself.
_IV_FROM_TOKEN = frozenset(
    int(getattr(types_std, name))
    for name in dir(types_std)
    if name.startswith(("CKM_SKIPJACK_", "CKM_BATON_", "CKM_JUNIPER_"))
)


#: The parameters of the message functions, apart from those that only a vendor knows.
_MESSAGE_PARAMETERS = (
    CK_CCM_MESSAGE_PARAMS,
    CK_GCM_MESSAGE_PARAMS,
    CK_SALSA20_CHACHA20_POLY1305_MSG_PARAMS,
)


@cache
def _pointer_to(kind: Any, name: str) -> PointerField:
    pointers = (*pointer_fields(kind), *other_pointers(kind))
    return next(each for each in pointers if each.name == name)


def _end_of(parts: list[Any], address: int) -> int:
    """Where the object with this address ends, or the next byte if it is none of these."""
    for part in parts:
        if (start := addressof(part)) <= address < start + sizeof(part):
            return start + sizeof(part)
    return address + 1


def _places_written(name: str, parts: list[Any]) -> list[_Range]:
    """From where to where the module may write, of what the structures in ``parts`` point to."""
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
                    start = addressof(structure)
                    found.append((start, start + sizeof(structure)))
                    continue
                pointer, data = _pointer_to(kind, field_name), bytes(structure)
                if address := _word(data, pointer.offset):
                    size = _size_there(pointer, data, 0)
                    end = address + size if size and size > 0 else _end_of(parts, address)
                    found.append((address, end))
    return found


def _parameter_parts(name: str, thing: Any, mechanism: int | None) -> list[Any]:
    """The mechanism, or message parameter, and all that belongs to it."""
    if _is_of_vendor(name, mechanism):
        return [thing]
    owned = getattr(thing, "_owned", None)
    if owned is None:
        return [thing, *_kept(thing)]
    packed = (getattr(thing, "_storage", None), *owned)
    return [thing, *(each for each in packed if isinstance(each, _Data) and _is_own(each))]


def _is_of_vendor(name: str, mechanism: int | None) -> bool:
    """Whether the parameter may be an output, and only the vendor knows. Or it is an IV."""
    return mechanism is not None and bool(
        (mechanism in _IV_FROM_TOKEN and name in _MAKES_IV) or mechanism & CKM_VENDOR_DEFINED
    )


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
    plan = _PLANS.get(name)
    # Something else than a function of a library is a stand-in of a unit test.
    if plan is None or not isinstance(function, _Function) or len(args) != plan.size:
        return int(function(*args))
    if name == "C_OpenSession":
        return _open_session(function, args, plan)
    if _state.asynchronous and _number(args[0]) in _state.asynchronous:
        # "After a successful call to C_CloseSession the caller should free any memory passed
        # into functions that returned CKR_PENDING": until then the module writes to it.
        _state.left_out[name, "asynchronous session"] += 1
        return int(function(*args))
    if _state.pending.get(name, 0) >= _MOST_PENDING:
        _state.left_out[name, "too many answers of CKR_PENDING"] += 1
        rv = int(function(*args))
    else:
        rv = _call(name, function, args, mechanism, plan)
    if rv == _OK and name in _MESSAGE_STARTS:
        # `operations` forgets it if nobody knows the key, but whose mechanism it is counts here.
        _state.messages[_number(args[0]), name] = mechanism
    return rv


def _open_session(function: Any, args: tuple[Any, ...], plan: _Plan) -> int:
    rv = _call("C_OpenSession", function, args, None, plan)
    made = None if args[4] is None else _memory(args[4])
    if rv == _OK and made is not None:
        if (_number(args[1]) or 0) & CKF_ASYNC_SESSION:
            _state.asynchronous.add(_number(made[0]))
        else:
            _state.asynchronous.discard(_number(made[0]))
    return rv


class _Heap:
    """Memory for copies of structures without a page beside them. See `_Call.shared`."""

    def __init__(self) -> None:
        self._kept: list[Any] = []

    def place(self, data: bytes, tag: object, _side: str) -> Region:
        memory = (ctypes.c_ubyte * max(len(data), 1)).from_buffer_copy(data or b"\0")
        self._kept.append(memory)
        return Region(tag, addressof(memory), len(data), 0)

    def content(self, region: Region) -> bytes:
        return ctypes.string_at(region.address, region.size)

    def give_back(self, _regions: list[Region]) -> list[Hit]:
        return []


class _Input(NamedTuple):
    """Data for the module: the place of the argument, the object, and the part of it."""

    place: int
    thing: Any
    address: int
    offset: int
    size: int


class _Group(NamedTuple):
    """A template or parameter, and everything it points to."""

    place: int
    found: tuple[Any, int, int]
    size: int | None
    parts: list[Any]


class _Call:
    """What is looked at in one call."""

    __slots__ = (
        "arena",
        "args",
        "copies",
        "direct",
        "given",
        "groups",
        "has_grown",
        "has_shared",
        "inputs",
        "led",
        "mechanism",
        "moved",
        "name",
        "placed",
        "pools",
        "regions",
        "same",
        "shared",
        "side",
        "targets",
        "turn",
        "written",
    )

    def __init__(
        self,
        name: str,
        args: tuple[Any, ...],
        mechanism: int | None,
        targets: dict[int, Any],
        pools: Pools | None,
    ) -> None:
        self.name = name
        self.args = args
        self.mechanism = mechanism
        self.targets = targets
        #: What the module gets.
        self.given = list(args)
        self.pools: Pools | _Heap | None = pools
        self.arena: _Arena | None = None
        self.turn = 0 if pools is None else _next_turn()
        #: Mostly a read behind a buffer is looked for, and now and then one in front of it.
        self.side: Literal["start", "end"] = "end" if self.turn % _START_EVERY else "start"
        self.regions: list[Region] = []
        self.inputs: list[_Input] = []
        self.groups: list[_Group] = []
        self.placed: list[_Placed] = []
        self.copies: list[_Copy] = []
        #: The arguments that then point into a copy, and where in it.
        self.moved: list[tuple[int, _Copy, int]] = []
        self.same: list[_Same] = []
        #: From where to where the module may write without a copy. That may be data as well.
        self.written: list[_Range] = []
        #: Memory that the module gets where the caller has it. None of it may be in a copy too.
        self.direct: list[_Range] = []
        #: The addresses of pointers in templates and parameters that have to lead into a copy, and
        #: where in it. The structures they are in need a copy too.
        self.shared: dict[int, tuple[_Copy, int]] = {}
        #: Those that do.
        self.led: set[int] = set()
        self.has_shared = self.has_grown = False

    def leave_out(self, why: str) -> None:
        _state.left_out[self.name, why] += 1

    def leave(self, argument: Any, size: int | None, found: tuple[Any, int, int] | None) -> None:
        """The module gets this argument as it is: it is not known, or the test lies about it."""
        self.leave_out("unknown memory" if found is None else "declared more than there is")
        if found is not None:
            size = sizeof(found[0]) - found[2]
        address = _address(argument)
        self.direct.append((address, address + (size if size and size <= LARGEST else 1)))

    def share(self, address: int, size: int) -> tuple[_Copy, int] | None:
        """The copy that has some of this memory. It then has all of it."""
        behind = address + (size or 1)
        for copy in self.copies:
            if copy.address < behind and address < copy.address + (copy.used or 1):
                end = address + size - copy.address
                if address < copy.address or end > min(sizeof(copy.thing) - copy.offset, LARGEST):
                    raise _OverlapError
                if size and end > copy.given:
                    self.has_grown |= end > copy.used
                    copy.given = end
                    copy.size = max(copy.size, end)
                self.has_shared = True
                return copy, address - copy.address
        return None

    def share_all(self) -> None:
        """Find everything that is in the memory of a copy, and must be found there."""
        if not self.copies:
            return
        self.has_grown = True
        while self.has_grown:
            self.has_grown = False
            for each in self.inputs:
                self.share(each.address, each.size)
            for group in self.groups:
                self.share_pointers(group)
            if self.has_grown:
                for i, copy in enumerate(self.copies):
                    others = [(each.address, each.address + each.used) for each in self.copies[:i]]
                    if _is_in(copy.address, copy.used, others):
                        raise _OverlapError
        if self.direct and any(
            _is_in(copy.address, copy.used, self.direct) for copy in self.copies
        ):
            raise _OverlapError

    def share_pointers(self, group: _Group) -> None:
        """The same for the pointers in a template or a parameter."""
        copies = [(copy.address, copy.address + copy.used) for copy in self.copies]
        _top, start, offset = group.found
        if _is_in(start + offset, group.size or 1, copies):
            raise _OverlapError
        parts = group.parts
        if self.targets[group.place] is CK_ATTRIBUTE:
            for part in parts:
                if _is_in(addressof(part), sizeof(part), copies):
                    break
            else:
                return  # there may be many, and none of them has an output
        for part in parts:
            layout = _every_pointer(part.__class__)
            if not layout[0]:
                continue
            data = bytes(part)
            for at, size, _name in _pointers_in(layout, data):
                address = _word(data, at)
                is_known = size > 0
                if not is_known:
                    size = _end_of(parts, address) - address
                if found := self.share(address, size):
                    if not is_known:
                        raise _OverlapError
                    found[0].is_shared = True
                    self.shared[addressof(part) + at] = found

    def copy(self, what: Any, found: tuple[Any, int, int], declared: int) -> tuple[_Copy, int]:
        """A copy of ``declared`` bytes, or a place in one that there is already."""
        thing, start, offset = found
        address = start + offset
        for copy in self.copies:
            if address < copy.address + copy.declared and copy.address < address + declared:
                if copy.address <= address and address + declared <= copy.address + copy.declared:
                    copy.is_shared = True
                    return copy, address - copy.address
                raise _OverlapError
        copy = _Copy(what, thing, start, offset, declared)
        self.copies.append(copy)
        return copy, 0

    def add_output(self, output: Output) -> None:
        place, length, item, by_pointer, _reported = output
        argument, given = self.args[place], self.args[length]
        if argument is None:
            return
        if by_pointer:
            count = None if given is None else _ulong(_memory(given))
        else:
            count = _number(given)
        declared = 0 if count is None else count * item
        found = _memory(argument)
        room = 0 if found is None else sizeof(found[0]) - found[2]
        if found is None or count is None:
            self.leave_out("unknown memory" if found is None else "unknown length")
        else:
            if declared <= room and declared <= LARGEST:
                copy, inside = self.copy(place, found, declared)
                copy.is_long = True
                if copy.what == place:
                    copy.reported = output
                self.moved.append((place, copy, inside))
                return
            self.leave_out("large" if declared <= room else "declared more than there is")
            if declared < room:
                rest = min(room - declared, ZONE)
                behind = _Same(_Behind(place, declared), found[0], found[2] + declared, rest)
                if not behind.is_in(self.written):  # a tag, for example
                    self.same.append(behind)
        address = _address(argument)
        size = declared if declared <= LARGEST else 1
        if found is not None:
            size = room if count is None else min(declared, room)
        self.direct.append((address, address + max(size, 1)))
        self.written.append((address, address + max(declared, LARGEST)))

    def add_one(self, one: One) -> None:
        argument = self.args[one.place]
        if argument is None:
            return
        found = _memory(argument)
        if found is None or sizeof(found[0]) - found[2] < one.size:
            self.leave(argument, one.size, found)
        else:
            self.moved.append((one.place, *self.copy(one.place, found, one.size)))

    def add_input(self, data: Input) -> None:
        place, length, size = data
        argument = self.args[place]
        if argument is None:
            return
        found = _memory(argument)
        if length is not None:
            size = _number(self.args[length])
        if found is None:
            self.leave(argument, size, found)
            return
        thing, start, offset = found
        room = sizeof(thing) - offset
        if length is None and size is None:
            size = room
        if size is None or size > room:
            self.leave(argument, size, found)
            return
        address = start + offset
        if self.written:
            # "It is OK if pData and pEncryptedData point to the same location.": the module may
            # use the memory of its data behind the output.
            here = [(address, address + size)]
            self.same = [
                each
                for each in self.same
                if not (isinstance(each.what, _Behind) and each.is_in(here))
            ]
        self.inputs.append(_Input(place, thing, address, offset, size))

    def give_inputs(self) -> None:
        for place, thing, address, offset, size in self.inputs:
            if self.has_shared and (found := self.share(address, size)):
                copy, inside = found
                self.given[place] = _pointer(self.targets[place], copy.at + inside)
                continue
            if self.written and _is_in(address, size, self.written):
                continue
            if self.pools is not None and (self.name, place) not in _USED_LATER:
                if there := self.place(place, thing, offset, size, {}):
                    self.given[place] = _pointer(self.targets[place], there)
                    continue
            self.same.append(_Same(place, thing, offset, size))

    def add_template(self, place: int) -> None:
        if self.args[place] is None:
            return
        found = _memory(self.args[place])
        count = _number(self.args[place + 1])
        size = None if count is None else count * sizeof(CK_ATTRIBUTE)
        if found is None:
            self.leave(self.args[place], size, found)
            return
        self.groups.append(_Group(place, found, size, list(_template_parts(found[0]))))

    def add_parameter(self, place: int) -> None:
        if self.args[place] is None:
            return
        found = _memory(self.args[place])
        is_mechanism = self.targets[place] is CK_MECHANISM
        size = sizeof(CK_MECHANISM) if is_mechanism else _number(self.args[place + 1])
        if found is None:
            self.leave(self.args[place], size, found)
            return
        if not is_mechanism and not self.knows_message(found[0]):
            # 5.14: "pParameter may be either an input or an output parameter."
            self.leave_out("parameter of a vendor")
            address = found[1] + found[2]
            self.written.append((address, address + max(size or 1, 1)))
            self.direct.append(self.written[-1])
            return
        thing = found[0]
        parts = _parameter_parts(self.name, thing, self.mechanism)
        self.groups.append(_Group(place, found, size, parts))
        if _is_of_vendor(self.name, self.mechanism):
            if isinstance(thing, CK_MECHANISM) and (address := thing.pParameter):
                self.written.append((address, address + max(thing.ulParameterLen, 1)))
        else:
            self.written += _places_written(self.name, parts)

    def knows_message(self, thing: Any) -> bool:
        """Whether a standard says which fields of this parameter are outputs."""
        if not isinstance(thing, _MESSAGE_PARAMETERS):
            return False
        start = operations.DOES[self.name].starts[0]
        mechanism = _state.messages.get((_number(self.args[0]), start))
        return mechanism is None or not mechanism & CKM_VENDOR_DEFINED

    def give_group(self, group: _Group) -> None:
        """Give the module a copy of the first ``size`` bytes, and of what they point to."""
        place, (top, _start, offset), size, parts = group
        if self.written:
            parts = [
                part for part in parts if not _is_in(addressof(part), sizeof(part), self.written)
            ]
        first = len(self.placed)
        if (
            self.pools is not None
            and (self.name, place) not in _USED_LATER
            and size is not None
            and offset + size <= sizeof(top)
            and any(part is top for part in parts)
        ):
            there: dict[int, Any] = {}
            for part in parts:
                start = addressof(part)
                if start not in there or sizeof(part) > sizeof(there[start]):
                    there[start] = part
            if address := self.place(place, top, offset, size, there):
                self.given[place] = _pointer(self.targets[place], address)
        placed = {id(each.thing) for each in self.placed[first:]}
        for part in parts:
            if id(part) not in placed:
                what = place if part is top else _PointedTo(place)
                self.same.append(_Same(what, part, 0, sizeof(part)))

    def place(
        self,
        what: int | _PointedTo,
        thing: Any,
        offset: int,
        size: int,
        parts: dict[int, Any],
        depth: int = 0,
    ) -> int:
        """Put a copy next to a page that nobody may touch. Returns its address, or 0.

        A pointer in it is changed only if it points to one of ``parts``, which are objects of
        the caller by their address, and if all that the structure declares is there. Everything
        else in the copy is as the caller has it: a test may lie about a pointer or a length on
        purpose.
        """
        assert self.pools is not None
        start = addressof(thing) + offset
        if start % ULONG and not size % ULONG and size:
            self.leave_out("not aligned")  # on purpose, and a copy at the end of a page would be
            return 0
        data, layout = _contents(thing, offset, size), _layout(thing.__class__)
        pointers: list[int] = []
        changed = bytearray(data) if self.shared or layout[0] else None
        if changed is not None and self.shared:
            for where, (copy, inside) in self.shared.items():
                if 0 <= (at := where - start) <= size - POINTER:
                    changed[at : at + POINTER] = (copy.at + inside).to_bytes(POINTER, byteorder)
                    pointers.append(at)
                    self.led.add(where)
        if changed is not None and parts and not offset and depth < _DEEPEST and layout[0]:
            argument = what if isinstance(what, int) else what.place
            moved: list[_Moved] = []
            for at, length, name in _pointers_in(layout, data):
                if at not in pointers and (found := _part_at(parts, _word(data, at), length)):
                    moved.append(_Moved(at, *found, length, name))
            if len(moved) > _ALONE and layout[2]:
                moved = self.place_together(argument, moved, changed, pointers)
            for at, part, inside, length, name in moved:
                inner = _PointedTo(argument, name)
                if there := self.place(inner, part, inside, length, parts, depth + 1):
                    changed[at : at + POINTER] = there.to_bytes(POINTER, byteorder)
                    pointers.append(at)
        if pointers:
            assert changed is not None
            data = bytes(changed)
        tag = _Tag(self.name, self.mechanism, _state.tests, what, size)
        region = self.pools.place(data, tag, self.side)
        if region is None:
            self.leave_out("large" if size > forbidden_pages.LARGEST else "no free region")
            return 0
        self.regions.append(region)
        self.placed.append(_Placed(what, region, 0, data, thing, offset, pointers))
        return region.address

    def place_together(
        self, place: int, values: list[_Moved], changed: bytearray, pointers: list[int]
    ) -> list[_Moved]:
        """Put copies of most values of a template into one region. Returns the rest of them.

        A page beside each of them costs time, and vectors make the same kind of object thousands
        of times. The first times all values of such a template stand alone, and then they take
        turns. A test that is repeated alone makes it for the first time, so it finds no less.
        """
        assert self.pools is not None
        shape = (self.name, *[(each.name, each.size) for each in values])
        if len(_state.shapes) >= _SHAPES:
            _state.shapes.clear()
        _state.shapes[shape] += 1
        if _state.shapes[shape] <= _START_EVERY:
            return values
        alone: list[_Moved] = []
        together: list[_Moved] = []
        for i, each in enumerate(values, self.turn):
            is_simple = each.size <= ZONE and not _layout(each.part.__class__)[0]
            (together if i % _ALONE and is_simple else alone).append(each)
        contents = [_contents(each.part, each.inside, each.size) for each in together]
        starts = [0]
        for data in contents:
            starts.append(starts[-1] + len(data) // 16 * 16 + 16)  # aligned, and a gap
        blob = bytearray(starts.pop())
        for start, data in zip(starts, contents, strict=True):
            blob[start : start + len(data)] = data
        tag = _Tag(self.name, self.mechanism, _state.tests, _PointedTo(place), len(blob))
        region = self.pools.place(bytes(blob), tag, self.side)
        if region is None:
            return values
        self.regions.append(region)
        for each, start, data in zip(together, starts, contents, strict=True):
            address = region.address + start
            changed[each.at : each.at + POINTER] = address.to_bytes(POINTER, byteorder)
            pointers.append(each.at)
            what = _PointedTo(place, each.name)
            self.placed.append(_Placed(what, region, start, data, each.part, each.inside, []))
        return alone

    def place_copy(self, copy: _Copy) -> bool:
        """Put a copy for an output there as well, with a zone on its other side.

        Not if the caller has more memory behind it: a write there has to reach the caller, and
        a page tells less about a write than a zone.
        """
        if self.pools is None or not copy.is_long or copy.size > copy.used:
            return False
        content = copy.content()
        zone = _ZONES[self.turn % 2]
        ends = self.side == "end"
        zones = (ZONE, 0) if ends else (0, ZONE)
        tag = _Tag(self.name, self.mechanism, _state.tests, copy.what, copy.size, *zones)
        data = zone + content if ends else content + zone
        copy.region = self.pools.place(data, tag, self.side)
        if copy.region is None:
            return False
        self.regions.append(copy.region)
        copy.at = copy.region.address + (ZONE if ends else 0)
        return True


class _Tag(NamedTuple):
    """What a region is for, or was for."""

    function: str
    mechanism: int | None
    #: The number of the test.
    test: int
    what: Any
    size: int
    #: The size of the zone between the buffer and the page there.
    in_front: int = 0
    behind: int = 0


class _Moved(NamedTuple):
    """A pointer in a structure that has to point to a copy."""

    at: int
    part: Any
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
    thing: Any
    offset: int
    #: Where in the data an address of the caller was changed.
    pointers: list[int]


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


#: The pointers in an object, or in each item of an array, its size, and whether it is an attribute.
_Layout = tuple[tuple[PointerField, ...], int, bool]


@cache
def _layout(kind: Any) -> _Layout:
    """What an object of this type has of the pointers that a copy has to change."""
    item = kind._type_ if issubclass(kind, ctypes.Array) else kind
    return pointer_fields(item), sizeof(item), item is CK_ATTRIBUTE


@cache
def _every_pointer(kind: Any) -> _Layout:
    """The same with those that nobody knows enough about, or that lead to an output."""
    item = kind._type_ if issubclass(kind, ctypes.Array) else kind
    return (*pointer_fields(item), *other_pointers(item)), sizeof(item), item is CK_ATTRIBUTE


def _word(data: bytes, at: int) -> int:
    return int.from_bytes(data[at : at + POINTER], byteorder)


def _size_there(pointer: PointerField, data: bytes, start: int) -> int | None:
    """How many bytes a structure says a pointer has. -1 if it does not say it.

    None if so little of the structure is declared that the length is not in it.
    """
    size = pointer.size
    for place, bits in pointer.lengths:
        number = data[start + place : start + place + ULONG]
        if len(number) < ULONG:
            return None
        size = max(size, (int.from_bytes(number, byteorder) * bits + 7) // 8)
    return size


def _pointers_in(layout: _Layout, data: bytes) -> Iterator[tuple[int, int, str | int]]:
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


def _part_at(parts: dict[int, Any], address: int, size: int) -> tuple[Any, int] | None:
    """The object that has all of this memory, if there is one, and where in it."""
    part = parts.get(address)
    if part is not None and size <= sizeof(part):
        return part, 0
    for start, part in parts.items():
        if start <= address < start + sizeof(part) >= address + size:
            return part, address - start
    return None


def _call(
    name: str, function: Any, args: tuple[Any, ...], mechanism: int | None, plan: _Plan
) -> int:
    pools = None
    if _state.watches_pages and plan.has_buffers:
        try:
            pools = forbidden_pages.take()
        except OSError as error:
            _stop_watching(error)
    this = _Call(name, args, mechanism, plan.targets, pools)
    try:
        rv = _call_with_copies(this, function, plan)
    except BaseException:
        # Mostly from the time limit of a test. It can come between any two steps, and then a
        # region that nobody knows would be a fault of the module in a later test.
        if pools is not None:
            with suppress(OSError):
                pools.start_again()
                forbidden_pages.put_back(pools)
        raise
    if rv == _PENDING:
        _state.pending[name] += 1
        if this.pools is not None:
            _given_away.append(this.pools)
    elif isinstance(this.pools, Pools):
        forbidden_pages.put_back(this.pools)
    return rv


def _call_with_copies(this: _Call, function: Any, plan: _Plan) -> int:
    found: list[_Found] = []
    try:
        attributes = _give_all(this, plan)
    except _OverlapError:
        this.leave_out("overlap")
        rv = int(function(*this.args))
        if this.regions:
            _look_at_pages(this, rv, found)
    else:
        rv = int(function(*this.given))
        _take_back(this, attributes, rv, found)
        if this.pools is not None and rv != _PENDING:
            _look_at_pages(this, rv, found)
    if this.arena is None:
        pass
    elif rv == _PENDING:
        _given_away.append(this.arena)
    else:
        _local.arena = this.arena
    if found:
        _note(this.name, this.args, this.mechanism, found, rv)
    return rv


def _give_all(this: _Call, plan: _Plan) -> _Attributes | None:
    """Find out what each argument is, and put the copies where the module will look."""
    attributes = None
    if plan.parameter is not None:
        this.add_parameter(plan.parameter)
    # The buffer comes last, before the spare memory: a long write behind it must not reach
    # the length, which the test uses.
    for one in plan.ones:
        this.add_one(one)
    for output in plan.outputs:
        this.add_output(output)
    for data in plan.inputs:
        this.add_input(data)
    for template in plan.templates:
        this.add_template(template.place)
    if plan.values is not None:
        attributes = _Attributes.of(this, plan.values)
    this.share_all()

    in_arena = [copy for copy in this.copies if not this.place_copy(copy)]
    this.arena = _lay_out(in_arena) if in_arena else None
    for place, copy, offset in this.moved:
        this.given[place] = _pointer(plan.targets[place], copy.at + offset)
    if attributes is not None:
        this.given[attributes.place] = attributes.point_to_copies()
    this.give_inputs()
    if this.shared and this.pools is None:
        this.pools = _Heap()
    for group in this.groups:
        this.give_group(group)
    if this.shared and len(this.led) < len(this.shared):
        raise _OverlapError  # not all of these structures could be copied
    return attributes


def _take_back(this: _Call, attributes: _Attributes | None, rv: int, found: list[_Found]) -> None:
    """Compare all of it, and give the caller what the module has written."""
    # Before something is given back, which may be the same memory.
    _compare(this.same, found)
    for each in this.placed:
        _judge_placed(this, each, found)
    copies: list[tuple[_Copy, bytes | memoryview]] = []
    for copy in this.copies:
        if copy.region is None:
            assert this.arena is not None
            _judge_copy(this.arena, copy, found)
            copies.append((copy, this.arena.view[copy.start : copy.start + copy.size]))
        else:
            copies.append((copy, _judge_copy_in_region(this, copy, found)))
    for copy, now in copies:
        # What another buffer has there is right, so this comes first.
        if copy.size > copy.used:
            copy.give_back(copy.used, copy.size, now)
    for copy, now in copies:
        if copy.filled:
            _give_back_output(this, copy, now, attributes, rv, found)
        elif attributes is None or copy is not attributes.template:
            copy.give_back(0, copy.used, now)
    if attributes is not None:
        attributes.give_back(found)


class _Attributes:
    """The template of C_GetAttributeValue: the module gets a copy that points to copies."""

    __slots__ = ("copied", "count", "place", "rows", "template", "values")

    def __init__(self, place: int, count: int, rows: Any, template: _Copy) -> None:
        self.place, self.count, self.rows, self.template = place, count, rows, template
        self.values: list[tuple[int, _Copy, int]] = []
        self.copied: Any = None

    @classmethod
    def of(cls, this: _Call, values: Values) -> _Attributes | None:
        argument = this.args[values.place]
        if argument is None:
            return None
        found, count = _memory(argument), _number(this.args[values.length])
        if found is None:
            this.leave_out("unknown memory")
            return None
        thing, start, offset = found
        if count is None or count * sizeof(CK_ATTRIBUTE) > sizeof(thing) - offset:
            this.leave_out("declared more than there is")
            return None
        template, _ = this.copy(values.place, found, count * sizeof(CK_ATTRIBUTE))
        template.is_long = True
        rows = (CK_ATTRIBUTE * count).from_address(start + offset)
        self = cls(values.place, count, rows, template)
        buffers = getattr(thing, "_buffers", None) or _kept(thing)
        for i in range(count):
            row = rows[i]
            address, size = row.pValue, row.ulValueLen
            if not address:
                continue
            for buffer in buffers:
                if buffer is not None and (
                    0 <= address - addressof(buffer) < max(sizeof(buffer), 1)
                ):
                    break
            else:
                this.leave_out("unknown memory")
                continue
            place = address - addressof(buffer)
            if size > sizeof(buffer) - place:
                this.leave_out("declared more than there is")
            elif size > LARGEST:
                this.leave_out("large")
            else:
                there = (buffer, addressof(buffer), place)
                copy, inside = this.copy(_Value(int(row.type)), there, size)
                if copy is template:
                    raise _OverlapError
                self.values.append((i, copy, inside))
                if row.type & CKF_ARRAY_ATTRIBUTE:
                    this.leave_out("values in an inner template")
                    data = _contents(buffer, place, size)
                    for at, room, _name in _pointers_in(_layout(CK_ATTRIBUTE), data):
                        this.direct.append((_word(data, at), _word(data, at) + max(room, 1)))
                elif not row.type & CKA_VENDOR_DEFINED and copy.reported is None:
                    copy.reported = i
        return self

    def point_to_copies(self) -> Any:
        self.copied = (CK_ATTRIBUTE * self.count).from_address(self.template.at)
        for i, copy, inside in self.values:
            self.copied[i].pValue = copy.at + inside
        return self.copied

    def give_back(self, found: list[_Found]) -> None:
        """Only ``ulValueLen`` "is modified". The rest of the caller's template stays."""
        moved = {i: copy.at + inside for i, copy, inside in self.values}
        for i in range(self.count):
            row, copied = self.rows[i], self.copied[i]
            row.ulValueLen = copied.ulValueLen
            if copied.type != row.type:
                found.append(_Found("changed", _Field(int(row.type), "type"), 0, 0, 0, 0))
                row.type = copied.type
            if copied.pValue != (given := moved.get(i, row.pValue)):
                found.append(_Found("changed", _Field(int(row.type), "pValue"), 0, 0, 0, 0))
                row.pValue = _for_caller(copied.pValue or 0, given or 0, row.pValue or 0)


# -- after the call -----------------------------------------------------------------------


class _Behind(NamedTuple):
    """The memory behind the declared length of a large output buffer."""

    place: int
    declared: int


class _PointedTo(NamedTuple):
    """Something that a template or a mechanism points to."""

    place: int
    #: The name of the pointer, or the type of the attribute.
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
    # In place, the module may also use the rest of its data.
    begin = max(copy.declared, copy.given)
    rest = copy.size - begin
    changed = rest and memory[copy.start + begin : end] != copy.before[begin:]
    if changed or not memory.startswith(zone, end):
        before = copy.before[begin:] + zone
        count, first, last = _changes(before, bytes(memory[copy.start + begin : end + ZONE]))
        shift = begin - copy.declared + 1
        further = last + 1 == len(before)
        found.append(
            _Found("behind", copy.what, copy.declared, count, first + shift, last + shift, further)
        )


def _judge_copy_in_region(this: _Call, copy: _Copy, found: list[_Found]) -> bytes:
    """Compare the only zone of this copy. Returns what is in the copy itself."""
    assert this.pools is not None and copy.region is not None
    now = this.pools.content(copy.region)
    zone, size = _ZONES[this.turn % 2], copy.declared
    if this.side == "end":
        if not now.startswith(zone):
            count, first, last = _changes(zone, now[:ZONE])
            place = ZONE - last, ZONE - first, first == 0
            found.append(_Found("in front of", copy.what, size, count, *place))
        return now[ZONE:]
    if not now.endswith(zone):
        count, first, last = _changes(zone, now[copy.size :])
        shift = copy.size - size + 1
        place = first + shift, last + shift, last == ZONE - 1
        found.append(_Found("behind", copy.what, size, count, *place))
    return now[: copy.size]


def _judge_placed(this: _Call, placed: _Placed, found: list[_Found]) -> None:
    """The module changed what it only has to read. The caller sees that as without a copy."""
    assert this.pools is not None
    before, start = placed.data, placed.start
    now = this.pools.content(placed.region)[start : start + len(before)]
    if now == before:
        return
    found.append(_Found("changed", placed.what, len(now), *_changes(before, now)))
    target = memoryview(placed.thing).cast("B")
    pointers = {at + i for at in placed.pointers for i in range(POINTER)}
    for i, byte in enumerate(now):
        if byte != before[i] and i not in pointers:
            target[placed.offset + i] = byte
    for at in placed.pointers:
        if (address := _word(now, at)) != (given := _word(before, at)):
            place = slice(placed.offset + at, placed.offset + at + POINTER)
            own = int.from_bytes(target[place], byteorder)
            target[place] = _for_caller(address, given, own).to_bytes(POINTER, byteorder)


def _for_caller(address: int, given: int, own: int) -> int:
    """A pointer that the module has changed. One that still leads into the copy is of no use."""
    return own + address - given if abs(address - given) < forbidden_pages.PAGE else address


def _look_at_pages(this: _Call, rv: int, found: list[_Found]) -> None:
    """Take what the pages next to the buffers of this call tell. The buffers are gone then."""
    assert this.pools is not None
    regions, this.regions = this.regions, []
    try:
        hits = this.pools.give_back(regions)
    except OSError as error:
        _stop_watching(error)
        this.pools = None  # what is in it now, nobody knows
        return
    for hit in hits:
        if hit.where == "after the call":
            _add_late_use(hit, this.name, rv)
            continue
        tag: Any = hit.region.tag
        zone = tag.behind if hit.where == "behind" else tag.in_front
        place = (hit.first or 0) + zone, (hit.last or 0) + zone
        found.append(_Found(hit.where, tag.what, tag.size, 0, *place, page=hit))


def _stop_watching(error: OSError) -> None:
    """The system has refused something that it did before. That is no fault of the module's call.

    It can have closed its own process (seccomp), or there is a limit for the memory.
    """
    _state.watches_pages = False
    warnings.warn(
        f"Reads next to a buffer are no longer looked for in this process: {error}", stacklevel=2
    )


def _add_late_use(hit: Hit, name: str | None, rv: int) -> None:
    """The memory of an earlier call was used, which the application may have freed since then.

    ``name`` is the function that has just returned. A look costs time, so there is none after a
    function without buffers, and it may also have been one of those before it.
    """
    from .api import ckm_name

    tag: Any = hit.region.tag
    if tag is None:
        return  # nobody has had this memory yet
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
    _add_finding(Finding(tag.function, used, how, where, text, rv))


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
#: And of longer output so much at its end.
_JUDGED_END = 8


def _fill(copy: _Copy) -> bytes:
    """What an output buffer has in it before the call, or nothing if it must stay as it is.

    The buffers in the row of an inner template are input, and of an attribute of a vendor
    nobody knows. Data may be in the same memory as the output.
    """
    size = copy.declared
    if (
        not _state.fills_outputs
        or copy.reported is None
        or copy.is_shared
        or copy.given
        or size < _JUDGED
    ):
        return b""
    _state.fillings += 1
    first = _state.fillings * 4099 % len(_RANDOM)
    enough = _RANDOM if first + size <= len(_RANDOM) else _RANDOM * (size // len(_RANDOM) + 2)
    return enough[first : first + size]


def _reported(this: _Call, copy: _Copy, attributes: _Attributes | None, rv: int) -> int:
    """So many bytes in this copy are output, if one believes the module."""
    if isinstance(copy.reported, int):
        assert attributes is not None
        number = int(attributes.copied[copy.reported].ulValueLen)
    elif rv != _OK or copy.reported is None:
        return 0
    elif copy.reported.reported is None:
        return copy.declared
    else:
        # A number is given back before any buffer.
        there = _memory(this.args[copy.reported.reported])
        number = 0 if there is None else (_number(there[0]) or 0) * copy.reported.item
    return number if number <= copy.declared else 0


def _give_back_output(
    this: _Call,
    copy: _Copy,
    now: bytes | memoryview,
    attributes: _Attributes | None,
    rv: int,
    found: list[_Found],
) -> None:
    """Give back what the module has written, and note if that is less than it says."""
    size, declared, filled = _reported(this, copy, attributes, rv), copy.declared, copy.filled
    changed = _difference(now[:declared], filled)
    written = size
    if size >= _JUDGED and not any(changed[max(size - _JUDGED_END, 0) : size]):
        written = len(changed[:size].rstrip(b"\0"))
        if rv == _OK:
            found.append(_Found("not written", copy.what, size, size - written, 0, 0))
    target = memoryview(copy.thing).cast("B")
    # A byte of the output can be equal to the pattern, so it has to go back.
    for start, end in _written(changed, 0, written, _NO_OUTPUT):
        target[copy.offset + start : copy.offset + end] = now[start:end]
    # The rest is no output: there a test looks for its own bytes, and must not find the pattern.
    if rest := changed[size:].strip(b"\0"):
        first = declared - len(changed[size:].lstrip(b"\0"))
        for start, end in _written(changed, first, first + len(rest), _NOT_WRITTEN):
            target[copy.offset + start : copy.offset + end] = now[start:end]


def _written(changed: bytes, start: int, end: int, gaps: re.Pattern[bytes]) -> Iterator[_Range]:
    """The parts between these gaps."""
    while start < end:
        gap = gaps.search(changed, start, end)
        yield start, gap.start() if gap else end
        start = gap.end() if gap else end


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


@dataclass
class _State:
    #: This is a probe process: its parent judges.
    telling: bool = False
    findings: list[Finding] = field(default_factory=list)
    #: The function, mechanism and place of the findings of this test.
    seen: set[tuple[object, ...]] = field(default_factory=set)
    #: The sessions that were opened with CKF_ASYNC_SESSION.
    asynchronous: set[int | None] = field(default_factory=set)
    left_out: Counter[tuple[str, str]] = field(default_factory=Counter)
    #: The buffers stand next to pages that nobody may touch.
    watches_pages: bool = False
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
    #: The mechanism of the last message operation of a session, by the call that started it.
    messages: dict[tuple[int | None, str], int | None] = field(default_factory=dict)
    #: How often each function answered CKR_PENDING.
    pending: Counter[str] = field(default_factory=Counter)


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
    if hit.access == "zeros":
        return f"wrote zeros {side or 'to'} {where}, or locked the memory there (mlock)"
    return f"{'wrote' if hit.access else 'read or wrote'} {side or 'to'} {where}"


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
        missing = "any of them" if count == size else f"the last {count} of them"
        return f"reported {size} bytes of output in {where} and did not write {missing}"
    changed = f"byte {first} {how} it" if count == 1 else f"{count} bytes {how} it"
    if count > 1:
        changed += f", between byte {first} and byte {last}{' or further' if further else ''},"
    return f"wrote {how} {where}{has}: {changed} changed"


def _note(
    name: str, args: tuple[Any, ...], mechanism: int | None, found: list[_Found], rv: int
) -> None:
    from .api import ckm_name
    from .operations import mechanism_of

    if mechanism is None:
        mechanism = mechanism_of(name, args)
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
        _add_finding(Finding(name, used, how, where, f"{text}; it returned {ckr_name(rv)}", rv))


def _add_finding(finding: Finding) -> None:
    """Note it, once for each function, mechanism and place in a test."""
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
    if _state.was_called and _state.watches_pages:
        _state.was_called = False
        try:
            hits = forbidden_pages.take_late_hits()
        except OSError as error:
            _stop_watching(error)
            hits = []
        for hit in hits:
            _add_late_use(hit, None, _OK)
    taken, _state.findings = _state.findings, []
    return taken


def end_of_test() -> None:
    """The next test may have the same finding again."""
    _state.seen.clear()
    _state.turn = None
    _state.fillings = 0
    _state.tests += 1


def watch_memory(wanted: bool = True) -> None:
    """From now on look for more: output that is missing, and reads next to a buffer.

    The second only if this system can tell.
    """
    _state.fills_outputs = wanted
    _state.watches_pages = wanted and forbidden_pages.available()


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
