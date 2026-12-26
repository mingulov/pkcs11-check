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

A copy must never change what the module gets or what the test sees, so only plain shapes have
one: numbers, lists of numbers, structures and buffers without pointers, and the values of
attributes. If anything about a call is not known for certain, the module gets the arguments of the
test as they are, and this call is not looked at (`_NotPlainError`, `_why_not`). Two examples are an
output with pointers to itself, and two pointers of a call that lead to the same memory: what the
module writes through one of them it must find through the other.

A test may lie about a buffer on purpose, or pass an address that is not valid. So only memory
that Python has allocated itself is touched here, and only as far as it reaches. `left_out`
counts what was not looked at, and why. Reading behind a buffer is not seen.

The values stay here: a finding has only sizes and positions.
"""

from __future__ import annotations

import ctypes
import threading
from collections import Counter
from collections.abc import Callable, Iterator
from ctypes import addressof, byref, sizeof
from dataclasses import dataclass, field
from functools import cache
from sys import byteorder
from typing import Any, NamedTuple

from . import metadata_std, operations, types_std
from .probe_lines import take, tell
from .rv import ckr_name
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
    CK_ULONG,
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
_POINTERS = (ctypes._Pointer, ctypes.c_void_p, ctypes.c_char_p)
_NUMBERS = tuple("bBhHiIlLqQ")
#: The size of a pointer, and of a CK_ULONG.
POINTER, ULONG = sizeof(ctypes.c_void_p), sizeof(CK_ULONG)
#: From where to where.
_Range = tuple[int, int]


# -- what each argument is ----------------------------------------------------------------


class Output(NamedTuple):
    """A buffer or list for the result. The length is a number or, with ``by_pointer``, at one."""

    place: int
    length: int
    item: int
    by_pointer: bool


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
    ("C_FindObjects", 1): Output(1, 2, sizeof(types_std.CK_OBJECT_HANDLE), False),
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
        return Output(place, place + 1, sizeof(_target(kind)), True)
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
        given: tuple[Output | One, ...] = (*self.outputs, *self.ones)
        self.targets = {each.place: _target(signature[each.place]) for each in given}


#: Only of the functions that get a pointer.
_PLANS = {name: _Plan(name) for name in metadata_std.FUNCTION_SIGNATURES if roles(name)}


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


def _ulong(argument: Any) -> int | None:
    """The CK_ULONG that a pointer argument leads to, whatever object it is in."""
    found = None if argument is None else _memory(argument)
    data = b"" if found is None else _contents(found[0], found[2], ULONG)
    return int.from_bytes(data, byteorder) if len(data) == ULONG else None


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

    __slots__ = ("address", "before", "declared", "offset", "size", "start", "thing", "what")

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
_given_away: list[_Arena] = []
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
        parts += (zone[:gap], zone, copy.before, zone)
        end = copy.start + copy.size + ZONE
    arena.memory[:end] = b"".join(parts)
    return arena


# -- parameters that the module writes ----------------------------------------------------

_MAKES_IV = frozenset(
    {"C_EncryptInit", "C_WrapKey", "C_WrapKeyAuthenticated", "C_MessageEncryptInit"}
    | {"C_EncryptMessage", "C_EncryptMessageBegin", "C_EncryptMessageNext"}
    | {"C_SignInit"}  # AES-GMAC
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


#: Of these the standard says what each output and parameter is.
_PLAIN_MECHANISMS = frozenset(
    number
    for number in _names("CKM_") - _ONE_TIME_PASSWORDS - _IV_FROM_TOKEN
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
    plan = _PLANS.get(name)
    # Something else than a function of a library is a stand-in of a unit test.
    if plan is None or not isinstance(function, _Function) or len(args) != plan.size:
        return int(function(*args))
    is_plain = mechanism in _PLAIN_MECHANISMS or not plan.has_mechanism
    is_plain = is_plain or args[plan.parameter or 0] is None
    if name in operations.STARTS and not is_plain:
        _state.unusual.add((_number(args[0]), name))
    if why := plan.why_not or ("" if is_plain else "mechanism") or _why_not(name, args):
        _state.left_out[name, why] += 1
        rv = int(function(*args))
    else:
        rv = _call(name, function, args, mechanism, plan)
    if rv == _OK and name in _CHANGES_A_SESSION:
        _follow(name, args, is_plain)
    return rv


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
        handle, flags = _ulong(args[4]), _number(args[1])
        if flags is None or flags & CKF_ASYNC_SESSION:
            _state.asynchronous.add(handle)  # None: then it can be any session
        elif handle is not None:
            _state.asynchronous.discard(handle)
    elif name == "C_SetOperationState":
        _state.unusual |= {(_number(args[0]), start) for start in operations.STARTS}
    elif is_plain:
        _state.unusual.discard((_number(args[0]), name))


class _Call:
    """What is looked at in one call."""

    __slots__ = ("args", "attributes", "copies", "moved", "name", "places", "same", "written")

    def __init__(self, name: str, args: tuple[Any, ...]) -> None:
        self.name = name
        self.args = args
        self.copies: list[_Copy] = []
        #: The arguments that then point to a copy.
        self.moved: dict[int, _Copy] = {}
        self.attributes: _Attributes | None = None
        self.same: list[_Same] = []
        #: All memory that the call leads to, and whether the module gets a copy of it.
        self.places: list[tuple[int, int, bool]] = []
        #: From where to where the module may write without a copy.
        self.written: list[_Range] = []

    def leave_out(self, why: str) -> None:
        _state.left_out[self.name, why] += 1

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
            self.same = [each for each in self.same if not each.is_in(self.written)]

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

    def leave(self, argument: Any, size: int, found: tuple[Any, int, int] | None) -> int:
        """The module gets this argument as it is: it is not known, or the test lies about it."""
        self.leave_out("unknown memory" if found is None else "declared more than there is")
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
            address = self.leave(argument, one.size, found)
            self.written.append((address, address + one.size))
        else:
            self.moved[one.place] = self.copy(one.place, found, one.size)

    def add_output(self, output: Output) -> None:
        place, length, item, by_pointer = output
        argument, given = self.args[place], self.args[length]
        if argument is None:
            return
        count = _ulong(given) if by_pointer else _number(given)
        if count is None:
            raise _NotPlainError("unknown length")
        declared, found = count * item, _memory(argument)
        room = 0 if found is None else sizeof(found[0]) - found[2]
        if found is not None and declared <= min(room, LARGEST):
            self.moved[place] = self.copy(place, found, declared)
            return
        if found is None or declared > room:
            address = self.leave(argument, declared, found)
        else:
            self.leave_out("large")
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
            self.leave(argument, size, found)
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
    name: str, function: Any, args: tuple[Any, ...], mechanism: int | None, plan: _Plan
) -> int:
    this = _Call(name, args)
    try:
        this.look_at(plan)
    except _NotPlainError as error:
        this.leave_out(str(error))
        return int(function(*args))
    arena = _lay_out(this.copies) if this.copies else None
    given = list(args)
    if arena is not None:
        for place, copy in this.moved.items():
            given[place] = _pointer(plan.targets[place], arena.base + copy.start)
        if this.attributes is not None:
            given[this.attributes.place] = this.attributes.point_to_copies(arena)
    rv = int(function(*given))
    found: list[_Found] = []
    _compare(this.same, found)
    if arena is not None:
        _take_back(this, arena, found)
        if rv == _PENDING:
            _state.pending[name] += 1
            _given_away.append(arena)
        else:
            _local.arena = arena
    if found:
        _note(name, args, mechanism, found, rv)
    return rv


def _take_back(this: _Call, arena: _Arena, found: list[_Found]) -> None:
    """Compare the zones, and give the caller what the module has written."""
    contents = []
    for copy in this.copies:
        _judge_copy(arena, copy, found)
        contents.append((copy, arena.view[copy.start : copy.start + copy.size]))
    for copy, now in contents:
        # The caller may have another buffer of the call there. What that has comes later.
        copy.give_back(copy.declared, copy.size, now)
    for copy, now in contents:
        if this.attributes is None or copy is not this.attributes.template:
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
                this.leave_out("unknown memory")
                this.add_place(address, min(size, LARGEST))
                continue
            offset = address - addressof(buffer)
            if size <= min(sizeof(buffer) - offset, LARGEST):
                value = this.copy(_Value(kind), (buffer, addressof(buffer), offset), size)
                self.values.append((i, value))
            else:
                is_lie = size > sizeof(buffer) - offset
                this.leave_out("declared more than there is" if is_lie else "large")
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


# -- findings -----------------------------------------------------------------------------


class Finding(NamedTuple):
    """What a call did to memory that is not its output."""

    function: str
    mechanism: str | None
    #: Whether it wrote next to a buffer, or changed what it only had to read.
    outside: bool
    #: The argument or attribute.
    where: str
    text: str
    rv: int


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
    return f"data that {where} points to" if isinstance(what, _PointedTo) else where


#: Arguments that are a PIN: their length is a secret as well, and reports are published.
_PINS = {
    ("C_InitPIN", 1),
    ("C_InitToken", 1),
    ("C_Login", 2),
    ("C_LoginUser", 2),
    ("C_SetPIN", 1),
    ("C_SetPIN", 3),
}


def _describe(found: _Found, where: str, is_pin: bool) -> str:
    how, what, size, count, first, last, further = found
    if isinstance(what, _Field):
        return f"changed {where}, and may only change ulValueLen there"
    if how == "changed":
        text = f"changed {where}, which is no output of this call"
        return text if is_pin else f"{text}: {count} of {size} bytes, the first at offset {first}"
    changed = f"byte {first} {how} it" if count == 1 else f"{count} bytes {how} it"
    if count > 1:
        changed += f", between byte {first} and byte {last}{' or further' if further else ''},"
    return f"wrote {how} {where}, which has {size} bytes: {changed} changed"


def _note(
    name: str, args: tuple[Any, ...], mechanism: int | None, found: list[_Found], rv: int
) -> None:
    from .api import ckm_name

    if mechanism is None:
        mechanism = operations.mechanism_of(name, args)
    used = None if mechanism is None else ckm_name(mechanism)
    for each in found:
        where, is_pin = _where(name, each.what), (name, each.what) in _PINS
        outside = each.how != "changed"
        text = f"{name}{f' ({used})' if used else ''} {_describe(each, where, is_pin)}"
        _add_finding(Finding(name, used, outside, where, f"{text}; it returned {ckr_name(rv)}", rv))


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
    taken, _state.findings = _state.findings, []
    return taken


def end_of_test() -> None:
    """The next test may have the same finding again."""
    _state.seen.clear()


def forget_everything() -> None:
    """Test hook: behave like a new process."""
    global _state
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
    "Finding",
    "call",
    "end_of_test",
    "forget_everything",
    "left_out",
    "roles",
    "take_findings",
    "take_from_probe",
    "tell_parent",
]
