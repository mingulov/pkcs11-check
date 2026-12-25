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

A test may lie about a buffer on purpose, or pass an address that is not valid. So only memory
that Python has allocated itself is touched here, and only as far as it reaches. `left_out`
counts the buffers that were not looked at, and why. Reading behind a buffer is not seen.

The values stay here: a finding has only sizes and positions.
"""

from __future__ import annotations

import ctypes
import threading
from collections import Counter
from collections.abc import Callable, Iterator
from ctypes import addressof, byref, sizeof
from dataclasses import dataclass, field
from typing import Any, NamedTuple

from . import metadata_std, types_std
from .probe_lines import take, tell
from .rv import ckr_name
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

    __slots__ = ("inputs", "ones", "outputs", "parameter", "size", "targets", "templates", "values")

    def __init__(self, name: str) -> None:
        found = [role for role in roles(name).values() if role is not None]
        self.size = len(metadata_std.FUNCTION_SIGNATURES[name])
        self.outputs = tuple(each for each in found if isinstance(each, Output))
        self.ones = tuple(each for each in found if isinstance(each, One))
        self.inputs = tuple(each for each in found if isinstance(each, Input))
        self.templates = tuple(each for each in found if isinstance(each, Template))
        self.parameter = next((each.place for each in found if isinstance(each, Parameter)), None)
        self.values = next((each for each in found if isinstance(each, Values)), None)
        given: tuple[Output | One | Input, ...] = (*self.outputs, *self.ones, *self.inputs)
        self.targets = {
            each.place: _target(metadata_std.FUNCTION_SIGNATURES[name][each.place])
            for each in given
            if metadata_std.FUNCTION_SIGNATURES[name][each.place] != "CK_VOID_PTR"
        }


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
        "before",
        "declared",
        "given",
        "offset",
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
        #: So much of it is also data of the call. The module may use it, also behind the length.
        self.given = 0
        self.start = 0
        self.before = b""


class _Same:
    """Memory of the caller that must be the same after the call."""

    __slots__ = ("before", "offset", "size", "thing", "what")

    def __init__(self, what: Any, thing: Any, offset: int, size: int) -> None:
        self.what, self.thing, self.offset, self.size = what, thing, offset, size
        self.before = self.now()

    def is_in(self, places: list[tuple[int, int]]) -> bool:
        """Whether some of it is in one of these pieces of memory."""
        start = addressof(self.thing) + self.offset
        return any(start < end and begin < start + max(self.size, 1) for begin, end in places)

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

    __slots__ = ("anchors", "base", "memory", "size", "turn", "view")

    def __init__(self, size: int) -> None:
        self.size = size
        self.memory = bytearray(size + _SPARE)
        self.base = addressof(ctypes.c_ubyte.from_buffer(self.memory))
        self.view = memoryview(self.memory)
        self.anchors: dict[Any, Any] = {}
        self.turn = 0

    def pointer(self, target: Any, start: int) -> Any:
        anchor = self.anchors.get(target)
        if anchor is None:
            anchor = self.anchors[target] = target.from_buffer(self.memory)
        return byref(anchor, start)


_SMALLEST_ARENA = 1 << 16
#: Behind the last zone, where a write does no harm either.
_SPARE = 1 << 12
_local = threading.local()
#: Arenas that a module may still write to, because it answered CKR_PENDING.
_given_away: list[_Arena] = []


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


def _addresses_written(name: str, parts: list[Any]) -> list[int]:
    """Where the module may write, of what the structures in ``parts`` point to."""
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


def _parameter_parts(name: str, argument: Any, mechanism: int | None) -> list[Any]:
    """The mechanism, or message parameter, and all that belongs to it but outputs."""
    found = _memory(argument)
    if found is None:
        return []
    thing = found[0]
    if mechanism is not None and (
        (mechanism in _IV_FROM_TOKEN and name in _MAKES_IV) or mechanism & CKM_VENDOR_DEFINED
    ):
        return [thing]  # only its vendor knows what the parameter is for
    storage = getattr(thing, "_storage", None)
    owned = getattr(thing, "_owned", None)
    if owned is None:
        parts = [thing, *_kept(thing)]
    else:
        packed = (storage, *owned)
        parts = [thing, *(each for each in packed if isinstance(each, _Data) and _is_own(each))]
    written = _addresses_written(name, parts)
    if not written:
        return parts
    return [
        part
        for part in parts
        if not any(0 <= address - addressof(part) < max(sizeof(part), 1) for address in written)
    ]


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
    if name == "C_OpenSession":
        return _open_session(function, args, plan)
    if _state.asynchronous and _number(args[0]) in _state.asynchronous:
        # "After a successful call to C_CloseSession the caller should free any memory passed
        # into functions that returned CKR_PENDING": until then the module writes to it.
        _state.left_out[name, "asynchronous session"] += 1
        return int(function(*args))
    return _call(name, function, args, mechanism, plan)


def _open_session(function: Any, args: tuple[Any, ...], plan: _Plan) -> int:
    rv = _call("C_OpenSession", function, args, None, plan)
    made = None if args[4] is None else _memory(args[4])
    if rv == _OK and made is not None:
        if (_number(args[1]) or 0) & CKF_ASYNC_SESSION:
            _state.asynchronous.add(_number(made[0]))
        else:
            _state.asynchronous.discard(_number(made[0]))
    return rv


class _Call:
    """What is looked at in one call."""

    __slots__ = ("args", "copies", "moved", "name", "same", "written")

    def __init__(self, name: str, args: tuple[Any, ...]) -> None:
        self.name = name
        self.args = args
        self.copies: list[_Copy] = []
        #: The arguments that then point into a copy, and where in it.
        self.moved: list[tuple[int, _Copy, int]] = []
        self.same: list[_Same] = []
        #: From where to where the module may write without a copy. That may be data as well.
        self.written: list[tuple[int, int]] = []

    def leave_out(self, why: str) -> None:
        _state.left_out[self.name, why] += 1

    def copy(self, what: Any, found: tuple[Any, int, int], declared: int) -> tuple[_Copy, int]:
        """A copy of ``declared`` bytes, or a place in one that there is already."""
        thing, start, offset = found
        address = start + offset
        for copy in self.copies:
            if address < copy.address + copy.declared and copy.address < address + declared:
                if copy.address <= address and address + declared <= copy.address + copy.declared:
                    return copy, address - copy.address
                raise _OverlapError
        copy = _Copy(what, thing, start, offset, declared)
        self.copies.append(copy)
        return copy, 0

    def add_output(self, output: Output) -> None:
        place, length, item, by_pointer = output
        argument, given = self.args[place], self.args[length]
        if argument is None:
            return
        if by_pointer:
            at = None if given is None else _memory(given)
            count = None if at is None or at[2] else _number(at[0])
        else:
            count = _number(given)
        declared = 0 if count is None else count * item
        found = _memory(argument)
        if found is None or count is None:
            self.leave_out("unknown memory" if found is None else "unknown length")
        else:
            room = sizeof(found[0]) - found[2]
            if declared <= room and declared <= LARGEST:
                self.moved.append((place, *self.copy(place, found, declared)))
                return
            self.leave_out("large" if declared <= room else "declared more than there is")
            if declared < room:
                rest = min(room - declared, ZONE)
                behind = _Same(_Behind(place, declared), found[0], found[2] + declared, rest)
                self.same.append(behind)
        address = _address(argument)
        self.written.append((address, address + max(declared, LARGEST)))

    def add_one(self, one: One) -> None:
        argument = self.args[one.place]
        if argument is None:
            return
        found = _memory(argument)
        if found is None:
            self.leave_out("unknown memory")
        elif sizeof(found[0]) - found[2] < one.size:
            self.leave_out("declared more than there is")
        else:
            self.moved.append((one.place, *self.copy(one.place, found, one.size)))

    def add_input(self, data: Input) -> None:
        place, length, size = data
        argument = self.args[place]
        if argument is None:
            return
        found = _memory(argument)
        if found is None:
            self.leave_out("unknown memory")
            return
        thing, start, offset = found
        room = sizeof(thing) - offset
        if length is not None:
            size = _number(self.args[length])
        elif size is None:
            size = room
        if size is None or size > room:
            self.leave_out("declared more than there is")
            return
        address = start + offset
        for copy in self.copies:
            # "It is OK if pData and pEncryptedData point to the same location."
            if address < copy.address + max(copy.declared, 1) and (
                copy.address < address + max(size, 1)
            ):
                end = address + size - copy.address
                if address < copy.address or end > min(sizeof(copy.thing) - copy.offset, LARGEST):
                    raise _OverlapError
                copy.size = max(copy.size, end)
                copy.given = max(copy.given, end)
                self.moved.append((place, copy, address - copy.address))
                return
        if self.written:  # the same for an output without a copy
            self.same = [
                each
                for each in self.same
                if not (isinstance(each.what, _Behind) and each.is_in([(address, address + size)]))
            ]
        same = _Same(place, thing, offset, size)
        if not (self.written and same.is_in(self.written)):
            self.same.append(same)

    def add_template(self, place: int) -> None:
        if self.args[place] is None:
            return
        found = _memory(self.args[place])
        if found is None:
            self.leave_out("unknown memory")
        else:
            self.add_parts(place, list(_template_parts(found[0])))

    def add_parameter(self, place: int, mechanism: int | None) -> None:
        if self.args[place] is None:
            return
        parts = _parameter_parts(self.name, self.args[place], mechanism)
        if not parts:
            self.leave_out("unknown memory")
        self.add_parts(place, parts)

    def add_parts(self, place: int, parts: list[Any]) -> None:
        for number, part in enumerate(parts):
            same = _Same(_PointedTo(place) if number else place, part, 0, sizeof(part))
            if not (self.written and same.is_in(self.written)):
                self.same.append(same)


def _call(
    name: str, function: Any, args: tuple[Any, ...], mechanism: int | None, plan: _Plan
) -> int:
    this = _Call(name, args)
    attributes = None
    try:
        # The buffer comes last, before the spare memory: a long write behind it must not reach
        # the length, which the test uses.
        for one in plan.ones:
            this.add_one(one)
        for output in plan.outputs:
            this.add_output(output)
        for data in plan.inputs:
            this.add_input(data)
        if plan.values is not None:
            attributes = _Attributes.of(this, plan.values)
    except _OverlapError:
        this.leave_out("overlap")
        return int(function(*args))
    for template in plan.templates:
        this.add_template(template.place)
    if plan.parameter is not None:
        this.add_parameter(plan.parameter, mechanism)

    found: list[_Found] = []
    copies = this.copies
    if copies:
        arena = _lay_out(copies)
        given = list(args)
        for place, copy, offset in this.moved:
            given[place] = arena.pointer(plan.targets[place], copy.start + offset)
        if attributes is not None:
            given[attributes.place] = attributes.point_to_copies(arena)
        rv = int(function(*given))
        # Before something is given back, which may be the same memory.
        _compare(this.same, found)
        for copy in copies:
            _judge_copy(arena, copy, found)
            if attributes is None or copy is not attributes.template:
                _give_back(arena, copy)
        if attributes is not None:
            attributes.give_back(arena, found)
        if rv == _PENDING:
            _given_away.append(arena)
        else:
            _local.arena = arena
    else:
        rv = int(function(*args))
        _compare(this.same, found)
    if found:
        _note(name, args, mechanism, found, rv)
    return rv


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
                self.values.append((i, *this.copy(_Value(int(row.type)), there, size)))
                if row.type & CKF_ARRAY_ATTRIBUTE:
                    this.leave_out("values in an inner template")
        return self

    def point_to_copies(self, arena: _Arena) -> Any:
        self.copied = (CK_ATTRIBUTE * self.count).from_buffer(arena.memory, self.template.start)
        for i, copy, inside in self.values:
            self.copied[i].pValue = arena.base + copy.start + inside
        return self.copied

    def give_back(self, arena: _Arena, found: list[_Found]) -> None:
        """Only ``ulValueLen`` "is modified". The rest of the caller's template stays."""
        moved = {i: arena.base + copy.start + inside for i, copy, inside in self.values}
        for i in range(self.count):
            row, copied = self.rows[i], self.copied[i]
            row.ulValueLen = copied.ulValueLen
            if copied.type != row.type:
                found.append(_Found("changed", _Field(int(row.type), "type"), 0, 0, 0, 0))
                row.type = copied.type
            if copied.pValue != moved.get(i, row.pValue):
                found.append(_Found("changed", _Field(int(row.type), "pValue"), 0, 0, 0, 0))
                row.pValue = copied.pValue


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


def _give_back(arena: _Arena, copy: _Copy) -> None:
    size = copy.declared
    if size != copy.size:
        rest = arena.memory[copy.start + size : copy.start + copy.size]
        if rest != copy.before[size:]:
            size = copy.size  # a test looks at its own memory too
    if size:
        target = memoryview(copy.thing).cast("B")
        target[copy.offset : copy.offset + size] = arena.view[copy.start : copy.start + size]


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


def _describe(found: _Found, where: str) -> str:
    how, what, size, count, first, last, further = found
    if isinstance(what, _Field):
        return f"changed {where}, and may only change ulValueLen there"
    if how == "changed":
        return (
            f"changed {where}, which is no output of this call: {count} of {size} bytes, the first "
            f"at offset {first}"
        )
    changed = f"byte {first} {how} it" if count == 1 else f"{count} bytes {how} it"
    if count > 1:
        changed += f", between byte {first} and byte {last}{' or further' if further else ''},"
    return f"wrote {how} {where}, which has {size} bytes: {changed} changed"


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
        outside = each.how != "changed"
        text = f"{name}{f' ({used})' if used else ''} {_describe(each, where)}"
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
