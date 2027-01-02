"""What each argument of a PKCS#11 function is for: what the module reads, and what it writes."""

from __future__ import annotations

import ctypes
from ctypes import sizeof
from functools import cache
from typing import Any, NamedTuple

from . import metadata_std, operations, types_std

_LABEL_SIZE = 32  # "This string MUST be padded with blank characters", C_InitToken
_NUMBERS = tuple("bBhHiIlLqQ")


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
        "is_simple",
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
        #: It only gets numbers, buffers and single structures, see `_Call.look_at_usual`.
        self.is_simple = not (self.templates or self.values or self.parameter is not None)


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


#: After them, `_follow` has to remember something.
_CHANGES_A_SESSION = operations.STARTS | {"C_OpenSession", "C_SetOperationState"}
#: Only of the functions that get a pointer.
_PLANS = {name: _Plan(name) for name in metadata_std.FUNCTION_SIGNATURES if roles(name)}
