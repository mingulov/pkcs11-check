"""Helpers for building exact raw PKCS#11 values with owned storage."""

from __future__ import annotations

import ctypes
import datetime
import hashlib
import re
import threading
from dataclasses import dataclass
from typing import Any

from .types_std import (
    CK_ATTRIBUTE,
    CK_BBOOL,
    CK_CHAR,
    CK_DATE,
    CK_MECHANISM,
    CK_OBJECT_HANDLE,
    CK_ULONG,
    CK_VOID_PTR,
    CKA,
    CKA_EC_PARAMS,
    CKA_ID,
    CKA_LABEL,
    CKM,
    CKM_CONCATENATE_BASE_AND_KEY,
)

# Thread-safe mechanism detail log for stacked coverage tracking
_mechanism_detail_lock = threading.Lock()
_mechanism_detail_log: list[tuple[int, dict[str, int]]] = []


def drain_mechanism_details() -> list[tuple[int, dict[str, int]]]:
    """Return and clear all recorded mechanism detail entries."""
    with _mechanism_detail_lock:
        result = list(_mechanism_detail_log)
        _mechanism_detail_log.clear()
        return result


@dataclass(frozen=True)
class LengthArg:
    """Explicit or native byte length for a packed value."""

    value: int
    explicit: bool = False

    @classmethod
    def native(cls, size: int) -> LengthArg:
        return cls(value=size, explicit=False)

    @classmethod
    def explicit_value(cls, size: int) -> LengthArg:
        return cls(value=size, explicit=True)


@dataclass(frozen=True)
class PointerArg:
    """Pointer plus owned storage that must stay alive for the call."""

    pointer: Any
    storage: Any = None
    kind: str = "null"
    origin: str = "unknown"
    native_length: int | None = None
    storage_size: int | None = None
    element_count: int | None = None
    element_type: str | None = None

    @classmethod
    def null(cls, *, origin: str = "unknown") -> PointerArg:
        return cls(pointer=None, origin=origin)

    @classmethod
    def to_storage(
        cls,
        storage: Any,
        *,
        origin: str = "unknown",
        native_length: int | None = None,
    ) -> PointerArg:
        if storage is None:
            return cls.null(origin=origin)
        if isinstance(storage, ctypes.Structure):
            pointer = ctypes.cast(ctypes.pointer(storage), CK_VOID_PTR)
            kind = "struct"
            resolved_native_length = ctypes.sizeof(storage)
            storage_size = ctypes.sizeof(storage)
            element_count = 1
            element_type = type(storage).__name__
        elif isinstance(storage, ctypes.Array):
            pointer = ctypes.cast(storage, CK_VOID_PTR)
            item_type = getattr(type(storage), "_type_", None)
            byte_types = (ctypes.c_char, ctypes.c_byte, ctypes.c_ubyte)
            kind = "bytes" if item_type in byte_types else "array"
            resolved_native_length = ctypes.sizeof(storage)
            storage_size = ctypes.sizeof(storage)
            element_count = len(storage)
            fallback = type(item_type).__name__ if item_type else None
            element_type = getattr(item_type, "__name__", fallback) or ""
        else:
            pointer = ctypes.cast(ctypes.pointer(storage), CK_VOID_PTR)
            kind = "scalar"
            resolved_native_length = ctypes.sizeof(storage)
            storage_size = ctypes.sizeof(storage)
            element_count = 1
            element_type = type(storage).__name__
        return cls(
            pointer=pointer,
            storage=storage,
            kind=kind,
            origin=origin,
            native_length=resolved_native_length if native_length is None else native_length,
            storage_size=storage_size,
            element_count=element_count,
            element_type=element_type,
        )


@dataclass(frozen=True)
class PackedAttribute:
    """A CK_ATTRIBUTE with owned backing storage."""

    attribute: CK_ATTRIBUTE
    storage: Any
    pointer_arg: PointerArg
    length_arg: LengthArg


def _numbers(part: Any, *, name_objects: bool = True) -> tuple[object, ...]:
    """The numbers in a structure or an array of them, such as a salt or MAC length.

    No data, IV or address. With ``name_objects=False`` the handle of an object only says
    whether there is one.
    """
    if isinstance(part, ctypes.Array) and issubclass(part._type_, ctypes.Structure):
        return tuple(_numbers(each, name_objects=name_objects) for each in part)
    if not isinstance(part, ctypes.Structure):
        return ()
    found: list[object] = []
    for name, kind, *_bits in part._fields_:
        value = getattr(part, name)
        if isinstance(value, ctypes.Structure):
            found.append(_numbers(value, name_objects=name_objects))
        elif isinstance(value, int) and kind is not ctypes.c_void_p:  # no address
            is_handle = kind is CK_OBJECT_HANDLE and _HANDLE_FIELD.match(name)
            found.append(bool(value) if is_handle and not name_objects else value)
    return tuple(found)


def has_data(mechanism: Any) -> bool:
    """Whether the parameter of a CK_MECHANISM has data, such as an IV, that `_numbers` leaves out.

    They are in its storage, in a buffer that it points to, or in the structure itself.
    """
    storage = getattr(mechanism, "_storage", None)
    if isinstance(storage, ctypes.Array):
        return ctypes.sizeof(storage) != ctypes.sizeof(CK_ULONG)
    return _has_array(storage) or any(
        isinstance(part, ctypes.Array) for part in getattr(mechanism, "_owned", ())
    )


#: The fields of mechanism parameters with the handle of an object: hKey, but not hash.
_HANDLE_FIELD = re.compile("h[A-Z]|certificateHandle$|publicKey$")
#: The mechanisms whose whole parameter is the handle of an object.
_ONLY_A_HANDLE = frozenset({int(CKM_CONCATENATE_BASE_AND_KEY)})


def may_name_an_object(mechanism: Any) -> bool:
    """Whether the parameter of a CK_MECHANISM has the handle of an object, or nobody can tell.

    A module that calls a handle invalid may mean that one.
    """
    if not getattr(mechanism, "ulParameterLen", 0):
        return False
    if not hasattr(mechanism, "_owned"):
        return True  # it was not packed here
    storage = getattr(mechanism, "_storage", None)
    if mechanism.mechanism in _ONLY_A_HANDLE and isinstance(storage, ctypes.Array):
        return any(bytes(storage))
    parts = (storage, *mechanism._owned)
    return any(
        kind is CK_OBJECT_HANDLE and _HANDLE_FIELD.match(name) and getattr(part, name)
        for part in parts
        if isinstance(part, ctypes.Structure)
        for name, kind, *_bits in part._fields_
    )


def _has_array(params: Any) -> bool:
    if not isinstance(params, ctypes.Structure):
        return False
    values = [getattr(params, field[0]) for field in params._fields_]
    return any(isinstance(value, ctypes.Array) or _has_array(value) for value in values)


class PackedMechanism:
    """A CK_MECHANISM with owned parameter storage.

    The params attribute holds a typed reference to the mechanism parameter struct
    (e.g. CK_AES_GCM_PARAMS) for struct-based packers. For mech_simple/mech_bytes
    it is None. Named buffers expose mutable output buffers after a raw call.
    """

    def __init__(
        self,
        ck: CK_MECHANISM,
        storage: Any = None,
        pointer_arg: PointerArg | None = None,
        length_arg: LengthArg | None = None,
        params: Any = None,
        sub_mechanisms: dict[str, int] | None = None,
    ) -> None:
        self.ck = ck
        self.storage = storage
        self.pointer_arg = pointer_arg or PointerArg.null()
        self.length_arg = length_arg or LengthArg.explicit_value(0)
        self.params = params
        self.sub_mechanisms = sub_mechanisms
        self._keepalive: list[Any] = []
        # A key derivation may return handles there, see the call layer.
        self.ck._owned = self._keepalive
        self._named_buffers: dict[str, tuple[Any, int]] = {}
        # Stash stacked sub-mechanism params on the struct itself so the RV trace
        # can read them from args[1]._obj at the _call choke point (deterministic,
        # diff-safe; only the param ids, never key material). See rv-trace-design.
        if sub_mechanisms:
            self.ck._rv_trace_sub = dict(sub_mechanisms)
        self.ck._numbers = self._all_numbers()
        # For `has_data`, which looks when a call is made: buffers may still be added.
        self.ck._storage = storage

    def describe(self) -> tuple[object, ...]:
        """All that is known about the parameter: its numbers, and a digest of its data.

        The numbers are those of the last call, see `byref`: the module may write into them.
        """
        data = hashlib.sha256()
        for part in (self.storage, *self._keepalive):
            if isinstance(part, ctypes.Array) and not issubclass(part._type_, ctypes.Structure):
                data.update(len(part).to_bytes(8, "big") + bytes(part))
        return (self.ck.ulParameterLen, self.ck._numbers, data.hexdigest())

    def choices(self) -> tuple[object, ...]:
        """What the parameter chooses, such as a hash or a KDF, in every structure of it.

        To be read before a call: the module may write into the parameter.
        """
        return (self.ck.ulParameterLen, *self._all_numbers(name_objects=False))

    def _all_numbers(self, *, name_objects: bool = True) -> tuple[object, ...]:
        """The numbers of the parameter and of the structures that it points to."""
        storage = self.storage
        if isinstance(storage, ctypes.Array) and ctypes.sizeof(storage) == ctypes.sizeof(CK_ULONG):
            is_handle = self.ck.mechanism in _ONLY_A_HANDLE
            return (any(bytes(storage)) if is_handle and not name_objects else bytes(storage),)
        parts = [self.params, *(each for each in self._keepalive if each is not self.params)]
        described = (_numbers(each, name_objects=name_objects) for each in parts)
        return tuple(each for each in described if each)

    def byref(self) -> Any:
        """The argument for a call. A test may have changed a number since the last one."""
        self.ck._numbers = self._all_numbers()
        if self.sub_mechanisms:
            with _mechanism_detail_lock:
                _mechanism_detail_log.append((int(self.ck.mechanism), dict(self.sub_mechanisms)))
        return ctypes.byref(self.ck)

    def add_buffer(self, name: str, storage: Any, length: int) -> None:
        """Keep a mutable output buffer alive and expose it by name."""
        if length < 0:
            raise ValueError("buffer length must be non-negative")
        self._keepalive.append(storage)
        self._named_buffers[name] = (storage, length)

    def buffer_bytes(self, name: str) -> bytes:
        """Return the current bytes from a named mutable output buffer."""
        storage, length = self._named_buffers[name]
        return bytes(storage[:length])

    def buffer_storage(self, name: str) -> tuple[Any, int]:
        """Return the ``(storage, length)`` pair behind a named buffer.

        Use this to share the underlying ctypes buffer with another mechanism
        (e.g. so an unwrap-side ``CK_GCM_MESSAGE_PARAMS`` can reuse the wrap
        side's pTag) or to mutate it in place.  Raises ``KeyError`` if no
        buffer of that name has been registered.
        """
        return self._named_buffers[name]


class KeyMatMechanism(PackedMechanism):
    """PackedMechanism variant that also owns a CK_*_KEY_MAT_OUT struct.

    Used by SSL3/TLS1.2/WTLS key-and-mac-derive packers, where the mechanism
    parameter struct points at a separate output struct that receives derived
    key handles (and, for some variants, IV buffers).  Lives as a subclass
    so the field doesn't bloat every regular PackedMechanism instance.
    """

    def __init__(
        self,
        ck: CK_MECHANISM,
        storage: Any = None,
        pointer_arg: PointerArg | None = None,
        length_arg: LengthArg | None = None,
        params: Any = None,
        sub_mechanisms: dict[str, int] | None = None,
    ) -> None:
        super().__init__(ck, storage, pointer_arg, length_arg, params, sub_mechanisms)
        self.key_mat_out: Any = None


class TemplateArg:
    """Own a CK_ATTRIBUTE array and the buffers backing it."""

    def __init__(self, *attributes: PackedAttribute) -> None:
        self._attributes = list(attributes)
        self._storages = [attribute.storage for attribute in attributes]
        attr_type = CK_ATTRIBUTE * len(attributes)
        self.array = attr_type(*(attribute.attribute for attribute in attributes))
        # For the call layer, which gets the array only and must not follow its pointers, see
        # `describe_template`.
        setattr(self.array, "_parts", self._attributes)
        self.count = len(attributes)
        self.actual_count = len(attributes)
        self.ptr = self.array

    @property
    def attributes(self) -> tuple[PackedAttribute, ...]:
        return tuple(self._attributes)


def template_ptr_count(tmpl: TemplateArg | None) -> tuple[Any, int]:
    """Return (ptr, count) for an optional template, (None, 0) if None."""
    if tmpl is None:
        return None, 0
    return tmpl.ptr, tmpl.count


def describe_template(array: Any, count: Any) -> tuple[object, ...] | None:
    """What a template asks for, as far as the right to do it goes; None if that is not known.

    A test may pass any address with any length. So this reads only the buffers that were made
    here, and only while the template still points to them. Of a name it tells only that there
    is one, and of the numbers of a key only the size.
    """
    from .attr_metadata import ATTR_VALUE_TYPES

    count = getattr(count, "value", count)
    if count == 0:
        return ()
    parts = getattr(array, "_parts", None)
    if parts is None or len(parts) != count or len(array) != count:
        return None
    found: list[tuple[int, object]] = []
    for sent, part in zip(array, parts, strict=True):
        nested = part.storage if isinstance(part.storage, TemplateArg) else None
        buffer = nested.array if nested is not None else part.storage
        size, what = int(sent.ulValueLen), int(sent.type)
        value: object
        if buffer is None or sent.pValue is None:
            value = () if size == 0 and sent.pValue is None else None
        elif sent.pValue != ctypes.addressof(buffer) or size > ctypes.sizeof(buffer):
            value = None
        elif nested is not None:
            value = describe_template(buffer, size // ctypes.sizeof(CK_ATTRIBUTE))
        elif what in (CKA_LABEL, CKA_ID):
            value = "named"
        elif ATTR_VALUE_TYPES.get(what) in ("bytes", "str") and what != CKA_EC_PARAMS:
            value = size
        else:
            value = ctypes.string_at(sent.pValue, size)
        if value is None:
            return None
        found.append((what, value))
    return tuple(sorted(found, key=repr))


def _exact_byte_storage(data: bytes) -> Any:
    return ctypes.create_string_buffer(data, len(data))


def _native_length(storage: Any) -> LengthArg:
    return LengthArg.native(ctypes.sizeof(storage))


def _build_attribute(
    attr_type: int,
    pointer: PointerArg,
    length: LengthArg,
) -> PackedAttribute:
    return PackedAttribute(
        attribute=CK_ATTRIBUTE(
            type=attr_type,
            pValue=pointer.pointer,
            ulValueLen=length.value,
        ),
        storage=pointer.storage,
        pointer_arg=pointer,
        length_arg=length,
    )


def _coerce_length(length: LengthArg | None, storage: Any) -> LengthArg:
    if length is not None:
        return length
    return _native_length(storage)


def attr_bool(
    attr_type: CKA | int, value: bool, *, length: LengthArg | None = None
) -> PackedAttribute:
    storage = CK_BBOOL(1 if value else 0)
    return _build_attribute(
        attr_type,
        PointerArg.to_storage(storage, origin="attr_bool"),
        _coerce_length(length, storage),
    )


def attr_ulong(
    attr_type: CKA | int, value: int, *, length: LengthArg | None = None
) -> PackedAttribute:
    storage = CK_ULONG(value)
    return _build_attribute(
        attr_type,
        PointerArg.to_storage(storage, origin="attr_ulong"),
        _coerce_length(length, storage),
    )


def attr_bytes(
    attr_type: CKA | int,
    value: bytes | bytearray | memoryview,
    *,
    length: LengthArg | None = None,
) -> PackedAttribute:
    data = bytes(value)
    storage = _exact_byte_storage(data)
    return _build_attribute(
        attr_type,
        PointerArg.to_storage(storage, origin="attr_bytes", native_length=len(data)),
        length or LengthArg.native(len(data)),
    )


def attr_string(
    attr_type: CKA | int,
    value: str,
    *,
    encoding: str = "utf-8",
    length: LengthArg | None = None,
) -> PackedAttribute:
    return attr_bytes(attr_type, value.encode(encoding), length=length)


def attr_date(
    attr_type: CKA | int,
    year: str,
    month: str,
    day: str,
    *,
    length: LengthArg | None = None,
) -> PackedAttribute:
    storage = CK_DATE(
        (CK_CHAR * 4)(*year.encode("ascii")),
        (CK_CHAR * 2)(*month.encode("ascii")),
        (CK_CHAR * 2)(*day.encode("ascii")),
    )
    return _build_attribute(
        attr_type,
        PointerArg.to_storage(storage, origin="attr_date"),
        _coerce_length(length, storage),
    )


def attr_array(
    attr_type: CKA | int,
    values: list[int] | tuple[int, ...],
    *,
    ctype: Any = CK_ULONG,
    length: LengthArg | None = None,
) -> PackedAttribute:
    storage = (ctype * len(values))(*values)
    return _build_attribute(
        attr_type,
        PointerArg.to_storage(storage, origin="attr_array"),
        _coerce_length(length, storage),
    )


def attr_template(
    attr_type: CKA | int,
    value: TemplateArg,
    *,
    length: LengthArg | None = None,
) -> PackedAttribute:
    native = LengthArg(value.count * ctypes.sizeof(CK_ATTRIBUTE))
    pointer_arg = PointerArg(
        pointer=ctypes.cast(value.array, CK_VOID_PTR),
        storage=value,
        kind="array",
        origin="attr_template",
        native_length=value.actual_count * ctypes.sizeof(CK_ATTRIBUTE),
        element_count=value.actual_count,
        element_type="CK_ATTRIBUTE",
    )
    chosen_length = length or native
    return PackedAttribute(
        attribute=CK_ATTRIBUTE(
            type=attr_type,
            pValue=pointer_arg.pointer,
            ulValueLen=chosen_length.value,
        ),
        storage=value,
        pointer_arg=pointer_arg,
        length_arg=chosen_length,
    )


def template(*attributes: PackedAttribute) -> TemplateArg:
    return TemplateArg(*attributes)


def attr_auto(attr_type: int, value: Any) -> PackedAttribute:
    """Pack an attribute using ATTR_VALUE_TYPES for spec-correct wire type.

    Supports all PKCS#11 attribute types:
    - 'bool': CK_BBOOL (accepts bool or int)
    - 'ulong': CK_ULONG (accepts int)
    - 'str': RFC2279 UTF-8 (accepts str or bytes)
    - 'bytes': raw byte array (accepts bytes, bytearray)
    - 'date': CK_DATE 8-byte YYYYMMDD (accepts datetime.date or str 'YYYYMMDD')
    - 'ulong_array': CK_ULONG[] (accepts list[int] or tuple[int, ...])
    - 'template': CK_ATTRIBUTE[] -- not supported for auto-packing, use pack.template() directly

    For deliberate mispacking (fault tests), use attr_bool/attr_ulong/attr_bytes directly.
    """
    from .attr_metadata import ATTR_VALUE_TYPES

    vtype = ATTR_VALUE_TYPES.get(attr_type)

    if vtype == "bool":
        return attr_bool(attr_type, bool(value))
    elif vtype == "ulong":
        return attr_ulong(attr_type, int(value))
    elif vtype == "str":
        if isinstance(value, bytes):
            return attr_bytes(attr_type, value)
        return attr_bytes(attr_type, str(value).encode("utf-8"))
    elif vtype == "bytes":
        if isinstance(value, str):
            return attr_bytes(attr_type, value.encode("utf-8"))
        if isinstance(value, (bytes, bytearray, memoryview)):
            return attr_bytes(attr_type, bytes(value))
        raise TypeError(
            f"attr_auto: 'bytes' type expects bytes/bytearray, got {type(value).__name__} "
            f"for attr {attr_type:#x}"
        )
    elif vtype == "date":
        # CK_DATE is 8 bytes: YYYYMMDD in ASCII
        if isinstance(value, datetime.date):
            date_bytes = value.strftime("%Y%m%d").encode("ascii")
        elif isinstance(value, str):
            # Validate format
            if len(value) != 8 or not value.isdigit():
                raise ValueError(f"attr_auto: 'date' string must be 'YYYYMMDD', got {value!r}")
            date_bytes = value.encode("ascii")
        elif isinstance(value, bytes) and len(value) == 8:
            date_bytes = value
        else:
            raise TypeError(
                f"attr_auto: 'date' type expects datetime.date, 'YYYYMMDD' str, or 8 bytes, "
                f"got {type(value).__name__} for attr {attr_type:#x}"
            )
        return attr_bytes(attr_type, date_bytes)
    elif vtype == "ulong_array":
        # Pack list of ints as CK_ULONG array
        if not isinstance(value, (list, tuple)):
            raise TypeError(
                f"attr_auto: 'ulong_array' type expects list[int] or tuple[int, ...], "
                f"got {type(value).__name__} for attr {attr_type:#x}"
            )
        arr = (CK_ULONG * len(value))(*value)
        return attr_bytes(attr_type, bytes(arr))
    elif vtype == "template":
        raise TypeError(
            f"attr_auto: 'template' attributes (attr {attr_type:#x}) cannot be auto-packed. "
            f"Use pack.template() and pack.attr_template() directly."
        )
    elif vtype is None:
        # Unknown attribute not in ATTR_VALUE_TYPES -- fall back to Python type inference
        # but only for vendor/unknown attrs
        if isinstance(value, bool):
            return attr_bool(attr_type, value)
        elif isinstance(value, int):
            return attr_ulong(attr_type, value)
        elif isinstance(value, str):
            return attr_bytes(attr_type, value.encode("utf-8"))
        elif isinstance(value, (bytes, bytearray)):
            return attr_bytes(attr_type, value)
        raise TypeError(
            f"attr_auto: unknown attr {attr_type:#x} not in ATTR_VALUE_TYPES, "
            f"and cannot infer type from {type(value).__name__}"
        )
    else:
        raise TypeError(f"attr_auto: unsupported value type {vtype!r} for attr {attr_type:#x}")


def template_from_dict(attrs: dict[int, Any]) -> TemplateArg:
    """Build a template from {CKA_*: value} dict with spec-correct type packing."""
    return template(*[attr_auto(k, v) for k, v in attrs.items()])


def mech_simple(mechanism_type: CKM | int) -> PackedMechanism:
    pointer_arg = PointerArg.null(origin="mech_simple")
    length_arg = LengthArg.explicit_value(0)
    return PackedMechanism(
        CK_MECHANISM(mechanism_type, None, 0),
        pointer_arg=pointer_arg,
        length_arg=length_arg,
    )


def mech_bytes(
    mechanism_type: CKM | int,
    value: bytes | bytearray | memoryview,
    *,
    length: LengthArg | None = None,
) -> PackedMechanism:
    data = bytes(value)
    storage = _exact_byte_storage(data)
    pointer_arg = PointerArg.to_storage(storage, origin="mech_bytes", native_length=len(data))
    length_arg = length if length is not None else LengthArg.native(len(data))
    return PackedMechanism(
        CK_MECHANISM(mechanism_type, pointer_arg.pointer, length_arg.value),
        storage=storage,
        pointer_arg=pointer_arg,
        length_arg=length_arg,
    )


def ck_ulong_bytes(value: int) -> bytes:
    """ABI-native byte encoding of a ``CK_ULONG`` value.

    Both the width and the byte order come from the ``CK_ULONG`` ctypes type, so the result
    is correct on every ABI ctypes models: 8 bytes on LP64, 4 bytes on Win64 LLP64 / ILP32.
    Prefer this (or :func:`mech_ulong`) over ``value.to_bytes(8, "little")`` for any CK_ULONG-
    typed mechanism parameter -- a literal width is wrong on the packed Windows ABI.
    """
    return bytes(CK_ULONG(value))


def mech_scalar(mechanism_type: CKM | int, ctype: type[Any], value: int) -> PackedMechanism:
    """Pack a mechanism whose ``pParameter`` is a single scalar C value.

    The parameter width and byte order are taken from ``ctype`` (e.g. ``CK_ULONG``,
    ``CK_FLAGS``), so the packed ``ulParameterLen`` is always ``sizeof(ctype)`` for the
    current ABI -- never a hardcoded literal.
    """
    return mech_bytes(mechanism_type, bytes(ctype(value)))


def mech_ulong(mechanism_type: CKM | int, value: int) -> PackedMechanism:
    """Pack a mechanism whose ``pParameter`` is a single ``CK_ULONG``.

    Covers the ``*_MAC_GENERAL`` family (the CK_ULONG is the requested MAC length),
    ``CK_EXTRACT_PARAMS`` (a bit index), the XEdDSA hash type, etc.
    """
    return mech_scalar(mechanism_type, CK_ULONG, value)


def _pack_bytes(
    data: bytes | None,
    keepalive: list[Any],
) -> tuple[Any, int]:
    """Pack optional bytes into a ctypes buffer with lifetime tracking.

    Returns (void_ptr_or_None, length). Appends buffer to keepalive.
    """
    if data is None:
        return None, 0
    n = len(data)
    if n == 0:
        buf: ctypes.Array[ctypes.c_ubyte] = (ctypes.c_ubyte * 0)()
    else:
        buf = (ctypes.c_ubyte * n).from_buffer_copy(data)
    keepalive.append(buf)
    return ctypes.cast(buf, CK_VOID_PTR), n


def _mech_struct(
    mechanism_type: CKM | int,
    params: ctypes.Structure,
    origin: str,
    keepalive: list[Any] | None = None,
    sub_mechanisms: dict[str, int] | None = None,
    cls: type[PackedMechanism] = PackedMechanism,
) -> PackedMechanism:
    """Build a PackedMechanism (or subclass) from a pre-populated ctypes struct."""
    pointer_arg = PointerArg.to_storage(params, origin=origin)
    length_arg = LengthArg.native(ctypes.sizeof(params))
    result = cls(
        CK_MECHANISM(mechanism_type, pointer_arg.pointer, length_arg.value),
        storage=params,
        pointer_arg=pointer_arg,
        length_arg=length_arg,
        params=params,
        sub_mechanisms=sub_mechanisms,
    )
    if keepalive:
        result._keepalive.extend(keepalive)
    return result


# Re-export mechanism packers for backward compatibility.
# These are defined in pack_mechanisms.py but historically imported from pack.
from .pack_mechanisms import (  # noqa: E402, F401
    mech_cbc_pad,
    mech_ccm,
    mech_ccm_message,
    mech_ccm_message_generated_nonce,
    mech_ccm_wrap,
    mech_ccm_wrap_generated_nonce,
    mech_chacha20,
    mech_chacha20_poly1305,
    mech_chacha20_poly1305_message,
    mech_ctr,
    mech_ecdh,
    mech_ecdh_aes_kw,
    mech_eddsa,
    mech_gcm,
    mech_gcm_generated_iv,
    mech_gcm_message,
    mech_gcm_message_generated_iv,
    mech_gcm_message_inherit_tag,
    mech_gcm_wrap,
    mech_gcm_wrap_generated_iv,
    mech_hkdf,
    mech_ike1_extended_derive,
    mech_ike1_prf_derive,
    mech_ike2_prf_multi_key_derive,
    mech_ike2_prf_plus_derive,
    mech_ike2_prf_resume_derive,
    mech_ike_prf_derive,
    mech_kmac,
    mech_oaep,
    mech_pbe,
    mech_pbkdf2,
    mech_pss,
    mech_rc2,
    mech_rc2_cbc,
    mech_rc2_mac_general,
    mech_rc5,
    mech_rc5_cbc,
    mech_rc5_mac_general,
    mech_rsa_aes_key_wrap,
    mech_salsa20,
    mech_salsa20_poly1305,
    mech_salsa20_poly1305_message,
    mech_ssh_kdf,
    mech_ssl3_key_mat,
    mech_ssl3_master_key_derive,
    mech_string_data,
    mech_tls12_extended_master_key_derive,
    mech_tls12_key_mat,
    mech_tls12_master_key_derive,
    mech_tls_kdf,
    mech_tls_mac,
    mech_tls_prf,
    mech_wtls_key_mat,
    mech_wtls_master_key_derive,
    mech_wtls_prf,
)

__all__ = [
    "KeyMatMechanism",
    "LengthArg",
    "PointerArg",
    "PackedAttribute",
    "PackedMechanism",
    "TemplateArg",
    "attr_array",
    "attr_auto",
    "attr_bool",
    "attr_bytes",
    "attr_date",
    "attr_string",
    "attr_template",
    "attr_ulong",
    "ck_ulong_bytes",
    "mech_bytes",
    "mech_scalar",
    "mech_simple",
    "mech_ulong",
    "template",
    "template_from_dict",
    "template_ptr_count",
    # Re-exported from pack_mechanisms for the public surface area:
    "mech_cbc_pad",
    "mech_ccm",
    "mech_ccm_message",
    "mech_ccm_message_generated_nonce",
    "mech_ccm_wrap",
    "mech_ccm_wrap_generated_nonce",
    "mech_chacha20",
    "mech_chacha20_poly1305",
    "mech_chacha20_poly1305_message",
    "mech_ctr",
    "mech_ecdh",
    "mech_ecdh_aes_kw",
    "mech_eddsa",
    "mech_gcm",
    "mech_gcm_generated_iv",
    "mech_gcm_message",
    "mech_gcm_message_generated_iv",
    "mech_gcm_message_inherit_tag",
    "mech_gcm_wrap",
    "mech_gcm_wrap_generated_iv",
    "mech_hkdf",
    "mech_ike1_extended_derive",
    "mech_ike1_prf_derive",
    "mech_ike2_prf_multi_key_derive",
    "mech_ike2_prf_plus_derive",
    "mech_ike2_prf_resume_derive",
    "mech_ike_prf_derive",
    "mech_kmac",
    "mech_oaep",
    "mech_pbe",
    "mech_pbkdf2",
    "mech_pss",
    "mech_rsa_aes_key_wrap",
    "mech_rc2",
    "mech_rc2_cbc",
    "mech_rc2_mac_general",
    "mech_rc5",
    "mech_rc5_cbc",
    "mech_rc5_mac_general",
    "mech_salsa20",
    "mech_salsa20_poly1305",
    "mech_salsa20_poly1305_message",
    "mech_ssl3_key_mat",
    "mech_ssl3_master_key_derive",
    "mech_ssh_kdf",
    "mech_string_data",
    "mech_tls12_extended_master_key_derive",
    "mech_tls12_key_mat",
    "mech_tls12_master_key_derive",
    "mech_tls_kdf",
    "mech_tls_mac",
    "mech_tls_prf",
    "mech_wtls_key_mat",
    "mech_wtls_master_key_derive",
    "mech_wtls_prf",
]
