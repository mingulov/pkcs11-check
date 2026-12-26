"""A call whose shape the call layer does not know for certain reaches the module as it is.

The call layer gives a module copies of the buffers of a test. That must never change what the
module gets or what the test sees. So each call here is made twice on the same memory, without and
with the layer, and everything has to be the same: the answer and all bytes of the caller.
"""

from __future__ import annotations

import ctypes
import random
from collections import Counter, defaultdict
from collections.abc import Callable, Iterator
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812 - existing classification convention
from pkcs11_check.raw import forbidden_pages, known_state, metadata_std, red_zones
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.api import _FUNCTION_TYPES, RawPKCS11
from pkcs11_check.raw.pack import mech_bytes
from pkcs11_check.raw.types_std import CK_ATTRIBUTE, CK_ULONG
from pkcs11_check.testcases import test_otp as otp_tests

OK = int(ck.CKR_OK)
SESSION = 7
_ULONG = ctypes.sizeof(CK_ULONG)
_POINTER = ctypes.sizeof(ctypes.c_void_p)
_VENDOR = int(ck.CKM_VENDOR_DEFINED) | 0x77


@pytest.fixture(autouse=True, params=["zones", "pages"])
def _fresh(request: pytest.FixtureRequest) -> Iterator[None]:
    resets = (C.clear, known_state.forget_everything, red_zones.forget_everything)
    for reset in resets:
        reset()
    if request.param == "pages":
        if why := forbidden_pages.why_not():
            pytest.skip(why)
        red_zones.watch_memory()
    yield
    for reset in resets:
        reset()


def _module(**functions: Callable[..., int]) -> Any:
    raw = object.__new__(RawPKCS11)
    raw.__dict__.update(
        _funcs={name: _FUNCTION_TYPES[name](each) for name, each in functions.items()},
        _lib=None,
        _call_log=defaultdict(int),
        _call_log_ok=defaultdict(int),
        _used_mechanisms=set(),
        _mechanism_counts=Counter(),
        _rv_trace=None,
        _rv_trace_total=0,
    )
    return raw


def _without_the_layer(call: Callable[[], int]) -> int:
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(red_zones, "call", lambda _name, function, args, _mech: function(*args))
        return call()


def _address(pointer: Any) -> int:
    return ctypes.cast(pointer, ctypes.c_void_p).value or 0


def _void(thing: Any) -> Any:
    return ctypes.cast(ctypes.pointer(thing), ctypes.c_void_p)


def _both(call: Callable[[], int], *memory: Any) -> list[bytes]:
    """The memory of the caller after the call, which is the same with and without the layer."""
    before = [bytes(each) for each in memory]
    results = []
    for run in (_without_the_layer, lambda call: call()):
        for each, data in zip(memory, before, strict=True):
            ctypes.memmove(ctypes.addressof(each), data, len(data))
        results.append((run(call), [bytes(each) for each in memory]))
    assert results[0] == results[1]
    assert not red_zones.take_findings()
    return results[1][1]


def _start(raw: Any, name: str, mechanism: int, session: int = SESSION) -> None:
    key = [9] if len(metadata_std.FUNCTION_SIGNATURES[name]) == 3 else []
    assert getattr(raw, name)(session, ctypes.byref(ck.CK_MECHANISM(mechanism)), *key) == OK


def _mechanism(*_args: Any) -> int:
    return OK


# -- outputs with pointers in them --------------------------------------------------------


def _one_time_password(_session: int, _data: Any, _size: int, out: Any, length: Any) -> int:
    """C_Sign of CKM_HOTP: all of the output is in the buffer of the caller (6.53.7.1)."""
    info_size, entry_size = (
        ctypes.sizeof(ck.CK_OTP_SIGNATURE_INFO),
        ctypes.sizeof(ck.CK_OTP_PARAM),
    )
    if out:
        base = _address(out)
        info = ck.CK_OTP_SIGNATURE_INFO.from_address(base)
        entry = ck.CK_OTP_PARAM.from_address(base + info_size)
        ctypes.memmove(base + info_size + entry_size, b"287082", 6)
        info.ulCount, entry.type, entry.ulValueLen = 1, int(ck.CK_OTP_VALUE), 6
        for thing, field, address in (
            (info, ck.CK_OTP_SIGNATURE_INFO.pParams, base + info_size),
            (entry, ck.CK_OTP_PARAM.pValue, base + info_size + entry_size),
        ):
            ctypes.c_void_p.from_buffer(thing, field.offset).value = address
    length[0] = info_size + entry_size + 6
    return OK


@pytest.mark.parametrize("mechanism", ["CKM_HOTP", "CKM_SECURID", "CKM_ACTI"])
def test_a_one_time_password_can_be_read(mechanism: str) -> None:
    """With the helpers of the product tests, which follow the pointers in the output."""
    raw = _module(
        C_SignInit=_mechanism,
        C_Sign=_one_time_password,
        C_GetAttributeValue=lambda *_args: int(ck.CKR_ATTRIBUTE_TYPE_INVALID),
    )
    number = int(getattr(ck, mechanism))
    session: Any = SimpleNamespace(raw=raw, sh=SESSION)
    output = otp_tests._sign_otp(session, 5, number, 1)
    assert otp_tests._one_time_password(output, number) == b"287082"
    assert not red_zones.take_findings() and not C.get_records()


def _points_to_itself(place: int) -> Callable[..., int]:
    """A function that returns the address of its own output in it."""

    def function(*args: Any) -> int:
        address = _address(args[place])
        ctypes.c_void_p.from_address(address).value = address + _POINTER
        args[place + 1][0] = _POINTER
        return OK

    return function


@pytest.mark.parametrize("mechanism", [_VENDOR, 0x4FFF], ids=["vendor", "a newer standard"])
@pytest.mark.parametrize(
    ("start", "name"),
    [
        ("C_SignInit", "C_Sign"),
        ("C_SignInit", "C_SignFinal"),
        ("C_SignRecoverInit", "C_SignRecover"),
        ("C_EncryptInit", "C_Encrypt"),
        ("C_EncryptInit", "C_EncryptUpdate"),
        ("C_EncryptInit", "C_DigestEncryptUpdate"),
        ("C_DecryptInit", "C_DecryptFinal"),
        ("C_DigestInit", "C_Digest"),
        ("C_MessageSignInit", "C_SignMessage"),
        ("C_MessageEncryptInit", "C_EncryptMessage"),
    ],
)
def test_nobody_knows_the_output_of_such_a_mechanism(mechanism: int, start: str, name: str) -> None:
    signature = metadata_std.FUNCTION_SIGNATURES[name]
    place = len(signature) - 2
    raw = _module(**{start: _mechanism, name: _points_to_itself(place)})
    call = getattr(raw, name)
    out, length = (ctypes.c_ubyte * 64)(), CK_ULONG(64)
    args: list[Any] = [None if kind.endswith("_PTR") else 0 for kind in signature]
    args[0], args[place], args[place + 1] = SESSION, out, ctypes.byref(length)
    _start(raw, start, mechanism)
    _both(lambda: call(*args), out, length)
    assert ctypes.c_void_p.from_buffer(out).value == ctypes.addressof(out) + _POINTER
    # The next operation of the same session is an ordinary one again.
    _start(raw, start, int(ck.CKM_AES_GCM))
    call(*args)
    assert ctypes.c_void_p.from_buffer(out).value != ctypes.addressof(out) + _POINTER
    # But not one that was refused: then the operation before it may still go on.
    _start(raw, start, mechanism)
    refused = _module(**{start: lambda *_args: int(ck.CKR_OPERATION_ACTIVE)})
    with pytest.raises(AssertionError):
        _start(refused, start, int(ck.CKM_SHA256))
    _both(lambda: call(*args), out, length)


def test_nobody_knows_the_output_of_an_operation_that_was_loaded() -> None:
    raw = _module(
        C_SetOperationState=lambda *_args: OK,
        C_DigestInit=_mechanism,
        C_Digest=_points_to_itself(3),
    )
    out, length = (ctypes.c_ubyte * 64)(), CK_ULONG(64)
    assert raw.C_SetOperationState(SESSION, (ctypes.c_ubyte * 4)(), 4, 0, 0) == OK
    _both(lambda: raw.C_Digest(SESSION, None, 0, out, ctypes.byref(length)), out, length)
    assert ctypes.c_void_p.from_buffer(out).value == ctypes.addressof(out) + _POINTER


@pytest.mark.parametrize("name", ["C_WrapKey", "C_WrapKeyAuthenticated", "C_EncapsulateKey"])
def test_nobody_knows_what_a_mechanism_of_a_vendor_returns(name: str) -> None:
    signature = metadata_std.FUNCTION_SIGNATURES[name]
    place = next(i for i, kind in enumerate(signature) if signature[i + 1] == "CK_ULONG_PTR")
    call = getattr(_module(**{name: _points_to_itself(place)}), name)
    out, length = (ctypes.c_ubyte * 64)(), CK_ULONG(64)
    args: list[Any] = [None if kind.endswith("_PTR") else 0 for kind in signature]
    args[0], args[1] = SESSION, ctypes.byref(ck.CK_MECHANISM(_VENDOR))
    args[place], args[place + 1] = out, ctypes.byref(length)
    _both(lambda: call(*args), out, length)
    assert ctypes.c_void_p.from_buffer(out).value == ctypes.addressof(out) + _POINTER


def test_a_list_of_interfaces_is_the_memory_of_the_caller() -> None:
    """The structures in it have pointers."""
    seen = []

    def get(out: Any, count: Any) -> int:
        seen.append(_address(out))
        ctypes.c_void_p.from_address(_address(out)).value = _address(out) + _POINTER
        count[0] = 1
        return OK

    raw, out, count = _module(C_GetInterfaceList=get), (ck.CK_INTERFACE * 2)(), CK_ULONG(2)
    _both(lambda: raw.C_GetInterfaceList(out, ctypes.byref(count)), out, count)
    assert set(seen) == {ctypes.addressof(out)}


def test_every_output_that_has_a_copy_is_without_pointers() -> None:
    """Of every function: what the type of an argument says, and not what somebody remembered."""

    def has_pointer(kind: Any) -> bool:
        if hasattr(kind, "_fields_"):
            return any(has_pointer(field[1]) for field in kind._fields_)
        if hasattr(kind, "_length_"):
            return has_pointer(kind._type_)
        return kind._type_ not in tuple("bBhHiIlLqQ")

    left = set()
    for name in metadata_std.FUNCTION_SIGNATURES:
        for place, role in red_zones.roles(name).items():
            kind = getattr(ck, metadata_std.FUNCTION_SIGNATURES[name][place])
            if isinstance(role, red_zones.Output | red_zones.One):
                assert not has_pointer(kind._type_), (name, place)
            elif isinstance(role, red_zones.Unknown):
                left.add(name)
    assert left == {
        "C_AsyncComplete",
        "C_AsyncJoin",
        "C_GetFunctionList",
        "C_GetInterface",
        "C_GetInterfaceList",
    }


@pytest.mark.parametrize(
    "attribute",
    [int(ck.CKA_WRAP_TEMPLATE), int(ck.CKA_VENDOR_DEFINED) | 5, 0x7FF1],
    ids=["a template", "vendor", "a newer standard"],
)
def test_a_value_that_can_have_pointers_is_the_memory_of_the_caller(attribute: int) -> None:
    def get(_session: int, _object: int, rows: Any, _count: int) -> int:
        address = rows[1].pValue
        ctypes.c_void_p.from_address(address).value = address + _POINTER
        rows[1].ulValueLen = _POINTER
        return OK

    first, second = (ctypes.c_ubyte * 8)(), (ctypes.c_ubyte * 48)()
    rows = (CK_ATTRIBUTE * 2)(
        CK_ATTRIBUTE(ck.CKA_ID, ctypes.cast(first, ctypes.c_void_p), 8),
        CK_ATTRIBUTE(attribute, ctypes.cast(second, ctypes.c_void_p), 48),
    )
    raw = _module(C_GetAttributeValue=get)
    _both(lambda: raw.C_GetAttributeValue(SESSION, 1, rows, 2), first, second, rows)
    assert ctypes.c_void_p.from_buffer(second).value == ctypes.addressof(second) + _POINTER


# -- lengths and handles in other objects than a CK_ULONG ---------------------------------


class _InFront(ctypes.Structure):
    _fields_ = (("length", CK_ULONG), ("data", ctypes.c_ubyte * 32))


class _AtTheEnd(ctypes.Structure):
    _fields_ = (("data", ctypes.c_ubyte * 32), ("length", CK_ULONG))


def _to(thing: Any, offset: int = 0) -> Any:
    """A pointer to a CK_ULONG in an object, that keeps the object alive."""
    pointer = ctypes.cast(
        thing if isinstance(thing, ctypes.Array) else ctypes.pointer(thing), ck.CK_ULONG_PTR
    )
    ctypes.c_void_p.from_buffer(pointer).value = ctypes.addressof(thing) + offset
    return pointer


def _length_in(where: str) -> tuple[Any, Any, tuple[Any, ...]]:
    """An output of 32 bytes, a pointer to its length, and all memory."""
    out: Any = (ctypes.c_ubyte * 32)()
    if where == "array":
        length = (CK_ULONG * 1)(32)
        return out, length, (out, length)
    if where == "pointer to an array":
        length = (CK_ULONG * 1)(32)
        return out, _to(length), (out, length)
    if where == "second number":
        length = (CK_ULONG * 2)(5, 32)
        return out, _to(length, _ULONG), (out, length)
    if where == "bytes":
        length = (ctypes.c_ubyte * (_ULONG + 1))()
        ctypes.memmove(ctypes.addressof(length) + 1, bytes(CK_ULONG(32)), _ULONG)
        return out, _to(length, 1), (out, length)
    both = _InFront(32) if where == "in front" else _AtTheEnd((ctypes.c_ubyte * 32)(), 32)
    return both.data, _to(both, type(both).length.offset), (both,)


@pytest.mark.parametrize(
    "where",
    ["array", "pointer to an array", "second number", "bytes", "in front", "at the end"],
)
def test_every_byte_of_an_output_reaches_the_caller(where: str) -> None:
    """Wherever its length is. A byte can be equal to what the buffer had in it before."""
    out, length, memory = _length_in(where)
    for last in range(256):
        content = bytes((last + 7 * i) % 256 for i in range(31, -1, -1))

        def digest(
            _session: int, _data: Any, _size: int, to: Any, size: Any, content: bytes = content
        ) -> int:
            ctypes.memmove(_address(to), content, 32)
            ctypes.memmove(_address(size), bytes(CK_ULONG(32)), _ULONG)
            return OK

        raw = _module(C_Digest=digest)
        _both(lambda raw=raw: raw.C_Digest(SESSION, None, 0, out, length), *memory)
        assert bytes(out) == content


def test_handles_and_their_number_in_one_structure() -> None:
    class Found(ctypes.Structure):
        _fields_ = (("count", CK_ULONG), ("handles", CK_ULONG * 4))

    for first in range(1, 256):

        def find(_session: int, out: Any, _most: int, count: Any, first: int = first) -> int:
            for i in range(3):
                out[i] = first << 8 * i
            count[0] = 3
            return OK

        found, raw = Found(), _module(C_FindObjects=find)
        count = _to(found, Found.count.offset)
        _both(
            lambda raw=raw, to=found.handles, at=count: raw.C_FindObjects(SESSION, to, 4, at), found
        )
        assert list(found.handles) == [first, first << 8, first << 16, 0]


@pytest.mark.parametrize("where", ["array", "second number", "structure", "address"])
def test_the_handle_of_an_asynchronous_session_can_be_anywhere(where: str) -> None:
    """The module writes the output of such a session later, so it must know the real address."""
    seen = []

    def digest(_session: int, _data: Any, _size: int, out: Any, _length: Any) -> int:
        seen.append(_address(out))
        return int(ck.CKR_PENDING)

    def open_session(_slot: int, _flags: int, _application: Any, _notify: Any, out: Any) -> int:
        out[0] = SESSION
        return OK

    memory = (CK_ULONG * 2)()
    handle: Any = memory
    if where == "second number":
        handle = _to(memory, _ULONG)
    elif where == "structure":
        handle = _to(_AtTheEnd(), _AtTheEnd.length.offset)
    elif where == "address":
        handle = ctypes.cast(ctypes.addressof(memory), ctypes.POINTER(CK_ULONG))
    raw = _module(C_OpenSession=open_session, C_Digest=digest)
    flags = int(ck.CKF_ASYNC_SESSION | ck.CKF_SERIAL_SESSION)
    assert raw.C_OpenSession(1, flags, None, ck.CK_NOTIFY(0), handle) == OK
    out, length = (ctypes.c_ubyte * 32)(), CK_ULONG(32)
    assert raw.C_Digest(SESSION, None, 0, out, ctypes.byref(length)) == ck.CKR_PENDING
    assert seen == [ctypes.addressof(out)]


# -- parameters ---------------------------------------------------------------------------


@pytest.mark.parametrize("is_structure", [True, False], ids=["a structure", "bytes"])
@pytest.mark.parametrize("name", ["C_SignMessage", "C_SignMessageBegin", "C_EncryptMessage"])
def test_the_parameter_of_a_message_may_be_an_output(name: str, is_structure: bool) -> None:
    """ "pParameter may be either an input or an output parameter", and only its vendor knows."""

    def function(_session: int, parameter: Any, size: int, *_rest: Any) -> int:
        ctypes.memset(parameter, 0x77, size)
        return OK

    parameter: Any = ck.CK_GCM_MESSAGE_PARAMS() if is_structure else (ctypes.c_ubyte * 16)()
    signature = metadata_std.FUNCTION_SIGNATURES[name][3:]
    rest = [None if kind.endswith("_PTR") else 0 for kind in signature]
    start = f"C_Message{'Encrypt' if 'Encrypt' in name else 'Sign'}Init"
    raw = _module(**{name: function, start: _mechanism})
    _start(raw, start, _VENDOR)
    args = [SESSION, ctypes.byref(parameter), ctypes.sizeof(parameter), *rest]
    (after,) = _both(lambda: getattr(raw, name)(*args), parameter)
    assert after == b"\x77" * ctypes.sizeof(parameter)


@pytest.mark.parametrize("where", ["bytes", "an address"])
def test_a_parameter_can_lead_to_the_output_of_the_call(where: str) -> None:
    """Its pointers are in plain bytes here, or in memory of which only the address is known."""

    def derive(_session: int, mechanism: Any, _base: int, _rows: Any, _count: int, key: Any) -> int:
        to = ctypes.c_void_p.from_address(mechanism[0].pParameter).value
        key[0] = 5
        assert to is not None
        CK_ULONG.from_address(to).value += 1  # the same number, so it is 6 then
        return OK

    key = CK_ULONG()
    content = bytes(ctypes.c_void_p(ctypes.addressof(key)))
    packed = mech_bytes(ck.CKM_CONCATENATE_BASE_AND_KEY, content)
    mechanism: Any = packed.byref()
    if where == "an address":
        parameter = (ctypes.c_ubyte * _POINTER)(*content)
        alone = ck.CK_MECHANISM(ck.CKM_CONCATENATE_BASE_AND_KEY)
        ctypes.c_void_p.from_buffer(
            alone, ck.CK_MECHANISM.pParameter.offset
        ).value = ctypes.addressof(parameter)
        alone.ulParameterLen = _POINTER
        mechanism = ctypes.byref(alone)
    raw = _module(C_DeriveKey=derive)
    _both(lambda: raw.C_DeriveKey(SESSION, mechanism, 1, None, 0, ctypes.byref(key)), key)
    assert key.value == 6


def test_a_pointer_to_a_whole_that_has_the_output_in_it() -> None:
    """The output is a part of the structure that the parameter leads to."""

    def derive(_session: int, mechanism: Any, _base: int, _rows: Any, _count: int, key: Any) -> int:
        whole = mechanism[0].pParameter
        CK_ULONG.from_address(_address(key)).value = 5
        assert whole is not None
        CK_ULONG.from_address(whole + _AtTheEnd.length.offset).value += 1
        return OK

    both = _AtTheEnd()
    mechanism = ck.CK_MECHANISM(ck.CKM_CONCATENATE_BASE_AND_DATA)
    mechanism.pParameter = ctypes.cast(ctypes.pointer(both), ctypes.c_void_p)
    mechanism.ulParameterLen = ctypes.sizeof(both)
    raw = _module(C_DeriveKey=derive)
    key = _to(both, _AtTheEnd.length.offset)
    _both(lambda: raw.C_DeriveKey(SESSION, ctypes.byref(mechanism), 1, None, 0, key), both)
    assert both.length == 6
    view = CK_ULONG.from_buffer(both, _AtTheEnd.length.offset)
    _both(
        lambda: raw.C_DeriveKey(SESSION, ctypes.byref(mechanism), 1, None, 0, ctypes.byref(view)),
        both,
    )
    assert both.length == 6


def test_an_address_is_found_wherever_it_is() -> None:
    start = 0x7F12345678F0 % (1 << 8 * _POINTER)
    for size in (1, 8, 32, 5000, 1 << 20):
        for address in (start, start + size // 2, start + size - 1):
            word = bytes(ctypes.c_void_p(address))
            for before in range(9):
                data = bytes(before) + word + b"\x12" * 3
                assert red_zones._leads_into(data, start, start + size)
        for address in (start - 1, start + size):
            assert not red_zones._leads_into(bytes(ctypes.c_void_p(address)), start, start + size)
        assert not red_zones._leads_into(b"", start, start + size)
        assert not red_zones._leads_into(word[1:], start, start + size)


def test_a_later_session_does_not_make_an_unknown_handle_known() -> None:
    """The handle of the asynchronous session went somewhere that the layer cannot read."""
    seen = []

    def opened(_slot: int, _flags: int, _application: Any, _notify: Any, handle: Any) -> int:
        handle[0] = SESSION
        return OK

    def digest(_session: int, _data: Any, _size: int, out: Any, _length: Any) -> int:
        seen.append(_address(out))
        return int(ck.CKR_PENDING)

    raw = _module(C_OpenSession=opened, C_Digest=digest)
    unknown, length = ctypes.create_string_buffer(_ULONG), CK_ULONG(32)
    handle = ck.CK_ULONG_PTR.from_buffer(ctypes.c_void_p(ctypes.addressof(unknown)))
    flags = int(ck.CKF_SERIAL_SESSION)
    out = (ctypes.c_ubyte * 32)()
    assert raw.C_OpenSession(0, flags | ck.CKF_ASYNC_SESSION, None, ck.CK_NOTIFY(0), handle) == OK
    assert raw.C_OpenSession(0, flags, None, ck.CK_NOTIFY(0), handle) == OK
    raw.C_Digest(SESSION, None, 0, out, ctypes.byref(length))
    assert seen == [ctypes.addressof(out)]


def test_a_handle_that_goes_to_unknown_memory_can_change_an_input() -> None:
    """The module does nothing wrong: the test gave it one piece of memory for both."""
    data = (ctypes.c_ubyte * 32)()

    def unwrap(*args: Any) -> int:
        CK_ULONG.from_address(_address(args[-1])).value = 5
        return OK

    raw = _module(C_UnwrapKey=unwrap)
    key = CK_ULONG.from_address(ctypes.addressof(data) + 8)
    mechanism = ck.CK_MECHANISM(ck.CKM_AES_KEY_WRAP)
    args = [SESSION, ctypes.byref(mechanism), 1, data, 32, None, 0, ctypes.byref(key)]
    _both(lambda: raw.C_UnwrapKey(*args), data)
    assert key.value == 5


@pytest.mark.parametrize("is_known", [True, False])
def test_a_template_inside_can_lead_to_the_handle_of_the_object(is_known: bool) -> None:
    handle = CK_ULONG(1)
    inner = (CK_ATTRIBUTE * 1)()
    inner[0].type, inner[0].ulValueLen = ck.CKA_CLASS, _ULONG
    inner[0].pValue = ctypes.addressof(handle)
    rows = (CK_ATTRIBUTE * 1)()
    rows[0].type, rows[0].ulValueLen = ck.CKA_WRAP_TEMPLATE, ctypes.sizeof(inner)
    rows[0].pValue = ctypes.cast(inner, ctypes.c_void_p) if is_known else ctypes.addressof(inner)

    def create(_session: int, given: Any, _count: int, out: Any) -> int:
        there = CK_ATTRIBUTE.from_address(given[0].pValue)
        out[0] = 0
        out[0] = 40 + CK_ULONG.from_address(there.pValue).value
        return OK

    raw = _module(C_CreateObject=create)
    _both(lambda: raw.C_CreateObject(SESSION, rows, 1, ctypes.byref(handle)), handle)
    assert handle.value == 40


def test_the_value_of_an_attribute_goes_to_memory_that_nobody_may_touch() -> None:
    """Only the module may do that: here the memory does not even exist."""
    seen = []

    def read(_session: int, _object: int, rows: Any, _count: int) -> int:
        seen.append(rows[0].pValue)
        return int(ck.CKR_ARGUMENTS_BAD)

    raw = _module(C_GetAttributeValue=read)
    rows = (CK_ATTRIBUTE * 1)()
    nothing = (ctypes.c_ubyte * 16).from_address(4096)
    rows[0].type, rows[0].pValue, rows[0].ulValueLen = ck.CKA_ID, 4096, 16
    rows._buffers = [nothing]
    assert raw.C_GetAttributeValue(SESSION, 1, rows, 1) == ck.CKR_ARGUMENTS_BAD
    assert seen == [4096]


@pytest.mark.parametrize("count", [1, 60, 61, 64, 200])
def test_many_parts_and_one_variable_for_two_keys(count: int) -> None:
    """There may be more parts than the layer has places for."""

    def lead(structure: Any, name: str, target: Any) -> None:
        kind = dict(each[:2] for each in structure._fields_)[name]
        setattr(structure, name, ctypes.cast(ctypes.pointer(target), kind))

    rows = (ck.CK_PRF_DATA_PARAM * count)()
    for i, row in enumerate(rows):
        row.type, row.ulValueLen = ck.CK_SP800_108_BYTE_ARRAY, 3
        lead(row, "pValue", (ctypes.c_ubyte * 3)(i % 256, 1, 2))
    key, other = CK_ULONG(1), CK_ULONG(1)
    more = (ck.CK_DERIVED_KEY * 1)()
    parameter = ck.CK_SP800_108_KDF_PARAMS()
    lead(parameter, "pDataParams", rows)
    lead(parameter, "pAdditionalDerivedKeys", more)
    parameter.ulNumberOfDataParams, parameter.ulAdditionalDerivedKeys = count, 1
    mechanism = ck.CK_MECHANISM(ck.CKM_SP800_108_COUNTER_KDF)
    lead(mechanism, "pParameter", parameter)
    mechanism.ulParameterLen = ctypes.sizeof(parameter)
    seen: list[bytes] = []

    def derive(_session: int, given: Any, *rest: Any) -> int:
        there = ck.CK_SP800_108_KDF_PARAMS.from_address(given[0].pParameter)
        parts = (ck.CK_PRF_DATA_PARAM * count).from_address(_address(there.pDataParams))
        seen.append(b"".join(ctypes.string_at(row.pValue, row.ulValueLen) for row in parts))
        rest[-1][0] = 5
        first = ck.CK_DERIVED_KEY.from_address(_address(there.pAdditionalDerivedKeys))
        CK_ULONG.from_address(_address(first.phKey)).value += 1
        return OK

    raw = _module(C_DeriveKey=derive)
    for second in (key, other):
        lead(more[0], "phKey", second)
        args = [SESSION, ctypes.byref(mechanism), 1, None, 0, ctypes.byref(key)]
        _both(lambda args=args: raw.C_DeriveKey(*args), key, other)
        assert key.value == (6 if second is key else 5)
    assert len(set(seen)) == 1 and len(seen) == 4


def test_a_value_in_the_middle_of_a_large_buffer() -> None:
    """Of data of this size only the ends are remembered."""
    large = (ctypes.c_ubyte * (2 * red_zones.LARGEST))()
    ctypes.memset(ctypes.addressof(large) + red_zones.LARGEST, 0x77, 50)
    rows = (CK_ATTRIBUTE * 1)()
    rows[0].type, rows[0].ulValueLen = ck.CKA_LABEL, 100
    known = ctypes.cast(large, ctypes.c_void_p)
    ctypes.c_void_p.from_buffer(known).value = ctypes.addressof(large) + red_zones.LARGEST
    rows[0].pValue = known
    seen = []

    def create(_session: int, given: Any, _count: int, _out: Any) -> int:
        seen.append(ctypes.string_at(given[0].pValue, given[0].ulValueLen))
        return OK

    raw = _module(C_CreateObject=create)
    _both(lambda: raw.C_CreateObject(SESSION, rows, 1, ctypes.byref(CK_ULONG())))
    assert seen == [b"\x77" * 50 + bytes(50)] * 2


@pytest.mark.parametrize("name", ["C_Decrypt", "C_DecryptFinal", "C_DecryptMessage"])
def test_what_a_refused_decryption_gives_away_is_all_there(name: str) -> None:
    """A test compares it with the plaintext, so not one byte may be missing in any call."""
    pick = random.Random(name)
    out, length, leaked = (ctypes.c_ubyte * 48)(), CK_ULONG(), b""
    place = len(metadata_std.FUNCTION_SIGNATURES[name]) - 2

    def decrypt(*args: Any) -> int:
        ctypes.memmove(args[place], leaked, len(leaked))
        return int(ck.CKR_ENCRYPTED_DATA_INVALID)

    raw = _module(**{name: decrypt})
    args = [None if kind.endswith("_PTR") else 0 for kind in metadata_std.FUNCTION_SIGNATURES[name]]
    args[0], args[place:] = SESSION, [out, ctypes.byref(length)]
    for _ in range(3000):
        leaked, length.value = pick.randbytes(32), 48
        ctypes.memset(out, 0, 48)
        getattr(raw, name)(*args)
        assert bytes(out) == leaked + bytes(16)


# -- a mechanism that the module may change -----------------------------------------------

_BUFFER = ctypes.c_ubyte * 128


def _unwrapping(name: str, mechanism: Any, wrapped: Any, key: Any) -> list[Any]:
    """The arguments of a call that gets a key out of ``wrapped``."""
    data = [wrapped, ctypes.sizeof(wrapped)]
    return (
        [SESSION, ctypes.byref(mechanism), 5]
        + {
            "C_UnwrapKey": [*data, None, 0],
            "C_UnwrapKeyAuthenticated": [*data, None, 0, None, 0],
            "C_DecapsulateKey": [None, 0, *data],
        }[name]
        + [ctypes.byref(key)]
    )


_UNWRAPPING = ["C_UnwrapKey", "C_UnwrapKeyAuthenticated", "C_DecapsulateKey"]


@pytest.mark.parametrize("name", _UNWRAPPING)
def test_unwrapping_may_change_its_parameter(name: str) -> None:
    """ "Some mechanisms may modify, or attempt to modify, the contents of the pMechanism
    structure at the same time that the key is unwrapped" (or "decapsulated").
    """
    iv, wrapped, key = _BUFFER(), _BUFFER(*b"wrapped"), CK_ULONG()
    mechanism = ck.CK_MECHANISM(ck.CKM_AES_CBC_PAD, _void(iv), 16)

    def unwrap(_session: int, given: Any, _key: int, *rest: Any) -> int:
        ctypes.memmove(given[0].pParameter, b"\x07" * 16, 16)
        rest[-1][0] = 9
        return OK

    raw = _module(**{name: unwrap})
    args = _unwrapping(name, mechanism, wrapped, key)
    for _ in range(9):
        now = _both(lambda: getattr(raw, name)(*args), iv, mechanism, wrapped, key)
        assert now[0] == b"\x07" * 16 + bytes(112) and key.value == 9


@pytest.mark.parametrize("room", [128, 0], ids=["a buffer", "a question for the length"])
def test_the_extra_data_of_a_key_comes_back_in_the_parameter(room: int) -> None:
    """ "When this mechanism is used to unwrap a key, the concatenation of the hash of plaintext
    data (if present) and the extra data (if present) is returned following the convention
    described" for outputs, and "the bBC and pX fields of the parameter supplied to the mechanism
    MAY be modified".
    """
    kind = ck.CK_KEY_WRAP_SET_OAEP_PARAMS
    extra, wrapped, key = _BUFFER(), _BUFFER(*b"wrapped"), CK_ULONG()
    params = kind(bBC=0, pX=_void(extra) if room else None, ulXLen=room)
    mechanism = ck.CK_MECHANISM(ck.CKM_KEY_WRAP_SET_OAEP, _void(params), ctypes.sizeof(params))

    def unwrap(_session: int, given: Any, _key: int, *rest: Any) -> int:
        there = kind.from_address(given[0].pParameter)
        there.bBC, there.ulXLen = 3, 20
        if there.pX:
            ctypes.memmove(there.pX, b"\x11" * 20, 20)
            rest[-1][0] = 9
        return OK

    raw = _module(C_UnwrapKey=unwrap)
    args = _unwrapping("C_UnwrapKey", mechanism, wrapped, key)
    for _ in range(9):
        now = _both(lambda: raw.C_UnwrapKey(*args), extra, params, mechanism, wrapped, key)
        assert now[0] == (b"\x11" * 20 if room else bytes(20)) + bytes(108)
        assert (params.bBC, params.ulXLen, bool(params.pX)) == (3, 20, bool(room))


def test_unwrapping_may_change_what_a_parameter_points_to() -> None:
    label, other, wrapped, key = _BUFFER(*b"label"), _BUFFER(), _BUFFER(*b"wrapped"), CK_ULONG()
    params = ck.CK_RSA_PKCS_OAEP_PARAMS(
        ck.CKM_SHA256, ck.CKG_MGF1_SHA256, ck.CKZ_DATA_SPECIFIED, _void(label), 5
    )
    mechanism = ck.CK_MECHANISM(ck.CKM_RSA_PKCS_OAEP, _void(params), ctypes.sizeof(params))
    where = 0

    def unwrap(_session: int, given: Any, _key: int, *_rest: Any) -> int:
        there = ck.CK_RSA_PKCS_OAEP_PARAMS.from_address(given[0].pParameter)
        there.pSourceData = where or there.pSourceData + 2
        there.ulSourceDataLen = 3
        given[0].ulParameterLen = 0
        return OK

    raw = _module(C_UnwrapKey=unwrap)
    args = _unwrapping("C_UnwrapKey", mechanism, wrapped, key)
    for where in (0, ctypes.addressof(other)):
        _both(lambda: raw.C_UnwrapKey(*args), label, params, mechanism, wrapped, key)
        assert params.pSourceData == (where or ctypes.addressof(label) + 2)
        params.pSourceData, mechanism.ulParameterLen = _void(label), ctypes.sizeof(params)


@pytest.mark.parametrize("which", ["wrapped key", "template"])
def test_what_a_module_puts_into_the_parameter_can_be_other_data(which: str) -> None:
    """Two pointers to the same memory, and the module changes it through one of them."""
    shared, key, seen = _BUFFER(*b"wrapped"), CK_ULONG(), []
    mechanism = ck.CK_MECHANISM(ck.CKM_AES_CBC_PAD, _void(shared), 16)
    rows = (CK_ATTRIBUTE * 1)()
    rows[0].type, rows[0].pValue, rows[0].ulValueLen = ck.CKA_ID, _void(shared), 16

    def unwrap(_session: int, given: Any, _key: int, wrapped: Any, *rest: Any) -> int:
        ctypes.memmove(given[0].pParameter, b"\x07" * 16, 16)
        other = rest[1][0].pValue if which == "template" else wrapped
        seen.append(ctypes.string_at(other, 16))
        return OK

    raw = _module(C_UnwrapKey=unwrap)
    given = shared if which == "wrapped key" else _BUFFER()
    args = [SESSION, ctypes.byref(mechanism), 5, given, 128, rows, 1, ctypes.byref(key)]
    if which == "wrapped key":
        args[5:7] = None, 0
    for _ in range(9):
        _both(lambda: raw.C_UnwrapKey(*args), shared, mechanism, key)
    assert set(seen) == {b"\x07" * 16}


@pytest.mark.parametrize("name", _UNWRAPPING)
def test_unwrapping_may_change_nothing_else(name: str) -> None:
    iv, wrapped, key = _BUFFER(), _BUFFER(*b"wrapped"), CK_ULONG()
    mechanism = ck.CK_MECHANISM(ck.CKM_AES_CBC_PAD, _void(iv), 16)
    place = 5 if name == "C_DecapsulateKey" else 3

    def unwrap(*args: Any) -> int:
        args[place][2] = 1
        args[-1][1] = 1
        return OK

    raw = _module(**{name: unwrap})
    assert getattr(raw, name)(*_unwrapping(name, mechanism, wrapped, key)) == OK
    found = {(each.outside, each.where.split(" (")[0]) for each in red_zones.take_findings()}
    last = len(metadata_std.FUNCTION_SIGNATURES[name])
    assert found == {(False, f"argument {place + 1}"), (True, f"argument {last}")}
    assert wrapped[2] == 1
