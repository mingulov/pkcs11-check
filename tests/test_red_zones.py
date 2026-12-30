"""What a module writes next to a buffer, or to data that it only has to read, is found.

The functions of the module are real function pointers here, so they get the same addresses as
a library. Each correct behaviour that looks similar must stay without a finding.
"""

from __future__ import annotations

import ctypes
import json
import threading
from collections import Counter, defaultdict
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812 - existing classification convention
from pkcs11_check import plugin
from pkcs11_check._plugin_report_attach import _attach_classification_to_report
from pkcs11_check.raw import forbidden_pages, known_state, metadata_std, red_zones
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.api import _FUNCTION_TYPES, RawPKCS11
from pkcs11_check.raw.pack import attr_bytes, attr_template, attr_ulong, mech_bytes, template
from pkcs11_check.raw.pack_mechanisms import (
    mech_gcm,
    mech_gcm_generated_iv,
    mech_gcm_message,
    mech_gcm_message_generated_iv,
    mech_pbe,
    mech_ssl3_key_mat,
    mech_tls_prf,
)
from pkcs11_check.raw.recipes import read_attributes
from pkcs11_check.raw.types_std import CK_ATTRIBUTE, CK_ULONG
from pkcs11_check.testcases._probes import runner
from pkcs11_check.testcases._probes.runner import run_probe

OK = int(ck.CKR_OK)
SESSION = 7
Buffer = ctypes.c_ubyte * 32


@pytest.fixture(autouse=True, params=["zones", "pages"])
def _fresh(request: pytest.FixtureRequest) -> Any:
    """All of this holds as well with the checks of `watch_memory`."""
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


def _address(pointer: Any) -> int:
    return ctypes.cast(pointer, ctypes.c_void_p).value or 0


def _at(memory: Any, offset: int) -> Any:
    """A pointer into an array, that keeps it alive."""
    pointer = ctypes.cast(memory, ck.CK_BYTE_PTR)
    ctypes.c_void_p.from_buffer(pointer).value = ctypes.addressof(memory) + offset
    return pointer


def _write(pointer: Any, offset: int, count: int = 1) -> None:
    """Change bytes at an address, as a module does that miscounts."""
    memory = (ctypes.c_ubyte * count).from_address(_address(pointer) + offset)
    for i in range(count):
        memory[i] ^= 0xFF


def _set(pointer: Any, count: int) -> None:
    """Output of a module, whatever was there before."""
    ctypes.memset(_address(pointer), 0xFF, count)


def _digest_that(also: Callable[[Any, Any, Any], object], size: int = 32) -> Any:
    """C_Digest of ``size`` bytes that does something more."""

    def digest(_session: int, data: Any, _data_len: int, out: Any, out_len: Any) -> int:
        if out:
            for i in range(size):
                out[i] = i + 1
        out_len[0] = size
        also(data, out, out_len)
        return OK

    return _module(C_Digest=digest)


def _digest(raw: Any, out: Any, declared: int, data: Any = None) -> int:
    data = (ctypes.c_ubyte * 5)(1, 2, 3, 4, 5) if data is None else data
    length = CK_ULONG(declared)
    assert raw.C_Digest(SESSION, data, ctypes.sizeof(data), out, ctypes.byref(length)) == OK
    return int(length.value)


def _found() -> red_zones.Finding:
    (finding,) = red_zones.take_findings()
    return finding


# -- every argument is decided ------------------------------------------------------------


@pytest.mark.parametrize("name", metadata_std.FUNCTION_SIGNATURES)
def test_every_pointer_argument_has_a_role(name: str) -> None:
    roles = red_zones.roles(name)
    signature = metadata_std.FUNCTION_SIGNATURES[name]
    pointers = [place for place, kind in enumerate(signature) if "PTR" in kind]
    assert list(roles) == pointers
    for place, role in roles.items():
        assert role is not None, f"decide what argument {place} of {name} is"
        if isinstance(role, red_zones.LeftOut):
            assert role.why
    # A length that the module changes is an output of its own.
    for role in roles.values():
        if isinstance(role, red_zones.Output) and role.by_pointer:
            assert isinstance(roles[role.length], red_zones.One)


def test_what_is_left_out_is_little() -> None:
    left_out = {
        (name, place)
        for name in metadata_std.FUNCTION_SIGNATURES
        for place, role in red_zones.roles(name).items()
        if isinstance(role, red_zones.LeftOut)
    }
    assert left_out == {
        ("C_Finalize", 0),
        ("C_OpenSession", 2),
        ("C_WaitForSlotEvent", 2),
    }


# -- output buffers -----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("offset", "count", "says"),
    [
        (-1, 1, "wrote in front of argument 4 (CK_BYTE_PTR), which has 32 bytes: byte 1 in "),
        (-9, 4, "in front of it, between byte 6 and byte 9, changed"),
        (32, 1, "wrote behind argument 4 (CK_BYTE_PTR), which has 32 bytes: byte 1 behind it"),
        (33, 3, "3 bytes behind it, between byte 2 and byte 4, changed"),
        (32 + 199, 1, "byte 200 behind it changed"),
        (32, 256, "256 bytes behind it, between byte 1 and byte 256 or further, changed"),
    ],
)
def test_a_write_next_to_an_output_is_found(offset: int, count: int, says: str) -> None:
    raw = _digest_that(lambda _data, out, _length: _write(out, offset, count))
    out = Buffer()
    assert _digest(raw, out, 32) == 32
    assert bytes(out) == bytes(range(1, 33))
    finding = _found()
    assert finding.function == "C_Digest" and finding.outside and finding.rv == OK
    assert says in finding.text


@pytest.mark.parametrize("value", [0x00, 0x5A, 0xFF])
def test_a_byte_that_is_always_the_same_is_found(value: int) -> None:
    def also(_data: Any, out: Any, _length: Any) -> None:
        (ctypes.c_ubyte * 1).from_address(_address(out) + 32)[0] = value

    raw = _digest_that(also)
    found = 0
    for _ in range(2):
        _digest(raw, Buffer(), 32)
        found += len(red_zones.take_findings())
        red_zones.end_of_test()
    assert found >= (1 if value == 0x5A else 2)


def test_a_write_behind_the_declared_length_is_found_and_stays_visible() -> None:
    """The caller has more memory there, and a test may look at it itself."""
    raw = _digest_that(lambda *_args: None)
    out = Buffer()
    assert _digest(raw, out, 20) == 32
    finding = _found()
    assert "has 20 bytes: 12 bytes behind it, between byte 1 and byte 12, changed" in finding.text
    assert bytes(out) == bytes(range(1, 33))


def test_a_write_far_behind_the_declared_length_is_no_other_finding() -> None:
    raw = _digest_that(lambda _data, out, _length: _write(out, 5000))
    out = (ctypes.c_ubyte * 6000)()
    _digest(raw, out, 32)
    assert not any(out[32:])  # not our memory: the copy ends before


def test_a_large_buffer_is_not_copied_but_its_end_is_compared() -> None:
    addresses = []

    def also(_data: Any, out: Any, _length: Any) -> None:
        addresses.append(_address(out))
        _write(out, red_zones.LARGEST + 1)

    raw = _digest_that(also)
    out = (ctypes.c_ubyte * (red_zones.LARGEST + 10))()
    _digest(raw, out, red_zones.LARGEST + 1)
    assert addresses == [ctypes.addressof(out)]
    assert "byte 1 behind it changed" in _found().text
    assert red_zones.left_out() == {("C_Digest", "large"): 1}


def test_a_correct_call_has_no_finding() -> None:
    """Also if it writes the whole declared buffer, or garbage before an error."""

    def digest(_session: int, _data: Any, _size: int, out: Any, out_len: Any) -> int:
        _set(out, out_len[0])
        return int(ck.CKR_FUNCTION_FAILED)

    out, length = Buffer(), CK_ULONG(32)
    raw = _module(C_Digest=digest)
    assert raw.C_Digest(SESSION, None, 0, out, ctypes.byref(length)) == ck.CKR_FUNCTION_FAILED
    assert bytes(out) == b"\xff" * 32
    raw = _digest_that(lambda *_args: None)
    for size in (0, 1, 31):
        _digest(raw, None, size)  # asks for the length
    assert not red_zones.take_findings() and not red_zones.left_out()


def test_a_long_write_behind_an_output_does_not_reach_the_length() -> None:
    raw = _digest_that(lambda _data, out, _length: _write(out, 32, 1024))
    assert _digest(raw, Buffer(), 32) == 32
    assert "between byte 1 and byte 256 or further" in _found().text


def test_an_output_shorter_than_its_buffer_is_right() -> None:
    raw = _digest_that(lambda *_args: None)
    out = (ctypes.c_ubyte * 64)()
    assert _digest(raw, out, 64) == 32
    assert not any(out[32:]) and not red_zones.take_findings()


def test_an_output_may_be_equal_to_the_pattern() -> None:
    def also(_data: Any, out: Any, _length: Any) -> None:
        zone = (ctypes.c_ubyte * 32).from_address(_address(out) - 32)
        ctypes.memmove(out, zone, 32)

    raw = _digest_that(also)
    first, second = Buffer(), Buffer()
    _digest(raw, first, 32)
    _digest(raw, second, 32)
    assert {bytes(first), bytes(second)} == {zone[-32:] for zone in red_zones._ZONES}
    assert not red_zones.take_findings()


def test_the_length_that_is_asked_for_may_be_more_than_the_real_one() -> None:
    lowest = bytes(CK_ULONG(1)).index(1)
    raw = _digest_that(lambda _data, out, length: None if out else _write(length, lowest))
    asked = _digest(raw, None, 0)
    assert asked == 32 ^ 0xFF
    out = (ctypes.c_ubyte * asked)()
    assert _digest(raw, out, asked) == 32
    assert not red_zones.take_findings() and not red_zones.left_out()


def test_the_copy_has_the_alignment_of_the_original() -> None:
    seen = []
    raw = _digest_that(lambda _data, out, _length: seen.append(_address(out)))
    out = (ctypes.c_ubyte * 100)()
    for offset in range(17):
        _digest(raw, _at(out, offset), 32)
        assert (seen[-1] - ctypes.addressof(out) - offset) % 16 == 0
        assert bytes(out)[offset : offset + 32] == bytes(range(1, 33))
    assert not red_zones.take_findings()


def test_a_list_and_a_length_by_value_are_outputs_too() -> None:
    def find(_session: int, out: Any, most: int, count: Any) -> int:
        for i in range(most + 1):
            out[i] = i + 1
        count[0] = most
        return OK

    handles, count = (CK_ULONG * 3)(), CK_ULONG()
    assert _module(C_FindObjects=find).C_FindObjects(SESSION, handles, 3, ctypes.byref(count)) == 0
    assert list(handles) == [1, 2, 3] and count.value == 3
    finding = _found()
    size = 3 * ctypes.sizeof(CK_ULONG)
    assert f"wrote behind argument 2 (CK_OBJECT_HANDLE_PTR), which has {size} b" in finding.text


@pytest.mark.parametrize("name", ["C_OpenSession", "C_GetSessionInfo", "C_GetInfo"])
def test_a_number_or_structure_has_zones_too(name: str) -> None:
    kind: Any = {
        "C_OpenSession": CK_ULONG,
        "C_GetSessionInfo": ck.CK_SESSION_INFO,
        "C_GetInfo": ck.CK_INFO,
    }[name]

    def function(*args: Any) -> int:
        _write(args[-1], 0, ctypes.sizeof(kind) + 1)
        return OK

    out = kind()
    before = {
        "C_OpenSession": (1, 0, None, ck.CK_NOTIFY(0)),
        "C_GetSessionInfo": (SESSION,),
        "C_GetInfo": (),
    }[name]
    assert getattr(_module(**{name: function}), name)(*before, ctypes.byref(out)) == OK
    assert bytes(out) == b"\xff" * ctypes.sizeof(kind)
    assert "byte 1 behind it changed" in _found().text


# -- values of attributes -----------------------------------------------------------------


def _attribute_reader(also: Callable[[Any], object]) -> Any:
    """C_GetAttributeValue with values of 6 bytes."""

    def get(_session: int, _object: int, rows: Any, count: int) -> int:
        for i in range(count):
            if rows[i].pValue:
                _set(rows[i].pValue, 6)
                also(rows[i])
            rows[i].ulValueLen = 6
        return OK

    return _module(C_GetAttributeValue=get)


def test_a_write_behind_the_value_of_an_attribute_is_found() -> None:
    raw = _attribute_reader(lambda row: _write(row.pValue, 6, 2))
    values = read_attributes(raw, SESSION, 1, [ck.CKA_ID, ck.CKA_LABEL])
    assert values[ck.CKA_ID] is not None
    first, second = red_zones.take_findings()
    assert "wrote behind the buffer for CKA_ID, which has 6 bytes: 2 bytes" in first.text
    assert first.outside and "CKA_LABEL" in second.where
    assert not red_zones.left_out()


def test_the_values_of_attributes_reach_the_caller() -> None:
    raw = _attribute_reader(lambda row: None)
    first, second = (ctypes.c_ubyte * 8)(), (ctypes.c_ubyte * 6)()
    rows = (CK_ATTRIBUTE * 3)(
        CK_ATTRIBUTE(ck.CKA_ID, ctypes.cast(first, ctypes.c_void_p), 8),
        CK_ATTRIBUTE(ck.CKA_LABEL, ctypes.cast(second, ctypes.c_void_p), 6),
        CK_ATTRIBUTE(ck.CKA_VALUE, None, 0),
    )
    addresses = [row.pValue for row in rows]
    pointer = ctypes.cast(rows, ctypes.POINTER(CK_ATTRIBUTE))
    assert raw.C_GetAttributeValue(SESSION, 1, pointer, 3) == OK
    assert bytes(first) == b"\xff" * 6 + b"\0\0" and bytes(second) == b"\xff" * 6
    assert [row.ulValueLen for row in rows] == [6, 6, 6]
    assert [row.pValue for row in rows] == addresses
    assert not red_zones.take_findings() and not red_zones.left_out()


def test_an_attribute_may_be_unavailable() -> None:
    """The length then says so, for this one, and the others have their values."""
    unavailable = int(ck.CK_UNAVAILABLE_INFORMATION)

    def get(_session: int, _object: int, given: Any, _count: int) -> int:
        given[0].ulValueLen = unavailable
        _set(given[1].pValue, 6)
        given[1].ulValueLen = 6
        return int(ck.CKR_ATTRIBUTE_SENSITIVE)

    first, second = Buffer(), Buffer()
    rows = (CK_ATTRIBUTE * 2)(
        CK_ATTRIBUTE(ck.CKA_VALUE, ctypes.cast(first, ctypes.c_void_p), 32),
        CK_ATTRIBUTE(ck.CKA_ID, ctypes.cast(second, ctypes.c_void_p), 32),
    )
    raw = _module(C_GetAttributeValue=get)
    assert raw.C_GetAttributeValue(SESSION, 1, rows, 2) == ck.CKR_ATTRIBUTE_SENSITIVE
    assert [row.ulValueLen for row in rows] == [unavailable, 6]
    assert not any(first) and bytes(second)[:7] == b"\xff" * 6 + b"\0"
    assert raw.C_GetAttributeValue(SESSION, 1, rows, 2) == ck.CKR_ATTRIBUTE_SENSITIVE
    assert not red_zones.take_findings()


def test_only_the_length_of_a_row_may_change() -> None:
    def change(row: Any) -> None:
        row.type = int(ck.CKA_LABEL)

    raw = _attribute_reader(change)
    value = Buffer()
    rows = (CK_ATTRIBUTE * 1)(CK_ATTRIBUTE(ck.CKA_ID, ctypes.cast(value, ctypes.c_void_p), 32))
    assert raw.C_GetAttributeValue(SESSION, 1, rows, 1) == OK
    finding = _found()
    assert not finding.outside and "changed type of CKA_ID in its template" in finding.text


def test_a_value_at_an_unknown_address_is_left_alone() -> None:
    raw = _attribute_reader(lambda row: None)
    value = Buffer()
    rows = (CK_ATTRIBUTE * 1)(CK_ATTRIBUTE(ck.CKA_ID, ctypes.addressof(value), 32))
    assert raw.C_GetAttributeValue(SESSION, 1, rows, 1) == OK
    assert bytes(value)[:6] == b"\xff" * 6
    assert red_zones.left_out() == {("C_GetAttributeValue", "unknown memory"): 1}


# -- what only goes to the module ---------------------------------------------------------


def test_changed_data_is_found_and_its_bytes_are_not_told() -> None:
    raw = _digest_that(lambda data, _out, _length: _write(data, 3))
    _digest(raw, Buffer(), 32, (ctypes.c_ubyte * 5)(*b"\x31\x32\x33\x34\x35"))
    finding = _found()
    assert not finding.outside
    assert "changed argument 2 (CK_BYTE_PTR), which is no output of this call" in finding.text
    assert "1 of 5 bytes, the first at offset 3" in finding.text


def test_a_changed_pin_is_found() -> None:
    def login(_session: int, _user: int, pin: Any, _size: int) -> int:
        _write(pin, 1)
        return OK

    pin = (ctypes.c_ubyte * 14)(*b"12345678901234")
    assert _module(C_Login=login).C_Login(SESSION, 1, pin, 14) == OK
    text = _found().text
    assert "C_Login changed argument 3 (CK_UTF8CHAR_PTR), which is no output" in text
    assert "14" not in text and "offset" not in text  # its length is a secret as well


def test_the_end_of_large_data_is_compared() -> None:
    size = red_zones.LARGEST + 100
    raw = _digest_that(lambda data, _out, _length: _write(data, size - 1))
    _digest(raw, Buffer(), 32, (ctypes.c_ubyte * size)())
    assert not _found().outside


def test_an_inner_template_reaches_the_caller() -> None:
    """It has pointers, so the whole call is left alone, and that is counted."""
    value = Buffer()
    inner = (CK_ATTRIBUTE * 1)(CK_ATTRIBUTE(0, ctypes.cast(value, ctypes.c_void_p), 32))
    rows = (CK_ATTRIBUTE * 1)(
        CK_ATTRIBUTE(
            ck.CKA_WRAP_TEMPLATE, ctypes.cast(inner, ctypes.c_void_p), ctypes.sizeof(inner)
        )
    )

    def get(_session: int, _object: int, given: Any, _count: int) -> int:
        row = ctypes.cast(given[0].pValue, ctypes.POINTER(CK_ATTRIBUTE))
        row[0].type, row[0].ulValueLen = int(ck.CKA_ID), 3
        _write(row[0].pValue, 0, 3)
        return OK

    raw = _module(C_GetAttributeValue=get)
    assert raw.C_GetAttributeValue(SESSION, 1, rows, 1) == OK
    assert (inner[0].type, inner[0].ulValueLen, bytes(value)[:4]) == (
        ck.CKA_ID,
        3,
        b"\xff\xff\xff\0",
    )
    assert not red_zones.take_findings()
    assert list(red_zones.left_out()) == [("C_GetAttributeValue", "a value that can have pointers")]


@pytest.mark.parametrize("what", ["type", "value", "inner"])
def test_a_changed_template_is_found(what: str) -> None:
    inner = template(attr_ulong(ck.CKA_KEY_TYPE, 3))
    given = template(attr_bytes(ck.CKA_ID, b"abc"), attr_template(ck.CKA_WRAP_TEMPLATE, inner))

    def create(_session: int, rows: Any, _count: int, handle: Any) -> int:
        handle[0] = 5
        if what == "type":
            rows[0].type = 1
        elif what == "value":
            _write(rows[0].pValue, 0)
        else:
            row = ctypes.cast(rows[1].pValue, ctypes.POINTER(CK_ATTRIBUTE))[0]
            _write(row.pValue, 0)
        return OK

    raw, handle = _module(C_CreateObject=create), CK_ULONG()
    assert raw.C_CreateObject(SESSION, given.array, given.count, ctypes.byref(handle)) == OK
    finding = _found()
    assert handle.value == 5 and not finding.outside
    argument = "argument 2 (CK_ATTRIBUTE_PTR)"
    if what == "type":
        assert finding.where == argument
    else:
        assert finding.where.startswith(f"data that {argument} points to")


@pytest.mark.parametrize("offset", [0, 16, 31, 32])
@pytest.mark.parametrize("size", [32, red_zones.LARGEST + 64], ids=["small", "large"])
def test_data_and_output_may_be_the_same_memory(offset: int, size: int) -> None:
    """ "It is OK if pData and pEncryptedData point to the same location." """

    def encrypt(_session: int, data: Any, data_len: int, out: Any, out_len: Any) -> int:
        plain = bytes((ctypes.c_ubyte * data_len).from_address(_address(data)))
        (ctypes.c_ubyte * data_len).from_address(_address(out))[:] = plain[::-1]
        out_len[0] = data_len
        return OK

    shared, length = (ctypes.c_ubyte * (size + 32))(*range(9)), CK_ULONG(size)
    data = _at(shared, offset)
    plain = bytes(shared)[offset : offset + size]
    raw = _module(C_Encrypt=encrypt)
    assert raw.C_Encrypt(SESSION, data, size, shared, ctypes.byref(length)) == OK
    assert bytes(shared)[:size] == plain[::-1]
    assert not red_zones.take_findings()


def test_in_place_the_module_may_use_all_its_data() -> None:
    """A decryption gives less than it gets, and may work in the buffer of its data."""

    def decrypt(_session: int, data: Any, data_len: int, out: Any, out_len: Any) -> int:
        assert _address(data) == _address(out)
        _write(out, 0, data_len)
        out_len[0] = 16
        return OK

    shared, length = Buffer(), CK_ULONG(16)
    raw = _module(C_Decrypt=decrypt)
    assert raw.C_Decrypt(SESSION, shared, 32, shared, ctypes.byref(length)) == OK
    assert bytes(shared) == b"\xff" * 32 and not red_zones.take_findings()


def test_much_data_in_place_is_not_copied() -> None:
    shared = (ctypes.c_ubyte * (red_zones.LARGEST + 1))()
    seen, length = [], CK_ULONG(16)

    def decrypt(_session: int, _data: Any, _size: int, out: Any, _length: Any) -> int:
        seen.append(_address(out))
        _write(out, 0, 64)
        return OK

    size = ctypes.sizeof(shared)
    raw = _module(C_Decrypt=decrypt)
    assert raw.C_Decrypt(SESSION, shared, size, shared, ctypes.byref(length)) == OK
    assert seen == [ctypes.addressof(shared)] and not red_zones.take_findings()
    assert red_zones.left_out() == {("C_Decrypt", "overlap"): 1}


def test_data_behind_the_output_is_not_in_place() -> None:
    raw = _digest_that(lambda _data, out, _length: _write(out, 32))
    shared = (ctypes.c_ubyte * 64)()
    length = CK_ULONG(32)
    data = _at(shared, 32)
    assert raw.C_Digest(SESSION, data, 32, shared, ctypes.byref(length)) == OK
    assert "byte 1 behind it" in _found().text


# -- mechanism parameters -----------------------------------------------------------------


def _changes_pointers_of(kind: Any, *names: str) -> Callable[..., int]:
    """A function that writes where these fields of its mechanism parameter point to."""

    def function(_session: int, mechanism: Any, *_rest: Any) -> int:
        params = ctypes.cast(mechanism[0].pParameter, ctypes.POINTER(kind))[0]
        for name in names:
            _write(getattr(params, name), 0)
        return OK

    return function


def test_a_changed_parameter_is_found() -> None:
    def start(_session: int, mechanism: Any, _key: int) -> int:
        _write(mechanism[0].pParameter, 15)
        return OK

    mechanism = mech_bytes(ck.CKM_AES_CBC, bytes(16))
    assert _module(C_EncryptInit=start).C_EncryptInit(SESSION, mechanism.byref(), 1) == OK
    finding = _found()
    assert finding.mechanism == "CKM_AES_CBC" and not finding.outside
    assert "C_EncryptInit (CKM_AES_CBC) changed data that argument 2 (CK_MECH" in finding.text


def test_nobody_knows_the_parameter_of_a_vendor() -> None:
    def start(_session: int, mechanism: Any, _key: int) -> int:
        _write(mechanism[0].pParameter, 0)
        return OK

    mechanism = mech_bytes(ck.CKM_VENDOR_DEFINED | 0x1234, bytes(16))
    assert _module(C_EncryptInit=start).C_EncryptInit(SESSION, mechanism.byref(), 1) == OK
    assert not red_zones.take_findings()


@pytest.mark.parametrize(
    ("name", "make", "changed", "is_found"),
    [
        # No standard forbids a token to choose the IV of an encryption itself, and some do.
        ("C_EncryptInit", lambda: mech_gcm_generated_iv(ck.CKM_AES_GCM), "pIv", False),
        ("C_EncryptInit", lambda: mech_gcm(ck.CKM_AES_GCM, bytes(12), aad=b"abc"), "pIv", False),
        ("C_EncryptInit", lambda: mech_gcm(ck.CKM_AES_GCM, bytes(12), aad=b"abc"), "pAAD", True),
        ("C_DecryptInit", lambda: mech_gcm(ck.CKM_AES_GCM, bytes(12)), "pIv", True),
        ("C_SignInit", lambda: mech_gcm(ck.CKM_AES_GMAC, bytes(12)), "pIv", False),
        ("C_VerifyInit", lambda: mech_gcm(ck.CKM_AES_GMAC, bytes(12)), "pIv", True),
        ("C_SignAtomic", lambda: mech_gcm(ck.CKM_AES_GMAC, bytes(12)), "pIv", False),
        ("C_VerifyAtomic", lambda: mech_gcm(ck.CKM_AES_GMAC, bytes(12)), "pIv", True),
    ],
    ids=["generated IV", "IV", "additional data", "IV to decrypt", "IV to sign", "IV to verify"]
    + ["IV to sign in one call", "IV to verify in one call"],
)
def test_the_iv_is_an_output_of_an_encryption(
    name: str, make: Callable[[], Any], changed: str, is_found: bool
) -> None:
    raw = _module(**{name: _changes_pointers_of(ck.CK_AES_GCM_PARAMS, changed)})
    data = (Buffer(), 32, Buffer()) if name.endswith("Atomic") else ()
    length = {"C_SignAtomic": ctypes.byref(CK_ULONG(0)), "C_VerifyAtomic": 32}
    rest = (*data, length[name]) if data else ()
    assert getattr(raw, name)(SESSION, make().byref(), 1, *rest) == OK
    assert len(red_zones.take_findings()) == is_found


@pytest.mark.parametrize("encrypts", [True, False], ids=["encrypts", "decrypts"])
@pytest.mark.parametrize("generated", [True, False], ids=["generated IV", "own IV"])
@pytest.mark.parametrize("changed", ["pIv", "pTag"])
def test_the_parameter_of_a_message(encrypts: bool, generated: bool, changed: str) -> None:
    make: Any = mech_gcm_message_generated_iv if generated else mech_gcm_message
    mechanism = make(ck.CKM_AES_GCM) if generated else make(ck.CKM_AES_GCM, bytes(12))
    name = "C_EncryptMessage" if encrypts else "C_DecryptMessage"

    def function(_session: int, parameter: Any, *rest: Any) -> int:
        params = ctypes.cast(parameter, ctypes.POINTER(ck.CK_GCM_MESSAGE_PARAMS))[0]
        _write(getattr(params, changed), 0)
        _set(rest[-2], 32)
        return OK

    params, length = mechanism.params, CK_ULONG(32)
    given = (ctypes.byref(params), ctypes.sizeof(params), None, 0, Buffer(), 32)
    raw = _module(**{name: function})
    assert getattr(raw, name)(SESSION, *given, Buffer(), ctypes.byref(length)) == OK
    is_output = encrypts and (changed == "pTag" or generated)
    assert len(red_zones.take_findings()) == (not is_output)


@pytest.mark.parametrize("encrypts", [True, False], ids=["encrypts", "decrypts"])
@pytest.mark.parametrize("generated", [True, False], ids=["generated IV", "own IV"])
@pytest.mark.parametrize("changed", ["pIv", "pTag"])
def test_the_parameter_of_a_call_that_does_it_all(
    encrypts: bool, generated: bool, changed: str
) -> None:
    """The draft of PKCS#11 3.3 has the parameters of the message functions here too."""
    make: Any = mech_gcm_message_generated_iv if generated else mech_gcm_message
    mechanism = make(ck.CKM_AES_GCM) if generated else make(ck.CKM_AES_GCM, bytes(12))
    name = "C_EncryptAtomic" if encrypts else "C_DecryptAtomic"

    def function(_session: int, used: Any, *rest: Any) -> int:
        kind = ctypes.POINTER(ck.CK_GCM_MESSAGE_PARAMS)
        _write(getattr(ctypes.cast(used[0].pParameter, kind)[0], changed), 0)
        _set(rest[-2], 32)
        return OK

    raw, length = _module(**{name: function}), CK_ULONG(32)
    given = (mechanism.byref(), 1, None, 0, Buffer(), 32, Buffer(), ctypes.byref(length))
    assert getattr(raw, name)(SESSION, *given) == OK
    is_output = encrypts and (changed == "pTag" or generated)
    assert len(red_zones.take_findings()) == (not is_output)


def test_key_material_versions_and_ivs_are_outputs() -> None:
    material = mech_ssl3_key_mat(ck.CKM_SSL3_KEY_AND_MAC_DERIVE, bytes(32), bytes(32))
    prf = mech_tls_prf(ck.CKM_TLS_PRF, b"seed", b"label", 16)
    pbe = mech_pbe(ck.CKM_PBE_MD5_DES_CBC, password=b"secret", salt=bytes(8), iteration=9)

    def derive(_session: int, mechanism: Any, *_rest: Any) -> int:
        if mechanism[0].mechanism == ck.CKM_TLS_PRF:
            return _changes_pointers_of(ck.CK_TLS_PRF_PARAMS, "pOutput", "pulOutputLen")(
                0, mechanism
            )
        params = ctypes.cast(mechanism[0].pParameter, ctypes.POINTER(ck.CK_SSL3_KEY_MAT_PARAMS))[0]
        out = ctypes.cast(params.pReturnedKeyMaterial, ctypes.POINTER(ck.CK_SSL3_KEY_MAT_OUT))[0]
        out.hClientKey = 8
        _write(out.pIVClient, 0)
        _write(out.pIVServer, 15)
        return OK

    raw = _module(
        C_DeriveKey=derive, C_GenerateKey=_changes_pointers_of(ck.CK_PBE_PARAMS, "pInitVector")
    )
    for mechanism in (material, prf):
        assert raw.C_DeriveKey(SESSION, mechanism.byref(), 1, None, 0, None) == OK
    key = CK_ULONG()
    assert raw.C_GenerateKey(SESSION, pbe.byref(), None, 0, ctypes.byref(key)) == OK
    assert material.key_mat_out.hClientKey == 8
    assert not red_zones.take_findings()


@pytest.mark.parametrize("field", ["pRequestedAttributes", "pRequiredAttributes"])
def test_only_the_attributes_that_are_requested_may_change(field: str) -> None:
    """ "Token may freely ignore this list or modify any supplied values", and of the other list:
    "Token must not modify any supplied values".
    """
    params, attributes = ck.CK_CMS_SIG_PARAMS(), Buffer()
    pointer = dict(params._fields_)[field]
    setattr(params, field, ctypes.cast(ctypes.pointer(attributes), pointer))
    setattr(params, field.replace("p", "ul", 1) + "Len", ctypes.sizeof(attributes))
    mechanism = ck.CK_MECHANISM(ck.CKM_CMS_SIG)
    mechanism.pParameter = ctypes.cast(ctypes.pointer(params), ctypes.c_void_p)
    mechanism.ulParameterLen = ctypes.sizeof(params)
    raw = _module(C_SignInit=_changes_pointers_of(ck.CK_CMS_SIG_PARAMS, field))
    assert raw.C_SignInit(SESSION, ctypes.byref(mechanism), 1) == OK
    assert len(red_zones.take_findings()) == (field == "pRequiredAttributes")


def test_the_other_parts_of_such_a_parameter_are_compared() -> None:
    pbe = mech_pbe(ck.CKM_PBE_MD5_DES_CBC, password=b"secret", salt=bytes(8), iteration=9)
    raw = _module(C_GenerateKey=_changes_pointers_of(ck.CK_PBE_PARAMS, "pPassword"))
    assert raw.C_GenerateKey(SESSION, pbe.byref(), None, 0, None) == OK
    assert _found().mechanism == "CKM_PBE_MD5_DES_CBC"


def test_every_output_in_a_parameter_exists_in_the_types() -> None:
    for kind, rules in red_zones._WRITTEN.items():
        for name, _applies in rules:
            assert name is None or getattr(kind, name).size == ctypes.sizeof(ctypes.c_void_p)


# -- calls that lie on purpose, and other strange ones ------------------------------------


@pytest.mark.parametrize(
    ("out", "length", "why"),
    [
        (Buffer(), CK_ULONG(33), "declared more than there is"),
        (Buffer(), CK_ULONG(2**32 - 1), "declared more than there is"),
        (Buffer(), CK_ULONG(ck.CK_UNAVAILABLE_INFORMATION), "declared more than there is"),
        (ctypes.cast(ctypes.c_void_p(1), ck.CK_BYTE_PTR), CK_ULONG(32), "unknown memory"),
        (Buffer.from_address(ctypes.addressof(ctypes.c_int())), CK_ULONG(32), "unknown memory"),
        (Buffer(), None, "unknown length"),
        (ctypes.cast(ctypes.addressof(Buffer()), ck.CK_BYTE_PTR), CK_ULONG(1), "unknown memory"),
    ],
    ids=[
        "too long",
        "far too long",
        "longest",
        "bad pointer",
        "foreign memory",
        "no length",
        "address",
    ],
)
def test_a_lie_about_a_buffer_reaches_the_module(out: Any, length: Any, why: str) -> None:
    seen = []

    def digest(_session: int, _data: Any, _size: int, given: Any, _length: Any) -> int:
        seen.append(_address(given))
        return OK

    at = length if length is None else ctypes.byref(length)
    assert _module(C_Digest=digest).C_Digest(SESSION, None, 0, out, at) == OK
    address = _address(out)
    assert seen == [address] and not red_zones.take_findings()
    assert red_zones.left_out() == {("C_Digest", why): 1}


def test_what_a_pointer_points_to_is_not_our_memory() -> None:
    """Its base is the pointer, which is ours, and it may be a page without access."""
    both = (Buffer * 2)()  # The input is in front: behind such an output it is left out too.
    data, memory = both
    pointer = ctypes.cast(ctypes.addressof(memory), ctypes.POINTER(Buffer))
    seen = []
    raw = _digest_that(lambda _data, out, _length: seen.append(_address(out)))
    _digest(raw, pointer.contents, 32, data)
    assert seen == [ctypes.addressof(memory)] and bytes(memory) == bytes(range(1, 33))
    assert red_zones.left_out() == {("C_Digest", "unknown memory"): 1}


def test_a_part_of_our_memory_is_ours() -> None:
    class Two(ctypes.Structure):
        _fields_ = (("first", Buffer), ("second", Buffer))

    both = Two()
    raw = _digest_that(lambda _data, out, _length: _write(out, -1))
    _digest(raw, both.second, 32)
    assert bytes(both.second) == bytes(range(1, 33)) and not any(both.first)
    assert "byte 1 in front of it" in _found().text


def test_the_offset_of_a_reference_is_known() -> None:
    memory = Buffer()
    start = ctypes.addressof(memory)
    assert red_zones._memory(ctypes.byref(memory)) == (memory, start, 0)
    assert red_zones._memory(ctypes.byref(memory, 5)) == (memory, start, 5)
    assert red_zones._memory(ctypes.byref(memory, -5)) is None


def test_a_length_by_value_may_be_negative() -> None:
    raw = _module(C_GenerateRandom=lambda _session, _out, _size: OK)
    assert raw.C_GenerateRandom(SESSION, Buffer(), -1) == OK
    assert red_zones.left_out() == {("C_GenerateRandom", "declared more than there is"): 1}


def test_a_stand_in_gets_the_objects_of_the_caller() -> None:
    raw = _module()
    seen: list[Any] = []
    raw._funcs["C_Digest"] = lambda *args: seen.extend(args) or OK
    out, length = Buffer(), ctypes.byref(CK_ULONG(32))
    raw.C_Digest(SESSION, None, 0, out, length)
    assert seen == [SESSION, None, 0, out, length]


def test_a_call_from_a_callback_has_its_own_copies() -> None:
    inner = _digest_that(lambda *_args: None)
    results = []

    def also(_data: Any, _out: Any, _length: Any) -> None:
        out = Buffer()
        _digest(inner, out, 32)
        results.append(bytes(out))

    out = Buffer()
    _digest(_digest_that(also), out, 32)
    assert results == [bytes(out)] == [bytes(range(1, 33))]
    assert not red_zones.take_findings()


def test_threads_do_not_share_copies() -> None:
    together = threading.Barrier(4)
    wrong = []

    def encrypt(_session: int, data: Any, size: int, out: Any, _length: Any) -> int:
        together.wait(20)
        for i in range(size):
            out[i] = data[i]
        together.wait(20)
        return OK

    raw = _module(C_Encrypt=encrypt)

    def work(number: int) -> None:
        for _ in range(20):
            data, out, length = Buffer(*[number] * 32), Buffer(), CK_ULONG(32)
            raw.C_Encrypt(SESSION, data, 32, out, ctypes.byref(length))
            if bytes(out) != bytes(data):
                wrong.append(number)

    threads = [threading.Thread(target=work, args=(number,)) for number in range(1, 5)]
    for each in threads:
        each.start()
    for each in threads:
        each.join(60)
    assert not wrong and not red_zones.take_findings()


def _open(_slot: int, _flags: int, _application: Any, _notify: Any, out: Any) -> int:
    out[0] = SESSION
    return OK


def test_an_asynchronous_session_gets_the_memory_of_the_caller() -> None:
    """The module writes there until C_AsyncComplete, when no copy could be given back."""
    seen = []

    def digest(_session: int, _data: Any, _size: int, out: Any, _length: Any) -> int:
        seen.append(_address(out))
        if len(seen) == 1:
            return int(ck.CKR_PENDING)
        _set(out, 32)
        return OK

    def complete(_session: int, _name: Any, result: Any) -> int:
        (ctypes.c_ubyte * 32).from_address(seen[0])[:] = bytes(range(1, 33))
        result[0].ulValue = 32
        return OK

    raw = _module(C_Digest=digest, C_OpenSession=_open, C_AsyncComplete=complete)
    handle, out, length = CK_ULONG(), Buffer(), CK_ULONG(32)
    flags = ck.CKF_ASYNC_SESSION | ck.CKF_SERIAL_SESSION
    raw.C_OpenSession(1, flags, None, ck.CK_NOTIFY(0), ctypes.pointer(handle))
    assert raw.C_Digest(handle, None, 0, out, ctypes.byref(length)) == ck.CKR_PENDING
    name = (ctypes.c_ubyte * 9)(*b"C_Digest\0")
    result = ck.CK_ASYNC_DATA()
    assert raw.C_AsyncComplete(handle, name, ctypes.byref(result)) == OK
    assert bytes(out) == bytes(range(1, 33)) and result.ulValue == 32

    raw.C_OpenSession(1, ck.CKF_SERIAL_SESSION, None, ck.CK_NOTIFY(0), ctypes.pointer(handle))
    raw.C_Digest(handle, None, 0, out, ctypes.byref(length))
    assert seen[0] == ctypes.addressof(out) != seen[1]
    assert not red_zones.take_findings()
    assert red_zones.left_out() == {
        ("C_Digest", "asynchronous session"): 1,
        ("C_AsyncComplete", "an output with pointers"): 1,
    }


def test_a_module_that_always_answers_pending_does_not_use_up_the_memory() -> None:
    """The session is not asynchronous, so nobody asks for the result, and the copies are kept."""
    seen = []

    def digest(_session: int, _data: Any, _size: int, out: Any, _length: Any) -> int:
        seen.append(_address(out))
        return int(ck.CKR_PENDING)

    raw, out, length = _module(C_Digest=digest), Buffer(), CK_ULONG(32)
    before = len(red_zones._given_away)
    for _ in range(red_zones._MOST_PENDING + 5):
        raw.C_Digest(SESSION, None, 0, out, ctypes.byref(length))
    assert len(red_zones._given_away) == before + red_zones._MOST_PENDING
    assert seen[-5:] == [ctypes.addressof(out)] * 5 and ctypes.addressof(out) not in seen[:-5]
    assert red_zones.left_out() == {("C_Digest", "too many answers of CKR_PENDING"): 5}


def test_the_callback_of_a_session_gets_the_address_of_the_application() -> None:
    """The module keeps it as long as the session is open, and the application may write there."""
    application = CK_ULONG(1)
    kept = []

    def notify(_session: int, _event: int, address: Any) -> int:
        CK_ULONG.from_address(address).value += 1
        return OK

    def open_session(_slot: int, _flags: int, address: Any, call: Any, out: Any) -> int:
        out[0] = SESSION
        kept.append((address, call))
        return int(call(SESSION, 0, address))

    raw, handle, callback = _module(C_OpenSession=open_session), CK_ULONG(), ck.CK_NOTIFY(notify)
    given = ctypes.cast(ctypes.pointer(application), ctypes.c_void_p)
    assert raw.C_OpenSession(1, 4, given, callback, ctypes.byref(handle)) == OK
    ((address, call),) = kept
    assert address == ctypes.addressof(application) and call(SESSION, 0, address) == OK
    assert (application.value, handle.value) == (3, SESSION)
    assert not red_zones.take_findings()


# -- the verdict --------------------------------------------------------------------------


def _reports(*bodies: Callable[[], object]) -> list[Any]:
    """What the report hook makes of a test with a body for each of its phases."""
    item: Any = SimpleNamespace(
        stash={},
        path=Path("testcases/test_x.py"),
        nodeid="testcases/test_x.py::t",
        funcargs={},
        location=("testcases/test_x.py", 1, "t"),
        config=SimpleNamespace(
            getoption=lambda name, default=None: "short" if name == "tbstyle" else default,
            stash=pytest.Stash(),
        ),
    )
    reports = []
    for when, body in zip(("setup", "call", "teardown"), bodies, strict=False):
        outcome: Any = "passed"
        caught: BaseException | None = None
        try:
            body()
        except pytest.skip.Exception as exc:
            caught, outcome = exc, "skipped"
        except AssertionError as exc:
            caught, outcome = exc, "failed"
        text: Any = ("f.py", 1, "Skipped") if outcome == "skipped" else caught and str(caught)
        report = pytest.TestReport(item.nodeid, item.location, {}, outcome, text, when)  # type: ignore[arg-type]
        call: Any = SimpleNamespace(
            excinfo=caught and pytest.ExceptionInfo.from_exception(caught), when=when
        )
        with pytest.MonkeyPatch.context() as patch:
            # Off in the meta-tests, which would get the records of their models themselves.
            patch.setattr(
                plugin, "_attach_classification_to_report", _attach_classification_to_report
            )
            hook = plugin.pytest_runtest_makereport(item, call)
            next(hook)
            with pytest.raises(StopIteration):
                hook.send(SimpleNamespace(get_result=lambda report=report: report))
        reports.append(report)
    return reports


def _records(report: Any) -> list[dict[str, Any]]:
    return [
        record
        for key, records in report.user_properties
        if key == "pkcs11_classification"
        for record in records
    ]


def _overrun() -> None:
    raw = _digest_that(lambda _data, out, _length: _write(out, 32))
    _digest(raw, Buffer(), 32)


def _nothing() -> None:
    pass


def test_a_passed_test_with_an_overrun_fails() -> None:
    _setup, report, _teardown = _reports(_nothing, lambda: (_overrun(), _overrun()), _nothing)
    assert report.outcome == "failed"
    (record,) = _records(report)
    assert (record["reason"], record["severity"]) == ("self_contradiction", "CRITICAL")
    assert record["operation"] == "C_Digest"
    assert "wrote behind argument 4" in record["summary"]


def test_a_skipped_test_with_an_overrun_fails() -> None:
    def body() -> None:
        _overrun()
        pytest.skip("not for this token")

    assert _reports(_nothing, body)[1].outcome == "failed"


def test_a_failed_test_keeps_its_own_failure() -> None:
    def body() -> None:
        _overrun()
        raise AssertionError("the result is wrong")

    report = _reports(_nothing, body)[1]
    assert report.outcome == "failed" and "the result is wrong" in str(report.longrepr)
    assert "self_contradiction" in [record["reason"] for record in _records(report)]


def test_changed_data_has_a_verdict_of_its_own() -> None:
    def body() -> None:
        _digest(_digest_that(lambda data, _out, _length: _write(data, 0)), Buffer(), 32)

    report = _reports(_nothing, body)[1]
    (record,) = _records(report)
    assert report.outcome == "failed"
    assert (record["reason"], record["severity"]) == ("wrong_result", "MEDIUM")


def test_the_next_test_has_its_own_finding() -> None:
    for _ in range(2):
        assert _reports(_nothing, _overrun, _nothing)[1].outcome == "failed"


def test_an_overrun_in_the_setup_or_the_end_fails_the_test() -> None:
    assert "failed" in [report.outcome for report in _reports(_overrun, _nothing, _nothing)]
    assert "failed" in [report.outcome for report in _reports(_nothing, _nothing, _overrun)]


# -- probe processes ----------------------------------------------------------------------


def test_a_probe_tells_its_parent(capsys: pytest.CaptureFixture[str]) -> None:
    red_zones.tell_parent()
    print("CKR:0x0")
    _overrun()
    _overrun()
    assert not red_zones.take_findings()
    said = capsys.readouterr().out
    red_zones.forget_everything()
    assert red_zones.take_from_probe(said).split() == ["CKR:0x0"]
    assert "byte 1 behind it" in _found().text


def test_the_runner_takes_the_lines_out(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(runner, "_test_file", "test_a.py")
    monkeypatch.setattr(runner, "_test_timeout", None)
    line = red_zones.LINE + json.dumps(
        ["C_Digest", None, "wrote", "argument 4", "C_Digest wrote", 0]
    )
    result = run_probe("_echo", {"module_path": "m.so", "marker": f"before\n{line}\nafter"})
    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines()[:2] == ["ECHO_MARKER:before", "after"]
    assert _found().text == "C_Digest wrote"
