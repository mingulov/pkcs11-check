"""A module that reads next to a buffer is found, wherever the buffer is, and a correct one is not.

Each fault stands next to the correct behaviour that looks most like it. The module gets copies,
also of structures that point to other memory, so this is also about every byte of them.
"""

from __future__ import annotations

import ctypes
import os
import sys
import threading
import warnings
from collections import Counter, defaultdict
from collections.abc import Callable, Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812 - existing classification convention
from pkcs11_check import plugin
from pkcs11_check._plugin_report_attach import _record_red_zones
from pkcs11_check.cli import test_cmd
from pkcs11_check.core import changed_pins
from pkcs11_check.raw import draft33, forbidden_pages, known_state, pointer_fields, red_zones
from pkcs11_check.raw import pack_mechanisms as packers
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.api import _FUNCTION_TYPES, RawPKCS11, constant_name
from pkcs11_check.raw.pack import (
    _mech_struct,
    attr_bytes,
    attr_template,
    attr_ulong,
    mech_bytes,
    template,
)
from pkcs11_check.raw.types_std import CK_ATTRIBUTE, CK_ULONG
from pkcs11_check.testcases._probes.runner import run_probe

OK = int(ck.CKR_OK)
SESSION = 7
PAGE = forbidden_pages.PAGE
_ULONG = ctypes.sizeof(CK_ULONG)
_PSS = ctypes.sizeof(ck.CK_RSA_PKCS_PSS_PARAMS)
why_not = forbidden_pages.why_not()
watched = pytest.mark.skipif(bool(why_not), reason=why_not or "it can")


@pytest.fixture(autouse=True)
def _fresh() -> Iterator[None]:
    resets = (C.clear, known_state.forget_everything, red_zones.forget_everything)
    for reset in resets:
        reset()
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


def _bytes(data: bytes) -> Any:
    return (ctypes.c_ubyte * len(data)).from_buffer_copy(data)


#: A module reads so many bytes at an offset of a buffer of this size, or it writes these bytes.
_Read = Callable[[int], list[tuple[int, int | bytes]]]


def _read_all(address: int, size: int, more: _Read) -> bytes:
    content = ctypes.string_at(address, size)
    for offset, what in more(size):
        if isinstance(what, bytes):
            ctypes.memmove(address + offset, what, len(what))
        else:
            ctypes.string_at(address + offset, what)
    return content


# -- what each module reads: the calls that take data for the module -----------------------


def _digest(more: _Read) -> bytes:
    seen = []

    def digest(_session: int, data: Any, size: int, out: Any, out_len: Any) -> int:
        seen.append(_read_all(_address(data), size, more))
        ctypes.memset(out, 0xA5, 32)
        out_len[0] = 32
        return OK

    size = CK_ULONG(32)
    data = _bytes(b"some data")
    out = (ctypes.c_ubyte * 32)()
    assert _module(C_Digest=digest).C_Digest(SESSION, data, 9, out, ctypes.byref(size)) == OK
    return seen[0]


def _login(more: _Read) -> bytes:
    seen = []

    def login(_session: int, _user: int, pin: Any, size: int) -> int:
        seen.append(_read_all(_address(pin), size, more))
        return OK

    assert _module(C_Login=login).C_Login(SESSION, 1, _bytes(b"12345678"), 8) == OK
    return seen[0]


def _label(more: _Read) -> bytes:
    seen = []

    def init_token(_slot: int, _pin: Any, _size: int, label: Any) -> int:
        seen.append(_read_all(_address(label), 32, more))
        return OK

    label = _bytes(b"a token".ljust(32))
    assert _module(C_InitToken=init_token).C_InitToken(0, _bytes(b"1234"), 4, label) == OK
    return seen[0]


def _create(more: _Read, row: int) -> bytes:
    """Read the template itself, or the value in one of its rows."""
    seen = []

    def create(_session: int, rows: Any, count: int, handle: Any) -> int:
        handle[0] = 5
        if row < 0:
            seen.append(_read_all(_address(rows), count * ctypes.sizeof(CK_ATTRIBUTE), more))
        else:
            seen.append(_read_all(rows[row].pValue, rows[row].ulValueLen, more))
        return OK

    given = template(attr_ulong(ck.CKA_CLASS, 4), attr_bytes(ck.CKA_TOKEN, b"\1"))
    handle = CK_ULONG()
    raw = _module(C_CreateObject=create)
    assert raw.C_CreateObject(SESSION, given.array, given.count, ctypes.byref(handle)) == OK
    assert handle.value == 5
    return seen[0]


def _decrypt_init(more: _Read, name: str) -> bytes:
    """Read the parameter of CKM_AES_GCM, or what one of its pointers has."""
    seen = []

    def init(_session: int, mechanism: Any, _key: int) -> int:
        given = mechanism[0]
        parameter = ctypes.cast(given.pParameter, ctypes.POINTER(ck.CK_GCM_PARAMS))[0]
        places = {
            "mechanism": (_address(mechanism), ctypes.sizeof(ck.CK_MECHANISM)),
            "parameter": (given.pParameter, given.ulParameterLen),
            "pIv": (_address(parameter.pIv), parameter.ulIvLen),
            "pAAD": (_address(parameter.pAAD), parameter.ulAADLen),
        }
        seen.append(_read_all(*places[name], more))
        return OK

    mechanism = packers.mech_gcm(ck.CKM_AES_GCM, _NONCE, aad=b"more data")
    raw = _module(C_DecryptInit=init)
    assert raw.C_DecryptInit(SESSION, mechanism.byref(), 1) == OK
    return seen[0]


def _iv(more: _Read) -> bytes:
    seen = []

    def init(_session: int, mechanism: Any, _key: int) -> int:
        seen.append(_read_all(mechanism[0].pParameter, mechanism[0].ulParameterLen, more))
        return OK

    mechanism = mech_bytes(ck.CKM_AES_CBC, bytes(range(16)))
    raw = _module(C_EncryptInit=init)
    assert raw.C_EncryptInit(SESSION, mechanism.byref(), 1) == OK
    return seen[0]


_ROWS, _GCM = 2 * ctypes.sizeof(CK_ATTRIBUTE), ctypes.sizeof(ck.CK_GCM_PARAMS)
_ATTRIBUTES = "argument 2 (CK_ATTRIBUTE_PTR)"
_MECHANISM = "argument 2 (CK_MECHANISM_PTR)"
#: What reads, what the module has to see (None: not told), and how the finding names the place.
_PLACES: dict[str, tuple[Callable[[_Read], bytes], bytes | None, str]] = {
    "data": (_digest, b"some data", "argument 2 (CK_BYTE_PTR), which has 9 bytes"),
    # Reports are published, so nobody is told how long a PIN is.
    "PIN": (_login, b"12345678", "argument 3 (CK_UTF8CHAR_PTR): the application"),
    "label": (_label, b"a token".ljust(32), "argument 4 (CK_UTF8CHAR_PTR), which has 32 bytes"),
    "template": (lambda more: _create(more, -1), None, f"{_ATTRIBUTES}, which has {_ROWS} bytes"),
    "attribute": (
        lambda more: _create(more, 1),
        b"\1",
        f"data that {_ATTRIBUTES} points to for CKA_TOKEN, which has 1 byte:",
    ),
    "mechanism": (lambda more: _decrypt_init(more, "mechanism"), None, f"{_MECHANISM}, which"),
    "parameter": (
        lambda more: _decrypt_init(more, "parameter"),
        None,
        f"data that {_MECHANISM} points to with pParameter, which has {_GCM} bytes",
    ),
    "GCM IV": (
        lambda more: _decrypt_init(more, "pIv"),
        b"twelve bytes",
        f"data that {_MECHANISM} points to with pIv, which has 12 bytes",
    ),
    "AAD": (
        lambda more: _decrypt_init(more, "pAAD"),
        b"more data",
        f"data that {_MECHANISM} points to with pAAD, which has 9 bytes",
    ),
    "CBC IV": (
        _iv,
        bytes(range(16)),
        f"data that {_MECHANISM} points to with pParameter, which has 16 bytes",
    ),
}


def _in_blocks(size: int) -> list[tuple[int, int]]:
    return [(at, 16) for at in range(0, size, 16)]


_BEHIND: dict[str, _Read] = {
    "1 byte": lambda size: [(size, 1)],
    "8 bytes": lambda size: [(size, 8)],
    "64 bytes": lambda size: [(size, 64)],
    "as a CK_ULONG": lambda size: [(size - 1, 8)],
    "a row more": lambda size: [(size, ctypes.sizeof(CK_ATTRIBUTE))],
}


@watched
@pytest.mark.parametrize("read", _BEHIND.values(), ids=_BEHIND)
@pytest.mark.parametrize(("call", "content", "where"), _PLACES.values(), ids=_PLACES)
def test_a_read_behind_is_found(
    call: Callable[[_Read], bytes], content: bytes | None, where: str, read: _Read
) -> None:
    findings = []
    for _ in range(red_zones._START_EVERY):
        seen = call(read)
        assert content is None or seen == content
        red_zones._state.seen.clear()
        findings.append(red_zones.take_findings())
    # Once the buffer is at the other side of its page, where this is not seen.
    assert sorted(map(len, findings)) == [0] + [1] * (red_zones._START_EVERY - 1)
    finding = max(findings)[0]
    assert finding.how == "read" and not finding.outside
    assert f"read behind {where}" in finding.text
    assert "the application may have no memory there" in finding.text


@watched
@pytest.mark.parametrize("count", [1, 8, 64])
@pytest.mark.parametrize(("call", "content", "where"), _PLACES.values(), ids=_PLACES)
def test_a_read_in_front_is_found_now_and_then(
    call: Callable[[_Read], bytes], content: bytes | None, where: str, count: int
) -> None:
    findings = []
    for _ in range(red_zones._START_EVERY):
        call(lambda _size: [(-count, count)])
        findings += red_zones.take_findings()
    (finding,) = findings
    assert f"read in front of {where}" in finding.text


@watched
@pytest.mark.parametrize("bytes_away", [0, 1, 200])
@pytest.mark.parametrize("side", ["in front of", "behind"])
@pytest.mark.parametrize(("call", "content", "where"), _PLACES.values(), ids=_PLACES)
def test_a_write_beside_what_is_only_read_is_always_found(
    call: Callable[[_Read], bytes], content: bytes | None, where: str, side: str, bytes_away: int
) -> None:
    """At one side of a copy is a page that nobody may touch, and at the other the rest of its
    own page. A write is seen in both.
    """

    def beside(size: int) -> list[tuple[int, int | bytes]]:
        return [(size + bytes_away if side == "behind" else -1 - bytes_away, b"Z")]

    for _ in range(2 * red_zones._START_EVERY):
        seen = call(beside)
        assert content is None or seen == content
        red_zones._state.seen.clear()
        (finding,) = red_zones.take_findings()
        assert finding.how == "wrote" and finding.outside
        assert f"wrote {side} {where.split(': the')[0]}" in finding.text
        assert f": byte {bytes_away + 1} {side} it changed" in finding.text


@pytest.mark.parametrize(("call", "content", "where"), _PLACES.values(), ids=_PLACES)
def test_a_module_that_reads_all_of_it_is_right(
    call: Callable[[_Read], bytes], content: bytes | None, where: str
) -> None:
    for _ in range(3 * red_zones._START_EVERY):
        seen = call(lambda size: [(0, size), (size - 1, 1), (size, 0), (0, 1)])
        assert content is None or seen == content
    assert not red_zones.take_findings()


@watched
def test_a_pin_is_no_string() -> None:
    """There is no NUL behind it, so strlen reads more. A module may look for one inside it."""
    libc = ctypes.CDLL(None)
    libc.strlen.argtypes = libc.memchr.argtypes = None
    libc.strlen.argtypes = [ctypes.c_void_p]
    libc.memchr.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_size_t]
    libc.memchr.restype = ctypes.c_void_p

    def login(find: Callable[[int, int], object]) -> Any:
        def function(_session: int, _user: int, pin: Any, size: int) -> int:
            find(_address(pin), size)
            return OK

        return _module(C_Login=function)

    strnlen = login(lambda pin, size: libc.memchr(pin, 0, size))
    strlen = login(lambda pin, _size: libc.strlen(pin))
    for raw, expected in ((strnlen, 0), (strlen, 1)):
        for _ in range(red_zones._START_EVERY):
            raw.C_Login(SESSION, 1, _bytes(b"12345678"), 8)
        assert len(red_zones.take_findings()) == expected


@watched
@pytest.mark.parametrize(("size", "expected"), [(32, 0), (33, 1), (48, 0)])
def test_blocks_of_16_bytes_end_where_the_data_ends(size: int, expected: int) -> None:
    def digest(_session: int, data: Any, size: int, _out: Any, out_len: Any) -> int:
        for offset, count in _in_blocks(size):
            ctypes.string_at(_address(data) + offset, count)
        out_len[0] = 0
        return OK

    raw, length = _module(C_Digest=digest), CK_ULONG(32)
    out = (ctypes.c_ubyte * 32)()
    for _ in range(red_zones._START_EVERY):
        raw.C_Digest(SESSION, _bytes(bytes(size)), size, out, ctypes.byref(length))
        length.value = 32
    assert len(red_zones.take_findings()) == expected


# -- outputs ------------------------------------------------------------------------------


def _output(use: Callable[[int, int], object]) -> bytes:
    def digest(_session: int, _data: Any, _size: int, out: Any, out_len: Any) -> int:
        use(_address(out), out_len[0])
        ctypes.memmove(out, bytes(range(1, 33)), 32)
        out_len[0] = 32
        return OK

    raw, length, out = _module(C_Digest=digest), CK_ULONG(32), (ctypes.c_ubyte * 32)()
    assert raw.C_Digest(SESSION, _bytes(b"abc"), 3, out, ctypes.byref(length)) == OK
    return bytes(out)


def test_an_output_may_be_used_for_the_work() -> None:
    def scratch(out: int, size: int) -> None:
        ctypes.memset(out, 0xA5, size)
        assert ctypes.string_at(out, size) == b"\xa5" * size

    for _ in range(2 * red_zones._START_EVERY):
        assert _output(scratch) == bytes(range(1, 33))
    assert not red_zones.take_findings()


@pytest.mark.parametrize("offset", [-1, -200, 32, 232])
def test_a_write_next_to_an_output_is_found_at_each_side(offset: int) -> None:
    place = f"byte {offset - 31} behind it" if offset > 0 else f"byte {-offset} in front of it"
    for _ in range(red_zones._START_EVERY):
        _output(lambda out, _size: ctypes.memset(out + offset, 0x5A, 1))
        (finding,) = red_zones.take_findings()
        assert finding.outside and place in finding.text
        red_zones._state.seen.clear()


# -- the copies ---------------------------------------------------------------------------


_NONCE, _RANDOM = b"twelve bytes", bytes(range(32))


def _to(thing: Any) -> Any:
    return ctypes.cast(thing, ctypes.c_void_p)


def _key_derivation() -> Any:
    """Arrays of structures that point to more."""
    label, made = _bytes(b"a label"), CK_ULONG()
    inner = template(attr_ulong(ck.CKA_KEY_TYPE, 3), attr_bytes(ck.CKA_ID, b"inner"))
    data = (ck.CK_PRF_DATA_PARAM * 2)()
    data[0].type = ck.CK_SP800_108_ITERATION_VARIABLE
    data[1].type = ck.CK_SP800_108_BYTE_ARRAY
    data[1].pValue, data[1].ulValueLen = ctypes.addressof(label), 7
    keys = (ck.CK_DERIVED_KEY * 1)()
    keys[0].pTemplate = _to(inner.array)
    keys[0].ulAttributeCount = 2
    keys[0].phKey = _to(ctypes.pointer(made))
    params = ck.CK_SP800_108_KDF_PARAMS()
    params.prfType, params.ulNumberOfDataParams = ck.CKM_SHA256_HMAC, 2
    params.pDataParams = _to(data)
    params.ulAdditionalDerivedKeys = 1
    params.pAdditionalDerivedKeys = _to(keys)
    owned = [label, made, data, keys, inner.array, *(each.storage for each in inner.array._parts)]
    return _mech_struct(ck.CKM_SP800_108_COUNTER_KDF, params, "test", owned)


def _encrypted_data() -> Any:
    data = _bytes(bytes(48))
    params = ck.CK_AES_CBC_ENCRYPT_DATA_PARAMS()
    params.pData, params.length = _to(data), 48
    return _mech_struct(ck.CKM_AES_CBC_ENCRYPT_DATA, params, "test", [data])


_MECHANISMS: dict[str, Callable[[], Any]] = {
    "none": lambda: mech_bytes(ck.CKM_AES_KEY_GEN, b""),
    "bytes": lambda: mech_bytes(ck.CKM_AES_CBC, _RANDOM[:16]),
    "GCM": lambda: packers.mech_gcm(ck.CKM_AES_GCM, _NONCE, aad=b"more data"),
    "GCM wrap": lambda: packers.mech_gcm_wrap(ck.CKM_AES_GCM, _NONCE, aad=b"more data"),
    "CCM": lambda: packers.mech_ccm(ck.CKM_AES_CCM, _NONCE, data_len=5, aad=b"more data"),
    "CCM wrap": lambda: packers.mech_ccm_wrap(ck.CKM_AES_CCM, _NONCE, data_len=5, aad=b"more"),
    "ChaCha20": lambda: packers.mech_chacha20(ck.CKM_CHACHA20, _NONCE),
    "Salsa20": lambda: packers.mech_salsa20(ck.CKM_SALSA20, _RANDOM[:8]),
    "Poly1305": lambda: packers.mech_chacha20_poly1305(ck.CKM_CHACHA20_POLY1305, _NONCE, b"aad"),
    "OAEP": lambda: packers.mech_oaep(
        ck.CKM_RSA_PKCS_OAEP, hash_mech=ck.CKM_SHA256, mgf=ck.CKG_MGF1_SHA256, source_data=b"abc"
    ),
    "AES key wrap": lambda: packers.mech_rsa_aes_key_wrap(),
    "ECDH": lambda: packers.mech_ecdh(
        ck.CKM_ECDH1_DERIVE, kdf=ck.CKD_SHA256_KDF, public_data=b"\4" * 65, shared_data=b"abc"
    ),
    "HKDF": lambda: packers.mech_hkdf(
        ck.CKM_HKDF_DERIVE, hash_mech=ck.CKM_SHA256, salt=b"salt", info=b"info!"
    ),
    "EdDSA": lambda: packers.mech_eddsa(ck.CKM_EDDSA, context_data=b"context"),
    "ML-DSA": lambda: packers.mech_sign_context(ck.CKM_ML_DSA, context=b"context"),
    "PBKDF2": lambda: packers.mech_pbkdf2(
        ck.CKM_PKCS5_PBKD2, salt=b"salt", iterations=5, prf=4, password=b"password"
    ),
    "PBE": lambda: packers.mech_pbe(
        ck.CKM_PBE_MD5_DES_CBC, password=b"secret", salt=bytes(8), iteration=9
    ),
    "string": lambda: packers.mech_string_data(ck.CKM_CONCATENATE_BASE_AND_DATA, b"string"),
    "CBC data": _encrypted_data,
    "SP 800-108": _key_derivation,
    "IKE": lambda: packers.mech_ike_prf_derive(
        ck.CKM_IKE_PRF_DERIVE,
        prf_mechanism=ck.CKM_SHA256_HMAC,
        initiator_nonce=b"initiator",
        responder_nonce=b"responder 2",
    ),
    "IKE1": lambda: packers.mech_ike1_prf_derive(
        ck.CKM_IKE1_PRF_DERIVE,
        prf_mechanism=ck.CKM_SHA256_HMAC,
        keygxy_handle=3,
        initiator_cookie=b"initiato",
        responder_cookie=b"responde",
        key_number=1,
    ),
    "IKE2": lambda: packers.mech_ike2_prf_plus_derive(
        ck.CKM_IKE2_PRF_PLUS_DERIVE, prf_mechanism=ck.CKM_SHA256_HMAC, seed_data=b"seeds"
    ),
    "IKE2 several keys": lambda: packers.mech_ike2_prf_multi_key_derive(
        draft33.CKM_IKE2_PRF_MULTI_KEY_DERIVE,
        prf_mechanism=ck.CKM_SHA256_HMAC,
        initiator_nonce=b"initiator",
        responder_nonce=b"responder 2",
        keys=[3, 4, 5],
    ),
    "IKE2 resumed": lambda: packers.mech_ike2_prf_resume_derive(
        draft33.CKM_IKE2_PRF_RESUME_DERIVE,
        prf_mechanism=ck.CKM_SHA256_HMAC,
        initiator_nonce=b"initiator",
        responder_nonce=b"responder 2",
    ),
    "TLS KDF": lambda: packers.mech_tls_kdf(
        ck.CKM_TLS_KDF, ck.CKM_SHA256, b"label", _RANDOM, _RANDOM[::-1], context_data=b"context"
    ),
    "TLS keys": lambda: packers.mech_tls12_key_mat(
        ck.CKM_TLS12_KEY_AND_MAC_DERIVE, _RANDOM, _RANDOM[::-1], ck.CKM_SHA256
    ),
    "TLS master key": lambda: packers.mech_tls12_extended_master_key_derive(
        ck.CKM_TLS12_EXTENDED_MASTER_KEY_DERIVE, ck.CKM_SHA256, b"hash of the session"
    ),
    "TLS PRF": lambda: packers.mech_tls_prf(ck.CKM_TLS_PRF, b"seed", b"label", 16),
    "WTLS keys": lambda: packers.mech_wtls_key_mat(
        ck.CKM_WTLS_SERVER_KEY_AND_MAC_DERIVE, 1, _RANDOM, _RANDOM[:8], iv_size_bits=64
    ),
}


def _pointers(kind: Any, address: int, start: int = 0) -> Iterator[tuple[str, str, int, int]]:
    """The structure, the name and the place of every pointer that is not NULL, and its value.

    From the types alone: `pointer_fields` must not decide what is looked at here.
    """
    if issubclass(kind, ctypes.Array):
        for i in range(kind._length_):
            yield from _pointers(kind._type_, address, start + i * ctypes.sizeof(kind._type_))
    elif issubclass(kind, ctypes.Structure):
        for name, target in (field[:2] for field in kind._fields_):
            at = start + getattr(kind, name).offset
            if issubclass(target, ctypes.Structure):
                yield from _pointers(target, address, at)
            elif issubclass(target, pointer_fields._POINTERS):
                if value := ctypes.c_void_p.from_address(address + at).value:
                    yield kind.__name__, name, at, value


def _same_memory(thing: Any, copy: int, owned: list[Any]) -> Counter[str]:
    """Compare an object of the caller and all it points to with what the module has got."""
    seen = Counter(read=1)
    address, size = ctypes.addressof(thing), ctypes.sizeof(thing)
    there, here = (
        bytearray(ctypes.string_at(address, size)),
        bytearray(ctypes.string_at(copy, size)),
    )
    for structure, name, at, value in _pointers(type(thing), address):
        given = ctypes.c_void_p.from_address(copy + at).value
        assert given
        place = slice(at, at + ctypes.sizeof(ctypes.c_void_p))
        here[place] = there[place] = bytes(ctypes.sizeof(ctypes.c_void_p))
        if (structure, name) in pointer_fields.LEFT_OUT:
            assert given == value, f"{structure}.{name} is an output"
            seen["left out"] += 1
            continue
        assert (given != value) == (not why_not), f"{structure}.{name}"
        (target,) = (each for each in owned if ctypes.addressof(each) == value)
        seen += _same_memory(target, given, owned)
    assert here == there
    return seen


@pytest.mark.parametrize("make", _MECHANISMS.values(), ids=_MECHANISMS)
def test_the_module_gets_all_of_a_parameter(make: Callable[[], Any]) -> None:
    mechanism = make()
    objects = [
        each
        for each in mechanism._keepalive
        if isinstance(each, ctypes._SimpleCData | ctypes.Array | ctypes.Structure)
    ]
    owned = [mechanism.storage, *objects] if mechanism.ck.pParameter else []
    seen = []

    def init(_session: int, given: Any, _key: int) -> int:
        assert (_address(given) != ctypes.addressof(mechanism.ck)) == (not why_not)
        seen.append(_same_memory(mechanism.ck, _address(given), owned))
        return OK

    raw = _module(C_DecryptInit=init)
    for _ in range(red_zones._START_EVERY):
        assert raw.C_DecryptInit(SESSION, mechanism.byref(), 1) == OK
    assert len(seen) == red_zones._START_EVERY
    assert not red_zones.take_findings() and not red_zones.left_out()


def test_the_module_gets_a_template_in_a_template() -> None:
    inner = template(attr_ulong(ck.CKA_KEY_TYPE, 3), attr_bytes(ck.CKA_ID, b"inner"))
    given = template(attr_bytes(ck.CKA_LABEL, b""), attr_template(ck.CKA_WRAP_TEMPLATE, inner))
    seen = []

    def create(_session: int, rows: Any, count: int, _handle: Any) -> int:
        row = rows[1]
        assert (count, row.ulValueLen) == (2, 2 * ctypes.sizeof(CK_ATTRIBUTE))
        array = ctypes.cast(row.pValue, ctypes.POINTER(CK_ATTRIBUTE))
        seen.append([ctypes.string_at(array[i].pValue, array[i].ulValueLen) for i in (0, 1)])
        seen.append([row.pValue, array[1].pValue])
        ctypes.string_at(array[1].pValue + 5, 1)  # one more
        return OK

    raw, handle = _module(C_CreateObject=create), CK_ULONG()
    for _ in range(2):
        raw.C_CreateObject(SESSION, given.array, given.count, ctypes.byref(handle))
    assert seen[0] == [bytes(CK_ULONG(3)), b"inner"]
    findings = red_zones.take_findings()
    if why_not:
        assert not findings
    else:
        assert f"{_ATTRIBUTES} points to for CKA_ID, which has 5 bytes" in findings[0].text


def test_a_changed_copy_changes_the_original() -> None:
    """The test sees what it would see without a copy, and the pointers in it stay."""
    mechanism = packers.mech_gcm(ck.CKM_AES_GCM, _NONCE, aad=b"more data")
    before = bytes(mechanism.ck)

    def init(_session: int, given: Any, _key: int) -> int:
        parameter = ctypes.cast(given[0].pParameter, ctypes.POINTER(ck.CK_GCM_PARAMS))[0]
        ctypes.memset(parameter.pAAD + 1, 0x5A, 1)
        parameter.ulTagBits = 96
        given[0].mechanism = 1
        return OK

    _module(C_DecryptInit=init).C_DecryptInit(SESSION, mechanism.byref(), 1)
    findings = red_zones.take_findings()
    assert {finding.how for finding in findings} == {"changed"}
    # Without the pages nobody looks at what a pointer in the parameter names.
    assert len(findings) == (2 if why_not else 3)
    assert any("pAAD" in finding.text for finding in findings) == (not why_not)
    parameter = mechanism.params
    assert parameter.ulTagBits == 96 and mechanism.ck.mechanism == 1
    assert ctypes.string_at(parameter.pAAD, 9) == b"mZre data"
    assert ctypes.string_at(parameter.pIv, 12) == b"twelve bytes"
    assert bytes(mechanism.ck)[ctypes.sizeof(CK_ULONG) :] == before[ctypes.sizeof(CK_ULONG) :]


# -- what a test does on purpose ----------------------------------------------------------


def test_a_lie_about_a_length_reaches_the_module() -> None:
    """Only the caller's memory has what is behind it, and that is not for us to say."""
    mechanism = packers.mech_gcm(ck.CKM_AES_GCM, _NONCE, aad=b"more data")
    parameter = mechanism.params
    parameter.ulAADLen = 1 << 30
    seen: list[Any] = []

    def init(_session: int, given: Any, _key: int) -> int:
        copy = ctypes.cast(given[0].pParameter, ctypes.POINTER(ck.CK_GCM_PARAMS))[0]
        seen.append((_address(copy.pAAD), copy.ulAADLen, given[0].ulParameterLen))
        return OK

    raw = _module(C_DecryptInit=init)
    raw.C_DecryptInit(SESSION, mechanism.byref(), 1)
    size = ctypes.sizeof(parameter)
    assert seen.pop() == (_address(parameter.pAAD), 1 << 30, size)
    mechanism.ck.ulParameterLen = 1 << 30
    raw.C_DecryptInit(SESSION, mechanism.byref(), 1)
    assert seen.pop()[2] == 1 << 30
    assert not red_zones.take_findings()


def test_a_short_structure_has_what_was_declared() -> None:
    mechanism = packers.mech_gcm(ck.CKM_AES_GCM, _NONCE, aad=b"more data")
    size = ck.CK_GCM_PARAMS.ulIvBits.offset + ctypes.sizeof(CK_ULONG) // 2
    mechanism.ck.ulParameterLen = size
    seen = []

    def init(_session: int, given: Any, _key: int) -> int:
        assert given[0].ulParameterLen == size
        seen.append(ctypes.string_at(given[0].pParameter, size))
        return OK

    _module(C_DecryptInit=init).C_DecryptInit(SESSION, mechanism.byref(), 1)
    assert seen == [ctypes.string_at(mechanism.ck.pParameter, size)]
    assert not red_zones.take_findings()


def test_an_address_that_is_not_ours_reaches_the_module() -> None:
    seen = []

    def create(_session: int, rows: Any, _count: int, _handle: Any) -> int:
        seen.append((rows[0].pValue, rows[1].pValue))
        return OK

    rows = (CK_ATTRIBUTE * 2)()
    rows[0].type, rows[0].pValue, rows[0].ulValueLen = ck.CKA_ID, 8, 16
    rows[1].type, rows[1].pValue, rows[1].ulValueLen = ck.CKA_LABEL, None, 16
    _module(C_CreateObject=create).C_CreateObject(SESSION, rows, 2, ctypes.byref(CK_ULONG()))
    assert seen == [(8, None)]


@pytest.mark.parametrize("mechanism", [ck.CKM_VENDOR_DEFINED | 5, ck.CKM_SKIPJACK_CBC64])
def test_a_parameter_that_may_be_an_output_stays_where_it_is(mechanism: int) -> None:
    given = mech_bytes(mechanism, bytes(24))
    seen = []

    def init(_session: int, copy: Any, _key: int) -> int:
        seen.append(copy[0].pParameter)
        return OK

    _module(C_EncryptInit=init).C_EncryptInit(SESSION, given.byref(), 1)
    assert seen == [given.ck.pParameter]


def test_the_parameter_of_a_message_in_parts_stays_where_it_is() -> None:
    """The tag of C_DecryptMessageNext may come later than the call that gets the parameter."""
    tag, seen = _bytes(bytes(16)), []
    given = ck.CK_GCM_MESSAGE_PARAMS(ulTagBits=128, pTag=_to(tag))

    def begin(_session: int, parameter: Any, _size: int, _aad: Any, _aad_size: int) -> int:
        seen.append(parameter)
        return OK

    raw = _module(C_DecryptMessageBegin=begin)
    size = ctypes.sizeof(given)
    raw.C_DecryptMessageBegin(SESSION, ctypes.byref(given), size, None, 0)
    assert seen == [ctypes.addressof(given)]


# -- sizes, turns and threads -------------------------------------------------------------


@pytest.mark.parametrize("size", [0, 1, PAGE, PAGE + 1, forbidden_pages.LARGEST, 1 << 17])
def test_data_of_each_size_arrives(size: int) -> None:
    data = bytes(i * 7 % 251 for i in range(size))
    seen = []

    def digest(_session: int, given: Any, size: int, _out: Any, out_len: Any) -> int:
        seen.append(ctypes.string_at(_address(given), size))
        ctypes.string_at(_address(given) + size, 1)
        out_len[0] = 0
        return OK

    raw = _module(C_Digest=digest)
    for _ in range(red_zones._START_EVERY + 1):
        length = CK_ULONG(0)
        raw.C_Digest(SESSION, _bytes(data + b"x"), size, _bytes(b"out"), ctypes.byref(length))
    assert set(seen) == {data}
    found = 0 if why_not or size > forbidden_pages.LARGEST else 1
    assert len(red_zones.take_findings()) == found
    if size > forbidden_pages.LARGEST and not why_not:
        assert red_zones.left_out()["C_Digest", "large"]


@watched
def test_a_repeated_test_has_its_buffers_at_the_same_side(monkeypatch: pytest.MonkeyPatch) -> None:
    def sides(test: str) -> list[bool]:
        monkeypatch.setenv("PYTEST_CURRENT_TEST", f"{test} (call)")
        found = []
        for _ in range(20):
            _digest(lambda size: [(size, 1)])
            found.append(bool(red_zones.take_findings()))
            red_zones._state.seen.clear()
        red_zones.end_of_test()
        return found

    first = sides("src/a/test_x.py::test_one[AES]")
    assert first.count(False) in (2, 3)
    assert sides("other/folder/test_x.py::test_one[AES]") == first
    others = [sides(f"src/a/test_x.py::test_{i}") for i in range(12)]
    assert any(each != first for each in others)


@watched
def test_many_calls_use_the_same_memory() -> None:
    for _ in range(500):
        _digest(lambda _size: [])
    assert len(forbidden_pages._idle) <= 4
    assert not red_zones.take_findings()


@watched
def test_a_module_that_answers_pending_keeps_the_memory() -> None:
    kept = []

    def digest(_session: int, data: Any, _size: int, _out: Any, _out_len: Any) -> int:
        kept.append(_address(data))
        return int(ck.CKR_PENDING)

    before = len(red_zones._given_away)
    data, length = _bytes(b"abc"), CK_ULONG(32)
    raw = _module(C_Digest=digest)
    raw.C_Digest(SESSION, data, 3, (ctypes.c_ubyte * 32)(), ctypes.byref(length))
    assert len(red_zones._given_away) > before
    for _ in range(200):
        _digest(lambda _size: [])
    assert ctypes.string_at(kept[0], 3) == b"abc"
    assert not red_zones.take_findings()


# -- which pointers there are -------------------------------------------------------------


def _structures() -> list[Any]:
    return [
        each
        for each in vars(ck).values()
        if isinstance(each, type)
        and issubclass(each, ctypes.Structure)
        and hasattr(each, "_fields_")
    ]


def test_every_pointer_in_a_structure_is_decided() -> None:
    pointers = {
        (kind.__name__, name)
        for kind in _structures()
        for name, target in (field[:2] for field in kind._fields_)
        if issubclass(target, pointer_fields._POINTERS)
    }
    copied = {
        (kind.__name__, each.name)
        for kind in _structures()
        for each in pointer_fields.pointer_fields(kind)
        if any(field[0] == each.name for field in kind._fields_)
    }
    assert len(pointers) > 90
    left_out = set(pointer_fields.LEFT_OUT)
    assert not copied & left_out, "copied and left out"
    assert not left_out - pointers, "no such field"
    assert copied | left_out == pointers, "decide what each pointer is, see pointer_fields"


def test_the_length_of_a_pointer_is_in_its_structure() -> None:
    for kind in _structures():
        names = {getattr(kind, field[0]).offset: field[0] for field in kind._fields_}
        for name, offset, lengths, size, in_bytes_up_to in pointer_fields.pointer_fields(kind):
            assert offset in names or not hasattr(kind, name)
            assert bool(lengths) != bool(size)
            assert in_bytes_up_to == 0 or "POLY1305" in kind.__name__
            for place, bits in lengths:
                assert bits in (1, 8) or bits % 8 == 0
                if hasattr(kind, name):
                    length = names[place]
                    assert "Len" in length or "Bits" in length or length in _OTHER_LENGTHS
                    in_bits = "Bits" in length or "POLY1305" in kind.__name__ and name == "pNonce"
                    assert (bits == 1) == in_bits


_OTHER_LENGTHS = {
    "length",
    "ulCount",
    "ulAttributeCount",
    "ulNumberOfDataParams",
    "ulAdditionalDerivedKeys",
}


# -- the setting, the probes, the verdict -------------------------------------------------


@pytest.mark.parametrize("wanted", [True, False])
def test_the_setting_decides(
    wanted: bool, monkeypatch: pytest.MonkeyPatch, said: Callable[[], list[str]]
) -> None:
    red_zones.watch_memory(not wanted)
    monkeypatch.setenv("P11TEST_WATCH_MEMORY", str(int(wanted)))
    ends: list[Callable[[], object]] = []
    plugin._use_settings(SimpleNamespace(add_cleanup=ends.append, stash={}))  # type: ignore[arg-type]
    # A probe fills its outputs on every system.
    assert bool(red_zones.environment()) == wanted
    red_zones._stop_watching(OSError(38, "mincore"))
    assert len(said()) == (wanted and not why_not)
    for end in ends:
        end()
    assert not red_zones.environment()


@pytest.mark.parametrize("wanted", [True, False])
def test_reads_have_a_setting_of_their_own(wanted: bool, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("P11TEST_WATCH_READS", str(int(wanted)))
    plugin._use_settings(SimpleNamespace(add_cleanup=lambda _end: None, stash={}))  # type: ignore[arg-type]
    for _ in range(red_zones._START_EVERY):
        _digest(lambda size: [(size, 1)])
    assert [each.how for each in red_zones.take_findings()] == ["read"] * (wanted and not why_not)


@watched
@pytest.mark.parametrize(("call", "content", "where"), _PLACES.values(), ids=_PLACES)
def test_without_reads_each_write_is_still_found(
    call: Callable[[_Read], bytes], content: bytes | None, where: str
) -> None:
    """Another process can read the memory, and no setting for that may hide damage."""
    red_zones.watch_memory(reads=False)
    for offset in (-1, 0):
        for _ in range(2 * red_zones._START_EVERY):
            call(lambda size, at=offset: [(at if at else size, 1)])
            assert not red_zones.take_findings()
            call(lambda size, at=offset: [(at if at else size, b"Z")])
            (finding,) = red_zones.take_findings()
            assert finding.how == "wrote"
            red_zones.end_of_test()


@watched
def test_without_reads_only_a_later_write_is_found() -> None:
    red_zones.watch_memory(reads=False)
    for what, found in ((1, []), (b"Z", ["wrote later"])):
        kept: list[int] = []
        _digest(lambda _size, kept=kept: [(0, 0)])
        raw = _module(
            C_Digest=lambda _s, data, _n, _o, _l, kept=kept: kept.append(_address(data)) or OK,
            C_Logout=lambda _s, kept=kept, what=what: _touch(kept[0], what),
        )
        raw.C_Digest(SESSION, _bytes(b"some data"), 9, None, ctypes.byref(CK_ULONG()))
        raw.C_Logout(SESSION)
        assert [each.how for each in red_zones.take_findings()] == found
        red_zones.end_of_test()


def _touch(address: int, what: int | bytes) -> int:
    _read_all(address, 0, lambda _size: [(0, what)])
    return OK


def test_without_reads_missing_output_is_still_found() -> None:
    red_zones.watch_memory(reads=False)
    out, length = (ctypes.c_ubyte * 32)(), CK_ULONG(32)
    _writes(16, 32).C_Digest(SESSION, _bytes(b"abc"), 3, out, ctypes.byref(length))
    assert [each.how for each in red_zones.take_findings()] == ["not written"]


def test_the_results_say_that_reads_were_not_looked_for(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(test_cmd, "_said_at_the_end", said := [])
    monkeypatch.setattr(forbidden_pages, "why_not", lambda: "")
    assert test_cmd._say_if_reads_are_not_seen(True, reads=False) == {"memory_watch": "writes"}
    assert test_cmd._say_if_reads_are_not_seen(False, reads=False) == {"memory_watch": "off"}
    assert not said


@pytest.mark.parametrize("reads", [True, False])
def test_a_probe_looks_for_the_same(reads: bool) -> None:
    red_zones.watch_memory(reads=reads)
    told = red_zones.environment()
    red_zones.watch_memory(False)
    with pytest.MonkeyPatch.context() as patch:
        for name, value in told.items():
            patch.setenv(name, value)
        red_zones.watch_like_parent()
    for _ in range(red_zones._START_EVERY):
        _digest(lambda size: [(size, 1)])
    assert len(red_zones.take_findings()) == (reads and not why_not)


@pytest.mark.parametrize("wanted", [True, False])
def test_a_probe_does_the_same(wanted: bool) -> None:
    red_zones.watch_memory(wanted)
    result = run_probe("_echo", {"module_path": "m.so", "variable": red_zones.WATCH_ENV})
    assert result.returncode == 0, result.stderr
    assert f"ECHO_VARIABLE:{wanted}" in result.stdout


def test_the_run_says_if_it_cannot_look(monkeypatch: pytest.MonkeyPatch) -> None:
    said: list[str] = []
    monkeypatch.setattr(test_cmd, "_said_at_the_end", said)
    monkeypatch.setattr(forbidden_pages, "why_not", lambda: "")
    assert test_cmd._say_if_reads_are_not_seen(True) == {}
    monkeypatch.setattr(forbidden_pages, "why_not", lambda: "not tried on plan9")
    assert test_cmd._say_if_reads_are_not_seen(False) == {"memory_watch": "off"}
    assert not said
    assert test_cmd._say_if_reads_are_not_seen(True) == {"memory_watch": "writes"}
    assert len(said) == 1 and "not tried on plan9" in said[0]
    assert "Reads and writes next to data and later uses of it were not looked for" in said[0]


@watched
def test_a_read_is_less_severe_than_a_write_and_keeps_the_result() -> None:
    for _ in range(red_zones._START_EVERY):
        _digest(lambda size: [(size, 1)])
        _output(lambda out, _size: ctypes.memset(out + 32, 0x5A, 1))
    _record_red_zones(SimpleNamespace(when="call", outcome="passed"))
    read, write = C.get_records()
    assert (read.outcome, read.severity) == ("fail", "HIGH")
    assert (write.outcome, write.severity) == ("fail", "CRITICAL")
    assert read.operation == "C_Digest" and "read next to argument 2" in read.label
    # So a user can compare. Writes are found without the setting as well.
    assert "P11TEST_WATCH_READS=false" in read.summary
    assert "P11TEST_WATCH" not in write.summary


# -- output that was not written ----------------------------------------------------------


def _writes(count: int, reported: int, rv: int = OK, fill: bool = False) -> Any:
    """C_Digest that writes ``count`` bytes, and reports another number."""

    def digest(_session: int, _data: Any, _size: int, out: Any, out_len: Any) -> int:
        if fill:
            ctypes.memset(out, 0xA5, out_len[0])
        ctypes.memmove(out, bytes(range(1, count + 1)), count)
        out_len[0] = reported
        return rv

    return _module(C_Digest=digest)


def _digest_into(raw: Any, declared: int = 32, room: int = 32) -> bytes:
    out, length = _bytes(b"\xee" * room), CK_ULONG(declared)
    raw.C_Digest(SESSION, _bytes(b"abc"), 3, out, ctypes.byref(length))
    return bytes(out)


_WHERE = "argument 4 (CK_BYTE_PTR)"


@pytest.mark.parametrize(
    ("written", "reported", "says"),
    [
        (0, 32, f"reported 32 bytes of output in {_WHERE} and did not write any of them"),
        (0, 4, "reported 4 bytes of output"),
        (16, 32, "and did not write the last 16 of them"),
        (24, 32, "and did not write the last 8 of them"),
        (0, 0, ""),
        (32, 32, ""),
        (20, 20, ""),
        (3, 3, ""),
    ],
)
def test_output_that_is_missing_is_found(written: int, reported: int, says: str) -> None:
    out = _digest_into(_writes(written, reported))
    # As if there were no pattern: the test compares it with what it had there itself.
    assert out == bytes(range(1, written + 1)) + b"\xee" * (32 - written)
    findings = red_zones.take_findings()
    assert [each.how for each in findings] == (["not written"] if says else [])
    assert not says or says in findings[0].text


@pytest.mark.parametrize(
    ("missing", "says"),
    [
        ([range(24)], "did not write 24 of them, the first at offset 0;"),
        ([range(8)], "did not write 8 of them, the first at offset 0;"),
        ([range(8, 24)], "did not write 16 of them, the first at offset 8;"),
        ([range(3, 11), range(20, 32)], "did not write 20 of them, the first at offset 3;"),
        ([range(7), range(9, 16), range(25, 32)], ""),
    ],
)
def test_output_can_be_missing_anywhere(missing: list[range], says: str) -> None:
    """Eight bytes in a row are equal to the pattern once in 2 ** 64 times, wherever they are."""
    gone = {i for each in missing for i in each}

    def digest(_session: int, _data: Any, _size: int, out: Any, out_len: Any) -> int:
        for i in set(range(32)) - gone:
            out[i] = 1
        out_len[0] = 32
        return OK

    out = _digest_into(_module(C_Digest=digest))
    findings = red_zones.take_findings()
    assert len(findings) == bool(says) and (not says or says in findings[0].text)
    if says:
        assert out == bytes(0xEE if i in gone else 1 for i in range(32))


@pytest.mark.parametrize(
    ("written", "reported", "rv"),
    [
        (0, 32, ck.CKR_FUNCTION_FAILED),
        (7, 32, ck.CKR_DATA_INVALID),
        (0, 64, ck.CKR_BUFFER_TOO_SMALL),
        (0, 64, ck.CKR_OK),  # the length is wrong, and every test looks at that
    ],
)
def test_after_an_error_nothing_has_to_be_there(written: int, reported: int, rv: int) -> None:
    out = _digest_into(_writes(written, reported, int(rv)))
    assert out == bytes(range(1, written + 1)) + b"\xee" * (32 - written)
    assert not red_zones.take_findings()


def test_a_module_may_use_the_rest_of_the_buffer() -> None:
    """The caller sees that too, also behind the declared length."""
    out = _digest_into(_writes(32, 32, fill=True), declared=64, room=80)
    assert out == bytes(range(1, 33)) + b"\xa5" * 32 + b"\xee" * 16
    assert not red_zones.take_findings()


def test_data_in_the_output_buffer_is_not_overwritten() -> None:
    """ "It is OK if pData and pEncryptedData point to the same location." """
    seen = []

    def digest(_session: int, data: Any, size: int, _out: Any, out_len: Any) -> int:
        seen.append(ctypes.string_at(data, size))
        out_len[0] = 32
        return OK

    memory, length = _bytes(b"d" * 32), CK_ULONG(32)
    _module(C_Digest=digest).C_Digest(SESSION, memory, 32, memory, ctypes.byref(length))
    assert seen == [b"d" * 32] == [bytes(memory)]
    assert not red_zones.take_findings()


def test_each_call_has_another_pattern() -> None:
    seen = set()

    def random(_session: int, out: Any, size: int) -> int:
        seen.add(ctypes.string_at(out, size))
        ctypes.memset(out, 0xA5, size)
        return OK

    raw, sizes = _module(C_GenerateRandom=random), [32] * 100 + [1 << 16, (1 << 17) + 5]
    for size in sizes:
        assert raw.C_GenerateRandom(SESSION, _bytes(bytes(size)), size) == OK
    assert len(seen) == len(sizes) and not red_zones.take_findings()
    red_zones.end_of_test()
    before = set(seen)
    raw.C_GenerateRandom(SESSION, _bytes(bytes(32)), 32)
    assert seen == before, "it is the same when a test is repeated"


def test_the_length_may_be_the_one_that_was_asked_for() -> None:
    def random(_session: int, _out: Any, _size: int) -> int:
        return OK

    raw = _module(C_GenerateRandom=random)
    raw.C_GenerateRandom(SESSION, _bytes(bytes(24)), 24)
    (finding,) = red_zones.take_findings()
    assert "reported 24 bytes of output in argument 2 (CK_BYTE_PTR)" in finding.text


@pytest.mark.parametrize("written", [1, 2])
def test_found_objects_are_written(written: int) -> None:
    def find(_session: int, handles: Any, _most: int, count: Any) -> int:
        for i in range(written):
            handles[i] = 5 + i
        count[0] = 2
        return OK

    handles, count = (CK_ULONG * 10)(), CK_ULONG()
    _module(C_FindObjects=find).C_FindObjects(SESSION, handles, 10, ctypes.byref(count))
    assert handles[0] == 5 and handles[2] == 0
    if written == 2:
        assert handles[1] == 6
    if ctypes.sizeof(CK_ULONG) == 8:  # of shorter ones two would have to be missing
        assert handles[1] == (6 if written == 2 else 0)
        assert len(red_zones.take_findings()) == 2 - written


def _read_values(write: Callable[[Any], None], *rows: tuple[int, int], rv: int = OK) -> list[bytes]:
    def get(_session: int, _object: int, given: Any, _count: int) -> int:
        write(given)
        return rv

    buffers = [_bytes(b"\xee" * size) for _, size in rows]
    given = (CK_ATTRIBUTE * len(rows))()
    for row, (kind, size), buffer in zip(given, rows, buffers, strict=True):
        row.type, row.pValue, row.ulValueLen = kind, ctypes.addressof(buffer), size
    given._buffers = buffers
    _module(C_GetAttributeValue=get).C_GetAttributeValue(SESSION, 1, given, len(rows))
    return [bytes(each) for each in buffers]


def test_the_value_of_an_attribute_is_written() -> None:
    def write(given: Any) -> None:
        ctypes.memmove(given[0].pValue, b"label", 5)
        given[0].ulValueLen = 5
        given[2].ulValueLen = ck.CK_UNAVAILABLE_INFORMATION

    values = _read_values(
        write, (ck.CKA_LABEL, 20), (ck.CKA_ID, 20), (ck.CKA_VALUE, 20), (ck.CKA_TOKEN, 1)
    )
    assert values == [b"label" + b"\xee" * 15, b"\xee" * 20, b"\xee" * 20, b"\xee"]
    (finding,) = red_zones.take_findings()
    assert (
        "reported 20 bytes of output in the buffer for CKA_ID and did not write any" in finding.text
    )
    _read_values(lambda _given: None, (ck.CKA_ID, 20), rv=int(ck.CKR_OBJECT_HANDLE_INVALID))
    assert not red_zones.take_findings()


@pytest.mark.parametrize("kind", [ck.CKA_WRAP_TEMPLATE, ck.CKA_VENDOR_DEFINED | 7])
def test_a_value_that_may_be_input_stays_as_it_is(kind: int) -> None:
    seen = []

    def write(given: Any) -> None:
        seen.append(ctypes.string_at(given[0].pValue, 24))

    assert _read_values(write, (kind, 24)) == [b"\xee" * 24] == seen
    assert not red_zones.take_findings()


def test_a_fault_that_the_test_has_seen_is_one_finding() -> None:
    record = {"operation": "C_Digest", "actual": "CKR_OK", "label": "C_Digest:output-not-written"}
    C.record_as("self_contradiction", kind="metadata", **record)
    _digest_into(_writes(0, 32))
    _record_red_zones(SimpleNamespace(when="call", outcome="failed"))
    (only,) = C.get_records()
    assert only.detail is not None and "did not write any of them" in only.detail["output"]
    C.clear()
    _digest_into(_writes(0, 32))
    red_zones.end_of_test()
    _digest_into(_writes(0, 32))
    _record_red_zones(SimpleNamespace(when="call", outcome="passed"))
    (only,) = C.get_records()
    assert (only.outcome, only.severity, only.label) == ("fail", "HIGH", record["label"])


def test_without_the_setting_nothing_is_filled() -> None:
    red_zones.watch_memory(False)
    seen = []

    def digest(_session: int, _data: Any, _size: int, out: Any, out_len: Any) -> int:
        seen.append(ctypes.string_at(out, 32))
        out_len[0] = 32
        return OK

    assert _digest_into(_module(C_Digest=digest)) == b"\xee" * 32 == seen[0]
    assert not red_zones.take_findings()


# -- templates that come again and again --------------------------------------------------

_ROWS = {
    ck.CKA_CLASS: bytes(CK_ULONG(4)),
    ck.CKA_KEY_TYPE: bytes(CK_ULONG(31)),
    ck.CKA_TOKEN: b"\0",
    ck.CKA_ENCRYPT: b"\1",
    ck.CKA_LABEL: b"a label",
    ck.CKA_ID: bytes(range(17)),
    ck.CKA_VALUE: bytes(range(32)),
    ck.CKA_DECRYPT: b"\1",
    ck.CKA_APPLICATION: b"",
}


def _create_often(times: int, use: Callable[[Any], object]) -> Any:
    """Make the same kind of object again and again. Returns the last template."""

    def create(_session: int, rows: Any, count: int, _handle: Any) -> int:
        seen = {
            rows[i].type: ctypes.string_at(rows[i].pValue, rows[i].ulValueLen) for i in range(count)
        }
        assert seen == _ROWS
        use(rows)
        return OK

    raw, handle = _module(C_CreateObject=create), CK_ULONG()
    for _ in range(times):
        given = template(*(attr_bytes(kind, value) for kind, value in _ROWS.items()))
        assert raw.C_CreateObject(SESSION, given.array, given.count, ctypes.byref(handle)) == OK
    return given


def test_the_values_of_a_repeated_template_arrive() -> None:
    _create_often(6 * red_zones._START_EVERY, lambda _rows: None)
    assert not red_zones.take_findings() and not red_zones.left_out()


@watched
@pytest.mark.parametrize("row", range(len(_ROWS)))
def test_each_value_is_still_beside_a_page_now_and_then(row: int) -> None:
    def one_more(rows: Any) -> None:
        ctypes.string_at(rows[row].pValue + rows[row].ulValueLen, 1)

    _create_often(2, one_more)  # one of them may be at the other side of its page
    assert len(red_zones.take_findings()) == 1, "in full the first times"
    _create_often(red_zones._START_EVERY, lambda _rows: None)
    red_zones._state.seen.clear()
    _create_often(2 * red_zones._ALONE, one_more)
    (finding,) = red_zones.take_findings()
    assert f"points to for {constant_name(list(_ROWS)[row], 'CKA_')}, which" in finding.text


@watched
@pytest.mark.parametrize("side", ["in front of", "behind"])
@pytest.mark.parametrize("row", range(len(_ROWS)))
def test_a_write_between_two_values_is_always_found(row: int, side: str) -> None:
    """They share a page, and the module writes into the gap between them."""
    name = constant_name(list(_ROWS)[row], "CKA_")

    def write(rows: Any) -> None:
        at = rows[row].ulValueLen if side == "behind" else -1
        ctypes.memset(rows[row].pValue + at, 0x5A, 1)

    for _ in range(4 * red_zones._START_EVERY):
        _create_often(1, write)
        red_zones._state.seen.clear()
        (finding,) = red_zones.take_findings()
        assert finding.how == "wrote" and "argument 2 (CK_ATTRIBUTE_PTR)" in finding.where
        # The gap in front of the first of them is the rest of the page, which is for all.
        if name in finding.text:
            assert f"wrote {side} data that argument 2" in finding.text
            assert f": byte 1 {side} it changed" in finding.text
        else:
            assert side == "in front of" and "wrote in front of data that" in finding.text


def test_a_changed_value_among_others_changes_the_original() -> None:
    def change(rows: Any) -> None:
        for i in (4, 5):
            ctypes.memset(rows[i].pValue + 1, 0x5A, 1)

    _create_often(red_zones._START_EVERY, lambda _rows: None)
    given = _create_often(1, change)
    values = [ctypes.string_at(row.pValue, row.ulValueLen) for row in given.array[4:6]]
    assert values == [b"aZlabel", b"\0Z" + bytes(range(2, 17))]
    assert {each.how for each in red_zones.take_findings()} == {"changed"}


# -- after the call -----------------------------------------------------------------------


def _keeps(*, copy: bool) -> tuple[Any, list[bytes]]:
    """A module that needs the IV of C_EncryptInit in C_EncryptUpdate, and has it or its address."""
    kept: list[Any] = []
    used = []

    def init(_session: int, mechanism: Any, _key: int) -> int:
        address, size = mechanism[0].pParameter, mechanism[0].ulParameterLen
        kept[:] = [ctypes.string_at(address, size) if copy else (address, size)]
        return OK

    def update(_session: int, _data: Any, _size: int, out: Any, out_len: Any) -> int:
        used.append(kept[0] if copy else ctypes.string_at(*kept[0]))
        ctypes.memset(out, 0xA5, 32)
        out_len[0] = 32
        return OK

    return _module(C_EncryptInit=init, C_EncryptUpdate=update), used


def _encrypt_in_parts(raw: Any) -> None:
    mechanism = mech_bytes(ck.CKM_AES_CBC, _RANDOM[:16])
    raw.C_EncryptInit(SESSION, mechanism.byref(), 1)
    out, length = (ctypes.c_ubyte * 32)(), CK_ULONG(32)
    raw.C_EncryptUpdate(SESSION, _bytes(b"abc"), 3, out, ctypes.byref(length))


@watched
def test_a_pointer_that_is_used_later_is_found() -> None:
    raw, used = _keeps(copy=False)
    _encrypt_in_parts(raw)
    assert used == [bytes(16)], "what was there is gone, as if it had been freed"
    (finding,) = red_zones.take_findings()
    assert (finding.function, finding.how, finding.outside) == (
        "C_EncryptInit",
        "read later",
        False,
    )
    assert finding.mechanism == "CKM_AES_CBC"
    assert finding.text == (
        "C_EncryptInit (CKM_AES_CBC) has returned, and later, at the latest in C_EncryptUpdate, "
        "the module read data that argument 2 (CK_MECHANISM_PTR) points to with pParameter: the "
        "application may have freed it"
    )


def test_a_copy_that_is_used_later_is_right() -> None:
    raw, used = _keeps(copy=True)
    _encrypt_in_parts(raw)
    assert used == [_RANDOM[:16]] and not red_zones.take_findings()


def _later(name: str, give: Callable[[Any], object], find: Callable[..., int]) -> Any:
    """A module that remembers one address of a call, and uses it in calls without pointers."""
    kept: list[int] = []

    def function(*args: Any) -> int:
        if not kept:
            kept.append(find(*args))
        return OK

    def destroy(_session: int, key: int) -> int:
        if key == 1:
            ctypes.string_at(kept[0], 1)
        elif key == 2:
            ctypes.memset(kept[0], 0x5A, 1)
        return OK

    raw = _module(**{name: function, "C_DestroyObject": destroy})
    give(raw)
    return raw


def _give_template(raw: Any) -> None:
    given = template(attr_bytes(ck.CKA_LABEL, b"a label"))
    raw.C_CreateObject(SESSION, given.array, given.count, ctypes.byref(CK_ULONG()))


_KEPT: dict[str, tuple[Any, str]] = {
    "template": (
        ("C_CreateObject", _give_template, lambda _s, rows, _n, _h: _address(rows)),
        f"{_ATTRIBUTES}: the app",
    ),
    "value": (
        ("C_CreateObject", _give_template, lambda _s, rows, _n, _h: rows[0].pValue),
        f"data that {_ATTRIBUTES} points to for CKA_LABEL: the app",
    ),
    "PIN": (
        (
            "C_Login",
            lambda raw: raw.C_Login(SESSION, 1, _bytes(b"1234"), 4),
            lambda _s, _u, pin, _n: _address(pin),
        ),
        "argument 3 (CK_UTF8CHAR_PTR): the app",
    ),
    "data": (
        (
            "C_SeedRandom",
            lambda raw: raw.C_SeedRandom(SESSION, _bytes(b"123"), 3),
            lambda _s, out, _n: _address(out),
        ),
        "argument 2 (CK_BYTE_PTR): the app",
    ),
}


@watched
@pytest.mark.parametrize("calls", [0, 5, 20], ids=["at once", "5 calls later", "20 calls later"])
@pytest.mark.parametrize("access", [1, 2], ids=["read", "write"])
@pytest.mark.parametrize(("kept", "says"), _KEPT.values(), ids=_KEPT)
def test_every_kind_of_buffer_is_watched_after_the_call(
    kept: Any, says: str, access: int, calls: int
) -> None:
    raw = _later(*kept)
    for _ in range(calls):
        _digest(lambda _size: [])
    raw.C_DestroyObject(SESSION, 0)
    assert not red_zones.take_findings()
    raw.C_DestroyObject(SESSION, access)
    raw.C_DestroyObject(SESSION, 0)
    (finding,) = red_zones.take_findings()
    verb = "read" if access == 1 else "wrote to"
    assert f"later the module {verb} {says}" in finding.text
    assert finding.outside == (access == 2)


@watched
def test_a_use_between_two_calls_is_found_at_the_end_of_the_test() -> None:
    addresses: list[int] = []

    def seed(_session: int, data: Any, _size: int) -> int:
        addresses.append(_address(data))
        return int(ck.CKR_FUNCTION_FAILED)

    raw = _module(C_SeedRandom=seed)
    raw.C_SeedRandom(SESSION, _bytes(bytes(8)), 8)
    ctypes.string_at(addresses[0], 1)  # a thread of the module
    (finding,) = red_zones.take_findings()
    assert finding.text.endswith("argument 2 (CK_BYTE_PTR): the application may have freed it")
    red_zones.end_of_test()
    ctypes.memset(addresses[0], 1, 1)
    raw.C_SeedRandom(SESSION, _bytes(bytes(8)), 8)
    (finding,) = red_zones.take_findings()
    assert finding.text.endswith("The first call was in an earlier test")
    assert finding.how == "wrote later"


# -- what must not blame a correct module --------------------------------------------------


def _correct(_session: int, data: Any, size: int, out: Any, out_len: Any) -> int:
    assert ctypes.string_at(_address(data), size) == b"some data"
    ctypes.memset(out, 0xA5, 32)
    out_len[0] = 32
    return OK


def _use(raw: Any) -> None:
    out, length = _bytes(bytes(32)), CK_ULONG(32)
    raw.C_Digest(SESSION, _bytes(b"some data"), 9, out, ctypes.byref(length))
    assert (bytes(out), length.value) == (b"\xa5" * 32, 32)


class _TimeLimitError(Exception):
    """As pytest-timeout raises one in a signal handler."""


@watched
# Python drops an exception in a finalizer, and then the time limit of a test would be lost.
@pytest.mark.filterwarnings("error::pytest.PytestUnraisableExceptionWarning")
def test_an_exception_at_any_moment_blames_nobody(monkeypatch: pytest.MonkeyPatch) -> None:
    """The time limit of a test can end a call between any two steps of the call layer.

    With few regions each of them is soon in use again.
    """
    made: list[forbidden_pages.Pool] = []

    def make(**sizes: int) -> forbidden_pages.Pool:
        made.append(pool(**({"slots": 6} | sizes)))
        return made[-1]

    pool = forbidden_pages.Pool
    monkeypatch.setattr(forbidden_pages, "Pool", make)
    monkeypatch.setattr(forbidden_pages, "_idle", [])
    ours = {red_zones.__file__, forbidden_pages.__file__}
    raw = _module(C_Digest=_correct)
    for _ in range(6):
        _use(raw)
    left = -1

    def step(frame: Any, _event: str, _argument: object) -> Any:
        nonlocal left
        if frame.f_code.co_filename not in ours:
            return None
        left -= 1
        if left == 0:
            raise _TimeLimitError
        return step

    before = sys.gettrace()
    ended = steps = 0
    while ended == steps:
        steps += 1
        left = steps
        sys.settrace(step)
        try:
            _use(raw)
        except _TimeLimitError:
            ended += 1
        finally:
            sys.settrace(before)
        assert not red_zones.take_findings(), f"in the test itself, step {steps}"
        red_zones.end_of_test()
        for _ in range(6):
            _use(raw)
        assert not red_zones.take_findings(), f"in a later test, step {steps}"
    assert steps > 150
    # Only between two steps that hand them over, and not in the many steps of the call itself.
    assert len(made) < steps // 25, "a call that was ended keeps its regions"
    # And what the module does wrong later is still found.
    test_a_pointer_that_is_used_later_is_found()


@watched
def test_nobody_begins_a_call_in_the_memory_that_is_looked_at(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A thread that a test left behind can make calls while the test ends."""
    raw = _module(C_Digest=_correct)
    _use(raw)
    real = forbidden_pages.Pools.take_hits
    looked: list[object] = []

    def look(pools: forbidden_pages.Pools) -> list[forbidden_pages.Hit]:
        other = forbidden_pages.take()
        assert other.pools is not pools
        forbidden_pages.put_back(other)
        thread = threading.Thread(target=_use, args=(raw,))
        thread.start()
        thread.join(30)
        looked.append(pools)
        return real(pools)

    before = set(map(id, forbidden_pages._idle))
    monkeypatch.setattr(forbidden_pages.Pools, "take_hits", look)
    assert not red_zones.take_findings()
    assert looked
    assert before <= set(map(id, forbidden_pages._idle))


def _locks(more: int, then: Callable[[int], object] = lambda _end: None) -> Any:
    """C_Login that locks the PIN in memory, and ``more`` bytes behind it."""
    libc = ctypes.CDLL(None)
    libc.mlock.argtypes = libc.munlock.argtypes = [ctypes.c_void_p, ctypes.c_size_t]

    def login(_session: int, _user: int, pin: Any, size: int) -> int:
        assert libc.mlock(_address(pin), size + more) == 0
        assert libc.munlock(_address(pin), size + more) == 0
        then(_address(pin) + size)
        return OK

    return _module(C_Login=login)


@watched
@pytest.mark.parametrize(
    ("more", "then", "how", "severity", "says"),
    [
        (0, lambda _end: None, None, "", ""),
        # The kernel does not tell these two apart, and the first of them is no fault.
        (PAGE, lambda _end: None, None, "", "counted"),
        (0, lambda end: ctypes.memset(end, 0, 1), None, "", "counted"),
        (0, lambda end: ctypes.memset(end, 1, 1), "wrote", "CRITICAL", "wrote behind {}: byte 1"),
    ],
    ids=["what it got", "a page more", "and writes a zero", "and writes a byte"],
)
def test_a_module_may_lock_the_pin(
    more: int, then: Callable[[int], object], how: str | None, severity: str, says: str
) -> None:
    raw = _locks(more, then)
    for _ in range(red_zones._START_EVERY):
        raw.C_Login(SESSION, 1, _bytes(b"12345678"), 8)
    findings = red_zones.take_findings()
    assert [each.how for each in findings] == ([how] if how else [])
    counted = ("C_Login", "zeros or a lock in the page next to it") in red_zones.left_out()
    assert counted == (says == "counted")
    if how:
        assert says.format("argument 3 (CK_UTF8CHAR_PTR)") in findings[0].text
        assert findings[0].outside == (how == "wrote")
        red_zones._state.findings += findings
        _record_red_zones(SimpleNamespace(when="call", outcome="passed"))
        (record,) = C.get_records()
        assert (record.outcome, record.severity) == ("fail", severity)


_VENDOR = int(ck.CKM_VENDOR_DEFINED) | 5


@pytest.mark.parametrize("wanted", [True, False])
@pytest.mark.parametrize("name", ["C_SignMessage", "C_SignMessageBegin", "C_EncryptMessage"])
@pytest.mark.parametrize("known", [True, False], ids=["a structure", "bytes"])
def test_the_parameter_of_a_message_may_be_an_output(name: str, known: bool, wanted: bool) -> None:
    """ "pParameter may be either an input or an output parameter", and only its vendor knows.

    The vendor may use a structure of the standard, and nothing is known about the key.
    """
    red_zones.watch_memory(wanted)

    def function(_session: int, parameter: Any, size: int, *_rest: Any) -> int:
        ctypes.memset(parameter, 0x77, size)
        return OK

    parameter = ck.CK_GCM_MESSAGE_PARAMS() if known else _bytes(bytes(16))
    kinds = _FUNCTION_TYPES[name]._argtypes_[3:]
    rest = [0 if kind is CK_ULONG else None for kind in kinds]
    args = [SESSION, ctypes.byref(parameter), ctypes.sizeof(parameter), *rest]
    start = f"C_Message{'Encrypt' if 'Encrypt' in name else 'Sign'}Init"
    raw = _module(**{name: function, start: lambda *_args: OK})

    def begin(mechanism: int) -> None:
        assert getattr(raw, start)(SESSION, ctypes.byref(ck.CK_MECHANISM(mechanism)), 99) == OK

    begin(_VENDOR)
    getattr(raw, name)(*args)
    assert bytes(parameter) == b"\x77" * ctypes.sizeof(parameter)
    assert not red_zones.take_findings()
    assert red_zones.left_out()[name, "mechanism"] == 1
    if known:
        begin(int(ck.CKM_AES_GCM))
        ctypes.memset(ctypes.byref(parameter), 0, ctypes.sizeof(parameter))
        getattr(raw, name)(*args)
        assert red_zones.take_findings()[0].how == "changed"


# -- when the system or the module does something unusual ----------------------------------


@pytest.fixture
def said(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Callable[[], list[str]]:
    """What the end of the run would say. And no call may be an error of its test."""
    monkeypatch.setenv(changed_pins.FOLDER_ENV, str(tmp_path / "run"))
    red_zones.watch_memory(True, changed_pins.remark)
    warnings.simplefilter("error")  # pytest sets it back
    return lambda: changed_pins.remarks(tmp_path / "run")


@watched
@pytest.mark.parametrize("refuses", ["mincore", "pagemap"])
def test_a_system_that_no_longer_tells_is_no_error_of_the_test(
    refuses: str, said: Callable[[], list[str]], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A module can close its process, or there is no more memory. Writes are still found."""
    raw = _module(C_Digest=_correct)
    _use(raw)
    if refuses == "mincore":
        for pools in forbidden_pages._idle:
            monkeypatch.setattr(pools._small, "_mincore", lambda *_args: -1)
        _use(raw)
    else:
        monkeypatch.setattr(forbidden_pages, "_PAGEMAP", "/nowhere/pagemap")
        monkeypatch.setattr(forbidden_pages, "_pagemap", None)
        _digest(lambda size: [(size, 1)])
    (text,) = said()
    assert "Reads and writes next to data and later uses of it were not looked for" in text
    assert refuses in text
    _use(raw)
    assert not red_zones.take_findings()
    _output(lambda out, _size: ctypes.memset(out + 32, 0x5A, 1))
    assert "wrote behind argument 4" in red_zones.take_findings()[0].text
    assert len(said()) == 1


@watched
@pytest.mark.parametrize("where", ["take", "take_late_hits"])
def test_a_refusal_before_a_call_or_at_the_end_is_no_error(
    where: str, said: Callable[[], list[str]], monkeypatch: pytest.MonkeyPatch
) -> None:
    def refused(*_args: int) -> None:
        raise OSError(12, "mmap")

    raw = _module(C_Digest=_correct)
    monkeypatch.setattr(forbidden_pages, where, refused)
    _use(raw)
    assert not red_zones.take_findings()
    assert len(said()) == 1 and "mmap" in said()[0]


@watched
@pytest.mark.parametrize("who", ["another", "module", "locked"])
def test_the_end_says_once_that_another_process_read_the_memory(
    who: str, said: Callable[[], list[str]], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Keys and PINs are in this memory. Nobody else reads it if the module has locked it."""
    monkeypatch.setattr(forbidden_pages, "_OTHERS_TAKE_SECONDS", 0.05)
    raw = _module(C_Digest=_correct)
    _use(raw)
    pool = forbidden_pages._idle[-1]._small
    start, size = pool._base, len(pool._memory)
    for _ in range(2):
        if who == "another":
            with open("/proc/self/mem", "rb", buffering=0) as memory:
                os.pread(memory.fileno(), size, start)
        elif who == "module":
            ctypes.string_at(start + 9 * PAGE, 1)
        else:
            forbidden_pages._libc().mlock(ctypes.c_void_p(start), ctypes.c_size_t(size))
        _use(raw)
        red_zones.take_findings()
    told = [line for line in said() if "Another process read the memory" in line]
    assert len(told) == (who == "another")


@watched
def test_without_a_command_the_end_of_pytest_says_it(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv(changed_pins.FOLDER_ENV, raising=False)
    red_zones.watch_memory(True, changed_pins.remark)
    red_zones._stop_watching(OSError(38, "mincore"))
    red_zones._stop_watching(OSError(38, "mincore"))
    red_zones.watch_memory(False)
    said = capsys.readouterr().err
    assert said.count("were not looked for") == 1 and "mincore" in said


@watched
def test_a_large_buffer_is_left_alone_if_there_is_no_memory(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pools = forbidden_pages.Pools()

    def refused(_size: int) -> None:
        raise OSError(12, "mmap")

    monkeypatch.setattr(forbidden_pages, "_new_memory", refused)
    assert pools.place(bytes(PAGE + 1), None, "end") is None
    assert pools.place(bytes(PAGE), None, "end") is not None


def test_a_module_that_always_answers_pending_does_not_use_up_the_memory() -> None:
    """The session is not asynchronous, so nothing says when the memory would be free again."""
    seen = []

    def digest(_session: int, data: Any, _size: int, _out: Any, _out_len: Any) -> int:
        seen.append(_address(data))
        return int(ck.CKR_PENDING)

    raw = _module(C_Digest=digest)
    data, out, length = _bytes(b"abc"), _bytes(bytes(32)), CK_ULONG(32)
    before = len(red_zones._given_away)
    for _ in range(4 * red_zones._MOST_PENDING):
        raw.C_Digest(SESSION, data, 3, out, ctypes.byref(length))
    assert len(red_zones._given_away) - before <= 2 * red_zones._MOST_PENDING
    assert seen[-1] == ctypes.addressof(data)
    assert red_zones.left_out()["C_Digest", "too many answers of CKR_PENDING"]
    assert not red_zones.take_findings()


@pytest.mark.parametrize("kept", [True, False], ids=["known", "a cast of a reference"])
@pytest.mark.parametrize("wanted", [True, False])
def test_a_pointer_that_is_not_aligned_stays_so(wanted: bool, kept: bool) -> None:
    """A test sends such pointers on purpose, and a copy would hide what the module does then."""
    red_zones.watch_memory(wanted)
    seen: list[int] = []

    def init(_session: int, mechanism: Any, _key: int) -> int:
        seen.append(mechanism)
        return OK

    def create(_session: int, rows: Any, _count: int, _handle: Any) -> int:
        seen.append(rows[0].pValue)
        return OK

    def digest(_session: int, data: Any, _size: int, _out: Any, _length: Any) -> int:
        seen.append(_address(data))
        return OK

    storage = _bytes(bytes(ctypes.sizeof(ck.CK_MECHANISM) + 1))

    def behind_one_byte(kind: Any) -> Any:
        if not kept:
            return ctypes.cast(ctypes.byref(storage, 1), kind)
        pointer = ctypes.cast(storage, kind)
        ctypes.c_void_p.from_buffer(pointer).value = ctypes.addressof(storage) + 1
        return pointer

    data, given = behind_one_byte(ck.CK_BYTE_PTR), behind_one_byte(ctypes.POINTER(ck.CK_MECHANISM))
    rows = (CK_ATTRIBUTE * 1)()
    rows[0].type, rows[0].ulValueLen = ck.CKA_VALUE_LEN, ctypes.sizeof(CK_ULONG)
    rows[0].pValue = behind_one_byte(ctypes.c_void_p)
    raw = _module(
        C_EncryptInit=lambda s, m, k: init(s, _address(m), k),
        C_CreateObject=create,
        C_Digest=digest,
    )
    for _ in range(red_zones._START_EVERY):
        raw.C_EncryptInit(SESSION, given, 1)
        raw.C_CreateObject(SESSION, rows, 1, ctypes.byref(CK_ULONG()))
        raw.C_Digest(SESSION, data, 16, None, ctypes.byref(CK_ULONG()))
    assert {each % 8 for each in seen} == {(ctypes.addressof(storage) + 1) % 8}
    assert not red_zones.take_findings()


@watched
@pytest.mark.parametrize("what", ["number", "structure", "bytes"])
def test_a_number_keeps_its_alignment_with_an_odd_length(what: str) -> None:
    """A correct module reads a number there, and that must not be a misaligned one."""
    size = {"number": _ULONG + 1, "structure": _PSS - 1, "bytes": _ULONG + 1}[what]
    places, more = [], 0

    def use(address: int, declared: int) -> int:
        assert declared == size
        places.append(address)
        ctypes.string_at(address, size)
        if more:
            ctypes.memset(address + size + more - 1, 0x5A, 1)
        return OK

    def create(_session: int, rows: Any, _count: int, _handle: Any) -> int:
        return use(rows[0].pValue, rows[0].ulValueLen)

    def sign_init(_session: int, mechanism: Any, _key: int) -> int:
        return use(mechanism[0].pParameter, mechanism[0].ulParameterLen)

    raw = _module(C_CreateObject=create, C_SignInit=sign_init)
    if what == "structure":
        name = "C_SignInit"
        given = packers.mech_pss(
            ck.CKM_RSA_PKCS_PSS, hash_mech=ck.CKM_SHA256, mgf=ck.CKG_MGF1_SHA256, salt_len=32
        )
        given.ck.ulParameterLen = size
        args: list[Any] = [given.byref(), 1]
    else:
        name = "C_CreateObject"
        value = (CK_ULONG * 2)(4) if what == "number" else _bytes(bytes(2 * _ULONG))
        rows = (CK_ATTRIBUTE * 1)()
        rows[0].type, rows[0].ulValueLen = ck.CKA_CLASS, size
        rows[0].pValue = ctypes.cast(value, ctypes.c_void_p)
        args = [rows, 1, ctypes.byref(CK_ULONG())]
    for more in (0, 1, 2, _ULONG):
        for _ in range(red_zones._START_EVERY):
            assert getattr(raw, name)(SESSION, *args) == OK
            red_zones._state.seen.clear()
            texts = [each.text for each in red_zones.take_findings()]
            assert len(texts) == bool(more)
            assert not more or f"has {size} bytes: byte {more} behind it changed" in texts[0]
    is_aligned = [each % _ULONG == 0 for each in places]
    assert all(is_aligned) == (what != "bytes")


def test_a_changed_pointer_in_a_copy_is_one_of_the_caller() -> None:
    """The copy is gone after the call. What the test finds must not lead there."""
    given = mech_bytes(ck.CKM_AES_CBC, bytes(16))
    own = given.ck.pParameter
    values = (CK_ATTRIBUTE * 1)()
    buffer = _bytes(bytes(16))
    values[0].type, values[0].ulValueLen = ck.CKA_ID, 16
    values[0].pValue = ctypes.addressof(buffer)
    values._buffers = [buffer]

    def init(_session: int, mechanism: Any, _key: int) -> int:
        mechanism[0].pParameter += 4
        return OK

    def read(_session: int, _object: int, rows: Any, _count: int) -> int:
        rows[0].pValue += 4
        return OK

    raw = _module(C_DecryptInit=init, C_GetAttributeValue=read)
    raw.C_DecryptInit(SESSION, given.byref(), 1)
    raw.C_GetAttributeValue(SESSION, 1, values, 1)
    assert given.ck.pParameter == own + 4
    assert values[0].pValue == ctypes.addressof(buffer) + 4
    assert {each.how for each in red_zones.take_findings()} >= {"changed"}


@pytest.mark.parametrize(("name", "place"), red_zones._USED_LATER)
def test_what_may_be_used_later_stays_where_it_is(name: str, place: int) -> None:
    seen = []

    def function(*args: Any) -> int:
        seen.append(_address(args[place]))
        return OK

    thing = ck.CK_C_INITIALIZE_ARGS() if name == "C_Initialize" else ck.CK_GCM_MESSAGE_PARAMS()
    arguments: list[Any] = []
    for i, kind in enumerate(_FUNCTION_TYPES[name]._argtypes_):
        if i == place:
            arguments.append(ctypes.byref(thing))
        elif i == place + 1 and name != "C_Initialize":
            arguments.append(ctypes.sizeof(thing))
        else:
            arguments.append(None if hasattr(kind, "contents") or "void" in kind.__name__ else 0)
    getattr(_module(**{name: function}), name)(*arguments)
    assert seen == [ctypes.addressof(thing)]


def test_the_verdict_about_a_later_use() -> None:
    for how, severity in (("read later", "HIGH"), ("wrote later", "CRITICAL")):
        finding = red_zones.Finding("C_Login", None, how, "argument 3", "text", OK)  # type: ignore[arg-type]
        red_zones._add_finding(finding)
        _record_red_zones(SimpleNamespace(when="call", outcome="passed"))
        (record,) = C.get_records()
        C.clear()
        assert (record.outcome, record.severity) == ("fail", severity)
        assert record.label == "C_Login: later use of argument 3" and record.actual_ckr is None
        assert "Sec.5.6.2" in record.spec_ref
