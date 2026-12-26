"""Two pointers of a call may lead to the same memory, and then the module sees it that way too.

If it writes through one pointer, that must be there when it reads through the other, and no old
byte may come back over it. The call layer cannot give that with copies, so it leaves such a call
alone. Each call here runs twice on the same memory: once without the call layer, which is how it
has to be, and once with it. A module that stays inside the memory it got must have no finding.
"""

from __future__ import annotations

import ctypes
import random
from collections import Counter, defaultdict
from collections.abc import Callable, Iterator
from typing import Any

import pytest

from pkcs11_check.raw import forbidden_pages, known_state, red_zones
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.api import _FUNCTION_TYPES, RawPKCS11
from pkcs11_check.raw.types_std import CK_ATTRIBUTE, CK_ULONG

OK = int(ck.CKR_OK)
ERROR = int(ck.CKR_FUNCTION_FAILED)
SESSION = 7
LARGE = red_zones.LARGEST + 100


@pytest.fixture(autouse=True, params=["zones", "pages"])
def _fresh(request: pytest.FixtureRequest) -> Iterator[None]:
    for reset in (known_state.forget_everything, red_zones.forget_everything):
        reset()
    if request.param == "pages":
        if why := forbidden_pages.why_not():
            pytest.skip(why)
        red_zones.watch_memory()
    yield
    for reset in (known_state.forget_everything, red_zones.forget_everything):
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


def _memory(size: int) -> Any:
    return (ctypes.c_ubyte * size)(*[i * 7 % 251 + 1 for i in range(min(size, 4096))])


def _at(memory: Any, offset: int, kind: Any = ck.CK_BYTE_PTR) -> Any:
    """A pointer into an array, that keeps it alive."""
    pointer = ctypes.cast(memory, kind)
    ctypes.c_void_p.from_buffer(pointer).value = ctypes.addressof(memory) + offset
    return pointer


def _type_of(structure: Any, name: str) -> Any:
    return dict(each[:2] for each in structure._fields_)[name]


def _both(function: Callable[..., int], name: str, memory: list[Any], args: list[Any]) -> None:
    """Call it without and with the call layer. All of the memory is the same after both."""
    raw = _module(**{name: function})
    before = [bytes(each) for each in memory]
    rv = raw._funcs[name](*args)
    right = [bytes(each) for each in memory]
    for each, content in zip(memory, before, strict=True):
        ctypes.memmove(ctypes.addressof(each), content, len(content))
    assert getattr(raw, name)(*args) == rv
    for i, (each, content) in enumerate(zip(memory, right, strict=True)):
        if (now := bytes(each)) != content:
            wrong = [at for at, one in enumerate(now) if one != content[at]]
            was = [at for at in wrong if now[at] == before[i][at]]
            raise AssertionError(f"{len(wrong)} bytes, {len(was)} of them old: {wrong[:40]}")


# -- a message: data, output, its length, the IV and the tag ------------------------------


def _message(
    memory: Any,
    *,
    data: tuple[int, int],
    out: tuple[int, int],
    tag: int,
    iv: int | None = None,
    aad: tuple[int, int] = (0, 0),
    length: Any = None,
    generated: bool = False,
    kept: bool = True,
) -> list[Any]:
    """The arguments of C_EncryptMessage, all at their offset in one piece of memory."""
    parameter = ck.CK_GCM_MESSAGE_PARAMS()
    parameter.ulTagBits = 128
    parameter.ulIvLen = 12
    parameter.ivGenerator = ck.CKG_GENERATE if generated else ck.CKG_NO_GENERATE
    own = (ctypes.c_ubyte * 12)(*range(12))
    parameter._own = own
    base = ctypes.addressof(memory)
    for name, place in (("pIv", iv), ("pTag", tag)):
        where: Any = own if place is None else _at(memory, place)
        setattr(parameter, name, ctypes.cast(where, ctypes.c_void_p))
        if not kept and place is not None:
            setattr(parameter, name, base + place)
    if length is None:
        length = ctypes.pointer(CK_ULONG())
    ctypes.memmove(length, ctypes.byref(CK_ULONG(out[1])), ctypes.sizeof(CK_ULONG))
    return [
        SESSION,
        ctypes.byref(parameter),
        ctypes.sizeof(parameter),
        _at(memory, aad[0]) if aad[1] else None,
        aad[1],
        _at(memory, data[0]),
        data[1],
        _at(memory, out[0]),
        length,
    ]


def _seals(order: str, *, rv: int = OK) -> Callable[..., int]:
    """A correct module. ``order``: what it writes, one after the other."""

    def encrypt(
        _s: int,
        given: Any,
        _n: int,
        aad: Any,
        more: int,
        data: Any,
        size: int,
        out: Any,
        length: Any,
    ) -> int:
        parameter = ctypes.cast(given, ctypes.POINTER(ck.CK_GCM_MESSAGE_PARAMS))[0]
        room = length[0]
        for step in order:
            iv = ctypes.string_at(parameter.pIv, parameter.ulIvLen)
            plain = ctypes.string_at(data, size)
            also = ctypes.string_at(aad, more) if more else b""
            if step == "w":  # works in all of the output
                ctypes.memset(out, 0xFF, room)
            elif step == "o":
                sealed = bytes(one ^ 0x5A ^ iv[0] for one in plain[:64]) + plain[64:]
                ctypes.memmove(out, sealed, size)
            elif step == "t":
                total = sum(plain[:64]) + sum(also)
                ctypes.memset(parameter.pTag, total % 251, parameter.ulTagBits // 8)
            elif step == "i" and parameter.ivGenerator != ck.CKG_NO_GENERATE:
                ctypes.memset(parameter.pIv, 0xEE, parameter.ulIvLen)
            elif step == "l":
                length[0] = size
        return rv

    return encrypt


_MESSAGES: dict[str, dict[str, Any]] = {
    "tag behind the output": {"data": (64, 32), "out": (0, 32), "tag": 32},
    "tag in the output": {"data": (64, 32), "out": (0, 48), "tag": 32},
    "in place, tag behind": {"data": (0, 32), "out": (0, 32), "tag": 32},
    "in place, tag in the output": {"data": (0, 32), "out": (0, 48), "tag": 32},
    "tag at the end of a longer output": {"data": (96, 32), "out": (0, 80), "tag": 64},
    "tag half in the output": {"data": (64, 32), "out": (0, 40), "tag": 32},
    "tag in front": {"data": (64, 32), "out": (16, 40), "tag": 0},
    "tag half in front": {"data": (96, 32), "out": (16, 40), "tag": 8},
    "IV in front, tag behind": {"data": (80, 32), "out": (12, 32), "tag": 44, "iv": 0},
    "IV, output and tag in the output": {"data": (80, 32), "out": (0, 60), "tag": 44, "iv": 48},
    "IV at the start of the output": {"data": (80, 32), "out": (0, 60), "tag": 100, "iv": 0},
    "shifted in place, IV in front": {"data": (12, 32), "out": (0, 60), "tag": 44, "iv": 0},
    "output in front of its data": {"data": (8, 32), "out": (0, 32), "tag": 64},
    "output behind its data": {"data": (0, 32), "out": (8, 32), "tag": 64},
    "tag in the data": {"data": (0, 48), "out": (64, 48), "tag": 32},
    "tag in the additional data": {
        "data": (64, 32),
        "out": (96, 32),
        "tag": 8,
        "aad": (0, 24),
    },
    "additional data in the output": {
        "data": (64, 32),
        "out": (0, 48),
        "tag": 100,
        "aad": (36, 9),
    },
    "additional data in the tag": {
        "data": (64, 32),
        "out": (0, 40),
        "tag": 32,
        "aad": (44, 10),
    },
    "all in the data": {"data": (0, 32), "out": (0, 32), "tag": 16, "iv": 8, "aad": (4, 24)},
    "IV and tag are the same": {"data": (64, 32), "out": (0, 48), "tag": 32, "iv": 32},
}


@pytest.mark.parametrize("kept", [True, False], ids=["known", "a number"])
@pytest.mark.parametrize("generated", [False, True], ids=["own IV", "generated IV"])
@pytest.mark.parametrize("order", ["otl", "tol", "wotl", "iotl", "otil", "ltwo"])
@pytest.mark.parametrize("layout", _MESSAGES.values(), ids=_MESSAGES)
def test_a_message_in_one_piece_of_memory(
    layout: dict[str, Any], order: str, generated: bool, kept: bool
) -> None:
    memory = _memory(200)
    args = _message(memory, **layout, generated=generated, kept=kept)
    iv = args[1]._obj._own
    _both(_seals(order), "C_EncryptMessage", [memory, args[-1].contents, iv], args)
    assert not red_zones.take_findings()


@pytest.mark.parametrize("layout", _MESSAGES.values(), ids=_MESSAGES)
def test_what_was_written_before_an_error_is_there(layout: dict[str, Any]) -> None:
    memory = _memory(200)
    args = _message(memory, **layout)
    _both(_seals("wt", rv=ERROR), "C_EncryptMessage", [memory, args[-1].contents], args)
    assert not red_zones.take_findings()


@pytest.mark.parametrize("tag", [32, LARGE, LARGE - 16, LARGE - 8])
def test_the_tag_of_a_large_message(tag: int) -> None:
    """An output of this size is not copied. The memory behind it is compared, but not the tag."""
    memory, data = _memory(LARGE + 64), _memory(32)
    args = _message(memory, data=(0, 0), out=(0, LARGE), tag=tag)
    args[5:7] = [data, 32]
    _both(_seals("otl"), "C_EncryptMessage", [memory, args[-1].contents], args)
    assert not red_zones.take_findings()


@pytest.mark.parametrize("name", ["C_EncryptMessage", "C_EncryptMessageNext"])
@pytest.mark.parametrize("order", ["otl", "tol", "wotl"])
def test_the_parameter_in_the_output(name: str, order: str) -> None:
    """A parameter of a message in parts may be used later, so the module gets no copy of it."""
    memory = _memory(200)
    args = _message(memory, data=(0, 32), out=(0, 48), tag=32)
    if name.endswith("Next"):
        encrypt = _seals(order)

        def part(s: int, given: Any, n: int, data: Any, size: int, *rest: Any) -> int:
            return encrypt(s, given, n, None, 0, data, size, *rest[:2])

        _both(part, name, [memory], [*args[:3], *args[5:], 0])
    else:
        size = ctypes.sizeof(ck.CK_GCM_MESSAGE_PARAMS)
        ctypes.memmove(ctypes.addressof(memory) + 48, args[1], size)
        args[1] = _at(memory, 48, ctypes.c_void_p)
        args[7:] = [_at(memory, 0), ctypes.pointer(CK_ULONG(48 + size))]
        _both(_seals(order.replace("w", "")), name, [memory], args)
    assert not red_zones.take_findings()


@pytest.mark.parametrize("place", [0, 24, 32, 36, 40, 48], ids=str)
def test_the_length_in_or_next_to_the_output(place: int) -> None:
    memory = _memory(200)
    where = _at(memory, place, ck.CK_ULONG_PTR)
    args = _message(memory, data=(64, 32), out=(0, 40), tag=100, length=where)
    _both(_seals("otl"), "C_EncryptMessage", [memory], args)
    assert not red_zones.take_findings()


def test_the_length_in_a_large_output() -> None:
    memory, data = _memory(LARGE), _memory(32)
    where = _at(memory, 4096, ck.CK_ULONG_PTR)
    args = _message(memory, data=(0, 0), out=(0, LARGE), tag=8192, length=where)
    args[5:7] = [data, 32]
    _both(_seals("wotl"), "C_EncryptMessage", [memory], args)
    assert not red_zones.take_findings()


@pytest.mark.parametrize("seed", range(150))
def test_any_layout(seed: int) -> None:
    """Everything somewhere in 120 bytes. What the module reads must be the same as well."""
    pick = random.Random(seed)
    memory = _memory(120)

    def part(most: int) -> tuple[int, int]:
        size = pick.randint(1, most)
        return pick.randrange(120 - size), size

    length = _at(memory, pick.randrange(14) * 8, ck.CK_ULONG_PTR) if pick.random() < 0.3 else None
    layout: dict[str, Any] = {
        "data": part(40),
        "out": part(60),
        "aad": part(20),
        "tag": pick.randrange(104),
        "iv": pick.randrange(108),
        "length": length,
        "generated": pick.random() < 0.5,
        "kept": pick.random() < 0.7,
    }
    args = _message(memory, **layout)
    steps = [(pick.choice("iotl"), pick.random(), pick.random()) for _ in range(6)]
    seen: list[list[bytes]] = []

    def encrypt(
        _s: int,
        given: Any,
        _n: int,
        aad: Any,
        more: int,
        data: Any,
        size: int,
        out: Any,
        length: Any,
    ) -> int:
        parameter = ctypes.cast(given, ctypes.POINTER(ck.CK_GCM_MESSAGE_PARAMS))[0]
        inputs = [(_address(aad), more), (_address(data), size)]
        inputs.append((parameter.pIv, parameter.ulIvLen))
        outputs = {"o": (_address(out), layout["out"][1]), "t": (parameter.pTag, 16)}
        if layout["generated"]:
            outputs["i"] = parameter.pIv, 12
        read: list[bytes] = []
        for step, one, other in steps:
            read += [ctypes.string_at(*each) for each in inputs]
            if step == "l":
                length[0] = 0
            elif step in outputs:
                start, room = outputs[step]
                first = int(one * room) // 4 * 4
                count = int(other * (room - first)) // 4 * 4 + 4
                # Neither is in the pattern of an output, so it is known what was written. Only one
                # or two bytes between two others are not known, so there are none.
                value = pick.choice([0, 0xFF])
                ctypes.memset(start + first, value, min(count, room - first))
        seen.append(read)
        return ERROR

    state = pick.getstate()
    raw = _module(C_EncryptMessage=encrypt)
    before = bytes(memory)
    raw._funcs["C_EncryptMessage"](*args)
    right = bytes(memory)
    ctypes.memmove(memory, before, len(before))
    pick.setstate(state)
    args[-1].contents.value = layout["out"][1]
    raw.C_EncryptMessage(*args)
    assert bytes(memory) == right
    assert seen[0] == seen[1]
    assert not red_zones.take_findings()


# -- other calls --------------------------------------------------------------------------


def test_a_derived_key_and_the_key_of_the_call_have_one_place() -> None:
    """The handle of a further key goes to the parameter, and the test gives the same variable."""
    handle = CK_ULONG(1)
    more = (ck.CK_DERIVED_KEY * 1)()
    more[0].phKey = ctypes.cast(ctypes.pointer(handle), _type_of(more[0], "phKey"))
    parameter = ck.CK_SP800_108_KDF_PARAMS()
    kind = _type_of(parameter, "pAdditionalDerivedKeys")
    parameter.pAdditionalDerivedKeys = ctypes.cast(more, kind)
    parameter.ulAdditionalDerivedKeys = 1
    mechanism = ck.CK_MECHANISM(ck.CKM_SP800_108_COUNTER_KDF)
    mechanism.pParameter = ctypes.cast(ctypes.pointer(parameter), ctypes.c_void_p)
    mechanism.ulParameterLen = ctypes.sizeof(parameter)

    def derive(_s: int, given: Any, _key: int, _t: Any, _n: int, out: Any) -> int:
        inner = ctypes.cast(given[0].pParameter, ctypes.POINTER(ck.CK_SP800_108_KDF_PARAMS))[0]
        first = ctypes.cast(inner.pAdditionalDerivedKeys, ctypes.POINTER(ck.CK_DERIVED_KEY))[0]
        out[0] = 5
        further = CK_ULONG.from_address(_address(first.phKey))
        assert further.value == 5
        further.value = 6
        return OK

    args = [SESSION, ctypes.byref(mechanism), 1, None, 0, ctypes.byref(handle)]
    _both(derive, "C_DeriveKey", [handle], args)
    assert handle.value == 6
    assert not red_zones.take_findings()


def test_two_keys_with_one_variable() -> None:
    handle = CK_ULONG(1)

    def generate(*args: Any) -> int:
        args[-1][0], args[-2][0] = 5, 6
        assert args[-1][0] == 6
        return OK

    mechanism = ck.CK_MECHANISM(ck.CKM_EC_KEY_PAIR_GEN)
    args = [SESSION, ctypes.byref(mechanism), None, 0, None, 0]
    args += [ctypes.byref(handle), ctypes.byref(handle)]
    _both(generate, "C_GenerateKeyPair", [handle], args)
    assert handle.value == 6


def test_the_handle_in_a_value_of_the_template() -> None:
    """The module clears the handle first, and then reads the class of the object there."""
    handle = CK_ULONG(4)
    rows = (CK_ATTRIBUTE * 1)()
    rows[0].type, rows[0].ulValueLen = ck.CKA_CLASS, ctypes.sizeof(handle)
    rows[0].pValue = ctypes.cast(ctypes.pointer(handle), ctypes.c_void_p)
    seen = []

    def create(_s: int, given: Any, _n: int, out: Any) -> int:
        out[0] = 0
        seen.append(CK_ULONG.from_address(given[0].pValue).value)
        out[0] = 9
        return OK

    _both(create, "C_CreateObject", [handle], [SESSION, rows, 1, ctypes.byref(handle)])
    assert seen == [0, 0] and handle.value == 9
    assert not red_zones.take_findings()


def test_the_iv_in_front_of_a_wrapped_key() -> None:
    memory, length = _memory(60), CK_ULONG(60)
    parameter = ck.CK_GCM_WRAP_PARAMS()
    parameter.pIv = ctypes.cast(_at(memory, 0), _type_of(parameter, "pIv"))
    parameter.ulIvLen, parameter.ulTagBits = 12, 128
    parameter.ivGenerator = ck.CKG_GENERATE
    mechanism = ck.CK_MECHANISM(ck.CKM_AES_GCM)
    mechanism.pParameter = ctypes.cast(ctypes.pointer(parameter), ctypes.c_void_p)
    mechanism.ulParameterLen = ctypes.sizeof(parameter)

    def wrap(_s: int, given: Any, _w: int, _k: int, out: Any, size: Any) -> int:
        inner = ctypes.cast(given[0].pParameter, ctypes.POINTER(ck.CK_GCM_WRAP_PARAMS))[0]
        ctypes.memset(inner.pIv, 0xEE, 12)
        ctypes.memset(_address(out) + 12, 0xDD, 32)
        size[0] = 44
        return OK

    args = [SESSION, ctypes.byref(mechanism), 1, 2, memory, ctypes.byref(length)]
    _both(wrap, "C_WrapKey", [memory, length], args)
    assert not red_zones.take_findings()


# -- the values of attributes -------------------------------------------------------------


def _rows(memory: Any, *places: tuple[int, int, int]) -> Any:
    rows = (CK_ATTRIBUTE * len(places))()
    for row, (kind, place, size) in zip(rows, places, strict=True):
        row.type, row.pValue, row.ulValueLen = kind, ctypes.addressof(memory) + place, size
    rows._buffers = [memory] * len(places)
    return rows


@pytest.mark.parametrize(
    "places",
    [
        [(0, 16), (0, 16)],
        [(0, 8), (0, 32)],
        [(0, 32), (8, 8)],
        [(0, 16), (8, 16)],
        [(0, 16), (16, 16), (32, 16)],
        [(32, 16), (16, 16), (0, 16)],
    ],
    ids=["same", "the second is longer", "inside", "in part", "in a row", "in a row, last first"],
)
def test_values_in_one_buffer(places: list[tuple[int, int]]) -> None:
    memory = _memory(100)
    given = _rows(memory, *[(ck.CKA_ID + i, *each) for i, each in enumerate(places)])

    def read(_s: int, _o: int, rows: Any, count: int) -> int:
        for i in range(count):
            ctypes.memset(rows[i].pValue, 0xFF if i % 2 else 0, rows[i].ulValueLen)
        return OK

    _both(read, "C_GetAttributeValue", [memory, given], [SESSION, 1, given, len(places)])
    assert not red_zones.take_findings()


@pytest.mark.parametrize("too_many", [1, 16, 20])
@pytest.mark.parametrize("first", [0, 1, 2])
@pytest.mark.parametrize("backwards", [False, True])
def test_a_value_that_is_too_long_does_not_bring_back_old_bytes(
    too_many: int, first: int, backwards: bool
) -> None:
    """Each value stands in front of the next. The two others are there as the module wrote them."""
    memory = _memory(100)
    order = [2, 1, 0] if backwards else [0, 1, 2]
    given = _rows(memory, *[(ck.CKA_ID + i, 16 * i, 16) for i in order])

    def read(_s: int, _o: int, rows: Any, count: int) -> int:
        for i in range(count):
            size = 16 + (too_many if i == first else 0)
            ctypes.memset(rows[i].pValue, 0xFF, size)
        return OK

    before = bytes(memory)
    assert _module(C_GetAttributeValue=read).C_GetAttributeValue(SESSION, 1, given, 3) == OK
    end = max(48, 16 * order[first] + 16 + too_many)
    assert bytes(memory) == b"\xff" * end + before[end:]
    assert len(red_zones.take_findings()) == 1


def test_a_value_in_the_template_itself() -> None:
    size = ctypes.sizeof(CK_ATTRIBUTE)
    rows = (CK_ATTRIBUTE * 2)()
    rows[0].type, rows[0].ulValueLen = ck.CKA_ID, size
    rows[0].pValue = ctypes.addressof(rows) + size
    rows[1].type = ck.CKA_LABEL
    rows._buffers = [rows, None]

    def read(_s: int, _o: int, given: Any, _count: int) -> int:
        ctypes.memset(given[0].pValue, 0xFF, size)
        return OK

    _both(read, "C_GetAttributeValue", [rows], [SESSION, 1, rows, 2])


def test_an_inner_template_and_a_value_have_one_buffer() -> None:
    """The module gets the rows of an inner template as they are, so it writes to the original."""
    memory = _memory(32)
    inner = (CK_ATTRIBUTE * 1)()
    inner[0].type, inner[0].ulValueLen = ck.CKA_ID, 16
    inner[0].pValue = ctypes.addressof(memory) + 8
    rows = (CK_ATTRIBUTE * 2)()
    rows[0].type, rows[0].ulValueLen = ck.CKA_LABEL, 32
    rows[0].pValue = ctypes.addressof(memory)
    rows[1].type, rows[1].ulValueLen = ck.CKA_WRAP_TEMPLATE, ctypes.sizeof(inner)
    rows[1].pValue = ctypes.addressof(inner)
    rows._buffers = [memory, inner]

    def read(_s: int, _o: int, given: Any, _count: int) -> int:
        there = CK_ATTRIBUTE.from_address(given[1].pValue)
        ctypes.memset(given[0].pValue, 0xFF, 32)
        ctypes.memset(there.pValue, 0, 16)
        there.ulValueLen = 16
        return OK

    _both(read, "C_GetAttributeValue", [memory, inner, rows], [SESSION, 1, rows, 2])
    assert not red_zones.take_findings()


# -- what the module did not write --------------------------------------------------------


@pytest.mark.parametrize("rv", [OK, ERROR], ids=["OK", "error"])
@pytest.mark.parametrize(
    ("writes", "reported"),
    [
        ([(0, 4), (40, 4)], 0),
        ([(8, 4)], 0),
        ([(0, 8), (30, 34)], 64),
        ([(20, 44)], 64),
        ([(0, 16), (40, 8)], 16),
        ([(0, 16)], 64),
        ([], 64),
    ],
    ids=str,
)
def test_bytes_that_were_not_written_are_those_of_the_caller(
    writes: list[tuple[int, int]], reported: int, rv: int
) -> None:
    """And never the pattern that the module found there, also between two parts that it wrote."""
    out, data, length = _memory(64), _memory(8), CK_ULONG(64)

    def digest(_s: int, _data: Any, _n: int, given: Any, size: Any) -> int:
        for start, count in writes:
            ctypes.memset(_address(given) + start, 0, count)
        size[0] = reported
        return rv

    _both(digest, "C_Digest", [out, length], [SESSION, data, 8, out, ctypes.byref(length)])


def test_memory_that_somebody_else_changed_stays_changed() -> None:
    """Another thread, or a pointer that only the vendor of a mechanism knows."""
    out, data, length = _memory(64), _memory(8), CK_ULONG(64)
    base = ctypes.addressof(out)

    def digest(_s: int, _data: Any, _n: int, given: Any, size: Any) -> int:
        ctypes.memset(given, 0, 20)
        ctypes.memset(base + 32, 0xFF, 32)
        size[0] = 20
        return OK

    raw = _module(C_Digest=digest)
    before = bytes(out)
    assert raw.C_Digest(SESSION, data, 8, out, ctypes.byref(length)) == OK
    assert bytes(out) == bytes(20) + before[20:32] + b"\xff" * 32


@pytest.mark.parametrize("shared", [True, False], ids=["one piece of memory", "two"])
def test_a_call_that_is_left_alone_is_counted(shared: bool) -> None:
    """A write behind its output is not seen then, but it is if nothing else is in that memory."""

    def encrypt(_s: int, _data: Any, size: int, out: Any, length: Any) -> int:
        ctypes.memset(out, 0xFF, size + 1)
        length[0] = size
        return OK

    out, length = _memory(64), CK_ULONG(32)
    data = _at(out, 16) if shared else _memory(32)
    raw = _module(C_Encrypt=encrypt)
    assert raw.C_Encrypt(SESSION, data, 32, out, ctypes.byref(length)) == OK
    assert bytes(out)[:34] == b"\xff" * 33 + bytes(_memory(64))[33:34]
    assert len(red_zones.take_findings()) == (not shared)
    assert red_zones.left_out() == ({("C_Encrypt", "overlap"): 1} if shared else {})
