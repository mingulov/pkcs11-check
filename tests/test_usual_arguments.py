"""Usual arguments are recognised in less time, and what a module does is judged as before.

`look_at_usual` of `red_zones` is the short form of its `look_at`. First each mistake of a module
by itself: it is found with the short form too. Then the same module makes the same mistakes at
random, once with the short form and once without it, and all that is seen must be the same.
"""

from __future__ import annotations

import ctypes
import os
import random
from collections.abc import Callable, Iterator
from contextlib import nullcontext
from typing import Any

import pytest

from pkcs11_check.raw import call_checks, forbidden_pages, known_state, metadata_std, red_zones
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.api import _FUNCTION_TYPES
from pkcs11_check.raw.argument_roles import _PLANS
from pkcs11_check.raw.call_checks import CallChecks, Check

OK, PENDING = int(ck.CKR_OK), int(ck.CKR_PENDING)
SESSION = 7
#: Of six calls each, for every function.
STORIES = int(os.environ.get("STORIES", "20"))
#: Of the others the module gets the memory of the caller, or nothing that is looked at.
_SIMPLE = sorted(name for name, plan in _PLANS.items() if plan.is_simple and not plan.why_not)


@pytest.fixture(autouse=True, params=["zones", "pages"])
def _pages(request: pytest.FixtureRequest) -> Iterator[bool]:
    """Whether the data for the module lies next to pages that nobody may touch."""
    if request.param == "pages":
        if why := forbidden_pages.why_not():
            pytest.skip(why)
        red_zones.watch_memory()
    yield request.param == "pages"
    known_state.forget_everything()
    red_zones.forget_everything()


@pytest.fixture
def usual(monkeypatch: pytest.MonkeyPatch) -> list[bool]:
    """What the short form says of each call."""
    answers: list[bool] = []
    look_at_usual = red_zones._Call.look_at_usual

    def noted(*args: Any) -> bool:
        answers.append(look_at_usual(*args))
        return answers[-1]

    monkeypatch.setattr(red_zones._Call, "look_at_usual", noted)
    return answers


# -- each mistake by itself ---------------------------------------------------------------

#: The module gets the addresses of the 16 bytes of data, of the room for 16 bytes, and of its
#: length.
_Mistake = Callable[[int, int, int], object]
#: In one of them the data is directly behind a forbidden page, in the others in front of one.
CALLS = red_zones._START_EVERY
DATA, OUT, LENGTH = (
    "argument 2 (CK_BYTE_PTR)",
    "argument 4 (CK_BYTE_PTR)",
    "argument 5 (CK_ULONG_PTR)",
)
#: What the caller has after right calls: its data, its output and the length.
_RIGHT = bytes(range(16)) + bytes(reversed(range(16))) + bytes(ck.CK_ULONG(16))


def _encrypt(*mistakes: _Mistake) -> tuple[list[CallChecks], bytes]:
    """`CALLS` calls of C_EncryptUpdate by a module that makes the next of these mistakes in each.

    What was looked at and found in each call, and what the caller has in the end.
    """
    turns = iter(range(CALLS))

    def encrypt(_session: int, data: Any, _size: int, out: Any, length: Any) -> int:
        ctypes.memmove(out, ctypes.string_at(data, 16)[::-1], 16)
        length[0] = 16
        where = _address(data), _address(out), _address(length)
        mistakes[next(turns) % len(mistakes)](*where)
        return OK

    function = _FUNCTION_TYPES["C_EncryptUpdate"](encrypt)
    data, out, length = (ctypes.c_ubyte * 16)(*range(16)), (ctypes.c_ubyte * 16)(), ck.CK_ULONG()
    with call_checks.observe() as seen:
        for _ in range(CALLS):
            length.value = 16
            args = (SESSION, data, 16, out, ctypes.byref(length))
            assert red_zones.call("C_EncryptUpdate", function, args, None) == OK
        red_zones.take_findings()
    return seen.calls, bytes(data) + bytes(out) + bytes(length)


def _found(calls: list[CallChecks]) -> list[list[tuple[str, str]]]:
    return [[(each.how, each.where) for each in call.findings] for call in calls]


def _nothing(_data: int, _out: int, _length: int) -> None:
    pass


def test_a_right_call_is_looked_at_and_has_no_finding(usual: list[bool], _pages: bool) -> None:
    calls, seen = _encrypt(_nothing)
    assert usual == [True] * CALLS
    done = Check("done")
    of_pages = done if _pages else Check("off")
    checks = {"outputs": done, "inputs": done, "written": of_pages, "neighbours": of_pages}
    assert [call.checks for call in calls] == [checks] * CALLS
    assert _found(calls) == [[]] * CALLS
    assert seen == _RIGHT


@pytest.mark.parametrize("what", [OUT, LENGTH])
@pytest.mark.parametrize("offset", [-40, -1, 0, 39])
def test_a_write_beside_an_output_is_found(what: str, offset: int, usual: list[bool]) -> None:
    def writes(_data: int, out: int, length: int) -> None:
        start, size = (out, 16) if what == OUT else (length, ctypes.sizeof(ck.CK_ULONG))
        ctypes.memset(start + offset + (size if offset >= 0 else 0), 0, 1)

    calls, seen = _encrypt(writes)
    assert usual == [True] * CALLS
    assert _found(calls) == [[("wrote", what)]] * CALLS
    assert (
        f" wrote {'behind' if offset >= 0 else 'in front of'} {what}" in calls[0].findings[0].text
    )
    assert seen == _RIGHT


@pytest.mark.parametrize("offset", [None, 64, 67, 2000, 4095, 4096])
def test_a_byte_behind_a_short_output_in_a_large_buffer(
    offset: int | None, usual: list[bool]
) -> None:
    """The caller sees it there, and nothing else has changed. Behind the buffer it is a finding."""
    wrote: list[int] = []

    def encrypt(_session: int, _data: Any, _size: int, out: Any, length: Any) -> int:
        ctypes.memset(out, 0x5A, 64)
        length[0] = 64
        if offset is not None:
            byte = ctypes.c_ubyte.from_address(_address(out) + offset)
            byte.value ^= 0xFF  # never what was there
            wrote.append(byte.value)
        return OK

    out, length = (ctypes.c_ubyte * 4096)(*b"\x11" * 4096), ck.CK_ULONG(4096)
    args = (SESSION, (ctypes.c_ubyte * 16)(), 16, out, ctypes.byref(length))
    with call_checks.observe() as seen:
        red_zones.call("C_EncryptUpdate", _FUNCTION_TYPES["C_EncryptUpdate"](encrypt), args, None)
        red_zones.take_findings()
    expected = bytearray(b"\x5a" * 64 + b"\x11" * 4032)
    if offset is not None and offset < len(expected):
        expected[offset] = wrote[0]
    assert usual == [True]
    assert bytes(out) == expected and length.value == 64
    assert _found(seen.calls) == [[("wrote", OUT)] if offset == 4096 else []]


@pytest.mark.parametrize("offset", [0, 15])
def test_a_changed_input_is_found(offset: int, usual: list[bool], _pages: bool) -> None:
    def changes(data: int, _out: int, _length: int) -> None:
        memory = (ctypes.c_ubyte * 16).from_address(data)
        memory[offset] ^= 0xFF

    calls, _ = _encrypt(changes)
    assert usual == [True] * CALLS
    assert _found(calls) == [[("changed", DATA)]] * CALLS
    assert f"1 of 16 bytes, the first at offset {offset}" in calls[0].findings[0].text


@pytest.mark.parametrize("offset", [-1, 16, 50])
def test_a_read_beside_an_input_is_found(offset: int, usual: list[bool], _pages: bool) -> None:
    if not _pages:
        pytest.skip("only pages can tell")
    calls, seen = _encrypt(lambda data, _out, _length: ctypes.string_at(data + offset, 1))
    assert usual == [True] * CALLS
    found = _found(calls)
    # On the other side of the data is no page: what is there is in the same one.
    assert found.count([("read", DATA)]) == (1 if offset < 0 else CALLS - 1)
    assert found.count([]) == (CALLS - 1 if offset < 0 else 1)
    assert seen == _RIGHT


@pytest.mark.parametrize("offset", [-1, 16, 50])
def test_a_write_beside_an_input_is_found(offset: int, usual: list[bool], _pages: bool) -> None:
    if not _pages:
        pytest.skip("the module has the data of the caller, and what is beside it is not ours")
    calls, seen = _encrypt(lambda data, _out, _length: ctypes.memset(data + offset, 0xEE, 1))
    assert usual == [True] * CALLS
    assert _found(calls) == [[("wrote", DATA)]] * CALLS
    assert seen == _RIGHT


@pytest.mark.parametrize("how", ["read later", "wrote later"])
def test_a_pointer_that_is_kept_is_found(how: str, usual: list[bool], _pages: bool) -> None:
    if not _pages:
        pytest.skip("only pages can tell")
    kept: list[int] = []

    def uses_it(_data: int, _out: int, _length: int) -> None:
        if how == "read later":
            ctypes.string_at(kept.pop(), 1)
        else:
            ctypes.memset(kept.pop(), 0xEE, 1)

    calls, seen = _encrypt(lambda data, _out, _length: kept.append(data), uses_it)
    assert usual == [True] * CALLS
    assert _found(calls) == [[]] * CALLS
    late = [[(each.how, each.where) for each in call.late] for call in calls]
    assert late == [[], [(how, DATA)]] * (CALLS // 2)
    assert seen == _RIGHT


# -- arguments ----------------------------------------------------------------------------


def _bytes(chance: random.Random, size: int) -> Any:
    return (ctypes.c_ubyte * size)(*chance.randbytes(size))


def _pointer_to(thing: Any) -> Any:
    return ctypes.cast(ctypes.pointer(thing), ctypes.POINTER(ctypes.c_ubyte))


def _size(chance: random.Random) -> int:
    return chance.choice([0, 1, 2, 3, 4, 7, 8, 9, 15, 16, 17, 31, 32, 100, 300, 2000, 4096, 5000])


def _arguments(name: str, chance: random.Random) -> tuple[list[Any], list[Any]]:
    """Arguments for a function as tests give them, and the objects behind them."""
    signature = metadata_std.FUNCTION_SIGNATURES[name]
    plan = _PLANS[name]
    args: list[Any] = [SESSION if i == 0 else 3 for i in range(len(signature))]
    things: list[Any] = []

    def keep(thing: Any) -> Any:
        things.append(thing)
        return thing

    for place, _size_of_it in plan.ones:
        kind = plan.targets[place]
        args[place] = ctypes.byref(keep(kind())) if chance.random() < 0.95 else None
    for place, length, item, by_pointer, _reported in plan.outputs:
        count = _size(chance) // item
        real = count + chance.choice([0, 0, 0, 0, 1, 5, 40, 2000])
        buffer = keep((plan.targets[place] * real)())
        ctypes.memset(buffer, chance.randrange(256), ctypes.sizeof(buffer))
        if chance.random() < 0.05:
            count += 1 + real  # the test declares more than there is
        args[place] = buffer
        if chance.random() < 0.1:
            args[place] = None
        elif chance.random() < 0.05 and real:
            args[place] = ctypes.byref(plan.targets[place].from_buffer(buffer), item)
        elif chance.random() < 0.01:
            args[place] = ctypes.byref(buffer)  # ctypes refuses a pointer to another type
        if not by_pointer:
            args[length] = count
        elif args[length] is not None:
            args[length]._obj.value = count
    for place, at, fixed in plan.inputs:
        size = _size(chance) if fixed is None else fixed
        data = keep(_bytes(chance, size + chance.choice([0, 0, 0, 0, 1, 9])))
        args[place] = data
        if at is not None:
            args[at] = size + (chance.random() < 0.03)
        where = chance.random()
        if where < 0.05:
            args[place] = None
        elif where < 0.1:
            args[place] = _pointer_to(data)
        elif where < 0.13 and plan.outputs and plan.targets[plan.outputs[0].place] is ck.CK_BYTE:
            args[place] = args[plan.outputs[0].place]  # the same buffer in and out
        elif where < 0.15 and at is not None:
            args[at] = ck.CK_ULONG(size)
    for place, kind in enumerate(signature):
        if kind.endswith("_PTR") and place not in plan.targets:
            args[place] = None  # reserved
        elif kind == "CK_NOTIFY":
            args[place] = ck.CK_NOTIFY(0)
    return args, things


# -- a module that makes mistakes -----------------------------------------------------------


def _address(pointer: Any) -> int:
    return ctypes.cast(pointer, ctypes.c_void_p).value or 0


class _Module:
    """Does the same in each run with the same number, as far as the arguments let it.

    It only goes where there is memory: in the objects of the caller, in an arena, where another
    zone or copy is next to a buffer, and in the pages of a pool.
    """

    def __init__(self, seed: int, name: str, things: list[Any]) -> None:
        self.things = [(ctypes.addressof(thing), ctypes.sizeof(thing)) for thing in things]
        self.chance = random.Random(seed)
        self.plan = _PLANS[name]
        self.kept: list[tuple[int, int]] = []
        self.arenas: list[Any] = []

    def _may_go_to(self, address: int, count: int) -> bool:
        places = self.things + [(arena.base, arena.size) for arena in self.arenas]
        for pools in [*forbidden_pages._lent, *forbidden_pages._idle]:
            of_it = (each for each in (pools._small, pools._large) if each is not None)
            places += [(pool._base, len(pool._memory)) for pool in of_it]
        return any(at <= address and address + count <= at + size for at, size in places)

    def __call__(self, *args: Any) -> int:
        chance, plan = self.chance, self.plan
        for address, size in self.kept:
            if chance.random() < 0.5:
                at = address + chance.choice([0, size - 1])
                (self._read if chance.random() < 0.5 else self._change)(at, 1)
        self.kept.clear()
        rv = chance.choice([OK] * 24 + [0x150] * 3 + [0x5] * 3 + [0x30] * 3 + [PENDING])
        mistakes = chance.random() < 0.5
        for place, size in plan.ones:
            value = chance.choice([0, 1, 7])
            if (at := _address(args[place])) and rv == OK:
                ctypes.memset(at, value, size)
            self._sometimes_wrong(at, size, mistakes)
        for place, length, item, by_pointer, reported in plan.outputs:
            at, count = _address(args[place]), args[length]
            if by_pointer:
                count = count[0] if count else 0
            self._answer(at, int(count) * item, item, args[reported] if reported else None, rv)
            self._sometimes_wrong(at, int(count) * item, mistakes)
        for place, given, fixed in plan.inputs:
            at = _address(args[place])
            known = fixed if given is None else int(args[given])
            there = dict(self.things).get(at) if known is None else known
            keeps = chance.random() < 0.15
            if at and there is not None:
                ctypes.string_at(at, there)
                self._sometimes_wrong(at, there, mistakes, is_input=True)
                if there and keeps and self._may_go_to(at, there):
                    self.kept.append((at, there))
        return int(rv)

    def _answer(self, at: int, room: int, item: int, reported: Any, rv: int) -> None:
        chance = self.chance
        says = min(room, chance.choice([room, room, room, room, 0, room // 2, room // 2 + 1]))
        if reported:
            reported[0] = says // item + (chance.random() < 0.03) * 100
        does = says if chance.random() < 0.85 else chance.randrange(says + 1)
        if at and (rv == OK or chance.random() < 0.3) and self._may_go_to(at, does):
            ctypes.memmove(at, random.Random(says).randbytes(does), does)

    def _read(self, address: int, count: int) -> None:
        if self._may_go_to(address, count):
            ctypes.string_at(address, count)

    def _change(self, address: int, count: int) -> None:
        if self._may_go_to(address, count):
            memory = (ctypes.c_ubyte * count).from_address(address)
            for i in range(count):
                memory[i] ^= 0xA5

    def _sometimes_wrong(
        self, at: int, size: int, mistakes: bool, *, is_input: bool = False
    ) -> None:
        chance, count = self.chance, self.chance.choice([1, 2, 40])
        what = chance.randrange(5 if is_input else 2)
        if not at or not mistakes or chance.random() < 0.5:
            return
        if what == 0:
            self._change(at + size, count)
        elif what == 1:
            self._change(at - count, count)
        elif what == 2 and size:
            self._change(at + chance.randrange(size), 1)
        elif what == 3:
            self._read(at + size, count)
        elif what == 4:
            self._read(at - count, count)


# -- with the short form and without it -----------------------------------------------------


class _Story:
    """Some calls of one function, with the same objects at the same addresses each time."""

    def __init__(self, name: str, seed: int) -> None:
        chance = random.Random(seed)
        self.name, self.seed = name, seed
        self.calls = [_arguments(name, chance) for _ in range(6)]
        self.before = [[bytes(thing) for thing in things] for _, things in self.calls]
        self.test_ends = [chance.random() < 0.3 for _ in self.calls]
        #: The test asks what was looked at in this call.
        self.is_observed = [chance.random() < 0.3 for _ in self.calls]

    def tell(self, pages: bool, short: bool, monkeypatch: pytest.MonkeyPatch) -> list[Any]:
        """All that is seen of the calls."""
        red_zones.forget_everything()
        vars(red_zones._local).clear()
        for pools in forbidden_pages._idle:
            pools._small._next = 0
        if pages:
            red_zones.watch_memory()
        for (_, things), contents in zip(self.calls, self.before, strict=True):
            for thing, content in zip(things, contents, strict=True):
                ctypes.memmove(ctypes.addressof(thing), content, len(content))
        name = self.name
        module = _Module(self.seed, name, [each for _, things in self.calls for each in things])
        lay_out = red_zones._lay_out
        seen: list[Any] = []

        def noted_arena(copies: Any) -> Any:
            module.arenas.append(lay_out(copies))
            return module.arenas[-1]

        with monkeypatch.context() as patch:
            patch.setattr(_PLANS[name], "is_simple", short)
            patch.setattr(red_zones, "_lay_out", noted_arena)
            function = _FUNCTION_TYPES[name](module)
            each_call = zip(self.calls, self.test_ends, self.is_observed, strict=True)
            for (args, _), ends, is_observed in each_call:
                observed = call_checks.observe() if is_observed else nullcontext()
                with observed as observation:
                    try:
                        rv: int | str = red_zones.call(name, function, tuple(args), None)
                    except ctypes.ArgumentError as refused:
                        rv = str(refused)
                memory = [[bytes(thing) for thing in things] for _, things in self.calls]
                checks = [each.record() for each in observation.calls] if observation else []
                seen.append([rv, memory, red_zones.take_findings(), checks])
                if ends:
                    red_zones.end_of_test()
        state = red_zones._state
        seen += [dict(state.left_out), dict(state.pending), state.turn, state.fillings]
        return seen


@pytest.mark.parametrize("name", _SIMPLE)
def test_both_forms_see_the_same(
    _pages: bool, name: str, usual: list[bool], monkeypatch: pytest.MonkeyPatch
) -> None:
    findings = 0
    for seed in range(STORIES):
        story = _Story(name, seed)
        with_it = story.tell(_pages, True, monkeypatch)
        calls = len(usual)
        assert with_it == story.tell(_pages, False, monkeypatch), f"story {seed}"
        assert len(usual) == calls
        findings += sum(len(call[2]) for call in with_it[:6])
    assert usual.count(True) > len(usual) // 3, "nearly no arguments were usual"
    plan = _PLANS[name]
    assert findings or not (plan.ones or plan.outputs or plan.inputs)
