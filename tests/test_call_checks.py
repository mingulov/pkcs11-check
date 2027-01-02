"""What the memory checks did for one call, told to the program that made the call."""

from __future__ import annotations

import ctypes
import json
import mmap
import os
import threading
from collections.abc import Callable, Iterator
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812 - existing classification convention
from pkcs11_check.raw import call_checks, forbidden_pages, known_state, red_zones
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.call_checks import CallChecks, Check
from pkcs11_check.raw.types_std import CK_ULONG
from pkcs11_check.testcases._probes import honeypot
from tests.test_watched_memory import OK, SESSION, _address, _bytes, _module

DONE, OFF, NOTHING = Check("done"), Check("off"), Check("nothing")
_PAGES = DONE if not forbidden_pages.why_not() else OFF
_ALL = {"outputs": DONE, "inputs": DONE, "written": DONE, "neighbours": _PAGES}
watched = pytest.mark.skipif(bool(forbidden_pages.why_not()), reason="reads cannot be watched")


@pytest.fixture(autouse=True)
def _fresh() -> Iterator[None]:
    resets = (C.clear, known_state.forget_everything, red_zones.forget_everything)
    for reset in resets:
        reset()
    red_zones.watch_memory()
    yield
    for reset in resets:
        reset()


_Fault = Callable[[Any, Any], object]


def _nothing(_data: Any, _out: Any) -> None:
    pass


def _digests(*faults: _Fault, rv: int = OK, size: int = 32) -> Any:
    """A module whose C_Digest does the next one of ``faults`` in each call."""
    todo = iter(faults)

    def digest(_session: int, data: Any, _size: int, out: Any, length: Any) -> int:
        ctypes.memset(out, 0xA5, 32)
        length[0] = size
        next(todo, _nothing)(data, out)
        return rv

    return _module(C_Digest=digest, C_Logout=lambda _session: OK)


def _digest(raw: Any, data: Any = None, out: Any = None) -> int:
    given = _bytes(b"some data") if data is None else data
    room = (ctypes.c_ubyte * 32)() if out is None else out
    return int(raw.C_Digest(SESSION, given, 9, room, ctypes.byref(CK_ULONG(32))))


def _one(raw: Any, **changes: Any) -> CallChecks:
    with call_checks.observe() as seen:
        _digest(raw, **changes)
    [call] = seen.calls
    return call


def _writes_behind(_data: Any, out: Any) -> None:
    ctypes.memset(_address(out) + 32, 1, 1)


def _changes_the_input(data: Any, _out: Any) -> None:
    data[0] = 0


def test_a_call_without_a_fault() -> None:
    call = _one(_digests())
    assert (call.number, call.function, call.rv) == (1, "C_Digest", OK)
    assert call.checks == _ALL
    assert call.findings == call.late == ()


def _input_and_bare_output(*, input_first: bool) -> tuple[Any, Any]:
    """An input, and an output of which the call has only the address, side by side."""
    first, second = memory = (ctypes.c_ubyte * 32 * 2)()
    data, out = (first, second) if input_first else (second, first)
    address = ctypes.cast(ctypes.addressof(out), ctypes.POINTER(ctypes.c_ubyte))
    address.kept = memory
    return data, address


def test_an_input_behind_an_output_of_unknown_size_is_left_out() -> None:
    """The module may have been allowed to write there, so nobody can say that it must not."""
    data, address = _input_and_bare_output(input_first=False)
    call = _one(_digests(), data=data, out=address)
    assert call.checks["inputs"] == Check("left out", ("unknown memory",))


def test_two_calls_with_the_same_answer_are_told_apart() -> None:
    """The first was looked at. The second gave an address that only the caller knows."""
    raw = _digests()
    data, address = _input_and_bare_output(input_first=True)
    with call_checks.observe() as seen:
        answers = [_digest(raw), _digest(raw, data=data, out=address)]
    first, second = seen.calls
    assert answers == [first.rv, second.rv] == [OK, OK]
    assert (first.number, second.number) == (1, 2)
    assert first.checks == _ALL
    assert second.checks["outputs"] == Check("partly", ("unknown memory",))  # not the length
    assert second.checks["written"] == Check("left out", ("unknown memory",))
    assert second.checks["inputs"] == DONE


@pytest.mark.parametrize(
    ("fault", "how"), [(_writes_behind, "wrote"), (_changes_the_input, "changed")]
)
def test_a_finding_belongs_to_its_call(fault: _Fault, how: str) -> None:
    raw = _digests(_nothing, fault)
    with call_checks.observe() as seen:
        _digest(raw)
        _digest(raw)
    assert [[each.how for each in call.findings] for call in seen.calls] == [[], [how]]
    assert seen.calls[1].checks == _ALL


def test_a_finding_comes_again_for_each_call_and_once_for_the_test() -> None:
    raw = _digests(_writes_behind, _writes_behind)
    with call_checks.observe() as seen:
        _digest(raw)
        _digest(raw)
    assert [len(call.findings) for call in seen.calls] == [1, 1]
    assert len(red_zones.take_findings()) == 1  # it has not been taken away from the test


def test_the_test_gets_the_same_findings_without_an_observation() -> None:
    texts = []
    for is_observed in (False, True):
        red_zones.end_of_test()
        raw = _digests(_writes_behind)
        if is_observed:
            _one(raw)
        else:
            _digest(raw)
        texts.append([each.text for each in red_zones.take_findings()])
    assert texts[0] == texts[1] != []


@watched
def test_a_later_use_is_not_a_fault_of_the_call_that_shows_it() -> None:
    kept: list[int] = []
    raw = _digests(
        lambda data, _out: kept.append(_address(data)),
        lambda _data, _out: ctypes.string_at(kept[0], 1),
    )
    with call_checks.observe() as seen:
        _digest(raw)
        _digest(raw)
    first, second = seen.calls
    assert first.findings == first.late == second.findings == ()
    assert [each.how for each in second.late] == ["read later"]


@watched
def test_a_reader_from_outside_makes_the_answer_about_neighbours_uncertain() -> None:
    """It hides what the module read, so a program must not trust that there was nothing."""
    _one(_digests())
    pool = forbidden_pages._idle[-1]._small

    call = _one(_digests(lambda _data, _out: _read_by_somebody(pool)))
    assert call.findings == call.late == ()
    assert call.checks["neighbours"] == Check("partly", ("another process read the memory",))
    assert call.checks["outputs"].state == call.checks["written"].state == "done"
    assert _one(_digests()).checks["neighbours"] == Check("done")


def _read_by_somebody(pool: Any) -> None:
    with open("/proc/self/mem", "rb", buffering=0) as memory:
        os.pread(memory.fileno(), len(pool._memory), pool._base)


@watched
@pytest.mark.parametrize("make", [honeypot.demand_zero_region, honeypot.output_region])
def test_a_reader_that_a_very_large_block_attracts_is_over_before_the_call(
    monkeypatch: pytest.MonkeyPatch, make: Any
) -> None:
    """A program on the runners of GitHub reads a process when it asks for 1 GiB or more."""
    _one(_digests())
    pool = forbidden_pages._idle[-1]._small
    readers: list[threading.Timer] = []
    mapped = mmap.mmap

    def attract(number: int, size: int, **options: Any) -> mmap.mmap:
        if size >= 1 << 30 and not readers:
            readers.append(threading.Timer(0.01, _read_by_somebody, [pool]))
            readers[0].start()
        return mapped(number, size, **options)

    monkeypatch.setattr(honeypot, "_honeypot_ptr", None)
    monkeypatch.setattr(honeypot.mmap, "mmap", attract)
    region = make((1 << 32) + 8)
    call = _one(_digests(lambda _data, _out: readers[0].join()))
    assert region is not None
    assert call.checks["neighbours"] == Check("done")


def test_a_check_that_is_switched_off() -> None:
    red_zones.watch_memory(wanted=False)
    assert _one(_digests()).checks == {**_ALL, "written": OFF, "neighbours": OFF}


@pytest.mark.skipif(bool(forbidden_pages.why_not()), reason="this system cannot tell")
def test_reads_that_are_switched_off() -> None:
    red_zones.watch_memory(reads=False)
    checks = _one(_digests()).checks
    assert checks == {**_ALL, "neighbours": Check("partly", ("reads are not looked for",))}


def test_a_call_without_buffers_has_nothing_to_look_at() -> None:
    raw = _digests()
    with call_checks.observe() as seen:
        raw.C_Logout(SESSION)
    assert set(seen.calls[0].checks.values()) == {NOTHING}


def test_a_refused_call_claims_no_output() -> None:
    call = _one(_digests(rv=int(ck.CKR_DEVICE_ERROR)))
    assert (call.rv, call.checks["written"]) == (int(ck.CKR_DEVICE_ERROR), NOTHING)


def test_more_output_than_there_is_room_for_is_not_judged() -> None:
    checks = _one(_digests(size=33)).checks
    assert checks["written"] == Check("left out", ("reported more than there is",))


@pytest.mark.parametrize(
    ("name", "size", "why"),
    [("C_Digest", 3, "too short to judge"), ("C_Decrypt", 32, "the output of a decryption")],
)
def test_output_that_is_never_judged(name: str, size: int, why: str) -> None:
    def works(_session: int, _data: Any, _size: int, out: Any, length: Any) -> int:
        ctypes.memset(out, 0xA5, size)
        length[0] = size
        return OK

    out = (ctypes.c_ubyte * size)()
    with call_checks.observe() as seen:
        call = getattr(_module(**{name: works}), name)
        call(SESSION, _bytes(b"some data"), 9, out, ctypes.byref(CK_ULONG(size)))
    checks = seen.calls[0].checks
    assert checks["written"] == Check("left out", (why,)) and checks["outputs"] == DONE


def test_an_answer_that_is_not_there_yet() -> None:
    """The module may write until the answer comes, so what was seen is not the end."""
    checks = _one(_digests(rv=int(ck.CKR_PENDING))).checks
    assert checks["outputs"] == checks["inputs"] == Check("partly", ("CKR_PENDING",))


def test_a_mechanism_that_nobody_knows() -> None:
    raw = _module(C_SignInit=lambda *_: OK)
    mechanism = ck.CK_MECHANISM(ck.CKM(0x80001234), None, 0)
    with call_checks.observe() as seen:
        raw.C_SignInit(SESSION, ctypes.byref(mechanism), 5)
    assert set(seen.calls[0].checks.values()) <= {Check("left out", ("mechanism",)), OFF}


def test_a_stand_in_of_a_unit_test_is_unknown() -> None:
    raw = _digests()
    raw._funcs["C_Digest"] = lambda *_: OK
    checks = _one(raw).checks
    assert set(checks.values()) == {Check("unknown", ("no function of a library",))}


def test_a_call_that_did_not_come_back_is_unknown() -> None:
    """As in a worker that ends in the call: nobody can say what was found."""
    raw = _digests()

    class _EndsHere(BaseException):
        pass

    def ends(*_args: Any) -> int:
        raise _EndsHere

    raw._funcs["C_Digest"] = ends
    with pytest.raises(_EndsHere), call_checks.observe() as seen:
        _digest(raw)
    [call] = seen.calls
    assert call.rv is None and {each.state for each in call.checks.values()} == {"unknown"}


def test_no_call_and_no_observation() -> None:
    raw = _digests()
    _digest(raw)
    with call_checks.observe() as seen:
        pass
    _digest(raw)
    assert seen.calls == [] and not call_checks.is_observing()


def test_only_the_first_calls_are_kept() -> None:
    raw = _digests()
    with call_checks.observe(most=2) as seen:
        for _ in range(5):
            _digest(raw)
    assert ([call.number for call in seen.calls], seen.not_kept) == ([1, 2], 3)


def test_the_inner_observation_does_not_hide_the_call_from_the_outer_one() -> None:
    raw = _digests()
    with call_checks.observe() as outer:
        _digest(raw)
        with call_checks.observe() as inner:
            _digest(raw)
    assert (len(outer.calls), len(inner.calls)) == (2, 1)
    assert outer.calls[1].checks == inner.calls[0].checks


def test_calls_of_another_thread_are_not_in_it() -> None:
    raw = _digests()
    with call_checks.observe() as seen:
        other = threading.Thread(target=_digest, args=(raw,))
        other.start()
        other.join()
        _digest(raw)
    assert len(seen.calls) == 1


def test_the_record_has_no_value_address_or_handle() -> None:
    data, session = _bytes(b"\x5a" * 9), 0x5EC4E7
    raw = _digests(_writes_behind)
    with call_checks.observe() as seen:
        raw.C_Digest(session, data, 9, (ctypes.c_ubyte * 32)(), ctypes.byref(CK_ULONG(32)))
    record = seen.calls[0].record()
    text = json.dumps(record)
    assert record["checks"]["outputs"] == {"state": "done", "reasons": []}
    assert [each["how"] for each in record["findings"]] == ["wrote"]
    for private in (str(session), str(ctypes.addressof(data)), "5a5a", "ZZZ"):
        assert private not in text


def test_an_observation_makes_no_call_and_changes_no_answer() -> None:
    def run(is_observed: bool) -> tuple[list[int], bytes, dict[str, int]]:
        raw = _digests(_nothing, _writes_behind)
        out = (ctypes.c_ubyte * 32)()
        if is_observed:
            with call_checks.observe():
                answers = [_digest(raw, out=out), _digest(raw)]
        else:
            answers = [_digest(raw, out=out), _digest(raw)]
        return answers, bytes(out), dict(raw._call_log)

    assert run(False) == run(True)
