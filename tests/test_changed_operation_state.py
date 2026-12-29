# ruff: noqa: N802 - the functions of a module
"""A changed operation state: modules that survive it, and modules that do not."""

from __future__ import annotations

import ctypes
import hashlib
import sys
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.compliance import get_notes
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases._probes import changed_operation_state as probe
from pkcs11_check.testcases._probes.session import ProbeContext
from pkcs11_check.testcases.security import test_changed_operation_state as subject
from tests.test_unnamed_refusals import UNDEFINED, VENDOR, outcome
from tests.test_vendor_code_sites import gives

NO_SKIP_OR_XFAIL = True

INVALID = int(ck.CKR_SAVED_STATE_INVALID)


class Module:
    """Its state is the number of the bytes until now, and the bytes; perhaps with a checksum."""

    def __init__(
        self, fault: str = "", code: int = INVALID, address: int = 0, further_sessions: int = 9999
    ) -> None:
        self.fault, self.code, self.address = fault, code, address
        self.further_sessions = further_sessions
        self.data: dict[int, bytes] = {}
        self.sessions = 0
        self.damaged = False

    def C_OpenSession(self, _slot: int, _flags: int, _a: Any, _n: Any, out: Any) -> int:
        if self.sessions >= self.further_sessions:
            return int(ck.CKR_SESSION_COUNT)
        self.sessions += 1
        out._obj.value = 100 + self.sessions
        return 0

    def C_CloseSession(self, session: int) -> int:
        self.data.pop(session, None)
        return 0

    def C_DigestInit(self, session: int, _mechanism: Any) -> int:
        if session in self.data:
            return int(ck.CKR_OPERATION_ACTIVE)
        self.data[session] = b""
        return 0

    def C_DigestUpdate(self, session: int, data: Any, length: int) -> int:
        if self.fault == "late code" and b"\xff" in self.data[session]:
            return self.code
        self.data[session] += bytes(data[:length])
        return 0

    def C_DigestFinal(self, session: int, out: Any, length: Any) -> int:
        if session not in self.data:
            return int(ck.CKR_OPERATION_NOT_INITIALIZED)
        digest = hashlib.sha256(self.data.pop(session)).digest()
        out[: len(digest)] = digest
        length._obj.value = 32
        if self.damaged and self.fault == "long":
            length._obj.value = 4096
        if self.damaged and self.fault == "writes behind" and len(out) > 70:
            out[70] = 0
        return 0

    def C_Digest(self, session: int, data: Any, length: int, out: Any, room: Any) -> int:
        self.C_DigestUpdate(session, data, length)
        self.C_DigestFinal(session, out, room)
        if self.damaged and self.fault == "stays damaged":
            out[0] ^= 1
        return 0

    def C_GetOperationState(self, session: int, out: Any, length: Any) -> int:
        if self.fault in ("unsaveable", "unsupported"):
            return self.code
        state = self.address.to_bytes(8, "little") + self.data[session]
        state += hashlib.sha256(state).digest()
        if out is not None:
            out[: len(state)] = state
        length._obj.value = len(state)
        return 0

    def C_SetOperationState(self, session: int, state: Any, length: int, *_keys: int) -> int:
        given = bytes(state[:length])
        good = hashlib.sha256(given[:-32]).digest() == given[-32:]
        if not good and self.fault == "":
            return self.code
        self.damaged = self.damaged or not good
        if self.fault == "forgets":
            given = given[:8] + bytes(32)
        self.data[session] = given[8:-32]
        return 0


def _run(module: Module, monkeypatch: pytest.MonkeyPatch, capsys: Any) -> str:
    def run(_probe: str, parameters: dict[str, Any], **_options: Any) -> Any:
        context = ProbeContext(
            raw=module,  # type: ignore[arg-type]
            sh=1,
            slot_id=0,
            cleanup=lambda: None,
            module_path="",
        )
        probe._main(context, parameters)
        return SimpleNamespace(
            returncode=0, stdout=capsys.readouterr().out, stderr="", observation=None
        )

    monkeypatch.setattr(subject, "run_probe", run)
    return _outcome(monkeypatch)


def _outcome(monkeypatch: pytest.MonkeyPatch) -> str:
    monkeypatch.setattr(subject, "skip_unless_mechanism_flag", gives(None))
    monkeypatch.setattr(subject, "check_session_count_refusal", gives(None))
    config = SimpleNamespace(module="module", slot=0, pin=None)
    session = SimpleNamespace(raw=None, slot_id=0)
    test = subject.TestChangedOperationState().test_one_changed_byte
    return outcome(lambda: test(config, session))


@pytest.mark.parametrize(
    ("fault", "code", "wanted"),
    [
        ("", INVALID, "pass"),
        ("", int(ck.CKR_GENERAL_ERROR), "xfail"),
        ("", VENDOR, "xfail"),
        ("", UNDEFINED, "fail"),
        # The changed state is taken, and gives another digest.
        ("no check", 0, "pass"),
        # The state came back unchanged, and the digest is wrong.
        ("forgets", 0, "fail"),
        ("late code", int(ck.CKR_FUNCTION_FAILED), "pass"),
        ("long", 0, "fail"),
        ("writes behind", 0, "fail"),
        ("stays damaged", 0, "fail"),
        ("unsaveable", int(ck.CKR_STATE_UNSAVEABLE), "skip"),
        ("unsupported", int(ck.CKR_FUNCTION_NOT_SUPPORTED), "skip"),
        ("unsupported", int(ck.CKR_FUNCTION_FAILED), "fail"),
    ],
)
def test_the_answers(
    fault: str, code: int, wanted: str, monkeypatch: pytest.MonkeyPatch, capsys: Any
) -> None:
    module = Module(fault, code)
    assert _run(module, monkeypatch, capsys) == wanted


@pytest.mark.parametrize("further_sessions", [0, 3])
@pytest.mark.parametrize(
    ("fault", "code", "wanted"),
    [
        ("", INVALID, "pass"),
        ("no check", 0, "pass"),
        # It leaves the digest active, which must not count against the ordinary digest.
        ("late code", int(ck.CKR_FUNCTION_FAILED), "pass"),
        ("long", 0, "fail"),
        ("stays damaged", 0, "fail"),
    ],
)
def test_a_token_without_a_further_session(
    further_sessions: int,
    fault: str,
    code: int,
    wanted: str,
    monkeypatch: pytest.MonkeyPatch,
    capsys: Any,
) -> None:
    before = len(get_notes())
    module = Module(fault, code, further_sessions=further_sessions)
    assert _run(module, monkeypatch, capsys) == wanted
    assert module.sessions == further_sessions
    assert "the token gave no further session" in str(get_notes()[before:])


@pytest.mark.parametrize(("seconds", "tried"), [(0.001, None), (1.0, 20)])
def test_a_slow_module(
    seconds: float, tried: int | None, monkeypatch: pytest.MonkeyPatch, capsys: Any
) -> None:
    clock = iter(range(10_000))
    monkeypatch.setattr(probe, "time", SimpleNamespace(monotonic=lambda: next(clock) * seconds))
    before = len(get_notes())
    assert _run(Module(), monkeypatch, capsys) == "pass"
    notes = str(get_notes()[before:])
    if tried is None:
        assert "positions were tried" not in notes
    else:
        assert f"only {tried} of 74 positions were tried" in notes


@pytest.mark.parametrize("tried", ["", "TRIED:0:9\n"])
def test_no_position_was_tried(tried: str) -> None:
    assert outcome(lambda: subject.judge(f"STATE:9\n{tried}AFTER:1\n")) == "fail"


def test_the_report_says_that_the_position_may_not_be_the_cause() -> None:
    assert subject._place([]).endswith("byte")
    assert subject._place(["7"]).endswith("(position 7)")
    assert "position 9; the 2 positions tried before it may" in subject._place(["7", "8", "9"])


@pytest.mark.parametrize("returncode", [-11, 124, 3221225477])
def test_a_process_that_ends(returncode: int, monkeypatch: pytest.MonkeyPatch) -> None:
    died = SimpleNamespace(
        returncode=returncode, stdout="STATE:112\nAT:0\nAT:1\n", stderr="", observation=None
    )
    monkeypatch.setattr(subject, "run_probe", gives(died))
    assert _outcome(monkeypatch) == "fail"


def test_a_probe_without_a_result() -> None:
    assert outcome(lambda: subject.judge("STATE:112\nAT:0\n")) == "fail"


_MAPS = """\
00400000-00500000 r-xp 00000000 08:01 1 /usr/bin/python3
55d000000000-55d000021000 rw-p 00000000 00:00 0 [heap]
7f0000000000-7f0000001000 rw-p 00000000 00:00 0
7f0000002000-7f0000003000 r-xp 00000000 08:01 2 /usr/lib/a module.so
"""


@pytest.mark.parametrize(
    ("value", "what"),
    [
        (0x55D000000010, "heap"),
        (0x7F0000000FFF, "other memory"),
        (0x7F0000002000, "a loaded file"),
        # The end of a range, a gap, and a number that may be a count.
        (0x7F0000001000, None),
        (0x7F0000004000, None),
        (0x00400010, None),
    ],
)
@pytest.mark.parametrize("offset", [0, 3, 8])
def test_an_address_in_the_state(value: int, what: str | None, offset: int) -> None:
    state = b"\xee" * offset + value.to_bytes(8, sys.byteorder) + b"\xee" * 9
    found = probe.addresses(state, probe.mapped_ranges(_MAPS))
    assert found == ([(offset, what)] if what else [])


def test_an_address_is_a_note_only() -> None:
    before = len(get_notes())
    assert outcome(lambda: subject.judge("STATE:9\nADDRESS:0:heap\nTRIED:9:9\nAFTER:1\n")) == "pass"
    added = get_notes()[before:]
    assert len(added) == 1
    assert "1 addresses of this process, at the offsets 0 (heap)" in str(added[0])


def test_the_positions() -> None:
    for seed in (0, 1, 12345, 2**32 - 1):
        for length in (0, 1, 2, 200, 384):
            assert sorted(probe.positions(length, seed)) == list(range(length))
        for length in (385, 386, 100_000):
            long = probe.positions(length, seed)
            assert len(long) == len(set(long)) == 384
            assert set(range(128)) < set(long)
            assert max(long) < length
    assert ctypes.sizeof(probe._bytes(b"")) == 1


@pytest.mark.parametrize("seed", [0, 1, 77, 2**32 - 1])
@pytest.mark.parametrize("tried", [10, 25, 100])
def test_the_first_positions_are_spread_over_the_state(seed: int, tried: int) -> None:
    """A slow module gets only these."""
    some = sorted(probe.positions(300, seed)[:tried])
    gaps = [later - earlier for earlier, later in zip([-1, *some], [*some, 300], strict=True)]
    assert max(gaps) <= 3 * 300 / tried
    assert probe.positions(300, seed) != probe.positions(300, seed + 1)


def test_a_high_byte_of_each_address_comes_first() -> None:
    high = 5 if sys.byteorder == "little" else 2
    chosen = probe.positions(5000, 3, [16, 4000])
    assert chosen[:2] == [16 + high, 4000 + high]
    assert len(chosen) == len(set(chosen)) <= 386
