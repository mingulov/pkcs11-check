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

    def __init__(self, fault: str = "", code: int = INVALID, address: int = 0) -> None:
        self.fault, self.code, self.address = fault, code, address
        self.data: dict[int, bytes] = {}
        self.sessions = 0
        self.damaged = False

    def C_OpenSession(self, _slot: int, _flags: int, _a: Any, _n: Any, out: Any) -> int:
        self.sessions += 1
        out._obj.value = 100 + self.sessions
        return 0

    def C_CloseSession(self, session: int) -> int:
        self.data.pop(session, None)
        return 0

    def C_DigestInit(self, session: int, _mechanism: Any) -> int:
        self.data[session] = b""
        return 0

    def C_DigestUpdate(self, session: int, data: Any, length: int) -> int:
        if self.fault == "late code" and b"\xff" in self.data[session]:
            return self.code
        self.data[session] += bytes(data[:length])
        return 0

    def C_DigestFinal(self, session: int, out: Any, length: Any) -> int:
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
        self.data[session] = given[8:-32]
        return 0


def _run(module: Module, monkeypatch: pytest.MonkeyPatch, capsys: Any) -> str:
    def run(*_args: Any, **_options: Any) -> Any:
        context = ProbeContext(
            raw=module,  # type: ignore[arg-type]
            sh=1,
            slot_id=0,
            cleanup=lambda: None,
            module_path="",
        )
        probe._main(context, {})
        return SimpleNamespace(
            returncode=0, stdout=capsys.readouterr().out, stderr="", observation=None
        )

    monkeypatch.setattr(subject, "run_probe", run)
    return _outcome(monkeypatch)


def _outcome(monkeypatch: pytest.MonkeyPatch) -> str:
    monkeypatch.setattr(subject, "skip_unless_mechanism_flag", gives(None))
    config = SimpleNamespace(module="module", slot=0, pin=None)
    test = subject.TestChangedOperationState().test_one_changed_byte
    return outcome(lambda: test(config, None))


@pytest.mark.parametrize(
    ("fault", "code", "wanted"),
    [
        ("", INVALID, "pass"),
        ("", int(ck.CKR_GENERAL_ERROR), "xfail"),
        ("", VENDOR, "xfail"),
        ("", UNDEFINED, "fail"),
        # The changed state is taken, and gives another digest.
        ("no check", 0, "pass"),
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
    assert outcome(lambda: subject.judge("STATE:9\nADDRESS:0:heap\nAFTER:1\n")) == "pass"
    added = get_notes()[before:]
    assert len(added) == 1
    assert "1 addresses of this process, at the offsets 0 (heap)" in str(added[0])


def test_the_positions() -> None:
    assert probe.positions(200) == list(range(200))
    long = probe.positions(100_000)
    assert len(long) == len(set(long)) == 384
    assert long[:128] == list(range(128))
    assert max(long) < 100_000
    assert ctypes.sizeof(probe._bytes(b"")) == 1
