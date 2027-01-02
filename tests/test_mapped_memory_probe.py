# ruff: noqa: N802 - the functions of a module
"""The probe with closed pages beside the data, with faulty modules in a process of their own."""

from __future__ import annotations

import hashlib
import subprocess
import sys
from collections.abc import Callable
from ctypes import c_void_p, cast, memmove, string_at
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.compliance import clear_notes, get_notes
from pkcs11_check.core.process_observation import build_process_observation
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases._probes import mapped_memory
from pkcs11_check.testcases._probes._closed_pages import PAGE
from pkcs11_check.testcases._probes.runner import ProbeResult
from pkcs11_check.testcases._probes.session import ProbeContext
from pkcs11_check.testcases.security import test_mapped_memory as parent
from tests._scripted_objects import ObjectStore, session, through_the_call_layer
from tests.test_unnamed_refusals import outcome

NO_SKIP_OR_XFAIL = True
_ROOT = Path(__file__).resolve().parents[1]

BEHIND_INPUT, BEFORE_INPUT, BEHIND_OUTPUT = "behind-input", "before-input", "behind-output"
#: Writes the value that is there already; changes an input behind the start of a page; wants
#: even addresses.
SAME_VALUE, CHANGES, EVEN = "same-value", "changes", "even"
#: Uses the input again after it wrote the output; and has a fault if it is another one then.
LATE, LATE_CRASH = "late", "late-crash"
REFUSES, REFUSES_LATER = "refuses", "refuses-later"


class Module(ObjectStore):
    """A digest, and a cipher that adds one to each byte."""

    def __init__(self, fault: str = "") -> None:
        super().__init__(fault)
        self._parts = b""
        self._calls = 0

    def _read(self, data: Any, size: int) -> bytes:
        address = cast(data, c_void_p).value or 0
        value = string_at(address, size)
        if self.fault == BEHIND_INPUT:
            string_at(address, size + 1)
        if self.fault == BEFORE_INPUT:
            string_at(address - 1, size)
        if self.fault == SAME_VALUE:
            memmove(address, value, size)
        if self.fault == CHANGES and address % PAGE == 1:
            memmove(address, bytes(size), size)
        return value

    def _write(self, out: Any, length: Any, value: bytes) -> int:
        if out:
            address = cast(out, c_void_p).value or 0
            if self.fault == EVEN and address % 2:
                return int(ck.CKR_ARGUMENTS_BAD)
            memmove(address, value, len(value))
            if self.fault == BEHIND_OUTPUT:
                string_at(address, len(value) + 1)
        length._obj.value = len(value)
        return 0

    def _start(self, *_args: Any) -> int:
        self._parts = b""
        self._calls += 1
        refuses = self.fault == REFUSES or (self.fault == REFUSES_LATER and self._calls > 3)
        return int(ck.CKR_DEVICE_MEMORY) if refuses else 0

    C_DigestInit = C_EncryptInit = C_DecryptInit = _start

    def C_DigestUpdate(self, _s: int, data: Any, size: int) -> int:
        self._parts += self._read(data, size)
        return 0

    def C_DigestFinal(self, _s: int, out: Any, length: Any) -> int:
        return self._write(out, length, hashlib.sha256(self._parts).digest())

    def C_Digest(self, _s: int, data: Any, size: int, out: Any, length: Any) -> int:
        return self._write(out, length, hashlib.sha256(self._read(data, size)).digest())

    def _change(self, by: int, data: Any, size: int, out: Any, length: Any) -> int:
        given = self._read(data, size)
        rv = self._write(out, length, bytes((each + by) % 256 for each in given))
        if out and self.fault in (LATE, LATE_CRASH):
            again = self._read(data, size)
            if again != given and self.fault == LATE_CRASH:
                string_at(1, 1)
            self._write(out, length, bytes((each + by) % 256 for each in again))
        return rv

    def C_Encrypt(self, _s: int, *args: Any) -> int:
        return self._change(1, *args)

    def C_Decrypt(self, _s: int, *args: Any) -> int:
        return self._change(255, *args)

    C_EncryptUpdate, C_DecryptUpdate = C_Encrypt, C_Decrypt

    def C_EncryptFinal(self, _s: int, out: Any, length: Any) -> int:
        return self._write(out, length, b"")

    C_DecryptFinal = C_EncryptFinal


#: With these a closed page ends the process.
_CRASHES = (BEHIND_INPUT, BEFORE_INPUT, BEHIND_OUTPUT, SAME_VALUE, LATE_CRASH)


def _child(fault: str, function: str) -> None:
    raw = through_the_call_layer(Module(fault))
    ctx = ProbeContext(raw=raw, sh=1, slot_id=0, cleanup=lambda: None, module_path="")
    mechanism = "SHA256" if function == "C_Digest" else "AES_CTR"
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(mapped_memory, "_start_again", mapped_memory._Keys)
        mapped_memory._run(ctx, {"function": function, "mechanisms": [mechanism]})


def _in_a_process(fault: str, function: str) -> ProbeResult:
    code = f"from tests.{Path(__file__).stem} import _child; _child({fault!r}, {function!r})"
    done = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, encoding="utf-8", cwd=_ROOT
    )
    rc, error = done.returncode, done.stderr
    seen = build_process_observation("mapped_memory", "probe", 0, rc, stderr=error)
    return ProbeResult(rc, done.stdout, error, seen)


@pytest.fixture
def verdict(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> Callable[[str, str], str]:
    def here(fault: str, function: str) -> ProbeResult:
        _child(fault, function)
        return ProbeResult(0, capsys.readouterr().out, "")

    def judged(fault: str, function: str) -> str:
        run = _in_a_process if fault in _CRASHES else here
        monkeypatch.setattr(parent, "run_probe", lambda *_args, **_kw: run(fault, function))
        monkeypatch.setattr(parent, "pin_from_config", lambda _config: None)
        config = type("Config", (), {"module": "", "slot": 0})
        check = parent.test_data_in_mapped_memory
        return outcome(lambda: check(config, session(None), function))

    clear_notes()
    return judged


type Verdict = Callable[[str, str], str]


@pytest.mark.parametrize("function", ["C_Digest", "C_Decrypt"])
def test_a_module_without_a_fault(verdict: Verdict, function: str) -> None:
    assert verdict("", function) == "pass"
    assert not C.get_records()
    assert not get_notes()


@pytest.mark.parametrize(
    ("fault", "function", "words"),
    [
        (BEHIND_INPUT, "C_Digest", "directly in front of a page without access"),
        (BEFORE_INPUT, "C_Digest", "directly behind a page without access"),
        (BEHIND_OUTPUT, "C_Encrypt", "directly in front of a page without access"),
        (SAME_VALUE, "C_Digest", "in a read-only page"),
        (CHANGES, "C_Digest", "changed the input"),
        (EVEN, "C_Encrypt", "at an odd address: C_Encrypt returned CKR_ARGUMENTS_BAD"),
    ],
)
def test_a_faulty_module(verdict: Verdict, fault: str, function: str, words: str) -> None:
    """The message says which data the process had when it ended."""
    assert verdict(fault, function) == "fail"
    told = [each.summary for each in C.get_records()]
    assert words in told[0], told
    assert C.get_records()[0].reason != "probe_incomplete"


@pytest.mark.parametrize(("fault", "words"), [(LATE, "another one"), (LATE_CRASH, "crashed")])
def test_two_mappings_are_only_noted(verdict: Verdict, fault: str, words: str) -> None:
    assert verdict(fault, "C_Encrypt") == "pass"
    assert not C.get_records()
    (told,) = [each.description for each in get_notes()]
    assert words in told and "two mappings" in told


def test_a_refusal_in_ordinary_memory_is_no_answer_about_mapped_memory() -> None:
    with pytest.raises(CkrAssertionError) as error:
        _child(REFUSES, "C_Digest")
    assert error.value.rv == ck.CKR_DEVICE_MEMORY


def test_a_refusal_later_is_a_contradiction(verdict: Verdict) -> None:
    assert verdict(REFUSES_LATER, "C_Digest") == "fail"
    (told,) = C.get_records()
    assert told.reason == "self_contradiction" and "C_DigestInit returned" in told.summary


def test_a_system_without_closed_pages(monkeypatch: pytest.MonkeyPatch) -> None:
    told = "NO_PAGES:mprotect failed\n"
    monkeypatch.setattr(parent, "run_probe", lambda *_a, **_k: ProbeResult(0, told, ""))
    monkeypatch.setattr(parent, "pin_from_config", lambda _config: None)
    config = type("Config", (), {"module": "", "slot": 0})
    check = parent.test_data_in_mapped_memory
    assert outcome(lambda: check(config, session(None), "C_Digest")) == "skip"
