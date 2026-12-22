"""The verdicts of the thread tests, and that the child sees a module that mixes up threads.

A crash or a hang comes before everything that the child printed.
"""

# ruff: noqa: N802 -- the fake module has the names of the PKCS#11 functions

from __future__ import annotations

import hashlib
import json
import sys
import threading
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.classification import get_records
from pkcs11_check.raw.types_std import (
    CKR_DEVICE_ERROR,
    CKR_OPERATION_ACTIVE,
    CKR_OPERATION_NOT_INITIALIZED,
    CKR_SESSION_COUNT,
)
from pkcs11_check.testcases import test_threading as tests
from pkcs11_check.testcases._probes import concurrent_sessions as probe

#: How a child ends after an access violation.
CRASH = 0xC0000005 if sys.platform == "win32" else -11

_CLEAN: dict[str, Any] = {
    "threads": 8,
    "no_handle": 0,
    "same_session_handles": 0,
    "same_values": 0,
    "wrong": 0,
    "refused": [],
    "internal": [],
    "crashed": [],
}


def _verdict(workload: str, **result: Any) -> str:
    before = len(get_records())
    try:
        tests.judge(workload, {**_CLEAN, **result})
    except pytest.skip.Exception:
        return "skip"
    except (pytest.fail.Exception, pytest.xfail.Exception):
        record = get_records()[before]
        return f"{record.reason}/{record.kind}"
    assert len(get_records()) == before
    return "pass"


@pytest.mark.parametrize(
    ("workload", "result", "expected"),
    [
        ("digest", {}, "pass"),
        ("digest", {"wrong": 1}, "wrong_result/crypto"),
        ("encrypt", {"wrong": 1}, "wrong_result/crypto"),
        ("search", {"wrong": 1}, "wrong_result/lifecycle"),
        ("random", {"same_values": 1}, "wrong_result/crypto"),
        ("keygen", {"same_values": 1}, "self_contradiction/lifecycle"),
        ("digest", {"same_session_handles": 1}, "self_contradiction/lifecycle"),
        ("digest", {"no_handle": 1}, "self_contradiction/lifecycle"),
        ("digest", {"crashed": ["0xc0000005"]}, "crash/lifecycle"),
        ("digest", {"internal": ["ValueError: x"]}, "harness_error/None"),
        (
            "digest",
            {"refused": [["C_DigestInit", int(CKR_OPERATION_ACTIVE)]]},
            "self_contradiction/lifecycle",
        ),
        ("digest", {"refused": [["C_DigestInit", 0x7777]]}, "self_contradiction/metadata"),
        ("digest", {"refused": [["C_DigestInit", int(CKR_DEVICE_ERROR)]]}, "honest_deviation/None"),
        # The worse one decides.
        (
            "digest",
            {
                "refused": [
                    ["C_DigestInit", int(CKR_DEVICE_ERROR)],
                    ["C_DigestUpdate", int(CKR_OPERATION_NOT_INITIALIZED)],
                ]
            },
            "self_contradiction/lifecycle",
        ),
        # A limit on sessions is allowed, as long as two threads can work.
        ("digest", {"refused": [["C_OpenSession", int(CKR_SESSION_COUNT)]], "threads": 3}, "pass"),
        ("digest", {"refused": [["C_OpenSession", int(CKR_SESSION_COUNT)]], "threads": 1}, "skip"),
        ("digest", {"cant_lock": True}, "skip"),
        ("digest", {"no_pin": True}, "skip"),
        ("digest", {"alone": "refused", "rv": int(CKR_DEVICE_ERROR)}, "not_operational/None"),
        ("digest", {"alone": "wrong result"}, "not_operational/None"),
    ],
)
def test_verdict(workload: str, result: dict[str, Any], expected: str) -> None:
    assert _verdict(workload, **result) == expected


def _child(returncode: int, stdout: str) -> Any:
    return SimpleNamespace(returncode=returncode, stdout=stdout, stderr="", observation=None)


def test_crash_after_a_good_result_is_a_crash() -> None:
    before = len(get_records())
    tests_result = "RESULT:" + json.dumps(_CLEAN)
    with pytest.raises(pytest.fail.Exception):
        tests._result(_child(CRASH, tests_result), "threading:digest")
    assert get_records()[before].reason == "crash"


@pytest.mark.parametrize("stdout", ["", "NO RESULT:{}", "RESULT:{}\nRESULT:{}"])
def test_no_single_result_is_not_a_pass(stdout: str) -> None:
    before = len(get_records())
    with pytest.raises(pytest.fail.Exception):
        tests._result(_child(0, stdout), "threading:digest")
    assert get_records()[before].reason == "harness_error"


class _Module:
    """Digests, random bytes and sessions; ``fault`` names what it does wrong."""

    def __init__(self, fault: str = "") -> None:
        self.fault = fault
        self._lock = threading.Lock()
        self._next = 1
        self._data: dict[int, bytes] = {}
        self._turn = threading.Barrier(2)

    def _slot(self, session: int) -> int:
        return 0 if self.fault == "one operation for all" else int(session)

    def C_OpenSession(self, _slot: Any, _flags: Any, _app: Any, _notify: Any, out: Any) -> int:
        with self._lock:
            if self.fault != "same session":
                self._next += 1
            out._obj.value = self._next
        return 0

    def C_CloseSession(self, _session: Any) -> int:
        return 0

    def C_DigestInit(self, session: Any, _mech: Any) -> int:
        with self._lock:
            self._data[self._slot(session)] = b""
        return 0

    def C_DigestUpdate(self, session: Any, data: Any, size: int) -> int:
        with self._lock:
            self._data[self._slot(session)] += bytes(data)[:size]
        if (
            self.fault == "one operation for all"
            and threading.current_thread().name != "MainThread"
        ):
            self._turn.wait(timeout=10)  # both threads are between Init and Final
        return 0

    def C_DigestFinal(self, session: Any, out: Any, size: Any) -> int:
        with self._lock:
            value = hashlib.sha256(self._data[self._slot(session)]).digest()
        out[:32] = value
        size._obj.value = 32
        return int(CKR_DEVICE_ERROR) if self.fault == "refuses" else 0

    def C_GenerateRandom(self, session: Any, out: Any, size: int) -> int:
        with self._lock:
            self._next += self.fault != "same random"
            out[:size] = self._next.to_bytes(size, "big")
        return 0


def _run(module: Any, workload: str) -> dict[str, Any]:
    main = probe.open_session(module, 0, 0)
    work = probe.Workload(module, main, workload, 2)
    return probe.run_threads(module, 0, main, work, threads=2, rounds=1)


@pytest.mark.parametrize("workload", ["digest", "random"])
def test_child_finds_nothing_in_a_good_module(workload: str) -> None:
    assert _run(_Module(), workload) == {**_CLEAN, "threads": 2}


@pytest.mark.parametrize(
    ("fault", "workload", "seen"),
    [
        ("one operation for all", "digest", "wrong"),
        ("same session", "random", "same_session_handles"),
        ("same random", "random", "same_values"),
    ],
)
def test_child_sees_the_fault(fault: str, workload: str, seen: str) -> None:
    assert _run(_Module(fault), workload)[seen] > 0


def test_child_names_the_refused_function() -> None:
    assert _run(_Module("refuses"), "digest")["refused"] == [
        ("C_DigestFinal", int(CKR_DEVICE_ERROR))
    ]


def test_child_names_a_refused_key_generation(monkeypatch: pytest.MonkeyPatch) -> None:
    """Not C_OpenSession: too many sessions is allowed there."""

    def refuse(*_args: Any, **_kwargs: Any) -> int:
        raise probe.CkrAssertionError("refused", int(CKR_SESSION_COUNT))

    monkeypatch.setattr(probe, "gen_aes_key", refuse)
    assert _run(_Module(), "keygen")["refused"] == [("C_GenerateKey", int(CKR_SESSION_COUNT))]
