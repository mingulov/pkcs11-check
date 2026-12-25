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
from pydantic import SecretStr

from pkcs11_check.classification import get_records
from pkcs11_check.compliance import clear_notes, get_notes
from pkcs11_check.raw.types_std import (
    CKA_LABEL,
    CKF_OS_LOCKING_OK,
    CKF_RW_SESSION,
    CKF_SERIAL_SESSION,
    CKR_BUFFER_TOO_SMALL,
    CKR_CANT_LOCK,
    CKR_DEVICE_ERROR,
    CKR_DEVICE_MEMORY,
    CKR_FUNCTION_FAILED,
    CKR_GENERAL_ERROR,
    CKR_HOST_MEMORY,
    CKR_MUTEX_BAD,
    CKR_MUTEX_NOT_LOCKED,
    CKR_OPERATION_ACTIVE,
    CKR_OPERATION_NOT_INITIALIZED,
    CKR_SESSION_COUNT,
    CKR_SESSION_HANDLE_INVALID,
    CKR_TOKEN_WRITE_PROTECTED,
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
        (
            "digest",
            {"refused": [["C_DigestInit", int(CKR_SESSION_HANDLE_INVALID)]]},
            "self_contradiction/lifecycle",
        ),
        *(
            ("digest", {"refused": [["C_DigestFinal", int(rv)]]}, "self_contradiction/lifecycle")
            for rv in (CKR_BUFFER_TOO_SMALL, CKR_MUTEX_BAD, CKR_MUTEX_NOT_LOCKED)
        ),
        ("digest", {"refused": [["C_DigestInit", 0x7777]]}, "self_contradiction/metadata"),
        (
            "digest",
            {"refused": [["C_DigestInit", int(CKR_DEVICE_ERROR)], ["C_DigestInit", 0x7777]]},
            "self_contradiction/metadata",
        ),
        # One thread did it, and C_Initialize had accepted that several do.
        *(
            ("digest", {"refused": [["C_DigestInit", int(rv)]]}, "self_contradiction/lifecycle")
            for rv in (CKR_DEVICE_ERROR, CKR_GENERAL_ERROR, CKR_FUNCTION_FAILED)
        ),
        # Several threads need more memory, and a vendor code may mean a limit.
        *(
            ("digest", {"refused": [["C_DigestInit", int(rv)]]}, "honest_deviation/None")
            for rv in (CKR_DEVICE_MEMORY, CKR_HOST_MEMORY, 0x80000010)
        ),
        # With one thread alone there was no C_Finalize.
        ("digest", {"refused": [["C_Finalize", int(CKR_DEVICE_ERROR)]]}, "honest_deviation/None"),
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
        (
            "digest",
            {"alone": "refused", "rv": int(CKR_DEVICE_ERROR), "function": ""},
            "not_operational/None",
        ),
        ("digest", {"alone": "wrong result"}, "wrong_result/crypto"),
    ],
)
def test_verdict(workload: str, result: dict[str, Any], expected: str) -> None:
    assert _verdict(workload, **result) == expected


def _ended(returncode: int, stdout: str) -> Any:
    return SimpleNamespace(returncode=returncode, stdout=stdout, stderr="", observation=None)


def test_crash_after_a_good_result_is_a_crash() -> None:
    before = len(get_records())
    tests_result = "RESULT:" + json.dumps(_CLEAN)
    with pytest.raises(pytest.fail.Exception):
        tests._result(_ended(CRASH, tests_result), "threading:digest")
    assert get_records()[before].reason == "crash"


@pytest.mark.parametrize("stdout", ["", "NO RESULT:{}", "RESULT:{}\nRESULT:{}"])
def test_no_single_result_is_not_a_pass(stdout: str) -> None:
    before = len(get_records())
    with pytest.raises(pytest.fail.Exception):
        tests._result(_ended(0, stdout), "threading:digest")
    assert get_records()[before].reason == "probe_incomplete"


class _Module:
    """A small token; ``fault`` names what it does wrong when a second thread is there."""

    def __init__(self, fault: str = "", most: int = 99, most_rw: int = 99) -> None:
        self.fault = fault
        self.most, self.most_rw = most, most_rw
        self.writers: set[int] = set()
        self.used: set[int] = set()
        self.opens: list[int] = []
        self.flags = self.logins = self.finalized = 0
        self.open: set[int] = set()
        self.functions: list[str] = []
        self._lock = threading.Lock()
        self._next = 100
        self._data: dict[int, bytes] = {}
        self._objects: dict[int, bool] = {}
        self._turn = threading.Barrier(2)

    @property
    def _shared(self) -> bool:
        return threading.current_thread().name != "MainThread"

    def _wrong(self, fault: str) -> bool:
        return self.fault == fault and self._shared

    def _new(self) -> int:
        with self._lock:
            self._next += 1
            return self._next

    # -- library, sessions --

    def C_Initialize(self, args: Any) -> int:
        self.flags = int(args._obj.flags)
        return int(CKR_CANT_LOCK) if self.fault == "cannot lock" else 0

    def C_Finalize(self, _reserved: Any) -> int:
        self.finalized += 1
        return int(CKR_GENERAL_ERROR) if self.fault == "bad end" else 0

    def C_GetSlotList(self, _present: Any, slots: Any, count: Any) -> int:
        if slots is not None:
            slots[0] = 7
        count._obj.value = 1
        return 0

    def C_OpenSession(self, _slot: Any, flags: int, _app: Any, _notify: Any, out: Any) -> int:
        if self.fault == "one session" and self.open:
            return int(CKR_GENERAL_ERROR)
        if self._wrong("no session"):
            return int(CKR_GENERAL_ERROR)
        if self.fault == "read-only" and flags & CKF_RW_SESSION:
            return int(CKR_TOKEN_WRITE_PROTECTED)
        with self._lock:
            self.opens.append(flags)
            writer = bool(flags & CKF_RW_SESSION)
            if len(self.open) >= self.most or (writer and len(self.writers) >= self.most_rw):
                return int(CKR_SESSION_COUNT)
        out._obj.value = max(self.open) if self._wrong("same session") else self._new()
        self.open.add(out._obj.value)
        if writer:
            self.writers.add(out._obj.value)
        return 0

    def C_CloseSession(self, session: Any) -> int:
        self.open.discard(int(session))
        self.writers.discard(int(session))
        return 0

    def C_Login(self, _session: Any, _user: Any, _pin: Any, _size: Any) -> int:
        self.logins += 1
        return 0

    # -- digest and encryption: collect the data, then answer --

    def _slot(self, session: int) -> int:
        return 0 if self._wrong("one operation for all") else int(session)

    def C_DigestInit(self, session: Any, _mech: Any) -> int:
        with self._lock:
            self.used.add(int(session))
            self._data[self._slot(session)] = b""
        return 0

    C_EncryptInit = lambda self, session, mech, _key: self.C_DigestInit(session, mech)  # noqa: E731

    def C_DigestUpdate(self, session: Any, data: Any, size: int) -> int:
        with self._lock:
            self._data[self._slot(session)] += bytes(data)[:size]
        if self._wrong("one operation for all"):
            self._turn.wait(timeout=10)  # both threads are between Init and Final
        return 0

    def C_EncryptUpdate(self, session: Any, data: Any, size: int, _out: Any, done: Any) -> int:
        done._obj.value = 0
        return self.C_DigestUpdate(session, data, size)

    def C_DigestFinal(self, session: Any, out: Any, size: Any) -> int:
        with self._lock:
            value = hashlib.sha256(self._data[self._slot(session)]).digest()
        out[:32] = bytes(32) if self.fault == "always wrong" else value
        size._obj.value = 32
        if self._wrong("fault in a thread"):
            raise OSError("[WinError -529697949] Windows Error 0xe06d7363")
        return int(CKR_DEVICE_ERROR) if self._wrong("refuses") else 0

    C_EncryptFinal = C_DigestFinal

    def C_GenerateRandom(self, session: Any, out: Any, size: int) -> int:
        value = 1 if self._wrong("same random") else self._new()
        out[:size] = value.to_bytes(size, "big")
        return 0

    # -- objects --

    def C_GenerateKey(self, _session: Any, _mech: Any, attrs: Any, count: int, key: Any) -> int:
        types = {int(attrs[index].type) for index in range(count)}
        key._obj.value = 5 if self._wrong("same object") else self._new()
        with self._lock:
            self._objects[key._obj.value] = int(CKA_LABEL) in types
        return 0

    def C_DestroyObject(self, _session: Any, key: Any) -> int:
        with self._lock:
            self._objects.pop(int(key), None)
        return 0

    def C_FindObjectsInit(self, _session: Any, _attrs: Any, _count: int) -> int:
        return 0

    def C_FindObjects(self, _session: Any, found: Any, _size: int, count: Any) -> int:
        with self._lock:
            matching = [key for key, labelled in self._objects.items() if labelled]
        found[0] = matching[0]
        count._obj.value = 0 if self._wrong("object not found") else len(matching)
        return 0

    def C_FindObjectsFinal(self, _session: Any) -> int:
        return 0


def _child(
    module: _Module, workload: str, monkeypatch: pytest.MonkeyPatch, capsys: Any, rounds: int = 2
) -> dict[str, Any]:
    """What the parent reads after the real child code ran with ``module``."""
    monkeypatch.setenv("_P11CHECK_PIN", "1234")
    context: Any = SimpleNamespace(raw=module, slot_id=None)
    probe._run_case(context, {"workload": workload, "threads": 2, "rounds": rounds})
    return tests._result(_ended(0, capsys.readouterr().out), "threading")


@pytest.mark.parametrize("workload", tests._WORKLOADS)
@pytest.mark.parametrize("fault", ["", "read-only"])
def test_a_good_module_passes(
    monkeypatch: pytest.MonkeyPatch, capsys: Any, workload: str, fault: str
) -> None:
    module = _Module(fault)
    assert _child(module, workload, monkeypatch, capsys) == {**_CLEAN, "threads": 2}
    assert module.flags == CKF_OS_LOCKING_OK
    assert (module.logins, module.finalized) == (1, 1)
    assert len(module.open) == 1  # the main one; every thread closed its own


@pytest.mark.parametrize(
    ("fault", "workload", "expected"),
    [
        ("one operation for all", "digest", "wrong_result/crypto"),
        ("one operation for all", "encrypt", "wrong_result/crypto"),
        ("always wrong", "digest", "wrong_result/crypto"),
        ("object not found", "search", "wrong_result/lifecycle"),
        ("same object", "keygen", "self_contradiction/lifecycle"),
        ("same random", "random", "wrong_result/crypto"),
        ("same session", "random", "self_contradiction/lifecycle"),
        ("fault in a thread", "digest", "crash/lifecycle"),
        ("refuses", "digest", "self_contradiction/lifecycle"),
        ("bad end", "random", "honest_deviation/None"),
        ("cannot lock", "random", "skip"),
        # One thread alone gets no further session either, so this says nothing about threads.
        ("one session", "random", "not_operational/None"),
        ("no session", "random", "self_contradiction/lifecycle"),
    ],
)
def test_a_fault_gives_its_verdict(
    monkeypatch: pytest.MonkeyPatch, capsys: Any, fault: str, workload: str, expected: str
) -> None:
    assert _verdict(workload, **_child(_Module(fault), workload, monkeypatch, capsys)) == expected


def test_the_record_names_the_function(monkeypatch: pytest.MonkeyPatch, capsys: Any) -> None:
    for fault, function in (("refuses", "C_DigestFinal"), ("always wrong", "C_DigestFinal")):
        before = len(get_records())
        _verdict("digest", **_child(_Module(fault), "digest", monkeypatch, capsys))
        assert get_records()[before].operation == function


def test_a_module_that_is_always_wrong_gets_no_threads(
    monkeypatch: pytest.MonkeyPatch, capsys: Any
) -> None:
    result = _child(_Module("always wrong"), "digest", monkeypatch, capsys)
    assert result == {"alone": "wrong result"}


def test_every_round_runs_unless_the_module_is_slow(
    monkeypatch: pytest.MonkeyPatch, capsys: Any
) -> None:
    def numbers() -> int:
        module = _Module()
        _child(module, "random", monkeypatch, capsys, rounds=5)
        return module._next

    all_rounds = numbers()
    monkeypatch.setattr(probe, "_BUDGET_SECONDS", -1.0)
    assert all_rounds - numbers() == 2 * 4  # one round per thread is left


def test_child_names_a_refused_key_generation(monkeypatch: pytest.MonkeyPatch, capsys: Any) -> None:
    """Not C_OpenSession: too many sessions is allowed there."""
    real = probe.gen_aes_key

    def refuse(*args: Any, **options: Any) -> int:
        if threading.current_thread().name == "MainThread":
            return real(*args, **options)
        raise probe.CkrAssertionError("refused", int(CKR_SESSION_COUNT))

    monkeypatch.setattr(probe, "gen_aes_key", refuse)
    result = _child(_Module(), "keygen", monkeypatch, capsys)
    assert result["refused"] == [["C_GenerateKey", int(CKR_SESSION_COUNT)]]
    assert _verdict("keygen", **result) == "honest_deviation/None"


def _start(monkeypatch: pytest.MonkeyPatch, workload: str, missing: str) -> dict[str, Any]:
    """Run the test itself without the mechanism ``missing``; return what the child gets."""
    started: dict[str, Any] = {}

    def run(_probe: str, params: dict[str, Any], **options: Any) -> Any:
        started.update(params, **options)
        return _ended(0, "RESULT:" + json.dumps(_CLEAN))

    monkeypatch.setattr(tests, "run_probe", run)
    session = SimpleNamespace(has_mechanism=lambda name: name != missing)
    config = SimpleNamespace(module="m.so", slot=3, pin=SecretStr("1234"))
    tests.TestConcurrentUnderOSLocking().test_concurrent_workload_os_locking(
        session, config, workload
    )
    return started


def test_the_child_gets_the_token_and_enough_threads(monkeypatch: pytest.MonkeyPatch) -> None:
    started = _start(monkeypatch, "random", missing="")
    assert (started["slot_id"], started["pin"]) == (3, "1234")
    assert started["threads"] >= 4 and started["rounds"] >= 10
    assert 20 <= probe._BUDGET_SECONDS <= started["timeout"] / 4


@pytest.mark.parametrize(
    ("workload", "mechanism"),
    [
        ("digest", "SHA256"),
        ("encrypt", "AES_CBC"),
        ("encrypt", "AES_KEY_GEN"),
        ("keygen", "AES_KEY_GEN"),
        ("search", "AES_KEY_GEN"),
    ],
)
def test_an_absent_mechanism_is_a_skip(
    monkeypatch: pytest.MonkeyPatch, workload: str, mechanism: str
) -> None:
    with pytest.raises(pytest.skip.Exception, match=mechanism):
        _start(monkeypatch, workload, missing=mechanism)


@pytest.mark.parametrize("workload", tests._WORKLOADS)
def test_the_first_session_works_too_where_the_token_has_few(
    monkeypatch: pytest.MonkeyPatch, capsys: Any, workload: str
) -> None:
    module = _Module(most=2)
    result = _child(module, workload, monkeypatch, capsys)
    assert (result["threads"], result["refused"]) == (2, [["C_OpenSession", CKR_SESSION_COUNT]])
    assert result["session_refusal"] == [int(CKF_SERIAL_SESSION), 2]
    assert _verdict(workload, **result) == "pass"
    assert len(module.open) == 1  # the first one is not closed by the thread that used it
    if workload == "digest":
        assert len(module.used) == 2


def test_read_only_sessions_serve_where_only_one_may_write(
    monkeypatch: pytest.MonkeyPatch, capsys: Any
) -> None:
    module = _Module(most_rw=1)
    result = _child(module, "keygen", monkeypatch, capsys)
    assert result["threads"] == 2
    assert result["session_refusal"] == [int(CKF_SERIAL_SESSION | CKF_RW_SESSION), 3]


def test_a_single_session_starts_no_thread(monkeypatch: pytest.MonkeyPatch, capsys: Any) -> None:
    result = _child(_Module(most=1), "digest", monkeypatch, capsys)
    assert result["threads"] == 0
    assert result["session_refusal"] == [int(CKF_SERIAL_SESSION), 1]
    assert _verdict("digest", **result) == "skip"


def test_a_child_without_any_session_reports_the_refusal(
    monkeypatch: pytest.MonkeyPatch, capsys: Any
) -> None:
    result = _child(_Module(most=0), "digest", monkeypatch, capsys)
    assert (result["alone"], result["rv"]) == ("refused", int(CKR_SESSION_COUNT))
    assert result["function"] == "C_OpenSession"


class _TokenInfo:
    """What the parent reads: the limit that the token declares."""

    def __init__(self, most: int) -> None:
        self.most, self.reads = most, 0

    def C_GetTokenInfo(self, _slot: int, info: Any) -> int:  # noqa: N802
        self.reads += 1
        token = info._obj
        token.ulMaxSessionCount = token.ulMaxRwSessionCount = self.most
        return 0


def _parent(monkeypatch: pytest.MonkeyPatch, result: dict[str, Any], most: int) -> _TokenInfo:
    raw = _TokenInfo(most)
    session = SimpleNamespace(has_mechanism=lambda _name: True, raw=raw, slot_id=0)
    printed = _ended(0, "RESULT:" + json.dumps(result))
    monkeypatch.setattr(tests, "run_probe", lambda *_args, **_kw: printed)
    config = SimpleNamespace(module="m.so", slot=0, pin=None)
    tests.TestConcurrentUnderOSLocking().test_concurrent_workload_os_locking(
        session, config, "digest"
    )
    return raw


_REFUSED = {
    **_CLEAN,
    "threads": 2,
    "refused": [["C_OpenSession", int(CKR_SESSION_COUNT)]],
    "session_refusal": [int(CKF_SERIAL_SESSION), 2],
}


@pytest.mark.parametrize(("most", "noted"), [(2, False), (9, True)])
def test_the_parent_checks_a_refused_session(
    monkeypatch: pytest.MonkeyPatch, most: int, noted: bool
) -> None:
    clear_notes()
    assert _parent(monkeypatch, _REFUSED, most).reads == 1
    texts = [note.description for note in get_notes()]
    assert any("but the token declares" in text for text in texts) is noted
    assert any("only 2 of 8 threads" in text for text in texts)
    clear_notes()


def test_the_parent_reads_nothing_without_a_refusal(monkeypatch: pytest.MonkeyPatch) -> None:
    assert _parent(monkeypatch, _CLEAN, 2).reads == 0


@pytest.mark.parametrize("function", ["C_GenerateKey", "C_Login", ""])
def test_the_code_of_a_session_limit_from_another_function_is_no_skip(
    monkeypatch: pytest.MonkeyPatch, function: str
) -> None:
    result = {"alone": "refused", "rv": int(CKR_SESSION_COUNT), "function": function}
    with pytest.raises(pytest.xfail.Exception):
        _parent(monkeypatch, result, 9)


def test_no_session_for_the_child_is_a_checked_skip(monkeypatch: pytest.MonkeyPatch) -> None:
    clear_notes()
    result = {"alone": "refused", "rv": int(CKR_SESSION_COUNT), "function": "C_OpenSession"}
    with pytest.raises(pytest.skip.Exception, match="no further session"):
        _parent(monkeypatch, result, 9)
    assert any("but the token declares" in note.description for note in get_notes())
    clear_notes()
