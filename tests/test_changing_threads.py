"""Threads that destroy, close and create while others work: each fault, and its legal twin."""

from __future__ import annotations

import hashlib
import itertools
import threading
import time
from collections.abc import Callable
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw.types_std import (
    CKA_CLASS,
    CKA_LABEL,
    CKA_TOKEN,
    CKA_VALUE,
    CKF_RW_SESSION,
    CKF_SERIAL_SESSION,
    CKO_SECRET_KEY,
    CKR_FUNCTION_FAILED,
    CKR_KEY_HANDLE_INVALID,
    CKR_KEY_SIZE_RANGE,
    CKR_OBJECT_HANDLE_INVALID,
    CKR_OK,
    CKR_SESSION_COUNT,
)
from pkcs11_check.testcases import test_threading
from pkcs11_check.testcases._probes import _changing_threads, runner
from tests._scripted_objects import ObjectStore, through_the_call_layer, ulong

_MAIN = 1
_FLAGS = int(CKF_SERIAL_SESSION | CKF_RW_SESSION)


class _Token(ObjectStore):
    """A correct token for several threads. ``room`` is the number of sessions besides the first.

    ``fault`` switches one wrong behaviour on, but only while the threads run (``armed``).
    """

    def __init__(self, fault: str = "", *, room: int = 100, may_write: int = 100) -> None:
        super().__init__(fault)
        self.room = room
        self.may_write = may_write
        self.writers = {_MAIN}
        self.lock = threading.RLock()
        self.sessions = {_MAIN}
        self.numbers = itertools.count(_MAIN + 1)
        self.home: dict[int, int] = {}
        self.operation: dict[int, int] = {}
        self.search: dict[int, list[int]] = {}
        self.destroyed: dict[int, dict[int, bytes]] = {}
        self.armed = False
        self.changed = threading.Condition(self.lock)
        self.closed = 0

    def _has(self, fault: str) -> bool:
        return self.fault == fault and self.armed

    def _wait(self, session: int, happened: Callable[[], bool]) -> None:
        """Let another thread act first, so that a fault does not depend on luck."""
        if self.armed and session != _MAIN:
            self.changed.wait_for(happened, timeout=0.2)

    def C_OpenSession(self, _slot: int, flags: int, _a: Any, _n: Any, out: Any) -> int:  # noqa: N802
        with self.lock:
            writes = bool(flags & CKF_RW_SESSION)
            if len(self.sessions) > self.room or writes and len(self.writers) > self.may_write:
                return int(CKR_SESSION_COUNT)
            out._obj.value = number = next(self.numbers)
            if writes:
                self.writers.add(number)
            self.sessions.add(number)
            self.armed = len(self.sessions) > 3 or self.room < 3
            return int(CKR_OK)

    def C_CloseSession(self, session: int) -> int:  # noqa: N802
        with self.lock:
            self.sessions.remove(session)
            self.writers.discard(session)
            mine = [handle for handle, home in self.home.items() if home == session]
            if self._has("close takes others"):
                mine = [handle for handle, home in self.home.items() if home != _MAIN]
            for handle in mine:
                if self.objects.get(handle, {}).get(int(CKA_TOKEN)) != b"\1":
                    self.objects.pop(handle, None)
            if self._has("close takes token objects"):
                self.objects.clear()
            self.closed += 1
            self.changed.notify_all()
            return int(CKR_OK)

    def C_GenerateKey(self, session: int, *args: Any) -> int:  # noqa: N802
        with self.lock:
            if self._has("old number for a new key") and self.destroyed:
                self._next_handle = next(iter(self.destroyed)) - 1
            rv = super().C_GenerateKey(session, *args)
            # The class comes from the mechanism.
            kind, value = ulong(int(CKO_SECRET_KEY)), str(next(self.numbers)).encode()
            self.objects[self._next_handle] |= {int(CKA_CLASS): kind, int(CKA_VALUE): value}
            self.home[self._next_handle] = session
            self.destroyed.clear()
            self.changed.notify_all()
            if self.fault.startswith("close takes"):
                closed = self.closed
                self._wait(session, lambda: self.closed > closed)
            return rv

    def C_GenerateKeyPair(self, session: int, *args: Any) -> int:  # noqa: N802
        if self.fault == "only small keys" and self.objects.setdefault(0, {}):
            return int(CKR_KEY_SIZE_RANGE)
        self.objects[0] = {int(CKA_VALUE): b"generated"}
        with self.lock if self.fault == "one at a time" else threading.Lock():
            time.sleep(0.1)
        args[5]._obj.value, args[6]._obj.value = 1001, 1002
        return int(CKR_OK)

    def C_GetSessionInfo(self, _session: int, _info: Any) -> int:  # noqa: N802
        with self.lock:
            return int(CKR_OK)

    def C_DestroyObject(self, session: int, handle: int) -> int:  # noqa: N802
        with self.lock:
            old = self.objects.pop(handle, None)
            if old is not None:
                self.destroyed[handle] = old
                return int(CKR_FUNCTION_FAILED if self._has("nobody destroys") else CKR_OK)
            if self._has("destroyed twice"):
                return int(CKR_OK)
            if self._has("another code"):
                return int(CKR_FUNCTION_FAILED)
            if self._has("undefined code"):
                return 0x7777
            return int(CKR_OBJECT_HANDLE_INVALID)

    def C_EncryptInit(self, session: int, _mechanism: Any, key: int) -> int:  # noqa: N802
        with self.lock:
            if self._has("result of another key"):
                self._wait(session, lambda: key not in self.objects and bool(self.objects))
                key = key if key in self.objects else max(self.objects, default=key)
            if key not in self.objects:
                return int(CKR_KEY_HANDLE_INVALID)
            self.operation[session] = key
            return int(CKR_OK)

    def C_Encrypt(self, session: int, data: Any, size: int, out: Any, room: Any) -> int:  # noqa: N802
        with self.lock:
            key = self.objects.get(self.operation.pop(session))
            if key is None:
                return int(CKR_KEY_HANDLE_INVALID)
            result = hashlib.sha256(key[int(CKA_VALUE)] + bytes(data[:size])).digest()
            out[: len(result)] = result
            room._obj.value = len(result)
            return int(CKR_OK)

    def C_FindObjectsInit(self, session: int, template: Any, count: int) -> int:  # noqa: N802
        with self.lock:
            super().C_FindObjectsInit(session, template, count)
            self.search[session] = self._found
            if count and self._has("found twice"):
                self.search[session] = self._found * 2
            return int(CKR_OK)

    def C_FindObjects(self, session: int, out: Any, capacity: int, count: Any) -> int:  # noqa: N802
        with self.lock:
            self._found = self.search[session]
            rv = super().C_FindObjects(session, out, capacity, count)
            self.search[session] = self._found
            return rv

    def C_GetAttributeValue(self, session: int, handle: int, *args: Any) -> int:  # noqa: N802
        with self.lock:
            if self._has("shows another one"):
                self._wait(session, lambda: len(self.objects) > 1)
                handle = next((other for other in self.objects if other != handle), handle)
            if handle not in self.objects:
                return int(CKR_OBJECT_HANDLE_INVALID)
            return super().C_GetAttributeValue(session, handle, *args)


def _run(workload: str, token: _Token, *, threads: int = 6) -> dict[str, Any]:
    raw = through_the_call_layer(token)
    result = _changing_threads.run_case(
        workload, raw, 0, _FLAGS, _MAIN, threads=threads, rounds=30, seconds=20
    )
    assert not result.get("internal"), result
    return result


def _verdict(workload: str, result: dict[str, Any]) -> str:
    """The reason of the verdict, or "" if there is none."""
    classification.clear()
    try:
        test_threading.judge(workload, result)
    except (pytest.fail.Exception, pytest.xfail.Exception):
        return classification.get_records()[-1].reason
    except pytest.skip.Exception:
        return "skip"
    return ""


@pytest.mark.parametrize("workload", list(_changing_threads.CASES))
@pytest.mark.parametrize("room", [100, 3, 2])
def test_a_correct_token_passes(workload: str, room: int) -> None:
    token = _Token(room=room)
    result = _run(workload, token)
    assert _verdict(workload, result) == ""
    assert result["rounds"] == 30
    assert token.sessions == {_MAIN}, "all sessions of the threads are closed"
    named = [each for each in token.objects.values() if int(CKA_LABEL) in each]
    assert not named, "no object is left"


@pytest.mark.parametrize("workload", list(_changing_threads.CASES))
def test_read_only_sessions_serve_for_session_objects(workload: str) -> None:
    token = _Token(may_write=0)
    result = _run(workload, token)
    assert result["session_refusal"] == [_FLAGS, 1]
    assert _verdict(workload, result) == ("skip" if workload == "token-objects" else "")
    assert result["threads"] == (0 if workload == "token-objects" else 6)
    assert token.sessions == {_MAIN}


@pytest.mark.parametrize("workload", list(_changing_threads.CASES))
def test_a_token_with_one_session_is_skipped(workload: str) -> None:
    result = _run(workload, _Token(room=0))
    last_try = _FLAGS if workload == "token-objects" else int(CKF_SERIAL_SESSION)
    assert result["session_refusal"] == [last_try, 1]
    assert _verdict(workload, result) == "skip"


@pytest.mark.parametrize(
    ("workload", "fault", "reason"),
    [
        ("destroy-same", "destroyed twice", "wrong_result"),
        ("destroy-same", "nobody destroys", "wrong_result"),
        ("destroy-same", "undefined code", "self_contradiction"),
        ("destroy-same", "another code", "honest_deviation"),
        ("destroy-used", "result of another key", "wrong_result"),
        ("open-close", "close takes others", "wrong_result"),
        ("open-close", "found twice", "wrong_result"),
        ("open-close", "shows another one", "wrong_result"),
        ("token-objects", "close takes token objects", "wrong_result"),
    ],
)
def test_a_fault_is_found(workload: str, fault: str, reason: str) -> None:
    result = _run(workload, _Token(fault))
    verdict = _verdict(workload, result)
    if fault == "close takes others" and verdict != reason:
        # The owner may come first with its C_DestroyObject, and then that is refused.
        reason = "self_contradiction"
    assert verdict == reason, result


def test_what_a_failed_round_left_is_removed_and_nothing_of_others() -> None:
    class Keeps(_Token):
        """The threads cannot destroy their token objects."""

        def C_DestroyObject(self, session: int, handle: int) -> int:  # noqa: N802
            if self.armed and session != _MAIN:
                return int(CKR_FUNCTION_FAILED)
            return super().C_DestroyObject(session, handle)

    token = Keeps()
    others = {int(CKA_TOKEN): b"\1", int(CKA_CLASS): ulong(int(CKO_SECRET_KEY))}
    token.objects |= {50: dict(others), 51: others | {int(CKA_LABEL): b"of another application"}}
    result = _run("token-objects", token)
    assert _verdict("token-objects", result) == "self_contradiction"
    assert set(token.objects) == {50, 51}


def test_a_new_key_may_get_the_number_of_a_destroyed_one() -> None:
    result = _run("destroy-used", _Token("old number for a new key"))
    assert _verdict("destroy-used", result) == ""


def test_what_fails_for_one_thread_is_no_fault_of_threads() -> None:
    token = _Token("destroyed twice", room=2)
    token.armed = True
    token.C_OpenSession = None  # type: ignore[assignment,method-assign]
    result = _run("destroy-same", token)
    assert result["alone"] == "wrong result"
    assert _verdict("destroy-same", result) == "wrong_result"
    assert "with one thread alone" in classification.get_records()[-1].summary


@pytest.mark.parametrize("fault", ["", "one at a time", "only small keys"])
def test_the_wait_for_a_long_call_is_measured_and_never_a_fault(fault: str) -> None:
    raw = through_the_call_layer(_Token(fault))
    result = _changing_threads.measure_long_call(raw, 0, _FLAGS, _MAIN)
    assert _verdict("long-call", result) == ""
    assert result["bits"] == (2048 if fault == "only small keys" else 4096)
    assert result["call"] >= 0.1 and result["asked"] >= 1
    if fault == "one at a time":
        assert result["longest"] > 0.05


def test_a_longer_run_leaves_time_for_the_last_round(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(runner, "_test_timeout", None)
    assert runner.stress_time(60) == (60.0, 150)
    monkeypatch.setattr(runner, "_test_timeout", 100.0)
    assert runner.stress_time(60) == (50.0, 90)
    assert runner.stress_time(10) == (10.0, 90)


@pytest.mark.parametrize("asked", [0, 7])
def test_the_setting_reaches_the_child(monkeypatch: pytest.MonkeyPatch, asked: int) -> None:
    sent: dict[str, Any] = {}

    def run_probe(_probe: str, params: dict[str, Any], **_: Any) -> Any:
        sent.update(params)
        raise InterruptedError

    monkeypatch.setattr(test_threading, "run_probe", run_probe)
    monkeypatch.setattr(runner, "_test_timeout", None)
    config = SimpleNamespace(module="m", slot=0, pin=None, stress_seconds=asked)
    with pytest.raises(InterruptedError):
        test_threading._run(config, "open-close", 20)
    assert sent["rounds"] == (20 if not asked else 10**9)
    assert sent.get("seconds") == (None if not asked else 7.0)
