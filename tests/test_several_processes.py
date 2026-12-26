"""Several processes on one token: each fault, and its legal twin.

A stand-in process is a real worker with a module of its own, but it runs here. All of them share
one token, and a fault is what this token or a module does wrong.
"""

from __future__ import annotations

import sys
import time
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification, compliance
from pkcs11_check.raw.types_std import (
    CKA_CLASS,
    CKF_RW_SESSION,
    CKO_SECRET_KEY,
    CKR_CANT_LOCK,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_GENERAL_ERROR,
    CKR_OK,
    CKR_PIN_INCORRECT,
    CKR_SESSION_COUNT,
    CKR_USER_ALREADY_LOGGED_IN,
    CKS_RO_PUBLIC_SESSION,
    CKS_RO_USER_FUNCTIONS,
    CKS_RW_PUBLIC_SESSION,
    CKS_RW_USER_FUNCTIONS,
)
from pkcs11_check.testcases import test_several_processes
from pkcs11_check.testcases._probes import several_processes as probe
from pkcs11_check.testcases._probes._process_worker import Current, Worker
from tests._scripted_objects import Attributes, ObjectStore, ulong

_UNDEFINED = 0x7777


class _Token:
    """What all processes share."""

    def __init__(self, fault: str = "", *, most: int = 100) -> None:
        self.fault, self.most = fault, most
        self.objects: dict[int, Attributes] = {}
        self.modules: list[_Module] = []
        self.sessions = 0
        self.last = 1
        self.was_killed = False

    def number(self) -> int:
        self.last += 1
        return self.last


class _Module(ObjectStore):
    """The module in one process."""

    def __init__(self, token: _Token) -> None:
        super().__init__()
        self.token, self.objects = token, token.objects
        self.is_logged_in = False
        self.sessions: dict[int, int] = {}
        self.stale: Attributes | None = None

    def _is(self, fault: str) -> bool:
        return self.token.fault == fault

    def C_Initialize(self, _args: Any) -> int:  # noqa: N802
        if self.token.modules:
            if self._is("one process"):
                return int(CKR_CANT_LOCK)
            if self._is("a broken second process"):
                return int(CKR_DEVICE_ERROR)
            if self._is("undefined code for the second"):
                return _UNDEFINED
        if len(self.token.modules) > 3 and self._is("the fifth fails"):
            return int(CKR_GENERAL_ERROR)
        self.token.modules.append(self)
        return int(CKR_OK)

    def C_Finalize(self, _reserved: Any) -> int:  # noqa: N802
        self.token.modules.remove(self)
        return int(CKR_OK)

    def C_GetSlotList(self, _present: int, slots: Any, count: Any) -> int:  # noqa: N802
        empty = len(self.token.modules) > 1 and self._is("no token for the second")
        count._obj.value = 0 if empty else 1
        if slots is not None and not empty:
            slots[0] = 5
        return int(CKR_OK)

    def C_OpenSession(self, _slot: int, flags: int, _a: Any, _n: Any, out: Any) -> int:  # noqa: N802
        if self.token.sessions >= self.token.most:
            return int(CKR_SESSION_COUNT)
        if self.sessions and len(self.token.modules) > 2 and self._is("no session beside others"):
            return int(CKR_FUNCTION_FAILED)
        if self.token.was_killed and self._is("a lock stays"):
            return int(CKR_DEVICE_ERROR)
        out._obj.value = number = self.token.number()
        self.sessions[number] = flags
        self.token.sessions += 1
        return int(CKR_OK)

    def C_CloseSession(self, session: int) -> int:  # noqa: N802
        del self.sessions[session]
        self.token.sessions -= 1
        return int(CKR_OK)

    def C_Login(self, _session: int, _user: int, _pin: Any, _size: int) -> int:  # noqa: N802
        others = any(module.is_logged_in for module in self.token.modules)
        if others and self._is("one login at a time"):
            return int(CKR_USER_ALREADY_LOGGED_IN)
        if self._is("three users") and sum(m.is_logged_in for m in self.token.modules) == 3:
            return int(CKR_FUNCTION_FAILED)
        if len(self.token.modules) > 2 and self._is("no login beside others"):
            return int(CKR_FUNCTION_FAILED)
        if others and self._is("right PIN is wrong"):
            return int(CKR_PIN_INCORRECT)
        self.is_logged_in = True
        return int(CKR_OK)

    def C_Logout(self, _session: int) -> int:  # noqa: N802
        for module in self.token.modules if self._is("logout of all") else [self]:
            module.is_logged_in = False
        return int(CKR_OK)

    def C_GetSessionInfo(self, session: int, info: Any) -> int:  # noqa: N802
        user = self.is_logged_in
        if self._is("login of all"):
            user = any(module.is_logged_in for module in self.token.modules)
        if self.sessions[session] & CKF_RW_SESSION:
            info._obj.state = int(CKS_RW_USER_FUNCTIONS if user else CKS_RW_PUBLIC_SESSION)
        else:
            info._obj.state = int(CKS_RO_USER_FUNCTIONS if user else CKS_RO_PUBLIC_SESSION)
        return int(CKR_OK)

    def add(self, attributes: Attributes, out: Any, operation: str) -> int:
        self._next_handle = self.token.number()
        kind = {int(CKA_CLASS): ulong(int(CKO_SECRET_KEY))}
        return super().add(attributes | kind, out, operation)

    def C_DestroyObject(self, session: int, handle: int) -> int:  # noqa: N802
        self.stale = self.objects.get(handle)
        if len(self.token.modules) > 1 and self._is("destroys nothing"):
            return int(CKR_OK)
        return super().C_DestroyObject(session, handle)

    def matches(self, wanted: Attributes) -> list[int]:
        found = super().matches(wanted)
        if len(self.token.modules) > 1 and self._is("found twice"):
            return found * 2
        if self._is("others see destroyed objects"):
            for module in self.token.modules:
                stale = module.stale
                if module is not self and stale and wanted.items() <= stale.items():
                    return [1]
        return found


class _Process:
    """A worker that does each command at once."""

    def __init__(self, token: _Token) -> None:
        self.token, self.module = token, _Module(token)
        self.worker = Worker(self.module, 0, b"1234")
        self.answers: list[dict[str, Any]] = [{"value": "loaded"}]
        self.is_killed = self.is_slow = False

    def tell(self, *command: Any) -> None:
        if len(self.token.modules) > 1 and command[0] == "look":
            if self.token.fault == "crash":
                self.answers.append({"ended": -11})
                return
            if self.token.fault == "hangs":
                self.answers.append({"late": "C_GetTokenInfo", "seconds": 60.0})
                return
            if self.token.fault == "is slow":
                self.is_slow = True
                return
        if command[1:] == (10**6, 3600):
            return  # it works until it is killed
        self.answers.append(self.worker.answer(*command))

    def hear(self, until: float) -> dict[str, Any]:
        if self.is_slow:  # its calls return, but there are many
            time.sleep(max(0.0, until - time.monotonic()))
            return {"late": "C_GetTokenInfo", "seconds": 0.1}
        return self.answers.pop(0)

    def kill(self) -> None:
        self.is_killed = True
        if self.module not in self.token.modules:
            return
        self.token.modules.remove(self.module)
        self.token.was_killed = True
        if self.token.fault != "sessions of the dead count":
            self.token.sessions -= len(self.module.sessions)
        if self.token.fault == "all lose their login":
            for module in self.token.modules:
                module.is_logged_in = False


def _run(case: str, token: _Token, limit: float = 60) -> dict[str, Any]:
    processes: list[_Process] = []

    def start() -> _Process:
        processes.append(_Process(token))
        return processes[-1]

    found = probe.run_case(case, start, number=6, rounds=2, seconds=5, limit=limit)
    assert all(process.is_killed for process in processes)
    return found


def _verdict(case: str, result: dict[str, Any]) -> str:
    classification.clear()
    compliance.clear_notes()
    try:
        test_several_processes.judge(case, result)
    except (pytest.fail.Exception, pytest.xfail.Exception):
        return classification.get_records()[-1].reason
    except pytest.skip.Exception:
        return "skip"
    return ""


@pytest.mark.parametrize("case", list(probe.CASES))
def test_a_correct_token_passes(case: str) -> None:
    token = _Token()
    result = _run(case, token)
    assert _verdict(case, result) == "", result
    assert result["processes"] == 6
    assert not token.objects and not token.modules and not token.sessions
    assert not compliance.get_notes()


@pytest.mark.parametrize("case", list(probe.CASES))
@pytest.mark.parametrize("fault", ["one process", "no token for the second"])
def test_a_module_for_one_process_is_not_judged(case: str, fault: str) -> None:
    assert _verdict(case, _run(case, _Token(fault))) == "skip"


@pytest.mark.parametrize("case", list(probe.CASES))
@pytest.mark.parametrize("most", [0, 1])
def test_a_token_with_a_session_for_one_process_is_not_judged(case: str, most: int) -> None:
    assert _verdict(case, _run(case, _Token(most=most))) == "skip"


@pytest.mark.parametrize("case", list(probe.CASES))
def test_fewer_processes_do_the_work_where_a_token_has_few_sessions(case: str) -> None:
    result = _run(case, _Token(most=4))
    assert _verdict(case, result) == "", result
    assert result["processes"] == 4
    assert "only 4 of" in compliance.get_notes()[0].description


@pytest.mark.parametrize(
    ("case", "fault", "reason"),
    [
        ("login-together", "one login at a time", "self_contradiction"),
        ("login-together", "right PIN is wrong", "self_contradiction"),
        ("login-together", "undefined code for the second", "self_contradiction"),
        ("login-together", "the fifth fails", "self_contradiction"),
        ("login-together", "three users", "self_contradiction"),
        ("own-objects", "three users", "self_contradiction"),
        ("others-log-in", "no login beside others", "self_contradiction"),
        ("login-together", "a broken second process", "not_operational"),
        ("others-log-in", "no session beside others", "self_contradiction"),
        ("others-log-in", "crash", "crash"),
        ("others-log-in", "hangs", "crash"),
        ("others-log-in", "is slow", "probe_incomplete"),
        ("state-of-others", "login of all", "wrong_result"),
        ("state-of-others", "logout of all", "wrong_result"),
        ("own-objects", "destroys nothing", "wrong_result"),
        ("own-objects", "found twice", "wrong_result"),
        ("own-objects", "others see destroyed objects", "wrong_result"),
        ("one-is-killed", "a lock stays", "self_contradiction"),
        ("one-is-killed", "all lose their login", "wrong_result"),
    ],
)
def test_a_fault_is_found(case: str, fault: str, reason: str) -> None:
    result = _run(case, _Token(fault), limit=1 if fault == "is slow" else 60)
    assert _verdict(case, result) == reason, result


def test_the_text_tells_how_many_processes_can_log_in() -> None:
    assert _verdict("login-together", _run("login-together", _Token("three users"))) != ""
    said = classification.get_records()[-1].summary
    assert "at once (3 of 6 could log in), one after the other 3 could and the next one" in said
    assert "got CKR_FUNCTION_FAILED" in said


def test_a_refusal_only_at_the_same_moment_is_told_apart_from_a_limit() -> None:
    result = {"processes": 6, "refused": [["C_Login", 6]], "ended": [], "late": [], "wrong": []}
    assert _verdict("login-together", result | {"served": [4, 6], "one_by_one": [6]}) != ""
    assert "one after the other all 6 could" in classification.get_records()[-1].summary


class _Clock:
    """Each call takes ``seconds``, and the module serves one process after the other."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, seconds: float) -> None:
        self.now, self.seconds = 0.0, seconds
        monkeypatch.setattr(probe, "time", self)

    def monotonic(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += seconds


@pytest.mark.parametrize("case", list(probe.CASES))
@pytest.mark.parametrize(
    ("seconds", "limit"),
    [(0.001, 80), (0.8, 80), (2.0, 80), (3.5, 200), (3.5, 1500), (10.0, 80), (30.0, 80)],
)
def test_a_slow_module_gets_the_work_that_fits(
    monkeypatch: pytest.MonkeyPatch, case: str, seconds: float, limit: float
) -> None:
    clock, token = _Clock(monkeypatch, seconds), _Token()

    class Slow(_Process):
        def tell(self, *command: Any) -> None:
            before = sum(self.module.call_counts.values())
            super().tell(*command)
            done = sum(self.module.call_counts.values()) - before
            clock.now += seconds * done
            if self.answers:
                self.answers[-1] = self.answers[-1] | {"longest": seconds}

    processes: list[Slow] = []

    def start() -> Slow:
        processes.append(Slow(token))
        processes[-1].module = module = _Counts(token)
        processes[-1].worker = Worker(module, 0, b"1234")
        return processes[-1]

    found = probe.run_case(case, start, number=10, rounds=2, seconds=10, limit=limit)
    verdict = _verdict(case, found)
    assert verdict in ("", "skip"), found
    assert clock.now <= limit or verdict == "skip"
    if seconds < 0.01:
        assert found["processes"] == 10 and "time_for" not in found
    if (seconds, limit) in ((0.8, 80), (3.5, 1500)):
        assert found["processes"] >= 2
    if verdict == "skip":
        assert found["too_slow"] > limit * 0.5
    else:
        assert not token.objects and not token.modules


class _Counts(_Module):
    def __init__(self, token: _Token) -> None:
        super().__init__(token)
        self.call_counts: dict[str, int] = {}

    def __getattribute__(self, name: str) -> Any:
        if name.startswith("C_"):
            counts = object.__getattribute__(self, "call_counts")
            counts[name] = counts.get(name, 0) + 1
        return super().__getattribute__(name)


def test_a_first_process_that_is_only_slow_is_no_fault() -> None:
    token = _Token("is slow")
    for command, seconds, verdict in (("look", 0.4, "skip"), ("look", 21.0, "crash")):

        class Late(_Process):
            def hear(self, until: float, seconds: float = seconds) -> dict[str, Any]:
                if len(self.answers) == 1:
                    return self.answers.pop(0) | {"longest": seconds}
                time.sleep(max(0.0, until - time.monotonic()))
                return {"late": "C_GetTokenInfo", "seconds": seconds}

            def tell(self, *told: Any, command: str = command) -> None:
                if told[0] != command:
                    self.answers.append(self.worker.answer(*told))

        found = probe.run_case(
            "login-together", lambda: Late(token), number=3, rounds=1, seconds=1, limit=0.5
        )
        token.modules.clear()
        assert _verdict("login-together", found) == verdict, found


@pytest.mark.parametrize(("returned", "verdict"), [(0.0, "probe_incomplete"), (0.3, "skip")])
@pytest.mark.parametrize("command", ["loaded", "start"])
def test_only_a_process_of_which_a_call_returned_is_slow(
    returned: float, verdict: str, command: str
) -> None:
    """The library may hang while it loads, or in the very first call."""
    if command == "loaded" and returned:
        return  # no call can return before the library is there
    token = _Token()

    class Late(_Process):
        def hear(self, until: float) -> dict[str, Any]:
            if command == "start" and len(self.answers) == 2:
                return self.answers.pop(0)
            time.sleep(max(0.0, until - time.monotonic()))
            return {"late": "", "seconds": 0.0, "longest": returned}

    found = probe.run_case(
        "login-together", lambda: Late(token), number=3, rounds=1, seconds=1, limit=0.5
    )
    token.modules.clear()
    assert _verdict("login-together", found) == verdict, found
    if command == "loaded":
        assert "did not finish to load" in classification.get_records()[-1].summary


@pytest.mark.parametrize(
    ("seconds", "verdict"), [(0.4, "skip"), (21.0, "crash")], ids=["slow", "hangs"]
)
def test_a_slow_first_call_is_told_apart_from_a_hang(seconds: float, verdict: str) -> None:
    """C_Initialize may need longer than the limit, though the library was loaded in time."""
    token = _Token()

    class Late(_Process):
        def hear(self, until: float) -> dict[str, Any]:
            if self.answers[0] == {"value": "loaded"}:
                return self.answers.pop(0)
            time.sleep(max(0.0, until - time.monotonic()))
            return {"late": "C_Initialize", "seconds": seconds, "longest": 0.0}

    found = probe.run_case(
        "login-together", lambda: Late(token), number=3, rounds=1, seconds=1, limit=0.5
    )
    token.modules.clear()
    assert _verdict("login-together", found) == verdict, found
    if verdict == "skip":
        assert found["too_slow"] > 1.9  # half of it is for one call, twice the time of now


def test_a_worker_in_a_call_tells_what_the_calls_before_took() -> None:
    told: list[dict[str, Any]] = []
    raw = SimpleNamespace(_call=lambda name: told.append(current.told()) or time.sleep(0.01))
    current = Current(raw)
    raw._call("C_Initialize")
    raw._call("C_Login")
    assert [each["call"] for each in told] == ["C_Initialize", "C_Login"]
    assert told[0]["longest"] == 0.0 < 0.01 <= told[1]["longest"]
    assert current.told()["call"] == ""


def test_the_skip_names_a_time_limit_that_is_enough() -> None:
    for case in probe.CASES:
        timeout = test_several_processes._test_timeout_for(case, 200)
        assert timeout * 0.8 * test_several_processes._share(case) * 0.9 >= 200


def test_a_call_that_is_slower_than_the_others_wait_is_no_hang() -> None:
    """20 seconds are a hang only where one process alone waits for less."""
    token = _Token()

    def answers(longest: float, seconds: float) -> dict[str, Any]:
        class Waits(_Process):
            def hear(self, until: float) -> dict[str, Any]:
                if len(token.modules) > 1:
                    return {"late": "C_Login", "seconds": seconds}
                return super().hear(until) | {"longest": longest}

        found = probe.run_case(
            "login-together", lambda: Waits(token), number=3, rounds=1, seconds=1, limit=2
        )
        token.modules.clear()
        return found

    assert _verdict("login-together", answers(0.1, 21.0)) == "crash"
    assert _verdict("login-together", answers(8.0, 21.0)) == "probe_incomplete"


def test_the_sessions_of_a_dead_process_may_count_for_a_while() -> None:
    result = _run("one-is-killed", _Token("sessions of the dead count", most=6))
    assert _verdict("one-is-killed", result) == "honest_deviation"


def test_a_wrong_pin_is_tried_once_by_each_process_and_not_again() -> None:
    """A token locks its PIN after a few wrong ones."""
    token = _Token("right PIN is wrong")
    asked: list[int] = []
    login = _Module.C_Login

    class Counts(_Module):
        def C_Login(self, *args: Any) -> int:  # noqa: N802
            rv = login(self, *args)
            asked.append(rv)
            return rv

    def start() -> _Process:
        process = _Process(token)
        process.module = Counts(token)
        process.worker = Worker(process.module, 0, b"1234")
        return process

    probe.run_case("login-together", start, number=6, rounds=9, seconds=5, limit=60)
    assert asked.count(int(CKR_PIN_INCORRECT)) == 5


_ECHO = """
import json, os, sys, time
print("noise of the module")
print("ANSWER:" + json.dumps({"value": "loaded"}), flush=True)
for line in sys.stdin:
    command = json.loads(line)
    if command == ["die"]:
        os._exit(7)
    if command == ["how_long"]:
        told = {"call": "C_Login", "seconds": 33.0, "longest": 2.0}
        print("ANSWER:" + json.dumps(told), flush=True)
    elif command != ["silence"]:
        print("no newline at the end of this", end="")
        print("\\nANSWER:" + json.dumps({"value": command}), flush=True)
"""


def test_a_real_process_answers_ends_and_is_asked_what_it_does() -> None:
    process = probe.RealProcess([sys.executable, "-I", "-c", _ECHO])
    try:
        late = time.monotonic() + 60
        assert process.hear(late) == {"value": "loaded"}
        process.tell("look", 1, 2.5)
        assert process.hear(late) == {"value": ["look", 1, 2.5]}
        process.tell("silence")
        late_answer = {"late": "C_Login", "seconds": 33.0, "longest": 2.0}
        assert process.hear(time.monotonic()) == late_answer
        process.tell("look", 3)  # answered just before the question, which is answered late
        time.sleep(0.5)
        process.tell("how_long")
        process._asked += 1
        assert process.hear(late) == {"value": ["look", 3]}
        process.tell("look", 4)
        assert process.hear(late) == {"value": ["look", 4]}
        assert process._asked == 0
        process.tell("die")
        assert process.hear(late) == {"ended": 7}
        process.tell("look")  # nobody hears it, and that is no error here
    finally:
        process.kill()
