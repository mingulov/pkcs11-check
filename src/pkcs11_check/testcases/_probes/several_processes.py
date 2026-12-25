"""Several processes use one token at the same time, as several applications do.

This process loads the module, but does not call it. It starts the others (``_process_worker``),
gives each command to all of them at the same moment, and collects the answers. No ``fork``: each
one is a new interpreter with a module of its own, on each system.

First one process does the work alone, then a second one joins: a module that serves one process
only refuses here. Then all others start together. The child prints one line, ``RESULT:{...}``.
"""

from __future__ import annotations

import contextlib
import json
import os
import queue
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from typing import Any, Protocol

from pkcs11_check.raw import red_zones
from pkcs11_check.raw.types_std import (
    CKR_DEVICE_MEMORY,
    CKR_HOST_MEMORY,
    CKR_OK,
    CKR_SESSION_COUNT,
    CKR_TOKEN_RESOURCE_EXCEEDED,
    CKS_RO_PUBLIC_SESSION,
    CKS_RO_USER_FUNCTIONS,
    CKS_RW_PUBLIC_SESSION,
    CKS_RW_USER_FUNCTIONS,
)
from pkcs11_check.testcases._probes._process_worker import ANSWER
from pkcs11_check.testcases._probes.session import Level, ProbeContext, probe_main

#: A module may serve only so many applications.
LIMITS = frozenset(
    map(int, (CKR_DEVICE_MEMORY, CKR_HOST_MEMORY, CKR_SESSION_COUNT, CKR_TOKEN_RESOURCE_EXCEEDED))
)
_PUBLIC = (int(CKS_RO_PUBLIC_SESSION), int(CKS_RW_PUBLIC_SESSION))
_USER = (int(CKS_RO_USER_FUNCTIONS), int(CKS_RW_USER_FUNCTIONS))
#: A single call that takes longer than this hangs.
_HANGS_AFTER_SECONDS = 20.0

type Answer = dict[str, Any]


class Process(Protocol):
    def tell(self, *command: Any) -> None: ...

    def hear(self, until: float) -> Answer: ...

    def kill(self) -> None: ...


class RealProcess:
    """A worker, and a thread that waits for its answers."""

    def __init__(self, command: list[str]) -> None:
        self._process = subprocess.Popen(
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            encoding="utf-8",
            errors="backslashreplace",
        )
        self._answers: queue.SimpleQueue[Answer] = queue.SimpleQueue()
        self._listener = threading.Thread(target=self._listen, daemon=True)
        self._listener.start()

    def _listen(self) -> None:
        assert self._process.stdout is not None
        with self._process.stdout as lines:
            for line in lines:
                if line.startswith(ANSWER):
                    self._answers.put(json.loads(line.removeprefix(ANSWER)))
                elif line.startswith(red_zones.LINE):
                    print(line, end="", flush=True)  # for the test, as from this process
        self._answers.put({"ended": self._process.wait()})

    def tell(self, *command: Any) -> None:
        assert self._process.stdin is not None
        with contextlib.suppress(OSError):  # it has ended, and hear() tells how
            # Not through the buffer: what nobody reads would stay there and fail again later.
            os.write(self._process.stdin.fileno(), json.dumps(command).encode() + b"\n")

    def hear(self, until: float) -> Answer:
        try:
            return self._answers.get(timeout=max(0.0, until - time.monotonic()))
        except queue.Empty:
            self.tell("how_long")
        try:
            answer = self._answers.get(timeout=5.0)
        except queue.Empty:
            return {"late": "", "seconds": 0.0}
        return (
            {"late": answer["call"], "seconds": answer["seconds"]} if "call" in answer else answer
        )

    def kill(self) -> None:
        self._process.kill()
        self._process.wait()
        assert self._process.stdin is not None
        self._process.stdin.close()
        self._listener.join(timeout=5.0)


class StopError(Exception):
    """Something was found, and to go on makes no sense."""


class Group:
    """The processes and what they saw."""

    def __init__(self, start: Callable[[], Process], number: int, until: float) -> None:
        self._start, self._number, self._until = start, number, until
        self.members: list[Process] = []
        self.found: dict[str, Any] = {
            "processes": 0,
            "wrong": [],
            "refused": [],
            "ended": [],
            "late": [],
        }

    def spawn(self, number: int) -> list[Process]:
        new = [self._start() for _ in range(number)]
        self.members += new
        self.hear(new, "loaded")
        return new

    def hear(self, asked: list[Process], what: str) -> list[Answer]:
        answers = [process.hear(self._until) for process in asked]
        for answer in answers:
            if "ended" in answer:
                self.found["ended"].append([what, answer["ended"]])
            elif "late" in answer:
                hangs = answer["seconds"] >= _HANGS_AFTER_SECONDS
                self.found["late"].append([what, answer["late"], hangs])
            elif "wrong" in answer:
                self.found["wrong"].append(answer["wrong"])
        if self.found["ended"] or self.found["late"] or self.found["wrong"]:
            raise StopError
        return answers

    def raw_answers(self, asked: list[Process], *command: Any) -> list[Answer]:
        """Give the command to all of them at once, and wait for all answers."""
        for process in asked:
            process.tell(*command)
        return self.hear(asked, str(command[0]))

    def all(self, asked: list[Process], *command: Any) -> list[Any]:
        """The same, if each one has to succeed. Returns their values."""
        return self.values(self.raw_answers(asked, *command))

    def values(self, answers: list[Answer]) -> list[Any]:
        refused = {(a["function"], a["rv"]) for a in answers if "rv" in a}
        if refused:
            self.found["refused"] += sorted(refused)
            raise StopError
        return [answer["value"] for answer in answers]

    def expect_state(self, asked: list[Process], states: tuple[int, ...], text: str) -> None:
        for state in self.all(asked, "state"):
            if state not in states:
                self.found["wrong"].append(f"{text}: C_GetSessionInfo tells the state {state}")
                raise StopError

    def begin(self, alone: Callable[[Group, Process], None]) -> bool:
        """Start all processes. False if there are not two that can work at the same time."""
        for name in ("first", "second"):
            (process,) = self.spawn(1)
            (answer,) = self.raw_answers([process], "start")
            if "rv" in answer or "no_token" in answer:
                self.found["one_process"] = [name, answer.get("function"), answer.get("rv")]
                self.members.remove(process)
                process.kill()
                return False
            if name == "first":
                try:
                    alone(self, process)
                except StopError:
                    self.found["alone"] = True
                    raise
        rest = self.spawn(self._number - 2)
        for process, answer in zip(rest, self.raw_answers(rest, "start"), strict=True):
            if answer.get("rv") in LIMITS:
                self.found["limit"] = [answer["function"], answer["rv"]]
                self.members.remove(process)
                process.kill()
            elif "rv" in answer or "no_token" in answer:
                self.found["refused"].append(
                    [answer.get("function", "C_GetSlotList"), answer.get("rv", int(CKR_OK))]
                )
        self.found["processes"] = len(self.members)
        if self.found["refused"]:
            raise StopError
        return True


# Each case has the work of one process alone, and then that of all of them.


def _login_alone(group: Group, one: Process) -> None:
    group.all([one], "log_in_and_out", 1, 0)
    group.all([one], "look", 1, 0)


def _login_together(group: Group, rounds: int, seconds: float) -> None:
    end = time.monotonic() + seconds
    for index in range(rounds):
        if index and time.monotonic() > end:
            break
        group.all(group.members, "login")
        group.expect_state(group.members, _USER, "after C_Login returned CKR_OK")
        group.all(group.members, "logout")


def _others_log_in(group: Group, rounds: int, seconds: float) -> None:
    half = len(group.members) // 2
    for process in group.members[:half]:
        process.tell("log_in_and_out", rounds, seconds)
    for process in group.members[half:]:
        process.tell("look", rounds * 4, seconds)
    group.values(group.hear(group.members, "log_in_and_out, look"))


def _state_of_others(group: Group, _rounds: int, _seconds: float) -> None:
    one, two, *others = group.members
    group.expect_state(group.members, _PUBLIC, "before any login")
    group.all([one], "login")
    text = "another process logged in, and this one did not"
    group.expect_state([two, *others], _PUBLIC, text)
    group.all([two], "login")
    group.expect_state(others, _PUBLIC, text)
    group.all([one], "logout")
    group.expect_state([two], _USER, "another process logged out, and this one did not")
    group.expect_state([one, *others], _PUBLIC, "another process is logged in, and this one is not")
    group.all([two], "logout")


def _objects_alone(group: Group, one: Process) -> None:
    group.all([one], "login")
    group.all([one], "own_objects", 1, 0)


def _own_objects(group: Group, rounds: int, seconds: float) -> None:
    group.all(group.members[1:], "login")
    names = group.all(group.members, "own_objects", rounds, seconds)
    group.all(group.members[-1:], "expect_none", [name for some in names for name in some])


def _one_is_killed(group: Group, rounds: int, seconds: float) -> None:
    victim, witness, *_ = group.members
    group.all([victim, witness], "login")
    victim.tell("look", 10**6, 3600)
    time.sleep(0.2)
    victim.kill()
    group.members.remove(victim)
    group.all(group.members, "look", rounds, seconds)
    group.expect_state([witness], _USER, "another process was killed, and this one had logged in")
    group.all([witness], "logout")
    (new,) = group.spawn(1)
    group.all([new], "start")
    group.all([new], "login")
    group.expect_state([new], _USER, "after C_Login returned CKR_OK")


CASES: dict[str, tuple[Callable[[Group, Process], None], Callable[[Group, int, float], None]]] = {
    "login-together": (_login_alone, _login_together),
    "others-log-in": (_login_alone, _others_log_in),
    "state-of-others": (_login_alone, _state_of_others),
    "own-objects": (_objects_alone, _own_objects),
    "one-is-killed": (_login_alone, _one_is_killed),
}


def run_case(
    name: str,
    start: Callable[[], Process],
    *,
    number: int,
    rounds: int,
    seconds: float,
    limit: float,
) -> dict[str, Any]:
    alone, together = CASES[name]
    group = Group(start, number, time.monotonic() + limit)
    try:
        if group.begin(alone):
            together(group, rounds, seconds)
            group.all(group.members, "end")
    except StopError:
        pass
    finally:
        for process in group.members:
            process.kill()
    return group.found


def _run(ctx: ProbeContext, extra: dict[str, Any]) -> None:
    command = [sys.executable, "-u", "-m", f"{__package__}._process_worker", sys.argv[1]]
    assert "_P11CHECK_PIN" in os.environ
    found = run_case(
        str(extra["case"]),
        lambda: RealProcess(command),
        number=int(extra["processes"]),
        rounds=int(extra["rounds"]),
        seconds=float(extra["seconds"]),
        limit=float(extra["limit"]),
    )
    print("RESULT:" + json.dumps(found), flush=True)


def main() -> None:
    probe_main(_run, level=Level.LOAD)


if __name__ == "__main__":
    main()
