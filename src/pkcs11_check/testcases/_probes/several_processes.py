"""Several processes use one token at the same time, as several applications do.

This process loads the module, but does not call it. It starts the others (``_process_worker``),
gives each command to all of them at the same moment, and collects the answers. No ``fork``: each
one is a new interpreter with a module of its own, on each system.

First one process does the work alone, then a second one joins: a module that serves one process
only refuses here. Then all others start together. The child prints one line, ``RESULT:{...}``.

A module may need seconds for each call, and serve one process after the other. What the first
process needs tells how many processes and rounds fit in the time, and when a call hangs.
"""

from __future__ import annotations

import contextlib
import json
import os
import queue
import subprocess
import sys
import tempfile
import threading
import time
from collections import Counter
from collections.abc import Callable
from typing import Any, Protocol

from pkcs11_check.core._counters_durability import (
    PROBE_SEQ_ENV,
    PROBE_SIDECAR_ENV,
    read_json_file,
)
from pkcs11_check.core.call_counters import ingest_child_evidence, note_lost_probe
from pkcs11_check.core.process_log import note_end_of
from pkcs11_check.core.time_factor import stretched
from pkcs11_check.raw import red_zones
from pkcs11_check.raw.types_std import (
    CKR_DEVICE_MEMORY,
    CKR_HOST_MEMORY,
    CKR_OK,
    CKR_SESSION_COUNT,
    CKR_TOKEN_RESOURCE_EXCEEDED,
    CKR_USER_NOT_LOGGED_IN,
    CKS_RO_PUBLIC_SESSION,
    CKS_RO_USER_FUNCTIONS,
    CKS_RW_PUBLIC_SESSION,
    CKS_RW_USER_FUNCTIONS,
)
from pkcs11_check.testcases._probes._emit import helper_environment
from pkcs11_check.testcases._probes._good_logins import PIN_NOT_CHANGED, PIN_REFUSED
from pkcs11_check.testcases._probes._kept_objects import KEY, Promise
from pkcs11_check.testcases._probes._process_worker import ANSWER
from pkcs11_check.testcases._probes.session import Level, ProbeContext, probe_main

#: A module may serve only so many applications.
LIMITS = frozenset(
    map(int, (CKR_DEVICE_MEMORY, CKR_HOST_MEMORY, CKR_SESSION_COUNT, CKR_TOKEN_RESOURCE_EXCEEDED))
)
_PUBLIC = (int(CKS_RO_PUBLIC_SESSION), int(CKS_RW_PUBLIC_SESSION))
_USER = (int(CKS_RO_USER_FUNCTIONS), int(CKS_RW_USER_FUNCTIONS))
#: A single call that takes longer than this hangs, unless one process alone waits so long too.
_HANGS_AFTER_SECONDS = stretched(20.0)
#: The work of a round may take so much longer than what the first process needed.
_SPARE = 1.5
#: About so many calls are made one after the other by two processes that do the most work.
_ALL_CALLS = 90
#: Of the time of the case that changes the PIN. The rest is for the way back.
_SHARE_BEFORE_PINS = 0.6
#: A token may show a change late, for example behind a cache. So long it gets before a change
#: counts as lost, but only after a new process did not see it at once.
_LATE_SECONDS = stretched(10.0)
#: What the processes promised, and what a new process finds instead.
_BROKEN = {
    "lost": "{of} {are} not there, but the call that made {them} returned CKR_OK",
    "old label": "{of} {have} the old label, but C_SetAttributeValue returned CKR_OK",
    "back": "{of} {are} there, but C_DestroyObject returned CKR_OK",
    "twice": "{of} {are} found more than once",
    "damaged": "{of} {have} another label or another content than before",
}
#: No view of before the change explains these.
_NEVER_LATE = ("damaged", "twice")

type Answer = dict[str, Any]


class Process(Protocol):
    def tell(self, *command: Any) -> None: ...

    def hear(self, until: float) -> Answer: ...

    def kill(self) -> None: ...


class RealProcess:
    """A worker, and a thread that waits for its answers.

    It is ended without a warning, so it has no moment to hand over which calls it made. The
    call layer writes them to a file before each call and after it, here a file of its own.
    """

    def __init__(self, command: list[str]) -> None:
        self._folder = tempfile.TemporaryDirectory(
            prefix="p11-process-", ignore_cleanup_errors=True
        )
        self._counts = os.path.join(self._folder.name, "counts.json")
        own_file = {PROBE_SIDECAR_ENV: self._counts, PROBE_SEQ_ENV: "0"}
        self._process = subprocess.Popen(
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            encoding="utf-8",
            errors="backslashreplace",
            env=helper_environment() | own_file,
        )
        self._answers: queue.SimpleQueue[Answer] = queue.SimpleQueue()
        self._listener = threading.Thread(target=self._listen, daemon=True)
        self._listener.start()
        self._asked = 0  # how often the answer to "how_long" is still to come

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
        """The answer to the last command, or ``late`` with the call that runs after ``until``."""
        if (answer := self._next(until)) is None:
            self.tell("how_long")
            self._asked += 1
            answer = self._next(time.monotonic() + stretched(5.0), late=True)
        return answer or {"late": "", "seconds": 0.0}

    def _next(self, until: float, *, late: bool = False) -> Answer | None:
        while True:
            try:
                answer = self._answers.get(timeout=max(0.0, until - time.monotonic()))
            except queue.Empty:
                return None
            if "call" not in answer:
                return answer
            self._asked -= 1
            if late and self._asked == 0:  # else it is about a command before this one
                return {"late": answer.pop("call"), **answer}

    def kill(self) -> None:
        ended_by_itself = self._process.poll() is not None
        self._process.kill()
        self._process.wait()
        note_end_of(self._process)
        assert self._process.stdin is not None
        self._process.stdin.close()
        self._listener.join(timeout=stretched(5.0))
        if not self._take_counts() or ended_by_itself:
            note_lost_probe()
        self._folder.cleanup()

    def _take_counts(self) -> bool:
        """Count the calls of the process as calls of this one, or say that it left none."""
        left = read_json_file(self._counts)
        if not isinstance(left, dict) or not isinstance(left.get("counters"), list):
            return False
        lost_keys = left.get("lost_keys", ())
        ingest_child_evidence(left["counters"], left.get("probes_lost", 0), lost_keys=lost_keys)
        return True


_NEW, _RUNNING = "a new process", "a running process"


class StopError(Exception):
    """Something was found, and to go on makes no sense."""


class Group:
    """The processes and what they saw."""

    def __init__(
        self, start: Callable[[], Process], number: int, until: float, spare: float = 0.0
    ) -> None:
        self._start, self._number, self._until, self._spare = start, number, until, spare
        self._limit = until - time.monotonic()
        #: Nothing is known about the first process, so it gets half of the time for a call.
        self._hangs_after = max(_HANGS_AFTER_SECONDS, self._limit / 2)
        self._longest_call = 0.0
        self._loaded_in: float | None = None  # seconds of the first process
        self.members: list[Process] = []
        #: The kind of the objects, and whether their label can be changed (``try_out``).
        self.kind, self.renames = KEY, True
        self.found: dict[str, Any] = {
            "processes": 0,
            "wrong": [],
            "refused": [],
            "ended": [],
            "late": [],
        }

    def time_left(self) -> float:
        return self._until - time.monotonic()

    def add_time(self) -> None:
        """What has to be done in any case gets the time that was kept for it."""
        self._until = max(self._until, time.monotonic()) + self._spare
        self._spare = 0.0

    def spawn(self, number: int) -> list[Process]:
        new = [self._start() for _ in range(number)]
        self.members += new
        begun = time.monotonic()
        self.hear(new, "loaded")
        if self._loaded_in is None:
            self._loaded_in = time.monotonic() - begun
        return new

    def hear(self, asked: list[Process], what: str) -> list[Answer]:
        answers = [self._answer(process) for process in asked]
        bad = False
        for answer in answers:
            bad = bad or any(name in answer for name in ("ended", "late", "wrong"))
            self._longest_call = max(self._longest_call, answer.get("longest", 0.0))
            if "ended" in answer:
                self.found["ended"].append([what, answer["ended"]])
            elif "late" in answer:
                hangs = answer["seconds"] >= self._hangs_after
                self.found["late"].append([what, answer["late"], hangs])
            elif "wrong" in answer:
                self.found["wrong"].append(answer["wrong"])
        if bad:
            raise StopError
        return answers

    def _answer(self, process: Process) -> Answer:
        """Wait as long as the calls of the process return and there is time."""
        while True:
            answer = process.hear(min(self._until, time.monotonic() + self._hangs_after))
            if "late" not in answer or answer["seconds"] >= self._hangs_after:
                return answer
            if time.monotonic() >= self._until:
                return answer

    def raw_answers(self, asked: list[Process], *command: Any) -> list[Answer]:
        """Give the command to all of them at once, and wait for all answers."""
        for process in asked:
            process.tell(*command)
        return self.hear(asked, str(command[0]))

    def all(self, asked: list[Process], *command: Any) -> list[Any]:
        """The same, if each one has to succeed. Returns their values."""
        answers = self.raw_answers(asked, *command)
        if command[0] == "login":
            self.count_logins(answers)
        return self.values(answers)

    def count_logins(self, answers: list[Answer]) -> None:
        """After a refused C_Login: for how many processes does it work, one after the other?

        A module may serve fewer processes, or not several at the same moment. A refused PIN
        is not sent again.
        """
        refused = [answer["rv"] for answer in answers if answer.get("function") == "C_Login"]
        if not refused:
            return
        self.found["served"] = [len(answers) - len(refused), len(answers)]
        if any(rv in PIN_REFUSED for rv in refused):
            return
        seen = {name: list(self.found[name]) for name in ("ended", "late", "wrong")}
        served = 0
        try:
            self.raw_answers(self.members, "logout")
            for process in self.members:
                (answer,) = self.raw_answers([process], "login")
                if "rv" in answer:
                    self.found["one_by_one"] = [served, answer["function"], answer["rv"]]
                    return
                served += 1
            self.found["one_by_one"] = [served]
        except StopError:
            self.found |= seen  # the refusal is the finding

    def values(self, answers: list[Answer]) -> list[Any]:
        refused = {(a["function"], a["rv"]) for a in answers if "rv" in a}
        if refused:
            self.found["refused"] += sorted(refused)
            raise StopError
        return [answer["value"] for answer in answers]

    def leave(self, leaving: list[Process]) -> None:
        """These applications end in good order, one after the other. A module may write then."""
        for process in list(leaving):
            self.all([process], "end")
            self.members.remove(process)
            process.kill()

    def newcomer(self) -> Process:
        """A process that has seen nothing before."""
        (new,) = self.spawn(1)
        (answer,) = self.raw_answers([new], "start")
        if "no_token" in answer:
            self.found["wrong"].append("a new process sees no token after the others used it")
            raise StopError
        self.values([answer])
        return new

    def look_from_outside(self, kept: list[Promise], gone: list[str]) -> list[str]:
        new = self.newcomer()
        self.all([new], "login")
        self.all([new], "use", self.kind, self.renames)
        states: list[str] = self.all([new], "compare", kept, gone)[0]
        return states

    def stop_if_never_late(self, states: list[str], kept: int, who: str) -> None:
        """A wrong object is wrong at once, also for a process that may see changes late."""
        if broken := [state for state in states if state in _NEVER_LATE]:
            self.found["wrong"] += self._texts(broken, kept, 0, who)
            raise StopError

    def compare(self, kept: list[Promise], gone: list[str], doubtful: list[str]) -> None:
        """A new process looks for what the others promised, and removes it.

        Only a second look, some time later, tells a change that is lost from a late one.
        """
        begun = time.monotonic()
        states = self.look_from_outside(kept, gone + doubtful)
        self.stop_if_never_late(states, len(kept), _NEW)
        if broken := [each for each in states[: len(kept) + len(gone)] if each]:
            needed = _LATE_SECONDS + _SPARE * (time.monotonic() - begun)
            if (missing := needed - self.time_left()) > 0:
                self.found["not_looked_again"] = [
                    self._texts(broken, len(kept), len(gone), _NEW),
                    self._limit + missing + 1,
                ]
                raise StopError
            self.leave(self.members[-1:])
            time.sleep(_LATE_SECONDS)
            states = self.look_from_outside(kept, gone + doubtful)
            self.stop_if_never_late(states, len(kept), _NEW)
            if not any(states[: len(kept) + len(gone)]):
                self.found["late_for"] = _LATE_SECONDS
        there = sum(map(bool, states[len(kept) + len(gone) :]))
        if there:
            self.found["done_all_the_same"] = there
        if broken := [each for each in states[: len(kept) + len(gone)] if each]:
            self.found["wrong"] += self._texts(broken, len(kept), len(gone), _NEW)
            raise StopError
        self.all(self.members[-1:], "remove", True)

    def _texts(self, broken: list[str], kept: int, gone: int, who: str) -> list[str]:
        if kept and broken.count("lost") == kept:
            return [
                f"{who} finds none of the {kept} {self.kind}s that others made with "
                "CKR_OK and CKA_TOKEN = CK_TRUE"
            ]
        texts = []
        for state, number in Counter(broken).items():
            of = f"{number} of {gone if state == 'back' else kept} {self.kind}s"
            one, more = ("is", "has", "it"), ("are", "have", "them")
            are, have, them = one if number == 1 else more
            texts.append(_BROKEN[state].format(of=of, are=are, have=have, them=them))
        return [f"for {who}, {text}" for text in texts]

    def expect_state(self, asked: list[Process], states: tuple[int, ...], text: str) -> None:
        for state in self.all(asked, "state"):
            if state not in states:
                self.found["wrong"].append(f"{text}: C_GetSessionInfo tells the state {state}")
                raise StopError

    def _fit(
        self, start: float, alone: float, work: float, later: int, rounds: int, seconds: float
    ) -> int:
        """Choose the number of processes, and return that of rounds: 0 if there is no time.

        ``start`` and ``alone`` are the seconds of the first process, and ``work`` is what each
        one does in a round, compared with that. ``later`` processes start at the end. At worst
        one call runs at a time.
        """

        def cost(number: int, count: int) -> float:
            once = work * number * alone
            needed: float = _SPARE * (
                (2 * number - 1 + later) * start + min(count * once, seconds + once)
            )
            return needed

        left = self.time_left()
        counts: list[int] = [rounds, *range(min(rounds - 1, 9), 0, -1)]
        choices = [(self._number, count) for count in counts]
        choices += [(number, 1) for number in range(self._number - 1, 1, -1)]
        for number, count in choices:
            if cost(number, count) <= left:
                if number < self._number:
                    self.found["time_for"] = number
                self._number = number
                self._hangs_after = max(_HANGS_AFTER_SECONDS, 3 * number * self._longest_call)
                return count
        # A little more, because the next run does not take the same time to the second.
        self.found["too_slow"] = 1.1 * (start + alone + cost(2, 1))
        return 0

    def _is_slow_alone(self) -> bool:
        """Whether the time was too short for the first process, although nothing hangs.

        A call returned, or the library was loaded and the first call has not run long enough for
        a hang. A library that does not even load may hang.
        """
        found = self.found
        if found["ended"] or found["wrong"] or any(hangs for _, _, hangs in found["late"]):
            return False
        if not found["late"]:
            return False
        in_a_call = self._loaded_in is not None and any(name for _, name, _ in found["late"])
        if not self._longest_call and not in_a_call:
            return False
        found["late"] = []
        needed = _ALL_CALLS * self._longest_call + (self._loaded_in or 0.0)
        # A first call that has not returned gets half of the time, so that has to be longer too.
        found["too_slow"] = max(needed, (2 if self._longest_call else 4) * self._limit)
        return True

    def begin(
        self,
        alone: Callable[[Group, Process], None],
        work: float,
        later: int,
        rounds: int,
        seconds: float,
    ) -> int:
        """Start all processes, and return the number of rounds for them.

        0 if there are not two that can work at the same time, or if there is no time for it.
        """
        for name in ("first", "second"):
            begun = time.monotonic()
            try:
                (process,) = self.spawn(1)
                (answer,) = self.raw_answers([process], "start")
            except StopError:
                if name == "first":
                    self._is_slow_alone()
                raise
            if "rv" in answer or "no_token" in answer:
                self.found["one_process"] = [name, answer.get("function"), answer.get("rv")]
                self.members.remove(process)
                process.kill()
                return 0
            if name == "first":
                started = time.monotonic()
                try:
                    alone(self, process)
                except StopError:
                    self.found["alone"] = not self._is_slow_alone()
                    raise
                took = time.monotonic() - started
                if "no_objects" in self.found:
                    return 0
                rounds = self._fit(started - begun, took, work, later, rounds, seconds)
                if not rounds:
                    return 0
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
        return rounds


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
    answers = group.hear(group.members, "log_in_and_out, look")
    group.count_logins(answers[:half])
    group.values(answers)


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


def _try_out(group: Group, one: Process, *kinds: str) -> None:
    """Find out which token objects there are, with the login and the work of one process."""
    group.all([one], "login")
    (told,) = group.all([one], "try_out", *kinds)
    if not told["kind"]:
        group.found["no_objects"] = told["refused"]
        return
    group.kind, group.renames = told["kind"], told["renames"]
    if told["refused"]:
        group.found["other_kind"] = [group.kind, *told["refused"][0]]
    if not group.renames:
        group.found["no_new_label"] = told["rename_refused"]


def _keys_alone(group: Group, one: Process) -> None:
    _try_out(group, one, KEY)
    if refused := group.found.pop("no_objects", None):
        group.found["refused"] += refused
        raise StopError


def _own_objects(group: Group, rounds: int, seconds: float) -> None:
    group.all(group.members[1:], "login")
    group.all(group.members, "use", group.kind, group.renames)
    told = group.all(group.members, "own_objects", rounds, seconds)
    refused = {tuple(each["refused"]) for each in told if each["refused"]}
    try:
        group.leave(group.members)
        group.compare(
            [promise for each in told for promise in each["kept"]],
            [name for each in told for name in each["gone"]],
            [each["doubtful"] for each in told if each["doubtful"]],
        )
    finally:  # what is lost and what was refused may have one cause
        group.found["refused"] += sorted(refused)
    if refused:
        raise StopError


def _log_in_beside(group: Group, one: Process, other: Process) -> bool:
    """A token may allow one login at a time: other tests judge that, and this one cannot go on."""
    (answer,) = group.raw_answers([other], "login")
    if "rv" not in answer:
        return True
    if answer["rv"] in PIN_REFUSED:  # no limit: the token calls the right PIN wrong
        group.all([one], "remove")
        group.values([answer])
    group.found["one_login"] = [answer["function"], answer["rv"]]
    group.all([one], "remove")
    return False


def _change_objects(group: Group) -> tuple[list[Promise], list[str]] | None:
    """The second process has read the objects, and then the first one changes them."""
    one, other, *_ = group.members
    group.all(group.members, "use", group.kind, group.renames)
    removed, changed = (group.all([one], "make")[0] for _ in range(2))
    if not _log_in_beside(group, one, other):
        return None
    (states,) = group.all([other], "compare", [removed, changed], [])  # it may see them late
    group.stop_if_never_late(states, 2, _RUNNING)
    group.all([one], "destroy", removed)
    (changed,) = group.all([one], "rename", changed)
    return [changed, *group.all([one], "make")], [removed["name"]]


def _changes_stay(group: Group, _rounds: int, _seconds: float) -> None:
    if (told := _change_objects(group)) is None:
        return
    kept, gone = told
    kept += group.all(group.members[1:2], "make")
    group.leave(group.members)
    group.compare(kept, gone, [])


def _changes_seen(group: Group, _rounds: int, _seconds: float) -> None:
    if (told := _change_objects(group)) is None:
        return
    one, other, *_ = group.members
    unseen: list[str] = []
    waited = False

    def sees_all() -> bool:
        states = group.all([other], "compare", *told)[0]
        group.stop_if_never_late(states, len(told[0]), _RUNNING)
        unseen[:] = [state for state in states if state]
        return not unseen

    def after_a_new_session() -> bool:
        return bool(group.all([other], "new_session")[0]) and sees_all()

    def after_a_new_login() -> bool:
        group.all([other], "logout")
        group.all([other], "login")
        return sees_all()

    def after_a_while() -> bool:
        nonlocal waited
        if group.time_left() <= 2 * _LATE_SECONDS:
            return False
        time.sleep(_LATE_SECONDS)
        waited = True
        return sees_all()

    if not sees_all():
        for when, looks in (
            ("in a new session", after_a_new_session),
            ("after a new login", after_a_new_login),
            (f"after {_LATE_SECONDS:g} seconds", after_a_while),
        ):
            if looks():
                group.found["seen_late"] = when
                break
        else:
            used = None
            if waited and "back" in unseen:
                (used,) = group.all([other], "use_destroyed", told[1][0])
            group.leave(group.members)
            group.compare(*told, [])  # is the change lost, or is it only the view of the other?
            group.found["never_seen"] = unseen
            group.found["destroyed_used"] = used
            return
    group.all([one], "remove")


def _pin_changes(group: Group, _rounds: int, _seconds: float) -> None:
    """One process changes the PIN while another one is logged in, and that one writes then."""
    one, other, *_ = group.members
    group.all(group.members, "use", group.kind, group.renames)
    kept = group.all([one], "make")
    if not _log_in_beside(group, one, other):
        return
    (states,) = group.all([other], "compare", kept, [])
    shared = not any(states) or not any(group.look_from_outside(kept, []))
    group.all([one], "remove")
    if not shared:  # the token may live in the memory of each process, with its PIN
        group.found["own_token"] = True
        return
    if not group.all([one], "can_spend_a_try")[0]:  # a module may refuse the new PIN later
        group.found["few_tries"] = True
        return
    group.found["token_pin"] = "unknown"  # until somebody knows more
    try:
        (answer,) = group.raw_answers([one], "change_pin", "configured", "other")
        if "rv" in answer:
            group.found["pin_refused"] = answer["rv"]
            if answer["rv"] in PIN_NOT_CHANGED:
                group.found["token_pin"] = "configured"
            return
        (answer,) = group.raw_answers([other], "make")
        if "rv" in answer:  # the login of before may count no more
            group.found["no_write"] = [answer["function"], answer["rv"]]
        else:  # not the first process, whose write could cover up what this one did
            group.all([other], "remove")
        group.leave(group.members)
    finally:
        if group.found["token_pin"] == "unknown":
            for process in group.members:
                process.kill()
            group.members.clear()
            group.add_time()
            _look_at_the_pins(group)


def _look_at_the_pins(group: Group) -> None:
    """A new process tells which PIN the token has, and gives it the configured one again.

    A correct token gets one wrong PIN here, and a good login follows. ``token_pin`` says at
    the end what is known: ``configured``, ``other`` or ``unknown``.
    """
    found = group.found
    new = group.newcomer()
    (answer,) = group.raw_answers([new], "login", "other")
    if "rv" in answer:
        if answer["rv"] not in PIN_REFUSED:
            group.values([answer])
        (old,) = group.raw_answers([new], "login")
        if "rv" in old:
            group.values([answer, old])
        found["token_pin"] = "configured"
        if "pin_refused" not in found and not (found["ended"] or found["late"]):
            found["wrong"].append(
                "C_SetPIN returned CKR_OK, but the token has the old PIN again after a write of "
                "another process that was logged in, and refuses the new one"
            )
            raise StopError
        return
    found["token_pin"] = "other"
    text = ""
    if group.all([new], "can_spend_a_try")[0]:
        group.all([new], "logout")
        (answer,) = group.raw_answers([new], "login")
        if "rv" not in answer:
            text = "the token takes the old PIN as well as the new one that C_SetPIN gave it"
            group.all([new], "logout")
        group.all([new], "login", "other")
    else:
        found["old_not_tried"] = True
    found["token_pin"] = "unknown"  # also if this call or its process never comes back
    (answer,) = group.raw_answers([new], "change_pin", "other", "configured")
    if answer.get("rv") in PIN_NOT_CHANGED:
        found["token_pin"] = "other"  # the parent has another way
    else:
        group.leave([new])
        group.all([group.newcomer()], "login")
        found["token_pin"] = "configured"
        if "rv" in answer:
            found["back_with_an_error"] = answer["rv"]
    if text:
        found["wrong"].append(text)
        raise StopError


def _random_alone(group: Group, one: Process) -> None:
    """A token may want a login first. Then each process logs in."""
    answers = group.raw_answers([one], "random")
    if answers[0].get("rv") == CKR_USER_NOT_LOGGED_IN:
        group.found["random_after_login"] = True
        group.all([one], "login")
        answers = group.raw_answers([one], "random")
    group.found["drawn"] = group.values(answers)


def _random_numbers(group: Group, _rounds: int, _seconds: float) -> None:
    """The first numbers of each process, for a generator may begin at the same place in each."""
    others = group.members[1:]
    if group.found.get("random_after_login"):
        group.all(others, "login")
    group.found["drawn"] += group.all(others, "random")


def _one_is_killed(group: Group, rounds: int, seconds: float) -> None:
    victim, witness, *_ = group.members
    group.all([victim, witness], "login")
    victim.tell("look", 10**6, 3600)
    time.sleep(stretched(0.2))
    victim.kill()
    group.members.remove(victim)
    group.all(group.members, "look", rounds, seconds)
    group.expect_state([witness], _USER, "another process was killed, and this one had logged in")
    group.all([witness], "logout")
    new = group.newcomer()
    group.all([new], "login")
    group.expect_state([new], _USER, "after C_Login returned CKR_OK")


type Alone = Callable[[Group, Process], None]
type Together = Callable[[Group, int, float], None]
#: case -> the two parts, the calls of each process in a round compared with the first part, and
#: the processes that start after the others.
CASES: dict[str, tuple[Alone, Together, float, int]] = {
    "login-together": (_login_alone, _login_together, 1.0, 0),
    "others-log-in": (_login_alone, _others_log_in, 2.0, 0),
    "state-of-others": (_login_alone, _state_of_others, 1.0, 0),
    "own-objects": (_keys_alone, _own_objects, 1.6, 1),
    "random-numbers": (_random_alone, _random_numbers, 1.0, 0),
    "one-is-killed": (_login_alone, _one_is_killed, 1.5, 0),
    "changes-stay": (_try_out, _changes_stay, 1.6, 1),
    "changes-seen": (_try_out, _changes_seen, 1.5, 1),
    "pin-changes": (_try_out, _pin_changes, 1.0, 2),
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
    alone, together, work, later = CASES[name]
    # The PIN of the token has to be the configured one again, also if the time was too short.
    share = _SHARE_BEFORE_PINS if name == "pin-changes" else 1.0
    group = Group(start, number, time.monotonic() + limit * share, limit * (1 - share))
    try:
        if rounds := group.begin(alone, work, later, rounds, seconds):
            together(group, rounds, seconds)
            group.all(group.members, "end")
    except StopError:
        pass
    finally:
        for process in group.members:
            process.kill()
    if "too_slow" in group.found:
        group.found["too_slow"] /= share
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
