"""Calls in an asynchronous session (PKCS#11 v3.2), whose answer may come later.

In a session with CKF_ASYNC_SESSION a module may answer any call with CKR_PENDING. Then
C_AsyncComplete with the name of the function gives the result. A module that does its work at
once is as right as one that makes every call pending, C_DigestInit and C_CloseSession too. So
the tests make every call through `Session`, and judge the result only.

The module may write into the buffers of a pending call until the call is complete or the
session is closed. Memory that Python has given to something else by then would be overwritten,
also after a test that failed early. So every buffer stays until the process ends.
"""

from __future__ import annotations

import ctypes
import time
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from ctypes import byref
from functools import partial
from typing import Any

import pytest

from pkcs11_check.classification import fail_as, record_as, xfail_as
from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.core.time_factor import stretched
from pkcs11_check.raw.api import ckm_name
from pkcs11_check.raw.recipes import request_session_reopen, to_ubyte_buf
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name, is_refusal, last_call
from pkcs11_check.raw.types_std import (
    CK_ASYNC_DATA,
    CK_TOKEN_INFO,
    CK_ULONG,
    CKF_ASYNC_SESSION,
    CKF_ASYNC_SESSION_SUPPORTED,
    CKR_ARGUMENTS_BAD,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_OK,
    CKR_OPERATION_NOT_INITIALIZED,
    CKR_PENDING,
    CKR_SESSION_ASYNC_NOT_SUPPORTED,
    CKR_SESSION_CLOSED,
    CKR_SESSION_HANDLE_INVALID,
)
from pkcs11_check.testcases._capability_claims import _enclosing_test_qualname
from pkcs11_check.testcases._further_session import READ_WRITE, open_alongside
from pkcs11_check.testcases._genuine_step import step_accepted
from pkcs11_check.testcases._probes.runner import (
    HUNG_PROBE_TIMEOUT_SECONDS,
    default_probe_timeout,
    time_for_probes,
)

ASYNCHRONOUS = int(READ_WRITE | CKF_ASYNC_SESSION)
NOT_OFFERED = "the token does not offer asynchronous sessions (CKF_ASYNC_SESSION_SUPPORTED)"

_FIRST_PAUSE = 0.002
_LONGEST_PAUSE = stretched(1.0)
_clock = time.monotonic
_sleep = time.sleep

_UNTOUCHED = 0xA5
_GUARD = 64
#: What the module may still read or write. It is never freed, see above.
_kept: list[object] = []
#: The functions of which a call was still pending at its limit. Further calls get less time then.
_never_ended: set[str] = set()


def reset() -> None:
    """Test hook: forget the calls that were never completed."""
    _never_ended.clear()


class Output:
    """A buffer of ``room`` bytes for a result, with a guard behind it."""

    def __init__(self, room: int) -> None:
        self.room = room
        self.buffer = to_ubyte_buf(bytes([_UNTOUCHED]) * (room + _GUARD))
        self.length = CK_ULONG(room)

    @property
    def address(self) -> int:
        return ctypes.addressof(self.buffer)

    def contents(self) -> bytes:
        """All bytes, also the guard."""
        return bytes(self.buffer)

    def guard_is_whole(self) -> bool:
        return self.contents()[self.room :] == bytes([_UNTOUCHED]) * _GUARD


class Call:
    """One call: its answer so far, and its results once it is complete."""

    def __init__(self, function: str, rv: int, output: Output | None) -> None:
        self.function, self.rv, self.output = function, rv, output
        #: Holds the results if C_AsyncComplete gave them.
        self.result: CK_ASYNC_DATA | None = None
        #: Whether C_AsyncComplete gets a place for them.
        self.wants_result = True

    @property
    def pending(self) -> bool:
        return self.rv == CKR_PENDING

    @property
    def size(self) -> int:
        """The size of the result, as the module tells it."""
        if self.result is not None:
            return int(self.result.ulValue)
        return 0 if self.output is None else int(self.output.length.value)

    def value(self) -> bytes:
        """The result. Its size was checked, so nothing behind the buffer is read."""
        assert self.output is not None
        return self.output.contents()[: self.size]


def function_name(function: str) -> Any:
    return to_ubyte_buf(function.encode() + b"\0")


def ask(raw: Any, sh: int, function: str, result: CK_ASYNC_DATA | None) -> int:
    """C_AsyncComplete for ``function``, once."""
    pointer = None if result is None else byref(result)
    return int(raw.C_AsyncComplete(sh, function_name(function), pointer))


def _time_to_wait(function: str) -> int:
    """Seconds for one call: what a probe process of this test would get for all of its calls."""
    if function in _never_ended:
        return 1
    limit = default_probe_timeout()
    return min(limit, stretched(HUNG_PROBE_TIMEOUT_SECONDS)) if _never_ended else limit


def _time_to_wait_for_all(functions: Sequence[str]) -> float:
    """Seconds for calls that a module may do one after the other.

    That is the time of each of them, as far as the test has it, but never less than for one.
    """
    limits = [_time_to_wait(function) for function in functions] or [0]
    left = time_for_probes()
    return sum(limits) if left is None else min(sum(limits), max(*limits, left))


def wait_for_all(
    questions: Sequence[tuple[Any, int, str, CK_ASYNC_DATA | None]], limit: float
) -> list[tuple[int, bool]]:
    """Ask until each call is complete, or for ``limit`` seconds.

    A question is the module, the session, the function and the place for the result. Each
    round asks for every call that is still pending, in the given order: a module may do them
    one after the other, so it may need any of them to be fetched first.

    Returns for each the last answer, and whether the result stayed as it was with each
    CKR_PENDING. The first questions come at once and the pauses grow: a short operation costs
    little time, and a long one few calls, which may go over a network.
    """
    end = _clock() + limit
    pause = _FIRST_PAUSE
    answers = [(int(CKR_PENDING), True)] * len(questions)
    while True:
        for number, (raw, sh, function, result) in enumerate(questions):
            rv, unchanged = answers[number]
            if rv != CKR_PENDING:
                continue
            before = None if result is None else bytes(result)
            rv = ask(raw, sh, function, result)
            if rv == CKR_PENDING and result is not None and bytes(result) != before:
                unchanged = False
            answers[number] = rv, unchanged
        left = end - _clock()
        if left <= 0 or all(rv != CKR_PENDING for rv, _unchanged in answers):
            return answers
        _sleep(min(pause, left))
        pause = min(2 * pause, _LONGEST_PAUSE)


def wait_for(
    raw: Any, sh: int, function: str, result: CK_ASYNC_DATA | None, limit: float
) -> tuple[int, bool]:
    """`wait_for_all` for one call."""
    return wait_for_all([(raw, sh, function, result)], limit)[0]


class Session:
    """The calls of a test in one session, each of them started, or run to its end."""

    def __init__(self, raw: Any, sh: int, *, asynchronous: bool = True) -> None:
        self.raw, self.sh = raw, sh
        self._asynchronous = asynchronous
        #: For each function that was called: whether its calls were pending.
        self.answers: dict[str, set[bool]] = {}

    def start(
        self, function: str, *args: Any, output: Output | None = None, keep: object = None
    ) -> Call:
        """Call ``function``. ``output`` gives its last two arguments, the buffer and its size.

        ``keep`` is what the module can reach through pointers inside ``args``.
        """
        if output is not None:
            args = (*args, output.buffer, byref(output.length))
        _kept.append((args, output, keep))
        call = Call(function, int(getattr(self.raw, function)(self.sh, *args)), output)
        last_call.seen = last_call.work = None  # an ordinary session proves nothing for this one
        self.answers.setdefault(function, set()).add(call.pending)
        if not call.pending:
            _judge_output(call)
        elif not self._asynchronous:
            request_session_reopen()
            fail_as(
                "self_contradiction",
                kind="lifecycle",
                label=f"{function} in an ordinary session",
                operation=function,
                actual=call.rv,
                summary=f"{function} answered CKR_PENDING in a session that was opened without "
                "CKF_ASYNC_SESSION, so the client does not expect a later result",
            )
        return call

    def finish(self, call: Call, *, without_result: bool = False) -> Call:
        """Wait for ``call`` if it is pending.

        ``without_result`` passes NULL for the results, as the example of the standard does for
        functions that have none.
        """
        if call.pending:
            call.wants_result = not without_result
            (judge,) = wait_in_turn([(self, call)])
            judge()
        return call

    def judge_end(self, call: Call, unchanged: bool, limit: float) -> Call:
        """Judge the last answer about a ``call`` that was pending, see `wait_for_all`."""
        if call.result is None and call.rv == CKR_ARGUMENTS_BAD:
            return self._finish_after_refused_null(call)
        if not unchanged:
            _record_about_result(call, "changed *pResult although it answered CKR_PENDING")
        if call.pending:
            _never_ended.add(call.function)
            _never_ends(call, f"it was still pending after {limit:.0f} s")
        if call.rv in (CKR_OPERATION_NOT_INITIALIZED, CKR_FUNCTION_NOT_SUPPORTED):
            _never_ends(call, f"C_AsyncComplete returned {ckr_name(call.rv)} for it")
        _judge_completed(call)
        return call

    def _finish_after_refused_null(self, call: Call) -> Call:
        """The arguments of the call are right, so the module may dislike the NULL."""
        refused, call.rv = call.rv, int(CKR_PENDING)
        self.finish(call)
        record_as(
            "honest_deviation",
            kind="metadata",
            label=f"C_AsyncComplete for {call.function} without CK_ASYNC_DATA",
            operation="C_AsyncComplete",
            expected=CKR_OK,
            actual=refused,
            summary=f"C_AsyncComplete for {call.function} refused NULL_PTR for the results, which "
            "the example of the standard passes for a function that has none",
        )
        return call

    def run(
        self, function: str, *args: Any, output: Output | None = None, keep: object = None
    ) -> Call:
        """Call ``function`` and wait until it is complete."""
        return self.finish(self.start(function, *args, output=output, keep=keep))

    def ask_about_ended(self, function: str, output: Output | None) -> tuple[Call, bool]:
        """What C_AsyncComplete tells in the end about a call that should be over.

        ``output`` is the buffer of the call. Also returns whether it was ever pending. Only the
        fields of a result are judged here.
        """
        call = Call(function, int(CKR_PENDING), output)
        call.result = CK_ASYNC_DATA()
        _kept.append(call.result)
        call.rv, _unchanged = wait_for(self.raw, self.sh, function, call.result, 0)
        waited = call.pending
        if waited:
            limit = _time_to_wait(function)
            call.rv, _unchanged = wait_for(self.raw, self.sh, function, call.result, limit)
        last_call.seen = last_call.work = None
        if call.pending:
            _never_ended.add(function)
        elif call.rv == CKR_OK:
            _judge_completed(call)
        return call, waited

    def join(self, function: str, number: int, output: Output) -> Call:
        """C_AsyncJoin. The call is pending if the module took the identifier ``number``.

        CKR_PENDING is not in the list of its return values, but like CKR_OK it can only mean
        that the session has the operation now.
        """
        _kept.append(output)
        rv = int(
            self.raw.C_AsyncJoin(
                self.sh, function_name(function), number, output.buffer, output.room
            )
        )
        last_call.seen = last_call.work = None
        call = Call(function, int(CKR_PENDING) if rv == CKR_OK else rv, output)
        self.answers.setdefault(function, set()).add(call.pending)
        return call

    def what_was_pending(self) -> str:
        """The functions that were pending, and those that answered at once."""
        always = [name for name, answers in self.answers.items() if answers == {True}]
        sometimes = [f"{name} (not each time)" for name, a in self.answers.items() if len(a) > 1]
        at_once = [name for name, answers in self.answers.items() if answers == {False}]
        if not always and not sometimes:
            return (
                "no call in the asynchronous session was pending, so this test did not see an "
                "asynchronous completion"
            )
        text = f"pending: {', '.join(always + sometimes)}"
        return f"{text}; {', '.join(at_once)} answered at once" if at_once else text

    def close(self, limit: float | None = None) -> int:
        """Close the session and return the answer.

        C_CloseSession may be pending as well. Then the session is gone at some point, and with
        it the handle with which C_AsyncComplete can ask.
        """
        rv = int(self.raw.C_CloseSession(self.sh))
        if rv == CKR_PENDING:
            limit = _time_to_wait("C_CloseSession") if limit is None else limit
            rv, _unchanged = wait_for(self.raw, self.sh, "C_CloseSession", None, limit)
            if rv == CKR_PENDING and limit:
                _never_ended.add("C_CloseSession")
            if rv in (CKR_SESSION_HANDLE_INVALID, CKR_SESSION_CLOSED):
                rv = int(CKR_OK)
        last_call.seen = last_call.work = None
        return rv


def wait_in_turn(calls: Sequence[tuple[Session, Call]]) -> list[Callable[[], object]]:
    """Wait for all pending ``calls`` together, also of several sessions.

    Returns for each the function that judges its end, so that a fault of one does not hide
    another one.
    """
    pending = [(session, call) for session, call in calls if call.pending]
    for _session, call in pending:
        call.result = CK_ASYNC_DATA() if call.wants_result else None
        _kept.append(call.result)
    limit = _time_to_wait_for_all([call.function for _session, call in pending])
    answers = wait_for_all(
        [(session.raw, session.sh, call.function, call.result) for session, call in pending], limit
    )
    last_call.seen = last_call.work = None
    judges: list[Callable[[], object]] = []
    left = iter(answers)
    for session, call in calls:
        if call.pending:
            call.rv, unchanged = next(left)
            judges.append(partial(session.judge_end, call, unchanged, limit))
        else:
            judges.append(lambda: None)
    return judges


def _never_ends(call: Call, why: str) -> None:
    fail_as(
        "self_contradiction",
        kind="lifecycle",
        label=f"{call.function} never completes",
        operation=call.function,
        expected=CKR_OK,
        actual=call.rv,
        summary=f"{call.function} was pending, but {why}, so the client never gets its result",
    )


def _record_about_result(call: Call, what: str) -> None:
    record_as(
        "self_contradiction",
        kind="lifecycle",
        label=f"CK_ASYNC_DATA of {call.function}",
        operation="C_AsyncComplete",
        summary=f"C_AsyncComplete for {call.function} {what}",
    )


def _judge_completed(call: Call) -> None:
    """The fields of CK_ASYNC_DATA after C_AsyncComplete gave the result or an error."""
    if call.result is None:
        return
    if call.rv == CKR_OK and call.result.ulVersion != 0:
        _record_about_result(call, f"set ulVersion to {call.result.ulVersion} instead of 0")
    if call.output is not None and (call.result.pValue or 0) != call.output.address:
        # Also after an error: the caller frees the buffer with this pointer.
        _record_about_result(call, "did not set pValue to the output buffer of the call")
    _judge_output(call)


def _judge_output(call: Call) -> None:
    if call.output is None:
        return
    room = call.output.room
    if not call.output.guard_is_whole():
        problem = f"wrote behind the end of a buffer of {room} bytes"
    elif call.rv == CKR_OK and call.size > room:
        problem = f"reported a result of {call.size} bytes in a buffer of {room} bytes"
    else:
        return
    fail_as(
        "self_contradiction",
        kind="policy",
        label=f"output buffer of {call.function}",
        operation=call.function,
        actual=call.rv,
        summary=f"{call.function} {problem}",
    )


def require_ok(rs: Any, call: Call, mechanism: int, what: str) -> None:
    """Go on only if the complete ``call`` succeeded. ``what`` names the genuine request."""
    try:
        allowed = step_accepted(rs, call.rv, call.function, mechanism, what)
    except CkrAssertionError as exc:
        exc.mechanism = int(mechanism)  # for the common rule, see `_unjudged_refusal`
        raise
    if not allowed:
        pytest.skip(f"the policy of the token does not allow {ckm_name(int(mechanism))}")


def token_offers_it(rs: Any) -> bool:
    """Whether the token sets CKF_ASYNC_SESSION_SUPPORTED."""
    info = CK_TOKEN_INFO()
    rv = int(rs.raw.C_GetTokenInfo(rs.slot_id, byref(info)))
    return rv == CKR_OK and bool(info.flags & CKF_ASYNC_SESSION_SUPPORTED)


def open_asynchronous(rs: Any) -> Session:
    """An asynchronous session on a token that offers them."""
    try:
        return Session(rs.raw, open_alongside(rs, flags=ASYNCHRONOUS))
    except CkrAssertionError as exc:
        if exc.rv != CKR_SESSION_ASYNC_NOT_SUPPORTED and not is_refusal(exc.rv):
            raise
        xfail_as(
            "not_operational",
            label="asynchronous session",
            operation="C_OpenSession",
            inherit_mechanism=False,
            expected=CKR_OK,
            actual=exc.rv,
            summary="the token sets CKF_ASYNC_SESSION_SUPPORTED, but C_OpenSession refuses "
            f"CKF_ASYNC_SESSION with {ckr_name(exc.rv)}",
        )


@contextmanager
def asynchronous_session(rs: Any, *, tell: bool = True) -> Iterator[Session]:
    """An asynchronous session for a test, which closes it.

    A note tells which functions were pending, unless the test does that itself (``tell``).
    """
    session = open_asynchronous(rs)
    try:
        yield session
    finally:
        session.close(limit=0 if _never_ended else None)
    if tell:
        note(
            session.what_was_pending(),
            ComplianceLevel.STANDARD,
            reference="PKCS#11 v3.2 C_AsyncComplete",
            test_id=_enclosing_test_qualname(),
        )
