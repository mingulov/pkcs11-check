"""Two threads use one session at the same time.

A session has one active operation of a kind. What a second ``C_*Init`` may do depends on
whether it can overlap with the other call, so every test has two parts:

1. In turn. Thread B calls after the call of thread A returned. The operation is active, so
   thread B must get CKR_OPERATION_ACTIVE, whichever thread started the operation.
2. Together. Both threads are released at once. PKCS#11 v3.2 (CKR_SESSION_CLOSED) leaves
   the use of one session by several threads at the same time undefined, so two accepted
   or two refused calls are reported as a deviation, not as a failure. A crash, a hang, or
   a wrong result of the operation that was accepted always fails.

Two calls overlap if neither returned before the other one was made. That is measured in
the caller. If it never happens, the test says so and does not pass.

The threads are announced with ``CKF_OS_LOCKING_OK``: without it, an application promises
not to call from several threads. The tests are opt-in (``--thread-safe``).
"""

from __future__ import annotations

import ctypes
import hashlib
import threading
import time
from collections.abc import Callable, Generator
from ctypes import byref
from dataclasses import dataclass
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.classification import fail_as, xfail_as
from pkcs11_check.core.time_factor import stretched
from pkcs11_check.fixtures import RawSession
from pkcs11_check.raw.pack import mech_simple
from pkcs11_check.raw.recipes import destroy_quietly, output_bytes, output_of, to_ubyte_buf
from pkcs11_check.raw.rv import ckr_name, expect_rv, is_standard_ckr, is_vendor_defined_ckr
from pkcs11_check.raw.types_std import (
    CK_C_INITIALIZE_ARGS,
    CK_ULONG,
    CKF_OS_LOCKING_OK,
    CKM_AES_CMAC,
    CKM_GENERIC_SECRET_KEY_GEN,
    CKM_SHA256,
    CKM_SHA256_HMAC,
    CKR_CANT_LOCK,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_KEY_HANDLE_INVALID,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
    CKR_OK,
    CKR_OPERATION_ACTIVE,
)
from pkcs11_check.testcases._block_cipher import block_cipher_or_skip
from pkcs11_check.testcases.conftest import classify_lifecycle_refusal, gen_aes_key_or_xfail

pytestmark = [pytest.mark.stress, pytest.mark.state_machine, pytest.mark.thread_safe]

#: Overlapping pairs that a test wants, and pairs that it makes at most to get them.
OVERLAPS = 8
MAX_PAIRS = 100
#: Meetings of the threads before the call. After the first ones both threads are awake; a
#: thread that has to wake up first is later than a fast module needs for the whole call.
WARM_UP = 10
#: A call that takes longer than this hangs. A slow remote module stays far below.
HANG_SECONDS = stretched(60.0)

_DATA = bytes(range(256)) * 16

#: Calls that never returned. The module is still busy with them, so it is left alone.
_hung: list[str] = []


@pytest.fixture(scope="module")
def threads_announced(p11_module: Any) -> Generator[str | None]:
    """Initialize the library again for use by several threads; yield why that failed."""
    raw = p11_module.raw
    if p11_module.owns_initialization is False:
        yield "other code initialized the library, so it may not expect several threads"
        return
    classify_lifecycle_refusal(int(raw.C_Finalize(None)), operation="C_Finalize")
    args = CK_C_INITIALIZE_ARGS()
    args.flags = int(CKF_OS_LOCKING_OK)
    rv = int(raw.C_Initialize(byref(args)))
    if rv != CKR_OK:
        classify_lifecycle_refusal(int(raw.C_Initialize(None)), operation="C_Initialize")
        if rv != CKR_CANT_LOCK:
            classify_lifecycle_refusal(rv, operation="C_Initialize")
        yield "the module returned CKR_CANT_LOCK for CKF_OS_LOCKING_OK"
        return
    yield None
    if _hung:
        # C_Finalize is undefined while another call runs, and it could hang as well.
        p11_module.owns_initialization = False
        return
    classify_lifecycle_refusal(int(raw.C_Finalize(None)), operation="C_Finalize")
    classify_lifecycle_refusal(int(raw.C_Initialize(None)), operation="C_Initialize")


@pytest.fixture
def p11_raw_session(
    threads_announced: str | None, p11_module: Any, p11_config: Any
) -> Generator[RawSession]:
    """The usual fresh session, in a library that expects threads and may hang."""
    from pkcs11_check import fixtures

    if threads_announced is not None:
        pytest.skip(threads_announced)
    if _hung:
        fail_as(
            "crash",
            kind="lifecycle",
            label="same session",
            summary=f"not started: {_hung[0]} of an earlier test still has not returned",
        )
    raw, sh, slot_id, logged_in = fixtures._open_or_reinit(p11_module, p11_config)
    bootstrap = dict(raw.call_log)
    raw.reset_call_log()
    raw.reset_used_mechanisms()
    fixtures._apply_rv_trace(raw, p11_config)
    yield RawSession(raw, sh, slot_id, bootstrap_call_counts=bootstrap)
    if not _hung:
        fixtures._teardown_session(raw, sh, logged_in, fixture_name="p11_raw_session")


@dataclass(frozen=True)
class Call:
    """One call of one thread, with the time in nanoseconds when it was made and returned."""

    name: str
    rv: int
    start: int
    end: int

    def __str__(self) -> str:
        return f"{self.name} returned {ckr_name(self.rv)}"


@dataclass(frozen=True)
class Operation:
    """An operation that is started by ``init`` and gives ``expected`` at its end.

    ``finish`` makes the remaining calls. It returns the last function that it called, the
    code of it, and the output.
    """

    init_name: str
    init: Callable[[], int]
    finish: Callable[[], tuple[str, int, bytes]]
    expected: bytes


def _run_threads(*work: tuple[str, Callable[[], int]], first_leads: bool = False) -> list[Call]:
    """Make one call in each of the new threads, all released at once, and wait for them.

    With ``first_leads`` the others are released when the first thread makes its call,
    which must be the longer one. A call that does not return within ``HANG_SECONDS`` fails
    the test.
    """
    start_line = threading.Barrier(len(work))
    leading = threading.Event()
    calls: dict[int, Call] = {}
    errors: list[BaseException] = []

    def thread(index: int) -> None:
        name, call = work[index]
        try:
            for _ in range(WARM_UP):
                start_line.wait(HANG_SECONDS)
            if index == 0 or not first_leads:
                leading.set()
            else:
                leading.wait(HANG_SECONDS)
            start = time.perf_counter_ns()
            rv = int(call())
            calls[index] = Call(name, rv, start, time.perf_counter_ns())
        except BaseException as error:  # noqa: BLE001 - raised again in the main thread
            errors.append(error)

    # Daemons: a call that hangs must not keep the process alive.
    threads = [threading.Thread(target=thread, args=(i,), daemon=True) for i in range(len(work))]
    for item in threads:
        item.start()
    deadline = time.monotonic() + HANG_SECONDS
    for item in threads:
        item.join(max(0.0, deadline - time.monotonic()))
    running = [name for (name, _), item in zip(work, threads, strict=True) if item.is_alive()]
    if running:
        _hung.extend(running)
        returned = "; ".join(str(call) for call in calls.values()) or "no call returned"
        fail_as(
            "crash",
            kind="lifecycle",
            label="same session",
            operation=running[0],
            summary=f"{' and '.join(running)} did not return within {HANG_SECONDS:g} s "
            f"({returned})",
        )
    for error in errors:
        if isinstance(error, OSError):  # ctypes on Windows: a fault inside the module
            fail_as(
                "crash",
                kind="lifecycle",
                label="same session",
                summary=f"the module crashed in {' or '.join(name for name, _ in work)}: {error}",
            )
        raise error
    return [calls[index] for index in range(len(work))]


def _overlapped(first: Call, second: Call) -> bool:
    """Whether neither call returned before the other one was made."""
    return first.start < second.end and second.start < first.end


def _broken(reason: str, kind: str, operation: str, text: str, calls: list[Call]) -> None:
    """Fail with the calls of both threads."""
    fail_as(
        reason,
        kind=kind,
        label="same session",
        operation=operation,
        summary=f"{text} ({'; '.join(str(call) for call in calls)})",
        detail={"calls": _timeline(calls)},
    )


def _timeline(calls: list[Call]) -> list[dict[str, Any]]:
    """The calls with their times in microseconds from the first one."""
    zero = min(call.start for call in calls)
    return [
        {
            "function": call.name,
            "rv": ckr_name(call.rv),
            "from_us": (call.start - zero) / 1000,
            "to_us": (call.end - zero) / 1000,
        }
        for call in calls
    ]


class Deviations:
    """What a module may do but should not. Each kind is reported once, with an example."""

    def __init__(self, operation: str) -> None:
        self.operation = operation
        self.seen: dict[str, tuple[str, list[Call], int]] = {}

    def add(self, reason: str, text: str, calls: list[Call]) -> None:
        _, example, count = self.seen.get(text, (reason, calls, 0))
        self.seen[text] = (reason, example, count + 1)

    def refusal(self, call: Call, calls: list[Call]) -> None:
        """Judge the code of a call that had to be refused, and was."""
        _require_known(calls)
        if call.rv != CKR_OPERATION_ACTIVE:
            text = f"{call} instead of CKR_OPERATION_ACTIVE"
            self.add("nonspec_reject", text, calls)

    def report(self) -> None:
        records = [
            classification.record_as(
                reason,
                label="same session",
                operation=self.operation,
                expected=CKR_OPERATION_ACTIVE,
                actual=calls[-1].rv,
                summary=f"{text} ({'; '.join(str(call) for call in calls)})",
                detail={"times": count, "calls": _timeline(calls)},
            )
            for text, (reason, calls, count) in self.seen.items()
        ]
        classification.raise_strongest(records)


def _require_known(calls: list[Call]) -> None:
    for call in calls:
        if not is_standard_ckr(call.rv) and not is_vendor_defined_ckr(call.rv):
            _broken("self_contradiction", "metadata", call.name, "undefined return value", calls)


def _end(operation: Operation) -> tuple[str, int, bytes]:
    """End the operation in a thread of its own, so that a hang is noticed here too."""
    result: list[tuple[str, int, bytes]] = []

    def finish() -> int:
        result.append(operation.finish())
        return result[0][1]

    _run_threads((f"the call that ends the operation of {operation.init_name}", finish))
    return result[0]


def _finish(operation: Operation, calls: list[Call]) -> None:
    """The operation that was accepted must give its result, whatever else was tried."""
    function, rv, output = _end(operation)
    if rv != CKR_OK:
        text = f"{operation.init_name} was accepted, but then {function} returned {ckr_name(rv)}"
        _broken("self_contradiction", "lifecycle", function, text, calls)
    if output != operation.expected:
        text = f"{function} gave a wrong result after a second thread used the session"
        _broken("wrong_result", "crypto", function, text, calls)


def _works_alone(operation: Operation) -> None:
    """One thread does the operation. What fails here says nothing about threads."""
    init = _run_threads((operation.init_name, operation.init))[0]
    expect_rv(init.rv, CKR_OK, operation=operation.init_name)
    function, rv, output = _end(operation)
    if rv == CKR_FUNCTION_NOT_SUPPORTED:
        pytest.skip(f"{function} is not supported by the module")
    if rv != CKR_OK:
        xfail_as(
            "not_operational",
            label="same session",
            operation=function,
            actual=rv,
            summary=f"{function} returned {ckr_name(rv)} for one thread alone; "
            "threads were not started",
        )
    if output != operation.expected:
        fail_as(
            "wrong_result",
            kind="crypto",
            label="same session",
            operation=function,
            summary=f"{function} gave a wrong result for one thread alone",
        )


def _never_overlapped(pairs: int, names: str) -> None:
    pytest.skip(
        f"{names} never overlapped in {pairs} attempts: they gave the right results in turn, "
        "but nothing is known about both at the same time"
    )


def _race_inits(rs: RawSession, operation: Operation) -> None:
    """Two threads start the same operation in one session."""
    name = operation.init_name
    found = Deviations(name)

    def racer() -> int:
        return operation.init()

    _works_alone(operation)
    # In turn: only the second call is refused, and the first operation goes on.
    in_turn = [_run_threads((name, racer))[0], _run_threads((name, racer))[0]]
    _judge_in_turn(name, in_turn, found)
    _finish(operation, in_turn)

    overlaps = pairs = 0
    while overlaps < OVERLAPS and pairs < MAX_PAIRS:
        calls = sorted(_run_threads((name, racer), (name, racer)), key=lambda call: call.start)
        pairs += 1
        _require_known(calls)
        accepted = [call for call in calls if call.rv == CKR_OK]
        if not _overlapped(*calls):
            _judge_in_turn(name, calls, found)
        else:
            overlaps += 1
            if len(accepted) == 2:
                found.add("honest_deviation", f"two threads both started {name[2:-4]}", calls)
            for call in calls:
                if call.rv != CKR_OK and accepted:
                    found.refusal(call, calls)
            if not accepted:
                found.add("honest_deviation", f"{name} refused both threads", calls)
                again = _run_threads((name, racer))[0]
                if again.rv != CKR_OK:
                    text = "the session is blocked after both threads were refused"
                    _broken("self_contradiction", "lifecycle", name, text, [*calls, again])
        _finish(operation, calls)
    found.report()
    if not overlaps:
        _never_overlapped(pairs, f"two calls of {name}")


def _judge_in_turn(name: str, calls: list[Call], found: Deviations) -> None:
    """The second call was made after the first one returned: the order is known."""
    _require_known(calls)
    first, second = calls
    if first.rv != CKR_OK:
        text = f"{name} was refused although no operation was active"
        _broken("self_contradiction", "lifecycle", name, text, calls)
    if second.rv == CKR_OK:
        text = f"{name} was accepted while the operation of another thread was active"
        _broken("accepted_invalid", "lifecycle", name, text, calls)
    found.refusal(second, calls)


@dataclass(frozen=True)
class Second:
    """The call of thread B while the operation of thread A is active.

    ``allowed`` are the codes that refuse it properly. ``may_succeed`` says that the
    standard does not clearly forbid the second operation.
    """

    name: str
    call: Callable[[], int]
    allowed: tuple[int, ...] = (int(CKR_OPERATION_ACTIVE),)
    may_succeed: bool = False


def _try_during(
    operation: Operation, update_name: str, update: Callable[[], int], second: Second
) -> None:
    """Thread B tries to start something while thread A works on its own operation.

    The operation is active before, during and after the update, so every order of the two
    calls has the same right answer.
    """
    found = Deviations(second.name)

    def start() -> Call:
        call = _run_threads((operation.init_name, operation.init))[0]
        if call.rv != CKR_OK:
            text = f"{call.name} was refused although no operation was active"
            _broken("self_contradiction", "lifecycle", call.name, text, [call])
        return call

    def judge(first: Call, other: Call, *, together: bool) -> bool:
        """Return whether the session still has only the operation of thread A."""
        calls = [first, other]
        _require_known(calls)
        if other.rv != CKR_OK:
            if other.rv not in second.allowed:
                found.refusal(other, calls)
        elif together or second.may_succeed:
            text = f"{other.name} was accepted while {operation.init_name[2:-4]} was active"
            found.add("honest_deviation", text, calls)
        else:
            text = f"{other.name} was accepted while the operation of another thread was active"
            _broken("accepted_invalid", "lifecycle", other.name, text, calls)
        if first.rv != CKR_OK:
            text = f"{first.name} was stopped by the call of another thread"
            _broken("self_contradiction", "lifecycle", first.name, text, calls)
        return other.rv != CKR_OK

    _works_alone(operation)
    started = start()
    in_turn = _run_threads((second.name, second.call))[0]
    alone = judge(started, in_turn, together=False)
    updated = _run_threads((update_name, update))[0]
    judge(updated, in_turn, together=False)
    _finish(operation, [started, in_turn, updated])

    overlaps = pairs = 0
    while alone and overlaps < OVERLAPS and pairs < MAX_PAIRS:
        start()
        first, other = _run_threads(
            (update_name, update), (second.name, second.call), first_leads=True
        )
        pairs += 1
        together = _overlapped(first, other)
        overlaps += together
        alone = judge(first, other, together=together)
        _finish(operation, [first, other])
    found.report()
    if not overlaps:
        _never_overlapped(pairs, f"{update_name} and {second.name}")


class TestSameSessionInitRace:
    """Two threads call into the same session; the accepted operation must not suffer."""

    def test_digest_init_race(self, p11_raw_session: RawSession) -> None:
        """Two threads call C_DigestInit: one starts a digest, and that digest is right."""
        rs = p11_raw_session
        if not rs.has_mechanism("SHA256"):
            pytest.skip("CKM_SHA256 not supported")
        mech = mech_simple(CKM_SHA256)

        def digest() -> tuple[str, int, bytes]:
            out, size = (ctypes.c_ubyte * 64)(), CK_ULONG(64)
            rv = rs.raw.C_Digest(rs.sh, to_ubyte_buf(_DATA), len(_DATA), out, byref(size))
            return "C_Digest", int(rv), output_of("C_Digest", rv, out, size.value)

        operation = Operation(
            "C_DigestInit",
            lambda: int(rs.raw.C_DigestInit(rs.sh, mech.byref())),
            digest,
            hashlib.sha256(_DATA).digest(),
        )
        _race_inits(rs, operation)

    def test_encrypt_init_race(self, p11_raw_session: RawSession) -> None:
        """Two threads call C_EncryptInit: one starts, and its ciphertext is right."""
        rs = p11_raw_session
        mode = block_cipher_or_skip(rs)
        key = gen_aes_key_or_xfail(rs, 256)
        try:
            mech = mode.packed()

            def init_encrypt() -> int:
                return int(rs.raw.C_EncryptInit(rs.sh, mech.byref(), key))

            def encrypt() -> tuple[str, int, bytes]:
                out, size = (ctypes.c_ubyte * (len(_DATA) + 32))(), CK_ULONG(len(_DATA) + 32)
                data = to_ubyte_buf(_DATA)
                rv = rs.raw.C_Encrypt(rs.sh, data, len(_DATA), out, byref(size))
                return "C_Encrypt", int(rv), output_of("C_Encrypt", rv, out, size.value)

            expected = mode.encrypt(rs, key, _DATA)
            _race_inits(rs, Operation("C_EncryptInit", init_encrypt, encrypt, expected))
        finally:
            if not _hung:
                destroy_quietly(rs.raw, rs.sh, key)

    def test_init_during_update_returns_operation_active(self, p11_raw_session: RawSession) -> None:
        """C_EncryptInit during the C_EncryptUpdate of another thread is refused.

        The ciphertext of the first thread must not change.
        """
        rs = p11_raw_session
        mode = block_cipher_or_skip(rs)
        key = gen_aes_key_or_xfail(rs, 256)
        try:
            mech, mech_b = mode.packed(), mode.packed()
            parts: list[bytes] = []

            def init() -> int:
                parts.clear()
                return int(rs.raw.C_EncryptInit(rs.sh, mech.byref(), key))

            def update() -> int:
                out, size = (ctypes.c_ubyte * (len(_DATA) + 32))(), CK_ULONG(len(_DATA) + 32)
                data = to_ubyte_buf(_DATA)
                rv = int(rs.raw.C_EncryptUpdate(rs.sh, data, len(_DATA), out, byref(size)))
                if rv == CKR_OK:
                    parts.append(output_bytes("C_EncryptUpdate", out, size.value))
                return rv

            def finish() -> tuple[str, int, bytes]:
                if not parts and (rv := update()) != CKR_OK:
                    return "C_EncryptUpdate", rv, b""
                out, size = (ctypes.c_ubyte * 64)(), CK_ULONG(64)
                rv = int(rs.raw.C_EncryptFinal(rs.sh, out, byref(size)))
                return (
                    "C_EncryptFinal",
                    rv,
                    b"".join(parts) + output_of("C_EncryptFinal", rv, out, size.value),
                )

            def reinit_attempt() -> int:
                return int(rs.raw.C_EncryptInit(rs.sh, mech_b.byref(), key))

            _try_during(
                Operation("C_EncryptInit", init, finish, mode.encrypt(rs, key, _DATA)),
                "C_EncryptUpdate",
                update,
                Second("C_EncryptInit", reinit_attempt),
            )
        finally:
            if not _hung:
                destroy_quietly(rs.raw, rs.sh, key)

    def test_digest_init_then_sign_init_other_thread(self, p11_raw_session: RawSession) -> None:
        """C_SignInit during the digest of another thread does not disturb the digest.

        It should be refused with CKR_OPERATION_ACTIVE. The standard names a digest together
        with an encryption as what prevents a signature, so a token that accepts it next to
        a digest alone is reported as a deviation, and its digest must still be right.
        """
        rs = p11_raw_session
        if not rs.has_mechanism("SHA256"):
            pytest.skip("CKM_SHA256 not supported")
        mech = mech_simple(CKM_SHA256)
        updates: list[int] = []

        def init() -> int:
            updates.clear()
            return int(rs.raw.C_DigestInit(rs.sh, mech.byref()))

        def update() -> int:
            rv = int(rs.raw.C_DigestUpdate(rs.sh, to_ubyte_buf(_DATA), len(_DATA)))
            if rv == CKR_OK:
                updates.append(rv)
            return rv

        def finish() -> tuple[str, int, bytes]:
            if not updates and (rv := update()) != CKR_OK:
                return "C_DigestUpdate", rv, b""
            out, size = (ctypes.c_ubyte * 64)(), CK_ULONG(64)
            rv = int(rs.raw.C_DigestFinal(rs.sh, out, byref(size)))
            return "C_DigestFinal", rv, output_of("C_DigestFinal", rv, out, size.value)

        sign_mechanism, key = _signing_key(rs)
        # Without a key the request is invalid in itself. A module may look at that first.
        sign_mech = mech_simple(CKM_SHA256 if sign_mechanism is None else sign_mechanism)

        def sign_init_attempt() -> int:
            return int(rs.raw.C_SignInit(rs.sh, sign_mech.byref(), key))

        about_the_request = (CKR_KEY_HANDLE_INVALID, CKR_KEY_TYPE_INCONSISTENT)
        allowed = [CKR_OPERATION_ACTIVE]
        if sign_mechanism is None:
            allowed += [*about_the_request, CKR_MECHANISM_INVALID]
        try:
            _try_during(
                Operation("C_DigestInit", init, finish, hashlib.sha256(_DATA).digest()),
                "C_DigestUpdate",
                update,
                Second(
                    "C_SignInit",
                    sign_init_attempt,
                    tuple(int(rv) for rv in allowed),
                    may_succeed=sign_mechanism is not None,
                ),
            )
        finally:
            if key and not _hung:
                destroy_quietly(rs.raw, rs.sh, key)


def _signing_key(rs: RawSession) -> tuple[int | None, int]:
    """A mechanism and key with which C_SignInit works alone, or ``(None, 0)``."""
    from pkcs11_check.raw.recipes import sign_single
    from pkcs11_check.raw.rv import CkrAssertionError
    from pkcs11_check.raw.types_std import CKA_SIGN, CKM_AES_KEY_GEN
    from pkcs11_check.testcases._usable_sizes import gen_aes_key

    for name, mechanism, generator_name, generator in (
        ("SHA256_HMAC", CKM_SHA256_HMAC, "GENERIC_SECRET_KEY_GEN", CKM_GENERIC_SECRET_KEY_GEN),
        ("AES_CMAC", CKM_AES_CMAC, "AES_KEY_GEN", CKM_AES_KEY_GEN),
    ):
        if not rs.has_mechanism(name) or not rs.has_mechanism(generator_name):
            continue
        key = 0
        try:
            key = gen_aes_key(rs.raw, rs.sh, 256, attrs={CKA_SIGN: True}, mechanism=generator)
            sign_single(rs.raw, rs.sh, key, int(mechanism), b"alone")
        except CkrAssertionError:
            # Only a means, and other tests judge it. The session has no operation left.
            if key:
                destroy_quietly(rs.raw, rs.sh, key)
            continue
        return int(mechanism), key
    return None, 0
