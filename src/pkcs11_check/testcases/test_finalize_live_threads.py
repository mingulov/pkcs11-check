"""Finalize-with-live-threads lifecycle check (#116).

A dedicated child process inits with ``CKF_OS_LOCKING_OK``, runs N worker
threads (session -> GenerateRandom + AES/RSA keygen + digest), has each worker
destroy its objects and close its session BEFORE the idle barrier, then calls
``C_Finalize`` while the workers are alive-but-idle and joins them. Pass =
clean finalization + clean thread exit. ``C_Finalize`` returning ``CKR_OK``
while workers live is CORRECT (no-op); the check observes finalize + thread
exit, never judges the no-op.

Verdicts report finalize_rv, thread outcomes, termination, phases: WHAT
happened, never WHY. Crash/hang outranks every other row.

A slow token gets less work, and a token without room for the keys does the rest of it:
neither is a wrong result, and the time limit is left for a real hang.

Runs by default: the workers only make temporary session keys, in a child
process, so even a crash leaves nothing on the token.

Two more cases take the module out of memory after ``C_Finalize``, as a program with plug-ins
does. PKCS#11 does not speak about that, so only a crash or a hang is a failure. It is the usual
fault of a module that leaves data with a clean-up function of its own in a thread: the thread
calls it when it ends, and the function is no longer there.
"""

from __future__ import annotations

import os
import re
import sys
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Literal

import pytest

from pkcs11_check.classification import fail_as, xfail_as
from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.core.time_factor import stretched
from pkcs11_check.raw import without_login
from pkcs11_check.raw.bootstrap import resolve_slot_id, slot_positions
from pkcs11_check.raw.rv import (
    CkrAssertionError,
    ckr_name,
    is_standard_ckr,
    is_vendor_defined_ckr,
)
from pkcs11_check.raw.types_std import (
    CKR_ARGUMENTS_BAD,
    CKR_CRYPTOKI_NOT_INITIALIZED,
    CKR_DEVICE_MEMORY,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_HOST_MEMORY,
    CKR_OK,
    CKR_SESSION_COUNT,
    CKR_USER_NOT_LOGGED_IN,
)
from pkcs11_check.testcases._further_session import READ_WRITE, check_session_count_refusal
from pkcs11_check.testcases._probes.runner import ProbeResult, run_probe
from pkcs11_check.testcases._subprocess_preamble import pin_from_config
from pkcs11_check.testcases._subprocess_result import assert_subprocess_completed

#: Outer run_probe budget: setup + workload + finalize + join bound (Task 0 pin).
OUTER_BUDGET_SECONDS = stretched(120)
#: Shared first-pass join deadline inside the child (adopted contract): the
#: whole worker set shares this bound, so the join can never outrun the
#: outer budget at any worker count.
JOIN_BOUND_SECONDS = stretched(10)
#: Worker counts for the N=4 and N=16 legs (REDESIGN: plain task parameters).
N4_WORKERS = 4
N16_WORKERS = 16

#: C_Finalize spec return values (base spec C_Finalize section; CKR_OK = pass,
#: the rest are defined non-OK deviations, never findings by themselves).
_FINALIZE_LISTED_RVS = frozenset(
    {
        int(CKR_ARGUMENTS_BAD),
        int(CKR_CRYPTOKI_NOT_INITIALIZED),
        int(CKR_FUNCTION_FAILED),
        int(CKR_GENERAL_ERROR),
        int(CKR_HOST_MEMORY),
    }
)

#: Settings of the GNU C library: it fills memory that is given back, and does not keep small
#: blocks for the next request. A module that uses memory after it gave it back shows that then.
SHOW_USE_OF_FREED_MEMORY = "glibc.malloc.perturb=165:glibc.malloc.tcache_count=0"

_FINALIZE_RV_RE = re.compile(r"FINALIZE_RV=0x([0-9a-fA-F]{1,16})")


@dataclass
class ChildRecords:
    """Parsed child output protocol (pure data; verdicts live in decide_*)."""

    marker_lines: list[str] = field(default_factory=list)
    token_kind: str | None = None
    workers_echo: int | None = None
    join_first_echo: bool | None = None
    worker_done: list[int] = field(default_factory=list)
    stimulus_skipped: list[str] = field(default_factory=list)
    worker_failed: list[str] = field(default_factory=list)
    worker_crash: list[str] = field(default_factory=list)
    barrier_broken: list[str] = field(default_factory=list)
    cleanup_failed: list[str] = field(default_factory=list)
    finalize_enter: bool = False
    finalize_rv_lines: list[str] = field(default_factory=list)
    thread_timeout: list[str] = field(default_factory=list)
    still_alive: list[str] = field(default_factory=list)
    ok: bool = False
    unload_enter: bool = False
    unloaded: bool | None = None
    loaded_again: bool = False
    again_refused: str | None = None
    skip_cant_lock: bool = False
    skip_no_rng: list[str] = field(default_factory=list)
    setup_lines: list[str] = field(default_factory=list)


_MARKER_PREFIXES = (
    "TOKEN_KIND:",
    "WORKERS:",
    "JOIN_FIRST:",
    "WORKER_DONE:",
    "STIMULUS_SKIPPED:",
    "WORKER_FAILED:",
    "WORKER_CRASH:",
    "BARRIER_BROKEN:",
    "CLEANUP_FAILED:",
    "FINALIZE_RV=",
    "THREAD_TIMEOUT:",
    "STILL_ALIVE:",
    "UNLOADED:",
    "AGAIN_REFUSED:",
    "SKIP_NO_RNG:",
    "SETUP_XFAIL:",
)
_MARKER_WHOLE_LINES = frozenset(
    {"FINALIZE_ENTER", "UNLOAD_ENTER", "LOADED_AGAIN", "OK", "SKIP_CANT_LOCK"}
)


def _is_marker_line(line: str) -> bool:
    return line in _MARKER_WHOLE_LINES or line.startswith(_MARKER_PREFIXES)


def parse_child_records(stdout: str) -> ChildRecords:
    """Parse every child marker line into ChildRecords (pure, total)."""
    records = ChildRecords()
    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        if _is_marker_line(line):
            records.marker_lines.append(line)
        if line.startswith("TOKEN_KIND:"):
            records.token_kind = line.removeprefix("TOKEN_KIND:").strip()
        elif line.startswith("WORKERS:"):
            try:
                records.workers_echo = int(line.removeprefix("WORKERS:").strip())
            except ValueError:
                records.workers_echo = -1
        elif line.startswith("JOIN_FIRST:"):
            records.join_first_echo = line.removeprefix("JOIN_FIRST:").strip() == "1"
        elif line.startswith("WORKER_DONE:"):
            try:
                records.worker_done.append(int(line.removeprefix("WORKER_DONE:").strip()))
            except ValueError:
                records.worker_done.append(-1)
        elif line.startswith("STIMULUS_SKIPPED:"):
            records.stimulus_skipped.append(line.removeprefix("STIMULUS_SKIPPED:").strip())
        elif line.startswith("WORKER_FAILED:"):
            records.worker_failed.append(line.removeprefix("WORKER_FAILED:").strip())
        elif line.startswith("WORKER_CRASH:"):
            records.worker_crash.append(line.removeprefix("WORKER_CRASH:").strip())
        elif line.startswith("BARRIER_BROKEN:"):
            records.barrier_broken.append(line.removeprefix("BARRIER_BROKEN:").strip())
        elif line.startswith("CLEANUP_FAILED:"):
            records.cleanup_failed.append(line.removeprefix("CLEANUP_FAILED:").strip())
        elif line == "FINALIZE_ENTER":
            records.finalize_enter = True
        elif line.startswith("FINALIZE_RV="):
            records.finalize_rv_lines.append(line)
        elif line.startswith("THREAD_TIMEOUT:"):
            records.thread_timeout.append(line.removeprefix("THREAD_TIMEOUT:").strip())
        elif line.startswith("STILL_ALIVE:"):
            records.still_alive.append(line.removeprefix("STILL_ALIVE:").strip())
        elif line == "UNLOAD_ENTER":
            records.unload_enter = True
        elif line.startswith("UNLOADED:"):
            records.unloaded = line.removeprefix("UNLOADED:").strip() == "1"
        elif line == "LOADED_AGAIN":
            records.loaded_again = True
        elif line.startswith("AGAIN_REFUSED:"):
            records.again_refused = line.removeprefix("AGAIN_REFUSED:").strip()
        elif line == "OK":
            records.ok = True
        elif line == "SKIP_CANT_LOCK":
            records.skip_cant_lock = True
        elif line.startswith("SKIP_NO_RNG:"):
            records.skip_no_rng.append(line.removeprefix("SKIP_NO_RNG:").strip())
        elif line.startswith("SETUP_XFAIL:"):
            records.setup_lines.append(line.removeprefix("SETUP_XFAIL:").strip())
    return records


def crash_phase_from_records(records: ChildRecords) -> str:
    """Map observed markers to the crash-helper phase (pure).

    ``post_finalize`` only when a FINALize return was OBSERVED (an RV line --
    ENTER alone proves the call started, never that it returned); ``finalize``
    when ENTER was observed with no return (the child died inside the call);
    ``setup`` when any pre-finalize marker exists; ``unknown`` when the child
    left no phase evidence at all.
    """
    if records.finalize_rv_lines:
        return "post_finalize"
    if records.finalize_enter:
        return "finalize"
    if (
        records.worker_done
        or records.stimulus_skipped
        or records.token_kind is not None
        or records.skip_cant_lock
        or records.skip_no_rng
        or records.setup_lines
        or records.worker_failed
        or records.worker_crash
        or records.barrier_broken
        or records.cleanup_failed
    ):
        return "setup"
    return "unknown"


def _where_the_unload_was(records: ChildRecords) -> str:
    """How far the child got with the unload, for the text about a crash."""
    if not records.unload_enter:
        return ""
    if records.unloaded is None:
        return ", while the module was unloaded"
    return f", after the module was {'unloaded' if records.unloaded else 'closed'}"


def check_child_completed(
    rc: int,
    stdout: str,
    stderr: str,
    *,
    context: str,
    observation: dict[str, object] | None,
    records: ChildRecords,
) -> tuple[dict[str, object], bool]:
    """Run the shared crash gate FIRST (crash precedence over every row).

    ``already_attributed`` is set ONLY when the markers positively identify a
    non-zero exit the helper would otherwise misrecord: STILL_ALIVE after a
    THREAD_TIMEOUT (stuck workers the child already reported). Crash, hang,
    and explicit HARNESS_ERROR dispositions are unaffected.
    """
    positively_identified_stuck = bool(records.still_alive and records.thread_timeout)
    phase = crash_phase_from_records(records)
    return assert_subprocess_completed(
        rc,
        stdout,
        stderr,
        context=f"{context}{_where_the_unload_was(records)}",
        observation=observation,
        already_attributed=positively_identified_stuck,
        crash_kind="lifecycle",
        crash_phase=phase,
        crash_detail={"phase": phase, "markers": list(records.marker_lines)},
    )


OutcomeName = Literal["pass", "skip", "xfail", "fail"]


@dataclass
class OutcomeDecision:
    """Pure verdict decision (raising lives in apply_finalize_decision)."""

    outcome: OutcomeName
    reason: str | None = None
    kind: str | None = None
    summary: str = ""
    detail: dict[str, Any] | None = None
    expected: object = None
    actual: object = None


def _protocol_errors(
    records: ChildRecords, *, workers: int, join_first: bool, throwaway: bool, unload: bool
) -> tuple[list[str], int | None]:
    """Collect child-protocol violations (pure). Returns errors + parsed RV."""
    errors: list[str] = []
    expected_kind = "throwaway" if throwaway else "configured"
    if records.token_kind is None:
        errors.append("missing TOKEN_KIND echo")
    elif records.token_kind != expected_kind:
        errors.append(f"token kind {records.token_kind!r}, expected {expected_kind!r}")
    if records.workers_echo is None:
        errors.append("missing WORKERS echo")
    elif records.workers_echo != workers:
        errors.append(f"WORKERS echo {records.workers_echo}, requested {workers}")
    if records.join_first_echo is None:
        errors.append("missing JOIN_FIRST echo")
    elif records.join_first_echo != join_first:
        errors.append(f"JOIN_FIRST echo {records.join_first_echo!r}, requested {join_first!r}")
    finalize_rv: int | None = None
    if len(records.finalize_rv_lines) > 1:
        errors.append("duplicate FINALIZE_RV lines")
    elif len(records.finalize_rv_lines) == 1:
        match = _FINALIZE_RV_RE.fullmatch(records.finalize_rv_lines[0])
        if match is None:
            errors.append(f"malformed FINALIZE_RV line: {records.finalize_rv_lines[0]!r}")
        else:
            finalize_rv = int(match.group(1), 16)
    if records.finalize_rv_lines and not records.finalize_enter:
        errors.append("FINALIZE_RV without FINALIZE_ENTER")
    if records.thread_timeout and not records.finalize_rv_lines and not join_first:
        errors.append("THREAD_TIMEOUT before FINALIZE_RV on a finalize-first leg")
    if records.still_alive and not records.thread_timeout:
        errors.append("STILL_ALIVE without THREAD_TIMEOUT")
    if any(idx < 0 for idx in records.worker_done):
        errors.append("malformed WORKER_DONE line")
    if records.ok and sorted(records.worker_done) != list(range(workers)):
        errors.append(f"OK with {len(records.worker_done)} WORKER_DONE lines, requested {workers}")
    if records.ok and not records.finalize_rv_lines:
        errors.append("OK without FINALIZE_RV")
    if records.ok and unload and finalize_rv == int(CKR_OK):
        if not records.unload_enter or records.unloaded is None:
            errors.append("OK without a report about the unload")
        elif join_first and not (records.loaded_again or records.again_refused):
            errors.append("OK without a report about the second load")
    if records.unload_enter and not unload:
        errors.append("UNLOAD_ENTER on a leg without an unload")
    failure_markers = bool(
        records.worker_failed
        or records.worker_crash
        or records.barrier_broken
        or records.cleanup_failed
    )
    if records.ok and failure_markers:
        errors.append("OK contradicts failure markers")
    setup_terminal = bool(records.skip_cant_lock or records.skip_no_rng or records.setup_lines)
    result_markers = bool(
        records.worker_done
        or records.finalize_enter
        or records.finalize_rv_lines
        or records.thread_timeout
        or records.still_alive
        or records.ok
        or failure_markers
    )
    if setup_terminal and result_markers:
        errors.append("setup/skip terminal contradicts result markers")
    if len(records.setup_lines) > 1:
        errors.append("duplicate SETUP_XFAIL lines")
    if any(not payload for payload in records.setup_lines):
        errors.append("malformed SETUP_XFAIL line")
    terminal = bool(records.ok or setup_terminal or records.still_alive or failure_markers)
    if not terminal:
        errors.append("missing terminal record")
    return errors, finalize_rv


def decide_finalize_outcome(
    records: ChildRecords,
    *,
    workers: int,
    join_first: bool,
    throwaway: bool,
    context: str,
    unload: bool = False,
) -> OutcomeDecision:
    """Decide the #116 verdict from parsed child records (pure).

    Order: child-protocol integrity first (our bugs are harness_error, never
    provider verdicts), then skip rows, then setup refusal, then worker
    crashes, then worker/cleanup failures (which preempt the observation),
    then stuck threads, then the finalize-RV classification. Process-crash
    rows never reach here: the shared gate raises first (crash precedence).
    """
    errors, finalize_rv = _protocol_errors(
        records, workers=workers, join_first=join_first, throwaway=throwaway, unload=unload
    )
    if errors:
        return OutcomeDecision(
            outcome="fail",
            reason="harness_error",
            summary=f"{context}: child protocol violation: {errors[0]}",
            detail={"protocol_errors": errors, "markers": list(records.marker_lines)},
        )
    if records.skip_cant_lock:
        return OutcomeDecision(
            outcome="skip",
            summary=f"{context}: module returned CKR_CANT_LOCK for CKF_OS_LOCKING_OK "
            "(no multi-threaded support advertised)",
        )
    if records.skip_no_rng:
        return OutcomeDecision(
            outcome="skip",
            summary=f"{context}: no random source ({records.skip_no_rng[0]}); "
            "and nothing else for the threads to do",
        )
    if records.setup_lines:
        return OutcomeDecision(
            outcome="xfail",
            reason="not_operational",
            summary=f"{context}: {records.setup_lines[0]}",
            detail={"protocol_marker": "SETUP_XFAIL"},
        )
    if records.worker_crash:
        first = records.worker_crash[0]
        rest = f" (+{len(records.worker_crash) - 1} more)" if len(records.worker_crash) > 1 else ""
        if records.finalize_rv_lines:
            crash_phase = "post_finalize"
        elif records.finalize_enter:
            crash_phase = "finalize"
        else:
            crash_phase = "setup"
        return OutcomeDecision(
            outcome="fail",
            reason="crash",
            kind="lifecycle",
            summary=f"{context}: worker thread crashed: {first}{rest}",
            detail={
                "phase": crash_phase,
                "worker_crash": list(records.worker_crash),
                "markers": list(records.marker_lines),
            },
        )
    failures = [*records.worker_failed, *records.barrier_broken, *records.cleanup_failed]
    if failures:
        first = failures[0]
        rest = f" (+{len(failures) - 1} more)" if len(failures) > 1 else ""
        return OutcomeDecision(
            outcome="fail",
            reason="wrong_result",
            summary=f"{context}: worker failure preempted the finalize observation: {first}{rest}",
            detail={
                "worker_failed": list(records.worker_failed),
                "barrier_broken": list(records.barrier_broken),
                "cleanup_failed": list(records.cleanup_failed),
            },
        )
    if records.still_alive:
        return OutcomeDecision(
            outcome="fail",
            reason="crash",
            kind="lifecycle",
            summary=f"{context}: worker threads never exited ({', '.join(records.still_alive)})",
            detail={
                "phase": "post_finalize" if not join_first else "join",
                "markers": list(records.marker_lines),
            },
        )
    assert finalize_rv is not None  # protocol step guarantees RV with OK
    joined = len(records.worker_done)
    evidence: dict[str, Any] = {
        "finalize_rv": f"0x{finalize_rv:08x}",
        "workers_joined": f"{joined}/{workers}",
        "thread_timeout_observed": bool(records.thread_timeout),
        "stimulus_skipped": list(records.stimulus_skipped),
        "token_kind": records.token_kind,
        "join_first": join_first,
    }
    if finalize_rv == int(CKR_OK) and records.unloaded is False:
        return OutcomeDecision(
            outcome="skip",
            summary=f"{context}: the module stays in memory after it was closed as often as it "
            "was opened, so nothing was unloaded",
        )
    if finalize_rv == int(CKR_OK):
        late = " (late join after the bound; bound miss recorded)" if records.thread_timeout else ""
        return OutcomeDecision(
            outcome="pass",
            summary=f"{context}: clean finalize, {joined}/{workers} threads joined{late}",
            detail=evidence,
        )
    rv_kind = _lookup_finalize_rv_kind(finalize_rv)
    if rv_kind in {"listed", "vendor"}:
        return OutcomeDecision(
            outcome="xfail",
            reason="honest_deviation",
            summary=f"{context}: C_Finalize returned {ckr_name(finalize_rv)} "
            "with live-but-idle threads",
            detail=evidence,
            expected=int(CKR_OK),
            actual=finalize_rv,
        )
    return OutcomeDecision(
        outcome="fail",
        reason="self_contradiction",
        summary=f"{context}: C_Finalize returned {ckr_name(finalize_rv)}, "
        "not a value the call may return",
        detail=evidence,
        expected=int(CKR_OK),
        actual=finalize_rv,
    )


def apply_finalize_decision(decision: OutcomeDecision, *, context: str) -> None:
    """Raise the pytest outcome for a decision (pass returns normally)."""
    if decision.outcome == "pass":
        return
    if decision.outcome == "skip":
        pytest.skip(decision.summary or f"{context}: skipped")
    if decision.outcome == "xfail":
        assert decision.reason is not None
        xfail_as(
            decision.reason,
            kind=decision.kind,
            label=context,
            summary=decision.summary,
            detail=decision.detail,
            expected=decision.expected,
            actual=decision.actual,
        )
    assert decision.reason is not None
    fail_as(
        decision.reason,
        kind=decision.kind,
        label=context,
        summary=decision.summary,
        detail=decision.detail,
        expected=decision.expected,
        actual=decision.actual,
    )


def _lookup_finalize_rv_kind(rv: int) -> str:
    """Classify a finalize RV: listed / standard / vendor / undefined."""
    if rv == int(CKR_OK) or rv in _FINALIZE_LISTED_RVS:
        return "listed"
    if is_standard_ckr(rv):
        return "standard"
    if is_vendor_defined_ckr(rv):
        return "vendor"
    return "undefined"


#: The end of a line about a step that the token refused for want of a login.
_WANTS_A_LOGIN = f":0x{int(CKR_USER_NOT_LOGGED_IN):08x}"

_LESS_WORK = {
    ":no-time": "the token is slow, so the threads left out {} of their steps",
    f":0x{int(CKR_DEVICE_MEMORY):08x}": (
        "the token had no room for {} of the keys of the threads (CKR_DEVICE_MEMORY)"
    ),
    f":0x{int(CKR_FUNCTION_NOT_SUPPORTED):08x}": (
        "the threads left out {} steps, for which the module answered CKR_FUNCTION_NOT_SUPPORTED"
    ),
    _WANTS_A_LOGIN: f"the threads left out {{}} steps: {without_login.REASON}",
}


def note_less_work(records: ChildRecords, *, context: str) -> None:
    """Note why the threads did less than planned, so that a pass says what it covers."""
    for line in dict.fromkeys(records.stimulus_skipped):
        if line.endswith(_REFUSED):
            step, _, why = line.removesuffix(_REFUSED).partition(":")
            answer = ckr_name(int(why, 16)) if why.startswith("0x") else why
            note(
                f"{context}: the threads went on without {step}, which the module refused "
                f"to one thread alone too ({answer})",
                ComplianceLevel.STANDARD,
            )
    for ending, text in _LESS_WORK.items():
        count = sum(line.endswith(ending) for line in records.stimulus_skipped)
        if count:
            note(f"{context}: {text.format(count)}", ComplianceLevel.STANDARD)


def judge_wanted_login(records: ChildRecords, *, workers: int, context: str) -> None:
    """Judge steps that the threads left out because nobody was logged in.

    The rules for a missing PIN say whether that is only about the settings. The leg is
    skipped if the threads had nothing else to do, as for a token without random numbers.
    """
    refused = [line for line in records.stimulus_skipped if line.endswith(_WANTS_A_LOGIN)]
    if not refused:
        return
    step = refused[0].partition(":")[0]
    function = "C_GenerateRandom" if step == "random" else "C_DigestInit"
    rv = int(CKR_USER_NOT_LOGGED_IN)
    error = CkrAssertionError(f"{context}: {function} returned {ckr_name(rv)}", rv, function)
    if without_login.excuse(error) is None:
        raise error
    others = {line.partition(":")[0] for line in records.stimulus_skipped} - {
        line.partition(":")[0] for line in refused
    }
    if len(refused) == workers * len({"random", "digest"} - others):
        pytest.skip(f"{context}: {without_login.REASON}, also for all that the threads do")


#: A worker that the module refused a session, and one that stopped because of that.
_NO_SESSION = f":open_session:0x{int(CKR_SESSION_COUNT):08x}"
_STOPPED_BY_ANOTHER = ":BrokenBarrierError"


def sessions_the_workers_got(result: ProbeResult, *, workers: int) -> int | None:
    """How many workers got a session, when only refused sessions stopped the leg.

    None when no session was refused, when anything else went wrong, or when no worker
    got one: the leg then keeps its verdict.
    """
    records = parse_child_records(result.stdout)
    if result.returncode != 0 or records.worker_crash or records.cleanup_failed:
        return None
    refused = sum(line.endswith(_NO_SESSION) for line in records.worker_failed)
    others = [
        line
        for line in records.worker_failed
        if not line.endswith((_NO_SESSION, _STOPPED_BY_ANOTHER))
    ]
    if not refused or others or refused >= workers:
        return None
    return workers - refused


#: Behind a step that the module refused, and that has nothing to do with the threads.
_REFUSED = ":refused"


def ordinary_refusals(
    result: ProbeResult, *, one_thread: Callable[[], ProbeResult]
) -> list[str] | None:
    """What the threads were refused, if one thread alone is refused all of it too.

    None when no step was refused, or when a refusal needs several threads.
    """
    records = parse_child_records(result.stdout)
    if result.returncode != 0 or records.worker_crash or records.cleanup_failed:
        return None
    refused = {
        line.partition(":")[2]
        for line in records.worker_failed
        if not line.endswith(_STOPPED_BY_ANOTHER)
    }
    if not refused:
        return None
    alone = parse_child_records(one_thread().stdout).stimulus_skipped
    known = {line.removesuffix(_REFUSED) for line in alone if line.endswith(_REFUSED)}
    # A missing function has its own word there.
    named = {line.replace(":AttributeError", ":missing") for line in refused}
    return sorted(known) if named <= known else None


def _run_finalize_case(
    p11_config: Any,
    *,
    workers: int,
    join_first: bool,
    context: str,
    token: Callable[[], tuple[Any, int]] | None = None,
    unload: bool = False,
) -> None:
    """Run one leg on the configured module: child, crash gate, verdict.

    A token that allows fewer sessions than the leg has threads runs it with as many
    threads as it allows. ``token`` gives the module and slot to read its limits from.
    """
    # The user's own settings stay. Other C libraries do not read this variable.
    ours = unload and sys.platform == "linux" and "GLIBC_TUNABLES" not in os.environ
    env = {"GLIBC_TUNABLES": SHOW_USE_OF_FREED_MEMORY} if ours else {}

    def child(count: int, refusals: str | list[str] = "", first: bool = join_first) -> ProbeResult:
        # One thread alone has nothing to be compared with.
        refusals = "any" if count == 1 else refusals
        return run_probe(
            "finalize_live_threads",
            {
                "module_path": str(p11_config.module),
                "slot_id": p11_config.slot,
                "workers": count,
                "join_first": first,
                "throwaway": False,
                **({"refusals": refusals} if refusals else {}),
                **({"unload": True} if unload else {}),
            },
            pin=pin_from_config(p11_config),
            timeout=OUTER_BUDGET_SECONDS,
            coverage="session",
            interface=getattr(p11_config, "interface", "auto"),
            env=env,
        )

    result = child(workers)
    fitting = None if token is None else sessions_the_workers_got(result, workers=workers)
    if token is not None and fitting is not None:
        raw, slot_id = token()
        check_session_count_refusal(raw, slot_id, flags=READ_WRITE, held=fitting)
        note(
            f"{context}: the token allows {fitting} session(s) at a time, so the leg ran "
            f"with {fitting} thread(s) instead of {workers}",
            ComplianceLevel.STANDARD,
            reference="PKCS#11 v3.2 CK_TOKEN_INFO ulMaxSessionCount",
        )
        workers = fitting
        result = child(workers)
    known = ordinary_refusals(result, one_thread=lambda: child(1, first=True))
    if known is not None:
        result = child(workers, refusals=known)
    _verdict_from_result(
        result,
        workers=workers,
        join_first=join_first,
        throwaway=False,
        context=context,
        unload=unload,
    )


def _verdict_from_result(
    result: ProbeResult,
    *,
    workers: int,
    join_first: bool,
    throwaway: bool,
    context: str,
    unload: bool = False,
) -> None:
    """Crash gate first, then records, then decision (the pinned order)."""
    records = parse_child_records(result.stdout)
    check_child_completed(
        result.returncode,
        result.stdout,
        result.stderr,
        context=context,
        observation=result.observation,
        records=records,
    )
    note_less_work(records, context=context)
    decision = decide_finalize_outcome(
        records,
        workers=workers,
        join_first=join_first,
        throwaway=throwaway,
        context=context,
        unload=unload,
    )
    if decision.outcome != "fail":
        judge_wanted_login(records, workers=workers, context=context)
    if decision.outcome in ("pass", "skip") and records.again_refused is not None:
        judge_second_load(records.again_refused, context=context)
    apply_finalize_decision(decision, context=context)


def judge_second_load(refused: str, *, context: str) -> None:
    """Judge a module that does not work when it is loaded again, by the common rules."""
    function, _, why = refused.partition(":")
    if function == "load":
        xfail_as(
            "not_operational",
            label=f"{context}: load again",
            summary=f"{context}: the module cannot be loaded again after it was unloaded: {why}",
        )
    rv = int(why, 16)
    raise CkrAssertionError(
        f"{context}: {function} returned {ckr_name(rv)} when the module was loaded again",
        rv,
        function,
    )


def _token(request: pytest.FixtureRequest, p11_config: Any) -> Callable[[], tuple[Any, int]]:
    """Load the module here only when a child was refused a session."""

    def token() -> tuple[Any, int]:
        raw = request.getfixturevalue("p11_module").raw
        slot_id = resolve_slot_id(slot_positions(raw), p11_config.slot)
        assert slot_id is not None
        return raw, slot_id

    return token


class TestFinalizeLiveThreads:
    """Finalize-with-live-threads (#116): N=4, N=16, join-first control."""

    def test_finalize_n4_closed_sessions(
        self, p11_config: Any, request: pytest.FixtureRequest
    ) -> None:
        _run_finalize_case(
            p11_config,
            workers=N4_WORKERS,
            join_first=False,
            context="finalize-live-threads:n4",
            token=_token(request, p11_config),
        )

    def test_finalize_n16_closed_sessions(
        self, p11_config: Any, request: pytest.FixtureRequest
    ) -> None:
        _run_finalize_case(
            p11_config,
            workers=N16_WORKERS,
            join_first=False,
            context="finalize-live-threads:n16",
            token=_token(request, p11_config),
        )

    def test_finalize_join_first_control(
        self, p11_config: Any, request: pytest.FixtureRequest
    ) -> None:
        _run_finalize_case(
            p11_config,
            workers=N4_WORKERS,
            join_first=True,
            context="finalize-live-threads:join-first",
            token=_token(request, p11_config),
        )


@pytest.mark.smoke
class TestUnloadAfterFinalize:
    """The module leaves the memory after C_Finalize. One thread has used it."""

    def test_unload_and_load_again(self, p11_config: Any) -> None:
        """The thread ends first. The module is then loaded again and has to work."""
        _run_finalize_case(
            p11_config, workers=1, join_first=True, context="unload:load-again", unload=True
        )

    def test_unload_with_an_idle_thread(self, p11_config: Any) -> None:
        """The thread ends after the unload. It makes no more calls."""
        _run_finalize_case(
            p11_config, workers=1, join_first=False, context="unload:idle-thread", unload=True
        )


__all__ = [
    "JOIN_BOUND_SECONDS",
    "N4_WORKERS",
    "N16_WORKERS",
    "OUTER_BUDGET_SECONDS",
    "ChildRecords",
    "OutcomeDecision",
    "TestFinalizeLiveThreads",
    "TestUnloadAfterFinalize",
    "apply_finalize_decision",
    "check_child_completed",
    "crash_phase_from_records",
    "decide_finalize_outcome",
    "parse_child_records",
]
