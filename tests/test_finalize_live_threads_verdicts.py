"""Meta-tests for the finalize-with-live-threads (#116) parent verdicts.

RED-vs-CONTROL matrix (Task 1 Step 1): every test drives the REAL parent
decision seam (``check_child_completed`` / ``decide_finalize_outcome`` in
``testcases/test_finalize_live_threads.py``) with scripted ``ProbeResult``
INPUTS only -- never doubled verdict logic. Reachability: the seam functions
are called directly, so a failure pins the wrong result or missing record,
never an import/collection error.

Controls on existing code (green before AND after): the shared-helper policy
suite, the SKIP_CANT_LOCK marker pin, and the crash-classification suite
(see the Step 2 record in the lane report). Pass rows (clean OK, late-join
OK) are proven at Step 4, not RED here.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification, compliance
from pkcs11_check.raw import without_login
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases import test_finalize_live_threads as live
from pkcs11_check.testcases.test_finalize_live_threads import (
    ChildRecords,
    OutcomeDecision,
    _verdict_from_result,
    check_child_completed,
    decide_finalize_outcome,
    note_less_work,
    parse_child_records,
)

CTX = "finalize-live-threads:n4"

_CLEAN_PREFIX = """TOKEN_KIND:configured
WORKERS:4
JOIN_FIRST:0
WORKER_DONE:0
WORKER_DONE:1
WORKER_DONE:2
WORKER_DONE:3
FINALIZE_ENTER
FINALIZE_RV=0x00000000
OK
"""


def _records(stdout: str) -> ChildRecords:
    return parse_child_records(stdout)


def _decide(
    stdout: str,
    *,
    workers: int = 4,
    join_first: bool = False,
    throwaway: bool = False,
) -> OutcomeDecision:
    records = _records(stdout)
    assert records is not None  # reachability: the real seam parsed the input
    return decide_finalize_outcome(
        records, workers=workers, join_first=join_first, throwaway=throwaway, context=CTX
    )


def _observation(kind: str, raw_code: int) -> dict[str, object]:
    return {
        "termination": {
            "kind": kind,
            "raw_code": raw_code,
            "signal_name": "SIGABRT" if raw_code == -6 else None,
            "windows_status": None,
        }
    }


def _crash_records(stdout: str) -> ChildRecords:
    records = _records(stdout)
    assert records.finalize_enter  # reachability: phase evidence parsed
    return records


def test_finalize_signal_crash_carries_lifecycle_kind() -> None:
    """R1: post-finalize signal -> fail crash kind lifecycle (not kindless)."""
    classification.clear()
    try:
        stdout = _CLEAN_PREFIX.replace("OK\n", "")
        with pytest.raises(pytest.fail.Exception):
            check_child_completed(
                -6,
                stdout,
                "sanitizer abort",
                context=CTX,
                observation=_observation("signal", -6),
                records=_crash_records(stdout),
            )
        record = classification.get_records()[-1]
        assert record.reason == "crash"
        assert record.outcome == "fail"
        assert record.kind == "lifecycle"
        assert record.detail is not None and record.detail.get("phase") == "post_finalize"
    finally:
        classification.clear()


def test_finalize_abrupt_exit_selects_lifecycle_headline() -> None:
    """R2: post-finalize abrupt exit -> lifecycle wording, never the shared one."""
    classification.clear()
    try:
        stdout = _CLEAN_PREFIX.replace("OK\n", "")
        with pytest.raises(pytest.fail.Exception) as excinfo:
            check_child_completed(
                5,
                stdout,
                "exited",
                context=CTX,
                observation=_observation("abrupt_exit", 5),
                records=_crash_records(stdout),
            )
        assert "after C_Finalize returned" in str(excinfo.value)
        record = classification.get_records()[-1]
        assert record.reason == "crash" and record.kind == "lifecycle"
    finally:
        classification.clear()


def test_finalize_outer_timeout_without_markers_is_unknown_phase() -> None:
    """R3: outer kill with no child marker -> crash naming absent phase evidence."""
    classification.clear()
    try:
        records = _records("")
        assert not records.finalize_enter
        with pytest.raises(pytest.fail.Exception) as excinfo:
            check_child_completed(
                124,
                "",
                "_P11CHECK_SUBPROCESS_TIMEOUT:120s",
                context=CTX,
                observation=_observation("timeout", 124),
                records=records,
            )
        assert "no phase evidence" in str(excinfo.value)
        assert "must reject impossible inputs" not in str(excinfo.value)
        record = classification.get_records()[-1]
        assert record.reason == "crash"
        assert record.detail is not None and record.detail.get("phase") == "unknown"
    finally:
        classification.clear()


def test_finalize_stuck_join_verdicts_lifecycle_crash() -> None:
    """R4: THREAD_TIMEOUT + outer kill -> crash kind lifecycle (marker precedence)."""
    classification.clear()
    try:
        stdout = _CLEAN_PREFIX.replace("OK\n", "") + "THREAD_TIMEOUT:proto-w2\n"
        records = _records(stdout)
        assert records.thread_timeout and records.finalize_enter
        with pytest.raises(pytest.fail.Exception):
            check_child_completed(
                124,
                stdout,
                "_P11CHECK_SUBPROCESS_TIMEOUT:120s",
                context=CTX,
                observation=_observation("timeout", 124),
                records=records,
            )
        record = classification.get_records()[-1]
        assert record.reason == "crash" and record.kind == "lifecycle"
    finally:
        classification.clear()


def test_finalize_reported_stuck_workers_verdict_lifecycle_crash() -> None:
    """R5: child-reported STILL_ALIVE (rc 3) -> fail crash kind lifecycle."""
    stdout = _CLEAN_PREFIX.replace("OK\n", "") + "THREAD_TIMEOUT:proto-w1\nSTILL_ALIVE:proto-w1\n"
    records = _records(stdout)
    # The shared gate must NOT swallow the identified state as probe_incomplete.
    termination, _ = check_child_completed(
        3, stdout, "", context=CTX, observation=None, records=records
    )
    assert termination["kind"] == "exit"
    decision = decide_finalize_outcome(
        records, workers=4, join_first=False, throwaway=False, context=CTX
    )
    assert decision.outcome == "fail"
    assert decision.reason == "crash" and decision.kind == "lifecycle"


def test_finalize_cant_lock_skips() -> None:
    """R6: well-formed CKR_CANT_LOCK -> skip (Q4 precedent row)."""
    decision = _decide("TOKEN_KIND:configured\nWORKERS:4\nJOIN_FIRST:0\nSKIP_CANT_LOCK\n")
    assert decision.outcome == "skip"


def test_finalize_missing_rng_skips() -> None:
    """R7: genuinely missing RNG -> skip (capability absent, never a finding)."""
    decision = _decide(
        "TOKEN_KIND:configured\nWORKERS:4\nJOIN_FIRST:0\n"
        "SKIP_NO_RNG:CKF_RNG unset, GenerateRandom refused\n"
    )
    assert decision.outcome == "skip"


def test_finalize_setup_refusal_is_not_operational() -> None:
    """R8: single well-formed SETUP_XFAIL -> xfail not_operational (precedent)."""
    decision = _decide(
        "TOKEN_KIND:configured\nWORKERS:4\nJOIN_FIRST:0\n"
        "SETUP_XFAIL:C_Initialize refused with 0x00000006\n"
    )
    assert decision.outcome == "xfail"
    assert decision.reason == "not_operational"


def test_finalize_listed_non_ok_rv_is_honest_deviation() -> None:
    """R9: spec-listed non-OK finalize RV -> xfail honest_deviation (Q1)."""
    stdout = _CLEAN_PREFIX.replace("FINALIZE_RV=0x00000000", "FINALIZE_RV=0x00000006")
    decision = _decide(stdout)
    assert decision.outcome == "xfail"
    assert decision.reason == "honest_deviation"


def test_finalize_vendor_rv_is_honest_deviation() -> None:
    """R10: vendor-defined finalize RV -> xfail honest_deviation."""
    stdout = _CLEAN_PREFIX.replace("FINALIZE_RV=0x00000000", "FINALIZE_RV=0x80000001")
    decision = _decide(stdout)
    assert decision.outcome == "xfail"
    assert decision.reason == "honest_deviation"


def test_finalize_unlisted_standard_rv_is_self_contradiction() -> None:
    """R11: standard RV nonsensical for the call -> fail self_contradiction."""
    stdout = _CLEAN_PREFIX.replace("FINALIZE_RV=0x00000000", "FINALIZE_RV=0x00000003")
    decision = _decide(stdout)
    assert decision.outcome == "fail"
    assert decision.reason == "self_contradiction"


def test_finalize_undefined_rv_is_self_contradiction() -> None:
    """R12: RV that the standard does not define -> fail self_contradiction."""
    stdout = _CLEAN_PREFIX.replace("FINALIZE_RV=0x00000000", "FINALIZE_RV=0x00001234")
    decision = _decide(stdout)
    assert decision.outcome == "fail"
    assert decision.reason == "self_contradiction"


def test_finalize_worker_failure_is_wrong_result() -> None:
    """R13: worker op failure on advertised capability -> fail wrong_result."""
    decision = _decide(
        "TOKEN_KIND:configured\nWORKERS:4\nJOIN_FIRST:0\n"
        "WORKER_FAILED:2:CkrAssertionError:C_GenerateRandom rv=0x00000030\n"
        "BARRIER_BROKEN:['worker2']\n"
    )
    assert decision.outcome == "fail"
    assert decision.reason == "wrong_result"


def test_finalize_cleanup_failure_is_wrong_result() -> None:
    """R14: cleanup failure preempts the observation -> fail wrong_result."""
    decision = _decide(
        "TOKEN_KIND:configured\nWORKERS:4\nJOIN_FIRST:0\n"
        "WORKER_DONE:0\nWORKER_DONE:1\nWORKER_DONE:2\n"
        "CLEANUP_FAILED:destroy:0x00000082\nBARRIER_BROKEN:['worker3']\n"
    )
    assert decision.outcome == "fail"
    assert decision.reason == "wrong_result"


def test_finalize_barrier_break_is_wrong_result() -> None:
    """R15: bare barrier break (no worker detail) still preempts -> wrong_result."""
    decision = _decide(
        "TOKEN_KIND:configured\nWORKERS:4\nJOIN_FIRST:0\nBARRIER_BROKEN:['worker0']\n"
    )
    assert decision.outcome == "fail"
    assert decision.reason == "wrong_result"


def test_finalize_missing_terminal_record_is_harness_error() -> None:
    """R16: rc-0 stream with no terminal record -> fail harness_error."""
    decision = _decide("TOKEN_KIND:configured\nWORKERS:4\nJOIN_FIRST:0\nWORKER_DONE:0\n")
    assert decision.outcome == "fail"
    assert decision.reason == "harness_error"


def test_finalize_ok_with_failure_markers_is_harness_error() -> None:
    """R17: OK contradicting failure markers -> fail harness_error."""
    decision = _decide(_CLEAN_PREFIX + "WORKER_FAILED:1:RuntimeError:late\n")
    assert decision.outcome == "fail"
    assert decision.reason == "harness_error"


def test_finalize_duplicate_rv_is_harness_error() -> None:
    """R18: duplicate FINALIZE_RV lines -> fail harness_error."""
    decision = _decide(_CLEAN_PREFIX + "FINALIZE_RV=0x00000006\n")
    assert decision.outcome == "fail"
    assert decision.reason == "harness_error"


def test_finalize_malformed_rv_is_harness_error() -> None:
    """R19: malformed FINALIZE_RV line -> fail harness_error."""
    stdout = _CLEAN_PREFIX.replace("FINALIZE_RV=0x00000000", "FINALIZE_RV=banana")
    decision = _decide(stdout)
    assert decision.outcome == "fail"
    assert decision.reason == "harness_error"


def test_finalize_token_kind_mismatch_is_harness_error() -> None:
    """R20: child opened the wrong token kind -> fail harness_error."""
    decision = _decide(_CLEAN_PREFIX, throwaway=True)
    assert decision.outcome == "fail"
    assert decision.reason == "harness_error"


def test_finalize_short_worker_set_is_harness_error() -> None:
    """R22: OK with fewer WORKER_DONE than requested -> fail harness_error."""
    stdout = _CLEAN_PREFIX.replace("WORKER_DONE:3\n", "")
    decision = _decide(stdout)
    assert decision.outcome == "fail"
    assert decision.reason == "harness_error"


def test_finalize_mode_echo_mismatch_is_harness_error() -> None:
    """R23: JOIN_FIRST echo disagreeing with the request -> harness_error."""
    decision = _decide(_CLEAN_PREFIX, join_first=True)
    assert decision.outcome == "fail"
    assert decision.reason == "harness_error"


def test_finalize_abrupt_exit_delivers_phase_markers() -> None:
    """R24: abrupt exit after FINALIZE_ENTER still observes the phase markers."""
    classification.clear()
    try:
        stdout = _CLEAN_PREFIX.replace("OK\n", "")
        with pytest.raises(pytest.fail.Exception):
            check_child_completed(
                5,
                stdout,
                "exited",
                context=CTX,
                observation=_observation("abrupt_exit", 5),
                records=_crash_records(stdout),
            )
        record = classification.get_records()[-1]
        assert record.reason == "crash"
        assert record.detail is not None
        assert record.detail.get("phase") == "post_finalize"
        assert "FINALIZE_RV=0x00000000" in str(record.detail.get("markers"))
    finally:
        classification.clear()


def test_finalize_n16_short_worker_set_is_harness_error() -> None:
    """R22b: N=16 leg requires all 16 WORKER_DONE lines with OK."""
    lines = ["TOKEN_KIND:configured", "WORKERS:16", "JOIN_FIRST:0"]
    lines += [f"WORKER_DONE:{i}" for i in range(15)]
    lines += ["FINALIZE_ENTER", "FINALIZE_RV=0x00000000", "OK"]
    decision = _decide("\n".join(lines) + "\n", workers=16)
    assert decision.outcome == "fail"
    assert decision.reason == "harness_error"


def test_finalize_join_first_stuck_workers_verdict_lifecycle_crash() -> None:
    """R5b: join-first STILL_ALIVE (rc 3, join precedes finalize) -> crash, phase join."""
    stdout = (
        "TOKEN_KIND:configured\nWORKERS:4\nJOIN_FIRST:1\n"
        "WORKER_DONE:0\nWORKER_DONE:1\nWORKER_DONE:2\nWORKER_DONE:3\n"
        "THREAD_TIMEOUT:flive-w2\nSTILL_ALIVE:flive-w2\n"
    )
    records = _records(stdout)
    # The shared gate must NOT swallow the identified state as probe_incomplete.
    termination, _ = check_child_completed(
        3, stdout, "", context=CTX, observation=None, records=records
    )
    assert termination["kind"] == "exit"
    decision = decide_finalize_outcome(
        records, workers=4, join_first=True, throwaway=False, context=CTX
    )
    assert decision.outcome == "fail"
    assert decision.reason == "crash" and decision.kind == "lifecycle"
    assert decision.detail is not None and decision.detail.get("phase") == "join"


def test_finalize_late_join_passes_with_bound_miss_recorded() -> None:
    """F-H3: THREAD_TIMEOUT then OK -> PASS with the bound miss in evidence."""
    stdout = _CLEAN_PREFIX.replace("OK\n", "THREAD_TIMEOUT:flive-w2\nOK\n")
    decision = _decide(stdout)
    assert decision.outcome == "pass"
    assert "late join" in decision.summary
    assert decision.detail is not None
    assert decision.detail.get("thread_timeout_observed") is True
    assert decision.detail.get("workers_joined") == "4/4"


def test_finalize_worker_crash_verdicts_lifecycle_crash() -> None:
    """A worker access violation is a crash, never wrong_result.

    The child reports a ctypes-translated Windows AV as WORKER_CRASH; the
    decision must route it to the crash classifier (fail/crash/lifecycle),
    not to the generic worker-failure row.
    """
    stdout = (
        "TOKEN_KIND:configured\nWORKERS:4\nJOIN_FIRST:0\n"
        "WORKER_CRASH:0:random:0xc0000005\n"
        "BARRIER_BROKEN:worker0:random:0xc0000005:crash\n"
    )
    decision = _decide(stdout)
    assert decision.outcome == "fail"
    assert decision.reason == "crash" and decision.kind == "lifecycle"
    assert decision.detail is not None and decision.detail.get("phase") == "setup"
    assert decision.detail.get("worker_crash") == ["0:random:0xc0000005"]


def test_finalize_worker_crash_contradicts_ok() -> None:
    """WORKER_CRASH alongside OK is a child-protocol violation."""
    decision = _decide(_CLEAN_PREFIX + "WORKER_CRASH:1:random:0xc0000005\n")
    assert decision.outcome == "fail"
    assert decision.reason == "harness_error"


def test_finalize_timeout_inside_finalize_names_finalize_phase() -> None:
    """ENTER without RV + outer kill: hung INSIDE C_Finalize, not after it.

    Claiming "after C_Finalize returned" from FINALIZE_ENTER alone is false:
    no return was observed. The headline must state the observed sequence.
    """
    classification.clear()
    try:
        stdout = (
            "TOKEN_KIND:configured\nWORKERS:4\nJOIN_FIRST:0\n"
            "WORKER_DONE:0\nWORKER_DONE:1\nWORKER_DONE:2\nWORKER_DONE:3\n"
            "FINALIZE_ENTER\n"
        )
        records = _records(stdout)
        assert records.finalize_enter and not records.finalize_rv_lines
        with pytest.raises(pytest.fail.Exception) as excinfo:
            check_child_completed(
                124,
                stdout,
                "_P11CHECK_SUBPROCESS_TIMEOUT:120s",
                context=CTX,
                observation=_observation("timeout", 124),
                records=records,
            )
        assert "inside C_Finalize" in str(excinfo.value)
        assert "after C_Finalize returned" not in str(excinfo.value)
        record = classification.get_records()[-1]
        assert record.reason == "crash"
        assert record.detail is not None and record.detail.get("phase") == "finalize"
    finally:
        classification.clear()


def test_finalize_abrupt_exit_inside_finalize_names_finalize_phase() -> None:
    """ENTER without RV + abrupt exit: died INSIDE C_Finalize, not after it."""
    classification.clear()
    try:
        stdout = (
            "TOKEN_KIND:configured\nWORKERS:4\nJOIN_FIRST:0\n"
            "WORKER_DONE:0\nWORKER_DONE:1\nWORKER_DONE:2\nWORKER_DONE:3\n"
            "FINALIZE_ENTER\n"
        )
        records = _records(stdout)
        assert records.finalize_enter and not records.finalize_rv_lines
        with pytest.raises(pytest.fail.Exception) as excinfo:
            check_child_completed(
                5,
                stdout,
                "exited",
                context=CTX,
                observation=_observation("abrupt_exit", 5),
                records=records,
            )
        assert "inside C_Finalize" in str(excinfo.value)
        assert "after C_Finalize returned" not in str(excinfo.value)
        record = classification.get_records()[-1]
        assert record.reason == "crash"
        assert record.detail is not None and record.detail.get("phase") == "finalize"
    finally:
        classification.clear()


def test_finalize_timeout_after_observed_return_keeps_post_finalize() -> None:
    """Control: ENTER + observed RV + outer kill still reads post_finalize."""
    classification.clear()
    try:
        stdout = _CLEAN_PREFIX.replace("OK\n", "") + "THREAD_TIMEOUT:flive-w2\n"
        records = _records(stdout)
        assert records.finalize_enter and records.finalize_rv_lines
        with pytest.raises(pytest.fail.Exception) as excinfo:
            check_child_completed(
                124,
                stdout,
                "_P11CHECK_SUBPROCESS_TIMEOUT:120s",
                context=CTX,
                observation=_observation("timeout", 124),
                records=records,
            )
        assert "after C_Finalize returned" in str(excinfo.value)
        record = classification.get_records()[-1]
        assert record.detail is not None and record.detail.get("phase") == "post_finalize"
    finally:
        classification.clear()


def test_finalize_probe_close_failure_is_wrong_result() -> None:
    """The RNG-probe close record the child emits maps to wrong_result."""
    decision = _decide(
        "TOKEN_KIND:configured\nWORKERS:1\nJOIN_FIRST:0\n"
        "CLEANUP_FAILED:close:0x00000030:random=0x00000030\n",
        workers=1,
    )
    assert decision.outcome == "fail"
    assert decision.reason == "wrong_result"


def test_finalize_harness_destroy_failure_is_harness_error() -> None:
    """F-H2: harness-side destroy (no provider RV) -> fail harness_error, loud.

    Pins the harness branch of the destroy fork; R14 pins the provider
    branch (CLEANUP_FAILED with a real provider RV -> wrong_result).
    """
    classification.clear()
    try:
        stdout = (
            "TOKEN_KIND:configured\nWORKERS:4\nJOIN_FIRST:0\n"
            "WORKER_FAILED:1:destroy:destroy_no_provider_rv\n"
            "HARNESS_ERROR:worker cleanup destroy: RuntimeError: "
            "C_DestroyObject produced no provider RV\n"
        )
        records = _records(stdout)
        with pytest.raises(pytest.fail.Exception) as excinfo:
            check_child_completed(1, stdout, "", context=CTX, observation=None, records=records)
        assert "pkcs11-check itself failed" in str(excinfo.value)
        record = classification.get_records()[-1]
        assert record.reason == "harness_error"
        assert record.outcome == "fail"
    finally:
        classification.clear()


def test_work_left_out_for_a_missing_function_is_noted() -> None:
    less = "STIMULUS_SKIPPED:aes:0x00000054\nWORKER_DONE:0\n"
    compliance.clear_notes()
    note_less_work(_records(_CLEAN_PREFIX.replace("WORKER_DONE:0\n", less, 1)), context=CTX)
    (only,) = compliance.get_notes()
    assert "CKR_FUNCTION_NOT_SUPPORTED" in only.description
    compliance.clear_notes()


def test_a_slow_or_full_token_passes_and_the_notes_say_what_ran() -> None:
    less = "STIMULUS_SKIPPED:aes:0x00000031\nSTIMULUS_SKIPPED:rsa:no-time\n"
    stdout = _CLEAN_PREFIX.replace("WORKER_DONE:0\n", less * 2 + "WORKER_DONE:0\n", 1)
    compliance.clear_notes()
    note_less_work(_records(stdout), context=CTX)
    texts = [item.description for item in compliance.get_notes()]
    assert len(texts) == 2
    assert "left out 2 of their steps" in texts[0]
    assert "no room for 2 of the keys" in texts[1]
    compliance.clear_notes()
    note_less_work(_records(_CLEAN_PREFIX), context=CTX)
    assert compliance.get_notes() == []


_START = "TOKEN_KIND:configured\nWORKERS:2\nJOIN_FIRST:0\n"
_END = "WORKER_DONE:0\nWORKER_DONE:1\nFINALIZE_ENTER\nFINALIZE_RV=0x{:08x}\nOK\n"
_NO_RANDOM = "STIMULUS_SKIPPED:random:0x00000101\n" * 2
_NO_DIGEST = "STIMULUS_SKIPPED:digest:0x00000101\n" * 2


@pytest.mark.parametrize(
    ("steps", "code", "excused", "ends"),
    [
        (_NO_RANDOM, 0, True, None),
        (_NO_DIGEST, 0, True, None),
        (_NO_RANDOM + _NO_DIGEST, 0, True, pytest.skip.Exception),
        ("STIMULUS_SKIPPED:digest:unsupported\n" + _NO_RANDOM, 0, True, pytest.skip.Exception),
        (_NO_RANDOM, 5, True, pytest.xfail.Exception),
        (_NO_RANDOM, 0, False, CkrAssertionError),
        (_NO_RANDOM, 5, False, CkrAssertionError),
        ("WORKER_FAILED:0:open_session:0x00000030\n" + _NO_RANDOM, 0, True, pytest.fail.Exception),
    ],
)
def test_steps_that_want_a_login(
    monkeypatch: pytest.MonkeyPatch,
    steps: str,
    code: int,
    excused: bool,
    ends: type[BaseException] | None,
) -> None:
    """The rules for a missing PIN decide, and the threads still count for the rest."""
    asked: list[Any] = []

    def excuse(exc: Any) -> str | None:
        asked.append((exc.operation, exc.rv))
        return "no PIN" if excused else None

    monkeypatch.setattr(without_login, "excuse", excuse)
    end = "" if "FAILED" in steps else _END.format(code)
    result = SimpleNamespace(returncode=0, stdout=_START + steps + end, stderr="", observation=None)

    def verdict() -> None:
        _verdict_from_result(
            result,  # type: ignore[arg-type]
            workers=2,
            join_first=False,
            throwaway=False,
            context=CTX,
        )

    if ends is None:
        verdict()
        assert any(without_login.REASON in entry.description for entry in compliance.get_notes())
    else:
        with pytest.raises(ends):
            verdict()
    if "FAILED" not in steps:
        function = "C_GenerateRandom" if "random" in steps else "C_DigestInit"
        assert asked == [(function, 0x101)]


class _Child:
    """Answers for the runs of the child, in their order. Keeps what each was asked."""

    def __init__(self, *answers: str) -> None:
        self.answers = list(answers)
        self.asked: list[dict[str, Any]] = []

    def __call__(self, _name: str, params: dict[str, Any], **_more: Any) -> Any:
        self.asked.append(params)
        return SimpleNamespace(returncode=0, stdout=self.answers.pop(0), stderr="", observation={})


_REFUSED = "aes_keygen:0x00000006"
_BROKEN_LEG = (
    "TOKEN_KIND:configured\nWORKERS:4\nJOIN_FIRST:0\n"
    f"WORKER_FAILED:0:{_REFUSED}\nWORKER_FAILED:1:logout:BrokenBarrierError\n"
    f"BARRIER_BROKEN:worker0:{_REFUSED}\n"
)


def _good_leg(workers: int, *, join_first: bool, skipped: str = "") -> str:
    done = "".join(f"WORKER_DONE:{number}\n" for number in range(workers))
    return (
        f"TOKEN_KIND:configured\nWORKERS:{workers}\nJOIN_FIRST:{int(join_first)}\n{skipped}{done}"
        "FINALIZE_ENTER\nFINALIZE_RV=0x00000000\nOK\n"
    )


def _run_n4(monkeypatch: pytest.MonkeyPatch, child: _Child) -> None:
    monkeypatch.setattr(live, "run_probe", child)
    config = SimpleNamespace(module="m", slot=0, pin=None, interface="auto")
    live._run_finalize_case(config, workers=4, join_first=False, context="n4")


def test_a_step_that_one_thread_is_refused_too_does_not_end_the_leg(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    skipped = f"STIMULUS_SKIPPED:{_REFUSED}:refused\n"
    child = _Child(
        _BROKEN_LEG,
        _good_leg(1, join_first=True, skipped=skipped),
        _good_leg(4, join_first=False, skipped=skipped * 4),
    )
    _run_n4(monkeypatch, child)
    assert [(one["workers"], one.get("refusals")) for one in child.asked] == [
        (4, None),
        (1, "any"),
        (4, [_REFUSED]),
    ]


def test_a_step_that_only_several_threads_are_refused_is_a_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    child = _Child(_BROKEN_LEG, _good_leg(1, join_first=True))
    with pytest.raises(pytest.fail.Exception, match="worker failure"):
        _run_n4(monkeypatch, child)


def test_the_unload_legs_have_one_thread_and_go_on_after_a_refusal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    child = _Child(
        _good_leg(1, join_first=False, skipped=f"STIMULUS_SKIPPED:{_REFUSED}:refused\n").replace(
            "OK\n", "UNLOAD_ENTER\nUNLOADED:1\nOK\n"
        )
    )
    monkeypatch.setattr(live, "run_probe", child)
    config = SimpleNamespace(module="m", slot=0, pin=None, interface="auto")
    live.TestUnloadAfterFinalize().test_unload_with_an_idle_thread(config)
    assert child.asked[0]["refusals"] == "any"
