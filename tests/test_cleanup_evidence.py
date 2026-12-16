"""FW2 cleanup-evidence sidecar: writer, reader, parent reconciliation."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.core.cleanup_evidence import (
    CLEANUP_EVIDENCE_ENV,
    KIND_MODULE_FINALIZE,
    KIND_SESSION_CLOSE,
    cleanup_sidecar_for,
    read_cleanup_evidence,
    record_cleanup_intent,
    record_cleanup_outcome,
)
from pkcs11_check.core.file_runner import _completion_verified_for_attempt


def test_writer_intent_outcome_roundtrip(tmp_path: Path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    sidecar = tmp_path / "cleanup.jsonl"
    monkeypatch.setenv(CLEANUP_EVIDENCE_ENV, str(sidecar))
    record_cleanup_intent(KIND_MODULE_FINALIZE)
    record_cleanup_outcome(KIND_MODULE_FINALIZE, rv=0, outcome="ok")
    state = read_cleanup_evidence(sidecar)
    assert state.present
    assert state.dangling_kinds == ()
    assert state.completed_kinds == (KIND_MODULE_FINALIZE,)
    assert state.outcomes[KIND_MODULE_FINALIZE] == "ok"
    lines = sidecar.read_text(encoding="utf-8").strip().splitlines()
    first = json.loads(lines[0])
    assert first["phase"] == "intent" and first["seq"] >= 1 and "pid" in first


def test_dangling_intent_is_detected(tmp_path: Path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    sidecar = tmp_path / "cleanup.jsonl"
    monkeypatch.setenv(CLEANUP_EVIDENCE_ENV, str(sidecar))
    record_cleanup_intent(KIND_SESSION_CLOSE)
    state = read_cleanup_evidence(sidecar)
    assert state.has_dangling(KIND_SESSION_CLOSE)
    assert not state.has_dangling(KIND_MODULE_FINALIZE)


def test_failed_outcome_classified(tmp_path: Path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    sidecar = tmp_path / "cleanup.jsonl"
    monkeypatch.setenv(CLEANUP_EVIDENCE_ENV, str(sidecar))
    record_cleanup_intent(KIND_MODULE_FINALIZE)
    record_cleanup_outcome(KIND_MODULE_FINALIZE, rv=5, outcome="error")
    state = read_cleanup_evidence(sidecar)
    assert state.failed_kinds == (KIND_MODULE_FINALIZE,)
    assert state.dangling_kinds == ()


def test_absent_sidecar_is_inert(tmp_path: Path) -> None:
    state = read_cleanup_evidence(tmp_path / "nope.jsonl")
    assert not state.present
    assert state.dangling_kinds == ()


def test_torn_last_line_counts_dangling(tmp_path: Path) -> None:
    sidecar = tmp_path / "cleanup.jsonl"
    sidecar.write_text(
        '{"schema":1,"kind":"module_finalize","phase":"intent","seq":1,"pid":1}\n{"kind":"module_',
        encoding="utf-8",
    )
    state = read_cleanup_evidence(sidecar)
    assert state.has_dangling(KIND_MODULE_FINALIZE)


def test_sidecar_path_derivation(tmp_path: Path) -> None:
    report = tmp_path / "report.jsonl"
    assert cleanup_sidecar_for(report) == Path(f"{report}.cleanup.jsonl")


def test_completion_unverified_with_dangling_finalize(tmp_path: Path) -> None:
    report = tmp_path / "report.jsonl"
    report.write_text("{}\n", encoding="utf-8")
    sidecar = cleanup_sidecar_for(report)
    sidecar.write_text(
        '{"schema":1,"kind":"module_finalize","phase":"intent","seq":1,"pid":1}\n',
        encoding="utf-8",
    )
    assert _completion_verified_for_attempt(report, "passed", 0, 0) is False


def test_empty_file_is_absent_not_complete(tmp_path: Path) -> None:
    sidecar = tmp_path / "cleanup.jsonl"
    sidecar.write_text("", encoding="utf-8")
    state = read_cleanup_evidence(sidecar)
    assert not state.present
    assert state.completed_kinds == ()


def test_outcome_without_intent_is_contradictory(tmp_path: Path) -> None:
    sidecar = tmp_path / "cleanup.jsonl"
    sidecar.write_text(
        '{"schema":1,"kind":"module_finalize","phase":"outcome","outcome":"ok","seq":1,"pid":1}\n',
        encoding="utf-8",
    )
    state = read_cleanup_evidence(sidecar)
    assert state.contradictory


def test_torn_intent_with_valid_outcome_is_contradictory(tmp_path: Path) -> None:
    sidecar = tmp_path / "cleanup.jsonl"
    sidecar.write_text(
        '{"schema":1,"kind":"module_finalize","phase":"inten\n'
        '{"schema":1,"kind":"module_finalize","phase":"outcome","outcome":"ok","seq":2,"pid":1}\n',
        encoding="utf-8",
    )
    state = read_cleanup_evidence(sidecar)
    assert state.contradictory


def test_contradictory_outcomes_are_contradictory(tmp_path: Path) -> None:
    sidecar = tmp_path / "cleanup.jsonl"
    sidecar.write_text(
        '{"schema":1,"kind":"module_finalize","phase":"intent","seq":1,"pid":1}\n'
        '{"schema":1,"kind":"module_finalize","phase":"outcome","outcome":"error","seq":2,"pid":1}\n'
        '{"schema":1,"kind":"module_finalize","phase":"intent","seq":3,"pid":1}\n'
        '{"schema":1,"kind":"module_finalize","phase":"outcome","outcome":"ok","seq":4,"pid":1}\n',
        encoding="utf-8",
    )
    state = read_cleanup_evidence(sidecar)
    assert state.contradictory


def test_pid_change_is_contradictory(tmp_path: Path) -> None:
    sidecar = tmp_path / "cleanup.jsonl"
    sidecar.write_text(
        '{"schema":1,"kind":"session_close","phase":"intent","seq":1,"pid":1}\n'
        '{"schema":1,"kind":"module_finalize","phase":"intent","seq":2,"pid":2}\n',
        encoding="utf-8",
    )
    assert read_cleanup_evidence(sidecar).contradictory


def test_completion_expected_absent_unverifies_rc0_but_not_rc5(tmp_path: Path) -> None:
    report = tmp_path / "report.jsonl"
    # No CoverageReport: finalize never expected (no-raw unit) -> verifies.
    report.write_text("{}\n", encoding="utf-8")
    assert _completion_verified_for_attempt(report, "passed", 0, 0, cleanup_expected=True) is True
    assert _completion_verified_for_attempt(report, "passed", 5, 5, cleanup_expected=True) is True
    # CoverageReport present: finalize was due; absent sidecar unverifies.
    report.write_text('{"$report_type": "CoverageReport"}\n', encoding="utf-8")
    assert _completion_verified_for_attempt(report, "passed", 0, 0, cleanup_expected=True) is False
    # legacy default: absent sidecar does not unverified
    assert _completion_verified_for_attempt(report, "passed", 0, 0) is True


def test_malformed_seq_pid_schema_contradictory(tmp_path: Path) -> None:
    for payload in (
        '{"schema":1,"kind":"module_finalize","phase":"intent","seq":"1","pid":1}\n',
        '{"schema":1,"kind":"module_finalize","phase":"intent","seq":1}\n',
        '{"kind":"module_finalize","phase":"intent","seq":1,"pid":1}\n',
        '{"schema":1,"kind":"module_finalize","phase":"intent","seq":1,"pid":1}\n'
        '{"schema":1,"kind":"module_finalize","phase":"outcome","outcome":"ok","rv":5,"seq":2,"pid":1}\n',
    ):
        sidecar = tmp_path / "c.jsonl"
        sidecar.write_text(payload, encoding="utf-8")
        assert read_cleanup_evidence(sidecar).contradictory, payload


def test_close_session_quietly_none_rv_stub() -> None:
    from pkcs11_check.raw.bootstrap import close_session_quietly

    class _Stub:
        def C_CloseSession(self, session: int) -> None:  # noqa: N802
            return None

    assert close_session_quietly(_Stub(), 1) is None  # type: ignore[arg-type]


def test_completion_verified_with_outcome_and_legacy_absent(tmp_path: Path) -> None:
    report = tmp_path / "report.jsonl"
    report.write_text("{}\n", encoding="utf-8")
    # legacy: no sidecar -> unchanged behavior
    assert _completion_verified_for_attempt(report, "passed", 0, 0) is True
    sidecar = cleanup_sidecar_for(report)
    sidecar.write_text(
        '{"schema":1,"kind":"module_finalize","phase":"intent","seq":1,"pid":1}\n'
        '{"schema":1,"kind":"module_finalize","phase":"outcome","outcome":"ok","rv":0,"seq":2,"pid":1}\n',
        encoding="utf-8",
    )
    assert _completion_verified_for_attempt(report, "passed", 0, 0) is True


def test_seq_gap_and_ok_without_rv_contradictory(tmp_path: Path) -> None:
    gap = tmp_path / "gap.jsonl"
    gap.write_text(
        '{"schema":1,"kind":"module_finalize","phase":"intent","seq":3,"pid":1}\n'
        '{"schema":1,"kind":"module_finalize","phase":"outcome","outcome":"ok","rv":0,"seq":4,"pid":1}\n',
        encoding="utf-8",
    )
    assert read_cleanup_evidence(gap).contradictory
    norv = tmp_path / "norv.jsonl"
    norv.write_text(
        '{"schema":1,"kind":"module_finalize","phase":"intent","seq":1,"pid":1}\n'
        '{"schema":1,"kind":"module_finalize","phase":"outcome","outcome":"ok","seq":2,"pid":1}\n',
        encoding="utf-8",
    )
    assert read_cleanup_evidence(norv).contradictory


def test_writer_seq_restarts_per_path(tmp_path: Path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    first = tmp_path / "a.jsonl"
    monkeypatch.setenv(CLEANUP_EVIDENCE_ENV, str(first))
    record_cleanup_intent(KIND_MODULE_FINALIZE)
    record_cleanup_outcome(KIND_MODULE_FINALIZE, rv=0, outcome="ok")
    second = tmp_path / "b.jsonl"
    monkeypatch.setenv(CLEANUP_EVIDENCE_ENV, str(second))
    record_cleanup_intent(KIND_MODULE_FINALIZE)
    record_cleanup_outcome(KIND_MODULE_FINALIZE, rv=0, outcome="ok")
    for sidecar in (first, second):
        state = read_cleanup_evidence(sidecar)
        assert not state.contradictory
        assert state.completed_kinds == (KIND_MODULE_FINALIZE,)


def test_failed_finalize_rc0_unverifies(tmp_path: Path) -> None:
    report = tmp_path / "report.jsonl"
    report.write_text("{}\n", encoding="utf-8")
    sidecar = cleanup_sidecar_for(report)
    sidecar.write_text(
        '{"schema":1,"kind":"module_finalize","phase":"intent","seq":1,"pid":1}\n'
        '{"schema":1,"kind":"module_finalize","phase":"outcome","outcome":"error","rv":5,"seq":2,"pid":1}\n',
        encoding="utf-8",
    )
    assert _completion_verified_for_attempt(report, "passed", 0, 0, cleanup_expected=True) is False


def test_finalize_intent_written_before_native_call(tmp_path: Path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    sidecar = tmp_path / "cleanup.jsonl"
    monkeypatch.setenv(CLEANUP_EVIDENCE_ENV, str(sidecar))
    seen_at_call: list[bool] = []

    class _Raw:
        def C_Finalize(self, _arg: object) -> int:  # noqa: N802
            seen_at_call.append(
                sidecar.exists() and "intent" in sidecar.read_text(encoding="utf-8")
            )
            return 0

    class _Stash(dict):  # type: ignore[type-arg]
        pass

    class _Config:
        stash = _Stash()

    from pkcs11_check._plugin_finalize import _finalize_on_teardown

    outcome = _finalize_on_teardown(_Config(), _Raw())  # type: ignore[arg-type]
    assert outcome == "ok"
    assert seen_at_call == [True]
    state = read_cleanup_evidence(sidecar)
    assert not state.contradictory
    assert state.completed_kinds == (KIND_MODULE_FINALIZE,)


def test_isolation_child_env_strips_cleanup_evidence(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv(CLEANUP_EVIDENCE_ENV, "/tmp/outer.jsonl")
    from pkcs11_check.testcases._probes.subprocess_safety import _isolation_child_env

    env = _isolation_child_env()
    assert CLEANUP_EVIDENCE_ENV not in env


def test_unlink_retains_irregular_and_removes_clean(tmp_path: Path) -> None:
    from pkcs11_check.core.file_runner import _unlink_cleanup_sidecar

    report = tmp_path / "report.jsonl"
    dangling = cleanup_sidecar_for(report)
    dangling.write_text(
        '{"schema":1,"kind":"module_finalize","phase":"intent","seq":1,"pid":1}\n',
        encoding="utf-8",
    )
    _unlink_cleanup_sidecar(report)
    assert dangling.exists()  # hang evidence retained, never deleted unread
    dangling.write_text(
        '{"schema":1,"kind":"module_finalize","phase":"intent","seq":1,"pid":1}\n'
        '{"schema":1,"kind":"module_finalize","phase":"outcome","outcome":"ok","rv":0,"seq":2,"pid":1}\n',
        encoding="utf-8",
    )
    _unlink_cleanup_sidecar(report)
    assert not dangling.exists()


def test_rejection_reason_variants(tmp_path: Path) -> None:
    from pkcs11_check.core.file_runner import _cleanup_rejection_reason

    report = tmp_path / "report.jsonl"
    report.write_text('{"$report_type": "CoverageReport"}\n', encoding="utf-8")
    sidecar = cleanup_sidecar_for(report)
    sidecar.write_text(
        '{"schema":1,"kind":"module_finalize","phase":"intent","seq":1,"pid":1}\n'
        '{"schema":1,"kind":"module_finalize","phase":"outcome","outcome":"error","rv":5,"seq":2,"pid":1}\n',
        encoding="utf-8",
    )
    state = read_cleanup_evidence(sidecar)
    assert _cleanup_rejection_reason(state, report, 0, 0) == "finalize failed but worker exited 0"
    assert state.details[KIND_MODULE_FINALIZE]["rv"] == 5


def test_probe_teardown_close_av_records_crashed(tmp_path: Path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    import pytest

    sidecar = tmp_path / "cleanup.jsonl"
    monkeypatch.setenv(CLEANUP_EVIDENCE_ENV, str(sidecar))
    from pkcs11_check.testcases._probes.session import _ProbeTeardown

    class _Raw:
        def C_CloseSession(self, _s: int) -> int:  # noqa: N802
            raise OSError("exception: access violation (0xC0000005)")

        def C_Finalize(self, _a: object) -> int:  # noqa: N802
            return 0

    teardown = _ProbeTeardown.__new__(_ProbeTeardown)
    teardown.raw = _Raw()  # type: ignore[attr-defined]
    teardown.sh = 7  # type: ignore[attr-defined]
    teardown.initialized = True  # type: ignore[attr-defined]
    teardown._done = False  # type: ignore[attr-defined]
    # _snapshot_legacy_coverage needs maps; stub via monkeypatch on module fn
    import pkcs11_check.testcases._probes.session as session_mod

    monkeypatch.setattr(session_mod, "_snapshot_legacy_coverage", lambda raw: {})
    monkeypatch.setattr(session_mod, "_write_coverage", lambda legacy: None)
    # AV-shaped OSError: record crashed outcome, then re-raise (finalize
    # never runs, coverage never written -- mirrors the pre-FW2 propagation).
    with pytest.raises(OSError):
        teardown()
    state = read_cleanup_evidence(sidecar)
    assert state.outcomes.get(KIND_SESSION_CLOSE) == "crashed"
    assert KIND_MODULE_FINALIZE not in state.outcomes


def test_cache_attach_survives_caller_save(tmp_path: Path) -> None:
    from pkcs11_check.core.file_runner import (
        FileRunState,
        _cache_attempt_report,
        load_run_state,
        save_run_state,
    )

    report = tmp_path / "report.jsonl"
    report.write_text('{"$report_type": "SessionFinish", "exitstatus": 0}\n', encoding="utf-8")
    sidecar = cleanup_sidecar_for(report)
    sidecar.write_text(
        '{"schema":1,"kind":"module_finalize","phase":"intent","seq":1,"pid":1}\n',
        encoding="utf-8",
    )
    state_file = tmp_path / "state.json"
    state = FileRunState(units=["test_a.py"], fingerprint="x", results=[])
    state.process_observations.append({"target": "test_a.py", "role": "unit", "attempt": 0})
    save_run_state(state_file, state)
    _cache_attempt_report(
        state_file=state_file,
        run_state=state,
        unit="test_a.py",
        jsonl_path=report,
        detail=None,
        status="timeout",
        returncode=124,
        session_exitstatus=None,
    )
    # Caller-style save after the cache must not clobber the attach.
    save_run_state(state_file, state)
    loaded = load_run_state(state_file)
    assert loaded is not None
    obs = loaded.process_observations[-1]
    assert obs.get("cleanup_state") == "dangling"


def test_probe_teardown_generic_exceptions_record_and_raise(tmp_path: Path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    import pytest

    sidecar = tmp_path / "cleanup.jsonl"
    monkeypatch.setenv(CLEANUP_EVIDENCE_ENV, str(sidecar))
    import pkcs11_check.testcases._probes.session as session_mod
    from pkcs11_check.testcases._probes.session import _ProbeTeardown

    monkeypatch.setattr(session_mod, "_snapshot_legacy_coverage", lambda raw: {})
    monkeypatch.setattr(session_mod, "_write_coverage", lambda legacy: None)

    class _RawBoom:
        def C_CloseSession(self, _s: int) -> int:  # noqa: N802
            raise RuntimeError("counter persistence exploded")

        def C_Finalize(self, _a: object) -> int:  # noqa: N802
            raise RuntimeError("counter persistence exploded")

    teardown = _ProbeTeardown.__new__(_ProbeTeardown)
    teardown.raw = _RawBoom()  # type: ignore[attr-defined]
    teardown.sh = 7  # type: ignore[attr-defined]
    teardown.initialized = True  # type: ignore[attr-defined]
    teardown._done = False  # type: ignore[attr-defined]
    with pytest.raises(RuntimeError):
        teardown()
    state = read_cleanup_evidence(sidecar)
    assert state.outcomes.get(KIND_SESSION_CLOSE) == "error"
    assert "RuntimeError" in state.details[KIND_SESSION_CLOSE].get("error", "")


def test_probe_retains_sidecar_on_read_fault(monkeypatch: pytest.MonkeyPatch) -> None:
    """Unreadable cleanup evidence is retained, never unlinked unread.

    Regression (tier-2 finding on the PR #175 delta): run_probe's
    finally kept the sidecar in the removal list when the retention
    read raised, deleting exactly the irregular evidence FW2 exists
    to preserve. The reconciliation read above it is guarded the
    same way (reads as contradictory).
    """
    from pkcs11_check.testcases._probes import runner as runner_mod

    real_unlink = os.unlink
    real_read = read_cleanup_evidence

    def _run_case(monkeypatch: pytest.MonkeyPatch, fail_first_only: bool) -> None:
        removed: list[str] = []
        read_paths: list[str] = []
        calls = {"n": 0}

        def _spy(path: Any, *args: Any, **kwargs: Any) -> None:
            removed.append(str(path))
            real_unlink(path, *args, **kwargs)

        def _faulty(path: Path) -> Any:
            read_paths.append(str(path))
            calls["n"] += 1
            if fail_first_only and calls["n"] > 1:
                return real_read(path)
            raise OSError("injected read fault")

        monkeypatch.setattr(os, "unlink", _spy)
        monkeypatch.setattr(runner_mod, "read_cleanup_evidence", _faulty)
        result = runner_mod.run_probe("_echo", {"module_path": "/nonexistent.so"}, timeout=30)
        assert result.cleanup_state == "contradictory"
        assert removed, "finally cleanup still ran for the other temp files"
        # The exact sidecar path the reader was asked about (named
        # p11cleanup-*.jsonl) must survive every fault shape.
        assert read_paths
        assert all(p not in removed for p in read_paths)

    # Persistent fault: every read raises.
    _run_case(monkeypatch, fail_first_only=False)
    # Transient fault: reconciliation raises, the finally reread
    # succeeds clean -- the evidence was still unreadable once.
    _run_case(monkeypatch, fail_first_only=True)
