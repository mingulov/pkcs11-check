"""Reactive recovery from a lost C_Initialize state (library de-initialized).

When a proxied PKCS#11 provider crashes and pkcs11-proxy-ng restarts it, the
loaded client module survives but loses its init/connection context: subsequent
calls return ``CKR_CRYPTOKI_NOT_INITIALIZED`` (or, with a stale handle,
``CKR_SESSION_HANDLE_INVALID`` / ``CKR_SESSION_CLOSED``, or a transport-level
``CKR_DEVICE_ERROR`` / ``CKR_DEVICE_REMOVED``) until the library is
re-initialized.

A provider/proxy restart is **not instantaneous** -- it takes seconds. So
recovery is a *bounded wait-and-reconnect loop with backoff* at the next session
bootstrap (``C_Finalize`` best-effort + ``C_Initialize`` to reconnect, then
re-open + re-login), so one provider crash mid-file does not cascade onto every
remaining test in that file while the proxy comes back.

The triggering test records its real result (recorded as-is); recovery is for
*subsequent* tests. The crash finding itself is captured by the triggering test
and the CK_RV trace; a warning + ``reinit_count`` surface how many restarts were
recovered. The loop is bounded (attempt + time budget) so a genuinely dead
provider fails as a finding, never hangs. Mirrors the ``CKR_OPERATION_ACTIVE``
tiered-recovery pattern.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from pkcs11_check import fixtures
from pkcs11_check.core.loader import P11Module
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKR_CRYPTOKI_ALREADY_INITIALIZED,
    CKR_CRYPTOKI_NOT_INITIALIZED,
    CKR_DEVICE_ERROR,
    CKR_GENERAL_ERROR,
    CKR_OK,
    CKR_PIN_INCORRECT,
    CKR_SESSION_HANDLE_INVALID,
)


class _ReinitRaw:
    """Fake raw that records C_Finalize/C_Initialize and returns CKR_OK."""

    def __init__(self) -> None:
        self.calls: list[str] = []

    def C_Finalize(self, _arg: Any) -> int:  # noqa: N802
        self.calls.append("C_Finalize")
        return CKR_OK

    def C_Initialize(self, _arg: Any) -> int:  # noqa: N802
        self.calls.append("C_Initialize")
        return CKR_OK


class _FakeModule:
    """Minimal stand-in for P11Module: counts reinitialize() calls."""

    def __init__(self) -> None:
        self.reinit_count = 0

    def reinitialize(self, **_kw: object) -> None:
        self.reinit_count += 1


def _spy_sleep(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    """Replace the backoff sleep with a recorder; returns the list of delays."""
    delays: list[float] = []
    monkeypatch.setattr(fixtures.time, "sleep", lambda d: delays.append(d))
    return delays


def _restart_then_ok(fail_times: int, rv: int) -> Any:
    """Build a fake _open_raw_session: raise ``rv`` for the first ``fail_times``
    calls, then succeed. Tracks call count on the returned function's ``.calls``."""

    state = {"n": 0}

    def fake_open(_m: Any, _c: Any) -> tuple[str, int, int, bool]:
        state["n"] += 1
        if state["n"] <= fail_times:
            raise CkrAssertionError("restart in progress", int(rv))
        return ("raw", 7, 0, True)

    fake_open.calls = state  # type: ignore[attr-defined]
    return fake_open


# --------------------------------------------------------------------------
# loader.reinitialize -- unchanged behavior
# --------------------------------------------------------------------------


def test_module_reinitialize_finalizes_then_initializes() -> None:
    raw = _ReinitRaw()
    module = P11Module(path=Path("x.so"), _raw=raw)  # type: ignore[arg-type]
    assert module.reinit_count == 0

    module.reinitialize()

    # Finalize first to drop any stale "initialized" belief, then re-init.
    assert raw.calls == ["C_Finalize", "C_Initialize"]
    assert module.reinit_count == 1


@pytest.mark.parametrize("rv", [CKR_OK, CKR_CRYPTOKI_ALREADY_INITIALIZED])
def test_reconnect_does_not_finalize_borrowed_initialization(rv: int) -> None:
    class _Raw(_ReinitRaw):
        def C_Initialize(self, _arg: Any) -> int:  # noqa: N802
            self.calls.append("C_Initialize")
            return rv

    raw = _Raw()
    module = P11Module(path=Path("x.so"), _raw=raw)  # type: ignore[arg-type]
    module.owns_initialization = False
    module.reinitialize()
    assert raw.calls == ["C_Initialize"]
    assert module.owns_initialization is (rv == CKR_OK)


def test_failed_reconnect_does_not_finalize_released_module_twice() -> None:
    class _Raw(_ReinitRaw):
        def C_Initialize(self, _arg: Any) -> int:  # noqa: N802
            self.calls.append("C_Initialize")
            return CKR_GENERAL_ERROR

    raw = _Raw()
    module = P11Module(path=Path("x.so"), _raw=raw)  # type: ignore[arg-type]
    module.owns_initialization = True
    for _ in range(2):
        with pytest.raises(RuntimeError, match="re-C_Initialize failed"):
            module.reinitialize()
    assert raw.calls == ["C_Finalize", "C_Initialize", "C_Initialize"]
    assert module.owns_initialization is False


@pytest.mark.parametrize(
    ("finalize_rv", "still_owned"),
    [(CKR_OK, False), (CKR_CRYPTOKI_NOT_INITIALIZED, False), (CKR_GENERAL_ERROR, True)],
)
def test_reconnect_already_initialized_preserves_unreleased_ownership(
    finalize_rv: int, still_owned: bool
) -> None:
    class _Raw(_ReinitRaw):
        def C_Finalize(self, _arg: Any) -> int:  # noqa: N802
            return finalize_rv

        def C_Initialize(self, _arg: Any) -> int:  # noqa: N802
            return CKR_CRYPTOKI_ALREADY_INITIALIZED

    module = P11Module(path=Path("x.so"), _raw=_Raw())  # type: ignore[arg-type]
    module.owns_initialization = True
    module.reinitialize()
    assert module.owns_initialization is still_owned


def test_module_reinitialize_surfaces_finalize_access_violation() -> None:
    class _Raw(_ReinitRaw):
        def C_Finalize(self, _arg: Any) -> int:  # noqa: N802
            raise OSError("exception: access violation reading 0x0")

    module = P11Module(path=Path("x.so"), _raw=_Raw())  # type: ignore[arg-type]

    with pytest.raises(OSError, match="access violation"):
        module.reinitialize()

    assert module.reinit_count == 0


# --------------------------------------------------------------------------
# clean path -- no reinit, no latency
# --------------------------------------------------------------------------


def test_open_or_reinit_no_reinit_on_clean_open(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(fixtures, "_open_raw_session", lambda _m, _c: ("raw", 1, 0, True))
    delays = _spy_sleep(monkeypatch)
    module = _FakeModule()

    assert fixtures._open_or_reinit(module, None) == ("raw", 1, 0, True)
    assert module.reinit_count == 0
    assert delays == []  # clean path never sleeps (zero added latency)


# --------------------------------------------------------------------------
# single-attempt recovery on each restart-signature code
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "rv",
    [CKR_CRYPTOKI_NOT_INITIALIZED, CKR_DEVICE_ERROR, CKR_SESSION_HANDLE_INVALID],
)
def test_open_or_reinit_recovers_on_restart_signature(
    monkeypatch: pytest.MonkeyPatch, rv: Any
) -> None:
    fake_open = _restart_then_ok(fail_times=1, rv=int(rv))
    monkeypatch.setattr(fixtures, "_open_raw_session", fake_open)
    _spy_sleep(monkeypatch)
    module = _FakeModule()

    with pytest.warns(UserWarning, match="reconnect|re-initialized"):
        result = fixtures._open_or_reinit(module, None)

    assert result == ("raw", 7, 0, True)
    assert fake_open.calls["n"] == 2  # type: ignore[attr-defined]  # failed once, then retried
    assert module.reinit_count == 1


def test_open_or_reinit_does_not_retry_general_error_on_initial_bootstrap(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_open = _restart_then_ok(fail_times=1, rv=int(CKR_GENERAL_ERROR))
    monkeypatch.setattr(fixtures, "_open_raw_session", fake_open)
    delays = _spy_sleep(monkeypatch)
    module = _FakeModule()

    with pytest.raises(CkrAssertionError):
        fixtures._open_or_reinit(module, None)

    assert fake_open.calls["n"] == 1  # type: ignore[attr-defined]
    assert module.reinit_count == 0
    assert delays == []


def test_open_or_reinit_recovers_general_error_when_reopen_allows_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_open = _restart_then_ok(fail_times=1, rv=int(CKR_GENERAL_ERROR))
    monkeypatch.setattr(fixtures, "_open_raw_session", fake_open)
    _spy_sleep(monkeypatch)
    module = _FakeModule()

    with pytest.warns(UserWarning, match="reconnect|re-initialized"):
        result = fixtures._open_or_reinit(
            module,
            None,
            recover_ambiguous_bootstrap_general_error=True,
        )

    assert result == ("raw", 7, 0, True)
    assert fake_open.calls["n"] == 2  # type: ignore[attr-defined]
    assert module.reinit_count == 1


def test_module_session_holder_allows_general_error_recovery_only_after_existing_session(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _Raw:
        call_log: dict[str, int] = {}

        def C_GetSessionInfo(self, *_args: Any) -> int:  # noqa: N802
            return CKR_GENERAL_ERROR

    class _Mod:
        raw = _Raw()

    recover_flags: list[bool] = []

    def fake_open(
        _module: Any,
        _config: Any,
        *,
        recover_ambiguous_bootstrap_general_error: bool = False,
    ) -> tuple[Any, int, int, bool]:
        recover_flags.append(recover_ambiguous_bootstrap_general_error)
        return (_module.raw, 9, 0, False)

    monkeypatch.setattr(fixtures, "_open_or_reinit", fake_open)
    holder = fixtures._ModuleSessionHolder(_Mod(), object())  # type: ignore[arg-type]

    holder.get_session()
    holder.get_session()

    assert recover_flags == [False, True]


# --------------------------------------------------------------------------
# multi-attempt wait loop -- the core fix (a real restart takes seconds)
# --------------------------------------------------------------------------


def test_open_or_reinit_waits_across_multi_attempt_restart(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Provider stays down for 3 reconnect attempts, then proxy-ng restores access.
    fake_open = _restart_then_ok(fail_times=3, rv=int(CKR_CRYPTOKI_NOT_INITIALIZED))
    monkeypatch.setattr(fixtures, "_open_raw_session", fake_open)
    _spy_sleep(monkeypatch)
    module = _FakeModule()

    with pytest.warns(UserWarning):
        result = fixtures._open_or_reinit(module, None)

    assert result == ("raw", 7, 0, True)
    assert fake_open.calls["n"] == 4  # type: ignore[attr-defined]  # 3 failures bridged
    assert module.reinit_count == 3  # one reconnect per failed loop attempt


def test_open_or_reinit_backoff_is_capped_and_non_decreasing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_open = _restart_then_ok(fail_times=4, rv=int(CKR_DEVICE_ERROR))
    monkeypatch.setattr(fixtures, "_open_raw_session", fake_open)
    delays = _spy_sleep(monkeypatch)
    module = _FakeModule()

    with pytest.warns(UserWarning):
        fixtures._open_or_reinit(module, None)

    assert delays, "expected backoff sleeps between reconnect attempts"
    assert delays[0] == pytest.approx(fixtures._RECONNECT_INITIAL_DELAY_S)
    assert delays == sorted(delays)  # non-decreasing
    assert all(d <= fixtures._RECONNECT_MAX_DELAY_S for d in delays)  # capped


# --------------------------------------------------------------------------
# bounded give-up -- never an infinite loop, surfaces the finding
# --------------------------------------------------------------------------


def test_open_or_reinit_gives_up_after_bounded_attempts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A provider that never returns -> propagate after a bounded number of
    attempts (no infinite loop). The real CKR is re-raised (finding, not hidden)."""

    def always_down(_m: Any, _c: Any) -> tuple[str, int, int, bool]:
        raise CkrAssertionError("still lost", int(CKR_CRYPTOKI_NOT_INITIALIZED))

    monkeypatch.setattr(fixtures, "_open_raw_session", always_down)
    monkeypatch.setattr(fixtures, "_RECONNECT_MAX_ATTEMPTS", 3)
    _spy_sleep(monkeypatch)
    module = _FakeModule()

    with pytest.raises(CkrAssertionError):
        fixtures._open_or_reinit(module, None)
    assert module.reinit_count == 3  # bounded by the attempt budget


# --------------------------------------------------------------------------
# genuine non-restart errors propagate immediately (no recovery, no wait)
# --------------------------------------------------------------------------


def test_open_or_reinit_propagates_non_restart_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fake_open(_m: Any, _c: Any) -> tuple[str, int, int, bool]:
        raise CkrAssertionError("bad pin", int(CKR_PIN_INCORRECT))

    monkeypatch.setattr(fixtures, "_open_raw_session", fake_open)
    delays = _spy_sleep(monkeypatch)
    module = _FakeModule()

    with pytest.raises(CkrAssertionError):
        fixtures._open_or_reinit(module, None)
    assert module.reinit_count == 0  # a clean auth error is not a restart signature
    assert delays == []  # no wait for a non-restart error


def test_recovery_phases_retained_on_success(monkeypatch: pytest.MonkeyPatch) -> None:
    from pkcs11_check.core.process_observation import (
        drain_process_observations,
        set_active_item,
    )

    drain_process_observations()
    set_active_item(None)
    fake_open = _restart_then_ok(fail_times=2, rv=int(CKR_DEVICE_ERROR))
    monkeypatch.setattr(fixtures, "_open_raw_session", fake_open)
    _spy_sleep(monkeypatch)
    module = _FakeModule()

    with pytest.warns(UserWarning, match="reconnect|re-initialized"):
        fixtures._open_or_reinit(module, None)

    rows = [r for r in drain_process_observations() if r.get("kind") == "recovery"]
    phases = [r["recovery_phase"] for r in rows]
    assert phases[0] == "initial_failure"
    assert "attempt_failed" in phases
    assert phases[-1] == "recovered"
    assert rows[-1]["reinit_count"] == 2
    assert all("obs_seq" in r for r in rows)


def test_clean_open_records_no_recovery(monkeypatch: pytest.MonkeyPatch) -> None:
    from pkcs11_check.core.process_observation import drain_process_observations

    drain_process_observations()
    monkeypatch.setattr(fixtures, "_open_raw_session", lambda _m, _c: ("raw", 1, 0, True))
    _spy_sleep(monkeypatch)
    fixtures._open_or_reinit(_FakeModule(), None)
    assert [r for r in drain_process_observations() if r.get("kind") == "recovery"] == []


def test_module_reinitialize_records_finalize_and_initialize_rvs() -> None:
    from pkcs11_check.core.process_observation import drain_process_observations

    drain_process_observations()
    raw = _ReinitRaw()
    module = P11Module.__new__(P11Module)
    module._raw = raw  # type: ignore[attr-defined]
    module.reinit_count = 0  # type: ignore[attr-defined]
    module.reinitialize()
    rows = [r for r in drain_process_observations() if r.get("kind") == "recovery"]
    ops = [(r["operation"], r.get("rv"), r.get("outcome")) for r in rows]
    assert ops == [
        ("reinit_finalize", 0, "ok"),
        ("reinit_initialize", 0, "ok"),
    ]


def test_recovery_rows_do_not_renumber_or_associate() -> None:
    from pkcs11_check.core._report_records import (
        _canonical_executions,
        counted_execution_for_parent,
    )

    rows = _canonical_executions(
        [
            {"kind": "recovery", "phase": "call", "parent_nodeid": "t.py::test_x"},
            {"kind": "recovery", "phase": "call", "parent_nodeid": "t.py::test_x"},
            {"parent_nodeid": "t.py::test_x", "role": "probe", "target": "p"},
        ]
    )
    assert [r["attempt"] for r in rows] == [0, 0, 0]
    assert counted_execution_for_parent(rows[:2], 1) is None


def test_recovery_phase_survives_attach_drain() -> None:
    from pkcs11_check._plugin_report_attach import _attach_process_observations_to_report
    from pkcs11_check.core.process_observation import (
        drain_process_observations,
        set_active_item,
    )

    drain_process_observations()
    set_active_item("t.py::test_x")
    try:
        fixtures._record_recovery("initial_failure", RuntimeError("down"), operation="open_session")
        fixtures._record_recovery("recovered", None, operation="open_session", recovery_attempt=2)

        class _Item:
            stash: dict[Any, Any] = {}

        class _Report:
            when = "setup"
            nodeid = "t.py::test_x"
            user_properties: list[Any] = []

        report = _Report()
        _attach_process_observations_to_report(_Item(), report)  # type: ignore[arg-type]
        attached = dict(report.user_properties)["pkcs11_process_observations"]
        assert [r["phase"] for r in attached] == ["setup", "setup"]
        assert [r["recovery_phase"] for r in attached] == ["initial_failure", "recovered"]
        assert attached[1]["recovery_attempt"] == 2
    finally:
        set_active_item(None)


def test_failed_reinitialize_then_recovery_end_to_end(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from pkcs11_check.core.process_observation import drain_process_observations

    drain_process_observations()
    init_rvs = iter([0x5, 0])  # first reinit_initialize fails, second succeeds

    class _Raw:
        def C_Finalize(self, _a: object) -> int:  # noqa: N802
            return 0

        def C_Initialize(self, _a: object) -> int:  # noqa: N802
            return next(init_rvs)

    module = P11Module.__new__(P11Module)
    module._raw = _Raw()  # type: ignore[attr-defined]
    module.reinit_count = 0  # type: ignore[attr-defined]
    fake_open = _restart_then_ok(fail_times=1, rv=int(CKR_DEVICE_ERROR))
    monkeypatch.setattr(fixtures, "_open_raw_session", fake_open)
    _spy_sleep(monkeypatch)

    with pytest.warns(UserWarning, match="reconnect|re-initialized"):
        fixtures._open_or_reinit(module, None)  # type: ignore[arg-type]

    rows = [r for r in drain_process_observations() if r.get("kind") == "recovery"]
    seq = [(r.get("recovery_phase"), r.get("operation"), r.get("recovery_attempt")) for r in rows]
    assert seq[0] == ("initial_failure", "open_session", None)
    assert ("reinit_finalize", 1) in [(r.get("operation"), r.get("recovery_attempt")) for r in rows]
    init_rows = [r for r in rows if r.get("operation") == "reinit_initialize"]
    assert [(r["rv"], r["outcome"]) for r in init_rows] == [(5, "error"), (0, "ok")]
    assert [r.get("recovery_attempt") for r in init_rows] == [1, 2]
    finalize_rows = [r for r in rows if r.get("operation") == "reinit_finalize"]
    assert len(finalize_rows) == 2
    assert [r.get("recovery_attempt") for r in finalize_rows] == [1, 2]
    assert seq[-1] == ("recovered", "open_session", 2)
    assert any(
        r.get("recovery_phase") == "attempt_failed"
        and r.get("operation") == "reinitialize"
        and r.get("recovery_attempt") == 1
        for r in rows
    )
    assert module.reinit_count == 1


def test_recovered_av_crash_reaches_extractor_findings(tmp_path: Path) -> None:
    import json

    from pkcs11_check.report.extract import extract_groups

    row = {
        "kind": "recovery",
        "recovery_phase": "initial_failure",
        "operation": "open_session",
        "outcome": "crashed",
        "windows_status": 3221225477,
        "crash_detail": "access_violation",
        "error": "OSError: exception: access violation (0xC0000005)",
        "obs_seq": 41,
        "parent_nodeid": "test_x.py::test_t",
        "phase": "setup",
    }
    records = [
        {
            "$report_type": "TestReport",
            "nodeid": "test_x.py::test_t",
            "when": "setup",
            "outcome": "passed",
            "user_properties": [["pkcs11_process_observations", [row]]],
        },
        # same obs_seq duplicated in a second report: deduped to one finding
        {
            "$report_type": "TestReport",
            "nodeid": "test_x.py::test_t",
            "when": "call",
            "outcome": "passed",
            "user_properties": [["pkcs11_process_observations", [row]]],
        },
    ]
    path = tmp_path / "report.jsonl"
    path.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")
    groups = extract_groups(path, crashes=[])
    crash_groups = [g for g in groups if g.get("reason") == "crash"]
    assert len(crash_groups) == 1
    assert crash_groups[0]["operation"] == "open_session"
    assert crash_groups[0]["count"] == 1


def test_loader_and_fixture_rows_dedupe_to_one_crash_finding(tmp_path: Path) -> None:
    import json

    from pkcs11_check.report.extract import extract_groups

    loader_row = {
        "kind": "recovery",
        "recovery_phase": "attempt_failed",
        "operation": "reinit_initialize",
        "outcome": "crashed",
        "windows_status": 3221225477,
        "error": "OSError: exception: access violation (0xC0000005)",
        "obs_seq": 51,
        "recovery_attempt": 1,
        "parent_nodeid": "test_x.py::test_t",
        "phase": "setup",
    }
    fixture_row = dict(loader_row, operation="reinitialize", obs_seq=52)
    records = [
        {
            "$report_type": "TestReport",
            "nodeid": "test_x.py::test_t",
            "when": "setup",
            "outcome": "passed",
            "user_properties": [["pkcs11_process_observations", [loader_row, fixture_row]]],
        }
    ]
    path = tmp_path / "report.jsonl"
    path.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")
    groups = extract_groups(path, crashes=[])
    crash_groups = [g for g in groups if g.get("reason") == "crash"]
    assert len(crash_groups) == 1
    assert crash_groups[0]["count"] == 1


def test_exhausted_row_uses_stage_without_recrashed_outcome(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from pkcs11_check.core.process_observation import drain_process_observations

    drain_process_observations()

    class _DeadModule(_FakeModule):
        def reinitialize(self, **_kw: object) -> None:
            raise OSError("exception: access violation (0xC0000005)")

    fake_open = _restart_then_ok(fail_times=99, rv=int(CKR_DEVICE_ERROR))
    monkeypatch.setattr(fixtures, "_open_raw_session", fake_open)
    _spy_sleep(monkeypatch)
    with pytest.raises(OSError):
        fixtures._open_or_reinit(_DeadModule(), None)
    rows = [r for r in drain_process_observations() if r.get("kind") == "recovery"]
    exhausted = [r for r in rows if r.get("recovery_phase") == "exhausted"]
    assert len(exhausted) == 1
    assert exhausted[0]["operation"] == "reinitialize"
    assert exhausted[0].get("outcome") != "crashed"


def test_distinct_episodes_same_signature_stay_distinct(tmp_path: Path) -> None:
    import json

    from pkcs11_check.report.extract import extract_groups

    def _row(obs_seq: int, phase: str) -> dict[str, Any]:
        return {
            "kind": "recovery",
            "recovery_phase": phase,
            "operation": "reinitialize",
            "outcome": "crashed",
            "windows_status": 3221225477,
            "error": "OSError: exception: access violation (0xC0000005)",
            "obs_seq": obs_seq,
            "pid": 4242,
            "recovery_attempt": 1,
            "parent_nodeid": "test_x.py::test_t",
            "phase": "setup",
        }

    recovered_row = {
        "kind": "recovery",
        "recovery_phase": "recovered",
        "operation": "open_session",
        "recovery_attempt": 2,
        "obs_seq": 99,
        "pid": 4242,
        "parent_nodeid": "test_x.py::test_t",
        "phase": "setup",
    }
    rows = [
        _row(51, "attempt_failed"),
        dict(_row(52, "attempt_failed"), operation="reinit_initialize"),
        recovered_row,
        _row(61, "attempt_failed"),
        dict(_row(62, "attempt_failed"), operation="reinit_initialize"),
    ]
    records = [
        {
            "$report_type": "TestReport",
            "nodeid": "test_x.py::test_t",
            "when": "setup",
            "outcome": "passed",
            "user_properties": [["pkcs11_process_observations", rows]],
        }
    ]
    path = tmp_path / "report.jsonl"
    path.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")
    groups = extract_groups(path, crashes=[])
    crash_groups = [g for g in groups if g.get("reason") == "crash"]
    # two physical crashes (one per episode), loader row kept per episode
    assert sum(g["count"] for g in crash_groups) == 2
    assert {g["operation"] for g in crash_groups} == {"reinitialize"}


def test_malformed_recovery_row_does_not_abort_extraction(tmp_path: Path) -> None:
    import json

    from pkcs11_check.report.extract import extract_groups

    bad_row = {
        "kind": "recovery",
        "operation": "open_session",
        "outcome": "crashed",
        "windows_status": 3221225477,
        "error": "OSError: exception: access violation (0xC0000005)",
        "obs_seq": 71,
        "pid": 4242,
        "recovery_attempt": [],
        "parent_nodeid": "test_x.py::test_t",
        "phase": "setup",
    }
    good_row = dict(bad_row, obs_seq=72, recovery_attempt=1)
    records = [
        {
            "$report_type": "TestReport",
            "nodeid": "test_x.py::test_t",
            "when": "setup",
            "outcome": "passed",
            "user_properties": [["pkcs11_process_observations", [bad_row, good_row]]],
        }
    ]
    path = tmp_path / "report.jsonl"
    path.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")
    groups = extract_groups(path, crashes=[])
    crash_groups = [g for g in groups if g.get("reason") == "crash"]
    assert sum(g["count"] for g in crash_groups) == 2


def test_final_attempt_crash_suppression_keeps_earlier_attempt(tmp_path: Path) -> None:
    import json

    from pkcs11_check.report.extract import extract_groups

    def _row(obs_seq: int, attempt: int) -> dict[str, Any]:
        return {
            "kind": "recovery",
            "recovery_phase": "attempt_failed",
            "operation": "open_session",
            "outcome": "crashed",
            "windows_status": 3221225477,
            "error": f"OSError: attempt {attempt} access violation",
            "obs_seq": obs_seq,
            "pid": 4242,
            "recovery_attempt": attempt,
            "parent_nodeid": "test_x.py::test_t",
            "phase": "setup",
        }

    crash_classification = {
        "schema": 1,
        "reason": "crash",
        "outcome": "fail",
        "severity": "HIGH",
        "kind": "lifecycle",
        "label": "provider",
        "summary": "OSError: attempt 2 access violation",
        "operation": "C_OpenSession",
        "mechanism": None,
        "expected_ckr": ["CKR_OK"],
        "actual_ckr": None,
        "spec_ref": "PKCS#11",
        "source": None,
        "vector_id": None,
        "detail": {},
    }
    records = [
        {
            "$report_type": "TestReport",
            "nodeid": "test_x.py::test_t",
            "when": "setup",
            "outcome": "failed",
            "user_properties": [
                ["pkcs11_process_observations", [_row(81, 1), _row(82, 2)]],
                ["pkcs11_classification", [crash_classification]],
            ],
        }
    ]
    path = tmp_path / "report.jsonl"
    path.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")
    groups = extract_groups(path, crashes=[])
    recovery_groups = [
        g for g in groups if g.get("operation") == "open_session" and g.get("reason") == "crash"
    ]
    # ordinary crash (1) + exactly one surviving recovery crash (attempt 1);
    # the final-attempt recovery row is the same physical crash as the
    # ordinary classification and is suppressed.
    assert sum(g["count"] for g in recovery_groups) == 1


def test_unrelated_same_phase_crash_not_suppressed(tmp_path: Path) -> None:
    import json

    from pkcs11_check.report.extract import extract_groups

    row = {
        "kind": "recovery",
        "recovery_phase": "attempt_failed",
        "operation": "open_session",
        "outcome": "crashed",
        "windows_status": 3221225477,
        "error": "OSError: recovery access violation",
        "obs_seq": 91,
        "pid": 4242,
        "recovery_attempt": 1,
        "parent_nodeid": "test_x.py::test_t",
        "phase": "setup",
    }
    crash_classification = {
        "schema": 1,
        "reason": "crash",
        "outcome": "fail",
        "severity": "HIGH",
        "kind": "lifecycle",
        "label": "provider",
        "summary": "probe crashed independently",
        "operation": "C_Encrypt",
        "mechanism": None,
        "expected_ckr": ["CKR_OK"],
        "actual_ckr": None,
        "spec_ref": "PKCS#11",
        "source": None,
        "vector_id": None,
        "detail": {},
    }
    records = [
        {
            "$report_type": "TestReport",
            "nodeid": "test_x.py::test_t",
            "when": "setup",
            "outcome": "failed",
            "user_properties": [
                ["pkcs11_process_observations", [row]],
                ["pkcs11_classification", [crash_classification]],
            ],
        }
    ]
    path = tmp_path / "report.jsonl"
    path.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")
    groups = extract_groups(path, crashes=[])
    # ordinary probe crash (1) + recovery crash (1): unrelated signatures
    # in the same phase must both survive.
    assert sum(g["count"] for g in groups if g.get("reason") == "crash") == 2


def test_malformed_ownership_fields_do_not_abort(tmp_path: Path) -> None:
    import json

    from pkcs11_check.report.extract import extract_groups

    bad = {
        "kind": "recovery",
        "operation": "open_session",
        "outcome": "crashed",
        "windows_status": 3221225477,
        "error": "OSError: access violation",
        "obs_seq": 95,
        "pid": 4242,
        "recovery_attempt": 1,
        "parent_nodeid": {"odd": "dict"},
        "phase": ["setup"],
    }
    good = dict(
        bad, obs_seq=96, parent_nodeid="test_x.py::test_t", phase="setup", recovery_attempt=2
    )
    records = [
        {
            "$report_type": "TestReport",
            "nodeid": "test_x.py::test_t",
            "when": "setup",
            "outcome": "passed",
            "user_properties": [["pkcs11_process_observations", [bad, good]]],
        }
    ]
    path = tmp_path / "report.jsonl"
    path.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")
    groups = extract_groups(path, crashes=[])
    assert sum(g["count"] for g in groups if g.get("reason") == "crash") == 2


def test_login_av_recorded_once_despite_reraise(monkeypatch: pytest.MonkeyPatch) -> None:
    """IN12 R5: the login branch records the AV, then _open_or_reinit must
    not mint a second crash row for the SAME exception object."""
    from pkcs11_check.core.process_observation import drain_process_observations

    drain_process_observations()
    state = {"n": 0}

    def fake_open(_m: Any, _c: Any) -> tuple[str, int, int, bool]:
        state["n"] += 1
        if state["n"] == 1:
            exc = OSError("exception: access violation reading 0x0")
            fixtures._record_recovery("initial_failure", exc, operation="login")
            raise exc
        return ("raw", 7, 0, True)

    monkeypatch.setattr(fixtures, "_open_raw_session", fake_open)
    _spy_sleep(monkeypatch)
    with pytest.warns(UserWarning, match="reconnected"):
        fixtures._open_or_reinit(_FakeModule(), None)
    rows = [r for r in drain_process_observations() if r.get("kind") == "recovery"]
    crashed = [r for r in rows if r.get("outcome") == "crashed"]
    assert len(crashed) == 1
    assert crashed[0]["operation"] == "login"


def test_login_av_with_teardown_av_keeps_both(monkeypatch: pytest.MonkeyPatch) -> None:
    """IN12 R5: a crashing close is a SECOND physical crash -- both rows
    survive; the propagated exception is the teardown one."""
    from pkcs11_check.core.process_observation import drain_process_observations

    drain_process_observations()
    state = {"n": 0}

    def fake_open(_m: Any, _c: Any) -> tuple[str, int, int, bool]:
        state["n"] += 1
        if state["n"] == 1:
            login_exc = OSError("exception: access violation reading 0x10")
            fixtures._record_recovery("initial_failure", login_exc, operation="login")
            raise OSError("exception: access violation closing 0x20")
        return ("raw", 7, 0, True)

    monkeypatch.setattr(fixtures, "_open_raw_session", fake_open)
    _spy_sleep(monkeypatch)
    with pytest.warns(UserWarning, match="reconnected"):
        fixtures._open_or_reinit(_FakeModule(), None)
    rows = [r for r in drain_process_observations() if r.get("kind") == "recovery"]
    crashed = [r for r in rows if r.get("outcome") == "crashed"]
    assert [r["operation"] for r in crashed] == ["login", "open_session"]


def test_attribute_error_in_loop_records_attempt_rejected(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """IN12 R5: AttributeError (e.g. missing C_Login) is a terminal
    rejection with a retained row, never a silent episode end."""
    from pkcs11_check.core.process_observation import drain_process_observations

    drain_process_observations()
    seq = iter(["restart", "attr"])

    def fake_open(_m: Any, _c: Any) -> tuple[str, int, int, bool]:
        if next(seq) == "restart":
            raise CkrAssertionError("restart", int(CKR_DEVICE_ERROR))
        raise AttributeError("module has no C_Login")

    monkeypatch.setattr(fixtures, "_open_raw_session", fake_open)
    _spy_sleep(monkeypatch)
    with pytest.raises(AttributeError, match="C_Login"):
        fixtures._open_or_reinit(_FakeModule(), None)
    rows = [r for r in drain_process_observations() if r.get("kind") == "recovery"]
    rejected = [r for r in rows if r.get("recovery_phase") == "attempt_rejected"]
    assert len(rejected) == 1
    assert rejected[0]["recovery_attempt"] == 1


def test_suppression_bound_to_same_record(tmp_path: Path) -> None:
    """IN12 R5: an exhausted execution's ordinary crash must not suppress
    a LATER execution's recovered AV with the same signature."""
    import json

    from pkcs11_check.report.extract import extract_groups

    def _row(obs_seq: int) -> dict[str, Any]:
        return {
            "kind": "recovery",
            "recovery_phase": "attempt_failed",
            "operation": "open_session",
            "outcome": "crashed",
            "windows_status": 3221225477,
            "error": "OSError: same access violation text",
            "obs_seq": obs_seq,
            "pid": 4242,
            "recovery_attempt": 1,
            "parent_nodeid": "test_x.py::test_t",
            "phase": "setup",
        }

    crash_classification = {
        "schema": 1,
        "reason": "crash",
        "outcome": "fail",
        "severity": "HIGH",
        "kind": "lifecycle",
        "label": "provider",
        "summary": "OSError: same access violation text",
        "operation": "C_OpenSession",
        "mechanism": None,
        "expected_ckr": ["CKR_OK"],
        "actual_ckr": None,
        "spec_ref": "PKCS#11",
        "source": None,
        "vector_id": None,
        "detail": {},
    }
    records = [
        {
            "$report_type": "TestReport",
            "nodeid": "test_x.py::test_t",
            "when": "setup",
            "outcome": "failed",
            "user_properties": [
                ["pkcs11_process_observations", [_row(71)]],
                ["pkcs11_classification", [crash_classification]],
            ],
        },
        {
            "$report_type": "TestReport",
            "nodeid": "test_x.py::test_t",
            "when": "setup",
            "outcome": "passed",
            "user_properties": [["pkcs11_process_observations", [_row(72)]]],
        },
    ]
    path = tmp_path / "report.jsonl"
    path.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")
    groups = extract_groups(path, crashes=[])
    # rec1: ordinary (1) + recovery suppressed (0); rec2: recovery (1) = 2.
    assert sum(g["count"] for g in groups if g.get("reason") == "crash") == 2
    # Identity: the survivor is rec2's row (obs_seq 72), not rec1's (71).
    recovery_group = next(g for g in groups if g.get("operation") == "open_session")
    assert (recovery_group.get("detail") or {}).get("obs_seq") == 72


def test_orphan_malformed_owner_never_falls_back() -> None:
    from pkcs11_check.report.extract import _classifications_from_recovery_rows

    report: dict[str, Any] = {
        "$report_type": "TestReport",
        "nodeid": "test_x.py::test_t",
        "user_properties": [
            [
                "pkcs11_process_observations",
                [
                    {
                        "kind": "recovery",
                        "operation": "open_session",
                        "outcome": "crashed",
                        "windows_status": 3221225477,
                        "error": "OSError: access violation",
                        "obs_seq": 99,
                        "pid": 4242,
                        "orphaned": True,
                        "parent_nodeid": {"odd": "dict"},
                        "phase": "setup",
                    }
                ],
            ]
        ],
    }
    synthesized = _classifications_from_recovery_rows(report, {})
    assert len(synthesized) == 1
    assert synthesized[0]["_nodeid_hint"] is None


def test_suppression_final_login_attempt_not_earlier_reinit(tmp_path: Path) -> None:
    """IN12 R6 (tier-1 P3): identical AV text across attempts -- the
    propagated crash is the final LOGIN attempt; suppression must drop
    the login row, never an earlier reinitialize crash."""
    import json

    from pkcs11_check.report.extract import extract_groups

    err = "OSError: exception: access violation reading 0x0"

    def _row(seq: int, op: str, att: int) -> dict[str, Any]:
        return {
            "kind": "recovery",
            "recovery_phase": "attempt_failed",
            "operation": op,
            "outcome": "crashed",
            "windows_status": 3221225477,
            "error": err,
            "obs_seq": seq,
            "pid": 4242,
            "recovery_attempt": att,
            "parent_nodeid": "test_x.py::test_t",
            "phase": "setup",
        }

    crash_classification = {
        "schema": 1,
        "reason": "crash",
        "outcome": "fail",
        "severity": "HIGH",
        "kind": "lifecycle",
        "label": "provider",
        "summary": err,
        "operation": "C_OpenSession",
        "mechanism": None,
        "expected_ckr": ["CKR_OK"],
        "actual_ckr": None,
        "spec_ref": "PKCS#11",
        "source": None,
        "vector_id": None,
        "detail": {},
    }
    rows = [
        _row(61, "reinit_initialize", 1),
        _row(62, "reinit_initialize", 2),
        _row(63, "login", 3),
    ]
    records = [
        {
            "$report_type": "TestReport",
            "nodeid": "test_x.py::test_t",
            "when": "setup",
            "outcome": "failed",
            "user_properties": [
                ["pkcs11_process_observations", rows],
                ["pkcs11_classification", [crash_classification]],
            ],
        }
    ]
    path = tmp_path / "report.jsonl"
    path.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")
    groups = extract_groups(path, crashes=[])
    by_op = {g.get("operation"): g["count"] for g in groups if g.get("reason") == "crash"}
    # ordinary C_OpenSession (1) + both reinit crashes (2); login row is
    # the propagated crash itself -> suppressed (0).
    assert by_op == {"C_OpenSession": 1, "reinit_initialize": 2}


def test_reused_exception_instance_records_per_episode(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """IN12 R6: episode marks expire -- the same exception instance
    raised in a later episode records a fresh crash row."""
    from pkcs11_check.core.process_observation import drain_process_observations

    drain_process_observations()
    shared = OSError("exception: access violation reading 0x0")

    def run_episode() -> None:
        calls = {"n": 0}

        def flaky(_m: Any, _c: Any) -> tuple[str, int, int, bool]:
            calls["n"] += 1
            if calls["n"] == 1:
                raise shared
            return ("raw", 7, 0, True)

        monkeypatch.setattr(fixtures, "_open_raw_session", flaky)
        with pytest.warns(UserWarning, match="reconnected"):
            fixtures._open_or_reinit(_FakeModule(), None)

    run_episode()
    run_episode()
    rows = [r for r in drain_process_observations() if r.get("kind") == "recovery"]
    crashed = [r for r in rows if r.get("outcome") == "crashed"]
    assert len(crashed) == 2


def test_recovered_crash_not_suppressed_by_later_independent_crash(
    tmp_path: Path,
) -> None:
    """IN12 R7: identical text, same record -- a RECOVERED attempt-1 AV
    must survive suppression by a later independent propagated crash."""
    import json

    from pkcs11_check.report.extract import extract_groups

    err = "OSError: exception: access violation reading 0x0"

    def _row(seq: int, phase: str, att: int, outcome: str = "crashed") -> dict[str, Any]:
        row: dict[str, Any] = {
            "kind": "recovery",
            "recovery_phase": phase,
            "operation": "open_session",
            "outcome": outcome,
            "error": err,
            "obs_seq": seq,
            "pid": 4242,
            "recovery_attempt": att,
            "parent_nodeid": "test_x.py::test_t",
            "phase": "setup",
        }
        if outcome == "crashed":
            row["windows_status"] = 3221225477
        return row

    crash_classification = {
        "schema": 1,
        "reason": "crash",
        "outcome": "fail",
        "severity": "HIGH",
        "kind": "lifecycle",
        "label": "provider",
        "summary": err,
        "operation": "C_Encrypt",
        "mechanism": None,
        "expected_ckr": ["CKR_OK"],
        "actual_ckr": None,
        "spec_ref": "PKCS#11",
        "source": None,
        "vector_id": None,
        "detail": {},
    }
    rows = [_row(41, "attempt_failed", 1), _row(42, "recovered", 2, outcome="ok")]
    records = [
        {
            "$report_type": "TestReport",
            "nodeid": "test_x.py::test_t",
            "when": "setup",
            "outcome": "failed",
            "user_properties": [
                ["pkcs11_process_observations", rows],
                ["pkcs11_classification", [crash_classification]],
            ],
        }
    ]
    path = tmp_path / "report.jsonl"
    path.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")
    groups = extract_groups(path, crashes=[])
    by_op = {g.get("operation"): g["count"] for g in groups if g.get("reason") == "crash"}
    assert by_op == {"C_Encrypt": 1, "open_session": 1}


def test_numbered_login_close_double_av_both_survive(tmp_path: Path) -> None:
    """IN12 R7: retry login AV + close AV, identical text, same attempt --
    two physical crashes, both findings survive extraction."""
    import json

    from pkcs11_check.report.extract import extract_groups

    err = "OSError: exception: access violation reading 0x0"

    def _row(seq: int, op: str) -> dict[str, Any]:
        return {
            "kind": "recovery",
            "recovery_phase": "attempt_failed",
            "operation": op,
            "outcome": "crashed",
            "windows_status": 3221225477,
            "error": err,
            "obs_seq": seq,
            "pid": 4242,
            "recovery_attempt": 2,
            "parent_nodeid": "test_x.py::test_t",
            "phase": "setup",
        }

    recovered = {
        "kind": "recovery",
        "recovery_phase": "recovered",
        "operation": "open_session",
        "outcome": "ok",
        "obs_seq": 54,
        "pid": 4242,
        "recovery_attempt": 3,
        "parent_nodeid": "test_x.py::test_t",
        "phase": "setup",
    }
    rows = [_row(52, "login"), _row(53, "open_session"), recovered]
    records = [
        {
            "$report_type": "TestReport",
            "nodeid": "test_x.py::test_t",
            "when": "setup",
            "outcome": "passed",
            "user_properties": [["pkcs11_process_observations", rows]],
        }
    ]
    path = tmp_path / "report.jsonl"
    path.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")
    groups = extract_groups(path, crashes=[])
    by_op = {g.get("operation"): g["count"] for g in groups if g.get("reason") == "crash"}
    assert by_op == {"login": 1, "open_session": 1}


def test_exhausted_non_av_final_does_not_suppress_earlier_av(tmp_path: Path) -> None:
    """IN12 R8: an exhausted episode whose propagated exception is a
    non-AV cannot suppress the earlier AV row for a later independent
    crash with identical text."""
    import json

    from pkcs11_check.report.extract import extract_groups

    err = "OSError: exception: access violation reading 0x0"
    rows: list[dict[str, Any]] = [
        {
            "kind": "recovery",
            "recovery_phase": "attempt_failed",
            "operation": "reinit_initialize",
            "outcome": "crashed",
            "windows_status": 3221225477,
            "error": err,
            "obs_seq": 31,
            "pid": 4242,
            "recovery_attempt": 1,
            "parent_nodeid": "test_x.py::test_t",
            "phase": "setup",
        },
        {
            "kind": "recovery",
            "recovery_phase": "exhausted",
            "operation": "reinit_initialize",
            "outcome": "exhausted",
            "error": "RuntimeError: re-C_Initialize failed: 0x5",
            "obs_seq": 32,
            "pid": 4242,
            "recovery_attempts": 3,
            "parent_nodeid": "test_x.py::test_t",
            "phase": "setup",
        },
    ]
    crash_classification = {
        "schema": 1,
        "reason": "crash",
        "outcome": "fail",
        "severity": "HIGH",
        "kind": "lifecycle",
        "label": "provider",
        "summary": err,
        "operation": "C_Encrypt",
        "mechanism": None,
        "expected_ckr": ["CKR_OK"],
        "actual_ckr": None,
        "spec_ref": "PKCS#11",
        "source": None,
        "vector_id": None,
        "detail": {},
    }
    records = [
        {
            "$report_type": "TestReport",
            "nodeid": "test_x.py::test_t",
            "when": "setup",
            "outcome": "failed",
            "user_properties": [
                ["pkcs11_process_observations", rows],
                ["pkcs11_classification", [crash_classification]],
            ],
        }
    ]
    path = tmp_path / "report.jsonl"
    path.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")
    groups = extract_groups(path, crashes=[])
    by_op = {g.get("operation"): g["count"] for g in groups if g.get("reason") == "crash"}
    assert by_op == {"C_Encrypt": 1, "reinit_initialize": 1}


def _crash_classification_with_obs(obs_seq: int, pid: int = 4242) -> dict[str, Any]:
    return {
        "schema": 1,
        "reason": "crash",
        "outcome": "fail",
        "severity": "HIGH",
        "kind": "lifecycle",
        "label": "provider",
        "summary": "OSError: exception: access violation reading 0x0",
        "operation": "C_OpenSession",
        "mechanism": None,
        "expected_ckr": ["CKR_OK"],
        "actual_ckr": None,
        "spec_ref": "PKCS#11",
        "source": None,
        "vector_id": None,
        "detail": {
            "windows_status": 3221225477,
            "recovery_obs_seq": obs_seq,
            "recovery_pid": pid,
        },
    }


def _av_row(seq: int, att: int = 1) -> dict[str, Any]:
    return {
        "kind": "recovery",
        "recovery_phase": "attempt_failed",
        "operation": "open_session",
        "outcome": "crashed",
        "windows_status": 3221225477,
        "error": "OSError: exception: access violation reading 0x0",
        "obs_seq": seq,
        "pid": 4242,
        "recovery_attempt": att,
        "parent_nodeid": "test_x.py::test_t",
        "phase": "setup",
    }


def _exhausted_row(seq: int) -> dict[str, Any]:
    return {
        "kind": "recovery",
        "recovery_phase": "exhausted",
        "operation": "open_session",
        "outcome": "exhausted",
        "error": "OSError: exception: access violation reading 0x0",
        "obs_seq": seq,
        "pid": 4242,
        "recovery_attempts": 1,
        "parent_nodeid": "test_x.py::test_t",
        "phase": "setup",
    }


def _write_records(tmp_path: Path, records: list[dict[str, Any]]) -> Path:
    import json

    path = tmp_path / "report.jsonl"
    path.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")
    return path


def test_exact_obs_id_independent_crash_not_suppressed(tmp_path: Path) -> None:
    """IN12 R9: ordinary crash naming a DIFFERENT recovery observation
    must not suppress the exhausted episode's AV row."""
    from pkcs11_check.report.extract import extract_groups

    records = [
        {
            "$report_type": "TestReport",
            "nodeid": "test_x.py::test_t",
            "when": "setup",
            "outcome": "failed",
            "user_properties": [
                ["pkcs11_process_observations", [_av_row(31), _exhausted_row(32)]],
                ["pkcs11_classification", [_crash_classification_with_obs(99)]],
            ],
        }
    ]
    groups = extract_groups(_write_records(tmp_path, records), crashes=[])
    assert sum(g["count"] for g in groups if g.get("reason") == "crash") == 2


def test_exact_obs_id_match_suppresses(tmp_path: Path) -> None:
    """IN12 R9: ordinary crash naming THIS observation suppresses it."""
    from pkcs11_check.report.extract import extract_groups

    records = [
        {
            "$report_type": "TestReport",
            "nodeid": "test_x.py::test_t",
            "when": "setup",
            "outcome": "failed",
            "user_properties": [
                ["pkcs11_process_observations", [_av_row(31), _exhausted_row(32)]],
                ["pkcs11_classification", [_crash_classification_with_obs(31)]],
            ],
        }
    ]
    groups = extract_groups(_write_records(tmp_path, records), crashes=[])
    assert sum(g["count"] for g in groups if g.get("reason") == "crash") == 1


def test_open_record_replay_last_row_still_suppresses(tmp_path: Path) -> None:
    """IN12 R9 P2: last raw row is an exact replay (deduped); the
    surviving row is the record's last crashed row for suppression."""
    from pkcs11_check.report.extract import extract_groups

    records = [
        {
            "$report_type": "TestReport",
            "nodeid": "test_x.py::test_t",
            "when": "setup",
            "outcome": "failed",
            "user_properties": [
                ["pkcs11_process_observations", [_av_row(21), _av_row(21)]],
                [
                    "pkcs11_classification",
                    [
                        {
                            **_crash_classification_with_obs(999),
                            "detail": {"windows_status": 3221225477},
                        }
                    ],
                ],
            ],
        }
    ]
    groups = extract_groups(_write_records(tmp_path, records), crashes=[])
    assert sum(g["count"] for g in groups if g.get("reason") == "crash") == 1


def test_record_recovery_binds_obs_id_on_exception() -> None:
    from pkcs11_check.core.process_observation import (
        drain_process_observations,
        recovery_obs_id,
    )

    drain_process_observations()
    exc = OSError("exception: access violation reading 0x0")
    fixtures._record_recovery("attempt_failed", exc, operation="open_session")
    bound = recovery_obs_id(exc)
    assert bound is not None
    rows = drain_process_observations()
    assert rows[-1]["obs_seq"] == bound[0]
    assert rows[-1]["pid"] == bound[1]


def test_unbound_current_producer_crash_never_suppresses(tmp_path: Path) -> None:
    """IN12 R10: a fresh independent AV classified by the current
    producer carries recovery_obs_seq=None (unbound) -- legacy heuristic
    must NOT suppress the earlier exhausted recovery AV."""
    from pkcs11_check.report.extract import extract_groups

    crash = _crash_classification_with_obs(0)
    crash["detail"] = {
        "windows_status": 3221225477,
        "recovery_obs_seq": None,
        "recovery_pid": None,
    }
    records = [
        {
            "$report_type": "TestReport",
            "nodeid": "test_x.py::test_t",
            "when": "setup",
            "outcome": "failed",
            "user_properties": [
                ["pkcs11_process_observations", [_av_row(31), _exhausted_row(32)]],
                ["pkcs11_classification", [crash]],
            ],
        }
    ]
    groups = extract_groups(_write_records(tmp_path, records), crashes=[])
    assert sum(g["count"] for g in groups if g.get("reason") == "crash") == 2
