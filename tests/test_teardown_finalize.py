"""Normal-teardown ``C_Finalize`` for the pkcs11-check pytest plugin.

The framework initializes the library exactly once (the session-scoped
``p11_module`` fixture is a plain ``return``, so pytest has no teardown phase
for it) and historically never finalized it on a normal run -- only the
crash-recovery ``reinitialize()`` path ever called ``C_Finalize``. That leaks
per-process resources on stateful shared backends (a wolfTPM fwTPM leaks one
SRK transient object per file).

The fix adds a ``C_Finalize`` step to ``pytest_sessionfinish`` -- the unique
seam that fires once per process, after every test outcome is recorded, on both
pass and fail paths, in both isolation modes. It runs AFTER the coverage
emission and is fully guarded (non-OK rv / exception / hang) so a misbehaving
``C_Finalize`` never rewrites an already-recorded test verdict. A teardown
failure does make the process non-green and is recorded via an additive
``TeardownFinalize`` report-log record, never via an invented test result.

These are hermetic, in-process meta-tests driving ``pytest_sessionfinish`` with
a counting spy raw (modeled on ``test_reinit_recovery.py``'s ``_ReinitRaw`` and
``test_plugin.py``'s ``pytest_sessionfinish`` drivers). No real module is
loaded.
"""

from __future__ import annotations

import signal
import threading
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import pytest

import pkcs11_check.plugin as plugin_mod
from pkcs11_check import fixtures
from pkcs11_check.raw.types_std import (
    CKR_ARGUMENTS_BAD,
    CKR_CRYPTOKI_ALREADY_INITIALIZED,
    CKR_GENERAL_ERROR,
    CKR_OK,
)

_HAS_SIGALRM = getattr(signal, "SIGALRM", None) is not None


class _SpyRaw:
    """Counting spy raw: records C_Finalize calls + serves the coverage reads.

    ``finalize_rv`` is the rv ``C_Finalize`` returns; ``raises`` (if set) is
    raised instead; ``block`` (if set) is an Event the call waits on, standing
    in for a hung module so the watchdog can abandon it.
    """

    def __init__(
        self,
        *,
        finalize_rv: int = CKR_OK,
        raises: BaseException | None = None,
        block: threading.Event | None = None,
    ) -> None:
        self.calls: list[str] = []
        self.finalize_args: list[Any] = []
        self.finalized = False
        self._finalize_rv = finalize_rv
        self._raises = raises
        self._block = block
        # Coverage-block reads (pytest_sessionfinish touches these before
        # finalize); kept inert so the test isolates the finalize behavior.
        self.call_log: dict[str, int] = {}
        self.used_mechanisms: set[int] = set()
        self.mechanism_counts: dict[int, int] = {}
        self.mechanism_rv_counts: dict[int, dict[int, int]] = {}

    def available_function_names(self) -> set[str]:
        return set()

    def C_Finalize(self, arg: Any) -> int:  # noqa: N802
        self.calls.append("C_Finalize")
        self.finalize_args.append(arg)
        if self._block is not None:
            # Wait to be interrupted by the watchdog (or, as a safety net,
            # released by the test). A real hang never returns.
            self._block.wait(timeout=30.0)
        if self._raises is not None:
            raise self._raises
        self.finalized = True
        return self._finalize_rv


def _make_config(
    raw: _SpyRaw | None,
    report_log: Any,
    *,
    p11_module: object | None = "/tmp/module.so",
) -> SimpleNamespace:
    """Build a fake pytest config with the full coverage-emission stash.

    ``p11_module is None`` models a meta/no-module run (early return).
    ``raw is None`` models a run where no testcase ever populated ``_RAW_INSTANCE``.
    """

    stash: dict[Any, Any] = {
        plugin_mod._CUMULATIVE_FUNCTIONS: set(),
        plugin_mod._CUMULATIVE_MECHANISMS: set(),
        plugin_mod._CUMULATIVE_USED_MECHANISMS: set(),
        plugin_mod._CUMULATIVE_MECHANISM_DETAILS: set(),
        plugin_mod._CUMULATIVE_FUNCTION_COUNTS: {},
        plugin_mod._CUMULATIVE_MECHANISM_COUNTS: {},
        plugin_mod._CUMULATIVE_DETAIL_COUNTS: {},
        plugin_mod._BOOTSTRAP_FUNCTION_COUNTS: {},
        plugin_mod._SELECTION_TELEMETRY_KEY: {},
    }
    if raw is not None:
        stash[plugin_mod._RAW_INSTANCE] = raw
    return SimpleNamespace(
        stash=stash,
        getoption=lambda name, default=None: {"p11_module": p11_module}.get(name, default),
        _report_log_plugin=report_log,
    )


class _FakeReportLogPlugin:
    def __init__(self) -> None:
        self.records: list[dict[str, object]] = []

    def _write_json_data(self, payload: dict[str, object]) -> None:
        self.records.append(payload)


def _teardown_records(report_log: _FakeReportLogPlugin) -> list[dict[str, object]]:
    return [r for r in report_log.records if r.get("$report_type") == "TeardownFinalize"]


def _run(config: SimpleNamespace) -> SimpleNamespace:
    # SimpleNamespace is intentional: hermetic fake; cast for type-checkers.
    session = SimpleNamespace(config=config, exitstatus=pytest.ExitCode.OK)
    plugin_mod.pytest_sessionfinish(cast(pytest.Session, session), 0)
    return session


# --------------------------------------------------------------------------
# 1. Finalize happens exactly once, on the normal path, AFTER coverage.
# --------------------------------------------------------------------------


def test_finalize_called_once_on_clean_teardown() -> None:
    raw = _SpyRaw()
    report_log = _FakeReportLogPlugin()
    config = _make_config(raw, report_log)

    session = _run(config)

    assert raw.calls == ["C_Finalize"]  # exactly one finalize
    assert raw.finalized is True  # resource-release breadcrumb flipped
    # Ordered AFTER the coverage emission (CoverageReport precedes TeardownFinalize).
    types = [r.get("$report_type") for r in report_log.records]
    assert "CoverageReport" in types
    assert types.index("CoverageReport") < types.index("TeardownFinalize")

    records = _teardown_records(report_log)
    assert len(records) == 1
    assert records[0]["outcome"] == "ok"
    assert records[0]["rv"] == int(CKR_OK)
    assert records[0]["rv_name"] == "CKR_OK"
    assert session.exitstatus == pytest.ExitCode.OK


def test_finalize_called_with_null_reserved_pointer() -> None:
    """Teardown passes NULL, exactly as the PKCS#11 spec mandates.

    A provider rejecting the NULL reserved pointer is then
    unambiguously a provider quirk: the harness passes what the spec
    requires.
    """
    raw = _SpyRaw()
    report_log = _FakeReportLogPlugin()
    config = _make_config(raw, report_log)

    _run(config)

    assert raw.finalize_args == [None]


# --------------------------------------------------------------------------
# 2. Guard: non-OK rv is recorded, never raised / never a verdict.
# --------------------------------------------------------------------------


def test_non_ok_rv_recorded_not_raised() -> None:
    raw = _SpyRaw(finalize_rv=int(CKR_GENERAL_ERROR))
    report_log = _FakeReportLogPlugin()
    config = _make_config(raw, report_log)

    session = _run(config)  # must not raise

    records = _teardown_records(report_log)
    assert len(records) == 1
    assert records[0]["outcome"] == "error"
    assert records[0]["rv"] == int(CKR_GENERAL_ERROR)
    assert records[0]["rv_name"] == "CKR_GENERAL_ERROR"
    assert session.exitstatus == pytest.ExitCode.TESTS_FAILED
    # No test-verdict channel was used (no classification/fail record).
    assert all(
        r.get("$report_type") not in ("Classification", "TestReport") for r in report_log.records
    )


def test_arguments_bad_fails_session_not_verdict() -> None:
    """Teardown C_Finalize answers CKR_ARGUMENTS_BAD: fail the file, not a verdict.

    Policy: a lone teardown-finalize quirk keeps failing the file — the
    record stays additive (never an invented test verdict), but the
    process goes non-green so no caller accepts it.
    """
    raw = _SpyRaw(finalize_rv=int(CKR_ARGUMENTS_BAD))
    report_log = _FakeReportLogPlugin()
    config = _make_config(raw, report_log)

    session = _run(config)  # must not raise

    records = _teardown_records(report_log)
    assert len(records) == 1
    assert records[0]["outcome"] == "error"
    assert records[0]["rv"] == 7
    assert records[0]["rv_name"] == "CKR_ARGUMENTS_BAD"
    assert session.exitstatus == pytest.ExitCode.TESTS_FAILED
    assert all(
        r.get("$report_type") not in ("Classification", "TestReport") for r in report_log.records
    )


# --------------------------------------------------------------------------
# 3. Guard: an exception from C_Finalize does not escape.
# --------------------------------------------------------------------------


def test_exception_swallowed_and_recorded() -> None:
    raw = _SpyRaw(raises=OSError("boom in C_Finalize"))
    report_log = _FakeReportLogPlugin()
    config = _make_config(raw, report_log)

    session = _run(config)  # must not raise

    records = _teardown_records(report_log)
    assert len(records) == 1
    assert records[0]["outcome"] == "error"
    # Exact error preserved in the record (framework rule: exact errors).
    assert "boom in C_Finalize" in str(records[0]["error"])
    assert session.exitstatus == pytest.ExitCode.TESTS_FAILED


def test_ctypes_access_violation_is_recorded_as_crash() -> None:
    raw = _SpyRaw(raises=OSError("exception: access violation reading 0x0"))
    report_log = _FakeReportLogPlugin()
    config = _make_config(raw, report_log)

    session = _run(config)

    records = _teardown_records(report_log)
    assert len(records) == 1
    assert records[0]["outcome"] == "crashed"
    assert records[0]["windows_status"] == 0xC0000005
    assert records[0]["signal"] == "EXCEPTION_ACCESS_VIOLATION"
    assert session.exitstatus == pytest.ExitCode.TESTS_FAILED


# --------------------------------------------------------------------------
# 4. Guard: a hang is bounded by the watchdog (recorded timeout, no escape).
# --------------------------------------------------------------------------


@pytest.mark.skipif(not _HAS_SIGALRM, reason="SIGALRM watchdog is POSIX-only")
def test_hang_is_bounded_and_recorded_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    block = threading.Event()
    raw = _SpyRaw(block=block)
    report_log = _FakeReportLogPlugin()
    config = _make_config(raw, report_log)
    # Tiny budget so the watchdog fires quickly. The helper reads its own
    # module global in _plugin_finalize; rebinding the plugin facade's
    # imported copy would leave the real 5s budget in effect.
    monkeypatch.setattr("pkcs11_check._plugin_finalize._TEARDOWN_FINALIZE_TIMEOUT_S", 1)

    try:
        session = _run(config)  # must not hang past the budget, must not raise
    finally:
        block.set()  # safety net: never leave a stuck thread

    records = _teardown_records(report_log)
    assert len(records) == 1
    assert records[0]["outcome"] == "timeout"
    assert raw.finalized is False  # finalize was abandoned, not completed
    assert session.exitstatus == pytest.ExitCode.TESTS_FAILED


# --------------------------------------------------------------------------
# 5. Idempotency: a second sessionfinish is a no-op (no double-finalize).
# --------------------------------------------------------------------------


def test_idempotent_no_double_finalize() -> None:
    raw = _SpyRaw()
    report_log = _FakeReportLogPlugin()
    config = _make_config(raw, report_log)

    _run(config)
    _run(config)

    assert raw.calls == ["C_Finalize"]  # still exactly one
    assert len(_teardown_records(report_log)) == 1


# --------------------------------------------------------------------------
# 6. Meta / no-module run: finalize is never attempted (early return).
# --------------------------------------------------------------------------


def test_meta_run_is_a_noop() -> None:
    report_log = _FakeReportLogPlugin()
    config = _make_config(None, report_log, p11_module=None)

    _run(config)

    assert report_log.records == []  # nothing emitted at all


# --------------------------------------------------------------------------
# 7. No raw stashed (no testcase ran): finalize is skipped, no crash.
# --------------------------------------------------------------------------


def test_no_raw_instance_is_a_noop() -> None:
    report_log = _FakeReportLogPlugin()
    config = _make_config(None, report_log)

    _run(config)  # must not raise

    # Coverage block early-returns when _RAW_INSTANCE is absent; no finalize.
    assert _teardown_records(report_log) == []


@pytest.mark.parametrize("with_session", [False, True])
@pytest.mark.parametrize("owns_module", [False, True])
def test_fixture_finalizes_only_its_own_initialization(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, with_session: bool, owns_module: bool
) -> None:
    raw = _SpyRaw()
    initial = CKR_OK if owns_module else CKR_CRYPTOKI_ALREADY_INITIALIZED
    monkeypatch.setattr(raw, "C_Initialize", lambda _: initial, raising=False)
    monkeypatch.setattr("pkcs11_check.core.loader.RawPKCS11.from_lib", lambda *a, **kw: raw)
    path = tmp_path / "module.so"
    path.touch()
    report_log = _FakeReportLogPlugin()
    config = _make_config(raw if with_session else None, report_log)
    fixtures.p11_module.__wrapped__(
        SimpleNamespace(module=path, interface="2.40"), SimpleNamespace(config=config)
    )
    session = _run(config)
    _run(config)
    assert raw.calls == (["C_Finalize"] if owns_module else [])
    assert len(_teardown_records(report_log)) == int(owns_module)
    assert session.exitstatus == pytest.ExitCode.OK
    assert any(r["$report_type"] == "CoverageReport" for r in report_log.records) is with_session


def test_discovery_only_finalize_failure_is_visible() -> None:
    raw = _SpyRaw(finalize_rv=int(CKR_GENERAL_ERROR))
    report_log = _FakeReportLogPlugin()
    config = _make_config(None, report_log)
    config.stash[plugin_mod._P11_MODULE] = SimpleNamespace(raw=raw, owns_initialization=True)
    session = _run(config)
    assert session.exitstatus == pytest.ExitCode.TESTS_FAILED
    assert _teardown_records(report_log)[0]["rv"] == CKR_GENERAL_ERROR


@pytest.mark.parametrize("runtime", [False, True])
def test_cts_collection_owner_survives_until_teardown(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, runtime: bool
) -> None:
    from pkcs11_check.testcases.acvp.aes import conftest as cts

    collected, executing = _SpyRaw(), _SpyRaw()
    monkeypatch.setattr(collected, "C_Initialize", lambda _: CKR_OK, raising=False)
    monkeypatch.setattr(
        executing, "C_Initialize", lambda _: CKR_CRYPTOKI_ALREADY_INITIALIZED, raising=False
    )
    wrappers = iter([collected, executing])
    monkeypatch.setattr(
        "pkcs11_check.core.loader.RawPKCS11.from_lib", lambda *a, **k: next(wrappers)
    )
    monkeypatch.setattr("pkcs11_check.raw.bootstrap.get_slot_ids", lambda raw: [0])
    monkeypatch.setattr("pkcs11_check.raw.recipes.get_mechanism_list", lambda raw, slot: [])
    path = tmp_path / "module.so"
    path.touch()
    cfg = SimpleNamespace(module=path, interface="2.40", slot=0, pin=None)
    monkeypatch.setattr(fixtures, "resolve_cli_settings", lambda *a: cfg)
    log = _FakeReportLogPlugin()
    config = _make_config(None, log, p11_module=path)
    cts._detect_variant_via_pkcs11(config)
    if runtime:
        module = fixtures.p11_module.__wrapped__(cfg, SimpleNamespace(config=config))
        config.stash[plugin_mod._RAW_INSTANCE] = module.raw
    _run(config)
    assert collected.calls == ([] if runtime else ["C_Finalize"])
    assert executing.calls == (["C_Finalize"] if runtime else [])
    assert len(_teardown_records(log)) == 1
