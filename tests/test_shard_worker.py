"""CI4 core worker REDs: planned shard lifecycle through the real CLI.

Drives `pkcs11-check test --shard-plan ...` in-process (CliRunner) with
the QE3 native fixture as module and a tiny testcases root. Covers:
started-before-preflight receipt, module missing/mismatch terminals,
drift refusal without dispatch, kill-9 started-only + resume, and the
per-child allowlist collection hook.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.core import shard_plan as sp
from pkcs11_check.core.preflight import capability_identity_v1, run_preflight_subprocess
from tests._native_cc import native_compiler

REPO = Path(__file__).resolve().parent.parent
HEX_B = "b" * 64
HEX_C = "c" * 64


@pytest.fixture(scope="module")
def qe3_so(tmp_path_factory: pytest.TempPathFactory) -> Path:
    compiler = native_compiler()
    if compiler is None:
        pytest.skip("no C compiler -- QE3 fixture unavailable")
    out = tmp_path_factory.mktemp("qe3-worker") / "contract_fixture.so"
    result = subprocess.run(
        [
            compiler,
            "-shared",
            # mingw runtime DLLs are not findable from scrubbed child
            # envs on Windows; link the fixture statically there.
            *(["-static-libgcc", "-static-libstdc++"] if sys.platform == "win32" else []),
            "-fPIC",
            "-Wno-cast-function-type",
            f"-I{REPO / 'third_party' / 'pkcs11-headers' / '3.2'}",
            "-o",
            str(out),
            str(REPO / "tests" / "native" / "contract_fixture.c"),
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=120,
    )
    assert result.returncode == 0, result.stderr
    return out


@pytest.fixture(autouse=True)
def _preserve_env():
    saved = dict(os.environ)
    yield
    os.environ.clear()
    os.environ.update(saved)


@pytest.fixture()
def tiny_root(tmp_path: Path) -> Path:
    root = tmp_path / "root"
    root.mkdir()
    (root / "test_one.py").write_text("def test_ok_one():\n    assert True\n", encoding="utf-8")
    (root / "test_two.py").write_text("def test_ok_two():\n    assert True\n", encoding="utf-8")
    return root


def _build_plan(
    tmp_path: Path,
    module: Path,
    root: Path,
    *,
    module_sha: str | None = None,
    nodes: tuple[str, ...] = ("test_one.py::test_ok_one", "test_two.py::test_ok_two"),
    affinity_groups=None,
    isolation: str = "file",
    admitted: tuple[str, ...] | None = None,
    exclusions: dict[str, str] | None = None,
    destructive: bool = False,
):
    manifest_path = tmp_path / "manifest.json"
    manifest = run_preflight_subprocess(
        module, interface="auto", slot=0, timeout=60, output_path=manifest_path
    )
    if manifest.status != "ok":
        # Failure-path diagnostic (Windows census-crash hunt): a raw
        # captured load+init probe pinpoints the crashing stage.
        probe = subprocess.run(
            [
                sys.executable,
                "-c",
                "import ctypes,sys\n"
                "lib=ctypes.CDLL(sys.argv[1]);print('LOADED',flush=True)\n"
                "fl=ctypes.c_void_p()\n"
                "print('GFL',lib.C_GetFunctionList(ctypes.byref(fl)),flush=True)\n"
                "print('INIT',lib.C_Initialize(None),flush=True)\n"
                "n=ctypes.c_ulong(0)\n"
                "print('GSL1',lib.C_GetSlotList(1,None,ctypes.byref(n)),n.value,flush=True)\n"
                "buf=(ctypes.c_ulong*4)()\n"
                "print('GSL2',lib.C_GetSlotList(1,buf,ctypes.byref(n)),flush=True)\n"
                "print('FIN',lib.C_Finalize(None),flush=True)\n",
                str(module),
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=60,
        )
        raise AssertionError(
            f"manifest {manifest.status} error={manifest.error!r} "
            f"probe_rc={probe.returncode} probe_out={probe.stdout!r} "
            f"probe_err={probe.stderr[-2000:]!r}"
        )
    assert manifest.status == "ok", manifest.status
    capability = capability_identity_v1(manifest)
    import hashlib

    real_sha = hashlib.sha256(module.read_bytes()).hexdigest()
    from pkcs11_check.core.collection_identity import (
        collection_identity_v2,
        isolation_policy_sha256,
    )
    from pkcs11_check.provenance import corpus_receipt_v1
    from pkcs11_check.testcases.data import resolve_data_dir

    corpus_dir = tmp_path / "corpus"
    (corpus_dir / "wycheproof").mkdir(parents=True, exist_ok=True)
    (corpus_dir / "wycheproof" / "vectors.json").write_text("{}\n", encoding="utf-8")
    (corpus_dir / "versions.json").write_text(
        json.dumps(
            {
                "wycheproof": {
                    "repo": "example/wycheproof",
                    "commit": "0" * 40,
                    "archive_sha256": "a" * 64,
                    "fetched_at": "2026-01-01T00:00:00Z",
                }
            }
        ),
        encoding="utf-8",
    )
    os.environ["PKCS11_CHECK_DATA_DIR"] = str(corpus_dir)
    corpus = corpus_receipt_v1(resolve_data_dir())
    assert corpus.state == "present" and corpus.sha256
    import pkcs11_check

    product_tree = collection_identity_v2(
        Path(pkcs11_check.__file__).resolve().parent, root.resolve()
    ).payload_sha256()
    selection = sp.SelectionIdentity(
        match=None,
        marker=None,
        category=None,
        skip_slow=False,
        only_slow=False,
        disabled_baseline_sha256=None,
        isolation=isolation,
        isolation_policy_sha256=isolation_policy_sha256(isolation),
        destructive=destructive,
        ckr_strict=False,
    )
    if affinity_groups is None:
        affinity_groups = (
            ("test_one.py", ("test_one.py::test_ok_one",)),
            ("test_two.py", ("test_two.py::test_ok_two",)),
        )
    return sp.build_shard_plan(
        tmp_path / "plan",
        eligible=nodes,
        selected=nodes,
        admitted=nodes if admitted is None else admitted,
        exclusions={} if exclusions is None else exclusions,
        affinity_groups=affinity_groups,
        num_shards=1,
        selection=selection,
        capability_identity=capability,
        corpus_receipt_sha256=corpus.sha256,
        product_tree_sha256=product_tree,
        package_version="0.4.0",
        module_sha256=module_sha or real_sha,
        runtime_equivalence_sha256=HEX_B,
        requested_interface="auto",
        slot_selector_value=0,
        duration_history=sp.DurationHistory(
            status="absent", receipt_sha256=None, ignored_reason=None
        ),
        planner_preflight_raw=manifest_path.read_bytes(),
    )


_LAST_ENV_LEAK: dict[str, tuple[str | None, str | None]] = {}


def _invoke(tmp_path, root, module, *, mode="healthy", extra=(), isolation="file"):
    from pkcs11_check.cli.app import app
    from tests._plain_cli_runner import PlainCliRunner

    result_env = dict(os.environ)
    result_env["PKCS11_CONTRACT_FIXTURE_MODE"] = mode
    attempt_dir = tmp_path / "attempt"
    argv = [
        "test",
        "--module",
        str(module),
        "--shard-plan",
        str(tmp_path / "plan"),
        "--shard-index",
        "0",
        "--shard-attempt-id",
        "att-1",
        "--shard-resource-id",
        "runner-a",
        "--runtime-equivalence-sha256",
        HEX_B,
        "--isolation",
        isolation,
        "--output",
        "json",
        "--output-file",
        str(attempt_dir / "results.json"),
        *extra,
    ]
    import pkcs11_check.cli.test_cmd as tc

    original_root = tc.get_testcases_root
    tc.get_testcases_root = lambda: root  # type: ignore[misc]
    try:
        with _EnvOverride(result_env):
            result = PlainCliRunner().invoke(app, argv)
            # Capture lifecycle env leaks BEFORE this override restores,
            # so the happy test's restoration asserts cannot pass vacuously.
            _LAST_ENV_LEAK.clear()
            for _k in (
                "PKCS11_CHECK_ATTEMPT_ID",
                "PKCS11_CHECK_COUNTERS_DIR",
                "PKCS11_CHECK_RUN_ID",
                "PKCS11_CHECK_PREFLIGHT_EVIDENCE",
                "PKCS11_CHECK_ISOLATION",
                "PYTEST_DISABLE_PLUGIN_AUTOLOAD",
                "P11TEST_PIN",
                "P11TEST_SO_PIN",
            ):
                _LAST_ENV_LEAK[_k] = (result_env.get(_k), os.environ.get(_k))
    finally:
        tc.get_testcases_root = original_root  # type: ignore[misc]
    return result, attempt_dir


class _EnvOverride:
    def __init__(self, env):
        self._env = env

    def __enter__(self):
        self._saved = dict(os.environ)
        os.environ.update(self._env)
        return self

    def __exit__(self, *a):
        os.environ.clear()
        os.environ.update(self._saved)
        return False


def _receipt(attempt_dir: Path):
    from pkcs11_check.core.shard_execution import load_shard_receipt

    return load_shard_receipt(attempt_dir / "shard-receipt.json")


def _receipt_diag(attempt_dir: Path) -> str:
    """One-line receipt + outcomes summary for assertion messages."""
    receipt = _receipt(attempt_dir)
    try:
        outcomes = _outcomes_map(attempt_dir)
    except OSError:
        outcomes = {}
    return (
        f"state={receipt.state} reason={receipt.terminal_reason} "
        f"exit_class={receipt.public_exit_class} worker_rc={receipt.worker_exit_code} "
        f"unaccounted={receipt.unaccounted_nodeids} outcomes={outcomes}"
    )


@pytest.mark.timeout(180)
def test_worker_happy_path_completed(tmp_path, tiny_root, qe3_so, monkeypatch) -> None:
    monkeypatch.setenv("PKCS11_CONTRACT_FIXTURE_MODE", "healthy")
    _build_plan(tmp_path, qe3_so, tiny_root)
    result, attempt_dir = _invoke(tmp_path, tiny_root, qe3_so)
    assert result.exit_code == 0, result.output
    receipt = _receipt(attempt_dir)
    assert receipt.state == "completed"
    assert receipt.outcome_count == 2 and receipt.unaccounted_count == 0
    outcomes = [
        json.loads(line)
        for line in (attempt_dir / "outcomes.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    assert {row["nodeid"] for row in outcomes} == {
        "test_one.py::test_ok_one",
        "test_two.py::test_ok_two",
    }
    assert all(row["outcome"] == "passed" for row in outcomes)
    # Lifecycle env mutations are restored (captured inside _invoke's
    # override context, before the override itself restores).
    for key, (expected, actual) in _LAST_ENV_LEAK.items():
        assert actual == expected, f"env leak on {key}: {expected!r} -> {actual!r}"
    # Counters attribution: isolation recorded, not unknown (tier-2 I3).
    # The counted preflight census (tier-2 R6 I2) appears as exactly one
    # role=preflight process (isolation none, census calls > 0); every
    # dispatch process records the shard isolation.
    results_payload = json.loads((attempt_dir / "results.json").read_text(encoding="utf-8"))
    by_process = results_payload["call_counters"]["by_process"]
    preflight_processes = [p for p in by_process if p.get("role") == "preflight"]
    assert len(preflight_processes) == 1
    assert preflight_processes[0]["isolation"] == "none"
    assert preflight_processes[0]["total_calls"] > 0
    dispatch_processes = [p for p in by_process if p.get("role") != "preflight"]
    assert dispatch_processes and all(p["isolation"] == "file" for p in dispatch_processes)
    # Allowlist scopes were written per unit and cover both nodeids.
    scope_lines = set()
    for scope in (attempt_dir / "shard-allowed").glob("*.txt"):
        scope_lines |= {ln.strip() for ln in scope.read_text(encoding="utf-8").splitlines()}
    assert scope_lines == {"test_one.py::test_ok_one", "test_two.py::test_ok_two"}


@pytest.mark.timeout(180)
def test_worker_segv_close_teardown_not_invalid_evidence(tmp_path, qe3_so, monkeypatch) -> None:
    """Tier-2 R6 C1: SIGSEGV in C_CloseSession after a passing call
    publishes incomplete=False with one count for each test, although
    the records of the test have two outcomes (passed, crashed).
    That shape must terminalize incomplete exit 1 with the
    culprit crashed -- never invalid_evidence exit 2."""
    monkeypatch.setenv("PKCS11_CONTRACT_FIXTURE_MODE", "healthy")
    root = tmp_path / "root"
    root.mkdir()
    (root / "test_sess.py").write_text(
        "def test_sess(p11_raw_session):\n    assert p11_raw_session is not None\n",
        encoding="utf-8",
    )
    (root / "test_ok.py").write_text("def test_ok():\n    assert True\n", encoding="utf-8")
    _build_plan(
        tmp_path,
        qe3_so,
        root,
        nodes=("test_sess.py::test_sess", "test_ok.py::test_ok"),
        affinity_groups=(
            ("test_sess.py", ("test_sess.py::test_sess",)),
            ("test_ok.py", ("test_ok.py::test_ok",)),
        ),
    )
    result, attempt_dir = _invoke(tmp_path, root, qe3_so, mode="segv-close")
    assert result.exit_code == 1, result.output
    receipt = _receipt(attempt_dir)
    assert receipt.state == "incomplete", _receipt_diag(attempt_dir)
    assert receipt.terminal_reason != "invalid_evidence"
    assert _outcomes_map(attempt_dir).get("test_sess.py::test_sess") == "crashed"
    assert _outcomes_map(attempt_dir).get("test_ok.py::test_ok") == "passed"


@pytest.mark.skipif(sys.platform != "win32", reason="caught-SEH shape is Windows-only")
@pytest.mark.timeout(180)
def test_worker_av_close_caught_fault_completed(tmp_path, qe3_so, monkeypatch) -> None:
    """Caught-fault shape: an AV inside C_CloseSession is converted to
    OSError by the ctypes SEH wrapper, so the process survives, the
    teardown phase reports failed, and the worker completes exit 1
    with verified cleanup (never incomplete, never invalid). Ledger
    outcome is "error" (pytest-faithful teardown rule, still
    finding-bearing). OPEN (2026-12-16): the crash classification did
    not visibly attach on this Windows teardown path (a classified
    record would fold "crashed", proven locally) -- verdict-neutral,
    recorded as follow-up, see ws findings note."""
    monkeypatch.setenv("PKCS11_CONTRACT_FIXTURE_MODE", "healthy")
    root = tmp_path / "root"
    root.mkdir()
    (root / "test_sess.py").write_text(
        "def test_sess(p11_raw_session):\n    assert p11_raw_session is not None\n",
        encoding="utf-8",
    )
    (root / "test_ok.py").write_text("def test_ok():\n    assert True\n", encoding="utf-8")
    _build_plan(
        tmp_path,
        qe3_so,
        root,
        nodes=("test_sess.py::test_sess", "test_ok.py::test_ok"),
        affinity_groups=(
            ("test_sess.py", ("test_sess.py::test_sess",)),
            ("test_ok.py", ("test_ok.py::test_ok",)),
        ),
    )
    result, attempt_dir = _invoke(tmp_path, root, qe3_so, mode="av-close")
    assert result.exit_code == 1, result.output
    receipt = _receipt(attempt_dir)
    assert receipt.state == "completed", _receipt_diag(attempt_dir)
    assert receipt.cleanup_evidence == "verified"
    assert _outcomes_map(attempt_dir).get("test_sess.py::test_sess") == "error"
    assert _outcomes_map(attempt_dir).get("test_ok.py::test_ok") == "passed"


@pytest.mark.timeout(180)
def test_worker_segv_close_auto_retry_not_invalid(tmp_path, qe3_so, monkeypatch) -> None:
    """Auto-retry multi-segment shape: two teardown-segv nodes in one
    file. The runner retries with deselection inside the file unit;
    the summary counts per-attempt injections the single-segment
    projection cannot reproduce. That divergence downgrades to
    incomplete (never invalid_evidence, never completed)."""
    monkeypatch.setenv("PKCS11_CONTRACT_FIXTURE_MODE", "healthy")
    root = tmp_path / "root"
    root.mkdir()
    (root / "test_pair.py").write_text(
        "def test_sess_a(p11_raw_session):\n"
        "    assert p11_raw_session is not None\n"
        "\n"
        "def test_sess_b(p11_raw_session):\n"
        "    assert p11_raw_session is not None\n",
        encoding="utf-8",
    )
    _build_plan(
        tmp_path,
        qe3_so,
        root,
        nodes=("test_pair.py::test_sess_a", "test_pair.py::test_sess_b"),
        affinity_groups=(
            ("test_pair.py", ("test_pair.py::test_sess_a", "test_pair.py::test_sess_b")),
        ),
        isolation="auto",
    )
    result, attempt_dir = _invoke(tmp_path, root, qe3_so, mode="segv-close", isolation="auto")
    assert result.exit_code == 1, result.output
    receipt = _receipt(attempt_dir)
    assert receipt.state == "incomplete", _receipt_diag(attempt_dir)
    assert receipt.terminal_reason != "invalid_evidence"
    # Every death-bearing segment attributes its culprit (tier-2
    # R7 C1): segment 1 kills sess_a in teardown, the deselect
    # retry segment kills sess_b in teardown -- both crashed.
    assert _outcomes_map(attempt_dir) == {
        "test_pair.py::test_sess_a": "crashed",
        "test_pair.py::test_sess_b": "crashed",
    }


@pytest.mark.timeout(180)
def test_worker_abrupt_escalation_children_not_invalid(tmp_path, qe3_so, monkeypatch) -> None:
    """Tier-1 delta: setup-segv in both nodes escalates file->per-test
    in AUTO mode (escalated trigger + crashed children in final
    state). Escalated results resolve by returncode (crash rc ->
    crashed, never timeout); grouped projection matches specials
    exactly: incomplete exit 1, never invalid_evidence. Children
    die in setup before any phase record, so both nodes stay
    unaccounted behind unit-death diagnostics (B1 compromise)."""
    monkeypatch.setenv("PKCS11_CONTRACT_FIXTURE_MODE", "healthy")
    root = tmp_path / "root"
    root.mkdir()
    (root / "test_pair.py").write_text(
        "def test_sess_a(p11_raw_session):\n"
        "    assert p11_raw_session is not None\n"
        "\n"
        "def test_sess_b(p11_raw_session):\n"
        "    assert p11_raw_session is not None\n",
        encoding="utf-8",
    )
    _build_plan(
        tmp_path,
        qe3_so,
        root,
        nodes=("test_pair.py::test_sess_a", "test_pair.py::test_sess_b"),
        affinity_groups=(
            ("test_pair.py", ("test_pair.py::test_sess_a", "test_pair.py::test_sess_b")),
        ),
        isolation="auto",
    )
    result, attempt_dir = _invoke(tmp_path, root, qe3_so, mode="abrupt", isolation="auto")
    assert result.exit_code == 1, result.output
    receipt = _receipt(attempt_dir)
    assert receipt.state == "incomplete", _receipt_diag(attempt_dir)
    assert receipt.terminal_reason != "invalid_evidence"
    assert _outcomes_map(attempt_dir) == {}
    assert set(receipt.unaccounted_nodeids) == {
        "test_pair.py::test_sess_a",
        "test_pair.py::test_sess_b",
    }
    diagnostics = [
        json.loads(line)
        for line in (attempt_dir / "diagnostics.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert any(row.get("detail", {}).get("unit_death") for row in diagnostics)


def test_builder_finalize_error_reduction_divergence() -> None:
    """Tier-2 R7 C2 premise pin: the merged detail reducer keeps only
    the strongest TeardownFinalize event (error counts once for two
    failed finalizes), while per-unit details each count their own
    error (sum = 2) -- the summary builder sums per-unit details.
    The worker projection mirrors the per-unit sum for diagnostic
    keys so a two-file C_Finalize failure is not false-invalidated.
    (No QE3 e2e exists: the plugin finalize hook does not fire for
    the tiny-root fixtures, probed raw/managed/module sessions.)"""
    from pkcs11_check.core._report_records import (
        _DIAGNOSTIC_COUNTS,
        _build_detail_from_report_records,
    )

    def _unit_records(nodeid: str) -> list[dict[str, object]]:
        return [
            {"$report_type": "TestReport", "nodeid": nodeid, "when": "call", "outcome": "passed"},
            {
                "$report_type": "TeardownFinalize",
                "outcome": "error",
                "rv": 5,
                "rv_name": "CKR_FUNCTION_FAILED",
                "error": "boom",
            },
        ]

    merged = _build_detail_from_report_records(
        _unit_records("a.py::test_a") + _unit_records("b.py::test_b")
    )
    assert merged is not None
    assert merged["counts"]["error"] == 1
    per_unit_diag_total = 0
    for nodeid in ("a.py::test_a", "b.py::test_b"):
        detail = _build_detail_from_report_records(_unit_records(nodeid))
        assert detail is not None
        per_unit_diag_total += int(detail[_DIAGNOSTIC_COUNTS]["error"])
    assert per_unit_diag_total == 2


@pytest.mark.timeout(180)
def test_worker_preflight_census_counted(tmp_path, tiny_root, qe3_so, monkeypatch) -> None:
    """Tier-2 R6 I2: planned-mode preflight is counter-engaged like
    legacy CLI -- the census calls fold into call_counters under a
    preflight bucket instead of vanishing (p11scope parity, K=1)."""
    monkeypatch.setenv("PKCS11_CONTRACT_FIXTURE_MODE", "healthy")
    _build_plan(tmp_path, qe3_so, tiny_root)
    result, attempt_dir = _invoke(tmp_path, tiny_root, qe3_so)
    assert result.exit_code == 0, result.output
    published = json.loads((attempt_dir / "results.json").read_text(encoding="utf-8"))
    counters = published.get("call_counters") or {}

    def _preflight_calls(node: object) -> int:
        total = 0
        if isinstance(node, dict):
            for key, value in node.items():
                if key == "preflight" and isinstance(value, dict):
                    total += int(value.get("calls") or 0)
                else:
                    total += _preflight_calls(value)
        elif isinstance(node, list):
            for item in node:
                total += _preflight_calls(item)
        return total

    assert _preflight_calls(counters) > 0, counters


@pytest.mark.timeout(180)
def test_worker_preflight_crash_leaves_started_and_terminal(tmp_path, tiny_root, qe3_so) -> None:
    # Plan built healthy; run with abrupt module behavior.
    os.environ["PKCS11_CONTRACT_FIXTURE_MODE"] = "healthy"
    try:
        _build_plan(tmp_path, qe3_so, tiny_root)
    finally:
        os.environ.pop("PKCS11_CONTRACT_FIXTURE_MODE", None)
    result, attempt_dir = _invoke(tmp_path, tiny_root, qe3_so, mode="abrupt-init")
    assert result.exit_code == 2, result.output
    receipt = _receipt(attempt_dir)
    assert receipt.state == "incomplete", _receipt_diag(attempt_dir)
    assert receipt.terminal_reason == "preflight_failed"
    assert receipt.outcome_count == 0 and receipt.unaccounted_count == 2
    said = " ".join(result.output.split())
    assert "the check of the module before the tests failed: preflight crashed (" in said


@pytest.mark.timeout(180)
def test_worker_missing_module_exit3_receipted(tmp_path, tiny_root, qe3_so, monkeypatch) -> None:
    monkeypatch.setenv("PKCS11_CONTRACT_FIXTURE_MODE", "healthy")
    _build_plan(tmp_path, qe3_so, tiny_root)
    result, attempt_dir = _invoke(tmp_path, tiny_root, tmp_path / "missing.so")
    assert result.exit_code == 3, result.output
    assert "there is no such file" in " ".join(result.output.split())
    receipt = _receipt(attempt_dir)
    assert receipt.state == "incomplete", _receipt_diag(attempt_dir)
    assert receipt.public_exit_class == "module_unloadable"


@pytest.mark.timeout(180)
def test_worker_module_mismatch_exit2_receipted(tmp_path, tiny_root, qe3_so, monkeypatch) -> None:
    monkeypatch.setenv("PKCS11_CONTRACT_FIXTURE_MODE", "healthy")
    other = tmp_path / "other.so"
    shutil.copy(qe3_so, other)
    with other.open("ab") as fh:
        fh.write(b"x")
    _build_plan(tmp_path, qe3_so, tiny_root)
    result, attempt_dir = _invoke(tmp_path, tiny_root, other)
    assert result.exit_code == 2, result.output
    receipt = _receipt(attempt_dir)
    assert receipt.state == "incomplete", _receipt_diag(attempt_dir)
    assert receipt.terminal_reason == "module_mismatch"
    assert "not the one that the plan was made with" in " ".join(result.output.split())


@pytest.mark.timeout(180)
def test_worker_drift_refused_without_dispatch(tmp_path, tiny_root, qe3_so, monkeypatch) -> None:
    monkeypatch.setenv("PKCS11_CONTRACT_FIXTURE_MODE", "healthy")
    _build_plan(tmp_path, qe3_so, tiny_root)
    (tiny_root / "test_two.py").write_text(
        "def test_ok_two():\n    assert False\n", encoding="utf-8"
    )
    (tiny_root / "test_extra.py").write_text(
        "def test_extra():\n    assert True\n", encoding="utf-8"
    )
    result, attempt_dir = _invoke(tmp_path, tiny_root, qe3_so)
    assert result.exit_code == 2, result.output
    receipt = _receipt(attempt_dir)
    assert receipt.state == "incomplete", _receipt_diag(attempt_dir)
    assert receipt.terminal_reason == "drift"
    assert "not those of the plan" in " ".join(result.output.split())
    assert not (attempt_dir / "results.json").exists()


@pytest.mark.timeout(240)
def test_worker_kill9_started_only_then_resume(tmp_path, qe3_so, monkeypatch) -> None:
    # Healthy mode in BOTH rounds (a fixture-mode flip would change the
    # resume fingerprint by design). Unit 1 finishes and saves state;
    # unit 2 sleeps so the kill lands mid-dispatch with saved evidence.
    monkeypatch.setenv("PKCS11_CONTRACT_FIXTURE_MODE", "healthy")
    root = tmp_path / "root"
    root.mkdir()
    (root / "test_one.py").write_text("def test_ok_one():\n    assert True\n", encoding="utf-8")
    (root / "test_two.py").write_text(
        "import os, time\nfrom pathlib import Path\n\n"
        "def test_ok_two():\n"
        "    Path(os.environ['SHARD_TEST_MARKER']).write_text('launched', encoding='utf-8')\n"
        "    time.sleep(20)\n"
        "    assert True\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("SHARD_TEST_MARKER", str(tmp_path / "unit2-launched.marker"))
    _build_plan(tmp_path, qe3_so, root)
    attempt_dir = tmp_path / "attempt"
    driver = tmp_path / "driver.py"
    driver.write_text(
        "import os, sys\n"
        "sys.argv = ['pkcs11-check', 'test', '--module', sys.argv[1],"
        " '--shard-plan', sys.argv[2], '--shard-index', '0',"
        " '--shard-attempt-id', 'att-1', '--shard-resource-id', 'runner-a',"
        " '--runtime-equivalence-sha256', '" + HEX_B + "',"
        " '--isolation', 'file', '--output', 'json',"
        " '--output-file', sys.argv[3]]\n"
        "import pkcs11_check.cli.test_cmd as tc\n"
        f"tc.get_testcases_root = lambda: __import__('pathlib').Path({str(root)!r})\n"
        "from pkcs11_check.cli.app import app\n"
        "from typer.testing import CliRunner\n"
        "result = CliRunner().invoke(app, sys.argv[1:])\n"
        "print(result.output, repr(result.exception))\n",
        encoding="utf-8",
    )
    output = tmp_path / "driver.out"
    with output.open("wb") as sink:
        proc = subprocess.Popen(
            [
                sys.executable,
                str(driver),
                str(qe3_so),
                str(tmp_path / "plan"),
                str(attempt_dir / "results.json"),
            ],
            env={**os.environ, "PYTHONPATH": str(REPO / "src")},
            stdout=sink,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
    receipt_path = attempt_dir / "shard-receipt.json"
    # Wait until unit 1's result is saved in runner state (dispatch is
    # mid-flight on unit 2), not merely the started receipt.
    state_path = attempt_dir / ".pkcs11-check-isolation-state.json"

    def _saved_results() -> int:
        try:
            payload = json.loads(state_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return 0
        return len(payload.get("results") or [])

    marker = tmp_path / "unit2-launched.marker"
    deadline = time.time() + 150
    while time.time() < deadline and proc.poll() is None:
        # The marker first: on Windows an open state file delays the run that writes it.
        if marker.exists() and _saved_results() >= 1:
            break
        time.sleep(0.2)
    seen = f"run ended: {proc.poll()}\n{output.read_text(encoding='utf-8', errors='replace')}"
    assert receipt_path.exists(), f"started receipt never appeared; {seen}"
    assert marker.exists(), f"second unit child never launched; {seen}"
    assert _saved_results() >= 1, f"no unit result was saved before kill; {seen}"
    from pkcs11_check.core.shard_execution import load_shard_receipt

    assert load_shard_receipt(receipt_path).state == "started"
    # Portable group kill: POSIX children run in their own session
    # (killpg), Windows has no process groups (taskkill /T) -- same
    # rule as file_runner._kill_process_tree.
    if sys.platform == "win32":
        subprocess.run(
            ["taskkill", "/PID", str(proc.pid), "/T", "/F"],
            capture_output=True,
            timeout=30,
            check=False,
        )
    else:
        os.killpg(proc.pid, signal.SIGKILL)
    proc.wait(timeout=30)
    assert load_shard_receipt(receipt_path).state == "started"
    # Resume completes the same attempt (unit 2 reruns its sleep).
    result, _ = _invoke(tmp_path, root, qe3_so, extra=("--resume",))
    assert result.exit_code == 0, result.output
    assert _receipt(attempt_dir).state == "completed"


def test_allowlist_hook_refuses_unexpected_item(tmp_path, monkeypatch) -> None:
    pytest.importorskip("pytest")
    from pkcs11_check import plugin

    allowed = tmp_path / "allowed.txt"
    allowed.write_text("test_one.py::test_ok_one\n", encoding="utf-8")
    monkeypatch.setenv("PKCS11_CHECK_SHARD_ALLOWED_NODEIDS", str(allowed))

    class _Item:
        def __init__(self, nodeid):
            self.nodeid = nodeid

    class _Session:
        items = [_Item("test_one.py::test_ok_one"), _Item("test_evil.py::test_x")]
        config = None

    with pytest.raises(Exception) as excinfo:
        plugin.pytest_collection_finish(_Session())  # type: ignore[arg-type]
    assert "test_evil" in str(excinfo.value)


def _hook_session(nodeids):
    class _Item:
        def __init__(self, nodeid):
            self.nodeid = nodeid

    class _Session:
        items = [_Item(n) for n in nodeids]
        config = None

    return _Session()


def test_planned_child_rejects_duplicate_collected_nodes(tmp_path, monkeypatch) -> None:
    from pkcs11_check.plugin import _enforce_shard_allowlist

    first = "test_one.py::test_pair[left]"
    second = "test_one.py::test_pair[right]"
    allowed = tmp_path / "allowed.txt"
    allowed.write_text(f"{first}\n{second}\n", encoding="utf-8")
    monkeypatch.setenv("PKCS11_CHECK_SHARD_ALLOWED_NODEIDS", str(allowed))
    with pytest.raises(pytest.UsageError, match="duplicate.*test_pair"):
        _enforce_shard_allowlist(_hook_session([first, second, second]).items)


def test_planned_child_can_retry_a_subset_in_a_new_collection(tmp_path, monkeypatch) -> None:
    from pkcs11_check.plugin import _enforce_shard_allowlist

    first = "test_one.py::test_pair[left]"
    second = "test_one.py::test_pair[right]"
    allowed = tmp_path / "allowed.txt"
    allowed.write_text(f"{first}\n{second}\n", encoding="utf-8")
    monkeypatch.setenv("PKCS11_CHECK_SHARD_ALLOWED_NODEIDS", str(allowed))
    _enforce_shard_allowlist(_hook_session([first, second]).items)
    _enforce_shard_allowlist(_hook_session([second]).items)


def test_unplanned_collection_leaves_duplicates_to_pytest(monkeypatch) -> None:
    from pkcs11_check.plugin import _enforce_shard_allowlist

    monkeypatch.delenv("PKCS11_CHECK_SHARD_ALLOWED_NODEIDS", raising=False)
    first = "test_one.py::test_pair[left]"
    _enforce_shard_allowlist(_hook_session([first, first]).items)


def test_allowlist_hook_accepts_exact_scope(tmp_path, monkeypatch) -> None:
    pytest.importorskip("pytest")
    from pkcs11_check import plugin

    allowed = tmp_path / "allowed.txt"
    allowed.write_text("test_one.py::test_ok_one\n", encoding="utf-8")
    monkeypatch.setenv("PKCS11_CHECK_SHARD_ALLOWED_NODEIDS", str(allowed))

    # Exact scope: no raise (config=None would fail later hooks if the
    # allowlist did not short-circuit only on violation... it proceeds
    # to config access, so give a minimal config double).
    class _Config:
        def getoption(self, name, default=False):
            return True  # collectonly short-circuits the manifest path

    session = _hook_session(["test_one.py::test_ok_one"])
    session.config = _Config()
    plugin.pytest_collection_finish(session)  # type: ignore[arg-type]


def test_allowlist_hook_empty_scope_refuses_all(tmp_path, monkeypatch) -> None:
    pytest.importorskip("pytest")
    from pkcs11_check import plugin

    allowed = tmp_path / "allowed.txt"
    allowed.write_text("", encoding="utf-8")
    monkeypatch.setenv("PKCS11_CHECK_SHARD_ALLOWED_NODEIDS", str(allowed))
    with pytest.raises(Exception, match="allowlist violated"):
        plugin.pytest_collection_finish(_hook_session(["test_one.py::test_ok_one"]))  # type: ignore[arg-type]


def test_allowlist_hook_unreadable_scope_refuses(tmp_path, monkeypatch) -> None:
    pytest.importorskip("pytest")
    from pkcs11_check import plugin

    monkeypatch.setenv("PKCS11_CHECK_SHARD_ALLOWED_NODEIDS", str(tmp_path / "missing.txt"))
    with pytest.raises(Exception, match="allowlist unreadable"):
        plugin.pytest_collection_finish(_hook_session(["test_one.py::test_ok_one"]))  # type: ignore[arg-type]


@pytest.mark.timeout(180)
def test_worker_failing_test_with_teardown_error_completed_code1(
    tmp_path, qe3_so, monkeypatch
) -> None:
    """Phase-loser entries (call fail + teardown error) must not be
    charged against diagnostic_counts: all accounted -> completed
    code 1 (tier-1 finding 1)."""
    monkeypatch.setenv("PKCS11_CONTRACT_FIXTURE_MODE", "healthy")
    root = tmp_path / "root"
    root.mkdir()
    (root / "test_bad.py").write_text(
        "import pytest\n"
        "\n"
        "@pytest.fixture()\n"
        "def boom():\n"
        "    yield\n"
        "    raise RuntimeError('teardown boom')\n"
        "\n"
        "def test_fails(boom):\n"
        "    assert False\n",
        encoding="utf-8",
    )
    (root / "test_good.py").write_text("def test_ok():\n    assert True\n", encoding="utf-8")
    _build_plan(
        tmp_path,
        qe3_so,
        root,
        nodes=("test_bad.py::test_fails", "test_good.py::test_ok"),
        affinity_groups=(
            ("test_bad.py", ("test_bad.py::test_fails",)),
            ("test_good.py", ("test_good.py::test_ok",)),
        ),
    )
    result, attempt_dir = _invoke(tmp_path, root, qe3_so)
    assert result.exit_code == 1, result.output
    receipt = _receipt(attempt_dir)
    assert receipt.state == "completed"
    assert receipt.worker_exit_code == 1
    assert receipt.public_exit_class == "finding_or_incomplete"
    assert receipt.outcome_count == 2 and receipt.unaccounted_count == 0
    outcomes = {
        row["nodeid"]: row["outcome"]
        for row in (
            json.loads(line)
            for line in (attempt_dir / "outcomes.jsonl").read_text(encoding="utf-8").splitlines()
        )
    }
    assert outcomes["test_good.py::test_ok"] == "passed"
    assert outcomes["test_bad.py::test_fails"] in {"failed", "error"}


@pytest.mark.timeout(180)
def test_worker_corpus_drift_refused_without_dispatch(
    tmp_path, tiny_root, qe3_so, monkeypatch
) -> None:
    monkeypatch.setenv("PKCS11_CONTRACT_FIXTURE_MODE", "healthy")
    _build_plan(tmp_path, qe3_so, tiny_root)
    corpus_file = tmp_path / "corpus" / "wycheproof" / "vectors.json"
    corpus_file.write_text('{"drift": true}\n', encoding="utf-8")
    result, attempt_dir = _invoke(tmp_path, tiny_root, qe3_so)
    assert result.exit_code == 2, result.output
    receipt = _receipt(attempt_dir)
    assert receipt.state == "incomplete", _receipt_diag(attempt_dir)
    assert receipt.terminal_reason == "drift"
    assert "not those of the plan" in " ".join(result.output.split())
    assert not (attempt_dir / "results.json").exists()


@pytest.mark.timeout(180)
def test_worker_nondefault_state_file_refused_statically(
    tmp_path, tiny_root, qe3_so, monkeypatch
) -> None:
    monkeypatch.setenv("PKCS11_CONTRACT_FIXTURE_MODE", "healthy")
    _build_plan(tmp_path, qe3_so, tiny_root)
    result, attempt_dir = _invoke(
        tmp_path, tiny_root, qe3_so, extra=("--state-file", str(tmp_path / "elsewhere.json"))
    )
    assert result.exit_code == 2, result.output
    assert not (attempt_dir / "shard-receipt.json").exists()


@pytest.mark.timeout(180)
@pytest.mark.parametrize(
    "alias",
    (
        "outcomes.jsonl",
        "shard-receipt.json",
        ".pkcs11-check-isolation-state.json",
        "shard-allowed",
        "..pkcs11-check-isolation-state.json.report-records",
        "report.jsonl.lock",
        "results.json.lock",
    ),
)
def test_worker_output_file_alias_refused_statically(
    tmp_path, tiny_root, qe3_so, monkeypatch, alias
) -> None:
    """Tier-2 B5 (extended tier-1): --output-file naming any worker-owned
    attempt artifact refuses statically with no receipt."""
    monkeypatch.setenv("PKCS11_CONTRACT_FIXTURE_MODE", "healthy")
    _build_plan(tmp_path, qe3_so, tiny_root)
    attempt_dir = tmp_path / "attempt"
    from pkcs11_check.cli import test_cmd as tc
    from pkcs11_check.cli.app import app
    from tests._plain_cli_runner import PlainCliRunner

    original_root = tc.get_testcases_root
    tc.get_testcases_root = lambda: tiny_root  # type: ignore[misc]
    try:
        result = PlainCliRunner().invoke(
            app,
            [
                "test",
                "--module",
                str(qe3_so),
                "--shard-plan",
                str(tmp_path / "plan"),
                "--shard-index",
                "0",
                "--shard-attempt-id",
                "att-1",
                "--shard-resource-id",
                "runner-a",
                "--runtime-equivalence-sha256",
                HEX_B,
                "--isolation",
                "file",
                "--output",
                "json",
                "--output-file",
                str(attempt_dir / alias),
            ],
        )
    finally:
        tc.get_testcases_root = original_root  # type: ignore[misc]
    assert result.exit_code == 2, result.output
    assert not (attempt_dir / "shard-receipt.json").exists()


def _outcomes_map(attempt_dir: Path) -> dict[str, str]:
    return {
        row["nodeid"]: row["outcome"]
        for row in (
            json.loads(line)
            for line in (attempt_dir / "outcomes.jsonl").read_text(encoding="utf-8").splitlines()
        )
    }


@pytest.mark.timeout(180)
def test_worker_static_mechanism_skip_completed(tmp_path, qe3_so, monkeypatch) -> None:
    """Tier-2 B4: a statically skipped file expands to skipped outcomes
    and the shard completes (results summary total proves the count)."""
    monkeypatch.setenv("PKCS11_CONTRACT_FIXTURE_MODE", "healthy")
    root = tmp_path / "root"
    root.mkdir()
    (root / "test_skip.py").write_text(
        'REQUIRED_MECHANISMS = ["ECDSA"]\n\ndef test_needs_ec():\n    assert True\n',
        encoding="utf-8",
    )
    (root / "test_ok.py").write_text("def test_ok():\n    assert True\n", encoding="utf-8")
    _build_plan(
        tmp_path,
        qe3_so,
        root,
        nodes=("test_skip.py::test_needs_ec", "test_ok.py::test_ok"),
        affinity_groups=(
            ("test_skip.py", ("test_skip.py::test_needs_ec",)),
            ("test_ok.py", ("test_ok.py::test_ok",)),
        ),
    )
    result, attempt_dir = _invoke(tmp_path, root, qe3_so)
    assert result.exit_code == 0, result.output
    receipt = _receipt(attempt_dir)
    assert receipt.state == "completed"
    assert _outcomes_map(attempt_dir) == {
        "test_skip.py::test_needs_ec": "skipped",
        "test_ok.py::test_ok": "passed",
    }


@pytest.mark.timeout(180)
def test_worker_abrupt_session_crashed_outcome(tmp_path, qe3_so, monkeypatch) -> None:
    """Tier-2 B5/I1: a segfaulting session setup is a crashed finding
    for that node (incomplete receipt), never invalid_evidence."""
    monkeypatch.setenv("PKCS11_CONTRACT_FIXTURE_MODE", "healthy")
    root = tmp_path / "root"
    root.mkdir()
    (root / "test_sess.py").write_text(
        "def test_sess(p11_raw_session):\n    assert p11_raw_session is not None\n",
        encoding="utf-8",
    )
    (root / "test_ok.py").write_text("def test_ok():\n    assert True\n", encoding="utf-8")
    _build_plan(
        tmp_path,
        qe3_so,
        root,
        nodes=("test_sess.py::test_sess", "test_ok.py::test_ok"),
        affinity_groups=(
            ("test_sess.py", ("test_sess.py::test_sess",)),
            ("test_ok.py", ("test_ok.py::test_ok",)),
        ),
    )
    result, attempt_dir = _invoke(tmp_path, root, qe3_so, mode="abrupt")
    assert result.exit_code == 1, result.output
    receipt = _receipt(attempt_dir)
    assert receipt.state == "incomplete", _receipt_diag(attempt_dir)
    assert receipt.terminal_reason != "invalid_evidence"
    # Tier-2 R3 B1 compromise: the segfault hit during setup before any
    # phase record, so the node is unstarted -> unaccounted behind one
    # unit-death diagnostic (never a fabricated per-node crash).
    assert "test_sess.py::test_sess" in receipt.unaccounted_nodeids
    assert _outcomes_map(attempt_dir) == {"test_ok.py::test_ok": "passed"}
    diagnostics = [
        json.loads(line)
        for line in (attempt_dir / "diagnostics.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert any(row.get("detail", {}).get("unit_death") for row in diagnostics)


@pytest.mark.timeout(180)
@pytest.mark.parametrize("name", ["test_a_crash", "test_z_crash"])
def test_a_shard_with_a_crash_has_all_results(tmp_path, qe3_so, monkeypatch, name) -> None:
    """Also if the crash was in the last process of the file, so that nobody saw its cleanup."""
    monkeypatch.setenv("PKCS11_CONTRACT_FIXTURE_MODE", "healthy")
    root = tmp_path / "root"
    root.mkdir()
    crash = f"def {name}(p11_raw_session):\n    import os\n    os.abort()\n"
    good = "def test_ok(p11_raw_session):\n    pass\n"
    parts = [crash, good] if name == "test_a_crash" else [good, crash]
    (root / "test_it.py").write_text("\n\n".join(parts), encoding="utf-8")
    nodes = tuple(sorted((f"test_it.py::{name}", "test_it.py::test_ok")))
    _build_plan(
        tmp_path,
        qe3_so,
        root,
        nodes=nodes,
        affinity_groups=(("test_it.py", nodes),),
        isolation="test",
    )
    result, attempt_dir = _invoke(tmp_path, root, qe3_so, isolation="test")
    assert result.exit_code == 1, result.output
    receipt = _receipt(attempt_dir)
    assert _outcomes_map(attempt_dir) == {
        f"test_it.py::{name}": "crashed",
        "test_it.py::test_ok": "passed",
    }
    assert (receipt.state, receipt.terminal_reason) == ("incomplete", "cleanup_unknown")
    assert receipt.every_test_has_a_result


@pytest.mark.timeout(180)
def test_a_shard_with_two_crashes_in_a_file_is_completed(
    tmp_path, qe3_so, monkeypatch, recwarn
) -> None:
    monkeypatch.setenv("PKCS11_CONTRACT_FIXTURE_MODE", "healthy")
    root = tmp_path / "root"
    root.mkdir()
    (root / "test_it.py").write_text(
        "import os\nimport pytest\n\n"
        "@pytest.mark.parametrize('n', range(4))\n"
        "def test_it(p11_raw_session, n):\n    if n in (0, 2): os.abort()\n",
        encoding="utf-8",
    )
    nodes = tuple(f"test_it.py::test_it[{n}]" for n in range(4))
    groups = (("test_it.py", nodes),)
    _build_plan(tmp_path, qe3_so, root, nodes=nodes, affinity_groups=groups, isolation="auto")
    result, attempt_dir = _invoke(tmp_path, root, qe3_so, isolation="auto")
    assert result.exit_code == 1, result.output
    assert list(_outcomes_map(attempt_dir).values()).count("crashed") == 2
    receipt = _receipt(attempt_dir)
    assert (receipt.state, receipt.terminal_reason) == ("completed", None)
    # The second retry collects its call counters under its own number.
    assert [str(each.message) for each in recwarn if "session scope" in str(each.message)] == []


@pytest.mark.timeout(180)
def test_worker_session_healthy_completed_cleanup_verified(tmp_path, qe3_so, monkeypatch) -> None:
    """A module-loading test earns the FW2 complete cleanup label."""
    monkeypatch.setenv("PKCS11_CONTRACT_FIXTURE_MODE", "healthy")
    root = tmp_path / "root"
    root.mkdir()
    (root / "test_sess.py").write_text(
        "def test_sess(p11_raw_session):\n    assert p11_raw_session is not None\n",
        encoding="utf-8",
    )
    _build_plan(
        tmp_path,
        qe3_so,
        root,
        nodes=("test_sess.py::test_sess",),
        affinity_groups=(("test_sess.py", ("test_sess.py::test_sess",)),),
    )
    result, attempt_dir = _invoke(tmp_path, root, qe3_so)
    assert result.exit_code == 0, result.output
    receipt = _receipt(attempt_dir)
    assert receipt.state == "completed"
    assert receipt.cleanup_evidence == "verified"


@pytest.mark.timeout(180)
def test_worker_segv_at_exit_not_completed_clean(tmp_path, qe3_so, monkeypatch) -> None:
    """Tier-2 B1: destructor SIGSEGV after C_Finalize returned OK must
    not receipt completed/0/clean."""
    monkeypatch.setenv("PKCS11_CONTRACT_FIXTURE_MODE", "healthy")
    root = tmp_path / "root"
    root.mkdir()
    (root / "test_sess.py").write_text(
        "import os\n"
        "\n"
        "def test_sess(p11_raw_session):\n"
        "    os.environ['PKCS11_CONTRACT_FIXTURE_MODE'] = 'segv-exit'\n"
        "    assert p11_raw_session is not None\n",
        encoding="utf-8",
    )
    _build_plan(
        tmp_path,
        qe3_so,
        root,
        nodes=("test_sess.py::test_sess",),
        affinity_groups=(("test_sess.py", ("test_sess.py::test_sess",)),),
    )
    result, attempt_dir = _invoke(tmp_path, root, qe3_so)
    assert result.exit_code == 1, result.output
    receipt = _receipt(attempt_dir)
    assert receipt.state == "incomplete", _receipt_diag(attempt_dir)
    assert receipt.public_exit_class == "finding_or_incomplete"
    assert receipt.worker_exit_code == 1


@pytest.mark.timeout(180)
def test_worker_resume_on_fresh_dir_completes(tmp_path, tiny_root, qe3_so, monkeypatch) -> None:
    """Tier-2 B3: --resume against a new attempt dir still publishes
    started + terminal receipts."""
    monkeypatch.setenv("PKCS11_CONTRACT_FIXTURE_MODE", "healthy")
    _build_plan(tmp_path, qe3_so, tiny_root)
    result, attempt_dir = _invoke(tmp_path, tiny_root, qe3_so, extra=("--resume",))
    assert result.exit_code == 0, result.output
    assert _receipt(attempt_dir).state == "completed"


@pytest.mark.timeout(180)
def test_worker_pin_exported_to_children(tmp_path, qe3_so, monkeypatch) -> None:
    """Tier-2 B2: --pin reaches children via P11TEST_PIN env."""
    monkeypatch.setenv("PKCS11_CONTRACT_FIXTURE_MODE", "healthy")
    root = tmp_path / "root"
    root.mkdir()
    (root / "test_pin.py").write_text(
        "import os\n\ndef test_pin_env():\n    assert os.environ.get('P11TEST_PIN') == '1234'\n",
        encoding="utf-8",
    )
    _build_plan(
        tmp_path,
        qe3_so,
        root,
        nodes=("test_pin.py::test_pin_env",),
        affinity_groups=(("test_pin.py", ("test_pin.py::test_pin_env",)),),
    )
    result, attempt_dir = _invoke(tmp_path, root, qe3_so, extra=("--pin", "1234"))
    assert result.exit_code == 0, result.output
    assert _receipt(attempt_dir).state == "completed"


@pytest.mark.timeout(180)
def test_worker_auto_narrowing_deselects_thread_safe(tmp_path, qe3_so, monkeypatch) -> None:
    """Tier-2 I2 (recorded narrowing): planner safety-excludes
    thread_safe nodes; auto dispatches whole files for the admitted
    roster with the excluded node deselected."""
    monkeypatch.setenv("PKCS11_CONTRACT_FIXTURE_MODE", "healthy")
    root = tmp_path / "root"
    root.mkdir()
    (root / "test_mixed.py").write_text(
        "import pytest\n"
        "\n"
        "@pytest.mark.thread_safe\n"
        "def test_ts():\n"
        "    assert True\n"
        "\n"
        "def test_plain():\n"
        "    assert True\n",
        encoding="utf-8",
    )
    (root / "test_ok.py").write_text("def test_ok():\n    assert True\n", encoding="utf-8")
    # Planner semantics (recorded narrowing): thread_safe nodes are
    # safety-excluded at admission, so the plan admits only plain+ok;
    # auto dispatch runs whole files with the excluded node deselected.
    _build_plan(
        tmp_path,
        qe3_so,
        root,
        nodes=(
            "test_mixed.py::test_ts",
            "test_mixed.py::test_plain",
            "test_ok.py::test_ok",
        ),
        admitted=("test_mixed.py::test_plain", "test_ok.py::test_ok"),
        exclusions={
            "test_mixed.py::test_ts": "safety skip: thread_safe not enabled in planned mode"
        },
        affinity_groups=(
            ("test_mixed.py", ("test_mixed.py::test_plain",)),
            ("test_ok.py", ("test_ok.py::test_ok",)),
        ),
        isolation="auto",
    )
    result, attempt_dir = _invoke(tmp_path, root, qe3_so, isolation="auto")
    assert result.exit_code == 0, result.output
    assert _receipt(attempt_dir).state == "completed"
    assert _outcomes_map(attempt_dir) == {
        "test_mixed.py::test_plain": "passed",
        "test_ok.py::test_ok": "passed",
    }
    # The mixed file's scope excludes the safety-skipped node.
    scope_files = sorted((attempt_dir / "shard-allowed").glob("*.txt"))
    contents = [
        {ln.strip() for ln in s.read_text(encoding="utf-8").splitlines() if ln.strip()}
        for s in scope_files
    ]
    assert {"test_mixed.py::test_plain"} in contents
    assert all("test_mixed.py::test_ts" not in c for c in contents)


@pytest.mark.timeout(180)
def test_worker_all_static_skip_completed(tmp_path, qe3_so, monkeypatch) -> None:
    """Tier-1 Important: an all-static-skip shard reconciles builder
    counts (no double count) and completes vacuously verified."""
    monkeypatch.setenv("PKCS11_CONTRACT_FIXTURE_MODE", "healthy")
    root = tmp_path / "root"
    root.mkdir()
    (root / "test_skip.py").write_text(
        'REQUIRED_MECHANISMS = ["ECDSA"]\n\ndef test_needs_ec():\n    assert True\n',
        encoding="utf-8",
    )
    _build_plan(
        tmp_path,
        qe3_so,
        root,
        nodes=("test_skip.py::test_needs_ec",),
        affinity_groups=(("test_skip.py", ("test_skip.py::test_needs_ec",)),),
    )
    result, attempt_dir = _invoke(tmp_path, root, qe3_so)
    assert result.exit_code == 0, result.output
    receipt = _receipt(attempt_dir)
    assert receipt.state == "completed"
    assert receipt.cleanup_evidence == "verified"
    assert _outcomes_map(attempt_dir) == {"test_skip.py::test_needs_ec": "skipped"}


@pytest.mark.timeout(180)
def test_worker_multi_file_all_static_skip_completed(tmp_path, qe3_so, monkeypatch) -> None:
    """Multi-unit all-skip: builder counts only the last marker, so the
    overlay remainder must reconcile the total (tier-1 Important)."""
    monkeypatch.setenv("PKCS11_CONTRACT_FIXTURE_MODE", "healthy")
    root = tmp_path / "root"
    root.mkdir()
    for name in ("test_skip_a.py", "test_skip_b.py"):
        (root / name).write_text(
            'REQUIRED_MECHANISMS = ["ECDSA"]\n\ndef test_needs_ec():\n    assert True\n',
            encoding="utf-8",
        )
    _build_plan(
        tmp_path,
        qe3_so,
        root,
        nodes=(
            "test_skip_a.py::test_needs_ec",
            "test_skip_b.py::test_needs_ec",
        ),
        affinity_groups=(
            ("test_skip_a.py", ("test_skip_a.py::test_needs_ec",)),
            ("test_skip_b.py", ("test_skip_b.py::test_needs_ec",)),
        ),
    )
    result, attempt_dir = _invoke(tmp_path, root, qe3_so)
    assert result.exit_code == 0, result.output
    receipt = _receipt(attempt_dir)
    assert receipt.state == "completed"
    assert _outcomes_map(attempt_dir) == {
        "test_skip_a.py::test_needs_ec": "skipped",
        "test_skip_b.py::test_needs_ec": "skipped",
    }


@pytest.mark.timeout(180)
def test_worker_exit0_close_file_terminalizes(tmp_path, qe3_so, monkeypatch) -> None:
    """Tier-2 B3: exit(0) in C_CloseSession after a passing call must
    terminalize (never started-only) as incomplete exit 1."""
    monkeypatch.setenv("PKCS11_CONTRACT_FIXTURE_MODE", "healthy")
    root = tmp_path / "root"
    root.mkdir()
    (root / "test_sess.py").write_text(
        "def test_sess(p11_raw_session):\n    assert p11_raw_session is not None\n",
        encoding="utf-8",
    )
    (root / "test_ok.py").write_text("def test_ok():\n    assert True\n", encoding="utf-8")
    _build_plan(
        tmp_path,
        qe3_so,
        root,
        nodes=("test_sess.py::test_sess", "test_ok.py::test_ok"),
        affinity_groups=(
            ("test_sess.py", ("test_sess.py::test_sess",)),
            ("test_ok.py", ("test_ok.py::test_ok",)),
        ),
    )
    result, attempt_dir = _invoke(tmp_path, root, qe3_so, mode="exit0-close")
    assert result.exit_code == 1, result.output
    receipt = _receipt(attempt_dir)
    assert receipt.state == "incomplete", _receipt_diag(attempt_dir)
    assert receipt.terminal_reason != "invalid_evidence"
    # Teardown death supersedes the passing call verdict for the culprit.
    assert _outcomes_map(attempt_dir).get("test_sess.py::test_sess") == "crashed"


@pytest.mark.timeout(180)
def test_worker_exit0_close_test_granularity_crashed(tmp_path, qe3_so, monkeypatch) -> None:
    """Tier-2 B2: canonical synthetic abrupt-exit records account as
    crashed for their node (never invalid_evidence)."""
    monkeypatch.setenv("PKCS11_CONTRACT_FIXTURE_MODE", "healthy")
    root = tmp_path / "root"
    root.mkdir()
    (root / "test_sess.py").write_text(
        "def test_sess(p11_raw_session):\n    assert p11_raw_session is not None\n",
        encoding="utf-8",
    )
    _build_plan(
        tmp_path,
        qe3_so,
        root,
        nodes=("test_sess.py::test_sess",),
        affinity_groups=(("test_sess.py", ("test_sess.py::test_sess",)),),
        isolation="test",
    )
    result, attempt_dir = _invoke(tmp_path, root, qe3_so, mode="exit0-close", isolation="test")
    assert result.exit_code == 1, result.output
    receipt = _receipt(attempt_dir)
    assert receipt.terminal_reason != "invalid_evidence"
    assert _outcomes_map(attempt_dir) == {"test_sess.py::test_sess": "crashed"}
    # Attributed death: no spurious unit_death diagnostic (tier-1 delta).
    _diag_rows = [
        json.loads(line)
        for line in (attempt_dir / "diagnostics.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert not any(row.get("detail", {}).get("unit_death") for row in _diag_rows)


def _plan_a_session_and_a_failure(tmp_path: Path, module: Any) -> Path:
    root = tmp_path / "root"
    root.mkdir()
    (root / "test_sess.py").write_text(
        "def test_sess(p11_raw_session):\n    assert p11_raw_session is not None\n",
        encoding="utf-8",
    )
    (root / "test_fail.py").write_text("def test_fails():\n    assert False\n", encoding="utf-8")
    nodes = ("test_sess.py::test_sess", "test_fail.py::test_fails")
    groups = tuple((node.partition("::")[0], (node,)) for node in nodes)
    _build_plan(tmp_path, module, root, nodes=nodes, affinity_groups=groups)
    return root


@pytest.mark.timeout(180)
@pytest.mark.parametrize("mode", ["exit0-close", "segv-close"])
def test_an_exit_in_a_call_reads_like_a_crash_in_it(tmp_path, qe3_so, monkeypatch, mode) -> None:
    """Every test has a result, and nothing says whether the module cleaned up."""
    monkeypatch.setenv("PKCS11_CONTRACT_FIXTURE_MODE", "healthy")
    root = _plan_a_session_and_a_failure(tmp_path, qe3_so)
    result, attempt_dir = _invoke(tmp_path, root, qe3_so, mode=mode)
    assert result.exit_code == 1, result.output
    summary = json.loads((attempt_dir / "results.json").read_text(encoding="utf-8"))["summary"]
    assert (summary["crashed"], summary["failed"], summary["incomplete"]) == (1, 1, False)
    receipt = _receipt(attempt_dir)
    assert (receipt.state, receipt.terminal_reason) == ("incomplete", "cleanup_unknown")


@pytest.mark.timeout(180)
@pytest.mark.parametrize("mode", ["error-finalize", "exit0-finalize", "random-own-thread"])
def test_a_fault_after_the_last_test_leaves_the_results_of_the_merge(
    tmp_path, qe3_so, monkeypatch, mode
):
    """The fault is a finding of its own; each test keeps the result that it had before."""
    from pkcs11_check.cli.app import app
    from pkcs11_check.provenance import detect_libc
    from tests._plain_cli_runner import PlainCliRunner

    if mode == "random-own-thread":
        if sys.platform == "win32":
            pytest.skip("the fault is built for POSIX")
        if (detect_libc() or {}).get("name") == "musl":
            pytest.skip("this C library never takes a module out of memory (musl)")
    monkeypatch.setenv("PKCS11_CONTRACT_FIXTURE_MODE", "healthy")
    root = _plan_a_session_and_a_failure(tmp_path, qe3_so)
    result, attempt_dir = _invoke(tmp_path, root, qe3_so, mode=mode)
    assert result.exit_code == 1, result.output
    assert _receipt(attempt_dir).every_test_has_a_result, _receipt_diag(attempt_dir)
    out = tmp_path / "merged"
    argv = ["merge-shards", "--plan", str(tmp_path / "plan"), str(attempt_dir)]
    merged = PlainCliRunner().invoke(app, [*argv, "-o", str(out), "--case-junit"])
    assert merged.exit_code == 1, merged.output
    summary = json.loads((out / "results.json").read_text(encoding="utf-8"))["summary"]
    assert (summary["passed"], summary["failed"], summary["incomplete"]) == (1, 1, False)
    suite = ET.parse(out / "junit.xml").getroot()
    found = {
        str(case.get("name")): [each.tag for each in case]
        for case in suite.iter("testcase")
        if case.get("classname") != "pkcs11-check.plan"
    }
    assert found == {"test_sess.py::test_sess": [], "test_fail.py::test_fails": ["failure"]}
    # The plan itself says that something else is wrong.
    assert suite.find("./testcase[@classname='pkcs11-check.plan']/error") is not None


@pytest.mark.timeout(180)
@pytest.mark.parametrize("mode", ["healthy", "hang-finalize"])
def test_a_time_limit_leaves_the_results_of_the_other_tests(tmp_path, qe3_so, monkeypatch, mode):
    """A test or the last C_Finalize never ends. The others ran, and the merge shows how."""
    from pkcs11_check.cli.app import app
    from pkcs11_check.core import file_runner
    from tests._plain_cli_runner import PlainCliRunner

    monkeypatch.setenv("PKCS11_CONTRACT_FIXTURE_MODE", "healthy")
    root = tmp_path / "root"
    root.mkdir()
    stuck = 1 if mode == "healthy" else None
    (root / "test_it.py").write_text(
        "import time\nimport pytest\n\n"
        "@pytest.mark.timeout(5)\n"
        "@pytest.mark.parametrize('n', range(4))\n"
        f"def test_it(p11_raw_session, n):\n    if n == {stuck}: time.sleep(600)\n",
        encoding="utf-8",
    )
    nodes = tuple(f"test_it.py::test_it[{n}]" for n in range(4))
    groups = (("test_it.py", nodes),)
    _build_plan(tmp_path, qe3_so, root, nodes=nodes, affinity_groups=groups, isolation="auto")
    if mode == "hang-finalize":  # a plan has one time limit, and it is long
        monkeypatch.setattr(file_runner, "_unit_timeout_seconds", lambda *_, **_options: 25)
    result, attempt_dir = _invoke(tmp_path, root, qe3_so, mode=mode, isolation="auto")
    assert result.exit_code == 1, result.output
    assert set(_outcomes_map(attempt_dir)) == set(nodes)
    receipt = _receipt(attempt_dir)
    assert receipt.every_test_has_a_result, _receipt_diag(attempt_dir)
    # Nobody saw the end of the last C_Finalize; after a hang in a test a new process went on.
    assert (receipt.state, receipt.terminal_reason) == (
        ("completed", None) if stuck else ("incomplete", "cleanup_unknown")
    )
    out = tmp_path / "merged"
    argv = ["merge-shards", "--plan", str(tmp_path / "plan"), str(attempt_dir)]
    merged = PlainCliRunner().invoke(app, [*argv, "-o", str(out), "--case-junit"])
    assert merged.exit_code == 1, merged.output
    suite = ET.parse(out / "junit.xml").getroot()
    found = {
        str(case.get("name")): [each.tag for each in case]
        for case in suite.iter("testcase")
        if case.get("classname") != "pkcs11-check.plan"
    }
    assert found == {node: ["error"] if node == nodes[1] and stuck else [] for node in nodes}


@pytest.mark.timeout(180)
def test_an_incomplete_summary_blocks_completion(tmp_path, qe3_so, monkeypatch) -> None:
    """Also when every test has a result and another test failed."""
    import pkcs11_check.core._report_writers as _writers

    monkeypatch.setenv("PKCS11_CONTRACT_FIXTURE_MODE", "healthy")
    monkeypatch.setattr(_writers, "run_is_incomplete", lambda *_args: True)
    root = _plan_a_session_and_a_failure(tmp_path, qe3_so)
    result, attempt_dir = _invoke(tmp_path, root, qe3_so)
    assert result.exit_code == 1, result.output
    summary = json.loads((attempt_dir / "results.json").read_text(encoding="utf-8"))["summary"]
    assert summary["incomplete"] is True
    receipt = _receipt(attempt_dir)
    assert receipt.unaccounted_nodeids == ()
    assert (receipt.state, receipt.terminal_reason) == ("incomplete", "incomplete_evidence")


@pytest.mark.timeout(180)
def test_worker_malformed_child_crash_summary_invalid(
    tmp_path, tiny_root, qe3_so, monkeypatch
) -> None:
    """Tier-1 delta: malformed child_* numerics in the published
    summary are invalid evidence even when outcome counts match and
    the summary claims completeness."""
    monkeypatch.setenv("PKCS11_CONTRACT_FIXTURE_MODE", "healthy")
    _build_plan(tmp_path, qe3_so, tiny_root)

    def _bad_child_counts(units):  # type: ignore[no-untyped-def]
        return ("x", 0)

    import pkcs11_check.core._jsonl_extract as _extract
    import pkcs11_check.core._report_writers as _writers

    monkeypatch.setattr(_extract, "compute_child_subprocess_counts", _bad_child_counts)
    monkeypatch.setattr(_writers, "compute_child_subprocess_counts", _bad_child_counts)
    result, attempt_dir = _invoke(tmp_path, tiny_root, qe3_so)
    published = json.loads((attempt_dir / "results.json").read_text(encoding="utf-8"))
    assert published["summary"]["child_crash"] == "x"
    assert result.exit_code == 2, result.output
    receipt = _receipt(attempt_dir)
    assert receipt.state == "incomplete", _receipt_diag(attempt_dir)
    assert receipt.terminal_reason == "invalid_evidence"


@pytest.mark.timeout(180)
def test_worker_file_crash_unstarted_remainder_unaccounted(tmp_path, qe3_so, monkeypatch) -> None:
    """Tier-2 R3 B1: never-started nodes after a file death stay
    unaccounted behind one unit-death diagnostic; the started node
    that died carries the crashed outcome."""
    monkeypatch.setenv("PKCS11_CONTRACT_FIXTURE_MODE", "healthy")
    root = tmp_path / "root"
    root.mkdir()
    (root / "test_pair.py").write_text(
        "def test_sess(p11_raw_session):\n    assert p11_raw_session is not None\n"
        "\n"
        "def test_after():\n    assert True\n",
        encoding="utf-8",
    )
    _build_plan(
        tmp_path,
        qe3_so,
        root,
        nodes=("test_pair.py::test_sess", "test_pair.py::test_after"),
        affinity_groups=(
            ("test_pair.py", ("test_pair.py::test_sess", "test_pair.py::test_after")),
        ),
    )
    result, attempt_dir = _invoke(tmp_path, root, qe3_so, mode="exit0-close")
    assert result.exit_code == 1, result.output
    receipt = _receipt(attempt_dir)
    assert receipt.state == "incomplete", _receipt_diag(attempt_dir)
    assert "test_pair.py::test_after" in receipt.unaccounted_nodeids
    # results.json names the same tests as the receipt.
    results = json.loads((attempt_dir / "results.json").read_text(encoding="utf-8"))
    names = [re.split(r"[\\/]", name)[-1] for name in results["unfinished_tests"]]
    assert names == list(receipt.unaccounted_nodeids)
    assert results["unfinished_units"] == 1 and results["summary"]["incomplete"] is True
    outcomes = _outcomes_map(attempt_dir)
    assert outcomes.get("test_pair.py::test_sess") in {"passed", "crashed"}
    assert "test_pair.py::test_after" not in outcomes
    # Attributed death (culprit superseded): no counted unit-death
    # diagnostic -- the death is in the node ledger exactly once
    # (tier-2 R5 B1). The unstarted sibling stays unaccounted.
    assert outcomes.get("test_pair.py::test_sess") == "crashed"
    diagnostics = [
        json.loads(line)
        for line in (attempt_dir / "diagnostics.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert not any(row.get("detail", {}).get("unit_death") for row in diagnostics)


@pytest.mark.timeout(180)
def test_worker_output_symlink_alias_refused(tmp_path, tiny_root, qe3_so, monkeypatch) -> None:
    """Tier-2 R3 B5: a symlink resolving to a worker artifact refuses
    before any receipt publication."""
    monkeypatch.setenv("PKCS11_CONTRACT_FIXTURE_MODE", "healthy")
    _build_plan(tmp_path, qe3_so, tiny_root)
    attempt_dir = tmp_path / "attempt"
    attempt_dir.mkdir()
    # External dangling link: basename is not a reserved artifact name,
    # and the attempt dir is the link TARGET's parent after resolution.
    link = tmp_path / "results-link.json"
    link.symlink_to(attempt_dir / "outcomes.jsonl")
    from pkcs11_check.cli import test_cmd as tc
    from pkcs11_check.cli.app import app
    from tests._plain_cli_runner import PlainCliRunner

    original_root = tc.get_testcases_root
    tc.get_testcases_root = lambda: tiny_root  # type: ignore[misc]
    try:
        result = PlainCliRunner().invoke(
            app,
            [
                "test",
                "--module",
                str(qe3_so),
                "--shard-plan",
                str(tmp_path / "plan"),
                "--shard-index",
                "0",
                "--shard-attempt-id",
                "att-1",
                "--shard-resource-id",
                "runner-a",
                "--runtime-equivalence-sha256",
                HEX_B,
                "--isolation",
                "file",
                "--output",
                "json",
                "--output-file",
                str(link),
            ],
        )
    finally:
        tc.get_testcases_root = original_root  # type: ignore[misc]
    assert result.exit_code == 2, result.output
    assert not (attempt_dir / "shard-receipt.json").exists()


@pytest.mark.timeout(180)
def test_worker_output_symlink_to_writer_tmp_refused(
    tmp_path, tiny_root, qe3_so, monkeypatch
) -> None:
    """Tier-2 R13 F5: the writer temp names (report.jsonl.tmp and the
    state tmp sibling) are reserved basenames -- an --output-file
    resolving onto either refuses before publication."""
    monkeypatch.setenv("PKCS11_CONTRACT_FIXTURE_MODE", "healthy")
    _build_plan(tmp_path, qe3_so, tiny_root)
    attempt_dir = tmp_path / "attempt"
    attempt_dir.mkdir()
    link = tmp_path / "results-link.json"
    link.symlink_to(attempt_dir / "report.jsonl.tmp")
    from pkcs11_check.cli import test_cmd as tc
    from pkcs11_check.cli.app import app
    from tests._plain_cli_runner import PlainCliRunner

    original_root = tc.get_testcases_root
    tc.get_testcases_root = lambda: tiny_root  # type: ignore[misc]
    try:
        result = PlainCliRunner().invoke(
            app,
            [
                "test",
                "--module",
                str(qe3_so),
                "--shard-plan",
                str(tmp_path / "plan"),
                "--shard-index",
                "0",
                "--shard-attempt-id",
                "att-1",
                "--shard-resource-id",
                "runner-a",
                "--runtime-equivalence-sha256",
                HEX_B,
                "--isolation",
                "file",
                "--output",
                "json",
                "--output-file",
                str(link),
            ],
        )
    finally:
        tc.get_testcases_root = original_root  # type: ignore[misc]
    assert result.exit_code == 2, result.output
    assert "resolves to a shard attempt artifact" in result.output
    assert not (attempt_dir / "shard-receipt.json").exists()
    # Second reserved name (tier-2 R14 M4): the state tmp sibling, in
    # a FRESH attempt dir -- reusing the first dir would refuse on the
    # leftover guard lock at admission, never reaching this check
    # (tier-2 R15).
    attempt_dir = tmp_path / "attempt2"
    attempt_dir.mkdir()
    link.unlink()
    link.symlink_to(attempt_dir / ".pkcs11-check-isolation-state.json.tmp")
    tc.get_testcases_root = lambda: tiny_root  # type: ignore[misc]
    try:
        result = PlainCliRunner().invoke(
            app,
            [
                "test",
                "--module",
                str(qe3_so),
                "--shard-plan",
                str(tmp_path / "plan"),
                "--shard-index",
                "0",
                "--shard-attempt-id",
                "att-1",
                "--shard-resource-id",
                "runner-a",
                "--runtime-equivalence-sha256",
                HEX_B,
                "--isolation",
                "file",
                "--output",
                "json",
                "--output-file",
                str(link),
            ],
        )
    finally:
        tc.get_testcases_root = original_root  # type: ignore[misc]
    assert result.exit_code == 2, result.output
    assert "resolves to a shard attempt artifact" in result.output
    assert not (attempt_dir / "shard-receipt.json").exists()


@pytest.mark.timeout(180)
def test_worker_output_symlink_to_custom_results_admitted(
    tmp_path, tiny_root, qe3_so, monkeypatch
) -> None:
    """Tier-2 R5 B5: an external link to an ordinary (non-reserved)
    results path inside the attempt dir is legitimate and completes."""
    monkeypatch.setenv("PKCS11_CONTRACT_FIXTURE_MODE", "healthy")
    _build_plan(tmp_path, qe3_so, tiny_root)
    attempt_dir = tmp_path / "attempt"
    attempt_dir.mkdir()
    link = tmp_path / "results-link.json"
    link.symlink_to(attempt_dir / "custom-results.json")
    from pkcs11_check.cli import test_cmd as tc
    from pkcs11_check.cli.app import app
    from tests._plain_cli_runner import PlainCliRunner

    original_root = tc.get_testcases_root
    tc.get_testcases_root = lambda: tiny_root  # type: ignore[misc]
    try:
        result = PlainCliRunner().invoke(
            app,
            [
                "test",
                "--module",
                str(qe3_so),
                "--shard-plan",
                str(tmp_path / "plan"),
                "--shard-index",
                "0",
                "--shard-attempt-id",
                "att-1",
                "--shard-resource-id",
                "runner-a",
                "--runtime-equivalence-sha256",
                HEX_B,
                "--isolation",
                "file",
                "--output",
                "json",
                "--output-file",
                str(link),
            ],
        )
    finally:
        tc.get_testcases_root = original_root  # type: ignore[misc]
    assert result.exit_code == 0, result.output
    assert _receipt(attempt_dir).state == "completed"
    assert (attempt_dir / "results.json").read_bytes() == link.read_bytes()
    merged = PlainCliRunner().invoke(
        app,
        [
            "merge-shards",
            "--plan",
            str(tmp_path / "plan"),
            str(attempt_dir),
            "-o",
            str(tmp_path / "merged"),
        ],
    )
    assert merged.exit_code == 0, merged.output
    assert json.loads((tmp_path / "merged" / "results.json").read_bytes())["summary"]["passed"] == 2


@pytest.mark.timeout(180)
@pytest.mark.parametrize("place", ["option", "file", "SO PIN"])
def test_a_wrong_pin_is_tried_once(tmp_path, tiny_root, qe3_so, monkeypatch, place) -> None:
    """A planned shard ends before its tests, which would each try the wrong PIN again."""
    import pkcs11_check.cli.test_cmd as tc
    from pkcs11_check.core.doctor_probe import LoginProbe

    monkeypatch.setenv("PKCS11_CONTRACT_FIXTURE_MODE", "healthy")
    monkeypatch.delenv("P11TEST_PIN", raising=False)
    of_so = place == "SO PIN"
    if of_so:
        with (tiny_root / "test_one.py").open("a", encoding="utf-8") as file:
            file.write("# uses the so_pin\n")
    _build_plan(tmp_path, qe3_so, tiny_root, destructive=of_so)
    tried = []
    status = "so_pin_incorrect" if of_so else "pin_incorrect"

    def refuse(_module, **options):
        tried.append(options["so_pin" if of_so else "pin"])
        return LoginProbe(status)

    monkeypatch.setattr(tc, "run_login_probe_subprocess", refuse)
    if place == "file":
        (tmp_path / "work").mkdir()
        monkeypatch.chdir(tmp_path / "work")
        Path("pkcs11_check.toml").write_text('pin = "98765"\n', encoding="utf-8")
    of_plan = ("--destructive", "--so-pin", "98765")
    given = {"option": ("--pin", "98765"), "SO PIN": of_plan}.get(place, ())
    result, attempt_dir = _invoke(tmp_path, tiny_root, qe3_so, extra=given)
    assert result.exit_code == 2, result.output
    assert tried == [b"98765"] and "not refreshed" not in result.output
    assert "PIN incorrect for slot 0" in result.output and "98765" not in result.output
    receipt = _receipt(attempt_dir)
    assert (receipt.state, receipt.terminal_reason) == ("incomplete", status)
    assert receipt.outcome_count == 0


@pytest.mark.timeout(180)
@pytest.mark.parametrize(("destructive", "uses_it"), [(False, True), (True, False)])
def test_a_plan_that_cannot_use_the_so_pin_does_not_check_it(
    tmp_path, tiny_root, qe3_so, monkeypatch, destructive, uses_it
) -> None:
    import pkcs11_check.cli.test_cmd as tc
    from pkcs11_check.core.doctor_probe import LoginProbe

    monkeypatch.setenv("PKCS11_CONTRACT_FIXTURE_MODE", "healthy")
    monkeypatch.delenv("P11TEST_PIN", raising=False)
    # A file outside of the shard does not count.
    name = tiny_root / ("test_one.py" if uses_it else "not_a_test.py")
    with name.open("a", encoding="utf-8") as file:
        file.write("# uses the so_pin\n")
    _build_plan(tmp_path, qe3_so, tiny_root, destructive=destructive)
    tried = []

    def login(_module, **options):
        tried.append(options.get("so_pin"))
        return LoginProbe("so_pin_locked")

    monkeypatch.setattr(tc, "run_login_probe_subprocess", login)
    given = ("--so-pin", "98765", *(["--destructive"] if destructive else []))
    result, attempt_dir = _invoke(tmp_path, tiny_root, qe3_so, extra=given)
    assert result.exit_code == 0 and tried == [], result.output
    assert _receipt(attempt_dir).state == "completed"


def _interrupted_before_the_receipt(tmp_path, root, module, monkeypatch) -> Path:
    """A run with all its results that ended just before its last receipt."""
    from pkcs11_check.core import shard_execution

    write = shard_execution.write_shard_receipt

    def killed(path, receipt):
        if receipt.state != "started":
            raise OSError("killed")
        write(path, receipt)

    with monkeypatch.context() as patch:
        patch.setattr(shard_execution, "write_shard_receipt", killed)
        _, attempt_dir = _invoke(tmp_path, root, module)
    assert _receipt(attempt_dir).state == "started"
    return attempt_dir


def _resume(tmp_path, root, module, name):
    output = str(tmp_path / "attempt" / name)
    return _invoke(tmp_path, root, module, extra=("--resume", "--output-file", output))[0]


@pytest.mark.timeout(180)
def test_a_resume_of_another_run_leaves_no_lock_for_a_new_name(
    tmp_path, tiny_root, qe3_so, monkeypatch
) -> None:
    _build_plan(tmp_path, qe3_so, tiny_root)
    attempt_dir = _interrupted_before_the_receipt(tmp_path, tiny_root, qe3_so, monkeypatch)
    state_file = attempt_dir / ".pkcs11-check-isolation-state.json"
    saved = state_file.read_bytes()
    state_file.write_text(json.dumps({**json.loads(saved), "fingerprint": HEX_C}), encoding="utf-8")
    refused = _resume(tmp_path, tiny_root, qe3_so, "mine.json")
    assert refused.exit_code == 2, refused.output
    assert "belongs to a different isolated run" in " ".join(refused.output.split())
    assert not (attempt_dir / "mine.json.lock").exists()
    state_file.write_bytes(saved)
    result = _resume(tmp_path, tiny_root, qe3_so, "results.json")
    assert result.exit_code == 0, result.output
    assert _receipt(attempt_dir).state == "completed"


@pytest.mark.timeout(180)
def test_a_resume_can_choose_a_new_name_that_nobody_else_writes(
    tmp_path, tiny_root, qe3_so, monkeypatch
) -> None:
    from pkcs11_check.cli import test_cmd as command

    _build_plan(tmp_path, qe3_so, tiny_root)
    attempt_dir = _interrupted_before_the_receipt(tmp_path, tiny_root, qe3_so, monkeypatch)
    lock = command.run_artifact_guard

    def taken(*paths):
        if [path.name for path in paths] == ["mine.json"]:
            raise command.RunArtifactsLockedError(attempt_dir / "mine.json.lock", paths[0])
        return lock(*paths)

    # Another run takes the name after this one was admitted.
    with monkeypatch.context() as patch:
        patch.setattr(command, "run_artifact_guard", taken)
        refused = _resume(tmp_path, tiny_root, qe3_so, "mine.json")
    assert refused.exit_code == 2, refused.output
    assert "another run holds the artifact guard" in " ".join(refused.output.split())
    assert _receipt(attempt_dir).state == "started"

    result = _resume(tmp_path, tiny_root, qe3_so, "mine.json")
    assert result.exit_code == 0, result.output
    assert _receipt(attempt_dir).state == "completed"
    results = (attempt_dir / "mine.json").read_bytes()
    assert results == (attempt_dir / "results.json").read_bytes()
    # No call is lost: the check of the module ran three times, nine calls each.
    assert json.loads(results)["call_counters"]["total_calls"] == 27


@pytest.mark.timeout(240)
def test_a_resume_does_not_replace_a_file_of_the_user(
    tmp_path, tiny_root, qe3_so, monkeypatch
) -> None:
    _build_plan(tmp_path, qe3_so, tiny_root)
    attempt_dir = _interrupted_before_the_receipt(tmp_path, tiny_root, qe3_so, monkeypatch)
    (attempt_dir / "mine.json").write_text("of the user", encoding="utf-8")

    refused = _resume(tmp_path, tiny_root, qe3_so, "mine.json")

    assert refused.exit_code == 2, refused.output
    assert "foreign entries: ['mine.json']" in " ".join(refused.output.split())
    assert (attempt_dir / "mine.json").read_text(encoding="utf-8") == "of the user"
    assert not (attempt_dir / "mine.json.lock").exists()
    assert _receipt(attempt_dir).state == "started"


@pytest.mark.timeout(240)
@pytest.mark.parametrize("left", ["whole", "part", "nothing"])
def test_a_resume_replaces_the_output_of_its_own_run(
    tmp_path, tiny_root, qe3_so, monkeypatch, left
) -> None:
    from pkcs11_check.core import file_runner

    _build_plan(tmp_path, qe3_so, tiny_root)
    attempt_dir = tmp_path / "attempt"
    output = ("--output-file", str(attempt_dir / "mine.json"))
    with monkeypatch.context() as patch:
        if left == "nothing":

            def killed(*_args: object, **_options: object) -> None:
                raise OSError("killed")

            patch.setattr(file_runner, "write_isolated_json_report", killed)
        from pkcs11_check.core import shard_execution

        write = shard_execution.write_shard_receipt

        def no_last_receipt(path, receipt):
            if receipt.state != "started":
                raise OSError("killed")
            write(path, receipt)

        patch.setattr(shard_execution, "write_shard_receipt", no_last_receipt)
        _invoke(tmp_path, tiny_root, qe3_so, extra=output)
    assert _receipt(attempt_dir).state == "started"
    assert (attempt_dir / "mine.json").exists() is (left != "nothing")
    if left == "part":
        (attempt_dir / "mine.json").write_text('{"summ', encoding="utf-8")

    result = _resume(tmp_path, tiny_root, qe3_so, "mine.json")

    assert result.exit_code == 0, result.output
    assert _receipt(attempt_dir).state == "completed"
    assert json.loads((attempt_dir / "mine.json").read_bytes())["summary"]["passed"] == 2
