"""Tests for per-file isolated pytest running."""

from __future__ import annotations

import errno
import json
import os
import shutil
import subprocess
from collections import Counter
from io import StringIO
from pathlib import Path
from types import SimpleNamespace
from typing import IO, Any
from xml.etree import ElementTree as ET

import pytest
from rich.console import Console

from pkcs11_check.core import _escalation as escalation_mod
from pkcs11_check.core import _report_records as report_records_mod
from pkcs11_check.core import _unit_details as unit_details_mod
from pkcs11_check.core import _unit_discovery as unit_discovery_mod
from pkcs11_check.core import file_runner as file_runner_mod
from pkcs11_check.core.call_counters import CounterPersistenceError
from pkcs11_check.core.collection import CollectedPytestItem
from pkcs11_check.core.file_runner import (
    UNIT_STATUS_PRIORITY,
    BackendIsolationPolicy,
    FileRunResult,
    FileRunState,
    IsolatedReportConfig,
    PublicationError,
    _absolute_nodeid,
    _build_isolated_json_payload,
    _collection_args,
    _identify_crash_culprit,
    _load_available_mechanisms,
    _load_cached_report_records_by_unit,
    _read_jsonl_results,
    _write_unit_report_record_cache,
    build_policy_fingerprint,
    build_state_fingerprint,
    collect_pytest_nodeids,
    discover_auto_isolation_units,
    discover_pytest_units,
    file_forces_file_isolation,
    file_isolation_mode,
    load_isolation_policy,
    load_run_state,
    normalize_policy_file_key,
    postprocess_jsonl_to_unified,
    run_isolated_pytest_units,
    save_isolation_policy,
    save_run_state,
    units_remaining_for_resume,
    validate_subprocess_per_test_expansion,
    write_isolated_json_report,
    write_isolated_junit_report,
    write_report_jsonl,
)
from pkcs11_check.core.merge import merge_results_payloads
from pkcs11_check.core.nodeids import AmbiguousCollectionError
from pkcs11_check.core.process_observation import build_process_observation
from pkcs11_check.core.report_log import iter_classification_occurrences
from pkcs11_check.report.extract import extract_groups


@pytest.fixture(autouse=True)
def _pin_framework_version_for_determinism(monkeypatch: pytest.MonkeyPatch) -> None:
    """Pin the parent ProvenanceReport version for exact-record goldens.

    run_isolated_pytest_units merges one parent record per run; without a pin
    its version would be the checkout's git describe (correct, but checkout-
    dependent). Tests asserting exact report.jsonl record lists need the
    deterministic value. The pin is excluded from run fingerprints, so resume
    validation is unaffected.
    """
    monkeypatch.setenv("PKCS11_CHECK_FRAMEWORK_VERSION", "9.9.9-test")


def _expected_parent_provenance() -> dict[str, Any]:
    """The deterministic parent ProvenanceReport under the pinned version fixture."""
    return {
        "$report_type": "ProvenanceReport",
        "framework": {"version": "9.9.9-test", "dirty": False, "source": "env"},
    }


def test_unit_status_priority_is_the_overall_status_set() -> None:
    assert UNIT_STATUS_PRIORITY == (
        "timeout",
        "crashed",
        "failed",
        "crash_limited",
        "passed",
        "empty",
        "escalated",
    )


def test_status_from_returncode_does_not_infer_timeout_from_124() -> None:
    # F-012: a bare 124 is a self-exit, not a timeout. Genuine watchdog exits
    # carry a TimeoutExpired record and take the TimeoutExpired path before
    # this mapping is consulted, so this mapping must never claim "timeout"
    # from the return code alone (a provider exiting 124 was misreported).
    assert file_runner_mod._status_from_returncode(file_runner_mod._TIMEOUT_RETURN_CODE) == "failed"


def test_crash_classification_prefers_structured_observation() -> None:
    observation = build_process_observation("test.py", "unit", 0, -11)

    record = file_runner_mod.crash_classification(
        returncode=-11,
        target="test.py",
        observation=observation,
    )

    assert record["detail"] == {"observation": observation}


def test_supplemental_special_merge_preserves_nested_execution_once() -> None:
    observation = build_process_observation(
        "probe", "probe", 0, -11, parent_nodeid="test.py::test_nested"
    )
    merged = unit_details_mod._merge_supplemental_special_details(
        {
            "test.py": {
                "counts": {"passed": 1},
                "tests": [],
                "executions": [observation],
            }
        },
        {
            "test.py": {
                "counts": {"crashed": 1},
                "tests": [
                    {"nodeid": "test.py::test_nested", "outcome": "crashed"},
                ],
            }
        },
    )

    assert merged["test.py"]["executions"] == [observation]


def test_special_merge_dedupes_typed_against_untyped_same_event() -> None:
    """A missing evidence_type matches anything on (nodeid, outcome) (F14).

    The abrupt-exit marker is rebuilt from durable JSONL without provenance
    but merged in-memory with evidence_type=provider-crash; both describe the
    same synthetic TestReport and must collapse to one entry counted once.
    """
    merged = unit_details_mod._merge_special_entries_into_detail(
        {
            "counts": {"failed": 1},
            "tests": [{"nodeid": "test.py::marker", "outcome": "failed"}],
        },
        [
            {
                "nodeid": "test.py::marker",
                "outcome": "failed",
                "evidence_type": "provider-crash",
                "returncode": 3,
            }
        ],
    )

    assert len(merged["tests"]) == 1
    assert merged["tests"][0]["evidence_type"] == "provider-crash"
    assert merged["tests"][0]["returncode"] == 3
    assert merged["counts"]["failed"] == 1


def test_special_merge_keeps_distinct_present_evidence_types() -> None:
    """Two PRESENT evidence types for one event are distinct evidence (F14)."""
    merged = unit_details_mod._merge_special_entries_into_detail(
        {
            "counts": {"failed": 1},
            "tests": [
                {
                    "nodeid": "test.py::marker",
                    "outcome": "failed",
                    "evidence_type": "provider-crash",
                }
            ],
        },
        [
            {
                "nodeid": "test.py::marker",
                "outcome": "failed",
                "evidence_type": "harness",
            }
        ],
    )

    assert len(merged["tests"]) == 2
    assert merged["counts"]["failed"] == 2


def test_supplemental_merge_counts_rebuilt_abrupt_marker_once() -> None:
    """End-to-end F14 shape: rebuilt detail + in-memory provider-crash detail."""
    merged = unit_details_mod._merge_supplemental_special_details(
        {
            "test.py": {
                "counts": {"failed": 1},
                "tests": [{"nodeid": "test.py::marker", "outcome": "failed"}],
            }
        },
        {
            "test.py": {
                "counts": {"failed": 1},
                "tests": [
                    {
                        "nodeid": "test.py::marker",
                        "outcome": "failed",
                        "evidence_type": "provider-crash",
                    }
                ],
            }
        },
    )

    assert len(merged["test.py"]["tests"]) == 1
    assert merged["test.py"]["tests"][0]["evidence_type"] == "provider-crash"


def test_attempt_detail_merge_reduces_retry_pass_and_keeps_synthetic_timeout() -> None:
    unit = "/app/test_demo.py"
    nodeid = f"{unit}::test_case"
    failed = report_records_mod._build_detail_from_report_records(
        [
            {
                "$report_type": "TestReport",
                "nodeid": nodeid,
                "when": "call",
                "outcome": "failed",
                "longrepr": "provider finding",
            }
        ]
    )
    passed = report_records_mod._build_detail_from_report_records(
        [
            {
                "$report_type": "TestReport",
                "nodeid": nodeid,
                "when": "call",
                "outcome": "passed",
            }
        ]
    )
    assert failed is not None
    assert passed is not None

    merged = unit_details_mod._merge_attempt_details(failed, passed, unit=unit)
    merged = unit_details_mod._ensure_timeout_recorded(merged, unit)

    assert merged["counts"]["failed"] == 1
    assert merged["counts"]["passed"] == 0
    assert merged["counts"]["timeout"] == 1
    assert sum(merged["counts"].values()) == 2
    assert [entry["outcome"] for entry in merged["tests"]] == ["failed", "timeout"]


def test_supplemental_merge_does_not_restore_retry_pass_in_public_json() -> None:
    unit = "/app/test_demo.py"
    nodeid = f"{unit}::test_case"
    records = [
        {
            "$report_type": "TestReport",
            "nodeid": nodeid,
            "when": "call",
            "outcome": "failed",
            "longrepr": "provider finding",
        },
        {
            "$report_type": "TestReport",
            "nodeid": nodeid,
            "when": "call",
            "outcome": "passed",
        },
    ]
    base = report_records_mod._build_detail_from_report_records(records)
    supplemental = report_records_mod._build_detail_from_report_records(records[:1])
    assert base is not None
    assert supplemental is not None
    supplemental["counts"]["passed"] = 1
    supplemental["counts"]["timeout"] = 1
    supplemental["tests"].append(
        {
            "nodeid": unit,
            "outcome": "timeout",
            "longrepr": "file timed out before retry completed",
        }
    )

    details = unit_details_mod._merge_supplemental_special_details(
        {unit: base},
        {unit: supplemental},
    )
    state = FileRunState(
        units=[unit],
        fingerprint="",
        results=[FileRunResult(unit, "timeout", 124, 0.1)],
    )
    payload = _build_isolated_json_payload(state, per_unit_details=details)

    counts = payload["units"][0]["counts"]
    assert counts["failed"] == 1
    assert counts["passed"] == 0
    assert counts["timeout"] == 1
    assert sum(counts.values()) == 2
    assert [entry["outcome"] for entry in payload["units"][0]["tests"]] == [
        "failed",
        "timeout",
    ]


def test_test_level_grouping_preserves_nested_executions() -> None:
    observation = build_process_observation(
        "probe", "probe", 0, -11, parent_nodeid="test.py::test_a"
    )
    groups = unit_details_mod._group_results_by_file(
        [
            FileRunResult("test.py::test_a", "passed", 0, 0.1),
            FileRunResult("test.py::test_b", "passed", 0, 0.1),
        ],
        {
            "test.py::test_a": {
                "counts": {"passed": 1},
                "tests": [],
                "executions": [observation],
            },
            "test.py::test_b": {"counts": {"passed": 1}, "tests": []},
        },
    )

    assert groups[0][2]["executions"] == [observation]


def test_isolated_payload_matches_mixed_separator_execution_owner() -> None:
    unit = r"C:\work\test_file.py"
    parent = "C:/work/test_file.py::test_probe"
    observation = build_process_observation(
        "probe", "probe", 0, -11, platform="linux", parent_nodeid=parent
    )
    observation["occurrence_id"] = f"{parent}#0"
    state = FileRunState(
        units=[unit],
        fingerprint="",
        results=[FileRunResult(unit, "passed", 0, 0.1)],
    )

    payload = _build_isolated_json_payload(
        state,
        per_unit_details={
            unit: {
                "counts": {"failed": 1},
                "tests": [{"nodeid": parent, "outcome": "failed"}],
                "executions": [observation],
            }
        },
    )

    assert payload["units"][0]["target"] == unit
    assert payload["units"][0]["executions"] == [observation]
    assert payload["summary"]["child_crash"] == 1


def test_discover_pytest_units_from_directory(tmp_path: Path) -> None:
    tests_dir = tmp_path / "tests"
    tests_dir.mkdir()
    (tests_dir / "test_b.py").write_text("", encoding="utf-8")
    (tests_dir / "note.txt").write_text("", encoding="utf-8")
    nested = tests_dir / "nested"
    nested.mkdir()
    (nested / "test_a.py").write_text("", encoding="utf-8")

    units = discover_pytest_units([str(tests_dir)], tmp_path / "unused")

    assert units == [str(nested / "test_a.py"), str(tests_dir / "test_b.py")]


def test_discover_pytest_units_keeps_nodeid_target(tmp_path: Path) -> None:
    target = f"{tmp_path / 'test_demo.py'}::TestThing::test_case"
    (tmp_path / "test_demo.py").write_text("", encoding="utf-8")

    units = discover_pytest_units([target], tmp_path / "unused")

    assert units == [target]


def test_discover_pytest_units_test_granularity_collects_nodeids(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    target = tmp_path / "test_demo.py"
    target.write_text("def test_case():\n    assert True\n", encoding="utf-8")

    monkeypatch.setattr(
        "pkcs11_check.core._unit_discovery.collect_pytest_nodeids",
        lambda targets, pytest_args, *, env=None: [f"{target}::test_case"],  # type: ignore[arg-type]
    )

    units = discover_pytest_units(
        [str(target)],
        tmp_path / "unused",
        granularity="test",
        pytest_args=["--p11-module", "/tmp/module.so"],
    )

    assert units == [f"{target}::test_case"]


def test_collect_pytest_nodeids_reports_collection_failure(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    target = tmp_path / "test_demo.py"
    target.write_text("def test_case():\n    assert True\n", encoding="utf-8")

    def fake_run(
        cmd: list[str],
        *,
        check: bool,
        stdout: IO[bytes],
        stderr: IO[bytes],
        text: bool,
        env: dict[str, str],
        encoding: str | None = None,
        errors: str | None = None,
        cwd: Path | str | None = None,
    ) -> SimpleNamespace:
        del cmd, check, stdout, stderr, text, env, encoding, errors, cwd
        return SimpleNamespace(returncode=4, stdout="", stderr="usage error")

    monkeypatch.setattr(subprocess, "run", fake_run)  # type: ignore[arg-type]

    # The message must carry the exit code, the failing stream, and the target state --
    # a bare "<stderr>" told a Windows user nothing about why the run could not start (GH #3).
    with pytest.raises(ValueError, match=r"(?s)exit code 4.*usage error"):
        collect_pytest_nodeids([str(target)], ["--p11-module", "/tmp/module.so"])


def test_collection_args_strips_double_quiet_flag() -> None:
    """A caller -qq must not leak through: quiet flags stack, re-hiding node-ids (GH #143)."""
    result = _collection_args(["-qq", "--p11-module", "/tmp/module.so"])

    assert "-qq" not in result
    assert "--p11-module" in result
    assert result[-2:] == ["--collect-only", "-q"]


def test_collect_pytest_nodeids_lists_live_test_file(
    tmp_path: Path, isolated_collection_args: list[str]
) -> None:
    """Live collection through the installed pytest must yield node-ids (GH #143).

    RED on pytest 9 before the fix (-qq summaries parse to []), green on 8 and 9 after.
    """
    target = tmp_path / "test_demo.py"
    target.write_text(
        "def test_case():\n    assert True\n\ndef test_other():\n    assert True\n",
        encoding="utf-8",
    )

    units = collect_pytest_nodeids([str(target)], isolated_collection_args)

    # Same drive: pytest anchors at the tmp rootdir and prints the basename.
    # Cross-drive (Windows CI: checkout vs tmp): pytest emits empty-head ids
    # and repair keeps the absolute target spelling (tier-2 R8: P).
    head = target.name if Path.cwd().drive.lower() == target.drive.lower() else target.as_posix()
    assert units == [f"{head}::test_case", f"{head}::test_other"]


def test_collect_pytest_nodeids_degraded_rootdir_repairs_absolute(tmp_path: Path) -> None:
    """Degraded rootdir (Linux stand-in for Windows cross-drive) repairs absolute.

    Tier-2 R8 (P): with --rootdir outside the target tree, pytest emits
    empty-head ids; repair keeps the absolute target spelling
    (owner-precise) -- the same output Windows CI asserts via the
    drive-conditional legs. Linux never hits this shape otherwise,
    which is why the blind spot survived to CI.
    """
    target = tmp_path / "test_demo.py"
    target.write_text("def test_case():\n    assert True\n", encoding="utf-8")
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    assert collect_pytest_nodeids([str(target)], ["--rootdir", str(elsewhere)]) == [
        f"{target.as_posix()}::test_case"
    ]


def test_collect_pytest_nodeids_ignores_repo_addopts(tmp_path: Path) -> None:
    """Live collection must survive a repo addopts -v (GH #143).

    addopts verbosity stacks with the collector's -q: without -o addopts= the net
    verbosity is default and --collect-only prints a tree with no node-ids.
    """
    target = tmp_path / "test_demo.py"
    target.write_text("def test_case():\n    assert True\n", encoding="utf-8")
    (tmp_path / "pyproject.toml").write_text(
        '[tool.pytest.ini_options]\naddopts = "-v"\n', encoding="utf-8"
    )

    assert collect_pytest_nodeids([str(target)], []) == [f"{target.name}::test_case"]


def test_collect_pytest_nodeids_scrubs_pytest_addopts(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """PYTEST_ADDOPTS must not leak into the collection child (GH #143).

    Ambient -v there would stack with -q exactly like repo addopts and hide node-ids.
    """
    target = tmp_path / "test_demo.py"
    target.write_text("def test_case():\n    assert True\n", encoding="utf-8")
    seen: dict[str, str] = {}

    def fake_run(
        cmd: list[str],
        *,
        check: bool,
        stdout: IO[bytes],
        stderr: IO[bytes],
        text: bool,
        env: dict[str, str],
        encoding: str | None = None,
        errors: str | None = None,
        cwd: Path | str | None = None,
    ) -> SimpleNamespace:
        del check, stdout, stderr, text, encoding, errors, cwd
        seen.update(env)
        # Simulate a child that wrote nothing: drop the pre-created
        # (empty) output file so the core takes the missing-manifest path.
        output = cmd[cmd.index("--output") + 1]
        Path(output).unlink(missing_ok=True)
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)  # type: ignore[arg-type]

    # The fake child writes no manifest: the call refuses (unprovable),
    # which still proves the scrub -- the env was captured before that.
    with pytest.raises(AmbiguousCollectionError, match="no completion evidence"):
        collect_pytest_nodeids([str(target)], [], env={**os.environ, "PYTEST_ADDOPTS": "-v"})

    assert "PYTEST_ADDOPTS" not in seen


def _write_demo_test(path: Path) -> None:
    """Write the one-case demo module every live collection test collects."""
    path.write_text("def test_case():\n    assert True\n", encoding="utf-8")


def _outside_root_args(elsewhere: Path) -> list[str]:
    """Force rootdir outside the target tree (degraded collection)."""
    return ["--rootdir", str(elsewhere)]


def _fresh_env() -> dict[str, str]:
    """Ambient env with the collection cache disabled (fresh collection)."""
    env = dict(os.environ)
    env["PKCS11_CHECK_NO_COLLECTION_CACHE"] = "1"
    return env


def test_collect_live_single_directory_fans_out_degraded_heads(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Live: one dir target under a forced-outside root fans out per file.

    Each degraded id repairs relative to the owning dir target (the
    healthy spelling); distinct files stay distinct, so the listing
    emits instead of refusing.
    """
    left = tmp_path / "left_pkg"
    nested = left / "sub"
    nested.mkdir(parents=True)
    (left / "__init__.py").write_text("", encoding="utf-8")
    _write_demo_test(left / "test_demo.py")
    (nested / "test_extra.py").write_text("def test_other():\n    assert True\n", encoding="utf-8")
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.chdir(tmp_path)
    got = collect_pytest_nodeids(
        ["left_pkg"],
        _outside_root_args(elsewhere),
        env=_fresh_env(),
    )
    # Collection order is pytest's (subdir first); the repair preserves it.
    assert got == ["sub/test_extra.py::test_other", "test_demo.py::test_case"]


def test_collect_live_single_file_repairs_empty_head(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Live: single-file target under a forced-outside root repairs."""
    left = tmp_path / "left_pkg"
    left.mkdir()
    (left / "__init__.py").write_text("", encoding="utf-8")
    _write_demo_test(left / "test_demo.py")
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.chdir(tmp_path)
    got = collect_pytest_nodeids(
        ["left_pkg/test_demo.py"],
        _outside_root_args(elsewhere),
        env=_fresh_env(),
    )
    assert got == ["left_pkg/test_demo.py::test_case"]


def test_collect_live_multi_file_refuses_empty_head(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Live: two same-tail files under a forced-outside root refuse loud."""
    for pkg in ("left_pkg", "right_pkg"):
        directory = tmp_path / pkg
        directory.mkdir()
        (directory / "__init__.py").write_text("", encoding="utf-8")
        _write_demo_test(directory / "test_demo.py")
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.chdir(tmp_path)
    with pytest.raises(AmbiguousCollectionError, match="::test_case"):
        collect_pytest_nodeids(
            ["left_pkg/test_demo.py", "right_pkg/test_demo.py"],
            _outside_root_args(elsewhere),
            env=_fresh_env(),
        )


def test_collect_live_directory_pair_refuses_same_head(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Live: directory pair emitting one shared head refuses loud."""
    for pkg in ("left_pkg", "right_pkg"):
        directory = tmp_path / pkg
        directory.mkdir()
        (directory / "__init__.py").write_text("", encoding="utf-8")
        _write_demo_test(directory / "test_demo.py")
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.chdir(tmp_path)
    with pytest.raises(AmbiguousCollectionError, match="test_demo.py::test_case"):
        collect_pytest_nodeids(
            ["left_pkg", "right_pkg"],
            _outside_root_args(elsewhere),
            env=_fresh_env(),
        )


def test_collect_live_duplicate_targets_dedup_silently(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Control: the same file twice still dedups without refusal."""
    _write_demo_test(tmp_path / "test_demo.py")
    monkeypatch.chdir(tmp_path)
    assert collect_pytest_nodeids(["test_demo.py", "test_demo.py"], [], env=_fresh_env()) == [
        "test_demo.py::test_case"
    ]


def test_collect_live_same_file_spelling_variants_dedup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Control: one file under two spellings dedups without refusal."""
    _write_demo_test(tmp_path / "test_demo.py")
    monkeypatch.chdir(tmp_path)
    assert collect_pytest_nodeids(["test_demo.py", "./test_demo.py"], [], env=_fresh_env()) == [
        "test_demo.py::test_case"
    ]


def test_collect_live_healthy_directory_lists_relative_heads(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Control: a directory under its own root lists relative heads."""
    pkg = tmp_path / "left_pkg"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    _write_demo_test(pkg / "test_demo.py")
    monkeypatch.chdir(tmp_path)
    assert collect_pytest_nodeids(["left_pkg"], [], env=_fresh_env()) == [
        "left_pkg/test_demo.py::test_case"
    ]


def test_repaired_listing_round_trips_through_selector(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A repaired ID selects exactly its file through the real parser."""
    left = tmp_path / "left_pkg"
    left.mkdir()
    (left / "__init__.py").write_text("", encoding="utf-8")
    _write_demo_test(left / "test_demo.py")
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.chdir(tmp_path)
    repaired = collect_pytest_nodeids(
        ["left_pkg/test_demo.py"],
        _outside_root_args(elsewhere),
        env=_fresh_env(),
    )
    assert repaired == ["left_pkg/test_demo.py::test_case"]
    reselected = collect_pytest_nodeids(repaired, [], env=_fresh_env())
    assert reselected == ["left_pkg/test_demo.py::test_case"]


def test_collect_pytest_nodeids_folds_and_repairs_drive_spellings(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Backslash drive spellings fold, then repair to target spelling (GH #143 R2).

    Absolute heads no longer pass through (Task-0 absolute rejection):
    the fold still applies first (backslash within a parametrization
    id stays byte-identical per normalize_nodeid), then the
    single-file repair anchors the id to the target's own spelling
    (tier-2 #4: basename repair loses same-tail owners).
    """
    from pkcs11_check.core.collection import (
        CollectedPytestItem,
        CollectionCompletion,
    )

    target = tmp_path / "test_demo.py"
    target.write_text("def test_case():\n    assert True\n", encoding="utf-8")
    signal = CollectionCompletion(
        completed=True,
        count=2,
        exit_code=0,
        raw=2,
        pre=2,
        final=2,
        deselected=0,
        collect_failed=False,
    )
    monkeypatch.setattr(
        "pkcs11_check.core._unit_discovery.collect_pytest_items_authoritative",
        lambda targets, pytest_args, *, env=None, cwd=None: (
            [
                CollectedPytestItem(
                    nodeid="C:\\shard\\test_demo.py::test_case",
                    file_path=str(target),
                    markers=[],
                ),
                CollectedPytestItem(
                    nodeid="C:/shard/test_demo.py::test_other",
                    file_path=str(target),
                    markers=[],
                ),
            ],
            [],
            signal,
        ),
    )

    assert collect_pytest_nodeids([str(target)], []) == [
        f"{target.as_posix()}::test_case",
        f"{target.as_posix()}::test_other",
    ]


def test_collect_pytest_nodeids_normalizes_healthy_backslash_heads(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Healthy backslash-relative heads pass through forward-slashed."""
    from pkcs11_check.core.collection import (
        CollectedPytestItem,
        CollectionCompletion,
    )

    target = tmp_path / "t.py"
    target.write_text("def test_x():\n    assert True\n", encoding="utf-8")
    signal = CollectionCompletion(
        completed=True,
        count=1,
        exit_code=0,
        raw=1,
        pre=1,
        final=1,
        deselected=0,
        collect_failed=False,
    )
    monkeypatch.setattr(
        "pkcs11_check.core._unit_discovery.collect_pytest_items_authoritative",
        lambda targets, pytest_args, *, env=None, cwd=None: (
            [
                CollectedPytestItem(
                    nodeid="sub\\t.py::test_x",
                    file_path=str(target),
                    markers=[],
                )
            ],
            [],
            signal,
        ),
    )

    assert collect_pytest_nodeids([str(target)], []) == ["sub/t.py::test_x"]


def test_file_isolation_mode_defaults_to_file(tmp_path: Path) -> None:
    assert file_isolation_mode(set()) == "file"


def test_file_isolation_mode_promotes_subprocess_per_test(tmp_path: Path) -> None:
    del tmp_path
    assert file_isolation_mode({"subprocess_per_test"}) == "test"


def test_file_forces_file_isolation_for_subprocess_marker(tmp_path: Path) -> None:
    del tmp_path
    assert file_forces_file_isolation({"subprocess"}) is True


def test_discover_auto_isolation_units_keeps_regular_files(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    target = tmp_path / "test_demo.py"
    target.write_text("def test_case():\n    assert True\n", encoding="utf-8")
    monkeypatch.setattr(
        "pkcs11_check.core._unit_discovery.collect_pytest_items_with_skips",
        lambda targets, pytest_args, *, env=None: (
            [  # type: ignore[arg-type]
                CollectedPytestItem(
                    nodeid=f"{target}::test_case", file_path=str(target), markers=[]
                )
            ],
            [],
        ),
    )

    units = discover_auto_isolation_units(
        [str(target)],
        tmp_path / "unused",
        pytest_args=["--p11-module", "/tmp/module.so"],
    )

    assert units == [str(target)]


def test_discover_auto_isolation_units_expands_per_test_marked_files(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    target = tmp_path / "test_demo.py"
    target.write_text("def test_one():\n    assert True\n", encoding="utf-8")
    monkeypatch.setattr(
        "pkcs11_check.core._unit_discovery.collect_pytest_items_with_skips",
        lambda targets, pytest_args, *, env=None: (
            [  # type: ignore[arg-type]
                CollectedPytestItem(
                    nodeid=f"{target}::test_one",
                    file_path=str(target),
                    markers=["subprocess_per_test"],
                ),
                CollectedPytestItem(
                    nodeid=f"{target}::test_two",
                    file_path=str(target),
                    markers=["subprocess_per_test"],
                ),
            ],
            [],
        ),
    )

    units = discover_auto_isolation_units(
        [str(target)],
        tmp_path / "unused",
        pytest_args=["--p11-module", "/tmp/module.so"],
    )

    assert units == [f"{target}::test_one", f"{target}::test_two"]


def test_absolute_nodeid_pins_path_part_to_file_key() -> None:
    # rootdir-relative / slash-less path part is replaced by the absolute file key;
    # the test part (after ::) is preserved verbatim.
    assert (
        _absolute_nodeid("/abs/test_x.py", "rel/test_x.py::TestC::test_m")
        == "/abs/test_x.py::TestC::test_m"
    )
    assert _absolute_nodeid("/abs/test_x.py", "home/u/test_x.py") == "/abs/test_x.py"


def test_discover_auto_isolation_units_pins_absolute_nodeid_for_rootdir_mismatch(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # Regression: when an installed package is run with a stray absolute path on
    # the pytest command line, pytest's rootdir can settle on '/', so collected
    # nodeids come out slash-less (e.g. 'home/user/.../test_demo.py::test_one')
    # while file_path stays absolute. The per-test expansion must pin the unit to
    # the absolute file path so it is runnable and passes the expansion guard
    # (previously this raised "subprocess_per_test file was not expanded").
    target = tmp_path / "test_demo.py"
    target.write_text("def test_one():\n    assert True\n", encoding="utf-8")
    rootdir_relative_nodeid = f"{str(target).lstrip('/')}::test_one"
    monkeypatch.setattr(
        "pkcs11_check.core._unit_discovery.collect_pytest_items_with_skips",
        lambda targets, pytest_args, *, env=None: (
            [  # type: ignore[arg-type]
                CollectedPytestItem(
                    nodeid=rootdir_relative_nodeid,
                    file_path=str(target),
                    markers=["subprocess_per_test"],
                ),
            ],
            [],
        ),
    )

    # Must not raise (validate runs inside) and must pin to the absolute path.
    units = discover_auto_isolation_units(
        [str(target)],
        tmp_path / "unused",
        pytest_args=["--p11-module", "/tmp/module.so", "--p11-manifest", "/tmp/m.json"],
    )

    assert units == [f"{normalize_policy_file_key(str(target))}::test_one"]


def test_validate_subprocess_per_test_expansion_rejects_file_unit(tmp_path: Path) -> None:
    target = tmp_path / "test_marked.py"
    target.write_text("def test_one():\n    assert True\n", encoding="utf-8")
    collected = [
        CollectedPytestItem(
            nodeid=f"{target}::test_one",
            file_path=str(target),
            markers=["subprocess_per_test"],
        )
    ]

    with pytest.raises(ValueError, match="subprocess_per_test file was not expanded"):
        validate_subprocess_per_test_expansion([str(target)], collected)


def test_discover_auto_isolation_units_expands_policy_promoted_files(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    module = tmp_path / "module.so"
    module.write_text("", encoding="utf-8")
    target = tmp_path / "test_demo.py"
    target.write_text("def test_one():\n    assert True\n", encoding="utf-8")
    policy_file = tmp_path / "policy.json"
    fingerprint = build_policy_fingerprint(["--p11-module", str(module)])
    save_isolation_policy(
        policy_file,
        {
            fingerprint: BackendIsolationPolicy(
                fingerprint=fingerprint,
                promoted_files=[normalize_policy_file_key(str(target))],
                crashed_tests=[],
            )
        },
    )

    monkeypatch.setattr(
        "pkcs11_check.core._unit_discovery.collect_pytest_items_with_skips",
        lambda targets, pytest_args, *, env=None: (
            [  # type: ignore[arg-type]
                CollectedPytestItem(nodeid=f"{target}::test_one", file_path=str(target), markers=[])
            ],
            [],
        ),
    )

    units = discover_auto_isolation_units(
        [str(target)],
        tmp_path / "unused",
        pytest_args=["--p11-module", str(module)],
        policy_file=policy_file,
    )

    assert units == [f"{target}::test_one"]


def test_discover_auto_isolation_units_preserves_nodeid_for_subprocess_file(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    target = tmp_path / "test_demo.py"
    target.write_text("def test_case():\n    assert True\n", encoding="utf-8")
    monkeypatch.setattr(
        "pkcs11_check.core._unit_discovery.collect_pytest_items_with_skips",
        lambda targets, pytest_args, *, env=None: (
            [  # type: ignore[arg-type]
                CollectedPytestItem(
                    nodeid=f"{target}::test_case",
                    file_path=str(target),
                    markers=["subprocess"],
                )
            ],
            [],
        ),
    )

    units = discover_auto_isolation_units(
        [f"{target}::test_case"],
        tmp_path / "unused",
        pytest_args=["--p11-module", "/tmp/module.so"],
    )

    assert units == [f"{target}::test_case"]


def test_discover_auto_isolation_units_keeps_bare_subprocess_file(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    target = tmp_path / "test_demo.py"
    target.write_text("def test_case():\n    assert True\n", encoding="utf-8")
    monkeypatch.setattr(
        "pkcs11_check.core._unit_discovery.collect_pytest_items_with_skips",
        lambda targets, pytest_args, *, env=None: (
            [  # type: ignore[arg-type]
                CollectedPytestItem(
                    nodeid=f"{target}::test_case",
                    file_path=str(target),
                    markers=["subprocess"],
                )
            ],
            [],
        ),
    )

    units = discover_auto_isolation_units(
        [str(target)],
        tmp_path / "unused",
        pytest_args=["--p11-module", "/tmp/module.so"],
    )

    assert units == [str(target)]


def test_discover_auto_isolation_units_falls_back_to_nodeid_collection_when_metadata_missing(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    module = tmp_path / "module.so"
    module.write_text("", encoding="utf-8")
    target = tmp_path / "test_demo.py"
    target.write_text("def test_case():\n    assert True\n", encoding="utf-8")
    policy_file = tmp_path / "policy.json"
    fingerprint = build_policy_fingerprint(["--p11-module", str(module)])
    save_isolation_policy(
        policy_file,
        {
            fingerprint: BackendIsolationPolicy(
                fingerprint=fingerprint,
                promoted_files=[normalize_policy_file_key(str(target))],
                crashed_tests=[],
            )
        },
    )
    monkeypatch.setattr(
        "pkcs11_check.core._unit_discovery.collect_pytest_items_with_skips",
        lambda targets, pytest_args, *, env=None: ([], []),  # type: ignore[arg-type]
    )
    monkeypatch.setattr(
        "pkcs11_check.core._unit_discovery.discover_pytest_units",
        lambda targets, default_root, *, granularity, pytest_args=None, env=None: (  # type: ignore[arg-type]
            [f"{target}::test_case"] if granularity == "test" else list(targets)
        ),
    )

    units = discover_auto_isolation_units(
        [str(target)],
        tmp_path / "unused",
        pytest_args=["--p11-module", str(module)],
        policy_file=policy_file,
    )

    assert units == [f"{target}::test_case"]


def test_state_round_trip(tmp_path: Path) -> None:
    state_file = tmp_path / "state.json"
    # The durable resume state is units + fingerprint + results. Report records
    # are NOT round-tripped through state.json (they are persisted as per-unit
    # shards); see test_save_run_state_does_not_embed_report_records.
    state = FileRunState(
        units=["test_a.py", "test_b.py"],
        fingerprint="abc123",
        results=[FileRunResult("test_a.py", "passed", 0, 1.2)],
        counters_dir=str(tmp_path / "counters"),
        module_snapshot={"path": str(tmp_path / "module.so"), "sha256": "ab" * 32},
    )

    save_run_state(state_file, state)
    loaded = load_run_state(state_file)

    assert loaded == state
    assert loaded is not None
    assert loaded.process_observations_complete is True


def test_zero_units_resume_does_not_backfill_module_snapshot(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """B1/R5-F2: the unverified zero-units branch stamps no module identity."""
    module = tmp_path / "module.so"
    module.write_bytes(b"provider-bytes")
    state_file = tmp_path / "state.json"
    save_run_state(
        state_file,
        FileRunState(units=["a.py"], fingerprint="legacy", results=[]),
    )
    counters_root = tmp_path / "counters"
    counters_root.mkdir()
    monkeypatch.setenv(file_runner_mod.COUNTERS_DIR_ENV, str(counters_root))
    saved_active = file_runner_mod._ACTIVE_COUNTERS_DIR
    try:
        code = run_isolated_pytest_units(
            [],
            ["--p11-module", str(module)],
            timeout=12,
            state_file=state_file,
            policy_file=None,
            report_config=None,
            resume=True,
            stop_on_failure=False,
            console=Console(file=StringIO(), force_terminal=False),
        )
    finally:
        file_runner_mod._ACTIVE_COUNTERS_DIR = saved_active
    assert code == file_runner_mod._NO_TESTS_COLLECTED_EXIT
    loaded = load_run_state(state_file)
    assert loaded is not None
    # The durability setup saved (the counters dir landed), but no module
    # identity was stamped: with zero units the mismatch check never runs,
    # so there is nothing verified to stamp.
    assert loaded.counters_dir == str(counters_root)
    assert loaded.module_snapshot is None


def test_legacy_state_result_defaults_to_verified_completion(tmp_path: Path) -> None:
    state_file = tmp_path / "state.json"
    state_file.write_text(
        json.dumps(
            {
                "units": ["test_a.py"],
                "fingerprint": "abc123",
                "results": [
                    {"target": "test_a.py", "status": "passed", "returncode": 0, "duration_s": 0.1}
                ],
            }
        ),
        encoding="utf-8",
    )

    loaded = load_run_state(state_file)

    assert loaded is not None
    assert loaded.results[0].completion_verified is True


@pytest.mark.parametrize("returncode", [2, 3, 4])
def test_legacy_state_harness_exit_is_unverified_without_field(
    tmp_path: Path, returncode: int
) -> None:
    state_file = tmp_path / "state.json"
    state_file.write_text(
        json.dumps(
            {
                "units": ["test_a.py"],
                "fingerprint": "abc123",
                "results": [
                    {
                        "target": "test_a.py",
                        "status": "failed",
                        "returncode": returncode,
                        "duration_s": 0.1,
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    loaded = load_run_state(state_file)

    assert loaded is not None
    assert loaded.results[0].completion_verified is False


def test_runner_stops_when_fresh_reset_refuses(
    tmp_path: Path,
) -> None:
    """#88R44-[C]r6: the runner fails fast when reset refuses, state intact.

    Codex R6: the reset helper returned the same None on refusal
    and success, so the runner overwrote the state file even with
    zero units. Refusal must propagate: exit 2, nothing runs,
    the state file keeps its bytes.
    """
    import warnings

    state_file = tmp_path / "state.json"
    state_file.write_text('{"old": true}', encoding="utf-8")
    candidate = tmp_path / "state.json.counters.aaaaaaaa"
    (candidate / "registrations").mkdir(parents=True)
    token = file_runner_mod.try_acquire_barrier_lock(candidate)
    assert token is not None, "the test holds the rival lock (premise)"
    try:
        with warnings.catch_warnings(record=True) as seen:
            warnings.simplefilter("always")
            code = run_isolated_pytest_units(
                [],
                [],
                timeout=12,
                state_file=state_file,
                policy_file=None,
                report_config=None,
                resume=False,
                stop_on_failure=False,
                console=Console(file=StringIO(), force_terminal=False),
            )
    finally:
        file_runner_mod.release_barrier_lock(token)
    assert code == 2, "refusal is a setup error"
    assert state_file.read_text(encoding="utf-8") == '{"old": true}', "state untouched"
    texts = [str(found.message) for found in seen]
    assert any("fresh reset refused" in text for text in texts), texts


def test_runner_fault_refusal_verdict_is_cause_neutral(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """#88R44-[C]r6 (Claude-1): the refusal verdict never blames a phantom barrier.

    A lock fault refuses exactly like contention, so the runner's
    verdict must not claim a live barrier holds the root: it points
    at the warning (which names the cause + exit) and reports the
    setup error with the state intact.
    """
    import warnings

    def _faulted_acquire(candidate: Any) -> Any:
        raise OSError("EACCES: permission denied")

    state_file = tmp_path / "state.json"
    state_file.write_text('{"old": true}', encoding="utf-8")
    candidate = tmp_path / "state.json.counters.aaaaaaaa"
    (candidate / "registrations").mkdir(parents=True)
    monkeypatch.setattr(file_runner_mod, "try_acquire_barrier_lock", _faulted_acquire)
    stream = StringIO()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        code = run_isolated_pytest_units(
            [],
            [],
            timeout=12,
            state_file=state_file,
            policy_file=None,
            report_config=None,
            resume=False,
            stop_on_failure=False,
            console=Console(file=stream, force_terminal=False),
        )
    assert code == 2, "refusal is a setup error"
    assert state_file.read_text(encoding="utf-8") == '{"old": true}', "state untouched"
    assert "see the warning above" in stream.getvalue(), "verdict points at the cause"
    assert "live barrier" not in stream.getvalue(), "no phantom barrier blamed"


def test_barrier_gate_carries_lock_fault(tmp_path: Path) -> None:
    """#88R44-[C]r11: the gate distinguishes fault from contention.

    Codex R11: the gate swallowed the lock OSError into a bare
    False, so both callers blamed a live rival for filesystem
    faults. The gate now yields (admitted, fault): contention
    yields (False, None), a lock fault yields (False, exc).
    Fault shape mirrors the repro (a directory at the lock path).
    """
    root = tmp_path / "counters"
    root.mkdir()
    (tmp_path / "counters.lock").mkdir()
    with file_runner_mod._barrier_gate(root) as (admitted, fault):
        assert admitted is False, "the fault does not admit"
        assert isinstance(fault, OSError), "the fault is carried"
    assert "counters.lock" in str(fault), "the path is named"


def test_retire_voice_names_lock_fault(tmp_path: Path) -> None:
    """#88R44-[C]r11: retirement blames the fault, not a phantom rival."""
    import warnings

    from pkcs11_check.core._counters_durability import BARRIER_STAGING_FILENAME

    root = tmp_path / "counters"
    root.mkdir()
    (tmp_path / "counters.lock").mkdir()
    staging = root / BARRIER_STAGING_FILENAME
    staging.write_text('{"staged": true}', encoding="utf-8")
    stat = staging.stat()
    # Matching generation (R13 Minor): with an empty plan the retire
    # path blocks deletion independently, so only a matching gen
    # proves the LOCK FAULT is what protects the staged bytes.
    plan = {"staging_gen": (stat.st_dev, stat.st_ino, stat.st_mtime_ns, stat.st_size)}
    with warnings.catch_warnings(record=True) as seen:
        warnings.simplefilter("always")
        file_runner_mod._retire_converged_barrier_staging(root, plan)
    texts = [str(found.message) for found in seen]
    assert any("lock fault" in text for text in texts), texts
    assert not any("live rival" in text for text in texts), texts
    assert staging.read_text(encoding="utf-8") == '{"staged": true}', "staging survives"


def test_engage_voice_names_lock_fault(tmp_path: Path) -> None:
    """#88R44-[C]r11: fresh engage blames the fault, not a phantom barrier."""
    import warnings

    from pkcs11_check.core._counters_durability import (
        BARRIER_STAGING_FILENAME,
        SEAL_FILENAME,
    )
    from pkcs11_check.core._run_units import FileRunState

    root = tmp_path / "counters"
    root.mkdir()
    state_file = tmp_path / "state.json"
    state = FileRunState(units=["a.py"], fingerprint="fp", results=[], counters_dir=str(root))
    env = {file_runner_mod.COUNTERS_DIR_ENV: str(root)}
    (tmp_path / "counters.lock").mkdir()
    seal = root / SEAL_FILENAME
    seal.write_text('{"sealed": true}', encoding="utf-8")
    staging = root / BARRIER_STAGING_FILENAME
    staging.write_text('{"staged": true}', encoding="utf-8")
    saved_active = file_runner_mod._ACTIVE_COUNTERS_DIR
    try:
        with warnings.catch_warnings(record=True) as seen:
            warnings.simplefilter("always")
            pending = file_runner_mod._setup_counters_durability(
                state_file,
                state,
                ["a.py"],
                False,
                None,
                "R-fresh",
                env,
                None,
                Console(file=StringIO(), force_terminal=False),
            )
    finally:
        file_runner_mod._ACTIVE_COUNTERS_DIR = saved_active
    assert pending == ["a.py"], "engage skips loudly, setup proceeds"
    texts = [str(found.message) for found in seen]
    assert any("lock fault" in text for text in texts), texts
    assert not any("a resume barrier holds" in text for text in texts), texts
    assert seal.read_text(encoding="utf-8") == '{"sealed": true}', "seal survives"
    assert staging.read_text(encoding="utf-8") == '{"staged": true}', "staging survives"


def test_process_observations_survive_replacement_and_resume(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    target = tmp_path / "test_demo.py"
    confirmation_target = str(target.resolve())
    target.write_text("def test_case():\n    assert True\n", encoding="utf-8")
    pytest_args = ["--p11-module", "/tmp/module.so"]
    state_file = tmp_path / "state.json"
    console_out = StringIO()
    console = Console(file=console_out, force_terminal=False)

    def fake_run(
        cmd: list[str], *, env: dict[str, str] | None = None, timeout: int = 0
    ) -> tuple[int, str, str, dict[str, object]]:
        del env, timeout
        rc = -11 if not calls else 0
        calls.append(cmd[3])
        return rc, "", "", build_process_observation(cmd[3], "unit", 0, rc)

    calls: list[str] = []
    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)
    monkeypatch.setattr(
        file_runner_mod,
        "_analyze_report_jsonl",
        lambda _path: (
            {"counts": file_runner_mod._empty_counts(), "tests": []},
            "culprit",
            [],
            None,
        ),
    )

    assert (
        run_isolated_pytest_units(
            [str(target)],
            pytest_args,
            timeout=12,
            state_file=state_file,
            policy_file=None,
            report_config=None,
            resume=False,
            stop_on_failure=False,
            console=console,
            granularity="mixed",
        )
        == 1
    )

    resumed = load_run_state(state_file)
    assert resumed is not None
    assert [item["role"] for item in resumed.process_observations] == [
        "unit",
        "confirmation",
        "retry",
    ]
    assert resumed.process_observations[0]["attempt"] == 0

    resumed.results[0] = FileRunResult(str(target), "passed", 0, 0.1)
    save_run_state(state_file, resumed)
    # Task 3 exit rule: the resumed unit carries harness-error incompleteness
    # (the fake analyzer yields no SessionFinish), so the rich path now
    # surfaces the same exit 1 the JSON path reports for this fixture.
    # The crash of the first run stays a finding next to it, whatever the
    # saved unit status says.
    assert (
        run_isolated_pytest_units(
            [str(target)],
            pytest_args,
            timeout=12,
            state_file=state_file,
            policy_file=None,
            report_config=None,
            resume=True,
            stop_on_failure=False,
            console=console,
            granularity="mixed",
        )
        == 1
    )
    # Also a run with a finding says that it is incomplete.
    flat = " ".join(console_out.getvalue().split())
    assert flat.count("INCOMPLETE reported units are incomplete: test_demo.py") == 2
    assert "durable isolated state is not green" in flat
    assert load_run_state(state_file).process_observations == resumed.process_observations  # type: ignore[union-attr]
    assert calls == [str(target), confirmation_target, str(target)]


def test_resume_hydrates_incomplete_process_history_before_outer_run(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    old_zero = build_process_observation("old.py", "unit", 0, 0)
    old_one = dict(old_zero, attempt=1, termination={**old_zero["termination"], "raw_code": -11})
    units = ["old.py", "new.py"]
    module = tmp_path / "module.so"
    module.write_bytes(b"provider-bytes")
    pytest_args = ["--p11-module", str(module)]
    state_file = tmp_path / "state.json"
    report_path = tmp_path / "report.jsonl"
    fingerprint = build_state_fingerprint(units, pytest_args, os.environ.copy())
    state_file.write_text(
        json.dumps(
            {
                "units": units,
                "fingerprint": fingerprint,
                "results": [FileRunResult("old.py", "passed", 0, 0.1).__dict__],
                "process_observations": [old_zero],
                "process_observations_complete": False,
            }
        ),
        encoding="utf-8",
    )
    report_path.write_text(
        "".join(
            json.dumps({"$report_type": "ProcessReport", "target": "old.py", "observation": item})
            + "\n"
            for item in (old_zero, old_one, old_zero)
        ),
        encoding="utf-8",
    )

    _write_unit_report_record_cache(state_file, "old.py", [_SESSION_ENDED])
    observed_complete: list[bool] = []

    def fake_run(
        cmd: list[str], *, env: dict[str, str] | None = None, timeout: int = 0
    ) -> tuple[int, str, str, dict[str, object]]:
        del env, timeout
        loaded = load_run_state(state_file)
        assert loaded is not None
        observed_complete.append(loaded.process_observations_complete)
        return 0, "", "", build_process_observation(cmd[3], "unit", 0, 0)

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)
    monkeypatch.setattr(
        file_runner_mod,
        "_analyze_report_jsonl",
        lambda _path, **_kwargs: (
            {"counts": file_runner_mod._empty_counts(), "tests": []},
            None,
            [],
            0,
        ),
    )

    assert (
        run_isolated_pytest_units(
            units,
            pytest_args,
            timeout=12,
            state_file=state_file,
            policy_file=None,
            report_config=IsolatedReportConfig(
                "json", tmp_path / "results.json", jsonl_path=report_path
            ),
            resume=True,
            stop_on_failure=False,
            console=Console(file=StringIO(), force_terminal=False),
            granularity="file",
        )
        == 0
    )

    saved = load_run_state(state_file)
    assert saved is not None
    assert observed_complete == [True]
    assert saved.process_observations_complete is True
    # B1/C11: the accepted resume backfills the module snapshot onto the
    # legacy state (which was planted without one), so the next early
    # failure can verify instead of merging blind.
    assert saved.module_snapshot == file_runner_mod._path_snapshot(str(module))
    assert [(item["target"], item["attempt"]) for item in saved.process_observations] == [
        ("old.py", 0),
        ("old.py", 1),
        ("new.py", 0),
    ]


def test_resume_marks_incomplete_process_state_complete_without_prior_jsonl(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    old = build_process_observation("old.py", "unit", 7, 0)
    units = ["old.py", "new.py"]
    pytest_args = ["--p11-module", "/tmp/module.so"]
    state_file = tmp_path / "state.json"
    fingerprint = build_state_fingerprint(units, pytest_args, os.environ.copy())
    state_file.write_text(
        json.dumps(
            {
                "units": units,
                "fingerprint": fingerprint,
                "results": [FileRunResult("old.py", "passed", 0, 0.1).__dict__],
                "process_observations": [old],
                "process_observations_complete": False,
            }
        ),
        encoding="utf-8",
    )
    observed: list[list[int]] = []

    _write_unit_report_record_cache(state_file, "old.py", [_SESSION_ENDED])

    def fake_run(
        cmd: list[str], *, env: dict[str, str] | None = None, timeout: int = 0
    ) -> tuple[int, str, str, dict[str, object]]:
        del env, timeout
        loaded = load_run_state(state_file)
        assert loaded is not None
        observed.append([int(item["attempt"]) for item in loaded.process_observations])
        return 0, "", "", build_process_observation(cmd[3], "unit", 0, 0)

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)
    monkeypatch.setattr(
        file_runner_mod,
        "_analyze_report_jsonl",
        lambda _path, **_kwargs: (
            {"counts": file_runner_mod._empty_counts(), "tests": []},
            None,
            [],
            0,
        ),
    )

    assert (
        run_isolated_pytest_units(
            units,
            pytest_args,
            timeout=12,
            state_file=state_file,
            policy_file=None,
            report_config=IsolatedReportConfig(
                "json", tmp_path / "results.json", jsonl_path=tmp_path / "missing.jsonl"
            ),
            resume=True,
            stop_on_failure=False,
            console=Console(file=StringIO(), force_terminal=False),
            granularity="file",
        )
        == 0
    )

    saved = load_run_state(state_file)
    assert saved is not None
    assert observed == [[0]]
    assert saved.process_observations_complete is True


def test_process_observations_checkpoint_before_empty_escalation(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    target = tmp_path / "test_demo.py"
    target.write_text("def test_case():\n    assert True\n", encoding="utf-8")
    state_file = tmp_path / "state.json"
    calls: list[str] = []

    def fake_run(
        cmd: list[str], *, env: dict[str, str] | None = None, timeout: int = 0
    ) -> tuple[int, str, str, dict[str, object]]:
        del env, timeout
        calls.append(cmd[3])
        return (
            124,
            "",
            "",
            build_process_observation(cmd[3], "unit", 0, -9, platform="linux", timed_out=True),
        )

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)
    monkeypatch.setattr(
        file_runner_mod,
        "_analyze_report_jsonl",
        lambda _path: (
            {"counts": file_runner_mod._empty_counts(), "tests": []},
            "culprit",
            [],
            None,
        ),
    )
    monkeypatch.setattr(file_runner_mod, "_escalate_current_file", lambda **_kwargs: [])

    assert (
        run_isolated_pytest_units(
            [str(target)],
            ["--p11-module", "/tmp/module.so"],
            timeout=12,
            state_file=state_file,
            policy_file=None,
            report_config=None,
            resume=False,
            stop_on_failure=False,
            console=Console(file=StringIO(), force_terminal=False),
            granularity="mixed",
        )
        == 1
    )

    saved = load_run_state(state_file)
    assert saved is not None
    assert [item["role"] for item in saved.process_observations] == [
        "unit",
        "confirmation",
        "retry",
        "confirmation",
        "retry",
        "confirmation",
        "retry",
        "confirmation",
    ]
    assert [item["attempt"] for item in saved.process_observations] == [0, 0, 0, 1, 1, 2, 2, 3]
    assert len(calls) == 8


def test_old_or_malformed_process_observations_load_empty(tmp_path: Path) -> None:
    state_file = tmp_path / "state.json"
    state_file.write_text(
        json.dumps(
            {
                "units": ["test_a.py"],
                "fingerprint": "abc123",
                "results": [],
                "process_observations_complete": True,
            }
        ),
        encoding="utf-8",
    )

    loaded = load_run_state(state_file)

    assert loaded is not None
    assert loaded.process_observations == []
    assert loaded.process_observations_complete is False

    state_file.write_text(
        json.dumps(
            {
                "units": ["test_a.py"],
                "fingerprint": "abc123",
                "results": [],
                "process_observations": [
                    {"role": "unit"},
                    "not-an-object",
                    42,
                ],
            }
        ),
        encoding="utf-8",
    )
    loaded = load_run_state(state_file)
    assert loaded is not None
    assert loaded.process_observations == [{"role": "unit"}]
    assert loaded.process_observations_complete is False

    state_file.write_text(
        json.dumps(
            {
                "units": ["test_a.py"],
                "fingerprint": "abc123",
                "results": [],
                "process_observations": "bad",
            }
        ),
        encoding="utf-8",
    )
    loaded = load_run_state(state_file)
    assert loaded is not None
    assert loaded.process_observations == []
    assert loaded.process_observations_complete is False


def test_save_run_state_does_not_embed_report_records(tmp_path: Path) -> None:
    """Report records live in per-unit shards, never inline in state.json.

    Embedding ``report_records_by_unit`` in state.json previously made the
    per-unit ``save_run_state`` call O(n^2): the payload grew to hundreds of MB
    and was re-serialized once per completed unit (~14 min on a full bouncyhsm
    round) for data the end-of-run merge always reloads from the shards. Guard
    against regressing back to persisting the records inline.
    """
    state_file = tmp_path / "state.json"
    # A large in-memory record set that would balloon state.json if persisted.
    big_records = {
        f"unit_{i}.py": [
            {
                "$report_type": "TestReport",
                "nodeid": f"unit_{i}.py::t{j}",
                "when": "call",
                "outcome": "passed",
                "duration": 0.01,
            }
            for j in range(200)
        ]
        for i in range(50)
    }
    state = FileRunState(
        units=sorted(big_records),
        fingerprint="abc123",
        results=[FileRunResult(unit, "passed", 0, 0.1) for unit in sorted(big_records)],
        report_records_by_unit=big_records,
    )

    save_run_state(state_file, state)

    raw = json.loads(state_file.read_text(encoding="utf-8"))
    assert "report_records_by_unit" not in raw
    # The persisted file stays tiny even though the in-memory records are large.
    assert state_file.stat().st_size < 200_000

    # Durable resume fields still round-trip; records load back empty.
    loaded = load_run_state(state_file)
    assert loaded is not None
    assert loaded.units == state.units
    assert loaded.fingerprint == state.fingerprint
    assert loaded.results == state.results
    assert loaded.report_records_by_unit == {}


def test_save_run_state_creates_parent_directories(tmp_path: Path) -> None:
    state_file = tmp_path / "nested" / "state.json"
    state = FileRunState(units=["test_a.py"], fingerprint="abc123", results=[])

    save_run_state(state_file, state)

    assert state_file.exists()


def test_isolation_policy_round_trip(tmp_path: Path) -> None:
    policy_file = tmp_path / "policy.json"
    policy = BackendIsolationPolicy(
        fingerprint="abc123",
        promoted_files=["/tmp/test_demo.py"],
        crashed_tests=["/tmp/test_demo.py::test_case"],
    )

    save_isolation_policy(policy_file, {"abc123": policy})
    loaded = load_isolation_policy(policy_file)

    assert loaded == {"abc123": policy}


def test_a_full_disk_keeps_the_old_isolation_policy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Without it no later run with --isolation auto would start."""
    policy_file = tmp_path / "policy.json"
    old = BackendIsolationPolicy(fingerprint="abc123", promoted_files=["a.py"], crashed_tests=[])
    save_isolation_policy(policy_file, {"abc123": old})
    write = Path.write_text

    def full(self: Path, data: str, *args: Any, **kwargs: Any) -> int:
        write(self, data[:5], *args, **kwargs)
        raise OSError(errno.ENOSPC, "No space left on device")

    monkeypatch.setattr(Path, "write_text", full)
    console = Console(file=StringIO(), width=200)
    escalation_mod._promote_crashing_unit(policy_file, [], {}, "b.py", "file", "crashed", console)
    monkeypatch.undo()
    assert load_isolation_policy(policy_file) == {"abc123": old}
    assert isinstance(console.file, StringIO)
    assert "No space left on device" in console.file.getvalue()


def test_units_remaining_for_resume_without_state_runs_everything() -> None:
    units = ["test_a.py", "test_b.py"]

    assert units_remaining_for_resume(units, None) == units


@pytest.mark.parametrize("status", [*UNIT_STATUS_PRIORITY, "unknown"], ids=str)
@pytest.mark.parametrize("completion_verified", [True, False])
def test_units_remaining_for_resume_skips_every_attempted_status(
    status: str, completion_verified: bool
) -> None:
    units = ["test_a.py", "test_b.py"]
    state = FileRunState(
        units=units,
        fingerprint="abc123",
        results=[
            FileRunResult("test_a.py", status, 1, 0.1, completion_verified=completion_verified)
        ],
    )

    assert units_remaining_for_resume(units, state) == ["test_b.py"]


#: How the saved records of a finished file end. Without this line they count as cut.
_SESSION_ENDED = {"$report_type": "SessionFinish", "exitstatus": 0}


def _unit_marker(unit: str) -> str:
    return json.dumps(report_records_mod._isolated_unit_report(unit, 0))


def _write_session_report(
    cmd: list[str],
    *,
    include_finish: bool = True,
    finish: object = 0,
    include_teardown: bool = True,
) -> None:
    if "--report-log" not in cmd:
        return
    report_path = Path(cmd[cmd.index("--report-log") + 1])
    target = cmd[3]
    records: list[dict[str, object]] = [
        {"$report_type": "SessionStart"},
        {
            "$report_type": "TestReport",
            "nodeid": f"{target}::test_case",
            "when": "setup",
            "outcome": "passed",
        },
        {
            "$report_type": "TestReport",
            "nodeid": f"{target}::test_case",
            "when": "call",
            "outcome": "passed",
        },
    ]
    if include_teardown:
        records.append(
            {
                "$report_type": "TestReport",
                "nodeid": f"{target}::test_case",
                "when": "teardown",
                "outcome": "passed",
            }
        )
    if include_finish:
        records.append({"$report_type": "SessionFinish", "exitstatus": finish})
    report_path.write_text(
        "".join(json.dumps(record) + "\n" for record in records), encoding="utf-8"
    )


def _session_bookends(lines: list[str], *, exitstatus: int = 0) -> list[str]:
    return [
        json.dumps({"$report_type": "SessionStart"}),
        *lines,
        json.dumps({"$report_type": "SessionFinish", "exitstatus": exitstatus}),
    ]


@pytest.mark.parametrize(
    ("returncode", "include_finish", "finish", "completion_verified", "expected_exit"),
    [
        (1, False, 0, False, 1),
        (5, False, 0, False, 1),
        (0, True, 0, True, 0),
        (1, True, 1, True, 1),
        (5, True, 5, True, 0),
        (1, True, 0, False, 1),
        (0, True, "0", False, 1),
    ],
)
def test_normal_exit_completion_matches_subprocess_status(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    returncode: int,
    include_finish: bool,
    finish: object,
    completion_verified: bool,
    expected_exit: int,
) -> None:
    target = tmp_path / "test_demo.py"
    target.write_text("def test_case():\n    assert True\n", encoding="utf-8")
    state_path = tmp_path / "state.json"
    results_path = tmp_path / "results.json"
    report_path = tmp_path / "report.jsonl"
    calls: list[list[str]] = []

    def fake_run(cmd: list[str], **_: object) -> tuple[int, str, str]:
        calls.append(cmd)
        _write_session_report(cmd, include_finish=include_finish, finish=finish)
        return returncode, "captured stdout", "captured stderr"

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)
    console_output = StringIO()
    exit_code = run_isolated_pytest_units(
        [str(target)],
        ["--p11-module", "/tmp/module.so"],
        timeout=12,
        state_file=state_path,
        policy_file=tmp_path / "policy.json",
        report_config=IsolatedReportConfig("json", results_path, jsonl_path=report_path),
        resume=False,
        stop_on_failure=False,
        console=Console(file=console_output, force_terminal=False),
        granularity="file",
    )

    state = load_run_state(state_path)
    assert exit_code == expected_exit
    assert len(calls) == 1
    assert state is not None
    assert state.results[0].completion_verified is completion_verified
    assert state.results[0].returncode == returncode
    if completion_verified:
        assert "INCOMPLETE" not in console_output.getvalue()
    else:
        assert "INCOMPLETE" in console_output.getvalue()
        assert state.results[0].stdout == "captured stdout"


@pytest.mark.parametrize("returncode", [2, 3, 4])
def test_harness_returncodes_are_incomplete_and_public_two(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, returncode: int
) -> None:
    target = tmp_path / "test_harness.py"
    target.write_text("def test_case():\n    assert True\n", encoding="utf-8")
    state_path = tmp_path / "state.json"
    report_path = tmp_path / "report.jsonl"
    results_path = tmp_path / "results.json"

    def fake_run(cmd: list[str], **_: object) -> tuple[int, str, str]:
        report_path_arg = Path(cmd[cmd.index("--report-log") + 1])
        report_path_arg.write_text(
            "\n".join(
                [
                    json.dumps({"$report_type": "SessionStart"}),
                    _jsonl_line(
                        nodeid=f"{target}::test_case",
                        when="call",
                        outcome="passed",
                    ),
                    json.dumps({"$report_type": "SessionFinish", "exitstatus": returncode}),
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        return returncode, "harness stdout", "harness stderr"

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)
    exit_code = run_isolated_pytest_units(
        [str(target)],
        ["--p11-module", "/tmp/module.so"],
        timeout=12,
        state_file=state_path,
        policy_file=None,
        report_config=IsolatedReportConfig("json", results_path, jsonl_path=report_path),
        resume=False,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="test",
    )

    state = load_run_state(state_path)
    assert exit_code == 2
    assert state is not None
    assert state.results[0].returncode == returncode
    assert state.results[0].completion_verified is False
    payload = json.loads(results_path.read_text(encoding="utf-8"))
    assert payload["units"][0]["returncode"] == returncode
    assert payload["summary"]["failed"] == 0
    assert payload["summary"]["incomplete"] is True


def _abrupt_stream(target: Path, *, with_finish: bool, traceback: bool) -> str:
    lines = [
        json.dumps({"$report_type": "SessionStart"}),
        _jsonl_line(nodeid=f"{target}::test_case", when="call", outcome="passed"),
    ]
    if with_finish:
        lines.append(json.dumps({"$report_type": "SessionFinish", "exitstatus": 1}))
    return "\n".join(lines) + "\n"


@pytest.mark.parametrize("returncode", [0, 1, 5])
def test_module_self_termination_is_a_provider_crash_not_harness_error(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, returncode: int
) -> None:
    """A module exit() mid-run (test records present, no SessionFinish, no
    traceback) is a provider crash finding and must never be inferred as a
    harness defect. A C exit(0) skips SessionFinish exactly like exit(n), so a
    clean-looking 0 with test records but no finish is the same crash."""

    target = tmp_path / "test_abrupt.py"
    target.write_text("def test_case():\n    assert True\n", encoding="utf-8")
    state_path = tmp_path / "state.json"
    report_path = tmp_path / "report.jsonl"
    results_path = tmp_path / "results.json"

    def fake_run(cmd: list[str], **_: object) -> tuple[int, str, str]:
        report_path_arg = Path(cmd[cmd.index("--report-log") + 1])
        report_path_arg.write_text(
            _abrupt_stream(target, with_finish=False, traceback=False), encoding="utf-8"
        )
        return returncode, "module stdout", "module stderr"

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)
    exit_code = run_isolated_pytest_units(
        [str(target)],
        ["--p11-module", "/tmp/module.so"],
        timeout=12,
        state_file=state_path,
        policy_file=None,
        report_config=IsolatedReportConfig("json", results_path, jsonl_path=report_path),
        resume=False,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="test",
    )

    # A provider crash is a test failure at the public boundary (exit 1);
    # exit 2 stays reserved for harness-incomplete runs.
    assert exit_code == 1
    state = load_run_state(state_path)
    assert state is not None
    assert state.results[0].completion_verified is False
    records = [
        json.loads(line) for line in report_path.read_text(encoding="utf-8").splitlines() if line
    ]
    assert not [rec for rec in records if rec.get("$report_type") == "HarnessError"]
    classifications = [
        prop[1]
        for rec in records
        for prop in rec.get("user_properties", [])
        if isinstance(prop, (list, tuple)) and len(prop) == 2 and prop[0] == "pkcs11_classification"
    ]
    # The F11 extractor contract requires a LIST of classification dicts: a bare
    # dict is skipped and counted as a malformed property (round-0197 evidence),
    # so the crash occurrence never reaches rendered reports.
    assert len(classifications) == 1
    assert isinstance(classifications[0], list)
    assert len(classifications[0]) == 1
    assert classifications[0][0].get("reason") == "crash"
    malformed: list[str] = []
    occurrences = list(
        iter_classification_occurrences(
            records,
            on_malformed_marker=lambda: malformed.append("marker"),
            on_malformed_property=lambda: malformed.append("property"),
            on_malformed_entry=lambda: malformed.append("entry"),
        )
    )
    assert malformed == []
    assert len(occurrences) == 1
    assert occurrences[0].reason == "crash"
    assert occurrences[0].classification.get("outcome") == "fail"
    assert occurrences[0].classification.get("severity") == "HIGH"


@pytest.mark.parametrize("returncode", [1, 5])
def test_traceback_death_stays_harness_evidence(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, returncode: int
) -> None:
    """A Python-level death (traceback present) is never attributed to the
    provider, even with test records in the stream."""

    target = tmp_path / "test_traceback.py"
    target.write_text("def test_case():\n    assert True\n", encoding="utf-8")
    state_path = tmp_path / "state.json"
    report_path = tmp_path / "report.jsonl"
    results_path = tmp_path / "results.json"

    def fake_run(cmd: list[str], **_: object) -> tuple[int, str, str]:
        report_path_arg = Path(cmd[cmd.index("--report-log") + 1])
        report_path_arg.write_text(
            _abrupt_stream(target, with_finish=False, traceback=False), encoding="utf-8"
        )
        return returncode, "", "Traceback (most recent call last):\n  File pytest, line 1\nError"

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)
    run_isolated_pytest_units(
        [str(target)],
        ["--p11-module", "/tmp/module.so"],
        timeout=12,
        state_file=state_path,
        policy_file=None,
        report_config=IsolatedReportConfig("json", results_path, jsonl_path=report_path),
        resume=False,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="test",
    )
    records = [
        json.loads(line) for line in report_path.read_text(encoding="utf-8").splitlines() if line
    ]
    assert [rec for rec in records if rec.get("$report_type") == "HarnessError"]


def test_silent_death_before_any_record_stays_harness_evidence(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """An abrupt death before any test record cannot be attributed to the
    provider (it only loads inside test setup)."""

    target = tmp_path / "test_silent.py"
    target.write_text("def test_case():\n    assert True\n", encoding="utf-8")
    state_path = tmp_path / "state.json"
    report_path = tmp_path / "report.jsonl"
    results_path = tmp_path / "results.json"

    def fake_run(cmd: list[str], **_: object) -> tuple[int, str, str]:
        report_path_arg = Path(cmd[cmd.index("--report-log") + 1])
        report_path_arg.write_text(
            json.dumps({"$report_type": "SessionStart"}) + "\n", encoding="utf-8"
        )
        return 1, "", ""

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)
    run_isolated_pytest_units(
        [str(target)],
        ["--p11-module", "/tmp/module.so"],
        timeout=12,
        state_file=state_path,
        policy_file=None,
        report_config=IsolatedReportConfig("json", results_path, jsonl_path=report_path),
        resume=False,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="test",
    )
    records = [
        json.loads(line) for line in report_path.read_text(encoding="utf-8").splitlines() if line
    ]
    assert [rec for rec in records if rec.get("$report_type") == "HarnessError"]
    assert not [
        rec
        for rec in records
        if rec.get("$report_type") == "TestReport"
        and "abrupt-exit" in json.dumps(rec.get("user_properties", []))
    ]


def test_same_unit_provider_failure_wins_over_harness_exit(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    target = tmp_path / "test_provider.py"
    target.write_text("def test_case():\n    assert False\n", encoding="utf-8")
    state_path = tmp_path / "state.json"
    report_path = tmp_path / "report.jsonl"
    results_path = tmp_path / "results.json"

    def fake_run(cmd: list[str], **_: object) -> tuple[int, str, str]:
        report_path_arg = Path(cmd[cmd.index("--report-log") + 1])
        report_path_arg.write_text(
            "\n".join(
                [
                    json.dumps({"$report_type": "SessionStart"}),
                    _jsonl_line(
                        nodeid=f"{target}::test_case",
                        when="call",
                        outcome="failed",
                        longrepr="provider failure",
                    ),
                    json.dumps({"$report_type": "SessionFinish", "exitstatus": 2}),
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        return 2, "late pytest harness error", ""

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)
    exit_code = run_isolated_pytest_units(
        [str(target)],
        ["--p11-module", "/tmp/module.so"],
        timeout=12,
        state_file=state_path,
        policy_file=None,
        report_config=IsolatedReportConfig("json", results_path, jsonl_path=report_path),
        resume=False,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="file",
    )

    assert exit_code == 1
    payload = json.loads(results_path.read_text(encoding="utf-8"))
    assert payload["summary"]["failed"] == 1
    assert payload["summary"]["error"] == 1
    assert payload["summary"]["incomplete"] is True


@pytest.mark.parametrize("output_format", ["json", "junit"])
def test_failed_unit_with_empty_reportlog_gets_one_harness_error(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, output_format: str
) -> None:
    target = tmp_path / "test_benchmark.py"
    target.write_text("def test_case():\n    assert True\n", encoding="utf-8")
    state_path = tmp_path / "state.json"
    results_path = tmp_path / ("results.json" if output_format == "json" else "results.xml")
    report_path = tmp_path / "report.jsonl"

    def fake_run(cmd: list[str], **_: object) -> tuple[int, str, str]:
        report_path_arg = Path(cmd[cmd.index("--report-log") + 1])
        report_path_arg.write_text("", encoding="utf-8")
        return 1, "pytest stdout diagnostic", "pytest stderr diagnostic"

    real_save_run_state = file_runner_mod.save_run_state
    cache_dir = state_path.parent / f".{state_path.name}.report-records"

    def observing_save_run_state(path: Path, state: FileRunState) -> None:
        if any(result.target == str(target) for result in state.results):
            assert list(cache_dir.glob("*.jsonl")), "cache must precede attempted-unit state"
        real_save_run_state(path, state)

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)
    monkeypatch.setattr(file_runner_mod, "save_run_state", observing_save_run_state)
    exit_code = run_isolated_pytest_units(
        [str(target)],
        ["--p11-module", "/tmp/module.so"],
        timeout=12,
        state_file=state_path,
        policy_file=tmp_path / "policy.json",
        report_config=IsolatedReportConfig(
            output_format,
            results_path,
            jsonl_path=report_path if output_format == "json" else None,
        ),
        resume=False,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="file",
    )

    assert exit_code == 1
    if output_format == "json":
        records = [
            json.loads(line) for line in report_path.read_text(encoding="utf-8").splitlines()
        ]
        harness = [record for record in records if record["$report_type"] == "HarnessError"]
        assert len(harness) == 1
        assert harness[0]["returncode"] == 1
        assert harness[0]["completion_verified"] is False
        diagnostic = harness[0]["longrepr"]
        assert "pytest stderr diagnostic" in diagnostic
        payload = json.loads(results_path.read_text(encoding="utf-8"))
        assert payload["summary"]["error"] == 1
        assert payload["summary"]["incomplete"] is True
        assert payload["units"][0]["incomplete"] is True
        assert payload["units"][0]["tests"][0]["outcome"] == "error"
    else:
        junit = results_path.read_text(encoding="utf-8")
        # One error for the unit, and one that names the test without a result.
        errors = {
            str(case.get("name")): [str(error.get("message")) for error in case.iter("error")]
            for case in ET.fromstring(junit).iter("testcase")
        }
        assert [len(messages) for messages in errors.values()] == [1, 1]
        assert "test_benchmark.py::test_case" in errors["<run>"][0]
        assert 'type="incomplete"' in junit
        assert "pytest stderr diagnostic" in junit


def test_rootdir_relative_provider_failure_is_not_a_collection_error(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    target = (tmp_path / "test_provider.py").resolve()
    target.write_text("def test_case():\n    assert False\n", encoding="utf-8")
    root_relative = target.relative_to(target.anchor).as_posix()
    report_path = tmp_path / "report.jsonl"
    results_path = tmp_path / "results.json"

    def fake_run(cmd: list[str], **_: object) -> tuple[int, str, str]:
        report_path_arg = Path(cmd[cmd.index("--report-log") + 1])
        report_path_arg.write_text(
            "\n".join(
                [
                    json.dumps({"$report_type": "SessionStart"}),
                    _jsonl_line(
                        nodeid=f"{root_relative}::test_case",
                        when="call",
                        outcome="failed",
                        longrepr="provider failure",
                    ),
                    json.dumps({"$report_type": "SessionFinish", "exitstatus": 1}),
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        return 1, "provider failure", ""

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)
    exit_code = run_isolated_pytest_units(
        [str(target)],
        ["--p11-module", "/tmp/module.so"],
        timeout=12,
        state_file=tmp_path / "state.json",
        policy_file=None,
        report_config=IsolatedReportConfig("json", results_path, jsonl_path=report_path),
        resume=False,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="file",
    )

    assert exit_code == 1
    payload = json.loads(results_path.read_text(encoding="utf-8"))
    assert payload["summary"]["failed"] == 1
    assert payload["summary"]["error"] == 0
    assert payload["summary"]["incomplete"] is False
    records = [json.loads(line) for line in report_path.read_text(encoding="utf-8").splitlines()]
    assert not any(record.get("source") == "runner-fallback" for record in records)


@pytest.mark.parametrize("returncode", [2, 3, 4])
def test_harness_exit_with_test_report_keeps_explicit_harness_evidence(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, returncode: int
) -> None:
    target = tmp_path / "test_broken.py"
    target.write_text("def test_case():\n    assert True\n", encoding="utf-8")
    report_path = tmp_path / "report.jsonl"

    def fake_run(cmd: list[str], **_: object) -> tuple[int, str, str]:
        report_path_arg = Path(cmd[cmd.index("--report-log") + 1])
        report_path_arg.write_text(
            "\n".join(
                [
                    json.dumps({"$report_type": "SessionStart"}),
                    _jsonl_line(
                        nodeid=f"{target}::test_case",
                        when="call",
                        outcome="passed",
                    ),
                    json.dumps({"$report_type": "SessionFinish", "exitstatus": returncode}),
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        return returncode, "pytest harness error", ""

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)
    exit_code = run_isolated_pytest_units(
        [str(target)],
        ["--p11-module", "/tmp/module.so"],
        timeout=12,
        state_file=tmp_path / "state.json",
        policy_file=tmp_path / "policy.json",
        report_config=IsolatedReportConfig(
            "json", tmp_path / "results.json", jsonl_path=report_path
        ),
        resume=False,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="file",
    )

    assert exit_code == 2
    records = [json.loads(line) for line in report_path.read_text(encoding="utf-8").splitlines()]
    collects = [record for record in records if record["$report_type"] == "CollectReport"]
    assert not collects
    assert any(record["$report_type"] == "TestReport" for record in records)
    harness = [record for record in records if record["$report_type"] == "HarnessError"]
    assert len(harness) == 1
    assert harness[0]["returncode"] == returncode
    assert harness[0]["completion_verified"] is False


def test_resume_success_keeps_global_collection_failure_non_green_without_report(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    target = tmp_path / "test_demo.py"
    target.write_text("def test_case():\n    assert True\n", encoding="utf-8")
    state_path = tmp_path / "state.json"
    diagnostic = "previous plugin collection failed"
    sidecar = state_path.with_name(f"{state_path.name}.collection.jsonl")
    sidecar.write_text(
        json.dumps(
            {
                "$report_type": "CollectReport",
                "nodeid": "<collection>",
                "when": "collect",
                "outcome": "failed",
                "longrepr": diagnostic,
                "source": "runner-fallback",
            }
        )
        + "\n",
        encoding="utf-8",
    )

    def fake_run(cmd: list[str], **_: object) -> tuple[int, str, str]:
        _write_session_report(cmd)
        return 0, "", ""

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)
    console_output = StringIO()
    exit_code = run_isolated_pytest_units(
        [str(target)],
        ["--p11-module", "/tmp/module.so"],
        timeout=12,
        state_file=state_path,
        policy_file=None,
        report_config=None,
        resume=True,
        stop_on_failure=False,
        console=Console(file=console_output, force_terminal=False),
        granularity="file",
    )

    assert exit_code == 1
    assert diagnostic in console_output.getvalue()


def test_failed_unit_fallback_precedes_matching_session_finish(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    target = tmp_path / "test_config.py"
    target.write_text("def test_case():\n    assert True\n", encoding="utf-8")
    report_path = tmp_path / "report.jsonl"

    def fake_run(cmd: list[str], **_: object) -> tuple[int, str, str]:
        report_path_arg = Path(cmd[cmd.index("--report-log") + 1])
        report_path_arg.write_text(
            "\n".join(
                [
                    json.dumps({"$report_type": "SessionStart"}),
                    json.dumps({"$report_type": "SessionFinish", "exitstatus": 1}),
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        return 1, "stdout config diagnostic", "stderr config diagnostic"

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)
    exit_code = run_isolated_pytest_units(
        [str(target)],
        ["--p11-module", "/tmp/module.so"],
        timeout=12,
        state_file=tmp_path / "state.json",
        policy_file=tmp_path / "policy.json",
        report_config=IsolatedReportConfig(
            "json", tmp_path / "results.json", jsonl_path=report_path
        ),
        resume=False,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="file",
    )

    assert exit_code == 1
    records = [json.loads(line) for line in report_path.read_text(encoding="utf-8").splitlines()]
    report_types = [record["$report_type"] for record in records]
    assert report_types.index("CollectReport") < report_types.index("SessionFinish")
    collect = next(record for record in records if record["$report_type"] == "CollectReport")
    assert "stderr config diagnostic" in collect["longrepr"]
    assert "stdout config diagnostic" in collect["longrepr"]
    state = load_run_state(tmp_path / "state.json")
    assert state is not None
    assert state.results[0].completion_verified is True
    payload = json.loads((tmp_path / "results.json").read_text(encoding="utf-8"))
    assert payload["summary"]["error"] == 1
    assert payload["summary"]["incomplete"] is True
    assert payload["units"][0]["incomplete"] is True


def test_incomplete_normal_exit_does_not_promote_or_retry(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    target = tmp_path / "test_demo.py"
    target.write_text("def test_case():\n    assert True\n", encoding="utf-8")
    policy_path = tmp_path / "policy.json"
    calls = 0

    def fake_run(cmd: list[str], **_: object) -> tuple[int, str, str]:
        nonlocal calls
        calls += 1
        _write_session_report(cmd, include_finish=False)
        return 0, "", ""

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)
    exit_code = run_isolated_pytest_units(
        [str(target)],
        ["--p11-module", "/tmp/module.so"],
        timeout=12,
        state_file=tmp_path / "state.json",
        policy_file=policy_path,
        report_config=IsolatedReportConfig(
            "json", tmp_path / "results.json", jsonl_path=tmp_path / "report.jsonl"
        ),
        resume=False,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="file",
    )

    assert exit_code == 1
    assert calls == 1
    assert not policy_path.exists()


@pytest.mark.parametrize("output_format", ["json", "junit"])
def test_resume_preserves_unverified_pass_as_incomplete(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, output_format: str
) -> None:
    target = tmp_path / "test_demo.py"
    target.write_text("def test_case():\n    assert True\n", encoding="utf-8")
    state_path = tmp_path / "state.json"
    output_path = tmp_path / f"results.{output_format}"
    report_path = tmp_path / "report.jsonl"
    pytest_args = ["--p11-module", "/tmp/module.so"]
    calls: list[str] = []

    def fake_run(cmd: list[str], **_: object) -> tuple[int, str, str, dict[str, object]]:
        calls.append(cmd[3])
        _write_session_report(cmd, include_finish=False)
        return (
            0,
            "captured stdout",
            "captured stderr",
            build_process_observation(cmd[3], "unit", 0, 0),
        )

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)
    config = IsolatedReportConfig(
        output_format,
        output_path,
        jsonl_path=report_path if output_format == "json" else None,
    )
    first_exit = run_isolated_pytest_units(
        [str(target)],
        pytest_args,
        timeout=12,
        state_file=state_path,
        policy_file=None,
        report_config=config,
        resume=False,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="file",
    )
    first_state = load_run_state(state_path)
    assert first_exit == 1
    assert first_state is not None
    assert first_state.results == [
        FileRunResult(
            str(target),
            "passed",
            0,
            first_state.results[0].duration_s,
            stdout="captured stdout",
            stderr="captured stderr",
            completion_verified=False,
        )
    ]
    assert len(first_state.process_observations) == 1
    first_cache = _load_cached_report_records_by_unit(state_path, [str(target)])
    first_output = output_path.read_text(encoding="utf-8")
    if output_format == "json":
        first_payload = json.loads(first_output)
        assert first_payload["summary"]["incomplete"] is True
        assert first_payload["units"][0]["completion_verified"] is False
    else:
        assert 'type="incomplete"' in first_output

    monkeypatch.setattr(
        file_runner_mod,
        "_run_subprocess_tee",
        lambda *_args, **_kwargs: pytest.fail("an attempted unverified unit must not be rerun"),
    )
    second_exit = run_isolated_pytest_units(
        [str(target)],
        pytest_args,
        timeout=12,
        state_file=state_path,
        policy_file=None,
        report_config=config,
        resume=True,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="file",
    )

    second_state = load_run_state(state_path)
    assert second_exit == 1
    assert calls == [str(target)]
    assert second_state is not None
    assert second_state.results == first_state.results
    assert second_state.process_observations == first_state.process_observations
    assert _load_cached_report_records_by_unit(state_path, [str(target)]) == first_cache
    second_output = output_path.read_text(encoding="utf-8")
    if output_format == "json":
        second_payload = json.loads(second_output)
        assert second_payload["summary"]["incomplete"] is True
        assert second_payload["units"][0]["completion_verified"] is False
    else:
        assert 'type="incomplete"' in second_output


def test_timeout_retry_without_completion_stays_incomplete(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    target = tmp_path / "test_demo.py"
    target.write_text("def test_case():\n    assert True\n", encoding="utf-8")
    state_path = tmp_path / "state.json"
    calls = 0

    def fake_run(cmd: list[str], **_: object) -> tuple[int, str, str]:
        nonlocal calls
        calls += 1
        if calls == 1:
            _write_session_report(cmd)
            raise subprocess.TimeoutExpired(cmd, 12)
        _write_session_report(cmd, include_finish=False)
        return 0, "", ""

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)
    exit_code = run_isolated_pytest_units(
        [str(target)],
        ["--p11-module", "/tmp/module.so"],
        timeout=12,
        state_file=state_path,
        policy_file=None,
        report_config=IsolatedReportConfig(
            "json", tmp_path / "results.json", jsonl_path=tmp_path / "report.jsonl"
        ),
        resume=False,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="mixed",
    )

    state = load_run_state(state_path)
    assert exit_code == 1
    assert calls == 2
    assert state is not None
    assert state.results[0].completion_verified is False


def test_crash_retry_without_completion_stays_incomplete(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    target = tmp_path / "test_demo.py"
    target.write_text("def test_case():\n    assert True\n", encoding="utf-8")
    state_path = tmp_path / "state.json"
    calls = 0

    def fake_run(cmd: list[str], **_: object) -> tuple[int, str, str]:
        nonlocal calls
        calls += 1
        if calls == 1:
            _write_session_report(cmd, include_finish=False, include_teardown=False)
            return -11, "", ""
        if "--report-log" not in cmd:
            return 0, "", ""
        _write_session_report(cmd, include_finish=False)
        return 0, "", ""

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)
    exit_code = run_isolated_pytest_units(
        [str(target)],
        ["--p11-module", "/tmp/module.so"],
        timeout=12,
        state_file=state_path,
        policy_file=None,
        report_config=IsolatedReportConfig(
            "json", tmp_path / "results.json", jsonl_path=tmp_path / "report.jsonl"
        ),
        resume=False,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="mixed",
    )

    state = load_run_state(state_path)
    assert exit_code == 1
    assert calls == 3
    assert state is not None
    assert state.results[0].completion_verified is False


def test_units_remaining_for_resume_skips_attempted_crash_limited_unit() -> None:
    units = ["test_a.py::test_one", "test_a.py::test_two", "test_b.py"]
    state = FileRunState(
        units=units,
        fingerprint="abc123",
        results=[FileRunResult("test_a.py::test_two", "crash_limited", 0, 0.0)],
    )

    assert units_remaining_for_resume(units, state) == ["test_a.py::test_one", "test_b.py"]


def test_units_remaining_for_resume_skips_attempted_escalated_unit() -> None:
    units = ["test_a.py", "test_a.py::test_case", "test_b.py"]
    state = FileRunState(
        units=units,
        fingerprint="abc123",
        results=[FileRunResult("test_a.py", "escalated", -11, 0.1)],
    )

    assert units_remaining_for_resume(units, state) == ["test_a.py::test_case", "test_b.py"]


def test_final_resume_health_rejects_crash_limited_state() -> None:
    state = FileRunState(
        units=["test_a.py"],
        fingerprint="abc123",
        results=[FileRunResult("test_a.py", "crash_limited", 0, 0.1)],
    )

    assert file_runner_mod._final_state_exit_code(state, 0) == 1


def test_final_resume_health_rejects_escalated_trigger() -> None:
    state = FileRunState(
        units=["test_a.py", "test_a.py::test_case"],
        fingerprint="abc123",
        results=[
            FileRunResult("test_a.py", "escalated", -11, 0.1),
            FileRunResult("test_a.py::test_case", "passed", 0, 0.1),
        ],
    )

    assert file_runner_mod._final_state_exit_code(state, 0) == 1


def test_final_state_provider_finding_wins_existing_harness_exit() -> None:
    state = FileRunState(
        units=["provider.py", "collection.py"],
        fingerprint="abc123",
        results=[
            FileRunResult("provider.py", "failed", 1, 0.1),
            FileRunResult("collection.py", "failed", 2, 0.1, completion_verified=False),
        ],
    )

    assert file_runner_mod._final_state_exit_code(state, 2) == 1


# --- Task 3 slice 3d1: D1 exit rule ---


def _passed_state() -> FileRunState:
    return FileRunState(
        units=["x.py"],
        fingerprint="abc123",
        results=[FileRunResult("x.py", "passed", 0, 0.1)],
    )


def test_final_state_incomplete_units_exit_1() -> None:
    """Reported incompleteness flips a green reducer verdict to 1."""
    assert file_runner_mod._final_state_exit_code(_passed_state(), 0, None, True) == 1


def test_final_state_incomplete_preserves_harness_exit() -> None:
    """Incompleteness never downgrades harness codes (max-preserving)."""
    assert file_runner_mod._final_state_exit_code(_passed_state(), 2, None, True) == 2


def test_final_state_clean_report_stays_green() -> None:
    """No incompleteness, no findings: the reducer stays 0 (control)."""
    assert file_runner_mod._final_state_exit_code(_passed_state(), 0, None, False) == 0


def test_write_final_reports_reports_incomplete(tmp_path: Path) -> None:
    """Final-reports tuple carries the built summary's incomplete flag."""
    results_path = tmp_path / "results.json"
    details = {
        "x.py": {
            "counts": {"passed": 1},
            "tests": [{"nodeid": "x.py::test_ok", "outcome": "passed"}],
            "executions": [
                {
                    "target": "probe",
                    "role": "probe",
                    "attempt": 0,
                    "termination": {"kind": "signal", "raw_code": -11},
                    "parent_nodeid": "::test_x",
                }
            ],
        }
    }
    merged, reports_incomplete = file_runner_mod._write_final_reports(
        per_unit_details=details,
        report_config=IsolatedReportConfig(
            "json",
            results_path,
            jsonl_path=None,
            junit_path=None,
        ),
        state=_passed_state(),
        state_file=tmp_path / "state.json",
        collected_items=None,
        resume=False,
        executed_units=set(),
        provenance=None,
        parent_provenance_record={},
        console=Console(file=StringIO(), force_terminal=False),
    )
    assert reports_incomplete is True
    assert merged["x.py"]["executions"][0]["parent_nodeid"] == "::test_x"
    payload = json.loads(results_path.read_text(encoding="utf-8"))
    assert payload["summary"]["incomplete"] is True


def test_write_final_reports_none_config_probes_d1(tmp_path: Path) -> None:
    """Rich path (no report configured): the flag is probed, not defaulted."""
    details = {
        "x.py": {
            "counts": {"passed": 1},
            "tests": [{"nodeid": "x.py::test_ok", "outcome": "passed"}],
            "executions": [
                {
                    "target": "probe",
                    "role": "probe",
                    "attempt": 0,
                    "termination": {"kind": "signal", "raw_code": -11},
                    "parent_nodeid": "::test_x",
                }
            ],
        }
    }
    merged, reports_incomplete = file_runner_mod._write_final_reports(
        per_unit_details=details,
        report_config=None,
        state=_passed_state(),
        state_file=tmp_path / "state.json",
        collected_items=None,
        resume=False,
        executed_units=set(),
        provenance=None,
        parent_provenance_record={},
        console=Console(file=StringIO(), force_terminal=False),
    )
    assert reports_incomplete is True
    assert merged["x.py"]["executions"][0]["parent_nodeid"] == "::test_x"


def test_write_final_reports_none_config_sees_skipped_unit_d1(tmp_path: Path) -> None:
    """Rich resume-with-pending: prior units rebuild from record sources."""
    live = {
        "b.py": {
            "counts": {"passed": 1},
            "tests": [{"nodeid": "b.py::test_ok", "outcome": "passed"}],
        }
    }
    state = FileRunState(
        units=["a.py", "b.py"],
        fingerprint="abc123",
        results=[FileRunResult("a.py", "passed", 0, 0.1)],
        report_records_by_unit={
            "a.py": [
                {"$report_type": "SessionStart"},
                {
                    "$report_type": "TestReport",
                    "nodeid": "a.py::test_ok",
                    "when": "call",
                    "outcome": "passed",
                },
                {
                    "$report_type": "ProcessReport",
                    "target": "probe",
                    "observation": {
                        "target": "probe",
                        "role": "probe",
                        "attempt": 0,
                        "termination": {"kind": "signal", "raw_code": -11},
                        "parent_nodeid": "::test_y",
                    },
                },
                {"$report_type": "SessionFinish", "exitstatus": 0},
            ],
            "b.py": [
                {"$report_type": "SessionStart"},
                {
                    "$report_type": "TestReport",
                    "nodeid": "b.py::test_ok",
                    "when": "call",
                    "outcome": "passed",
                },
                {"$report_type": "SessionFinish", "exitstatus": 0},
            ],
        },
    )
    merged, reports_incomplete = file_runner_mod._write_final_reports(
        per_unit_details=live,
        report_config=None,
        state=state,
        state_file=tmp_path / "state.json",
        collected_items=None,
        resume=True,
        executed_units={"b.py"},
        provenance=None,
        parent_provenance_record={},
        console=Console(file=StringIO(), force_terminal=False),
    )
    assert reports_incomplete is True
    assert merged["a.py"]["executions"][0]["parent_nodeid"] == "::test_y"
    assert merged["b.py"]["counts"]["passed"] == 1


def test_write_final_reports_junit_reports_incomplete(tmp_path: Path) -> None:
    """JUnit arm: the in-memory probe flips the flag like the JSON arm."""
    report_path = tmp_path / "results.xml"
    details = {
        "x.py": {
            "counts": {"passed": 1},
            "tests": [{"nodeid": "x.py::test_ok", "outcome": "passed"}],
            "executions": [
                {
                    "target": "probe",
                    "role": "probe",
                    "attempt": 0,
                    "termination": {"kind": "signal", "raw_code": -11},
                    "parent_nodeid": "::test_x",
                }
            ],
        }
    }
    _, reports_incomplete = file_runner_mod._write_final_reports(
        per_unit_details=details,
        report_config=IsolatedReportConfig("junit", report_path),
        state=_passed_state(),
        state_file=tmp_path / "state.json",
        collected_items=None,
        resume=False,
        executed_units=set(),
        provenance=None,
        parent_provenance_record={},
        console=Console(file=StringIO(), force_terminal=False),
    )
    assert reports_incomplete is True
    assert report_path.exists()


def test_write_final_reports_clean_when_unreported(tmp_path: Path) -> None:
    """No report configured + clean details: the probe reads False (control)."""
    merged, reports_incomplete = file_runner_mod._write_final_reports(
        per_unit_details={},
        report_config=None,
        state=_passed_state(),
        state_file=tmp_path / "state.json",
        collected_items=None,
        resume=False,
        executed_units=set(),
        provenance=None,
        parent_provenance_record={},
        console=Console(file=StringIO(), force_terminal=False),
    )
    assert reports_incomplete is False
    assert merged == {}


@pytest.mark.parametrize("config_kind", ["json", "junit", "none"])
def test_no_pending_units_resume_with_incomplete_record_exits_1(
    tmp_path: Path, config_kind: str
) -> None:
    """Resume barrier: a recorded incomplete report refuses green."""
    console_out = StringIO()
    console = Console(file=console_out, force_terminal=False)
    results_path = (
        tmp_path / {"json": "results.json", "junit": "results.xml", "none": "unused"}[config_kind]
    )
    state = FileRunState(
        units=["a.py"],
        fingerprint="abc123",
        results=[FileRunResult("a.py", "passed", 0, 0.1)],
        report_records_by_unit={
            "a.py": [
                {"$report_type": "SessionStart"},
                {
                    "$report_type": "TestReport",
                    "nodeid": "a.py::test_ok",
                    "when": "call",
                    "outcome": "passed",
                },
                {
                    "$report_type": "ProcessReport",
                    "target": "probe",
                    "observation": {
                        "target": "probe",
                        "role": "probe",
                        "attempt": 0,
                        "termination": {"kind": "signal", "raw_code": -11},
                        "parent_nodeid": "::test_y",
                    },
                },
                {"$report_type": "SessionFinish", "exitstatus": 0},
            ]
        },
    )
    if config_kind == "json":
        report_config: IsolatedReportConfig | None = IsolatedReportConfig(
            "json", results_path, jsonl_path=None
        )
    elif config_kind == "junit":
        report_config = IsolatedReportConfig("junit", results_path)
    else:
        report_config = None
    code = file_runner_mod._exit_code_for_no_pending_units(
        state=state,
        state_file=tmp_path / "state.json",
        report_config=report_config,
        collected_items=None,
        units=["a.py"],
        resume=True,
        collection_failure_present=False,
        console=console,
        provenance=None,
        parent_provenance_record={},
    )
    assert code == 1
    if config_kind == "json":
        payload = json.loads(results_path.read_text(encoding="utf-8"))
        assert payload["summary"]["incomplete"] is True
    elif config_kind == "junit":
        assert results_path.exists()
    else:
        flat = " ".join(console_out.getvalue().split())
        assert "INCOMPLETE" in flat
        assert "reported units are incomplete" in flat


def test_final_state_all_empty_results_are_not_green() -> None:
    state = FileRunState(
        units=["empty.py"],
        fingerprint="abc123",
        results=[FileRunResult("empty.py", "empty", 5, 0.1)],
    )

    assert file_runner_mod._final_state_exit_code(state, 0) == 2


def test_final_state_empty_unit_does_not_mask_executed_result() -> None:
    state = FileRunState(
        units=["empty.py", "passed.py"],
        fingerprint="abc123",
        results=[
            FileRunResult("empty.py", "empty", 5, 0.1),
            FileRunResult("passed.py", "passed", 0, 0.1),
        ],
    )

    assert file_runner_mod._final_state_exit_code(state, 0) == 0


def test_final_state_empty_status_uses_detail_to_detect_executed_tests() -> None:
    state = FileRunState(
        units=["test_empty.py", "test_report.py"],
        fingerprint="",
        results=[
            FileRunResult("test_empty.py", "empty", 5, 0.1),
            FileRunResult("test_report.py", "empty", 5, 0.1),
        ],
    )

    assert (
        file_runner_mod._final_state_exit_code(
            state,
            0,
            {"test_report.py": {"counts": {"passed": 1}}},
        )
        == 0
    )


def test_effective_status_preserves_unrecognized_escalation_trigger() -> None:
    results = [
        FileRunResult("test_a.py", "escalated", 7, 0.1),
        FileRunResult("test_a.py::test_case", "passed", 0, 0.1),
    ]

    assert unit_details_mod._effective_unit_status(results) == "escalated"


@pytest.mark.parametrize("status", ["escalated", "crash_limited"])
def test_status_with_detail_counts_preserves_residue_over_generic_error(status: str) -> None:
    assert unit_details_mod._status_with_detail_counts(status, {"error": 1}) == status


@pytest.mark.parametrize(
    "provider_result",
    [
        FileRunResult("provider.py", "failed", 1, 0.1),
        FileRunResult("provider.py", "crashed", -11, 0.1),
        FileRunResult("provider.py", "timeout", 124, 0.1),
    ],
    ids=["failed", "crashed", "timeout"],
)
def test_final_state_exit_code_keeps_provider_finding_over_harness_exit(
    provider_result: FileRunResult,
) -> None:
    state = FileRunState(
        units=[provider_result.target, "harness.py"],
        fingerprint="abc123",
        results=[
            provider_result,
            FileRunResult("harness.py", "failed", 2, 0.1, completion_verified=False),
        ],
    )

    assert unit_details_mod._final_state_exit_code(state, 0) == 1


@pytest.mark.parametrize("output_format", ["json", "junit"])
@pytest.mark.parametrize(
    ("returncode", "expected_status"),
    [(-11, "crashed"), (file_runner_mod._TIMEOUT_RETURN_CODE, "timeout")],
    ids=["crash", "timeout"],
)
def test_resume_with_only_escalated_trigger_and_passing_children_is_non_green(
    tmp_path: Path, output_format: str, returncode: int, expected_status: str
) -> None:
    target = "test_demo.py"
    child = f"{target}::test_case"
    units = [target, child]
    pytest_args = ["--p11-module", "/tmp/module.so"]
    state_path = tmp_path / "state.json"
    output_path = tmp_path / f"results.{'json' if output_format == 'json' else 'xml'}"
    save_run_state(
        state_path,
        FileRunState(
            units=units,
            fingerprint=build_state_fingerprint(units, pytest_args),
            results=[
                FileRunResult(target, "escalated", returncode, 0.1),
                FileRunResult(child, "passed", 0, 0.1),
            ],
        ),
    )

    exit_code = run_isolated_pytest_units(
        units,
        pytest_args,
        timeout=12,
        state_file=state_path,
        policy_file=None,
        report_config=IsolatedReportConfig(output_format, output_path),  # type: ignore[arg-type]
        resume=True,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="mixed",
    )

    assert exit_code == 1
    report = output_path.read_text(encoding="utf-8")
    if output_format == "json":
        payload = json.loads(report)
        assert payload["units"][0]["status"] == expected_status
        assert payload["summary"][expected_status] == 1
    else:
        assert f'type="{expected_status}"' in report


def test_run_isolated_pytest_units_records_results_and_stops(
    monkeypatch: object, tmp_path: Path
) -> None:
    calls: list[list[str]] = []
    results = iter([0, 1, 0])

    def fake_run(
        cmd: list[str],
        *,
        env: dict[str, str] | None = None,
        timeout: int = 0,
    ) -> tuple[int, str, str]:
        del env, timeout
        calls.append(cmd)
        returncode = next(results)
        _write_session_report(cmd, finish=returncode)
        return (returncode, "", "")

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)
    state_file = tmp_path / "state.json"
    console = Console(file=StringIO(), force_terminal=False)

    exit_code = run_isolated_pytest_units(
        ["test_a.py", "test_b.py", "test_c.py"],
        ["--p11-module", "/tmp/module.so"],
        timeout=12,
        state_file=state_file,
        policy_file=None,
        report_config=None,
        resume=False,
        stop_on_failure=True,
        console=console,
        granularity="file",
    )

    saved = load_run_state(state_file)
    assert exit_code == 1
    assert saved is not None
    assert saved.fingerprint == build_state_fingerprint(
        ["test_a.py", "test_b.py", "test_c.py"],
        ["--p11-module", "/tmp/module.so"],
    )
    assert [result.target for result in saved.results] == ["test_a.py", "test_b.py"]
    assert len(calls) == 2


def test_run_isolated_pytest_units_promotes_crashed_file_in_policy(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    module = tmp_path / "module.so"
    module.write_text("", encoding="utf-8")
    target = tmp_path / "test_demo.py"
    target.write_text("def test_case():\n    assert True\n", encoding="utf-8")
    state_file = tmp_path / "state.json"
    policy_file = tmp_path / "policy.json"
    console = Console(file=StringIO(), force_terminal=False)

    def fake_run(
        cmd: list[str],
        *,
        check: bool = False,
        env: dict[str, str] | None = None,
        timeout: int = 0,
        stdout: object = None,
        stderr: object = None,
    ) -> tuple[int, str, str]:
        del cmd, check, env, timeout, stdout, stderr
        return (-11, "", "")

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)

    exit_code = run_isolated_pytest_units(
        [str(target)],
        ["--p11-module", str(module)],
        timeout=12,
        state_file=state_file,
        policy_file=policy_file,
        report_config=None,
        resume=False,
        stop_on_failure=False,
        console=console,
        granularity="file",
    )

    fingerprint = build_policy_fingerprint(["--p11-module", str(module)])
    policies = load_isolation_policy(policy_file)

    assert exit_code == 1
    assert policies[fingerprint].promoted_files == [normalize_policy_file_key(str(target))]


def test_run_isolated_pytest_units_escalates_crashed_file_in_same_run(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    module = tmp_path / "module.so"
    module.write_text("", encoding="utf-8")
    target = tmp_path / "test_demo.py"
    target.write_text("def test_case():\n    assert True\n", encoding="utf-8")
    state_file = tmp_path / "state.json"
    console = Console(file=StringIO(), force_terminal=False)
    calls: list[str] = []

    def fake_run(
        cmd: list[str],
        *,
        env: dict[str, str] | None = None,
        timeout: int = 0,
    ) -> tuple[int, str, str]:
        del env, timeout
        unit = cmd[3]
        calls.append(unit)
        return (-11 if unit == str(target) else 0, "", "")

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)

    monkeypatch.setattr(
        escalation_mod,
        "collect_pytest_item_metadata",
        lambda *args, **kwargs: [
            CollectedPytestItem(f"{target}::test_one", str(target), []),
            CollectedPytestItem(f"{target}::test_two", str(target), []),
        ],
    )

    exit_code = run_isolated_pytest_units(
        [str(target), "test_after.py"],
        ["--p11-module", str(module)],
        timeout=12,
        state_file=state_file,
        policy_file=None,
        report_config=None,
        resume=False,
        stop_on_failure=False,
        console=console,
        granularity="mixed",
    )

    saved = load_run_state(state_file)
    assert exit_code == 1
    assert calls[:4] == [str(target), f"{target}::test_one", f"{target}::test_two", "test_after.py"]
    assert saved is not None
    assert saved.units == [
        str(target),
        f"{target}::test_one",
        f"{target}::test_two",
        "test_after.py",
    ]
    assert saved.fingerprint == build_state_fingerprint(saved.units, ["--p11-module", str(module)])
    assert saved.results[0].target == str(target)
    assert saved.results[0].status == "escalated"
    assert [result.target for result in saved.results[1:]] == [
        f"{target}::test_one",
        f"{target}::test_two",
        "test_after.py",
    ]


def test_run_isolated_pytest_units_limits_repeated_crashes_in_same_file(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    module = tmp_path / "module.so"
    module.write_text("", encoding="utf-8")
    target = tmp_path / "test_demo.py"
    target.write_text("def test_case():\n    assert True\n", encoding="utf-8")
    state_file = tmp_path / "state.json"
    console = Console(file=StringIO(), force_terminal=False)
    calls: list[str] = []

    def fake_run(
        cmd: list[str],
        *,
        env: dict[str, str] | None = None,
        timeout: int = 0,
    ) -> tuple[int, str, str]:
        del env, timeout
        unit = cmd[3]
        calls.append(unit)
        if unit == str(target):
            return (-11, "", "")
        if unit in {f"{target}::test_one", f"{target}::test_two"}:
            return (-11, "", "")
        _write_session_report(cmd, finish=0)
        return (0, "", "")

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)

    monkeypatch.setattr(
        escalation_mod,
        "collect_pytest_item_metadata",
        lambda *args, **kwargs: [
            CollectedPytestItem(f"{target}::test_one", str(target), []),
            CollectedPytestItem(f"{target}::test_two", str(target), []),
            CollectedPytestItem(f"{target}::test_three", str(target), []),
        ],
    )

    exit_code = run_isolated_pytest_units(
        [str(target), "test_after.py"],
        ["--p11-module", str(module)],
        timeout=12,
        state_file=state_file,
        policy_file=None,
        report_config=None,
        resume=False,
        stop_on_failure=False,
        console=console,
        granularity="mixed",
        max_crashes_per_file=2,
    )

    saved = load_run_state(state_file)
    assert exit_code == 1
    assert calls == [str(target), f"{target}::test_one", f"{target}::test_two", "test_after.py"]
    assert saved is not None
    assert [result.target for result in saved.results] == [
        str(target),
        f"{target}::test_one",
        f"{target}::test_two",
        f"{target}::test_three",
        "test_after.py",
    ]
    assert [result.status for result in saved.results] == [
        "escalated",
        "crashed",
        "crashed",
        "crash_limited",
        "passed",
    ]


def test_build_state_fingerprint_changes_when_unit_file_changes(tmp_path: Path) -> None:
    unit = tmp_path / "test_demo.py"
    unit.write_text("def test_demo():\n    assert True\n", encoding="utf-8")
    env = {"P11TEST_PIN": "1234"}

    first = build_state_fingerprint([str(unit)], ["--p11-module", "/tmp/module.so"], env)

    unit.write_text("def test_demo():\n    assert False\n", encoding="utf-8")
    second = build_state_fingerprint([str(unit)], ["--p11-module", "/tmp/module.so"], env)

    assert first != second


@pytest.mark.parametrize(
    "before", [{"P11TEST_PIN": "1"}, {"P11TEST_PIN": "1", "P11TEST_RESUME": "false"}]
)
def test_a_run_can_be_resumed_with_the_variable_too(before: dict[str, str]) -> None:
    after = {"P11TEST_PIN": "1", "P11TEST_RESUME": "true"}
    first, second = (build_state_fingerprint(["t.py"], [], env) for env in (before, after))
    assert first == second


def test_build_state_fingerprint_changes_when_module_changes(tmp_path: Path) -> None:
    unit = tmp_path / "test_demo.py"
    unit.write_text("def test_demo():\n    assert True\n", encoding="utf-8")
    module = tmp_path / "module.so"
    module.write_text("v1", encoding="utf-8")
    env = {"P11TEST_PIN": "1234"}

    first = build_state_fingerprint([str(unit)], ["--p11-module", str(module)], env)

    module.write_text("v2", encoding="utf-8")
    second = build_state_fingerprint([str(unit)], ["--p11-module", str(module)], env)

    assert first != second


def test_build_state_fingerprint_detects_module_swap_with_identical_stat(tmp_path: Path) -> None:
    """Resume validation must not depend on filesystem timestamp granularity.

    The fingerprint's module identity was size + mtime_ns, which is not an identity at all:
    measured on Windows, five consecutive writes to the same path all reported an IDENTICAL
    st_mtime_ns. A different provider module of the same size was therefore invisible, and
    resume would happily continue a run against it -- merging two modules' results into one
    report and attributing one module's findings to another.

    Forcing both stat fields equal makes this independent of how fine the host's timestamps
    happen to be, so it pins the content-addressed behaviour on every platform rather than
    passing by luck where mtime_ns is precise.
    """
    unit = tmp_path / "test_demo.py"
    unit.write_text("def test_demo():\n    assert True\n", encoding="utf-8")
    module = tmp_path / "module.so"
    env = {"P11TEST_PIN": "1234"}
    args = ["--p11-module", str(module)]

    module.write_bytes(b"AAAA")
    before = module.stat()
    first = build_state_fingerprint([str(unit)], args, env)

    module.write_bytes(b"BBBB")  # same length, different bytes
    os.utime(module, ns=(before.st_atime_ns, before.st_mtime_ns))
    after = module.stat()

    # Guard the guard: if the stat fields are not actually identical, this test would pass
    # for the wrong reason and stop protecting anything.
    assert (after.st_size, after.st_mtime_ns) == (before.st_size, before.st_mtime_ns)

    assert build_state_fingerprint([str(unit)], args, env) != first


def test_build_state_fingerprint_changes_when_env_changes(tmp_path: Path) -> None:
    unit = tmp_path / "test_demo.py"
    unit.write_text("def test_demo():\n    assert True\n", encoding="utf-8")
    module = tmp_path / "module.so"
    module.write_text("v1", encoding="utf-8")

    first = build_state_fingerprint(
        [str(unit)],
        ["--p11-module", str(module)],
        {"P11TEST_TOKEN_DIR": "/run/tokens/a"},
    )
    second = build_state_fingerprint(
        [str(unit)],
        ["--p11-module", str(module)],
        {"P11TEST_TOKEN_DIR": "/run/tokens/b"},
    )

    assert first != second


def test_build_state_fingerprint_ignores_unregistered_provider_env(tmp_path: Path) -> None:
    """A provider env var outside the framework namespaces is ignored by default."""
    unit = tmp_path / "test_demo.py"
    unit.write_text("def test_demo():\n    assert True\n", encoding="utf-8")
    module = tmp_path / "module.so"
    module.write_text("v1", encoding="utf-8")

    first = build_state_fingerprint(
        [str(unit)], ["--p11-module", str(module)], {"MYHSM_CONF": "/etc/a.conf"}
    )
    second = build_state_fingerprint(
        [str(unit)], ["--p11-module", str(module)], {"MYHSM_CONF": "/etc/b.conf"}
    )

    assert first == second


def test_build_state_fingerprint_honors_extension_env_prefixes(tmp_path: Path) -> None:
    """Registering a provider prefix via PKCS11_CHECK_FINGERPRINT_ENV_PREFIXES
    makes that provider's configuration part of the fingerprint."""
    unit = tmp_path / "test_demo.py"
    unit.write_text("def test_demo():\n    assert True\n", encoding="utf-8")
    module = tmp_path / "module.so"
    module.write_text("v1", encoding="utf-8")

    first = build_state_fingerprint(
        [str(unit)],
        ["--p11-module", str(module)],
        {"PKCS11_CHECK_FINGERPRINT_ENV_PREFIXES": "MYHSM_", "MYHSM_CONF": "/etc/a.conf"},
    )
    second = build_state_fingerprint(
        [str(unit)],
        ["--p11-module", str(module)],
        {"PKCS11_CHECK_FINGERPRINT_ENV_PREFIXES": "MYHSM_", "MYHSM_CONF": "/etc/b.conf"},
    )

    assert first != second


def test_build_state_fingerprint_changes_when_disabled_baseline_changes(tmp_path: Path) -> None:
    unit = tmp_path / "test_demo.py"
    unit.write_text("def test_demo():\n    assert True\n", encoding="utf-8")

    first = build_state_fingerprint(
        [str(unit)],
        ["--p11-module", "/tmp/module.so"],
        baseline_fingerprint="baseline-a",
    )
    second = build_state_fingerprint(
        [str(unit)],
        ["--p11-module", "/tmp/module.so"],
        baseline_fingerprint="baseline-b",
    )

    assert first != second


def test_build_policy_fingerprint_ignores_runner_control_env(tmp_path: Path) -> None:
    module = tmp_path / "module.so"
    module.write_text("v1", encoding="utf-8")

    first = build_policy_fingerprint(
        ["--p11-module", str(module)],
        {
            "P11TEST_ISOLATION": "auto",
            "P11TEST_STATE_FILE": "/tmp/one.json",
            "P11TEST_PIN": "1234",
        },
    )
    second = build_policy_fingerprint(
        ["--p11-module", str(module)],
        {
            "P11TEST_ISOLATION": "test",
            "P11TEST_STATE_FILE": "/tmp/two.json",
            "P11TEST_PIN": "1234",
        },
    )

    assert first == second


def test_build_state_fingerprint_uses_manifest_content_not_manifest_path(tmp_path: Path) -> None:
    unit = tmp_path / "test_demo.py"
    unit.write_text("def test_demo():\n    assert True\n", encoding="utf-8")
    module = tmp_path / "module.so"
    module.write_text("v1", encoding="utf-8")
    manifest_a = tmp_path / "manifest-a.json"
    manifest_b = tmp_path / "manifest-b.json"
    manifest_a.write_text('{"status":"ok"}\n', encoding="utf-8")
    manifest_b.write_text('{"status":"ok"}\n', encoding="utf-8")

    first = build_state_fingerprint(
        [str(unit)],
        ["--p11-module", str(module), "--p11-manifest", str(manifest_a)],
    )
    second = build_state_fingerprint(
        [str(unit)],
        ["--p11-module", str(module), "--p11-manifest", str(manifest_b)],
    )

    assert first == second


def test_run_isolated_pytest_units_resume_skips_passed(monkeypatch: object, tmp_path: Path) -> None:
    def fake_run(
        cmd: list[str],
        *,
        env: dict[str, str] | None = None,
        timeout: int = 0,
    ) -> tuple[int, str, str]:
        del env, timeout
        _write_session_report(cmd, finish=0)
        return (0, "", "")

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)
    state_file = tmp_path / "state.json"
    save_run_state(
        state_file,
        FileRunState(
            units=["test_a.py", "test_b.py"],
            fingerprint=build_state_fingerprint(
                ["test_a.py", "test_b.py"],
                ["--p11-module", "/tmp/module.so"],
            ),
            results=[FileRunResult("test_a.py", "passed", 0, 0.1)],
        ),
    )
    _write_unit_report_record_cache(state_file, "test_a.py", [_SESSION_ENDED])
    console = Console(file=StringIO(), force_terminal=False)

    exit_code = run_isolated_pytest_units(
        ["test_a.py", "test_b.py"],
        ["--p11-module", "/tmp/module.so"],
        timeout=12,
        state_file=state_file,
        policy_file=None,
        report_config=None,
        resume=True,
        stop_on_failure=False,
        console=console,
        granularity="file",
    )

    saved = load_run_state(state_file)
    assert exit_code == 0
    assert saved is not None
    assert [result.target for result in saved.results] == ["test_a.py", "test_b.py"]


def test_run_isolated_pytest_units_resume_rejects_changed_baseline_fingerprint(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", lambda *args, **kwargs: (0, "", ""))
    state_file = tmp_path / "state.json"
    units = ["test_a.py"]
    pytest_args = ["--p11-module", "/tmp/module.so"]
    save_run_state(
        state_file,
        FileRunState(
            units=units,
            fingerprint=build_state_fingerprint(
                units,
                pytest_args,
                baseline_fingerprint="baseline-old",
            ),
            results=[],
        ),
    )
    console = Console(file=StringIO(), force_terminal=False)

    with pytest.raises(ValueError, match="belongs to a different isolated run"):
        run_isolated_pytest_units(
            units,
            pytest_args,
            timeout=12,
            state_file=state_file,
            policy_file=None,
            report_config=None,
            resume=True,
            stop_on_failure=False,
            console=console,
            granularity="file",
            baseline_fingerprint="baseline-new",
        )


def test_run_isolated_pytest_units_resume_preserves_failed_result(
    monkeypatch: object, tmp_path: Path
) -> None:
    def fake_run(
        cmd: list[str],
        *,
        check: bool = False,
        env: dict[str, str] | None = None,
        timeout: int = 0,
        stdout: object = None,
        stderr: object = None,
    ) -> tuple[int, str, str]:
        del check, env, timeout, stdout, stderr
        _write_session_report(cmd, finish=0)
        return (0, "", "")

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)
    units = ["test_a.py", "test_b.py"]
    pytest_args = ["--p11-module", "/tmp/module.so"]
    state_file = tmp_path / "state.json"
    save_run_state(
        state_file,
        FileRunState(
            units=units,
            fingerprint=build_state_fingerprint(units, pytest_args),
            results=[
                FileRunResult("test_a.py", "passed", 0, 0.1),
                FileRunResult("test_b.py", "failed", 1, 0.1),
            ],
            report_records_by_unit={
                "test_a.py": [
                    {
                        "$report_type": "TestReport",
                        "nodeid": "test_a.py::test_case",
                        "when": "call",
                        "outcome": "passed",
                        "duration": 0.1,
                    },
                    {
                        "$report_type": "SelectionReport",
                        "selection_coverage": {
                            "encrypt_roundtrip": {
                                "selected_mechanisms": ["CKM_AES_CBC"],
                                "rejected_mechanisms": [],
                                "rejected_reason_counts": {},
                            }
                        },
                    },
                    {
                        "$report_type": "CoverageReport",
                        "function_coverage": {
                            "available": 1,
                            "called_names": ["C_Encrypt"],
                            "uncalled_names": [],
                            "called_counts": {"C_Encrypt": 1},
                            "bootstrap_counts": {},
                        },
                        "mechanism_coverage": {
                            "available": 2,
                            "available_names": ["CKM_AES_CBC", "CKM_AES_GCM"],
                            "invoked": 1,
                            "invoked_names": ["CKM_AES_CBC"],
                            "invoked_counts": {"CKM_AES_CBC": 1},
                            "not_invoked": 1,
                            "not_invoked_names": ["CKM_AES_GCM"],
                            "invoked_detail": ["encrypt_roundtrip"],
                            "invoked_detail_counts": {"encrypt_roundtrip": 1},
                        },
                    },
                ],
            },
        ),
    )
    console = Console(file=StringIO(), force_terminal=False)

    exit_code = run_isolated_pytest_units(
        units,
        pytest_args,
        timeout=12,
        state_file=state_file,
        policy_file=None,
        report_config=None,
        resume=True,
        stop_on_failure=False,
        console=console,
        granularity="file",
    )

    saved = load_run_state(state_file)
    assert exit_code == 1
    assert saved is not None
    assert saved.results == [
        FileRunResult("test_a.py", "passed", 0, 0.1),
        FileRunResult("test_b.py", "failed", 1, 0.1),
    ]


@pytest.mark.parametrize(
    ("status", "returncode"),
    [("crashed", -11), ("timeout", file_runner_mod._TIMEOUT_RETURN_CODE)],
)
@pytest.mark.parametrize("output_format", ["json", "junit"])
def test_resume_preserves_crashed_or_timed_out_artifacts(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    status: str,
    returncode: int,
    output_format: str,
) -> None:
    units = ["test_a.py", "test_b.py"]
    pytest_args = ["--p11-module", "/tmp/module.so"]
    state_file = tmp_path / "state.json"
    report_jsonl_path = tmp_path / "report.jsonl"
    output_path = tmp_path / f"results.{output_format}"
    results = [
        FileRunResult("test_a.py", "passed", 0, 0.1),
        FileRunResult("test_b.py", status, returncode, 0.2),
    ]
    observations = [{"target": "test_b.py", "returncode": returncode}]
    save_run_state(
        state_file,
        FileRunState(
            units=units,
            fingerprint=build_state_fingerprint(units, pytest_args),
            results=results,
            process_observations=observations,
        ),
    )
    cache_records = {
        unit: [{"$report_type": "TestReport", "nodeid": f"{unit}::test_attempted"}]
        for unit in units
    }
    for unit, records in cache_records.items():
        _write_unit_report_record_cache(state_file, unit, records)
    report_jsonl_path.write_text("stale report\n", encoding="utf-8")
    output_path.write_text("stale output\n", encoding="utf-8")
    monkeypatch.setattr(
        file_runner_mod,
        "_run_subprocess_tee",
        lambda *_args, **_kwargs: pytest.fail("an attempted unit must not be rerun on resume"),
    )

    exit_code = run_isolated_pytest_units(
        units,
        pytest_args,
        timeout=12,
        state_file=state_file,
        policy_file=None,
        report_config=IsolatedReportConfig(
            output_format,
            output_path,
            jsonl_path=report_jsonl_path if output_format == "json" else None,
        ),
        resume=True,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="file",
    )

    saved = load_run_state(state_file)
    assert exit_code == 1
    assert saved is not None
    assert saved.results == results
    assert saved.process_observations == observations
    for unit, records in cache_records.items():
        assert _load_cached_report_records_by_unit(state_file, [unit])[unit] == records
    report = output_path.read_text(encoding="utf-8")
    if output_format == "json":
        assert json.loads(report)["summary"][status] == 1
    else:
        assert f'type="{status}"' in report


def test_resume_runs_only_missing_child_and_retains_escalated_parent(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    target = tmp_path / "test_a.py"
    target.write_text("def test_case():\n    assert True\n", encoding="utf-8")
    child_done = f"{target}::test_done"
    child_missing = f"{target}::test_missing"
    units = [str(target), child_done, child_missing]
    pytest_args = ["--p11-module", "/tmp/module.so"]
    state_file = tmp_path / "state.json"
    save_run_state(
        state_file,
        FileRunState(
            units=units,
            fingerprint=build_state_fingerprint(units, pytest_args),
            results=[
                FileRunResult(str(target), "escalated", -11, 0.1),
                FileRunResult(child_done, "passed", 0, 0.1),
            ],
        ),
    )
    calls: list[str] = []

    def fake_run(
        cmd: list[str],
        *,
        env: dict[str, str] | None = None,
        timeout: int = 0,
    ) -> tuple[int, str, str]:
        del env, timeout
        calls.append(cmd[3])
        report_path = Path(cmd[cmd.index("--report-log") + 1])
        report_path.write_text(
            "\n".join(
                [
                    json.dumps({"$report_type": "SessionStart"}),
                    json.dumps(
                        {
                            "$report_type": "TestReport",
                            "nodeid": f"{cmd[3]}",
                            "when": "call",
                            "outcome": "passed",
                        }
                    ),
                    json.dumps({"$report_type": "SessionFinish", "exitstatus": 0}),
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        return (0, "", "")

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)

    exit_code = run_isolated_pytest_units(
        units,
        pytest_args,
        timeout=12,
        state_file=state_file,
        policy_file=None,
        report_config=None,
        resume=True,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="mixed",
    )

    saved = load_run_state(state_file)
    assert exit_code == 1
    assert calls == [child_missing]
    assert saved is not None
    assert saved.results == [
        FileRunResult(str(target), "escalated", -11, 0.1),
        FileRunResult(child_done, "passed", 0, 0.1),
        FileRunResult(child_missing, "passed", 0, saved.results[2].duration_s),
    ]


def test_run_isolated_pytest_units_resume_json_rebuilds_artifacts_when_complete(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    seen_cmds: list[list[str]] = []
    units = ["test_a.py"]
    pytest_args = ["--p11-module", "/tmp/module.so"]
    state_file = tmp_path / "state.json"
    results_path = tmp_path / "results.json"
    report_jsonl_path = tmp_path / "report.jsonl"

    def fake_run(
        cmd: list[str],
        *,
        env: dict[str, str] | None = None,
        timeout: int = 0,
    ) -> tuple[int, str, str]:
        del env, timeout
        seen_cmds.append(list(cmd))
        return (0, "", "")

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)
    save_run_state(
        state_file,
        FileRunState(
            units=units,
            fingerprint=build_state_fingerprint(units, pytest_args),
            results=[FileRunResult("test_a.py", "passed", 0, 0.1)],
        ),
    )
    report_jsonl_path.write_text(
        "\n".join(
            [
                _unit_marker("test_a.py"),
                _jsonl_line(nodeid="test_a.py::test_case", when="call", outcome="passed"),
                json.dumps(
                    {
                        "$report_type": "SelectionReport",
                        "selection_coverage": {
                            "encrypt_roundtrip": {
                                "selected_mechanisms": ["CKM_AES_CBC"],
                                "rejected_mechanisms": [],
                                "rejected_reason_counts": {},
                            }
                        },
                    }
                ),
                json.dumps(
                    {
                        "$report_type": "CoverageReport",
                        "function_coverage": {
                            "available": 1,
                            "called_names": ["C_Encrypt"],
                            "uncalled_names": [],
                            "called_counts": {"C_Encrypt": 1},
                            "bootstrap_counts": {},
                        },
                        "mechanism_coverage": {
                            "available": 1,
                            "available_names": ["CKM_AES_CBC"],
                            "invoked": 1,
                            "invoked_names": ["CKM_AES_CBC"],
                            "invoked_counts": {"CKM_AES_CBC": 1},
                            "not_invoked": 0,
                            "not_invoked_names": [],
                            "invoked_detail": ["encrypt_roundtrip"],
                            "invoked_detail_counts": {"encrypt_roundtrip": 1},
                        },
                    }
                ),
                json.dumps(_SESSION_ENDED),
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    exit_code = run_isolated_pytest_units(
        units,
        pytest_args,
        timeout=12,
        state_file=state_file,
        policy_file=None,
        report_config=IsolatedReportConfig(
            "json",
            results_path,
            jsonl_path=report_jsonl_path,
        ),
        resume=True,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="file",
    )

    assert exit_code == 0
    assert seen_cmds == []
    report = json.loads(results_path.read_text(encoding="utf-8"))
    assert report["units"][0]["counts"]["passed"] == 1
    coverage = json.loads((tmp_path / "coverage.json").read_text(encoding="utf-8"))
    assert coverage["mechanism_coverage"]["invoked_names"] == ["CKM_AES_CBC"]
    quality = json.loads((tmp_path / "quality.json").read_text(encoding="utf-8"))
    assert quality["summary"]["selection_scenarios"] == 1
    assert quality["selection_findings"][0]["scenario"] == "encrypt_roundtrip"


@pytest.mark.parametrize(
    "cache_state",
    ["cacheless", "partial-parent", "partial-child", "complete"],
)
def test_rootdir_aliased_resume_preserves_every_attempt_and_file_owner(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    cache_state: str,
) -> None:
    app_root = tmp_path / "app"
    dsa_file = app_root / "src/pkg/test_dsa_complete.py"
    duplicate_a = app_root / "src/a/test_duplicate.py"
    duplicate_b = app_root / "src/b/test_duplicate.py"
    for path in (dsa_file, duplicate_a, duplicate_b):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("def test_case(): pass\n", encoding="utf-8")
    monkeypatch.chdir(app_root)

    dsa_parent = "src/pkg/test_dsa_complete.py"
    dsa_child = f"{dsa_file}::TestDSA::test_case[SHA3-512]"
    duplicate_a_unit = "src/a/test_duplicate.py"
    duplicate_b_unit = "src/b/test_duplicate.py"
    units = [dsa_parent, dsa_child, duplicate_a_unit, duplicate_b_unit]
    pytest_args = ["--p11-module", "/tmp/module.so"]
    raw_dsa_file = "app/src/pkg/test_dsa_complete.py"
    raw_a_file = "app/src/a/test_duplicate.py"
    raw_b_file = "app/src/b/test_duplicate.py"
    records_by_owner = {
        dsa_parent: [
            {"$report_type": "SessionStart"},
            {
                "$report_type": "TestReport",
                "nodeid": f"{raw_dsa_file}::TestDSA::test_case[SHA3-512]",
                "when": "call",
                "outcome": "failed",
                "longrepr": "parent attempt finding",
            },
            {"$report_type": "SessionFinish", "exitstatus": 1},
        ],
        dsa_child: [
            {"$report_type": "SessionStart"},
            {
                "$report_type": "TestReport",
                "nodeid": f"{raw_dsa_file}::TestDSA::test_case[SHA3-512]",
                "when": "call",
                "outcome": "failed",
                "longrepr": "child attempt finding",
            },
            {"$report_type": "SessionFinish", "exitstatus": 1},
        ],
        duplicate_a_unit: [
            {"$report_type": "SessionStart"},
            {
                "$report_type": "TestReport",
                "nodeid": f"{raw_a_file}::test_case",
                "when": "call",
                "outcome": "failed",
                "longrepr": "directory a finding",
            },
            {"$report_type": "SessionFinish", "exitstatus": 1},
        ],
        duplicate_b_unit: [
            {"$report_type": "SessionStart"},
            {
                "$report_type": "TestReport",
                "nodeid": f"{raw_b_file}::test_case",
                "when": "call",
                "outcome": "failed",
                "longrepr": "directory b finding",
            },
            {"$report_type": "SessionFinish", "exitstatus": 1},
        ],
    }
    source_dir = tmp_path / "input"
    source_dir.mkdir()
    source_state = source_dir / "state.json"
    source_report = source_dir / "report.jsonl"
    save_run_state(
        source_state,
        FileRunState(
            units=units,
            fingerprint=build_state_fingerprint(units, pytest_args),
            results=[FileRunResult(unit, "failed", 1, 0.1) for unit in units],
        ),
    )
    source_records = [
        record
        for owner, records in records_by_owner.items()
        for record in (
            [
                {
                    "$report_type": "IsolatedUnitReport",
                    "target": owner,
                    "attempt": 0,
                }
            ]
            + records
            if cache_state != "complete"
            else records
        )
    ]
    source_report.write_text(
        "".join(json.dumps(record) + "\n" for record in source_records),
        encoding="utf-8",
    )

    run_dir = tmp_path / "resume"
    run_dir.mkdir()
    state_file = run_dir / "state.json"
    report_path = run_dir / "report.jsonl"
    results_path = run_dir / "results.json"
    shutil.copy2(source_state, state_file)
    shutil.copy2(source_report, report_path)
    if cache_state in {"partial-parent", "complete"}:
        _write_unit_report_record_cache(state_file, dsa_parent, records_by_owner[dsa_parent])
    if cache_state in {"partial-child", "complete"}:
        _write_unit_report_record_cache(state_file, dsa_child, records_by_owner[dsa_child])
    if cache_state == "complete":
        for owner in (duplicate_a_unit, duplicate_b_unit):
            _write_unit_report_record_cache(state_file, owner, records_by_owner[owner])

    collected_items = [
        CollectedPytestItem(
            f"{raw_dsa_file}::TestDSA::test_case[SHA3-512]",
            str(dsa_file),
            [],
        ),
        CollectedPytestItem(
            f"{raw_dsa_file}::TestDSA::test_case[SHA3-512]",
            str(dsa_file),
            [],
        ),
        CollectedPytestItem(f"{raw_a_file}::test_case", str(duplicate_a), []),
        CollectedPytestItem(f"{raw_b_file}::test_case", str(duplicate_b), []),
    ]

    def finding_multiset(path: Path) -> Counter[tuple[str, str, str]]:
        return Counter(
            (
                str(record.get("nodeid", "")),
                str(record.get("outcome", "")),
                str(record.get("longrepr", "")),
            )
            for record in (
                json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()
            )
            if record.get("$report_type") == "TestReport" and record.get("when") == "call"
        )

    expected_findings = finding_multiset(report_path)
    for _resume_attempt in range(2):
        exit_code = run_isolated_pytest_units(
            units,
            pytest_args,
            timeout=12,
            state_file=state_file,
            policy_file=None,
            report_config=IsolatedReportConfig("json", results_path, jsonl_path=report_path),
            resume=True,
            stop_on_failure=False,
            console=Console(file=StringIO(), force_terminal=False),
            granularity="mixed",
            collected_items=collected_items,
        )

        assert exit_code == 1
        assert finding_multiset(report_path) == expected_findings
        payload = json.loads(results_path.read_text(encoding="utf-8"))
        assert [unit["target"] for unit in payload["units"]] == [
            dsa_parent,
            duplicate_a_unit,
            duplicate_b_unit,
        ]


@pytest.mark.parametrize("cached_owner", ["parent", "child"])
def test_legacy_overlapping_parent_child_partial_cache_fails_before_replacement(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    cached_owner: str,
) -> None:
    app_root = tmp_path / "app"
    target = app_root / "src/pkg/test_dsa_complete.py"
    target.parent.mkdir(parents=True)
    target.write_text("def test_case(): pass\n", encoding="utf-8")
    monkeypatch.chdir(app_root)
    parent = "src/pkg/test_dsa_complete.py"
    child = f"{target}::TestDSA::test_case[SHA3-512]"
    raw_nodeid = "app/src/pkg/test_dsa_complete.py::TestDSA::test_case[SHA3-512]"
    records = [
        {
            "$report_type": "TestReport",
            "nodeid": raw_nodeid,
            "when": "call",
            "outcome": "failed",
            "longrepr": "parent attempt finding",
        },
        {
            "$report_type": "TestReport",
            "nodeid": raw_nodeid,
            "when": "call",
            "outcome": "failed",
            "longrepr": "child attempt finding",
        },
    ]
    state_file = tmp_path / "state.json"
    report_path = tmp_path / "report.jsonl"
    report_path.write_text(
        "".join(json.dumps(record) + "\n" for record in records),
        encoding="utf-8",
    )
    owner = parent if cached_owner == "parent" else child
    _write_unit_report_record_cache(state_file, owner, [records[0]])
    cache_path = file_runner_mod._report_record_cache_path(state_file, owner)
    original_report = report_path.read_bytes()
    original_cache = cache_path.read_bytes()
    aliases = report_records_mod._build_report_owner_aliases(
        [parent, child],
        [CollectedPytestItem(raw_nodeid, str(target), [])],
    )

    with pytest.raises(ValueError, match="ambiguous legacy report ownership"):
        report_records_mod._seed_missing_report_record_caches_from_jsonl(
            state_file,
            report_path,
            candidate_targets={parent, child},
            owner_aliases=aliases,
        )

    assert report_path.read_bytes() == original_report
    assert cache_path.read_bytes() == original_cache


def test_legacy_unknown_record_fails_before_replacement(tmp_path: Path) -> None:
    known = "/app/a.py"
    missing = "/app/b.py"
    known_record = {
        "$report_type": "TestReport",
        "nodeid": f"{known}::test_a",
        "when": "call",
        "outcome": "failed",
        "longrepr": "known finding",
    }
    unknown_record = {
        "$report_type": "TestReport",
        "nodeid": "app/b.py::test_b",
        "when": "call",
        "outcome": "failed",
        "longrepr": "unknown finding",
    }
    state_file = tmp_path / "state.json"
    report_path = tmp_path / "report.jsonl"
    report_path.write_text(
        "".join(json.dumps(record) + "\n" for record in (known_record, unknown_record)),
        encoding="utf-8",
    )
    _write_unit_report_record_cache(state_file, known, [known_record])
    known_cache = file_runner_mod._report_record_cache_path(state_file, known)
    missing_cache = file_runner_mod._report_record_cache_path(state_file, missing)
    original_report = report_path.read_bytes()
    original_cache = known_cache.read_bytes()

    with pytest.raises(ValueError, match="cannot safely reconstruct report ownership"):
        report_records_mod._seed_missing_report_record_caches_from_jsonl(
            state_file,
            report_path,
            candidate_targets={known, missing},
        )

    assert report_path.read_bytes() == original_report
    assert known_cache.read_bytes() == original_cache
    assert not missing_cache.exists()


def test_marked_owner_rejects_conflicting_recognized_record_before_replacement(
    tmp_path: Path,
) -> None:
    owner_a = "/app/a.py"
    owner_b = "/app/b.py"
    record_a = {
        "$report_type": "TestReport",
        "nodeid": f"{owner_a}::test_a",
        "when": "call",
        "outcome": "failed",
        "longrepr": "a finding",
    }
    record_b = {
        "$report_type": "TestReport",
        "nodeid": f"{owner_b}::test_b",
        "when": "call",
        "outcome": "failed",
        "longrepr": "b finding",
    }
    records = [
        {"$report_type": "IsolatedUnitReport", "target": owner_a, "attempt": 0},
        record_a,
        {"$report_type": "SessionFinish", "exitstatus": 1},
        {"$report_type": "SessionStart"},
        record_b,
    ]
    state_file = tmp_path / "state.json"
    report_path = tmp_path / "report.jsonl"
    report_path.write_text(
        "".join(json.dumps(record) + "\n" for record in records),
        encoding="utf-8",
    )
    _write_unit_report_record_cache(state_file, owner_a, [record_a])
    cache_a = file_runner_mod._report_record_cache_path(state_file, owner_a)
    cache_b = file_runner_mod._report_record_cache_path(state_file, owner_b)
    original_report = report_path.read_bytes()
    original_cache = cache_a.read_bytes()

    with pytest.raises(ValueError, match="conflicting report ownership"):
        report_records_mod._seed_missing_report_record_caches_from_jsonl(
            state_file,
            report_path,
            candidate_targets={owner_a, owner_b},
        )

    assert report_path.read_bytes() == original_report
    assert cache_a.read_bytes() == original_cache
    assert not cache_b.exists()


@pytest.mark.parametrize(
    "collection_nodeid",
    ["/app/discovery", "/app/test_a.py"],
    ids=["unrecognized-nodeid", "recognized-other-unit"],
)
@pytest.mark.parametrize("cache_mode", ["cacheless", "partial"])
def test_resume_keeps_global_collection_failure_outside_ordinary_unit_cache(
    tmp_path: Path,
    collection_nodeid: str,
    cache_mode: str,
) -> None:
    units = ["/app/test_a.py", "/app/test_b.py"]
    pytest_args = ["--p11-module", "/tmp/module.so"]
    state_file = tmp_path / "state.json"
    report_path = tmp_path / "report.jsonl"
    results_path = tmp_path / "results.json"
    state = FileRunState(
        units=units,
        fingerprint=build_state_fingerprint(units, pytest_args),
        results=[FileRunResult(unit, "passed", 0, 0.1) for unit in units],
    )
    save_run_state(state_file, state)
    ordinary_records = [
        {
            "$report_type": "TestReport",
            "nodeid": f"{unit}::test_ok",
            "when": "call",
            "outcome": "passed",
        }
        for unit in units
    ]
    for unit, record in zip(units, ordinary_records, strict=True):
        _write_unit_report_record_cache(state_file, unit, [record])
    collection_record = {
        "$report_type": "CollectReport",
        "nodeid": collection_nodeid,
        "when": "collect",
        "outcome": "failed",
        "longrepr": "global collection failed",
    }
    sidecar = file_runner_mod.collection_failure_sidecar_path(state_file)
    sidecar.write_text(json.dumps(collection_record) + "\n", encoding="utf-8")
    sidecar_bytes = sidecar.read_bytes()
    output_state, inline_records = file_runner_mod._collection_failure_reporting_copy(
        state_file, state, {}
    )
    assert report_records_mod._write_report_jsonl_from_record_sources(
        state_file,
        units=output_state.units,
        inline_records_by_unit=inline_records,
        output_path=report_path,
        collection_failure_path=sidecar,
    )
    source_records = [*ordinary_records, collection_record]

    file_runner_mod._delete_unit_report_record_cache(state_file, units[-1])
    if cache_mode == "cacheless":
        file_runner_mod._delete_unit_report_record_cache(state_file, units[0])

    for _resume_attempt in range(2):
        assert (
            run_isolated_pytest_units(
                units,
                pytest_args,
                timeout=12,
                state_file=state_file,
                policy_file=None,
                report_config=IsolatedReportConfig("json", results_path, jsonl_path=report_path),
                resume=True,
                stop_on_failure=False,
                console=Console(file=StringIO(), force_terminal=False),
                granularity="file",
            )
            == 1
        )

        payload = json.loads(results_path.read_text(encoding="utf-8"))
        assert payload["summary"]["passed"] == 2
        assert payload["summary"]["error"] == 1
        assert payload["summary"]["total"] == 3
        by_target = {unit["target"]: unit for unit in payload["units"]}
        for unit in units:
            assert by_target[unit]["status"] == "passed"
            assert by_target[unit]["counts"]["passed"] == 1
            assert by_target[unit]["counts"]["error"] == 0
        assert by_target["<collection>"]["status"] == "failed"
        assert by_target["<collection>"]["counts"]["error"] == 1

        output_records = [
            json.loads(line) for line in report_path.read_text(encoding="utf-8").splitlines()
        ]
        assert [
            record
            for record in output_records
            if record["$report_type"] not in {"IsolatedUnitReport", "ProvenanceReport"}
        ] == source_records
        assert [
            record for record in output_records if record["$report_type"] == "ProvenanceReport"
        ] == [_expected_parent_provenance()]
        assert [
            record for record in output_records if record["$report_type"] == "IsolatedUnitReport"
        ][-1] == {
            "$report_type": "IsolatedUnitReport",
            "target": "<collection>",
            "attempt": 0,
        }
        assert sidecar.read_bytes() == sidecar_bytes


def test_cacheless_legacy_overlapping_parent_child_fails_before_replacement(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    app_root = tmp_path / "app"
    target = app_root / "src/pkg/test_dsa_complete.py"
    target.parent.mkdir(parents=True)
    target.write_text("def test_case(): pass\n", encoding="utf-8")
    monkeypatch.chdir(app_root)
    parent = "src/pkg/test_dsa_complete.py"
    child = f"{target}::TestDSA::test_case[SHA3-512]"
    raw_nodeid = "app/src/pkg/test_dsa_complete.py::TestDSA::test_case[SHA3-512]"
    records = [
        {
            "$report_type": "TestReport",
            "nodeid": raw_nodeid,
            "when": "call",
            "outcome": "failed",
            "longrepr": finding,
        }
        for finding in ("parent attempt finding", "child attempt finding")
    ]
    state_file = tmp_path / "state.json"
    report_path = tmp_path / "report.jsonl"
    report_path.write_text(
        "".join(json.dumps(record) + "\n" for record in records),
        encoding="utf-8",
    )
    original_report = report_path.read_bytes()
    aliases = report_records_mod._build_report_owner_aliases(
        [parent, child],
        [CollectedPytestItem(raw_nodeid, str(target), [])],
    )

    with pytest.raises(ValueError, match="ambiguous legacy report ownership"):
        report_records_mod._seed_missing_report_record_caches_from_jsonl(
            state_file,
            report_path,
            candidate_targets={parent, child},
            owner_aliases=aliases,
        )

    assert report_path.read_bytes() == original_report
    assert not file_runner_mod._report_record_cache_path(state_file, parent).exists()
    assert not file_runner_mod._report_record_cache_path(state_file, child).exists()


def test_cacheless_resume_preserves_empty_nodeid_passing_collect_report(
    tmp_path: Path,
) -> None:
    unit = "/app/a.py"
    pytest_args = ["--p11-module", "/tmp/module.so"]
    records = [
        {"$report_type": "SessionStart"},
        {
            "$report_type": "CollectReport",
            "nodeid": "",
            "outcome": "passed",
        },
        {
            "$report_type": "TestReport",
            "nodeid": f"{unit}::test_a",
            "when": "call",
            "outcome": "failed",
            "longrepr": "provider finding",
        },
        {"$report_type": "SessionFinish", "exitstatus": 1},
    ]
    source_dir = tmp_path / "input"
    source_dir.mkdir()
    source_state = source_dir / "state.json"
    source_report = source_dir / "report.jsonl"
    save_run_state(
        source_state,
        FileRunState(
            units=[unit],
            fingerprint=build_state_fingerprint([unit], pytest_args),
            results=[FileRunResult(unit, "failed", 1, 0.1)],
        ),
    )
    # newline="\n": resume output is LF-exact on every platform and the byte
    # assert below compares against these exact bytes (write_text alone
    # would smudge the fixture to CRLF on Windows).
    source_report.write_text(
        "".join(json.dumps(record) + "\n" for record in records),
        encoding="utf-8",
        newline="\n",
    )
    source_bytes = source_report.read_bytes()

    run_dir = tmp_path / "resume"
    run_dir.mkdir()
    state_file = run_dir / "state.json"
    report_path = run_dir / "report.jsonl"
    results_path = run_dir / "results.json"
    shutil.copy2(source_state, state_file)
    shutil.copy2(source_report, report_path)

    assert (
        run_isolated_pytest_units(
            [unit],
            pytest_args,
            timeout=12,
            state_file=state_file,
            policy_file=None,
            report_config=IsolatedReportConfig("json", results_path, jsonl_path=report_path),
            resume=True,
            stop_on_failure=False,
            console=Console(file=StringIO(), force_terminal=False),
            granularity="file",
        )
        == 1
    )

    assert source_report.read_bytes() == source_bytes
    provenance_suffix = (json.dumps(_expected_parent_provenance()) + "\n").encode("utf-8")
    assert report_path.read_bytes().endswith(source_bytes + provenance_suffix)
    output_records = [
        json.loads(line) for line in report_path.read_text(encoding="utf-8").splitlines()
    ]
    assert output_records == [
        {"$report_type": "IsolatedUnitReport", "target": unit, "attempt": 0},
        *records,
        _expected_parent_provenance(),
    ]


@pytest.mark.parametrize("complete_cache", [False, True])
def test_explicit_file_resume_without_collection_metadata_requires_complete_cache(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    complete_cache: bool,
) -> None:
    app_root = tmp_path / "app"
    target = app_root / "src/pkg/test_dsa_complete.py"
    target.parent.mkdir(parents=True)
    target.write_text("def test_case(): pass\n", encoding="utf-8")
    monkeypatch.chdir(app_root)
    unit = "src/pkg/test_dsa_complete.py"
    pytest_args = ["--p11-module", "/tmp/module.so"]
    state_file = tmp_path / "state.json"
    report_path = tmp_path / "report.jsonl"
    results_path = tmp_path / "results.json"
    save_run_state(
        state_file,
        FileRunState(
            units=[unit],
            fingerprint=build_state_fingerprint([unit], pytest_args),
            results=[FileRunResult(unit, "passed", 0, 0.1)],
        ),
    )
    report_record = json.loads(
        _jsonl_line(
            nodeid="app/src/pkg/test_dsa_complete.py::test_case",
            when="call",
            outcome="passed",
        )
    )
    report_path.write_text(json.dumps(report_record) + "\n", encoding="utf-8")
    if complete_cache:
        _write_unit_report_record_cache(state_file, unit, [report_record, _SESSION_ENDED])
    original = report_path.read_bytes()

    def resume() -> int:
        return run_isolated_pytest_units(
            [unit],
            pytest_args,
            timeout=12,
            state_file=state_file,
            policy_file=None,
            report_config=IsolatedReportConfig("json", results_path, jsonl_path=report_path),
            resume=True,
            stop_on_failure=False,
            console=Console(file=StringIO(), force_terminal=False),
            granularity="file",
        )

    if complete_cache:
        assert resume() == 0
        assert json.loads(results_path.read_text(encoding="utf-8"))["summary"]["passed"] == 1
    else:
        with pytest.raises(ValueError, match="cannot safely reconstruct report ownership"):
            resume()
        assert not results_path.exists()

    if complete_cache:
        assert [
            json.loads(line) for line in report_path.read_text(encoding="utf-8").splitlines()
        ] == [
            {"$report_type": "IsolatedUnitReport", "target": unit, "attempt": 0},
            report_record,
            _SESSION_ENDED,
            _expected_parent_provenance(),
        ]
    else:
        assert report_path.read_bytes() == original


def test_junit_writer_uses_resolved_report_file_alias(tmp_path: Path) -> None:
    app_root = tmp_path / "app"
    file_path = app_root / "src/pkg/test_dsa_complete.py"
    parent = "src/pkg/test_dsa_complete.py"
    child = f"{file_path}::TestDSA::test_case[SHA3-512]"
    aliases = report_records_mod._build_report_owner_aliases(
        [parent, child],
        [
            CollectedPytestItem(
                "app/src/pkg/test_dsa_complete.py::TestDSA::test_case[SHA3-512]",
                str(file_path),
                [],
            )
        ],
        cwd=app_root,
    )
    state = FileRunState(
        units=[parent, child],
        fingerprint="fp",
        results=[
            FileRunResult(parent, "passed", 0, 0.1),
            FileRunResult(child, "passed", 0, 0.1),
        ],
    )
    output = tmp_path / "results.xml"

    write_isolated_junit_report(output, state, owner_aliases=aliases)

    rendered = output.read_text(encoding="utf-8")
    assert str(tmp_path) not in rendered
    assert "src.pkg.test_dsa_complete" in rendered
    assert "TestDSA::test_case[SHA3-512]" in rendered


def test_junit_damaged_setup_error_keeps_provider_attribution(tmp_path: Path) -> None:
    """F5: a provider setup failure whose diagnostics are damaged
    (``incomplete`` via ``diagnostic_damage``, no collection files)
    renders as a provider error -- never ``pytest collection
    failed``. The legacy fallback still fires when the marker is
    absent (pre-marker artifacts)."""
    from pkcs11_check.core._report_records import _build_detail_from_report_records

    detail = _build_detail_from_report_records(
        [
            {
                "$report_type": "TestReport",
                "nodeid": "tests/test_x.py::test_a",
                "when": "setup",
                "outcome": "failed",
                "longrepr": {"reprcrash": {"message": 0}},
            }
        ]
    )
    assert detail is not None
    assert detail.get("diagnostic_damage") is True
    assert detail.get("incomplete") is True

    def _render(detail: dict[str, Any]) -> str:
        # Route through the production supplemental merge first
        # (file_runner merges supplemental details before writing).
        from pkcs11_check.core._unit_details import _merge_supplemental_special_details

        merged = _merge_supplemental_special_details({"tests/test_x.py": detail}, {})
        state = FileRunState(
            units=["tests/test_x.py"],
            fingerprint="fp",
            results=[FileRunResult("tests/test_x.py", "failed", 1, 0.1)],
        )
        output = tmp_path / "results.xml"
        write_isolated_junit_report(output, state, per_unit_details=merged)
        return output.read_text(encoding="utf-8")

    rendered = _render(detail)
    assert "pytest collection failed" not in rendered

    legacy_detail = dict(detail)
    legacy_detail.pop("diagnostic_damage", None)
    rendered_legacy = _render(legacy_detail)
    assert "pytest collection failed" in rendered_legacy


def test_run_isolated_pytest_units_resume_json_streams_complete_cache(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    seen_cmds: list[list[str]] = []
    units = ["test_a.py"]
    pytest_args = ["--p11-module", "/tmp/module.so"]
    state_file = tmp_path / "state.json"
    results_path = tmp_path / "results.json"
    report_jsonl_path = tmp_path / "report.jsonl"

    def fake_run(
        cmd: list[str],
        *,
        env: dict[str, str] | None = None,
        timeout: int = 0,
    ) -> tuple[int, str, str]:
        del env, timeout
        seen_cmds.append(list(cmd))
        return (0, "", "")

    def load_all_forbidden(
        _state_file: Path, _units: list[str]
    ) -> dict[str, list[dict[str, object]]]:
        pytest.fail("complete resume finalization must stream cached report-record shards")

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)
    monkeypatch.setattr(
        file_runner_mod,
        "_load_cached_report_records_by_unit",
        load_all_forbidden,
    )
    save_run_state(
        state_file,
        FileRunState(
            units=units,
            fingerprint=build_state_fingerprint(units, pytest_args),
            results=[FileRunResult("test_a.py", "passed", 0, 0.1)],
        ),
    )
    _write_unit_report_record_cache(
        state_file,
        "test_a.py",
        [
            {
                "$report_type": "TestReport",
                "nodeid": "test_a.py::test_case",
                "when": "call",
                "outcome": "passed",
            },
            {
                "$report_type": "SelectionReport",
                "selection_coverage": {
                    "encrypt_roundtrip": {
                        "selected_mechanisms": ["CKM_AES_CBC"],
                        "rejected_mechanisms": [],
                        "rejected_reason_counts": {},
                    }
                },
            },
            {
                "$report_type": "CoverageReport",
                "function_coverage": {
                    "available": 1,
                    "called_names": ["C_Encrypt"],
                    "uncalled_names": [],
                    "called_counts": {"C_Encrypt": 1},
                    "bootstrap_counts": {},
                },
                "mechanism_coverage": {
                    "available": 1,
                    "available_names": ["CKM_AES_CBC"],
                    "invoked": 1,
                    "invoked_names": ["CKM_AES_CBC"],
                    "invoked_counts": {"CKM_AES_CBC": 1},
                    "not_invoked": 0,
                    "not_invoked_names": [],
                    "invoked_detail": ["encrypt_roundtrip"],
                    "invoked_detail_counts": {"encrypt_roundtrip": 1},
                },
            },
            _SESSION_ENDED,
        ],
    )

    exit_code = run_isolated_pytest_units(
        units,
        pytest_args,
        timeout=12,
        state_file=state_file,
        policy_file=None,
        report_config=IsolatedReportConfig(
            "json",
            results_path,
            jsonl_path=report_jsonl_path,
        ),
        resume=True,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="file",
    )

    assert exit_code == 0
    assert seen_cmds == []
    assert "test_a.py::test_case" in report_jsonl_path.read_text(encoding="utf-8")
    report = json.loads(results_path.read_text(encoding="utf-8"))
    assert report["units"][0]["counts"]["passed"] == 1
    coverage = json.loads((tmp_path / "coverage.json").read_text(encoding="utf-8"))
    assert coverage["mechanism_coverage"]["invoked_names"] == ["CKM_AES_CBC"]


def test_run_isolated_pytest_units_resume_json_streams_complete_existing_report(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    seen_cmds: list[list[str]] = []
    units = ["test_a.py"]
    pytest_args = ["--p11-module", "/tmp/module.so"]
    state_file = tmp_path / "state.json"
    results_path = tmp_path / "results.json"
    report_jsonl_path = tmp_path / "report.jsonl"

    def fake_run(
        cmd: list[str],
        *,
        env: dict[str, str] | None = None,
        timeout: int = 0,
    ) -> tuple[int, str, str]:
        del env, timeout
        seen_cmds.append(list(cmd))
        return (0, "", "")

    def extract_all_forbidden(
        _jsonl_path: Path, *, candidate_targets: set[str]
    ) -> dict[str, list[dict[str, object]]]:
        del candidate_targets
        pytest.fail("complete resume fallback must stream existing report records")

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)
    monkeypatch.setattr(
        file_runner_mod,
        "_extract_unit_report_records_from_jsonl",
        extract_all_forbidden,
    )
    save_run_state(
        state_file,
        FileRunState(
            units=units,
            fingerprint=build_state_fingerprint(units, pytest_args),
            results=[FileRunResult("test_a.py", "passed", 0, 0.1)],
        ),
    )
    report_jsonl_path.write_text(
        "\n".join(
            [
                _unit_marker("test_a.py"),
                _jsonl_line(nodeid="test_a.py::test_case", when="call", outcome="passed"),
                json.dumps(
                    {
                        "$report_type": "SelectionReport",
                        "selection_coverage": {
                            "encrypt_roundtrip": {
                                "selected_mechanisms": ["CKM_AES_CBC"],
                                "rejected_mechanisms": [],
                                "rejected_reason_counts": {},
                            }
                        },
                    }
                ),
                json.dumps(
                    {
                        "$report_type": "CoverageReport",
                        "function_coverage": {
                            "available": 1,
                            "called_names": ["C_Encrypt"],
                            "uncalled_names": [],
                            "called_counts": {"C_Encrypt": 1},
                            "bootstrap_counts": {},
                        },
                        "mechanism_coverage": {
                            "available": 1,
                            "available_names": ["CKM_AES_CBC"],
                            "invoked": 1,
                            "invoked_names": ["CKM_AES_CBC"],
                            "invoked_counts": {"CKM_AES_CBC": 1},
                            "not_invoked": 0,
                            "not_invoked_names": [],
                            "invoked_detail": ["encrypt_roundtrip"],
                            "invoked_detail_counts": {"encrypt_roundtrip": 1},
                        },
                    }
                ),
                json.dumps(_SESSION_ENDED),
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    exit_code = run_isolated_pytest_units(
        units,
        pytest_args,
        timeout=12,
        state_file=state_file,
        policy_file=None,
        report_config=IsolatedReportConfig(
            "json",
            results_path,
            jsonl_path=report_jsonl_path,
        ),
        resume=True,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="file",
    )

    assert exit_code == 0
    assert seen_cmds == []
    report = json.loads(results_path.read_text(encoding="utf-8"))
    assert report["units"][0]["counts"]["passed"] == 1
    coverage = json.loads((tmp_path / "coverage.json").read_text(encoding="utf-8"))
    assert coverage["mechanism_coverage"]["invoked_names"] == ["CKM_AES_CBC"]


def test_run_isolated_pytest_units_resume_json_streams_partial_existing_report(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    units = ["test_a.py", "test_b.py"]
    pytest_args = ["--p11-module", "/tmp/module.so"]
    state_file = tmp_path / "state.json"
    results_path = tmp_path / "results.json"
    report_jsonl_path = tmp_path / "report.jsonl"

    def fake_run(
        cmd: list[str],
        *,
        env: dict[str, str] | None = None,
        timeout: int = 0,
    ) -> tuple[int, str, str]:
        _fw2_cleanup = (env or {}).get("PKCS11_CHECK_CLEANUP_EVIDENCE")
        del env, timeout
        for i, arg in enumerate(cmd):
            if arg == "--report-log" and i + 1 < len(cmd):
                if _fw2_cleanup:
                    Path(_fw2_cleanup).write_text(
                        '{"schema":1,"kind":"module_finalize","phase":"intent","seq":1,"pid":4242}\n'
                        '{"schema":1,"kind":"module_finalize","phase":"outcome","outcome":"ok","rv":0,"seq":2,"pid":4242}\n',
                        encoding="utf-8",
                    )
                Path(cmd[i + 1]).write_text(
                    "\n".join(
                        [
                            json.dumps({"$report_type": "SessionStart"}),
                            _jsonl_line(
                                nodeid="test_b.py::test_new",
                                when="call",
                                outcome="passed",
                            ),
                            json.dumps(
                                {
                                    "$report_type": "SelectionReport",
                                    "selection_coverage": {
                                        "encrypt_roundtrip": {
                                            "selected_mechanisms": ["CKM_AES_GCM"],
                                            "rejected_mechanisms": [],
                                            "rejected_reason_counts": {},
                                        }
                                    },
                                }
                            ),
                            json.dumps(
                                {
                                    "$report_type": "CoverageReport",
                                    "function_coverage": {
                                        "available": 1,
                                        "called_names": ["C_Encrypt"],
                                        "uncalled_names": [],
                                        "called_counts": {"C_Encrypt": 1},
                                        "bootstrap_counts": {},
                                    },
                                    "mechanism_coverage": {
                                        "available": 2,
                                        "available_names": ["CKM_AES_CBC", "CKM_AES_GCM"],
                                        "invoked": 1,
                                        "invoked_names": ["CKM_AES_GCM"],
                                        "invoked_counts": {"CKM_AES_GCM": 1},
                                        "not_invoked": 1,
                                        "not_invoked_names": ["CKM_AES_CBC"],
                                        "invoked_detail": ["encrypt_roundtrip"],
                                        "invoked_detail_counts": {"encrypt_roundtrip": 1},
                                    },
                                }
                            ),
                            json.dumps({"$report_type": "SessionFinish", "exitstatus": 0}),
                        ]
                    )
                    + "\n",
                    encoding="utf-8",
                )
                break
        return (0, "", "")

    def extract_all_forbidden(
        _jsonl_path: Path, *, candidate_targets: set[str]
    ) -> dict[str, list[dict[str, object]]]:
        del candidate_targets
        pytest.fail("partial resume fallback must stream existing report records")

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)
    monkeypatch.setattr(
        file_runner_mod,
        "_extract_unit_report_records_from_jsonl",
        extract_all_forbidden,
    )
    save_run_state(
        state_file,
        FileRunState(
            units=units,
            fingerprint=build_state_fingerprint(units, pytest_args),
            results=[FileRunResult("test_a.py", "passed", 0, 0.1)],
        ),
    )
    report_jsonl_path.write_text(
        "\n".join(
            [
                _unit_marker("test_a.py"),
                json.dumps({"$report_type": "SessionStart"}),
                _jsonl_line(nodeid="test_a.py::test_old", when="call", outcome="passed"),
                json.dumps(
                    {
                        "$report_type": "SelectionReport",
                        "selection_coverage": {
                            "encrypt_roundtrip": {
                                "selected_mechanisms": ["CKM_AES_CBC"],
                                "rejected_mechanisms": [],
                                "rejected_reason_counts": {},
                            }
                        },
                    }
                ),
                json.dumps(
                    {
                        "$report_type": "CoverageReport",
                        "function_coverage": {
                            "available": 1,
                            "called_names": ["C_Encrypt"],
                            "uncalled_names": [],
                            "called_counts": {"C_Encrypt": 1},
                            "bootstrap_counts": {},
                        },
                        "mechanism_coverage": {
                            "available": 2,
                            "available_names": ["CKM_AES_CBC", "CKM_AES_GCM"],
                            "invoked": 1,
                            "invoked_names": ["CKM_AES_CBC"],
                            "invoked_counts": {"CKM_AES_CBC": 1},
                            "not_invoked": 1,
                            "not_invoked_names": ["CKM_AES_GCM"],
                            "invoked_detail": ["encrypt_roundtrip"],
                            "invoked_detail_counts": {"encrypt_roundtrip": 1},
                        },
                    }
                ),
                json.dumps(_SESSION_ENDED),
                _unit_marker("test_b.py"),
                json.dumps({"$report_type": "SessionStart"}),
                _jsonl_line(nodeid="test_b.py::test_stale", when="call", outcome="failed"),
                json.dumps(
                    {
                        "$report_type": "CoverageReport",
                        "function_coverage": {
                            "available": 1,
                            "called_names": ["C_Encrypt"],
                            "uncalled_names": [],
                            "called_counts": {"C_Encrypt": 1},
                            "bootstrap_counts": {},
                        },
                        "mechanism_coverage": {
                            "available": 2,
                            "available_names": ["CKM_AES_CBC", "CKM_AES_GCM"],
                            "invoked": 1,
                            "invoked_names": ["CKM_AES_CBC"],
                            "invoked_counts": {"CKM_AES_CBC": 1},
                            "not_invoked": 1,
                            "not_invoked_names": ["CKM_AES_GCM"],
                            "invoked_detail": ["encrypt_roundtrip"],
                            "invoked_detail_counts": {"encrypt_roundtrip": 1},
                        },
                    }
                ),
                json.dumps({"$report_type": "SessionFinish", "exitstatus": 0}),
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    exit_code = run_isolated_pytest_units(
        units,
        pytest_args,
        timeout=12,
        state_file=state_file,
        policy_file=None,
        report_config=IsolatedReportConfig(
            "json",
            results_path,
            jsonl_path=report_jsonl_path,
        ),
        resume=True,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="file",
    )

    assert exit_code == 0
    merged_report = report_jsonl_path.read_text(encoding="utf-8")
    assert "test_a.py::test_old" in merged_report
    assert "test_b.py::test_new" in merged_report
    assert "test_b.py::test_stale" not in merged_report
    results = json.loads(results_path.read_text(encoding="utf-8"))
    assert [unit["target"] for unit in results["units"]] == units
    assert [unit["counts"]["passed"] for unit in results["units"]] == [1, 1]
    coverage = json.loads((tmp_path / "coverage.json").read_text(encoding="utf-8"))
    assert coverage["mechanism_coverage"]["invoked_names"] == ["CKM_AES_CBC", "CKM_AES_GCM"]


def _resume_file_harness(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> tuple[list[list[str]], list[str], list[str], Path, Path, Path]:
    """Build the resume-harness preamble shared by the two resume-json tests.

    Two units, fixed pytest args, state/results/report paths, and the
    canned-JSONL ``fake_run`` installed as ``_run_subprocess_tee``.
    Returns (seen_cmds, units, pytest_args, state_file, results_path,
    report_jsonl_path). The ``save_run_state`` call stays with the
    caller (its records differ per test).
    """
    seen_cmds: list[list[str]] = []
    units = ["test_a.py", "test_b.py"]
    pytest_args = ["--p11-module", "/tmp/module.so"]
    state_file = tmp_path / "state.json"
    results_path = tmp_path / "results.json"
    report_jsonl_path = tmp_path / "report.jsonl"

    def fake_run(
        cmd: list[str],
        *,
        env: dict[str, str] | None = None,
        timeout: int = 0,
    ) -> tuple[int, str, str]:
        _fw2_cleanup = (env or {}).get("PKCS11_CHECK_CLEANUP_EVIDENCE")
        del env, timeout
        seen_cmds.append(list(cmd))
        for i, arg in enumerate(cmd):
            if arg == "--report-log" and i + 1 < len(cmd):
                jsonl_path = Path(cmd[i + 1])
                if _fw2_cleanup:
                    Path(_fw2_cleanup).write_text(
                        '{"schema":1,"kind":"module_finalize","phase":"intent","seq":1,"pid":4242}\n'
                        '{"schema":1,"kind":"module_finalize","phase":"outcome","outcome":"ok","rv":0,"seq":2,"pid":4242}\n',
                        encoding="utf-8",
                    )
                jsonl_path.write_text(
                    "\n".join(
                        [
                            json.dumps({"$report_type": "SessionStart"}),
                            _jsonl_line(
                                nodeid="test_b.py::test_case",
                                when="call",
                                outcome="passed",
                            ),
                            json.dumps(
                                {
                                    "$report_type": "SelectionReport",
                                    "selection_coverage": {
                                        "encrypt_roundtrip": {
                                            "selected_mechanisms": ["CKM_AES_GCM"],
                                            "rejected_mechanisms": [],
                                            "rejected_reason_counts": {},
                                        }
                                    },
                                }
                            ),
                            json.dumps(
                                {
                                    "$report_type": "CoverageReport",
                                    "function_coverage": {
                                        "available": 1,
                                        "called_names": ["C_Encrypt"],
                                        "uncalled_names": [],
                                        "called_counts": {"C_Encrypt": 1},
                                        "bootstrap_counts": {},
                                    },
                                    "mechanism_coverage": {
                                        "available": 2,
                                        "available_names": ["CKM_AES_CBC", "CKM_AES_GCM"],
                                        "invoked": 1,
                                        "invoked_names": ["CKM_AES_GCM"],
                                        "invoked_counts": {"CKM_AES_GCM": 1},
                                        "not_invoked": 1,
                                        "not_invoked_names": ["CKM_AES_CBC"],
                                        "invoked_detail": ["encrypt_roundtrip"],
                                        "invoked_detail_counts": {"encrypt_roundtrip": 1},
                                    },
                                }
                            ),
                            json.dumps({"$report_type": "SessionFinish", "exitstatus": 0}),
                        ]
                    )
                    + "\n",
                    encoding="utf-8",
                )
                break
        return (0, "", "")

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)
    return seen_cmds, units, pytest_args, state_file, results_path, report_jsonl_path


def test_run_isolated_pytest_units_resume_json_uses_state_records_without_coverage_report(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    seen_cmds, units, pytest_args, state_file, results_path, report_jsonl_path = (
        _resume_file_harness(monkeypatch, tmp_path)
    )
    save_run_state(
        state_file,
        FileRunState(
            units=units,
            fingerprint=build_state_fingerprint(units, pytest_args),
            # B was never attempted; its saved report records are absent too.
            results=[FileRunResult("test_a.py", "passed", 0, 0.1)],
        ),
    )
    # A completed unit persists its report records as a per-unit shard (this is
    # what the real runner writes on completion); the merge reloads them from
    # there on resume. state.json no longer carries an inline copy.
    _write_unit_report_record_cache(
        state_file,
        "test_a.py",
        [
            {
                "$report_type": "TestReport",
                "nodeid": "test_a.py::test_case",
                "when": "call",
                "outcome": "passed",
                "duration": 0.1,
            },
            {
                "$report_type": "SelectionReport",
                "selection_coverage": {
                    "encrypt_roundtrip": {
                        "selected_mechanisms": ["CKM_AES_CBC"],
                        "rejected_mechanisms": [],
                        "rejected_reason_counts": {},
                    }
                },
            },
            _SESSION_ENDED,
        ],
    )

    exit_code = run_isolated_pytest_units(
        units,
        pytest_args,
        timeout=12,
        state_file=state_file,
        policy_file=None,
        report_config=IsolatedReportConfig(
            "json",
            results_path,
            jsonl_path=report_jsonl_path,
        ),
        resume=True,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="file",
    )

    assert exit_code == 0
    assert len(seen_cmds) == 1
    report = json.loads(results_path.read_text(encoding="utf-8"))
    units_by_target = {unit["target"]: unit for unit in report["units"]}
    assert units_by_target["test_a.py"]["counts"]["passed"] == 1
    assert units_by_target["test_b.py"]["counts"]["passed"] == 1
    merged_jsonl = report_jsonl_path.read_text(encoding="utf-8")
    assert "test_a.py::test_case" in merged_jsonl
    assert "test_b.py::test_case" in merged_jsonl


def test_write_unit_report_record_cache_from_jsonl_paths_streams_sources(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    state_file = tmp_path / "state.json"
    first = tmp_path / "first.jsonl"
    second = tmp_path / "second.jsonl"
    first.write_text(
        "\n".join(
            [
                json.dumps(
                    {
                        "$report_type": "TestReport",
                        "nodeid": "test_a.py::test_one",
                        "when": "call",
                        "outcome": "passed",
                    }
                ),
                "not json",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    second.write_text(
        json.dumps(
            {
                "$report_type": "SelectionReport",
                "selection_coverage": {
                    "encrypt_roundtrip": {
                        "selected_mechanisms": ["CKM_AES_CBC"],
                        "rejected_mechanisms": [],
                        "rejected_reason_counts": {},
                    }
                },
            }
        )
        + "\n",
        encoding="utf-8",
    )

    def load_all_forbidden(_path: Path) -> list[dict[str, object]]:
        pytest.fail("cache writes from JSONL paths must stream records")

    monkeypatch.setattr(file_runner_mod, "_load_report_log_records", load_all_forbidden)
    monkeypatch.setattr(report_records_mod, "_load_report_log_records", load_all_forbidden)

    file_runner_mod._write_unit_report_record_cache_from_jsonl_paths(
        state_file,
        "test_a.py",
        [first, tmp_path / "missing.jsonl", second],
    )

    cache_text = file_runner_mod._report_record_cache_path(state_file, "test_a.py").read_text(
        encoding="utf-8"
    )
    # The missing (zero-record) source still owns an attempt slot:
    # its marker-only segment keeps ordinal launch pairing exact
    # for consumers (tier-2 R12), shifting later markers by one.
    assert [json.loads(line) for line in cache_text.splitlines()] == [
        {"$report_type": "IsolatedUnitReport", "target": "test_a.py", "attempt": 0},
        {
            "$report_type": "TestReport",
            "nodeid": "test_a.py::test_one",
            "when": "call",
            "outcome": "passed",
        },
        {"$report_type": "IsolatedUnitReport", "target": "test_a.py", "attempt": 1},
        {"$report_type": "IsolatedUnitReport", "target": "test_a.py", "attempt": 2},
        {
            "$report_type": "SelectionReport",
            "selection_coverage": {
                "encrypt_roundtrip": {
                    "selected_mechanisms": ["CKM_AES_CBC"],
                    "rejected_mechanisms": [],
                    "rejected_reason_counts": {},
                }
            },
        },
    ]


def test_cache_writer_supplement_source_tagged_non_launch(tmp_path: Path) -> None:
    """Tier-2 R13 F1: recovery-supplement sources frame with a tagged
    marker (consuming its own attempt slot, tier-1 delta), so the
    following real launch segments cleanly and ordinal pairing never
    shifts."""
    from pkcs11_check.core._durability_io import supplements_path

    state_file = tmp_path / "state.json"
    supplements = supplements_path(state_file, "test_a.py")
    supplements.write_text(
        json.dumps({"$report_type": "CallCountersLost", "end_state": "killed"}) + "\n",
        encoding="utf-8",
    )
    launch = tmp_path / "launch.jsonl"
    launch.write_text(
        json.dumps({"$report_type": "SessionStart"})
        + "\n"
        + json.dumps(
            {
                "$report_type": "TestReport",
                "nodeid": "test_a.py::test_one",
                "when": "call",
                "outcome": "passed",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    file_runner_mod._write_unit_report_record_cache_from_jsonl_paths(
        state_file, "test_a.py", [supplements, launch]
    )
    records = [
        json.loads(line)
        for line in file_runner_mod._report_record_cache_path(state_file, "test_a.py")
        .read_text(encoding="utf-8")
        .splitlines()
    ]
    assert records[0] == {
        "$report_type": "IsolatedUnitReport",
        "target": "test_a.py",
        "attempt": 0,
        "supplement": True,
    }
    assert records[1]["$report_type"] == "CallCountersLost"
    assert records[2] == {"$report_type": "SessionStart"}
    assert records[3] == {
        "$report_type": "IsolatedUnitReport",
        "target": "test_a.py",
        "attempt": 1,
    }
    segments = report_records_mod._split_report_segments(records)
    assert report_records_mod._segment_is_supplement(segments[0])
    assert not report_records_mod._segment_is_supplement(segments[1])


def test_cache_writer_multi_batch_supplement_all_tagged(tmp_path: Path) -> None:
    """Tier-1 delta: supplements append one SessionStart bookend per
    recovery batch, so EVERY batch must frame tagged -- a later
    untagged batch would segment as a launch and consume an ordinal."""
    from pkcs11_check.core._durability_io import supplements_path

    state_file = tmp_path / "state.json"
    supplements = supplements_path(state_file, "test_a.py")
    batch = (
        json.dumps({"$report_type": "SessionStart"})
        + "\n"
        + json.dumps({"$report_type": "CallCountersLost", "end_state": "killed"})
        + "\n"
    )
    supplements.write_text(batch + batch, encoding="utf-8")
    file_runner_mod._write_unit_report_record_cache_from_jsonl_paths(
        state_file, "test_a.py", [supplements]
    )
    records = [
        json.loads(line)
        for line in file_runner_mod._report_record_cache_path(state_file, "test_a.py")
        .read_text(encoding="utf-8")
        .splitlines()
    ]
    segments = report_records_mod._split_report_segments(records)
    assert len(segments) == 2
    assert all(report_records_mod._segment_is_supplement(seg) for seg in segments)


def test_cache_writer_mixed_sources_attempts_unique(tmp_path: Path) -> None:
    """Tier-1 delta 2: production ordering (supplements, prior-cache
    snapshot, fresh child) must emit no duplicate (target, attempt)
    pair -- copied markers renumber ONLY on collision, so the
    prior-only stream stays byte-identical (companion test below)."""
    from pkcs11_check.core._durability_io import supplements_path

    state_file = tmp_path / "state.json"
    supplements = supplements_path(state_file, "test_a.py")
    supplements.write_text(
        json.dumps({"$report_type": "SessionStart"})
        + "\n"
        + json.dumps({"$report_type": "CallCountersLost", "end_state": "killed"})
        + "\n",
        encoding="utf-8",
    )
    prior = tmp_path / "prior.jsonl"
    prior.write_text(
        "\n".join(
            [
                json.dumps({"$report_type": "SessionStart"}),
                json.dumps(
                    {"$report_type": "IsolatedUnitReport", "target": "test_a.py", "attempt": 0}
                ),
                json.dumps(
                    {
                        "$report_type": "TestReport",
                        "nodeid": "test_a.py::test_one",
                        "when": "call",
                        "outcome": "passed",
                    }
                ),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    child = tmp_path / "child.jsonl"
    child.write_text(
        json.dumps({"$report_type": "SessionStart"})
        + "\n"
        + json.dumps(
            {
                "$report_type": "TestReport",
                "nodeid": "test_a.py::test_one",
                "when": "call",
                "outcome": "passed",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    file_runner_mod._write_unit_report_record_cache_from_jsonl_paths(
        state_file, "test_a.py", [supplements, prior, child]
    )
    records = [
        json.loads(line)
        for line in file_runner_mod._report_record_cache_path(state_file, "test_a.py")
        .read_text(encoding="utf-8")
        .splitlines()
    ]
    attempts = [r["attempt"] for r in records if r.get("$report_type") == "IsolatedUnitReport"]
    assert len(attempts) == len(set(attempts)) == 3
    segments = report_records_mod._split_report_segments(records)
    assert report_records_mod._segment_is_supplement(segments[0])
    assert not report_records_mod._segment_is_supplement(segments[1])
    assert not report_records_mod._segment_is_supplement(segments[2])


def test_cache_writer_renumbered_attempt_not_reused_by_later_copy(tmp_path: Path) -> None:
    """Tier-2 R16: supplements + multi-launch prior cache. The first
    prior marker renumbers across the class boundary; a later prior
    marker whose raw attempt equals that renumbered value must
    renumber too, or the writer itself collides two launches."""
    from pkcs11_check.core._durability_io import supplements_path

    state_file = tmp_path / "state.json"
    supplements = supplements_path(state_file, "test_a.py")
    supplements.write_text(
        json.dumps({"$report_type": "SessionStart"})
        + "\n"
        + json.dumps({"$report_type": "CallCountersLost", "end_state": "killed"})
        + "\n",
        encoding="utf-8",
    )

    def _launch(attempt: int, *, empty: bool) -> list[str]:
        if empty:
            return [
                json.dumps(
                    {
                        "$report_type": "IsolatedUnitReport",
                        "target": "test_a.py",
                        "attempt": attempt,
                    }
                )
            ]
        return [
            json.dumps({"$report_type": "SessionStart"}),
            json.dumps(
                {"$report_type": "IsolatedUnitReport", "target": "test_a.py", "attempt": attempt}
            ),
            json.dumps(
                {
                    "$report_type": "TestReport",
                    "nodeid": "test_a.py::test_one",
                    "when": "call",
                    "outcome": "passed",
                }
            ),
        ]

    # Production children are raw logs (SessionStart + reports, no
    # marker of their own) -- tier-2 R17.
    child = tmp_path / "child.jsonl"
    child.write_text(
        json.dumps({"$report_type": "SessionStart"})
        + "\n"
        + json.dumps(
            {
                "$report_type": "TestReport",
                "nodeid": "test_a.py::test_one",
                "when": "call",
                "outcome": "passed",
            }
        )
        + "\n",
        encoding="utf-8",
    )

    for label, prior_launches in (
        ("three-full", [(0, False), (1, False), (2, False)]),
        ("empty-empty-full", [(0, True), (1, True), (2, False)]),
    ):
        prior = tmp_path / f"prior-{label}.jsonl"
        prior.write_text(
            "\n".join(line for att, emp in prior_launches for line in _launch(att, empty=emp))
            + "\n",
            encoding="utf-8",
        )
        file_runner_mod._write_unit_report_record_cache_from_jsonl_paths(
            state_file, "test_a.py", [supplements, prior, child]
        )
        records = [
            json.loads(line)
            for line in file_runner_mod._report_record_cache_path(state_file, "test_a.py")
            .read_text(encoding="utf-8")
            .splitlines()
        ]
        attempts = [r["attempt"] for r in records if r.get("$report_type") == "IsolatedUnitReport"]
        # supplement + 3 prior launches + child: every attempt unique
        # AND in ingestion order (tier-2 R17: attempt is an
        # ingestion-order marker; out-of-order values lose
        # first_attempt findings downstream).
        assert len(attempts) == len(set(attempts)) == 5, (label, attempts)
        assert attempts == sorted(attempts), (label, attempts)
        segments = report_records_mod._split_report_segments(records)
        assert len(segments) == 5, label
        assert report_records_mod._segment_is_supplement(segments[0]), label


def test_cache_writer_prior_cache_source_no_duplicate_marker(tmp_path: Path) -> None:
    """Tier-2 R13 F1: a prior-cache source already carrying its marker
    after SessionStart must not gain a second synthesized marker --
    one launch stays one segment."""
    state_file = tmp_path / "state.json"
    prior = tmp_path / "prior.jsonl"
    prior.write_text(
        "\n".join(
            [
                json.dumps({"$report_type": "SessionStart"}),
                json.dumps(
                    {"$report_type": "IsolatedUnitReport", "target": "test_a.py", "attempt": 0}
                ),
                json.dumps(
                    {
                        "$report_type": "TestReport",
                        "nodeid": "test_a.py::test_one",
                        "when": "call",
                        "outcome": "passed",
                    }
                ),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    file_runner_mod._write_unit_report_record_cache_from_jsonl_paths(
        state_file, "test_a.py", [prior]
    )
    records = [
        json.loads(line)
        for line in file_runner_mod._report_record_cache_path(state_file, "test_a.py")
        .read_text(encoding="utf-8")
        .splitlines()
    ]
    markers = [r for r in records if r.get("$report_type") == "IsolatedUnitReport"]
    assert markers == [{"$report_type": "IsolatedUnitReport", "target": "test_a.py", "attempt": 0}]
    segments = report_records_mod._split_report_segments(records)
    assert len(segments) == 1


def test_split_report_segments_empty_launch_keeps_ordinal() -> None:
    """Tier-2 R13 F1 control: a genuine marker-only empty launch is a
    segment of its own (untagged), so it still consumes its ordinal."""
    records: list[dict[str, Any]] = [
        {"$report_type": "IsolatedUnitReport", "target": "u", "attempt": 0},
        {"$report_type": "SessionStart"},
        {"$report_type": "IsolatedUnitReport", "target": "u", "attempt": 1},
        {"$report_type": "TestReport", "nodeid": "u::t"},
    ]
    segments = report_records_mod._split_report_segments(records)
    assert [len(seg) for seg in segments] == [1, 3]
    assert not report_records_mod._segment_is_supplement(segments[0])


def test_write_unit_report_record_cache_bool_attempt_marker_not_treated_as_valid(
    tmp_path: Path,
) -> None:
    """N13 (second half): writer/parser must agree that a bool is not a valid attempt.

    ``isinstance(x, int)`` is True for ``x = True`` in Python, so a marker with
    ``"attempt": True`` would previously make the writer's ``next_attempt``
    tracking treat it as a real attempt 0 (bumping to 1) even though the shared
    parser (``report_log.iter_classification_occurrences``) rejects a bool
    attempt as malformed and never establishes attribution from it. A second,
    unmarked source processed afterwards exposes the disagreement: its
    synthesized marker's attempt number reveals what the writer believed
    ``next_attempt`` was.
    """
    state_file = tmp_path / "state.json"
    first = tmp_path / "first.jsonl"
    first.write_text(
        "\n".join(
            [
                json.dumps(
                    {"$report_type": "IsolatedUnitReport", "target": "test_a.py", "attempt": True}
                ),
                json.dumps(
                    {
                        "$report_type": "TestReport",
                        "nodeid": "test_a.py::test_one",
                        "when": "call",
                        "outcome": "passed",
                    }
                ),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    second = tmp_path / "second.jsonl"
    second.write_text(
        json.dumps(
            {
                "$report_type": "TestReport",
                "nodeid": "test_a.py::test_two",
                "when": "call",
                "outcome": "passed",
            }
        )
        + "\n",
        encoding="utf-8",
    )

    file_runner_mod._write_unit_report_record_cache_from_jsonl_paths(
        state_file, "test_a.py", [first, second]
    )

    cache_text = file_runner_mod._report_record_cache_path(state_file, "test_a.py").read_text(
        encoding="utf-8"
    )
    recs = [json.loads(line) for line in cache_text.splitlines()]
    synthesized_markers = [
        r
        for r in recs
        if r.get("$report_type") == "IsolatedUnitReport" and r.get("attempt") is not True
    ]
    # `second` has no marker of its own, so one is synthesized for it. The bool
    # marker in `first` must NOT have counted toward next_attempt (the parser never
    # honors it either), so the synthesized marker must start back at attempt 0 --
    # not attempt 2, which is what `True + 1` would have produced.
    assert synthesized_markers == [
        {"$report_type": "IsolatedUnitReport", "target": "test_a.py", "attempt": 0}
    ]


def test_write_report_jsonl_adds_owner_boundaries_to_legacy_cache_shards(
    tmp_path: Path,
) -> None:
    state_file = tmp_path / "state.json"
    report_path = tmp_path / "report.jsonl"
    records = {
        "test_a.py": {
            "$report_type": "TestReport",
            "nodeid": "test_a.py::test_a",
            "when": "call",
            "outcome": "failed",
        },
        "test_b.py": {
            "$report_type": "TestReport",
            "nodeid": "test_b.py::test_b",
            "when": "call",
            "outcome": "failed",
        },
    }
    for unit, record in records.items():
        _write_unit_report_record_cache(state_file, unit, [record])

    assert report_records_mod._write_report_jsonl_from_record_sources(
        state_file,
        units=list(records),
        inline_records_by_unit={},
        output_path=report_path,
    )

    assert [json.loads(line) for line in report_path.read_text(encoding="utf-8").splitlines()] == [
        {"$report_type": "IsolatedUnitReport", "target": "test_a.py", "attempt": 0},
        records["test_a.py"],
        {"$report_type": "IsolatedUnitReport", "target": "test_b.py", "attempt": 0},
        records["test_b.py"],
    ]


def test_cache_attempt_checkpoint_keeps_all_attempt_sources(tmp_path: Path) -> None:
    state_file = tmp_path / "state.json"
    first = tmp_path / "first.jsonl"
    second = tmp_path / "second.jsonl"
    first.write_text(
        json.dumps(
            {
                "$report_type": "TestReport",
                "nodeid": "test_a.py::test_crashed",
                "when": "call",
                "outcome": "failed",
                "longrepr": "provider crash",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    second.write_text(
        "\n".join(
            [
                json.dumps({"$report_type": "SessionStart"}),
                json.dumps({"$report_type": "SessionFinish", "exitstatus": 1}),
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    file_runner_mod._cache_attempt_report(
        state_file=state_file,
        unit="test_a.py",
        jsonl_path=first,
        jsonl_paths=[first],
        detail={"counts": {"failed": 1}, "tests": []},
        status="crashed",
        returncode=-11,
        session_exitstatus=None,
    )
    file_runner_mod._cache_attempt_report(
        state_file=state_file,
        unit="test_a.py",
        jsonl_path=second,
        jsonl_paths=[first, second],
        detail={"counts": {"failed": 1}, "tests": []},
        status="failed",
        returncode=1,
        session_exitstatus=1,
    )

    cached = _load_cached_report_records_by_unit(state_file, ["test_a.py"])["test_a.py"]
    # The second source's first record is a SessionStart: the marker is written AFTER it
    # (not before), so a reader resetting attribution provenance on SessionStart resets
    # BEFORE the marker establishes it, not after (BRANCH-REVIEW M1 fix) -- see
    # `_write_unit_report_record_cache_from_jsonl_paths`.
    assert [record["$report_type"] for record in cached] == [
        "IsolatedUnitReport",
        "TestReport",
        "SessionStart",
        "IsolatedUnitReport",
        "SessionFinish",
    ]


def test_run_isolated_pytest_units_resume_json_rebuilds_multi_unit_log_without_coverage(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    seen_cmds: list[list[str]] = []
    units = ["test_a.py", "test_b.py"]
    pytest_args = ["--p11-module", "/tmp/module.so"]
    state_file = tmp_path / "state.json"
    results_path = tmp_path / "results.json"
    report_jsonl_path = tmp_path / "report.jsonl"

    def fake_run(
        cmd: list[str],
        *,
        env: dict[str, str] | None = None,
        timeout: int = 0,
    ) -> tuple[int, str, str]:
        del env, timeout
        seen_cmds.append(list(cmd))
        return (0, "", "")

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)
    save_run_state(
        state_file,
        FileRunState(
            units=units,
            fingerprint=build_state_fingerprint(units, pytest_args),
            results=[
                FileRunResult("test_a.py", "passed", 0, 0.1),
                FileRunResult("test_b.py", "passed", 0, 0.1),
            ],
        ),
    )
    report_jsonl_path.write_text(
        "\n".join(
            [
                _unit_marker("test_a.py"),
                json.dumps({"$report_type": "SessionStart"}),
                _jsonl_line(nodeid="test_a.py::test_case", when="call", outcome="passed"),
                json.dumps(_SESSION_ENDED),
                _unit_marker("test_b.py"),
                json.dumps({"$report_type": "SessionStart"}),
                _jsonl_line(nodeid="test_b.py::test_case", when="call", outcome="passed"),
                json.dumps(_SESSION_ENDED),
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    exit_code = run_isolated_pytest_units(
        units,
        pytest_args,
        timeout=12,
        state_file=state_file,
        policy_file=None,
        report_config=IsolatedReportConfig(
            "json",
            results_path,
            jsonl_path=report_jsonl_path,
        ),
        resume=True,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="file",
    )

    assert exit_code == 0
    assert seen_cmds == []
    report = json.loads(results_path.read_text(encoding="utf-8"))
    units_by_target = {unit["target"]: unit for unit in report["units"]}
    assert units_by_target["test_a.py"]["counts"]["passed"] == 1
    assert units_by_target["test_b.py"]["counts"]["passed"] == 1
    quality = json.loads((tmp_path / "quality.json").read_text(encoding="utf-8"))
    assert quality["summary"]["test_records"] == 2


def test_run_isolated_pytest_units_resume_json_merges_existing_report_log(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    seen_cmds, units, pytest_args, state_file, results_path, report_jsonl_path = (
        _resume_file_harness(monkeypatch, tmp_path)
    )
    save_run_state(
        state_file,
        FileRunState(
            units=units,
            fingerprint=build_state_fingerprint(units, pytest_args),
            # B was never attempted; its saved report records are absent too.
            results=[FileRunResult("test_a.py", "passed", 0, 0.1)],
            report_records_by_unit={
                "test_a.py": [
                    {"$report_type": "SessionStart"},
                    {
                        "$report_type": "TestReport",
                        "nodeid": "test_a.py::test_case",
                        "when": "call",
                        "outcome": "passed",
                        "duration": 0.1,
                    },
                    {
                        "$report_type": "SelectionReport",
                        "selection_coverage": {
                            "encrypt_roundtrip": {
                                "selected_mechanisms": ["CKM_AES_CBC"],
                                "rejected_mechanisms": [],
                                "rejected_reason_counts": {},
                            }
                        },
                    },
                    {
                        "$report_type": "CoverageReport",
                        "function_coverage": {
                            "available": 1,
                            "called_names": ["C_Encrypt"],
                            "uncalled_names": [],
                            "called_counts": {"C_Encrypt": 1},
                            "bootstrap_counts": {},
                        },
                        "mechanism_coverage": {
                            "available": 2,
                            "available_names": ["CKM_AES_CBC", "CKM_AES_GCM"],
                            "invoked": 1,
                            "invoked_names": ["CKM_AES_CBC"],
                            "invoked_counts": {"CKM_AES_CBC": 1},
                            "not_invoked": 1,
                            "not_invoked_names": ["CKM_AES_GCM"],
                            "invoked_detail": ["encrypt_roundtrip"],
                            "invoked_detail_counts": {"encrypt_roundtrip": 1},
                        },
                    },
                    {"$report_type": "SessionFinish", "exitstatus": 0},
                ],
            },
        ),
    )
    report_jsonl_path.write_text(
        "\n".join(
            [
                json.dumps({"$report_type": "SessionStart"}),
                _jsonl_line(nodeid="test_a.py::test_case", when="call", outcome="passed"),
                json.dumps(
                    {
                        "$report_type": "SelectionReport",
                        "selection_coverage": {
                            "encrypt_roundtrip": {
                                "selected_mechanisms": ["CKM_AES_CBC"],
                                "rejected_mechanisms": [],
                                "rejected_reason_counts": {},
                            }
                        },
                    }
                ),
                json.dumps(
                    {
                        "$report_type": "CoverageReport",
                        "function_coverage": {
                            "available": 1,
                            "called_names": ["C_Encrypt"],
                            "uncalled_names": [],
                            "called_counts": {"C_Encrypt": 1},
                            "bootstrap_counts": {},
                        },
                        "mechanism_coverage": {
                            "available": 2,
                            "available_names": ["CKM_AES_CBC", "CKM_AES_GCM"],
                            "invoked": 1,
                            "invoked_names": ["CKM_AES_CBC"],
                            "invoked_counts": {"CKM_AES_CBC": 1},
                            "not_invoked": 1,
                            "not_invoked_names": ["CKM_AES_GCM"],
                            "invoked_detail": ["encrypt_roundtrip"],
                            "invoked_detail_counts": {"encrypt_roundtrip": 1},
                        },
                    }
                ),
                json.dumps({"$report_type": "SessionFinish", "exitstatus": 0}),
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    exit_code = run_isolated_pytest_units(
        units,
        pytest_args,
        timeout=12,
        state_file=state_file,
        policy_file=None,
        report_config=IsolatedReportConfig(
            "json",
            results_path,
            jsonl_path=report_jsonl_path,
        ),
        resume=True,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="file",
    )

    assert exit_code == 0
    assert len(seen_cmds) == 1
    report = json.loads(results_path.read_text(encoding="utf-8"))
    units_by_target = {unit["target"]: unit for unit in report["units"]}
    assert units_by_target["test_a.py"]["counts"]["passed"] == 1
    assert units_by_target["test_b.py"]["counts"]["passed"] == 1
    merged_jsonl = report_jsonl_path.read_text(encoding="utf-8")
    assert "test_a.py::test_case" in merged_jsonl
    assert "test_b.py::test_case" in merged_jsonl
    coverage = json.loads((tmp_path / "coverage.json").read_text(encoding="utf-8"))
    assert coverage["mechanism_coverage"]["invoked_names"] == ["CKM_AES_CBC", "CKM_AES_GCM"]
    quality = json.loads((tmp_path / "quality.json").read_text(encoding="utf-8"))
    assert quality["summary"]["test_records"] == 2
    assert quality["selection_findings"][0]["selected_mechanisms"] == [
        "CKM_AES_CBC",
        "CKM_AES_GCM",
    ]


def test_run_isolated_pytest_units_persists_report_records_into_state(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    units = ["test_a.py"]
    pytest_args = ["--p11-module", "/tmp/module.so"]
    state_file = tmp_path / "state.json"
    results_path = tmp_path / "results.json"
    report_jsonl_path = tmp_path / "report.jsonl"

    def fake_run(
        cmd: list[str],
        *,
        env: dict[str, str] | None = None,
        timeout: int = 0,
    ) -> tuple[int, str, str]:
        _fw2_cleanup = (env or {}).get("PKCS11_CHECK_CLEANUP_EVIDENCE")
        del env, timeout
        for i, arg in enumerate(cmd):
            if arg == "--report-log" and i + 1 < len(cmd):
                if _fw2_cleanup:
                    Path(_fw2_cleanup).write_text(
                        '{"schema":1,"kind":"module_finalize","phase":"intent","seq":1,"pid":4242}\n'
                        '{"schema":1,"kind":"module_finalize","phase":"outcome","outcome":"ok","rv":0,"seq":2,"pid":4242}\n',
                        encoding="utf-8",
                    )
                Path(cmd[i + 1]).write_text(
                    "\n".join(
                        [
                            json.dumps({"$report_type": "SessionStart"}),
                            _jsonl_line(
                                nodeid="test_a.py::test_case",
                                when="call",
                                outcome="passed",
                            ),
                            json.dumps(
                                {
                                    "$report_type": "SelectionReport",
                                    "selection_coverage": {
                                        "encrypt_roundtrip": {
                                            "selected_mechanisms": ["CKM_AES_CBC"],
                                            "rejected_mechanisms": [],
                                            "rejected_reason_counts": {},
                                        }
                                    },
                                }
                            ),
                            json.dumps(
                                {
                                    "$report_type": "CoverageReport",
                                    "function_coverage": {
                                        "available": 1,
                                        "called_names": ["C_Encrypt"],
                                        "uncalled_names": [],
                                        "called_counts": {"C_Encrypt": 1},
                                        "bootstrap_counts": {},
                                    },
                                    "mechanism_coverage": {
                                        "available": 1,
                                        "available_names": ["CKM_AES_CBC"],
                                        "invoked": 1,
                                        "invoked_names": ["CKM_AES_CBC"],
                                        "invoked_counts": {"CKM_AES_CBC": 1},
                                        "not_invoked": 0,
                                        "not_invoked_names": [],
                                        "invoked_detail": ["encrypt_roundtrip"],
                                        "invoked_detail_counts": {"encrypt_roundtrip": 1},
                                    },
                                }
                            ),
                            json.dumps({"$report_type": "SessionFinish", "exitstatus": 0}),
                        ]
                    )
                    + "\n",
                    encoding="utf-8",
                )
                break
        return (0, "", "")

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)

    exit_code = run_isolated_pytest_units(
        units,
        pytest_args,
        timeout=12,
        state_file=state_file,
        policy_file=None,
        report_config=IsolatedReportConfig(
            "json",
            results_path,
            jsonl_path=report_jsonl_path,
        ),
        resume=False,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="file",
    )

    saved = load_run_state(state_file)
    assert exit_code == 0
    assert saved is not None
    # Records are persisted as per-unit shards, not inline in state.json.
    records_by_unit = _load_cached_report_records_by_unit(state_file, units)
    assert list(records_by_unit) == ["test_a.py"]
    # The source's first record is a SessionStart: the marker is written AFTER it (not
    # before), so a reader resetting attribution provenance on SessionStart resets BEFORE
    # the marker establishes it, not after (BRANCH-REVIEW M1 fix) -- see
    # `_write_unit_report_record_cache_from_jsonl_paths`.
    assert [record["$report_type"] for record in records_by_unit["test_a.py"]] == [
        "SessionStart",
        "IsolatedUnitReport",
        "TestReport",
        "SelectionReport",
        "CoverageReport",
        "SessionFinish",
    ]


def test_fresh_run_clears_prior_report_shards_jsonl_and_output(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    state_file = tmp_path / "state.json"
    report_jsonl_path = tmp_path / "report.jsonl"
    output_path = tmp_path / "results.json"
    sidecars = [
        tmp_path / "coverage.json",
        tmp_path / "quality.json",
        tmp_path / "provisioning.json",
    ]
    units = ["test_new.py"]
    pytest_args = ["--p11-module", "/tmp/module.so"]
    save_run_state(
        state_file,
        FileRunState(
            units=["test_old.py"],
            fingerprint=build_state_fingerprint(["test_old.py"], pytest_args),
            results=[FileRunResult("test_old.py", "failed", 1, 0.1)],
        ),
    )
    _write_unit_report_record_cache(
        state_file,
        "test_old.py",
        [{"$report_type": "TestReport", "nodeid": "test_old.py::test_stale"}],
    )
    report_jsonl_path.write_text("stale report\n", encoding="utf-8")
    output_path.write_text("stale output\n", encoding="utf-8")
    for sidecar in sidecars:
        sidecar.write_text("stale sidecar\n", encoding="utf-8")

    def fake_run(
        cmd: list[str],
        *,
        env: dict[str, str] | None = None,
        timeout: int = 0,
    ) -> tuple[int, str, str]:
        del env, timeout
        assert not report_jsonl_path.exists()
        assert not output_path.exists()
        assert all(not sidecar.exists() for sidecar in sidecars)
        report_path = Path(cmd[cmd.index("--report-log") + 1])
        report_path.write_text(
            "\n".join(_session_bookends([_jsonl_line(nodeid="test_new.py::test_new")])) + "\n",
            encoding="utf-8",
        )
        return (0, "", "")

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)

    exit_code = run_isolated_pytest_units(
        units,
        pytest_args,
        timeout=12,
        state_file=state_file,
        policy_file=None,
        report_config=IsolatedReportConfig("json", output_path, jsonl_path=report_jsonl_path),
        resume=False,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="file",
    )

    assert exit_code == 0
    assert not file_runner_mod._report_record_cache_path(state_file, "test_old.py").exists()
    assert "test_old.py::test_stale" not in report_jsonl_path.read_text(encoding="utf-8")
    assert "test_new.py::test_new" in report_jsonl_path.read_text(encoding="utf-8")
    assert json.loads(output_path.read_text(encoding="utf-8"))["units"][0]["status"] == "passed"
    assert sidecars[0].exists() is False
    assert sidecars[2].exists() is False
    assert sidecars[1].read_text(encoding="utf-8") != "stale sidecar\n"


def test_run_isolated_pytest_units_timeout_persists_partial_report_records(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    units = ["test_a.py"]
    pytest_args = ["--p11-module", "/tmp/module.so"]
    state_file = tmp_path / "state.json"
    results_path = tmp_path / "results.json"
    report_jsonl_path = tmp_path / "report.jsonl"

    def fake_run(
        cmd: list[str],
        *,
        env: dict[str, str] | None = None,
        timeout: int = 0,
    ) -> tuple[int, str, str]:
        del env, timeout
        for i, arg in enumerate(cmd):
            if arg == "--report-log" and i + 1 < len(cmd):
                Path(cmd[i + 1]).write_text(
                    "\n".join(
                        [
                            _jsonl_line(
                                nodeid="test_a.py::test_case",
                                when="setup",
                                outcome="passed",
                            ),
                            json.dumps(
                                {
                                    "$report_type": "SelectionReport",
                                    "selection_coverage": {
                                        "encrypt_roundtrip": {
                                            "selected_mechanisms": ["CKM_AES_CBC"],
                                            "rejected_mechanisms": [],
                                            "rejected_reason_counts": {},
                                        }
                                    },
                                }
                            ),
                        ]
                    )
                    + "\n",
                    encoding="utf-8",
                )
                break
        raise subprocess.TimeoutExpired(cmd, timeout=12)

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)

    exit_code = run_isolated_pytest_units(
        units,
        pytest_args,
        timeout=12,
        state_file=state_file,
        policy_file=None,
        report_config=IsolatedReportConfig(
            "json",
            results_path,
            jsonl_path=report_jsonl_path,
        ),
        resume=False,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="file",
    )

    saved = load_run_state(state_file)
    assert exit_code == 1
    assert saved is not None
    assert saved.results[0].status == "timeout"
    # Partial records persist as a per-unit shard, not inline in state.json.
    records_by_unit = _load_cached_report_records_by_unit(state_file, units)
    assert list(records_by_unit) == ["test_a.py"]
    assert [record["$report_type"] for record in records_by_unit["test_a.py"]] == [
        "IsolatedUnitReport",
        "TestReport",
        "SelectionReport",
    ]


def test_run_isolated_pytest_units_iterative_deselect_persists_aggregated_records(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    units = ["test_a.py"]
    confirmation_target = f"{Path('test_a.py').resolve()}::test_culprit"
    pytest_args = ["--p11-module", "/tmp/module.so"]
    state_file = tmp_path / "state.json"
    results_path = tmp_path / "results.json"
    calls: list[tuple[str, list[str]]] = []

    def fake_run(
        cmd: list[str],
        *,
        env: dict[str, str] | None = None,
        timeout: int = 0,
    ) -> tuple[int, str, str]:
        del timeout
        _fw2_cleanup = (env or {}).get("PKCS11_CHECK_CLEANUP_EVIDENCE")
        target = cmd[3]
        calls.append((target, list(cmd)))
        report_log_path: Path | None = None
        for i, arg in enumerate(cmd):
            if arg == "--report-log" and i + 1 < len(cmd):
                if _fw2_cleanup:
                    Path(_fw2_cleanup).write_text(
                        '{"schema":1,"kind":"module_finalize","phase":"intent","seq":1,"pid":4242}\n'
                        '{"schema":1,"kind":"module_finalize","phase":"outcome","outcome":"ok","rv":0,"seq":2,"pid":4242}\n',
                        encoding="utf-8",
                    )
                report_log_path = Path(cmd[i + 1])
                break

        if target == "test_a.py" and (env is None or "PKCS11_CHECK_DESELECT_FILE" not in env):
            assert report_log_path is not None
            report_log_path.write_text(
                "\n".join(
                    [
                        json.dumps({"$report_type": "SessionStart"}),
                        _jsonl_line(
                            nodeid="test_a.py::test_done",
                            when="setup",
                            outcome="passed",
                        ),
                        _jsonl_line(
                            nodeid="test_a.py::test_done",
                            when="call",
                            outcome="passed",
                        ),
                        _jsonl_line(
                            nodeid="test_a.py::test_done",
                            when="teardown",
                            outcome="passed",
                        ),
                        _jsonl_line(
                            nodeid="test_a.py::test_culprit",
                            when="setup",
                            outcome="passed",
                        ),
                        json.dumps(
                            {
                                "$report_type": "SelectionReport",
                                "selection_coverage": {
                                    "encrypt_roundtrip": {
                                        "selected_mechanisms": ["CKM_AES_CBC"],
                                        "rejected_mechanisms": [],
                                        "rejected_reason_counts": {},
                                    }
                                },
                            }
                        ),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            return (-11, "", "")

        if target == confirmation_target:
            assert report_log_path is not None
            report_log_path.write_text(
                "\n".join(
                    [
                        json.dumps({"$report_type": "SessionStart"}),
                        _jsonl_line(
                            nodeid="test_a.py::test_culprit",
                            when="call",
                            outcome="passed",
                        ),
                        json.dumps({"$report_type": "SessionFinish", "exitstatus": 0}),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            return (0, "", "")

        if target == "test_a.py" and env is not None and "PKCS11_CHECK_DESELECT_FILE" in env:
            assert report_log_path is not None
            report_log_path.write_text(
                "\n".join(
                    [
                        json.dumps({"$report_type": "SessionStart"}),
                        _jsonl_line(
                            nodeid="test_a.py::test_remaining",
                            when="call",
                            outcome="passed",
                        ),
                        json.dumps(
                            {
                                "$report_type": "CoverageReport",
                                "function_coverage": {
                                    "available": 1,
                                    "called_names": ["C_Encrypt"],
                                    "uncalled_names": [],
                                    "called_counts": {"C_Encrypt": 1},
                                    "bootstrap_counts": {},
                                },
                                "mechanism_coverage": {
                                    "available": 1,
                                    "available_names": ["CKM_AES_CBC"],
                                    "invoked": 1,
                                    "invoked_names": ["CKM_AES_CBC"],
                                    "invoked_counts": {"CKM_AES_CBC": 1},
                                    "not_invoked": 0,
                                    "not_invoked_names": [],
                                    "invoked_detail": ["encrypt_roundtrip"],
                                    "invoked_detail_counts": {"encrypt_roundtrip": 1},
                                },
                            }
                        ),
                        json.dumps({"$report_type": "SessionFinish", "exitstatus": 0}),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            return (0, "", "")

        raise AssertionError(f"unexpected subprocess invocation: {cmd!r} env={env!r}")

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)

    exit_code = run_isolated_pytest_units(
        units,
        pytest_args,
        timeout=12,
        state_file=state_file,
        policy_file=None,
        report_config=IsolatedReportConfig(
            "json",
            results_path,
            jsonl_path=tmp_path / "report.jsonl",
        ),
        resume=False,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="mixed",
    )

    saved = load_run_state(state_file)
    assert exit_code == 1
    assert saved is not None
    report = json.loads(results_path.read_text(encoding="utf-8"))
    assert report["summary"]["crashed"] == 1
    assert report["units"][0]["status"] == "crashed"
    assert calls[0][0] == "test_a.py"
    assert calls[1][0] == confirmation_target
    assert calls[2][0] == "test_a.py"
    assert [execution["role"] for execution in report["units"][0]["executions"]] == [
        "unit",
        "confirmation",
        "retry",
    ]
    # Aggregated records persist as a per-unit shard, not inline in state.json.
    records_by_unit = _load_cached_report_records_by_unit(state_file, units)
    records = records_by_unit["test_a.py"]
    assert [
        record["$report_type"]
        for record in records
        if record["$report_type"] in {"SessionStart", "SessionFinish"}
    ] == ["SessionStart", "SessionStart", "SessionFinish", "SessionStart", "SessionFinish"]
    report_records = [
        record
        for record in records
        if record["$report_type"] not in {"SessionStart", "SessionFinish", "IsolatedUnitReport"}
    ]
    assert [record.get("nodeid") for record in report_records] == [
        "test_a.py::test_done",
        "test_a.py::test_done",
        "test_a.py::test_done",
        "test_a.py::test_culprit",
        None,
        "test_a.py::test_culprit",
        "test_a.py::test_remaining",
        None,
    ]
    assert [record.get("$report_type", "TestReport") for record in report_records] == [
        "TestReport",
        "TestReport",
        "TestReport",
        "TestReport",
        "SelectionReport",
        "TestReport",
        "TestReport",
        "CoverageReport",
    ]


def test_crash_escalation_excludes_completed_findings(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    target = str(tmp_path / "test_a.py")
    Path(target).write_text("def test_case():\n    assert True\n", encoding="utf-8")
    completed_finding = f"{target}::test_finding"
    culprit = f"{target}::test_crash"
    remaining = f"{target}::test_remaining"
    report_path = tmp_path / "results.json"
    calls: list[str] = []
    file_runs = 0

    def fake_run(
        cmd: list[str],
        *,
        env: dict[str, str] | None = None,
        timeout: int = 0,
    ) -> tuple[int, str, str]:
        del timeout
        nonlocal file_runs
        unit = cmd[3]
        calls.append(unit)
        report_log_path = Path(cmd[cmd.index("--report-log") + 1])
        if unit == target:
            file_runs += 1
            if file_runs == 1:
                report_log_path.write_text(
                    "\n".join(
                        [
                            json.dumps({"$report_type": "SessionStart"}),
                            _jsonl_line(nodeid=completed_finding, when="setup"),
                            _jsonl_line(
                                nodeid=completed_finding,
                                when="call",
                                outcome="failed",
                                longrepr="provider finding",
                            ),
                            _jsonl_line(nodeid=completed_finding, when="teardown"),
                            _jsonl_line(nodeid=culprit, when="setup"),
                        ]
                    )
                    + "\n",
                    encoding="utf-8",
                )
            else:
                report_log_path.write_text("", encoding="utf-8")
            return -11, "", "segmentation fault"
        if unit == culprit:
            return -11, "", "segmentation fault"
        _write_session_report(cmd, finish=0)
        return 0, "", ""

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)
    monkeypatch.setattr(
        escalation_mod,
        "collect_pytest_item_metadata",
        lambda *_args, **_kwargs: [
            CollectedPytestItem(nodeid, target, [])
            for nodeid in (completed_finding, culprit, remaining)
        ],
    )

    exit_code = run_isolated_pytest_units(
        [target],
        ["--p11-module", "/tmp/module.so"],
        timeout=12,
        state_file=tmp_path / "state.json",
        policy_file=None,
        report_config=IsolatedReportConfig("json", report_path),
        resume=False,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="mixed",
    )

    assert exit_code == 1
    assert calls == [target, culprit, target, remaining]
    report = json.loads(report_path.read_text(encoding="utf-8"))
    parent = next(unit for unit in report["units"] if unit["target"] == target)
    by_nodeid = {test["nodeid"]: test for test in parent["tests"]}
    assert by_nodeid[completed_finding]["outcome"] == "failed"
    assert by_nodeid[culprit]["outcome"] == "crashed"


@pytest.mark.parametrize(
    ("include_untouched", "relative_nodeids"),
    [(True, False), (False, False), (True, True)],
    ids=["untouched", "all-filtered", "relative-nodeids"],
)
def test_run_isolated_pytest_units_caps_iterative_deselect_crashes(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    include_untouched: bool,
    relative_nodeids: bool,
) -> None:
    module = tmp_path / "module.so"
    module.write_text("", encoding="utf-8")
    target = tmp_path / "test_a.py"
    target.write_text("def test_case():\n    assert True\n", encoding="utf-8")
    after = tmp_path / "test_after.py"
    after.write_text("def test_after():\n    assert True\n", encoding="utf-8")
    state_file = tmp_path / "state.json"
    results_path = tmp_path / "results.json"
    calls: list[str] = []
    file_runs = 0
    untouched_1 = f"{target}::test_untouched_1"
    untouched_2 = f"{target}::test_untouched_2"
    disabled = f"{target}::test_disabled"
    reported_file = str(target.relative_to(target.anchor)) if relative_nodeids else str(target)
    reported_crash_1 = f"{reported_file}::test_crash_1"
    reported_crash_2 = f"{reported_file}::test_crash_2"
    confirmation_crash_1 = f"{target}::test_crash_1"
    confirmation_crash_2 = f"{target}::test_crash_2"
    reported_untouched_1 = f"{reported_file}::test_untouched_1"
    reported_untouched_2 = f"{reported_file}::test_untouched_2"
    reported_disabled = f"{reported_file}::test_disabled"

    def fake_run(
        cmd: list[str],
        *,
        env: dict[str, str] | None = None,
        timeout: int = 0,
    ) -> tuple[int, str, str]:
        del env, timeout
        nonlocal file_runs
        unit = cmd[3]
        calls.append(unit)
        report_log_path: Path | None = None
        for i, arg in enumerate(cmd):
            if arg == "--report-log" and i + 1 < len(cmd):
                report_log_path = Path(cmd[i + 1])
                break

        if unit == str(target):
            assert report_log_path is not None
            file_runs += 1
            if file_runs <= 2:
                report_log_path.write_text(
                    _jsonl_line(
                        nodeid=[reported_crash_1, reported_crash_2][file_runs - 1],
                        when="setup",
                    )
                    + "\n",
                    encoding="utf-8",
                )
                return (-11, "", "")
            report_log_path.write_text(
                "\n".join(
                    _session_bookends(
                        [_jsonl_line(nodeid=f"{target}::test_remaining", when="call")]
                    )
                )
                + "\n",
                encoding="utf-8",
            )
            return (0, "", "")

        if unit in {confirmation_crash_1, confirmation_crash_2}:
            return (-11, "", "segmentation fault")

        if unit == str(after):
            _write_session_report(cmd, finish=0)
            return (0, "", "")

        raise AssertionError(f"unexpected subprocess invocation: {cmd!r}")

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)

    def fake_discover(targets, default_root, *, granularity, pytest_args, env=None):
        assert targets == [str(target)]
        assert default_root == target.parent
        assert granularity == "test"
        assert pytest_args == ["--p11-module", str(module)]
        assert env is not None
        return [
            reported_crash_1,
            reported_crash_2,
            *([reported_untouched_1, reported_untouched_2] if include_untouched else []),
            *([reported_disabled] if relative_nodeids else []),
        ]

    monkeypatch.setattr(file_runner_mod, "discover_pytest_units", fake_discover)

    exit_code = run_isolated_pytest_units(
        [str(target), str(after)],
        ["--p11-module", str(module)],
        deselect_by_file={str(target): {disabled}} if relative_nodeids else None,
        timeout=12,
        state_file=state_file,
        policy_file=None,
        report_config=IsolatedReportConfig("json", results_path, jsonl_path=tmp_path / "run.jsonl"),
        resume=False,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="mixed",
        max_crashes_per_file=2,
    )

    assert exit_code == 1
    assert calls == [
        str(target),
        confirmation_crash_1,
        str(target),
        confirmation_crash_2,
        str(after),
    ]

    saved = load_run_state(state_file)
    assert saved is not None
    expected_results = [
        (str(target), "crashed"),
    ]
    if include_untouched:
        expected_results.extend([(untouched_1, "crash_limited"), (untouched_2, "crash_limited")])
    expected_results.append((str(after), "passed"))
    assert [(result.target, result.status) for result in saved.results] == expected_results

    report = json.loads(results_path.read_text(encoding="utf-8"))
    if relative_nodeids:
        assert [unit["target"] for unit in report["units"]] == [str(target), str(after)]
    assert report["units"][0]["target"] == str(target)
    assert report["units"][0]["status"] == "crashed"
    assert report["units"][0]["counts"]["crashed"] == 2
    summary = report["summary"]
    assert summary["crashed"] == 2
    assert summary["crash_limited"] == (2 if include_untouched else 0)
    assert summary["incomplete"] is include_untouched


@pytest.mark.parametrize(
    ("error_type", "error_message"),
    [
        (None, "direct pytest collection returned no node IDs after crash limit"),
        (ValueError, "pytest collection failed: collection exploded"),
        (OSError, "pytest collection launch failed"),
    ],
    ids=["empty-collection", "pytest-error", "launch-error"],
)
def test_run_isolated_pytest_units_marks_crash_cap_collection_failure_incomplete(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    error_type: type[Exception] | None,
    error_message: str,
) -> None:
    module = tmp_path / "module.so"
    module.write_text("", encoding="utf-8")
    target = tmp_path / "test_a.py"
    target.write_text("def test_case():\n    assert True\n", encoding="utf-8")
    state_file = tmp_path / "state.json"
    results_path = tmp_path / "results.json"
    culprit = f"{target}::test_crash"
    marker = f"{target}::[pkcs11-check-crash-limited-uncollected]"

    def fake_run(
        cmd: list[str],
        *,
        env: dict[str, str] | None = None,
        timeout: int = 0,
    ) -> tuple[int, str, str]:
        del env, timeout
        unit = cmd[3]
        if unit == str(target):
            report_log_path = Path(cmd[cmd.index("--report-log") + 1])
            report_log_path.write_text(
                _jsonl_line(nodeid=culprit, when="setup") + "\n",
                encoding="utf-8",
            )
            return (-11, "", "")
        if unit == culprit:
            return (-11, "", "segmentation fault")
        raise AssertionError(f"unexpected subprocess invocation: {cmd!r}")

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)

    def fake_discover(targets, default_root, *, granularity, pytest_args, env=None):
        del targets, default_root, granularity, pytest_args, env
        if error_type is None:
            return []
        raise error_type(error_message)

    monkeypatch.setattr(file_runner_mod, "discover_pytest_units", fake_discover)

    exit_code = run_isolated_pytest_units(
        [str(target)],
        ["--p11-module", str(module)],
        timeout=12,
        state_file=state_file,
        policy_file=None,
        report_config=IsolatedReportConfig("json", results_path, jsonl_path=tmp_path / "run.jsonl"),
        resume=False,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="mixed",
        max_crashes_per_file=1,
    )

    saved = load_run_state(state_file)
    assert exit_code == 1
    assert saved is not None
    marker_result = next(result for result in saved.results if result.target == marker)
    assert marker_result.status == "crash_limited"
    assert error_message in marker_result.stderr

    report = json.loads(results_path.read_text(encoding="utf-8"))
    assert report["summary"]["incomplete"] is True
    marker_entry = next(
        test
        for unit in report["units"]
        for test in unit.get("tests", [])
        if test["nodeid"] == marker
    )
    assert marker_entry["outcome"] == "crash_limited"
    assert error_message in marker_entry["longrepr"]

    merged = merge_results_payloads([report], coverage=None)
    assert merged["summary"]["incomplete"] is True


@pytest.mark.parametrize(
    ("omission_kind", "keep_unrelated"),
    [("nodeid", False), ("marker", False), ("nodeid", True)],
    ids=["nodeid", "marker", "unrelated-omission"],
)
def test_run_isolated_pytest_units_resume_preserves_stale_crash_limited_children(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    omission_kind: str,
    keep_unrelated: bool,
) -> None:
    module = tmp_path / "module.so"
    module.write_text("", encoding="utf-8")
    target = tmp_path / "test_a.py"
    target.write_text("def test_case():\n    assert True\n", encoding="utf-8")
    state_file = tmp_path / "state.json"
    results_path = tmp_path / "results.json"
    report_jsonl_path = tmp_path / "run.jsonl"
    culprit = f"{target}::test_crash"
    omitted = (
        f"{target}::test_untouched"
        if omission_kind == "nodeid"
        else f"{target}::[pkcs11-check-crash-limited-uncollected]"
    )
    unrelated = f"{tmp_path / 'test_other.py'}::test_unrun"
    parent_runs = 0

    def fake_run(
        cmd: list[str],
        *,
        env: dict[str, str] | None = None,
        timeout: int = 0,
    ) -> tuple[int, str, str]:
        del env, timeout
        nonlocal parent_runs
        unit = cmd[3]
        if unit == str(target):
            parent_runs += 1
            report_log_path = Path(cmd[cmd.index("--report-log") + 1])
            if parent_runs == 1:
                report_log_path.write_text(
                    _jsonl_line(nodeid=culprit, when="setup") + "\n",
                    encoding="utf-8",
                )
                return (-11, "", "")
            report_log_path.write_text(
                "\n".join(
                    _session_bookends([_jsonl_line(nodeid=f"{target}::test_case", when="call")])
                )
                + "\n",
                encoding="utf-8",
            )
            return (0, "", "")
        if unit == culprit:
            return (-11, "", "segmentation fault")
        raise AssertionError(f"unexpected subprocess invocation: {cmd!r}")

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)

    def fake_discover(targets, default_root, *, granularity, pytest_args, env=None):
        del targets, default_root, granularity, pytest_args, env
        return [culprit, omitted] if omission_kind == "nodeid" else []

    monkeypatch.setattr(file_runner_mod, "discover_pytest_units", fake_discover)

    report_config = IsolatedReportConfig("json", results_path, jsonl_path=report_jsonl_path)
    first_exit = run_isolated_pytest_units(
        [str(target)],
        ["--p11-module", str(module)],
        timeout=12,
        state_file=state_file,
        policy_file=None,
        report_config=report_config,
        resume=False,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="mixed",
        max_crashes_per_file=1,
    )

    capped = load_run_state(state_file)
    assert first_exit == 1
    assert capped is not None
    assert any(result.target == omitted for result in capped.results)
    if keep_unrelated:
        capped.results.append(FileRunResult(unrelated, "crash_limited", 0, 0.0))
        save_run_state(state_file, capped)

    resumed_exit = run_isolated_pytest_units(
        [str(target)],
        ["--p11-module", str(module)],
        timeout=12,
        state_file=state_file,
        policy_file=None,
        report_config=report_config,
        resume=True,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="mixed",
        max_crashes_per_file=1,
    )

    resumed = load_run_state(state_file)
    assert resumed_exit == 1
    assert parent_runs == 1
    assert resumed is not None
    assert [result.target for result in resumed.results if result.status == "crash_limited"] == [
        omitted,
        *([unrelated] if keep_unrelated else []),
    ]
    assert next(result for result in resumed.results if result.target == str(target)).status == (
        "crashed"
    )

    report = json.loads(results_path.read_text(encoding="utf-8"))
    assert report["summary"]["crashed"] == 1
    assert report["summary"]["incomplete"] is True


def test_run_isolated_pytest_units_resume_recovery_ignores_attempted_parents(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    module = tmp_path / "module.so"
    module.write_text("", encoding="utf-8")
    first = tmp_path / "test_first.py"
    second = tmp_path / "test_second.py"
    after = tmp_path / "test_after.py"
    for path in (first, second, after):
        path.write_text("def test_case():\n    assert True\n", encoding="utf-8")
    units = [str(first), str(second), str(after)]
    pytest_args = ["--p11-module", str(module)]
    state_file = tmp_path / "state.json"
    second_culprit = f"{second}::test_crash"
    second_omitted = f"{second}::test_untouched"
    save_run_state(
        state_file,
        FileRunState(
            units=units,
            fingerprint=build_state_fingerprint(units, pytest_args),
            results=[
                FileRunResult(str(first), "failed", 1, 0.1),
                FileRunResult(f"{first}::test_old", "crash_limited", 0, 0.0),
                FileRunResult(str(second), "crashed", -11, 0.1),
                FileRunResult(f"{second}::test_old", "crash_limited", 0, 0.0),
            ],
        ),
    )

    def fake_run(
        cmd: list[str],
        *,
        env: dict[str, str] | None = None,
        timeout: int = 0,
    ) -> tuple[int, str, str]:
        del env, timeout
        unit = cmd[3]
        if unit == str(first):
            return (1, "", "new first failure")
        if unit == str(second):
            report_log_path = Path(cmd[cmd.index("--report-log") + 1])
            report_log_path.write_text(
                _jsonl_line(nodeid=second_culprit, when="setup") + "\n",
                encoding="utf-8",
            )
            return (-11, "", "")
        if unit == second_culprit:
            return (-11, "", "segmentation fault")
        if unit == str(after):
            _write_session_report(cmd, finish=0)
            return (0, "", "")
        raise AssertionError(f"unexpected subprocess invocation: {cmd!r}")

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)
    monkeypatch.setattr(
        file_runner_mod,
        "discover_pytest_units",
        lambda *args, **kwargs: [second_culprit, second_omitted],
    )
    controller = object()
    monkeypatch.setattr(file_runner_mod, "_build_recovery_controller", lambda *args: controller)
    assessed_batches: list[list[tuple[str, str]]] = []

    def fake_apply_recovery(controller_arg, new_results, *, console):
        del console
        assert controller_arg is controller
        assessed_batches.append([(result.target, result.status) for result in new_results])
        return file_runner_mod._RecoveryAction()

    monkeypatch.setattr(file_runner_mod, "_apply_recovery_between_units", fake_apply_recovery)

    exit_code = run_isolated_pytest_units(
        units,
        pytest_args,
        timeout=12,
        state_file=state_file,
        policy_file=None,
        report_config=None,
        resume=True,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="mixed",
        max_crashes_per_file=1,
    )

    assert exit_code == 1
    assert assessed_batches == []


def test_run_isolated_pytest_units_applies_baseline_deselects_on_initial_file_run(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    state_file = tmp_path / "state.json"
    console = Console(file=StringIO(), force_terminal=False)
    seen: dict[str, str] = {}

    def fake_run(
        cmd: list[str],
        *,
        env: dict[str, str] | None = None,
        timeout: int = 0,
    ) -> tuple[int, str, str]:
        del timeout
        assert env is not None
        deselect_path = Path(env["PKCS11_CHECK_DESELECT_FILE"])
        seen["text"] = deselect_path.read_text(encoding="utf-8")
        _write_session_report(cmd, finish=0)
        return (0, "", "")

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)

    exit_code = run_isolated_pytest_units(
        ["test_a.py"],
        ["--p11-module", "/tmp/module.so"],
        deselect_by_file={"test_a.py": {"test_a.py::test_disabled"}},
        baseline_fingerprint="baseline-initial",
        timeout=12,
        state_file=state_file,
        policy_file=None,
        report_config=None,
        resume=False,
        stop_on_failure=False,
        console=console,
        granularity="file",
    )

    assert exit_code == 0
    # Absolute, so that the child finds it under any pytest rootdir.
    assert seen["text"] == f"{Path('test_a.py').resolve().as_posix()}::test_disabled\n"


def test_run_isolated_pytest_units_merges_baseline_deselects_into_retry_loop(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    state_file = tmp_path / "state.json"
    console = Console(file=StringIO(), force_terminal=False)
    calls: list[tuple[str, str | None]] = []

    def fake_run(
        cmd: list[str],
        *,
        env: dict[str, str] | None = None,
        timeout: int = 0,
    ) -> tuple[int, str, str]:
        del timeout
        target = cmd[3]
        deselect_text = None
        if env is not None and "PKCS11_CHECK_DESELECT_FILE" in env:
            deselect_text = Path(env["PKCS11_CHECK_DESELECT_FILE"]).read_text(encoding="utf-8")
        calls.append((target, deselect_text))
        report_log_path: Path | None = None
        for i, arg in enumerate(cmd):
            if arg == "--report-log" and i + 1 < len(cmd):
                report_log_path = Path(cmd[i + 1])
                break

        if target == "test_a.py" and len(calls) == 1:
            assert report_log_path is not None
            report_log_path.write_text(
                "\n".join(
                    [
                        _jsonl_line(nodeid="test_a.py::test_done", when="setup", outcome="passed"),
                        _jsonl_line(nodeid="test_a.py::test_done", when="call", outcome="passed"),
                        _jsonl_line(
                            nodeid="test_a.py::test_done", when="teardown", outcome="passed"
                        ),
                        _jsonl_line(
                            nodeid="test_a.py::test_culprit", when="setup", outcome="passed"
                        ),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            return (-11, "", "")

        if target == "test_a.py::test_culprit":
            return (-11, "", "")

        if target == "test_a.py":
            return (0, "", "")

        return (0, "", "")

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)

    exit_code = run_isolated_pytest_units(
        ["test_a.py"],
        ["--p11-module", "/tmp/module.so"],
        deselect_by_file={"test_a.py": {"test_a.py::baseline_disabled"}},
        baseline_fingerprint="baseline-retry",
        timeout=12,
        state_file=state_file,
        policy_file=None,
        report_config=None,
        resume=False,
        stop_on_failure=False,
        console=console,
        granularity="mixed",
    )

    assert exit_code == 1
    disabled = f"{Path('test_a.py').resolve().as_posix()}::baseline_disabled\n"
    assert calls[0] == ("test_a.py", disabled)
    assert calls[2][0] == "test_a.py"
    assert calls[2][1] == f"{disabled}test_a.py::test_culprit\ntest_a.py::test_done\n"


def test_run_isolated_pytest_units_filters_disabled_tests_when_escalating_file(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    target = tmp_path / "test_demo.py"
    target.write_text("def test_case():\n    assert True\n", encoding="utf-8")
    state_file = tmp_path / "state.json"
    console = Console(file=StringIO(), force_terminal=False)
    calls: list[str] = []

    def fake_run(
        cmd: list[str],
        *,
        env: dict[str, str] | None = None,
        timeout: int = 0,
    ) -> tuple[int, str, str]:
        del env, timeout
        unit = cmd[3]
        calls.append(unit)
        return (-11 if unit == str(target) else 0, "", "")

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)

    monkeypatch.setattr(
        escalation_mod,
        "collect_pytest_item_metadata",
        lambda *args, **kwargs: [
            CollectedPytestItem(f"{target}::test_one", str(target), []),
            CollectedPytestItem(f"{target}::test_two", str(target), []),
        ],
    )

    exit_code = run_isolated_pytest_units(
        [str(target), "test_after.py"],
        ["--p11-module", "/tmp/module.so"],
        deselect_by_file={str(target): {f"{target}::test_two"}},
        baseline_fingerprint="baseline-escalate",
        timeout=12,
        state_file=state_file,
        policy_file=None,
        report_config=None,
        resume=False,
        stop_on_failure=False,
        console=console,
        granularity="mixed",
    )

    assert exit_code == 1
    assert calls == [str(target), f"{target}::test_one", "test_after.py"]


@pytest.mark.parametrize(
    ("confirmation_rc", "confirmation_outcome", "expected_error"),
    [(-11, "crashed", 0), (2, "error", 1)],
    ids=["confirmed-crash", "confirmation-harness"],
)
def test_run_isolated_pytest_units_preserves_confirmed_crash_in_json_report_after_retry_failure(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    confirmation_rc: int,
    confirmation_outcome: str,
    expected_error: int,
) -> None:
    state_file = tmp_path / "state.json"
    results_path = tmp_path / "results.json"
    report_jsonl_path = tmp_path / "report.jsonl"
    confirmation_marker = f"confirmation-report-{confirmation_rc}"
    confirmation_target = f"{Path('test_a.py').resolve()}::test_culprit"
    seen_file_runs = 0

    def fake_run(
        cmd: list[str],
        *,
        env: dict[str, str] | None = None,
        timeout: int = 0,
    ) -> tuple[int, str, str]:
        del env, timeout
        target = cmd[3]
        report_log_path: Path | None = None
        for i, arg in enumerate(cmd):
            if arg == "--report-log" and i + 1 < len(cmd):
                report_log_path = Path(cmd[i + 1])
                break

        if target == "test_a.py":
            if report_log_path is None:
                raise AssertionError("expected report-log path for file run")
            nonlocal seen_file_runs
            seen_file_runs += 1
            if seen_file_runs == 1:
                report_log_path.write_text(
                    "\n".join(
                        [
                            _jsonl_line(
                                nodeid="test_a.py::test_done", when="setup", outcome="passed"
                            ),
                            _jsonl_line(
                                nodeid="test_a.py::test_done", when="call", outcome="passed"
                            ),
                            _jsonl_line(
                                nodeid="test_a.py::test_done", when="teardown", outcome="passed"
                            ),
                            _jsonl_line(
                                nodeid="test_a.py::test_culprit", when="setup", outcome="passed"
                            ),
                        ]
                    )
                    + "\n",
                    encoding="utf-8",
                )
                return (-11, "", "")

            report_log_path.write_text(
                "\n".join(
                    [
                        json.dumps({"$report_type": "SessionStart"}),
                        _jsonl_line(
                            nodeid="test_a.py::test_other",
                            when="call",
                            outcome="failed",
                            longrepr="assert False",
                        ),
                        json.dumps({"$report_type": "SessionFinish", "exitstatus": 1}),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            return (1, "retry failure", "")

        if target == confirmation_target:
            if report_log_path is None:
                raise AssertionError("expected report-log path for crash confirmation")
            report_log_path.write_text(
                "\n".join(
                    [
                        json.dumps({"$report_type": "SessionStart"}),
                        _jsonl_line(
                            nodeid="test_a.py::test_culprit",
                            when="call",
                            outcome="passed",
                            longrepr=confirmation_marker,
                        ),
                        json.dumps(
                            {"$report_type": "SessionFinish", "exitstatus": confirmation_rc}
                        ),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            return (confirmation_rc, "", "segmentation fault")

        raise AssertionError(f"unexpected target {target}")

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)

    console_output = StringIO()
    exit_code = run_isolated_pytest_units(
        ["test_a.py"],
        ["--p11-module", "/tmp/module.so"],
        timeout=12,
        state_file=state_file,
        policy_file=None,
        report_config=IsolatedReportConfig("json", results_path, jsonl_path=report_jsonl_path),
        resume=False,
        stop_on_failure=False,
        console=Console(file=console_output, force_terminal=False),
        granularity="mixed",
    )

    assert exit_code == 1
    report = json.loads(results_path.read_text(encoding="utf-8"))
    unit = report["units"][0]
    assert unit["target"] == "test_a.py"
    assert unit["status"] == "crashed"
    assert unit["counts"]["failed"] == 1
    assert unit["counts"]["crashed"] == 1
    assert unit["counts"]["error"] == expected_error
    by_nodeid = {entry["nodeid"]: entry for entry in unit["tests"]}
    culprits = {
        entry["outcome"]: entry
        for entry in unit["tests"]
        if entry["nodeid"] == "test_a.py::test_culprit"
    }
    # The crash of the file stays a finding when the confirmation is unusable.
    assert set(culprits) == {"crashed", confirmation_outcome}
    culprit = culprits["crashed"]
    assert culprit["returncode"] == confirmation_rc
    assert culprit["completion_verified"] is (confirmation_rc == -11)
    assert by_nodeid["test_a.py::test_other"]["outcome"] == "failed"
    assert report["summary"]["failed"] == 1
    assert report["summary"]["crashed"] == 1
    assert report["summary"]["error"] == expected_error
    cached_records = _load_cached_report_records_by_unit(state_file, ["test_a.py"])["test_a.py"]
    assert any(record.get("longrepr") == confirmation_marker for record in cached_records)
    saved = load_run_state(state_file)
    assert saved is not None
    assert saved.results[0].completion_verified is (confirmation_rc == -11)
    if confirmation_rc == 2:
        first_summary = report["summary"]
        monkeypatch.setattr(
            file_runner_mod,
            "_run_subprocess_tee",
            lambda *_args, **_kwargs: pytest.fail("unhealthy confirmed unit must not rerun"),
        )
        second_exit = run_isolated_pytest_units(
            ["test_a.py"],
            ["--p11-module", "/tmp/module.so"],
            timeout=12,
            state_file=state_file,
            policy_file=None,
            report_config=IsolatedReportConfig("json", results_path, jsonl_path=report_jsonl_path),
            resume=True,
            stop_on_failure=False,
            console=Console(file=StringIO(), force_terminal=False),
            granularity="mixed",
        )
        second = json.loads(results_path.read_text(encoding="utf-8"))
        assert second_exit == 1
        assert second["summary"]["crashed"] == first_summary["crashed"] == 1
        assert second["summary"]["error"] == first_summary["error"] == expected_error
        assert second["summary"]["incomplete"] is first_summary["incomplete"] is True
    assert "RETRY OK" not in console_output.getvalue()
    assert "RETRY OK" not in console_output.getvalue()
    assert ("RETRY CRASHED" in console_output.getvalue()) is (confirmation_rc == -11)


def test_run_isolated_pytest_units_records_crash_confirmation_timeout(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    state_file = tmp_path / "state.json"
    results_path = tmp_path / "results.json"
    report_jsonl_path = tmp_path / "report.jsonl"
    confirmation_target = f"{Path('test_a.py').resolve()}::test_culprit"
    seen_file_runs = 0

    def fake_run(
        cmd: list[str],
        *,
        env: dict[str, str] | None = None,
        timeout: int = 0,
    ) -> tuple[int, str, str]:
        del timeout
        target = cmd[3]
        report_log_path: Path | None = None
        for i, arg in enumerate(cmd):
            if arg == "--report-log" and i + 1 < len(cmd):
                report_log_path = Path(cmd[i + 1])
                break

        if target == "test_a.py":
            if report_log_path is None:
                raise AssertionError("expected report-log path for file run")
            nonlocal seen_file_runs
            seen_file_runs += 1
            if seen_file_runs == 1:
                report_log_path.write_text(
                    "\n".join(
                        [
                            _jsonl_line(
                                nodeid="test_a.py::test_done", when="setup", outcome="passed"
                            ),
                            _jsonl_line(
                                nodeid="test_a.py::test_done", when="call", outcome="passed"
                            ),
                            _jsonl_line(
                                nodeid="test_a.py::test_done", when="teardown", outcome="passed"
                            ),
                            _jsonl_line(
                                nodeid="test_a.py::test_culprit", when="setup", outcome="passed"
                            ),
                        ]
                    )
                    + "\n",
                    encoding="utf-8",
                )
                return (-11, "fatal python error", "")

            assert env is not None
            assert "PKCS11_CHECK_DESELECT_FILE" in env
            report_log_path.write_text(
                _jsonl_line(nodeid="test_a.py::test_remaining", when="call", outcome="passed")
                + "\n",
                encoding="utf-8",
            )
            return (0, "", "")

        if target == confirmation_target:
            raise subprocess.TimeoutExpired(cmd, timeout=12)

        raise AssertionError(f"unexpected target {target}")

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)

    exit_code = run_isolated_pytest_units(
        ["test_a.py"],
        ["--p11-module", "/tmp/module.so"],
        timeout=12,
        state_file=state_file,
        policy_file=None,
        report_config=IsolatedReportConfig("json", results_path, jsonl_path=report_jsonl_path),
        resume=False,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="mixed",
    )

    assert exit_code == 1
    report = json.loads(results_path.read_text(encoding="utf-8"))
    unit = report["units"][0]
    assert unit["target"] == "test_a.py"
    # The crash that the run saw stays the finding; the hang alone is part of its detail.
    assert unit["status"] == "crashed"
    assert unit["counts"]["crashed"] == 1
    assert report["summary"]["crashed"] == 1
    by_nodeid = {entry["nodeid"]: entry for entry in unit["tests"]}
    culprit = by_nodeid["test_a.py::test_culprit"]
    assert culprit["outcome"] == "crashed"
    assert culprit["isolation_outcome"] == "timeout-in-isolation"
    assert "fatal python error" in culprit["longrepr"]
    assert "confirmation timed out" in culprit["longrepr"]


def test_run_isolated_pytest_units_preserves_file_crash_after_successful_retry(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    state_file = tmp_path / "state.json"
    results_path = tmp_path / "results.json"
    report_jsonl_path = tmp_path / "report.jsonl"
    confirmation_target = f"{Path('test_a.py').resolve()}::test_culprit"
    seen_file_runs = 0
    seen_envs: list[dict[str, str]] = []

    def fake_run(
        cmd: list[str],
        *,
        env: dict[str, str] | None = None,
        timeout: int = 0,
    ) -> tuple[int, str, str]:
        del timeout
        target = cmd[3]
        report_log_path: Path | None = None
        for i, arg in enumerate(cmd):
            if arg == "--report-log" and i + 1 < len(cmd):
                report_log_path = Path(cmd[i + 1])
                break

        if target == "test_a.py":
            assert env is not None
            seen_envs.append(env)
            if report_log_path is None:
                raise AssertionError("expected report-log path for file run")
            nonlocal seen_file_runs
            seen_file_runs += 1
            if seen_file_runs == 1:
                report_log_path.write_text(
                    "\n".join(
                        [
                            _jsonl_line(
                                nodeid="test_a.py::test_done", when="setup", outcome="passed"
                            ),
                            _jsonl_line(
                                nodeid="test_a.py::test_done", when="call", outcome="passed"
                            ),
                            _jsonl_line(
                                nodeid="test_a.py::test_done", when="teardown", outcome="passed"
                            ),
                            _jsonl_line(
                                nodeid="test_a.py::test_culprit", when="setup", outcome="passed"
                            ),
                        ]
                    )
                    + "\n",
                    encoding="utf-8",
                )
                return (-11, "fatal python error", "")

            report_log_path.write_text(
                "\n".join(
                    [
                        _jsonl_line(nodeid="test_a.py::test_other", when="setup", outcome="passed"),
                        _jsonl_line(nodeid="test_a.py::test_other", when="call", outcome="passed"),
                        _jsonl_line(
                            nodeid="test_a.py::test_other", when="teardown", outcome="passed"
                        ),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            return (0, "", "")

        if target == confirmation_target:
            assert report_log_path is not None
            report_log_path.write_text(
                "\n".join(
                    [
                        json.dumps({"$report_type": "SessionStart"}),
                        _jsonl_line(
                            nodeid="test_a.py::test_culprit",
                            when="call",
                            outcome="passed",
                        ),
                        json.dumps({"$report_type": "SessionFinish", "exitstatus": 0}),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            return (0, "", "")

        raise AssertionError(f"unexpected target {target}")

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)
    monkeypatch.setattr(file_runner_mod, "_unit_plugin_addopts", lambda _path: "-p pkcs11-check")

    exit_code = run_isolated_pytest_units(
        ["test_a.py"],
        ["--p11-module", "/tmp/module.so"],
        timeout=12,
        state_file=state_file,
        policy_file=None,
        report_config=IsolatedReportConfig("json", results_path, jsonl_path=report_jsonl_path),
        resume=False,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="mixed",
    )

    assert exit_code == 1
    report = json.loads(results_path.read_text(encoding="utf-8"))
    unit = report["units"][0]
    assert unit["target"] == "test_a.py"
    assert unit["status"] == "crashed"
    assert unit["counts"]["crashed"] == 1
    assert report["summary"]["crashed"] == 1
    by_nodeid = {entry["nodeid"]: entry for entry in unit["tests"]}
    assert by_nodeid["test_a.py::test_culprit"]["outcome"] == "crashed"
    assert "passed in isolation" in by_nodeid["test_a.py::test_culprit"]["longrepr"]
    assert len(seen_envs) == 2
    for env in seen_envs:
        assert env["PKCS11_CHECK_UNIT_CHILD"] == "1"
        assert env["PYTEST_DISABLE_PLUGIN_AUTOLOAD"] == "1"
        assert "-p pkcs11-check" in env["PYTEST_ADDOPTS"]


@pytest.mark.parametrize("retry_returncode", [0, 5], ids=["tests-left", "nothing-left"])
def test_crash_after_the_last_test_survives_a_clean_retry(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, retry_returncode: int
) -> None:
    """A crash outside every test, as in the final C_Finalize, stays in the results."""
    results_path = tmp_path / "results.json"
    runs = 0

    def fake_run(
        cmd: list[str], *, env: dict[str, str] | None = None, timeout: int = 0
    ) -> tuple[int, str, str]:
        nonlocal runs
        del env, timeout
        runs += 1
        assert cmd[3] == "test_a.py"
        nodeid = "test_a.py::test_done" if runs == 1 else "test_a.py::test_other"
        lines = [json.dumps({"$report_type": "SessionStart"})]
        if runs == 1 or retry_returncode == 0:
            lines += [
                _jsonl_line(nodeid=nodeid, when=when, outcome="passed")
                for when in ("setup", "call", "teardown")
            ]
        if runs > 1:
            lines.append(
                json.dumps({"$report_type": "SessionFinish", "exitstatus": retry_returncode})
            )
        Path(cmd[cmd.index("--report-log") + 1]).write_text(
            "\n".join(lines) + "\n", encoding="utf-8"
        )
        return (
            (-11, "", "Segmentation fault in C_Finalize")
            if runs == 1
            else (retry_returncode, "", "")
        )

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)
    exit_code = run_isolated_pytest_units(
        ["test_a.py"],
        ["--p11-module", "/tmp/module.so"],
        timeout=12,
        state_file=tmp_path / "state.json",
        policy_file=None,
        report_config=IsolatedReportConfig(
            "json", results_path, jsonl_path=tmp_path / "report.jsonl"
        ),
        resume=False,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="mixed",
    )

    assert exit_code == 1
    assert runs == 2
    report = json.loads(results_path.read_text(encoding="utf-8"))
    (unit,) = report["units"]
    assert (unit["status"], unit["returncode"]) == ("crashed", 11)
    assert report["summary"]["crashed"] == 1
    assert report["summary"]["incomplete"] is False
    (entry,) = [entry for entry in unit["tests"] if entry["outcome"] == "crashed"]
    assert entry["nodeid"] == "test_a.py"
    assert "no test was running" in entry["longrepr"]
    assert "Segmentation fault in C_Finalize" in entry["longrepr"]


def test_hang_between_tests_after_a_crash_is_a_timeout(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A retry that hangs while no test is running is recorded as a timeout."""
    results_path = tmp_path / "results.json"
    runs = 0

    def fake_run(
        cmd: list[str], *, env: dict[str, str] | None = None, timeout: int = 0
    ) -> tuple[int, str, str]:
        nonlocal runs
        del env
        runs += 1
        lines = [json.dumps({"$report_type": "SessionStart"})]
        if runs < 3:
            lines += [
                _jsonl_line(nodeid=f"test_a.py::test_{runs}", when=when, outcome="passed")
                for when in ("setup", "call", "teardown")
            ]
        else:
            lines.append(json.dumps({"$report_type": "SessionFinish", "exitstatus": 5}))
        Path(cmd[cmd.index("--report-log") + 1]).write_text(
            "\n".join(lines) + "\n", encoding="utf-8"
        )
        if runs == 2:
            raise subprocess.TimeoutExpired(cmd, timeout)
        return (-11, "", "Segmentation fault") if runs == 1 else (5, "", "")

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)
    exit_code = run_isolated_pytest_units(
        ["test_a.py"],
        ["--p11-module", "/tmp/module.so"],
        timeout=12,
        state_file=tmp_path / "state.json",
        policy_file=None,
        report_config=IsolatedReportConfig(
            "json", results_path, jsonl_path=tmp_path / "report.jsonl"
        ),
        resume=False,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="mixed",
    )

    assert (exit_code, runs) == (1, 3)
    report = json.loads(results_path.read_text(encoding="utf-8"))
    assert (report["summary"]["crashed"], report["summary"]["timeout"]) == (1, 1)
    (unit,) = report["units"]
    entries = {entry["outcome"]: entry for entry in unit["tests"]}
    assert "crashed while no test was running" in entries["crashed"]["longrepr"]
    assert "timed out while no test was running" in entries["timeout"]["longrepr"]


def test_run_isolated_pytest_units_resume_rejects_mismatched_state(
    tmp_path: Path,
) -> None:
    state_file = tmp_path / "state.json"
    save_run_state(
        state_file,
        FileRunState(
            units=["test_a.py"],
            fingerprint="old-fingerprint",
            results=[],
        ),
    )
    console = Console(file=StringIO(), force_terminal=False)

    with pytest.raises(ValueError, match="belongs to a different isolated run"):
        run_isolated_pytest_units(
            ["test_b.py"],
            ["--p11-module", "/tmp/module.so"],
            timeout=12,
            state_file=state_file,
            policy_file=None,
            report_config=None,
            resume=True,
            stop_on_failure=False,
            console=console,
            granularity="file",
        )


def test_run_isolated_pytest_units_test_granularity_uses_shorter_outer_timeout(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    seen: dict[str, object] = {}

    def fake_run(
        cmd: list[str],
        *,
        check: bool = False,
        env: dict[str, str] | None = None,
        timeout: int = 0,
        stdout: object = None,
        stderr: object = None,
    ) -> tuple[int, str, str]:
        del check, env, stdout, stderr
        report_path = Path(cmd[cmd.index("--report-log") + 1])
        report_path.write_text(
            "\n".join(
                [
                    json.dumps({"$report_type": "SessionStart"}),
                    json.dumps(
                        {
                            "$report_type": "TestReport",
                            "nodeid": "tests/test_demo.py::test_case",
                            "when": "call",
                            "outcome": "passed",
                        }
                    ),
                    json.dumps({"$report_type": "SessionFinish", "exitstatus": 0}),
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        seen["timeout"] = timeout
        return (0, "", "")

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)
    console = Console(file=StringIO(), force_terminal=False)

    exit_code = run_isolated_pytest_units(
        ["tests/test_demo.py::test_case"],
        ["--p11-module", "/tmp/module.so"],
        timeout=30,
        state_file=tmp_path / "state.json",
        policy_file=None,
        report_config=None,
        resume=False,
        stop_on_failure=False,
        console=console,
        granularity="test",
    )

    assert exit_code == 0
    assert seen["timeout"] == 120


def test_run_isolated_pytest_units_writes_json_report(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    def fake_run(
        cmd: list[str],
        *,
        check: bool = False,
        env: dict[str, str] | None = None,
        timeout: int = 0,
        stdout: object = None,
        stderr: object = None,
    ) -> tuple[int, str, str]:
        del check, env, timeout, stdout, stderr
        _write_session_report(cmd, finish=0)
        return (0, "", "")

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)
    report_path = tmp_path / "results.json"
    exit_code = run_isolated_pytest_units(
        ["test_a.py"],
        ["--p11-module", "/tmp/module.so"],
        timeout=12,
        state_file=tmp_path / "state.json",
        policy_file=None,
        report_config=IsolatedReportConfig("json", report_path),
        resume=False,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="file",
    )

    assert exit_code == 0
    payload = report_path.read_text(encoding="utf-8")
    assert '"kind": "test-run"' in payload
    assert '"status": "passed"' in payload


def test_run_isolated_pytest_units_writes_junit_report(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    results = iter([1, -11])

    def fake_run(
        cmd: list[str],
        *,
        check: bool = False,
        env: dict[str, str] | None = None,
        timeout: int = 0,
        stdout: object = None,
        stderr: object = None,
    ) -> tuple[int, str, str]:
        del check, env, timeout, stdout, stderr
        returncode = next(results)
        if returncode >= 0:
            _write_session_report(cmd, finish=returncode)
        return (returncode, "", "")

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)
    report_path = tmp_path / "results.xml"
    exit_code = run_isolated_pytest_units(
        ["test_a.py", "test_b.py"],
        ["--p11-module", "/tmp/module.so"],
        timeout=12,
        state_file=tmp_path / "state.json",
        policy_file=None,
        report_config=IsolatedReportConfig("junit", report_path),
        resume=False,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="file",
    )

    assert exit_code == 1
    payload = report_path.read_text(encoding="utf-8")
    assert '<testsuite name="pkcs11-check-isolated"' in payload
    assert 'type="failure"' in payload
    assert 'type="crashed"' in payload


def test_run_isolated_pytest_units_writes_junit_skipped_for_crash_limited(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    results = iter([-11, -11, 0])
    target = tmp_path / "test_demo.py"
    target.write_text("def test_case():\n    assert True\n", encoding="utf-8")

    def fake_run(
        cmd: list[str],
        *,
        check: bool = False,
        env: dict[str, str] | None = None,
        timeout: int = 0,
        stdout: object = None,
        stderr: object = None,
    ) -> tuple[int, str, str]:
        del cmd, check, env, timeout, stdout, stderr
        return (next(results), "", "")

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)
    report_path = tmp_path / "results.xml"
    exit_code = run_isolated_pytest_units(
        [
            f"{target}::test_one",
            f"{target}::test_two",
            f"{target}::test_three",
        ],
        ["--p11-module", "/tmp/module.so"],
        timeout=12,
        state_file=tmp_path / "state.json",
        policy_file=None,
        report_config=IsolatedReportConfig("junit", report_path),
        resume=False,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="test",
        max_crashes_per_file=2,
    )

    assert exit_code == 1
    payload = report_path.read_text(encoding="utf-8")
    assert 'message="skipped after per-file crash limit was reached"' in payload


def test_test_level_junit_collects_report_log_and_rejects_missing_finish(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    target = tmp_path / "test_demo.py"
    target.write_text("def test_case():\n    assert True\n", encoding="utf-8")
    report_path = tmp_path / "results.xml"
    seen_cmds: list[list[str]] = []

    def fake_run(
        cmd: list[str],
        *,
        env: dict[str, str] | None = None,
        timeout: int = 0,
    ) -> tuple[int, str, str]:
        del env, timeout
        seen_cmds.append(list(cmd))
        jsonl_path = Path(cmd[cmd.index("--report-log") + 1])
        jsonl_path.write_text(
            json.dumps({"$report_type": "SessionStart"})
            + "\n"
            + _jsonl_line(nodeid=f"{target}::test_case")
            + "\n",
            encoding="utf-8",
        )
        return 0, "", ""

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)
    exit_code = run_isolated_pytest_units(
        [f"{target}::test_case"],
        ["--p11-module", "/tmp/module.so"],
        timeout=12,
        state_file=tmp_path / "state.json",
        policy_file=None,
        report_config=IsolatedReportConfig("junit", report_path),
        resume=False,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="test",
    )

    assert exit_code == 1
    assert "--report-log" in seen_cmds[0]
    payload = report_path.read_text(encoding="utf-8")
    assert 'type="incomplete"' in payload


@pytest.mark.parametrize(
    ("when", "user_properties", "expected_type"),
    [
        (
            "call",
            [
                [
                    "pkcs11_classification",
                    [
                        {
                            "reason": "crash",
                            "outcome": "fail",
                            "detail": {"windows_status": 0xC0000005},
                        }
                    ],
                ]
            ],
            "crashed",
        ),
        (
            "setup",
            [
                [
                    "pkcs11_classification",
                    [
                        {
                            "reason": "crash",
                            "outcome": "fail",
                            "detail": {"windows_status": 0xC0000005},
                        }
                    ],
                ]
            ],
            "crashed",
        ),
        (
            "teardown",
            [
                [
                    "pkcs11_classification",
                    [
                        {
                            "reason": "crash",
                            "outcome": "fail",
                            "detail": {"windows_status": 0xC0000005},
                        }
                    ],
                ]
            ],
            "crashed",
        ),
        ("call", [], "failure"),
    ],
    ids=["call-direct-seh", "setup-direct-seh", "teardown-direct-seh", "ordinary-oserror"],
)
def test_test_level_junit_classifies_reported_direct_seh_only(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    when: str,
    user_properties: list[list[object]],
    expected_type: str,
) -> None:
    target = tmp_path / "test_demo.py"
    nodeid = f"{target}::test_case"
    target.write_text("def test_case():\n    assert True\n", encoding="utf-8")
    report_path = tmp_path / "results.xml"

    def fake_run(
        cmd: list[str],
        *,
        env: dict[str, str] | None = None,
        timeout: int = 0,
    ) -> tuple[int, str, str]:
        del env, timeout
        jsonl_path = Path(cmd[cmd.index("--report-log") + 1])
        record: dict[str, object] = {
            "$report_type": "TestReport",
            "nodeid": nodeid,
            "when": when,
            "outcome": "failed",
            "longrepr": "OSError: exception: access violation reading 0x0",
            "user_properties": user_properties,
        }
        jsonl_path.write_text(
            "\n".join(
                [
                    json.dumps({"$report_type": "SessionStart"}),
                    json.dumps(record),
                    json.dumps({"$report_type": "SessionFinish", "exitstatus": 1}),
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        return 1, "", ""

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)
    exit_code = run_isolated_pytest_units(
        [nodeid],
        ["--p11-module", "/tmp/module.so"],
        timeout=12,
        state_file=tmp_path / "state.json",
        policy_file=None,
        report_config=IsolatedReportConfig("junit", report_path),
        resume=False,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="test",
    )

    assert exit_code == 1
    payload = report_path.read_text(encoding="utf-8")
    assert f'type="{expected_type}"' in payload


@pytest.mark.parametrize(
    ("returncode", "expected_status"),
    [(-11, "crashed"), (file_runner_mod._TIMEOUT_RETURN_CODE, "timeout")],
    ids=["crash", "timeout"],
)
def test_escalated_trigger_is_visible_in_json_and_junit_reports(
    tmp_path: Path, returncode: int, expected_status: str
) -> None:
    target = "test_demo.py"
    trigger = FileRunResult(target, "escalated", returncode, 0.1)
    child = FileRunResult(f"{target}::test_case", "passed", 0, 0.1)
    state = FileRunState(
        units=[target, child.target],
        fingerprint="abc123",
        results=[trigger, child],
    )
    details = {child.target: {"counts": {"passed": 1}, "tests": []}}

    payload = _build_isolated_json_payload(state, per_unit_details=details)
    assert payload["units"][0]["status"] == expected_status
    assert payload["units"][0]["counts"][expected_status] == 1

    junit_path = tmp_path / "results.xml"
    write_isolated_junit_report(junit_path, state, per_unit_details=details)
    junit = junit_path.read_text(encoding="utf-8")
    assert f'type="{expected_status}"' in junit


@pytest.mark.parametrize("status", ["escalated", "crash_limited"])
def test_junit_durable_recovery_residue_is_an_error(tmp_path: Path, status: str) -> None:
    state = FileRunState(
        units=["test_demo.py"],
        fingerprint="abc123",
        results=[FileRunResult("test_demo.py", status, 0, 0.1)],
    )

    report_path = tmp_path / "results.xml"
    write_isolated_junit_report(report_path, state)
    payload = report_path.read_text(encoding="utf-8")

    assert 'errors="1"' in payload
    assert 'skipped="0"' in payload
    assert f'type="{status}"' in payload


def test_junit_recovery_residue_keeps_collection_and_harness_errors(tmp_path: Path) -> None:
    target = "test_demo.py"
    state = FileRunState(
        units=[target],
        fingerprint="abc123",
        results=[FileRunResult(target, "crash_limited", 0, 0.1)],
    )
    details = {
        target: {
            "counts": {"error": 2},
            "incomplete": True,
            "harness_error": True,
            "tests": [
                {
                    "nodeid": target,
                    "outcome": "error",
                    "evidence_type": "collection",
                    "longrepr": "collection diagnostic",
                },
                {
                    "nodeid": target,
                    "outcome": "error",
                    "evidence_type": "harness",
                    "longrepr": "harness diagnostic",
                },
            ],
        }
    }

    report_path = tmp_path / "results.xml"
    write_isolated_junit_report(report_path, state, per_unit_details=details)

    root = ET.parse(report_path).getroot()
    cases = root.findall("testcase")
    assert len(cases) == 3
    assert root.attrib["errors"] == "3"
    assert root.find("testcase/error[@type='crash_limited']") is not None
    assert root.find("testcase/error[@type='collection']") is not None
    assert root.find("testcase/error[@type='incomplete']") is not None


@pytest.mark.parametrize(
    ("confirmation_rc", "expected_outcome", "confirmation_output", "finish"),
    [
        (-11, "crashed", "segmentation fault in selected test", -11),
        (1, "failed", "AssertionError: selected test failed", 1),
        (2, "error", "pytest usage error in selected test", 2),
        (3, "error", "pytest internal error in selected test", None),
        (4, "error", "pytest config error in selected test", 0),
    ],
    ids=[
        "confirmation-crash",
        "confirmation-failure",
        "confirmation-harness-usage",
        "confirmation-harness-missing-finish",
        "confirmation-harness-mismatch",
    ],
)
def test_progressive_timeout_confirmation_keeps_nonpassing_outcome(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    confirmation_rc: int,
    expected_outcome: str,
    confirmation_output: str,
    finish: object | None,
) -> None:
    target_path = (tmp_path / "test_a.py").resolve()
    target = str(target_path)
    reported_file = target_path.relative_to(target_path.anchor).as_posix()
    culprit = f"{reported_file}::test_slow"
    confirmation_target = f"{target}::test_slow"
    report_path = tmp_path / "results.json"
    state_file = tmp_path / "state.json"
    confirmation_marker = f"timeout-confirmation-report-{confirmation_rc}"
    calls: list[str] = []

    def fake_run(
        cmd: list[str],
        *,
        env: dict[str, str] | None = None,
        timeout: int = 0,
    ) -> tuple[int, str, str]:
        del timeout
        unit = cmd[3]
        calls.append(unit)
        report_log_path: Path | None = None
        if "--report-log" in cmd:
            report_log_path = Path(cmd[cmd.index("--report-log") + 1])

        if unit == target and (env is None or "PKCS11_CHECK_DESELECT_FILE" not in env):
            assert report_log_path is not None
            report_log_path.write_text(
                "\n".join(
                    [
                        json.dumps({"$report_type": "SessionStart"}),
                        _jsonl_line(nodeid=culprit, when="setup", outcome="passed"),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            raise subprocess.TimeoutExpired(cmd, timeout=12)

        if unit == confirmation_target:
            assert report_log_path is not None
            confirmation_records = [
                json.dumps({"$report_type": "SessionStart"}),
                _jsonl_line(
                    nodeid=culprit,
                    when="call",
                    outcome="failed" if confirmation_rc == 1 else "passed",
                    longrepr=confirmation_marker,
                ),
            ]
            if finish is not None:
                confirmation_records.append(
                    json.dumps({"$report_type": "SessionFinish", "exitstatus": finish})
                )
            report_log_path.write_text("\n".join(confirmation_records) + "\n", encoding="utf-8")
            return confirmation_rc, confirmation_output, confirmation_output

        assert unit == target
        assert env is not None and "PKCS11_CHECK_DESELECT_FILE" in env
        assert report_log_path is not None
        report_log_path.write_text(
            "\n".join(
                _session_bookends([_jsonl_line(nodeid="test_a.py::test_remaining", when="call")])
            )
            + "\n",
            encoding="utf-8",
        )
        return 0, "", ""

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)

    exit_code = run_isolated_pytest_units(
        [target],
        ["--p11-module", "/tmp/module.so"],
        timeout=12,
        state_file=state_file,
        policy_file=None,
        report_config=IsolatedReportConfig("json", report_path),
        resume=False,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="mixed",
    )

    assert exit_code == 1
    assert calls == [target, confirmation_target, target]
    saved = load_run_state(state_file)
    assert saved is not None
    assert saved.results[0].status == "timeout"
    payload = json.loads(report_path.read_text(encoding="utf-8"))
    unit_report = payload["units"][0]
    assert [execution["role"] for execution in unit_report["executions"]] == [
        "unit",
        "confirmation",
        "retry",
    ]
    assert {execution["target"] for execution in unit_report["executions"]} == {target}
    selected = {item["outcome"]: item for item in unit_report["tests"] if item["nodeid"] == culprit}
    verified = expected_outcome in {"crashed", "failed"}
    counts = {key: number for key, number in unit_report["counts"].items() if number}
    if verified:
        # One test, one result: what it does alone stays with the hang, and a crash comes first.
        dead = "crashed" if expected_outcome == "crashed" else "timeout"
        assert counts == {"passed": 1, dead: 1}  # the other test passed
        assert set(selected) == {dead}
        others = {item["outcome"]: item for item in selected[dead]["other_results"]}
        other = others["timeout" if dead == "crashed" else expected_outcome]
        hang = other if dead == "crashed" else selected[dead]
    else:
        # An error of our own is no result of the test.
        assert counts == {"passed": 1, "timeout": 1, expected_outcome: 1}
        assert set(selected) == {"timeout", expected_outcome}
        hang = selected["timeout"]
    how = expected_outcome if verified else "incomplete"
    assert hang["isolation_outcome"] == f"{how}-in-isolation"
    assert hang["returncode"] == confirmation_rc
    assert hang["completion_verified"] is verified
    if expected_outcome == "crashed":
        assert confirmation_output in selected["crashed"]["longrepr"]
    cached_records = _load_cached_report_records_by_unit(state_file, [target])[target]
    assert any(record.get("longrepr") == confirmation_marker for record in cached_records)
    saved = load_run_state(state_file)
    assert saved is not None
    assert saved.results[0].completion_verified is (expected_outcome in {"crashed", "failed"})
    if confirmation_rc == 2:
        first_summary = payload["summary"]
        monkeypatch.setattr(
            file_runner_mod,
            "_run_subprocess_tee",
            lambda *_args, **_kwargs: pytest.fail("unhealthy confirmed unit must not rerun"),
        )
        second_exit = run_isolated_pytest_units(
            [target],
            ["--p11-module", "/tmp/module.so"],
            timeout=12,
            state_file=state_file,
            policy_file=None,
            report_config=IsolatedReportConfig("json", report_path),
            resume=True,
            stop_on_failure=False,
            console=Console(file=StringIO(), force_terminal=False),
            granularity="mixed",
        )
        second = json.loads(report_path.read_text(encoding="utf-8"))
        assert second_exit == 1
        assert second["summary"]["timeout"] == first_summary["timeout"] == 1
        assert second["summary"]["error"] == first_summary["error"] == 1
        assert second["summary"]["incomplete"] is first_summary["incomplete"] is True


def test_junit_only_report_records_are_cached_and_reloaded_on_resume(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    target = tmp_path / "test_demo.py"
    target.write_text("def test_selected():\n    assert False\n", encoding="utf-8")
    state_file = tmp_path / "state.json"
    report_path = tmp_path / "results.xml"
    selected_longrepr = "selected crash/timeout detail"

    def fake_run(
        cmd: list[str],
        *,
        env: dict[str, str] | None = None,
        timeout: int = 0,
    ) -> tuple[int, str, str]:
        del env, timeout
        jsonl_path = Path(cmd[cmd.index("--report-log") + 1])
        jsonl_path.write_text(
            "\n".join(
                _session_bookends(
                    [
                        _jsonl_line(
                            nodeid=f"{target}::test_selected",
                            when="call",
                            outcome="failed",
                            longrepr=selected_longrepr,
                        )
                    ],
                    exitstatus=1,
                )
            )
            + "\n",
            encoding="utf-8",
        )
        return 1, "", ""

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)
    first_exit = run_isolated_pytest_units(
        [str(target)],
        ["--p11-module", "/tmp/module.so"],
        timeout=12,
        state_file=state_file,
        policy_file=None,
        report_config=IsolatedReportConfig("junit", report_path),
        resume=False,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="file",
    )

    assert first_exit == 1
    assert _load_cached_report_records_by_unit(state_file, [str(target)])
    assert selected_longrepr in report_path.read_text(encoding="utf-8")

    # Model a completed durable state whose report must be reconstructed from
    # the cache rather than rerunning the provider unit.
    saved = load_run_state(state_file)
    assert saved is not None
    saved.results[0] = FileRunResult(str(target), "crash_limited", 0, 0.1)
    save_run_state(state_file, saved)

    report_path.unlink()
    monkeypatch.setattr(
        file_runner_mod,
        "_run_subprocess_tee",
        lambda *_args, **_kwargs: pytest.fail("completed JUnit resume must not rerun the unit"),
    )
    second_exit = run_isolated_pytest_units(
        [str(target)],
        ["--p11-module", "/tmp/module.so"],
        timeout=12,
        state_file=state_file,
        policy_file=None,
        report_config=IsolatedReportConfig("junit", report_path),
        resume=True,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="file",
    )

    assert second_exit == 1
    assert selected_longrepr in report_path.read_text(encoding="utf-8")


def test_isolated_rich_resume_reuses_cached_provider_evidence(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    target = "test_provider.py"
    state_file = tmp_path / "state.json"
    calls = 0

    def fake_run(cmd: list[str], **_: object) -> tuple[int, str, str]:
        nonlocal calls
        calls += 1
        if calls > 1:
            raise AssertionError("resume must not rerun an attempted unit")
        report_path = Path(cmd[cmd.index("--report-log") + 1])
        report_path.write_text(
            "\n".join(
                [
                    json.dumps({"$report_type": "SessionStart"}),
                    json.dumps(
                        {
                            "$report_type": "TestReport",
                            "nodeid": f"{target}::test_failed",
                            "when": "call",
                            "outcome": "failed",
                            "longrepr": "provider diagnostic",
                        }
                    ),
                    json.dumps({"$report_type": "SessionFinish", "exitstatus": 2}),
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        return 2, "", ""

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)
    first = run_isolated_pytest_units(
        [target],
        ["--p11-module", "/tmp/module.so"],
        timeout=12,
        state_file=state_file,
        policy_file=None,
        report_config=None,
        resume=False,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="file",
    )
    assert first == 1
    assert _load_cached_report_records_by_unit(state_file, [target])[target]

    second = run_isolated_pytest_units(
        [target],
        ["--p11-module", "/tmp/module.so"],
        timeout=12,
        state_file=state_file,
        policy_file=None,
        report_config=None,
        resume=True,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="file",
    )
    assert second == 1
    saved = load_run_state(state_file)
    assert saved is not None
    assert saved.results[0].completion_verified is False


def test_isolated_resume_pending_unit_keeps_prior_cache_evidence(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    target = str(tmp_path / "test_provider.py")
    state_file = tmp_path / "state.json"
    results_path = tmp_path / "results.json"
    report_path = tmp_path / "report.jsonl"
    calls = 0

    def fake_run(cmd: list[str], **_: object) -> tuple[int, str, str]:
        nonlocal calls
        calls += 1
        jsonl_path = Path(cmd[cmd.index("--report-log") + 1])
        outcome = "failed" if calls == 1 else "passed"
        diagnostic = "prior provider evidence" if calls == 1 else "new provider evidence"
        records = [
            {"$report_type": "SessionStart"},
            {
                "$report_type": "TestReport",
                "nodeid": f"{target}::test_case",
                "when": "call",
                "outcome": outcome,
                "longrepr": diagnostic,
            },
            {"$report_type": "SessionFinish", "exitstatus": 0},
        ]
        jsonl_path.write_text(
            "".join(json.dumps(record) + "\n" for record in records), encoding="utf-8"
        )
        return (-11, "", "") if calls == 1 else (0, "", "")

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)
    config = IsolatedReportConfig("json", results_path, jsonl_path=report_path)
    first = run_isolated_pytest_units(
        [target],
        ["--p11-module", "/tmp/module.so"],
        timeout=12,
        state_file=state_file,
        policy_file=None,
        report_config=config,
        resume=False,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="file",
    )
    assert first == 1
    saved = load_run_state(state_file)
    assert saved is not None
    saved.results.clear()
    save_run_state(state_file, saved)

    second = run_isolated_pytest_units(
        [target],
        ["--p11-module", "/tmp/module.so"],
        timeout=12,
        state_file=state_file,
        policy_file=None,
        report_config=config,
        resume=True,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="file",
    )
    assert second == 1
    assert calls == 2
    report = report_path.read_text(encoding="utf-8")
    assert "prior provider evidence" in report
    assert "new provider evidence" in report


def test_no_pending_resume_does_not_print_green_for_unhealthy_state(
    tmp_path: Path,
) -> None:
    units = ["test_demo.py"]
    pytest_args = ["--p11-module", "/tmp/module.so"]
    state_file = tmp_path / "state.json"
    fingerprint = build_state_fingerprint(units, pytest_args, os.environ)
    save_run_state(
        state_file,
        FileRunState(
            units=units,
            fingerprint=fingerprint,
            results=[FileRunResult(units[0], "crash_limited", 0, 0.1)],
        ),
    )
    console_output = StringIO()

    exit_code = run_isolated_pytest_units(
        units,
        pytest_args,
        timeout=12,
        state_file=state_file,
        policy_file=None,
        report_config=None,
        resume=True,
        stop_on_failure=False,
        console=Console(file=console_output, force_terminal=False),
        granularity="file",
    )

    assert exit_code == 1
    output = console_output.getvalue()
    assert "Nothing to do" in output
    assert "durable isolated state is not green" in output
    assert "[green]" not in output


def test_run_isolated_pytest_units_extracts_per_unit_details(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Verify file-level subprocess gets --report-log and detail is extracted."""
    seen_cmds: list[list[str]] = []

    def fake_run(
        cmd: list[str],
        *,
        env: dict[str, str] | None = None,
        timeout: int = 0,
    ) -> tuple[int, str, str]:
        del env, timeout
        seen_cmds.append(list(cmd))
        # Write a fake JSONL report-log to the temp file
        for i, arg in enumerate(cmd):
            if arg == "--report-log" and i + 1 < len(cmd):
                jsonl_path = Path(cmd[i + 1])
                jsonl_path.write_text(
                    "\n".join(
                        _session_bookends(
                            [
                                json.dumps(
                                    {
                                        "$report_type": "TestReport",
                                        "nodeid": "test_a.py::test_ok",
                                        "when": "call",
                                        "outcome": "passed",
                                        "duration": 0.1,
                                    }
                                )
                            ]
                        )
                    )
                    + "\n",
                    encoding="utf-8",
                )
                break
        return (0, "", "")

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)
    report_path = tmp_path / "results.json"

    exit_code = run_isolated_pytest_units(
        ["test_a.py"],
        ["--p11-module", "/tmp/module.so"],
        timeout=12,
        state_file=tmp_path / "state.json",
        policy_file=None,
        report_config=IsolatedReportConfig("json", report_path),
        resume=False,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="file",
    )

    assert exit_code == 0
    # Verify --report-log was injected into the subprocess command
    cmd = seen_cmds[0]
    assert "--report-log" in cmd
    report_log_idx = cmd.index("--report-log")
    jsonl_temp_path = Path(cmd[report_log_idx + 1])
    # Verify the temp file was cleaned up
    assert not jsonl_temp_path.exists()
    # Verify the report has per-unit counts
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["units"][0].get("counts") is not None
    assert report["units"][0]["counts"]["passed"] == 1


def test_run_isolated_pytest_units_preserves_compliance_notes(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    seen_cmds: list[list[str]] = []

    def fake_run(
        cmd: list[str],
        *,
        env: dict[str, str] | None = None,
        timeout: int = 0,
    ) -> tuple[int, str, str]:
        del env, timeout
        seen_cmds.append(list(cmd))
        for i, arg in enumerate(cmd):
            if arg == "--report-log" and i + 1 < len(cmd):
                jsonl_path = Path(cmd[i + 1])
                jsonl_path.write_text(
                    "\n".join(
                        _session_bookends(
                            [
                                json.dumps(
                                    {
                                        "$report_type": "TestReport",
                                        "nodeid": "test_a.py::test_ok",
                                        "when": "call",
                                        "outcome": "passed",
                                        "duration": 0.1,
                                        "user_properties": [
                                            [
                                                "pkcs11_compliance_notes",
                                                [
                                                    {
                                                        "description": "validation policy accepted",
                                                        "level": "standard",
                                                        "reference": "PKCS#11 v3.2",
                                                        "test_id": "test_ok",
                                                        "nodeid": "test_a.py::test_ok",
                                                    }
                                                ],
                                            ]
                                        ],
                                    }
                                )
                            ]
                        )
                    )
                    + "\n",
                    encoding="utf-8",
                )
                break
        return (0, "", "")

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)
    report_path = tmp_path / "results.json"

    exit_code = run_isolated_pytest_units(
        ["test_a.py"],
        ["--p11-module", "/tmp/module.so"],
        timeout=12,
        state_file=tmp_path / "state.json",
        policy_file=None,
        report_config=IsolatedReportConfig("json", report_path),
        resume=False,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="file",
    )

    assert exit_code == 0
    assert seen_cmds
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["units"][0]["compliance_notes"] == [
        {
            "description": "validation policy accepted",
            "level": "standard",
            "reference": "PKCS#11 v3.2",
            "test_id": "test_ok",
            "nodeid": "test_a.py::test_ok",
        }
    ]


def test_run_isolated_pytest_units_preserves_real_subprocess_compliance_notes(
    tmp_path: Path,
) -> None:
    testcases_dir = tmp_path / "src" / "pkcs11_check" / "testcases"
    testcases_dir.mkdir(parents=True)
    target = testcases_dir / "test_note.py"
    target.write_text(
        "\n".join(
            [
                "from pkcs11_check.compliance import ComplianceLevel, note",
                "",
                "def test_emits_note():",
                "    note(",
                "        'validation policy accepted',",
                "        ComplianceLevel.STANDARD,",
                "        reference='PKCS#11 v3.2',",
                "        test_id='test_emits_note',",
                "    )",
                "",
            ]
        ),
        encoding="utf-8",
    )
    report_path = tmp_path / "results.json"
    report_jsonl = tmp_path / "report.jsonl"

    exit_code = run_isolated_pytest_units(
        [str(target)],
        ["--p11-module", "/tmp/mock-module.so"],
        timeout=30,
        state_file=tmp_path / "state.json",
        policy_file=None,
        report_config=IsolatedReportConfig("json", report_path, jsonl_path=report_jsonl),
        resume=False,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="file",
    )

    assert exit_code == 0
    report = json.loads(report_path.read_text(encoding="utf-8"))
    expected_fields = {
        "description": "validation policy accepted",
        "level": "standard",
        "reference": "PKCS#11 v3.2",
        "test_id": "test_emits_note",
    }
    assert len(report["units"][0]["compliance_notes"]) == 1
    unit_note = report["units"][0]["compliance_notes"][0]
    for key, value in expected_fields.items():
        assert unit_note[key] == value
    assert unit_note["nodeid"].endswith("src/pkcs11_check/testcases/test_note.py::test_emits_note")
    assert report_jsonl.exists()
    report_records = [
        json.loads(line) for line in report_jsonl.read_text(encoding="utf-8").splitlines()
    ]
    call_report = next(record for record in report_records if record.get("when") == "call")
    assert ["pkcs11_compliance_notes", [unit_note]] in call_report["user_properties"]


def test_run_isolated_pytest_units_does_not_retain_cached_report_records(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Large file-level report logs are cached on disk, not retained in state memory."""

    def fake_run(
        cmd: list[str],
        *,
        env: dict[str, str] | None = None,
        timeout: int = 0,
    ) -> tuple[int, str, str]:
        del env, timeout
        unit = next((arg for arg in cmd if arg.startswith("test_")), "test_unknown.py")
        for index, arg in enumerate(cmd):
            if arg == "--report-log" and index + 1 < len(cmd):
                jsonl_path = Path(cmd[index + 1])
                jsonl_path.write_text(
                    "\n".join(
                        [
                            json.dumps({"$report_type": "SessionStart"}),
                            *[
                                json.dumps(
                                    {
                                        "$report_type": "TestReport",
                                        "nodeid": f"{unit}::test_{case}",
                                        "when": "call",
                                        "outcome": "passed",
                                        "duration": 0.01,
                                    }
                                )
                                for case in range(10)
                            ],
                            json.dumps({"$report_type": "SessionFinish", "exitstatus": 0}),
                        ]
                    )
                    + "\n",
                    encoding="utf-8",
                )
                break
        return (0, "", "")

    seen_record_sizes: list[int] = []
    real_save_run_state = file_runner_mod.save_run_state

    def observing_save_run_state(path: Path, state: FileRunState) -> None:
        seen_record_sizes.append(
            sum(len(records) for records in state.report_records_by_unit.values())
        )
        real_save_run_state(path, state)

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)
    monkeypatch.setattr(file_runner_mod, "save_run_state", observing_save_run_state)

    report_path = tmp_path / "results.json"
    state_file = tmp_path / "state.json"

    exit_code = run_isolated_pytest_units(
        ["test_a.py", "test_b.py"],
        ["--p11-module", "/tmp/module.so"],
        timeout=12,
        state_file=state_file,
        policy_file=None,
        report_config=IsolatedReportConfig(
            "json",
            report_path,
            jsonl_path=tmp_path / "report.jsonl",
        ),
        resume=False,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="file",
    )

    assert exit_code == 0
    assert seen_record_sizes
    assert max(seen_record_sizes) == 0
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["summary"]["passed"] == 20
    assert len(_load_cached_report_records_by_unit(state_file, ["test_a.py", "test_b.py"])) == 2


def test_run_isolated_pytest_units_writes_quality_report(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    def fake_run(
        cmd: list[str],
        *,
        env: dict[str, str] | None = None,
        timeout: int = 0,
    ) -> tuple[int, str, str]:
        _fw2_cleanup = (env or {}).get("PKCS11_CHECK_CLEANUP_EVIDENCE")
        del env, timeout
        for i, arg in enumerate(cmd):
            if arg == "--report-log" and i + 1 < len(cmd):
                jsonl_path = Path(cmd[i + 1])
                if _fw2_cleanup:
                    Path(_fw2_cleanup).write_text(
                        '{"schema":1,"kind":"module_finalize","phase":"intent","seq":1,"pid":4242}\n'
                        '{"schema":1,"kind":"module_finalize","phase":"outcome","outcome":"ok","rv":0,"seq":2,"pid":4242}\n',
                        encoding="utf-8",
                    )
                jsonl_path.write_text(
                    "\n".join(
                        [
                            json.dumps({"$report_type": "SessionStart"}),
                            json.dumps(
                                {
                                    "$report_type": "TestReport",
                                    "nodeid": "test_a.py::test_ok",
                                    "when": "call",
                                    "outcome": "passed",
                                    "duration": 0.1,
                                }
                            ),
                            json.dumps(
                                {
                                    "$report_type": "CoverageReport",
                                    "function_coverage": {
                                        "available": 1,
                                        "called_names": ["C_Encrypt"],
                                        "uncalled_names": [],
                                        "called_counts": {"C_Encrypt": 1},
                                        "bootstrap_counts": {},
                                    },
                                    "mechanism_coverage": {
                                        "available": 2,
                                        "available_names": ["CKM_AES_CBC", "CKM_AES_GCM"],
                                        "invoked": 1,
                                        "invoked_names": ["CKM_AES_CBC"],
                                        "invoked_counts": {"CKM_AES_CBC": 1},
                                        "not_invoked": 1,
                                        "not_invoked_names": ["CKM_AES_GCM"],
                                        "invoked_detail": ["encrypt_roundtrip"],
                                        "invoked_detail_counts": {"encrypt_roundtrip": 1},
                                    },
                                }
                            ),
                            json.dumps({"$report_type": "SessionFinish", "exitstatus": 0}),
                        ]
                    )
                    + "\n",
                    encoding="utf-8",
                )
                break
        return (0, "", "")

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)
    report_path = tmp_path / "results.json"

    exit_code = run_isolated_pytest_units(
        ["test_a.py"],
        ["--p11-module", "/tmp/module.so"],
        timeout=12,
        state_file=tmp_path / "state.json",
        policy_file=None,
        report_config=IsolatedReportConfig(
            "json",
            report_path,
            jsonl_path=tmp_path / "report.jsonl",
        ),
        resume=False,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="file",
    )

    assert exit_code == 0
    assert (tmp_path / "coverage.json").exists()
    quality_path = tmp_path / "quality.json"
    assert quality_path.exists()
    report = json.loads(quality_path.read_text(encoding="utf-8"))
    assert report["schema_version"] == "1"
    assert report["selection_findings"] == []
    assert "selection telemetry not provided" in report["data_quality_warnings"]


def test_run_isolated_pytest_units_keeps_output_for_xfailed_unit(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """stdout/stderr must be kept when a passing unit has xfailed tests."""

    def fake_run(
        cmd: list[str],
        *,
        env: dict[str, str] | None = None,
        timeout: int = 0,
    ) -> tuple[int, str, str]:
        del env, timeout
        # Write JSONL with a passed test and an xfailed test
        for i, arg in enumerate(cmd):
            if arg == "--report-log" and i + 1 < len(cmd):
                jsonl_path = Path(cmd[i + 1])
                lines = [
                    json.dumps({"$report_type": "SessionStart"}),
                    json.dumps(
                        {
                            "$report_type": "TestReport",
                            "nodeid": "test_a.py::test_ok",
                            "when": "call",
                            "outcome": "passed",
                            "duration": 0.1,
                        }
                    ),
                    json.dumps(
                        {
                            "$report_type": "TestReport",
                            "nodeid": "test_a.py::test_xf",
                            "when": "call",
                            "outcome": "skipped",
                            "duration": 0.05,
                            "wasxfail": "known bug",
                        }
                    ),
                    json.dumps({"$report_type": "SessionFinish", "exitstatus": 0}),
                ]
                jsonl_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
                break
        return (0, "xfail output here\n", "")

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)
    state_file = tmp_path / "state.json"

    exit_code = run_isolated_pytest_units(
        ["test_a.py"],
        ["--p11-module", "/tmp/module.so"],
        timeout=12,
        state_file=state_file,
        policy_file=None,
        report_config=None,
        resume=False,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="file",
    )

    assert exit_code == 0
    saved = load_run_state(state_file)
    assert saved is not None
    result = saved.results[0]
    assert result.status == "passed"
    assert result.stdout == "xfail output here\n"


def test_run_isolated_pytest_units_writes_report_log_for_test_level(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Every isolated test-level attempt keeps completion evidence."""
    seen_cmds: list[list[str]] = []

    def fake_run(
        cmd: list[str],
        *,
        env: dict[str, str] | None = None,
        timeout: int = 0,
    ) -> tuple[int, str, str]:
        del env, timeout
        seen_cmds.append(list(cmd))
        report_path = Path(cmd[cmd.index("--report-log") + 1])
        report_path.write_text(
            "\n".join(
                [
                    json.dumps({"$report_type": "SessionStart"}),
                    json.dumps(
                        {
                            "$report_type": "TestReport",
                            "nodeid": "test_a.py::test_case",
                            "when": "call",
                            "outcome": "passed",
                        }
                    ),
                    json.dumps({"$report_type": "SessionFinish", "exitstatus": 0}),
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        return (0, "", "")

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)

    exit_code = run_isolated_pytest_units(
        ["test_a.py::test_case"],
        ["--p11-module", "/tmp/module.so"],
        timeout=12,
        state_file=tmp_path / "state.json",
        policy_file=None,
        report_config=None,
        resume=False,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="test",
    )

    assert exit_code == 0
    cmd = seen_cmds[0]
    assert "--report-log" in cmd


def test_run_isolated_pytest_units_uses_report_log_for_test_level_when_merging_jsonl(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    seen_cmds: list[list[str]] = []

    def fake_run(
        cmd: list[str],
        *,
        env: dict[str, str] | None = None,
        timeout: int = 0,
    ) -> tuple[int, str, str]:
        _fw2_cleanup = (env or {}).get("PKCS11_CHECK_CLEANUP_EVIDENCE")
        del env, timeout
        seen_cmds.append(list(cmd))
        for i, arg in enumerate(cmd):
            if arg == "--report-log" and i + 1 < len(cmd):
                jsonl_path = Path(cmd[i + 1])
                if _fw2_cleanup:
                    Path(_fw2_cleanup).write_text(
                        '{"schema":1,"kind":"module_finalize","phase":"intent","seq":1,"pid":4242}\n'
                        '{"schema":1,"kind":"module_finalize","phase":"outcome","outcome":"ok","rv":0,"seq":2,"pid":4242}\n',
                        encoding="utf-8",
                    )
                jsonl_path.write_text(
                    "\n".join(
                        [
                            json.dumps({"$report_type": "SessionStart"}),
                            json.dumps(
                                {
                                    "$report_type": "TestReport",
                                    "nodeid": "test_a.py::test_case",
                                    "when": "call",
                                    "outcome": "passed",
                                    "duration": 0.1,
                                }
                            ),
                            json.dumps(
                                {
                                    "$report_type": "SelectionReport",
                                    "selection_coverage": {
                                        "encrypt_roundtrip": {
                                            "selected_mechanisms": ["CKM_AES_GCM"],
                                            "rejected_mechanisms": ["CKM_AES_XTS"],
                                            "rejected_reason_counts": {
                                                "unsupported_multi_part": 1,
                                            },
                                        }
                                    },
                                }
                            ),
                            json.dumps(
                                {
                                    "$report_type": "CoverageReport",
                                    "function_coverage": {
                                        "available": 1,
                                        "called_names": ["C_Encrypt"],
                                        "uncalled_names": [],
                                        "called_counts": {"C_Encrypt": 1},
                                        "bootstrap_counts": {},
                                    },
                                    "mechanism_coverage": {
                                        "available": 2,
                                        "available_names": ["CKM_AES_GCM", "CKM_AES_XTS"],
                                        "invoked": 1,
                                        "invoked_names": ["CKM_AES_XTS"],
                                        "invoked_counts": {"CKM_AES_XTS": 1},
                                        "not_invoked": 1,
                                        "not_invoked_names": ["CKM_AES_GCM"],
                                        "invoked_detail": ["wrap_roundtrip"],
                                        "invoked_detail_counts": {"wrap_roundtrip": 1},
                                    },
                                }
                            ),
                            json.dumps({"$report_type": "SessionFinish", "exitstatus": 0}),
                        ]
                    )
                    + "\n",
                    encoding="utf-8",
                )
                break
        return (0, "", "")

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)
    report_path = tmp_path / "results.json"

    exit_code = run_isolated_pytest_units(
        ["test_a.py::test_case"],
        ["--p11-module", "/tmp/module.so"],
        timeout=12,
        state_file=tmp_path / "state.json",
        policy_file=None,
        report_config=IsolatedReportConfig(
            "json",
            report_path,
            jsonl_path=tmp_path / "report.jsonl",
        ),
        resume=False,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="test",
    )

    assert exit_code == 0
    cmd = seen_cmds[0]
    assert "--report-log" in cmd
    report_log_idx = cmd.index("--report-log")
    jsonl_temp_path = Path(cmd[report_log_idx + 1])
    assert not jsonl_temp_path.exists()

    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["units"][0]["target"] == "test_a.py"
    assert report["units"][0]["counts"]["passed"] == 1

    quality_report = json.loads((tmp_path / "quality.json").read_text(encoding="utf-8"))
    assert quality_report["summary"]["selection_scenarios"] == 1
    assert quality_report["selection_findings"][0]["scenario"] == "encrypt_roundtrip"
    assert quality_report["selection_findings"][0]["selected_but_not_invoked"] == ["CKM_AES_GCM"]


def test_write_isolated_json_report_unified_format(tmp_path: Path) -> None:
    state = FileRunState(
        units=["test_a.py", "test_b.py"],
        fingerprint="abc123",
        results=[
            FileRunResult("test_a.py", "passed", 0, 1.0),
            FileRunResult("test_b.py", "failed", 1, 2.0, stdout="FAILED test", stderr=""),
        ],
    )
    per_unit_details = {
        "test_a.py": {
            "counts": {
                "passed": 3,
                "failed": 0,
                "skipped": 1,
                "xfailed": 0,
                "xpassed": 0,
                "error": 0,
            },
            "tests": [],
        },
        "test_b.py": {
            "counts": {
                "passed": 1,
                "failed": 1,
                "skipped": 0,
                "xfailed": 1,
                "xpassed": 0,
                "error": 0,
            },
            "tests": [
                {
                    "nodeid": "test_b.py::test_bad",
                    "outcome": "failed",
                    "duration": 0.5,
                    "longrepr": "assert False",
                },
                {
                    "nodeid": "test_b.py::test_xf",
                    "outcome": "xfailed",
                    "duration": 0.1,
                    "wasxfail": "known",
                },
            ],
        },
    }
    report_path = tmp_path / "results.json"
    write_isolated_json_report(
        report_path,
        state,
        per_unit_details=per_unit_details,
    )

    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["tool"] == "pkcs11-check"
    assert report["kind"] == "test-run"
    # Summary: (3+1)=4 passed, 1 failed, 1 skipped, 1 xfailed = total 7
    assert report["summary"]["passed"] == 4
    assert report["summary"]["failed"] == 1
    assert report["summary"]["skipped"] == 1
    assert report["summary"]["xfailed"] == 1
    assert report["summary"]["total"] == 7
    assert len(report["units"]) == 2
    unit_a = report["units"][0]
    assert unit_a["target"] == "test_a.py"
    assert unit_a["counts"]["passed"] == 3
    assert "tests" not in unit_a  # no non-passing tests
    unit_b = report["units"][1]
    assert unit_b["target"] == "test_b.py"
    assert len(unit_b["tests"]) == 2
    assert unit_b["stdout"] == "FAILED test"


def test_unverified_completion_is_incomplete_in_json_and_junit(tmp_path: Path) -> None:
    state = FileRunState(
        units=["test_a.py"],
        fingerprint="abc123",
        results=[FileRunResult("test_a.py", "passed", 1, 0.1, completion_verified=False)],
    )

    json_path = tmp_path / "results.json"
    write_isolated_json_report(json_path, state)
    payload = json.loads(json_path.read_text(encoding="utf-8"))

    assert payload["summary"]["incomplete"] is True
    assert payload["units"][0]["incomplete"] is True
    assert payload["units"][0]["completion_verified"] is False
    assert payload["units"][0]["returncode"] == 1

    junit_path = tmp_path / "results.xml"
    write_isolated_junit_report(junit_path, state)
    junit = junit_path.read_text(encoding="utf-8")
    assert 'errors="1"' in junit
    assert 'skipped="0"' in junit
    assert 'type="incomplete"' in junit


def test_junit_classifies_recorded_direct_seh_as_crash_error(tmp_path: Path) -> None:
    state = FileRunState(
        units=["test_ffi.py"],
        fingerprint="abc123",
        results=[FileRunResult("test_ffi.py", "failed", 1, 0.1)],
    )

    junit_path = tmp_path / "results.xml"
    write_isolated_junit_report(
        junit_path,
        state,
        per_unit_details={
            "test_ffi.py": {
                "counts": {"crashed": 1},
                "tests": [{"outcome": "crashed"}],
            }
        },
    )
    junit = junit_path.read_text(encoding="utf-8")

    assert 'failures="0"' in junit
    assert 'errors="1"' in junit
    assert 'type="crashed"' in junit


def test_junit_keeps_ordinary_failure_as_failure(tmp_path: Path) -> None:
    state = FileRunState(
        units=["test_ffi.py"],
        fingerprint="abc123",
        results=[FileRunResult("test_ffi.py", "failed", 1, 0.1)],
    )

    junit_path = tmp_path / "results.xml"
    write_isolated_junit_report(
        junit_path,
        state,
        per_unit_details={
            "test_ffi.py": {
                "counts": {"failed": 1},
                "tests": [{"outcome": "failed", "longrepr": "OSError: provider error"}],
            }
        },
    )
    junit = junit_path.read_text(encoding="utf-8")

    assert 'failures="1"' in junit
    assert 'errors="0"' in junit
    assert 'type="failure"' in junit


def test_junit_detail_failure_overrides_passing_state(tmp_path: Path) -> None:
    state = FileRunState(
        units=["test_ffi.py"],
        fingerprint="abc123",
        results=[FileRunResult("test_ffi.py", "passed", 0, 0.1)],
    )

    junit_path = tmp_path / "results.xml"
    write_isolated_junit_report(
        junit_path,
        state,
        per_unit_details={
            "test_ffi.py": {
                "counts": {"failed": 1},
                "tests": [{"outcome": "failed", "longrepr": "provider failure"}],
            }
        },
    )
    junit = junit_path.read_text(encoding="utf-8")

    assert 'failures="1"' in junit
    assert 'errors="0"' in junit
    assert "provider failure" in junit


def test_junit_preserves_completed_xfail_finding(tmp_path: Path) -> None:
    target = "test_provider.py"
    nodeid = f"{target}::test_advertised_operation"
    state = FileRunState(
        units=[target],
        fingerprint="abc123",
        results=[FileRunResult(target, "passed", 0, 0.1, completion_verified=True)],
    )

    junit_path = tmp_path / "results.xml"
    write_isolated_junit_report(
        junit_path,
        state,
        per_unit_details={
            target: {
                "counts": {"xfailed": 1},
                "tests": [
                    {
                        "nodeid": nodeid,
                        "outcome": "xfailed",
                        "wasxfail": "unique provider finding",
                        "longrepr": "unique provider finding",
                    }
                ],
                "_logical_test_outcomes": {nodeid: "xfailed"},
            }
        },
    )

    root = ET.parse(junit_path).getroot()
    assert root.attrib["failures"] == "0"
    assert root.attrib["errors"] == "0"
    testcase = root.find("testcase")
    assert testcase is not None
    output = testcase.find("system-out")
    assert output is not None
    serialized = output.text or ""
    assert nodeid in serialized
    assert "xfailed" in serialized
    assert "unique provider finding" in serialized
    assert "_logical_test_outcomes" not in serialized


def test_junit_mixed_fail_xfail_crash_keeps_xfail_finding_visible(tmp_path: Path) -> None:
    target = "test_provider.py"
    xfail_nodeid = f"{target}::test_xfail"
    state = FileRunState(
        units=[target],
        fingerprint="abc123",
        results=[FileRunResult(target, "crashed", -11, 0.1, completion_verified=True)],
    )

    junit_path = tmp_path / "results.xml"
    write_isolated_junit_report(
        junit_path,
        state,
        per_unit_details={
            target: {
                "counts": {"failed": 1, "xfailed": 1, "crashed": 1},
                "tests": [
                    {
                        "nodeid": f"{target}::test_fail",
                        "outcome": "failed",
                        "longrepr": "provider failure",
                    },
                    {
                        "nodeid": xfail_nodeid,
                        "outcome": "xfailed",
                        "wasxfail": "mixed provider finding",
                        "longrepr": "mixed provider finding",
                    },
                    {
                        "nodeid": f"{target}::test_crash",
                        "outcome": "crashed",
                        "longrepr": "provider crash",
                    },
                ],
            }
        },
    )

    root = ET.parse(junit_path).getroot()
    assert root.attrib["failures"] == "0"
    assert root.attrib["errors"] == "1"
    testcase = root.find("testcase")
    assert testcase is not None
    output = testcase.find("system-out")
    assert output is not None
    serialized = output.text or ""
    assert xfail_nodeid in serialized
    assert "xfailed" in serialized
    assert "mixed provider finding" in serialized


def test_junit_keeps_genuine_skip_only_unit_distinguishable(tmp_path: Path) -> None:
    target = "test_capability.py"
    state = FileRunState(
        units=[target],
        fingerprint="abc123",
        results=[FileRunResult(target, "passed", 0, 0.1, completion_verified=True)],
    )

    junit_path = tmp_path / "results.xml"
    write_isolated_junit_report(
        junit_path,
        state,
        per_unit_details={
            target: {
                "counts": {"skipped": 1},
                "skip_reasons": {"mechanism not supported": 1},
                "tests": [],
                "_logical_test_outcomes": {f"{target}::test_capability": "skipped"},
            }
        },
    )

    root = ET.parse(junit_path).getroot()
    assert root.attrib["skipped"] == "1"
    testcase = root.find("testcase")
    assert testcase is not None
    skipped = testcase.find("skipped")
    assert skipped is not None
    assert skipped.attrib["type"] == "skip"
    assert "mechanism not supported" in (skipped.text or "")
    assert testcase.find("system-out") is None


@pytest.mark.parametrize(
    "order",
    [("skip", "xfail"), ("xfail", "skip")],
    ids=["skip-first", "xfail-first"],
)
def test_junit_skip_total_matches_skip_children_in_any_unit_order(
    tmp_path: Path, order: tuple[str, str]
) -> None:
    skip_target = "test_capability.py"
    xfail_target = "test_provider.py"
    details = {
        skip_target: {
            "counts": {"skipped": 1},
            "skip_reasons": {"mechanism not supported": 1},
            "tests": [],
        },
        xfail_target: {
            "counts": {"xfailed": 1},
            "tests": [
                {
                    "nodeid": f"{xfail_target}::test_advertised_operation",
                    "outcome": "xfailed",
                    "wasxfail": "provider deviation",
                }
            ],
        },
    }
    targets = {"skip": skip_target, "xfail": xfail_target}
    state = FileRunState(
        units=[targets[kind] for kind in order],
        fingerprint="abc123",
        results=[
            FileRunResult(targets[kind], "passed", 0, 0.1, completion_verified=True)
            for kind in order
        ],
    )

    junit_path = tmp_path / "results.xml"
    write_isolated_junit_report(junit_path, state, per_unit_details=details)

    root = ET.parse(junit_path).getroot()
    cases = root.findall("testcase")
    assert root.attrib["skipped"] == "1"
    assert sum(case.find("skipped") is not None for case in cases) == 1


def test_junit_mixed_pass_and_skip_is_not_all_skipped(tmp_path: Path) -> None:
    target = "test_capability.py"
    state = FileRunState(
        units=[target],
        fingerprint="abc123",
        results=[FileRunResult(target, "passed", 0, 0.1, completion_verified=True)],
    )

    junit_path = tmp_path / "results.xml"
    write_isolated_junit_report(
        junit_path,
        state,
        per_unit_details={
            target: {
                "counts": {"passed": 1, "skipped": 1},
                "skip_reasons": {"mechanism not supported": 1},
                "tests": [],
            }
        },
    )

    root = ET.parse(junit_path).getroot()
    testcase = root.find("testcase")
    assert testcase is not None
    assert root.attrib["skipped"] == "0"
    assert testcase.find("skipped") is None


def test_junit_count_only_xfail_is_not_a_bare_success(tmp_path: Path) -> None:
    target = "test_provider.py"
    state = FileRunState(
        units=[target],
        fingerprint="abc123",
        results=[FileRunResult(target, "passed", 0, 0.1, completion_verified=True)],
    )

    junit_path = tmp_path / "results.xml"
    write_isolated_junit_report(
        junit_path,
        state,
        per_unit_details={target: {"counts": {"xfailed": 1}, "tests": []}},
    )

    root = ET.parse(junit_path).getroot()
    testcase = root.find("testcase")
    assert testcase is not None
    output = testcase.find("system-out")
    assert output is not None
    assert '"xfailed": 1' in (output.text or "")
    assert "_logical_test_outcomes" not in (output.text or "")


def test_junit_legacy_inferred_collection_and_harness_stay_out_of_provider_output(
    tmp_path: Path,
) -> None:
    collection_target = "test_legacy_collection.py"
    harness_target = "test_legacy_harness.py"
    state = FileRunState(
        units=[collection_target, harness_target],
        fingerprint="abc123",
        results=[
            FileRunResult(collection_target, "failed", 1, 0.1, completion_verified=True),
            FileRunResult(harness_target, "failed", 1, 0.1, completion_verified=False),
        ],
    )
    details = {
        collection_target: {
            "counts": {"failed": 1, "error": 1},
            "incomplete": True,
            "incomplete_files": [collection_target],
            "tests": [
                {
                    "nodeid": f"{collection_target}::test_provider",
                    "outcome": "failed",
                    "longrepr": "collection-unit provider finding",
                },
                {
                    "nodeid": collection_target,
                    "outcome": "error",
                    "longrepr": "legacy collection diagnostic",
                },
            ],
        },
        harness_target: {
            "counts": {"failed": 1, "error": 1},
            "incomplete": True,
            "harness_error": True,
            "tests": [
                {
                    "nodeid": f"{harness_target}::test_provider",
                    "outcome": "failed",
                    "longrepr": "harness-unit provider finding",
                },
                {
                    "nodeid": harness_target,
                    "outcome": "error",
                    "longrepr": "legacy harness diagnostic",
                },
            ],
        },
    }

    junit_path = tmp_path / "results.xml"
    write_isolated_junit_report(junit_path, state, per_unit_details=details)

    root = ET.parse(junit_path).getroot()
    collection_case = next(
        case
        for case in root.findall("testcase")
        if case.find("error[@type='collection']") is not None
    )
    harness_case = next(
        case
        for case in root.findall("testcase")
        if case.find("error[@type='incomplete']") is not None
    )
    provider_cases = [case for case in root.findall("testcase") if case.find("failure") is not None]
    assert len(provider_cases) == 2
    for case in provider_cases:
        serialized = ET.tostring(case, encoding="unicode")
        assert "provider finding" in serialized
        assert "legacy collection diagnostic" not in serialized
        assert "legacy harness diagnostic" not in serialized
    assert "legacy collection diagnostic" in ET.tostring(collection_case, encoding="unicode")
    assert "legacy harness diagnostic" in ET.tostring(harness_case, encoding="unicode")


@pytest.mark.parametrize("status", ["passed", "failed"])
def test_junit_timeout_detail_matches_json_status(tmp_path: Path, status: str) -> None:
    state = FileRunState(
        units=["test_timeout.py"],
        fingerprint="abc123",
        results=[FileRunResult("test_timeout.py", status, 0 if status == "passed" else 1, 0.1)],
    )
    details = {
        "test_timeout.py": {
            "counts": {"timeout": 1},
            "tests": [{"outcome": "timeout"}],
        }
    }

    json_path = tmp_path / "results.json"
    payload = write_isolated_json_report(json_path, state, per_unit_details=details)
    assert payload["units"][0]["status"] == "timeout"

    junit_path = tmp_path / "results.xml"
    write_isolated_junit_report(junit_path, state, per_unit_details=details)
    junit = junit_path.read_text(encoding="utf-8")
    assert 'failures="0"' in junit
    assert 'errors="1"' in junit
    assert 'type="timeout"' in junit


def test_write_isolated_json_report_groups_test_units_by_file(tmp_path: Path) -> None:
    state = FileRunState(
        units=[
            "test_a.py::test_one",
            "test_a.py::test_two",
            "test_b.py::test_only",
        ],
        fingerprint="abc123",
        results=[
            FileRunResult("test_a.py::test_one", "passed", 0, 0.5),
            FileRunResult("test_a.py::test_two", "failed", 1, 0.3, stdout="fail output"),
            FileRunResult("test_b.py::test_only", "passed", 0, 0.2),
        ],
    )
    per_unit_details = {
        "test_a.py::test_one": {
            "counts": {
                "passed": 1,
                "failed": 0,
                "skipped": 0,
                "xfailed": 0,
                "xpassed": 0,
                "error": 0,
            },
            "tests": [],
        },
        "test_a.py::test_two": {
            "counts": {
                "passed": 0,
                "failed": 1,
                "skipped": 0,
                "xfailed": 0,
                "xpassed": 0,
                "error": 0,
            },
            "tests": [
                {
                    "nodeid": "test_a.py::test_two",
                    "outcome": "failed",
                    "duration": 0.3,
                    "longrepr": "bad",
                },
            ],
        },
        "test_b.py::test_only": {
            "counts": {
                "passed": 1,
                "failed": 0,
                "skipped": 0,
                "xfailed": 0,
                "xpassed": 0,
                "error": 0,
            },
            "tests": [],
        },
    }
    report_path = tmp_path / "results.json"
    write_isolated_json_report(
        report_path,
        state,
        per_unit_details=per_unit_details,
    )

    report = json.loads(report_path.read_text(encoding="utf-8"))
    # Should be grouped into 2 file-level units, not 3 test-level units
    assert len(report["units"]) == 2
    unit_a = next(u for u in report["units"] if u["target"] == "test_a.py")
    assert unit_a["counts"]["passed"] == 1
    assert unit_a["counts"]["failed"] == 1
    assert unit_a["status"] == "failed"
    assert len(unit_a["tests"]) == 1
    assert unit_a["stdout"] == "fail output"
    unit_b = next(u for u in report["units"] if u["target"] == "test_b.py")
    assert unit_b["counts"]["passed"] == 1
    assert unit_b["status"] == "passed"


def test_write_isolated_json_report_preserves_crashed_test_unit(tmp_path: Path) -> None:
    state = FileRunState(
        units=["test_a.py::test_case"],
        fingerprint="abc123",
        results=[
            FileRunResult(
                "test_a.py::test_case",
                "crashed",
                -11,
                0.4,
                stdout="partial stdout",
                stderr="segmentation fault",
            )
        ],
    )
    report_path = tmp_path / "results.json"

    write_isolated_json_report(report_path, state, per_unit_details={})

    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["summary"]["crashed"] == 1
    assert report["summary"]["error"] == 0
    assert report["summary"]["total"] == 1
    unit = report["units"][0]
    assert unit["target"] == "test_a.py"
    assert unit["status"] == "crashed"
    assert unit["counts"]["crashed"] == 1
    assert unit["counts"]["error"] == 0
    assert unit["tests"][0]["nodeid"] == "test_a.py::test_case"
    assert unit["tests"][0]["outcome"] == "crashed"
    assert unit["tests"][0]["stderr"] == "segmentation fault"


def test_write_isolated_json_report_crash_status_wins_over_failed_count(
    tmp_path: Path,
) -> None:
    state = FileRunState(
        units=["test_a.py::test_bad", "test_a.py::test_crash"],
        fingerprint="abc123",
        results=[
            FileRunResult("test_a.py::test_bad", "failed", 1, 0.2),
            FileRunResult(
                "test_a.py::test_crash",
                "crashed",
                -11,
                0.4,
                stderr="segmentation fault",
            ),
        ],
    )
    per_unit_details = {
        "test_a.py::test_bad": {
            "counts": {
                "passed": 0,
                "failed": 1,
                "skipped": 0,
                "xfailed": 0,
                "xpassed": 0,
                "error": 0,
            },
            "tests": [
                {
                    "nodeid": "test_a.py::test_bad",
                    "outcome": "failed",
                    "duration": 0.2,
                    "longrepr": "assert False",
                }
            ],
        }
    }
    report_path = tmp_path / "results.json"

    write_isolated_json_report(report_path, state, per_unit_details=per_unit_details)

    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["summary"]["failed"] == 1
    assert report["summary"]["crashed"] == 1
    unit = report["units"][0]
    assert unit["target"] == "test_a.py"
    assert unit["status"] == "crashed"
    assert unit["counts"]["failed"] == 1
    assert unit["counts"]["crashed"] == 1
    outcomes = {record["nodeid"]: record["outcome"] for record in unit["tests"]}
    assert outcomes == {
        "test_a.py::test_bad": "failed",
        "test_a.py::test_crash": "crashed",
    }


@pytest.mark.parametrize(
    ("special_outcome", "expected_status"),
    [("crashed", "crashed"), ("timeout", "timeout")],
)
def test_write_isolated_json_report_special_detail_status_wins_over_failed_file_result(
    tmp_path: Path,
    special_outcome: str,
    expected_status: str,
) -> None:
    state = FileRunState(
        units=["test_a.py"],
        fingerprint="abc123",
        results=[FileRunResult("test_a.py", "failed", 1, 0.2)],
    )
    counts = {
        "passed": 0,
        "failed": 1,
        "skipped": 0,
        "xfailed": 0,
        "xpassed": 0,
        "error": 0,
        "crashed": 0,
        "timeout": 0,
    }
    counts[special_outcome] = 1
    per_unit_details = {
        "test_a.py": {
            "counts": counts,
            "tests": [
                {
                    "nodeid": "test_a.py::test_bad",
                    "outcome": "failed",
                    "duration": 0.1,
                    "longrepr": "assert False",
                },
                {
                    "nodeid": f"test_a.py::test_{special_outcome}",
                    "outcome": special_outcome,
                    "duration": 0.1,
                    "longrepr": special_outcome,
                },
            ],
        }
    }
    report_path = tmp_path / "results.json"

    write_isolated_json_report(report_path, state, per_unit_details=per_unit_details)

    report = json.loads(report_path.read_text(encoding="utf-8"))
    unit = report["units"][0]
    assert unit["status"] == expected_status
    assert unit["counts"]["failed"] == 1
    assert unit["counts"][special_outcome] == 1
    assert report["summary"]["failed"] == 1
    assert report["summary"][special_outcome] == 1


def test_crash_limited_results_surface_as_counted_outcome() -> None:
    state = FileRunState(
        units=["t.py"],
        fingerprint="abc123",
        results=[
            FileRunResult(target="t.py::test_a", status="crashed", returncode=-11, duration_s=0.1),
            FileRunResult(
                target="t.py::test_b", status="crash_limited", returncode=0, duration_s=0.0
            ),
            FileRunResult(
                target="t.py::test_c", status="crash_limited", returncode=0, duration_s=0.0
            ),
        ],
    )
    payload = _build_isolated_json_payload(state)
    s = payload["summary"]
    assert s["crash_limited"] == 2
    assert s["crashed"] == 1
    assert s["total"] == s["crashed"] + s["crash_limited"]
    unit = payload["units"][0]
    outcomes = sorted(t["outcome"] for t in unit["tests"])
    assert outcomes == ["crash_limited", "crash_limited", "crashed"]


def test_crash_limited_default_longrepr_when_no_output() -> None:
    state = FileRunState(
        units=["t.py"],
        fingerprint="abc123",
        results=[
            FileRunResult(
                target="t.py::test_abandoned", status="crash_limited", returncode=0, duration_s=0.0
            ),
        ],
    )
    payload = _build_isolated_json_payload(state)
    unit = payload["units"][0]
    test_entry = unit["tests"][0]
    assert test_entry["outcome"] == "crash_limited"
    assert test_entry["longrepr"] == "abandoned: per-file crash limit reached"


# ---------------------------------------------------------------------------
# _read_jsonl_results / _map_outcome / _flatten_longrepr
# ---------------------------------------------------------------------------


def _jsonl_line(
    *,
    nodeid: str = "test_mod.py::test_x",
    when: str = "call",
    outcome: str = "passed",
    duration: float = 0.1,
    longrepr: Any = None,
    wasxfail: str | None = None,
    sections: list[list[str]] | None = None,
    location: list[Any] | None = None,
    start: float | None = None,
    report_type: str = "TestReport",
) -> str:
    """Build one JSONL line mimicking pytest-reportlog output."""
    rec: dict[str, Any] = {
        "$report_type": report_type,
        "nodeid": nodeid,
        "when": when,
        "outcome": outcome,
        "duration": duration,
    }
    if longrepr is not None:
        rec["longrepr"] = longrepr
    if wasxfail is not None:
        rec["wasxfail"] = wasxfail
    if sections is not None:
        rec["sections"] = sections
    if location is not None:
        rec["location"] = location
    if start is not None:
        rec["start"] = start
    return json.dumps(rec)


def test_read_jsonl_results_maps_outcomes(tmp_path: Path) -> None:
    """All 6 outcome mappings are correctly applied."""

    lines = [
        # 1. passed (no wasxfail) -> passed
        _jsonl_line(nodeid="t::a", outcome="passed"),
        # 2. passed + wasxfail -> xpassed
        _jsonl_line(nodeid="t::b", outcome="passed", wasxfail="expected fail"),
        # 3. failed (no wasxfail) -> failed
        _jsonl_line(nodeid="t::c", outcome="failed", longrepr="assert False"),
        # 4. failed + wasxfail (strict xfail) -> failed
        _jsonl_line(
            nodeid="t::d", outcome="failed", wasxfail="strict xfail", longrepr="strict xfail"
        ),
        # 5. skipped (no wasxfail) -> skipped
        _jsonl_line(nodeid="t::e", outcome="skipped", longrepr="reason"),
        # 6. skipped + wasxfail -> xfailed
        _jsonl_line(nodeid="t::f", outcome="skipped", wasxfail="known bug", longrepr="known bug"),
    ]
    p = tmp_path / "report.jsonl"
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")

    result = _read_jsonl_results(p)
    assert result is not None
    counts = result["counts"]
    assert counts["passed"] == 1
    assert counts["xpassed"] == 1
    assert counts["failed"] == 2  # failed + strict xfail both map to failed
    assert counts["skipped"] == 1
    assert counts["xfailed"] == 1

    # Check non-passing entries are present
    nodeids_in_tests = {t["nodeid"] for t in result["tests"]}
    assert "t::a" not in nodeids_in_tests  # passed is excluded
    assert "t::b" in nodeids_in_tests  # xpassed included
    assert "t::c" in nodeids_in_tests  # failed included
    assert "t::d" in nodeids_in_tests  # failed (strict xfail) included
    assert "t::e" not in nodeids_in_tests  # skipped excluded
    assert "t::f" in nodeids_in_tests  # xfailed included

    # Verify mapped outcome values
    by_nodeid = {t["nodeid"]: t for t in result["tests"]}
    assert by_nodeid["t::b"]["outcome"] == "xpassed"
    assert by_nodeid["t::c"]["outcome"] == "failed"
    assert by_nodeid["t::d"]["outcome"] == "failed"
    assert by_nodeid["t::f"]["outcome"] == "xfailed"


def test_read_jsonl_results_flattens_longrepr(tmp_path: Path) -> None:
    """Dict longrepr is flattened; string kept; None/absent handled."""

    dict_longrepr: dict[str, Any] = {
        "reprcrash": {"message": "AssertionError: bad", "path": "test.py", "lineno": 42},
        "reprtraceback": {
            "reprentries": [
                {
                    "lines": ["def test_x():", "    assert False"],
                    "reprfileloc": {"path": "t.py", "lineno": 10},
                },
                {"lines": ["E   AssertionError"], "reprfileloc": {"path": "t.py", "lineno": 11}},
            ],
        },
    }
    lines = [
        # dict longrepr
        _jsonl_line(nodeid="t::a", outcome="failed", longrepr=dict_longrepr),
        # string longrepr
        _jsonl_line(nodeid="t::b", outcome="failed", longrepr="simple failure msg"),
        # no longrepr (passed)
        _jsonl_line(nodeid="t::c", outcome="passed"),
    ]
    p = tmp_path / "report.jsonl"
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")

    result = _read_jsonl_results(p)
    assert result is not None
    by_nodeid = {t["nodeid"]: t for t in result["tests"]}

    # Dict longrepr should be flattened to string containing the crash message
    a_repr = by_nodeid["t::a"]["longrepr"]
    assert isinstance(a_repr, str)
    assert "AssertionError: bad" in a_repr

    # String longrepr preserved
    assert by_nodeid["t::b"]["longrepr"] == "simple failure msg"

    # Passed test not in non-passing list
    assert "t::c" not in by_nodeid


def test_read_jsonl_results_handles_setup_skip(tmp_path: Path) -> None:
    """A test skipped during setup (no call phase) is counted as skipped."""

    lines = [
        _jsonl_line(
            nodeid="t::skip_in_fixture",
            when="setup",
            outcome="skipped",
            longrepr="fixture skip reason",
        ),
        # No when=call line follows for this test
    ]
    p = tmp_path / "report.jsonl"
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")

    result = _read_jsonl_results(p)
    assert result is not None
    assert result["counts"]["skipped"] == 1
    assert result["counts"]["passed"] == 0


def test_setup_xfail_is_a_finding() -> None:
    from pkcs11_check.core._report_records import _build_detail_from_report_records

    detail = _build_detail_from_report_records(
        [
            {
                "$report_type": "TestReport",
                "nodeid": "test_demo.py::test_case",
                "when": "setup",
                "outcome": "skipped",
                "duration": 0.1,
                "wasxfail": "provider defect",
                "longrepr": "provider defect",
            }
        ]
    )
    assert detail is not None
    assert detail["counts"]["xfailed"] == 1
    assert detail["counts"]["skipped"] == 0
    assert detail["tests"][0]["wasxfail"] == "provider defect"


@pytest.mark.parametrize(
    ("first", "expected"),
    [
        ({"outcome": "failed", "longrepr": "provider failure"}, "failed"),
        (
            {
                "outcome": "skipped",
                "wasxfail": "provider deviation",
                "longrepr": "provider deviation",
            },
            "xfailed",
        ),
    ],
    ids=["failed", "xfailed"],
)
def test_retry_pass_does_not_erase_prior_finding(first: dict[str, object], expected: str) -> None:
    nodeid = "test_demo.py::test_case"
    records = [
        {"$report_type": "IsolatedUnitReport", "target": "test_demo.py", "attempt": 0},
        {
            "$report_type": "TestReport",
            "nodeid": nodeid,
            "when": "call",
            "duration": 0.1,
            **first,
        },
        {"$report_type": "IsolatedUnitReport", "target": nodeid, "attempt": 0},
        {
            "$report_type": "TestReport",
            "nodeid": nodeid,
            "when": "call",
            "outcome": "passed",
            "duration": 0.1,
        },
    ]

    detail = report_records_mod._build_detail_from_report_records(records)

    assert detail is not None
    assert detail["counts"][expected] == 1
    assert detail["counts"]["passed"] == 0
    assert sum(detail["counts"].values()) == 1
    assert [test["outcome"] for test in detail["tests"]] == [expected]


def test_retry_pass_keeps_real_setup_finding_and_conservative_outcome(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The real pytest/file-runner retry path keeps phase ownership and xfail status."""
    target = tmp_path / "test_retry_provider.py"
    marker = tmp_path / "crasher-ran"
    target.write_text(
        f"""
import ctypes
import os
import signal
import sys
from pathlib import Path

import pytest
from pkcs11_check.classification import Classification, record

@pytest.fixture(autouse=True)
def setup_observation(request):
    if request.node.name == "test_observed":
        record(Classification(
            reason="nonspec_reject", outcome="xfail", severity="LOW",
            label="setup deviation", summary="setup deviation",
        ))

def test_observed():
    pass

def test_crasher():
    marker = Path({str(marker)!r})
    if marker.exists():
        return
    marker.write_text("first attempt", encoding="utf-8")
    if sys.platform == "win32":
        kernel = ctypes.windll.kernel32
        kernel.GetCurrentProcess.restype = ctypes.c_void_p
        kernel.TerminateProcess.argtypes = [ctypes.c_void_p, ctypes.c_uint]
        kernel.TerminateProcess(kernel.GetCurrentProcess(), 0xC0000005)
    else:
        os.kill(os.getpid(), signal.SIGSEGV)

def test_remaining():
    pass
""",
        encoding="utf-8",
    )
    state_file = tmp_path / "state.json"
    results_path = tmp_path / "results.json"
    report_jsonl_path = tmp_path / "report.jsonl"
    monkeypatch.setattr(
        file_runner_mod,
        "_unit_plugin_addopts",
        lambda _path: "-p pkcs11-check -p pytest_reportlog -p timeout",
    )

    exit_code = run_isolated_pytest_units(
        [str(target)],
        [],
        timeout=12,
        state_file=state_file,
        policy_file=None,
        report_config=IsolatedReportConfig("json", results_path, jsonl_path=report_jsonl_path),
        resume=False,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="mixed",
    )

    assert exit_code == 1
    unified = json.loads(results_path.read_text(encoding="utf-8"))
    unit_report = unified["units"][0]
    assert unit_report["counts"]["xfailed"] == 1
    assert unit_report["counts"]["passed"] >= 1
    assert unit_report["counts"]["crashed"] == 1
    observed = next(test for test in unit_report["tests"] if "test_observed" in test["nodeid"])
    assert observed["outcome"] == "xfailed"

    merged_records = [
        json.loads(line)
        for line in report_jsonl_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    classification_phases = [
        report["when"]
        for report in merged_records
        if report.get("$report_type") == "TestReport"
        and dict(report.get("user_properties", [])).get("pkcs11_classification")
    ]
    assert classification_phases == ["setup"]
    assert any(
        record.get("nodeid", "").endswith("::test_remaining")
        and record.get("when") == "call"
        and record.get("outcome") == "passed"
        for record in merged_records
    )
    groups = extract_groups(report_jsonl_path, crashes=[])
    assert len(groups) == 1
    assert groups[0]["reason"] == "nonspec_reject"
    assert groups[0]["count"] == 1


@pytest.mark.parametrize(
    ("higher", "lower"),
    [
        ("timeout", "crashed"),
        ("crashed", "error"),
        ("error", "failed"),
        ("failed", "xpassed"),
        ("xpassed", "xfailed"),
        ("xfailed", "passed"),
        ("passed", "skipped"),
    ],
)
def test_logical_case_uses_conservative_outcome_priority(higher: str, lower: str) -> None:
    nodeid = "test_demo.py::test_case"

    def report(outcome: str) -> dict[str, object]:
        record: dict[str, object] = {
            "$report_type": "TestReport",
            "nodeid": nodeid,
            "when": "call",
            "outcome": outcome,
        }
        if outcome == "error":
            record.update(when="setup", outcome="failed")
        elif outcome == "crashed":
            record.update(
                outcome="failed",
                user_properties=[
                    [
                        "pkcs11_classification",
                        [{"reason": "crash", "detail": {"windows_status": 0xC0000005}}],
                    ]
                ],
            )
        elif outcome == "xpassed":
            record.update(outcome="passed", wasxfail="provider deviation")
        elif outcome == "xfailed":
            record.update(outcome="skipped", wasxfail="provider deviation")
        return record

    detail = report_records_mod._build_detail_from_report_records(
        [
            {"$report_type": "IsolatedUnitReport", "target": nodeid, "attempt": 0},
            report(lower),
            {"$report_type": "IsolatedUnitReport", "target": nodeid, "attempt": 1},
            report(higher),
        ]
    )

    assert detail is not None
    assert detail["counts"][higher] == 1
    assert detail["counts"][lower] == 0
    assert sum(detail["counts"].values()) == 1


def test_physical_file_grouping_reduces_parent_child_attempts_by_alias(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    app_root = tmp_path / "app"
    target = app_root / "src/test_demo.py"
    target.parent.mkdir(parents=True)
    target.write_text("def test_case(): pass\n", encoding="utf-8")
    monkeypatch.chdir(app_root)
    parent = "src/test_demo.py"
    child = f"{target}::test_case"
    raw_nodeid = "app/src/test_demo.py::test_case"
    aliases = report_records_mod._build_report_owner_aliases(
        [parent, child],
        [CollectedPytestItem(raw_nodeid, str(target), [])],
    )
    parent_detail = report_records_mod._build_detail_from_report_records(
        [
            {"$report_type": "IsolatedUnitReport", "target": parent, "attempt": 0},
            {
                "$report_type": "TestReport",
                "nodeid": raw_nodeid,
                "when": "call",
                "outcome": "failed",
                "longrepr": "provider finding",
            },
            {
                "$report_type": "CollectReport",
                "nodeid": "app/src/test_demo.py",
                "outcome": "failed",
                "longrepr": "collection diagnostic",
            },
        ]
    )
    child_detail = report_records_mod._build_detail_from_report_records(
        [
            {"$report_type": "IsolatedUnitReport", "target": child, "attempt": 0},
            {
                "$report_type": "TestReport",
                "nodeid": child,
                "when": "call",
                "outcome": "passed",
            },
            {
                "$report_type": "TeardownFinalize",
                "outcome": "error",
                "error": "finalization diagnostic",
            },
        ]
    )
    assert parent_detail is not None
    assert child_detail is not None

    groups = unit_details_mod._group_results_by_file(
        [
            FileRunResult(parent, "failed", 1, 0.1),
            FileRunResult(child, "passed", 0, 0.1),
        ],
        {parent: parent_detail, child: child_detail},
        owner_aliases=aliases,
    )

    detail = groups[0][2]
    assert detail["counts"]["failed"] == 1
    assert detail["counts"]["passed"] == 0
    assert detail["counts"]["error"] == 2
    assert sum(detail["counts"].values()) == 3
    assert detail["tests"][0]["longrepr"] == "provider finding"


def test_marked_owner_anchors_unknown_raw_alias_without_collection_metadata(
    tmp_path: Path,
) -> None:
    target = tmp_path / "app/test_demo.py"
    target.parent.mkdir()
    target.write_text("def test_case(): pass\n", encoding="utf-8")
    parent = str(target)
    child = f"{target}::test_case"
    raw_relative = "app/test_demo.py::test_case"
    failed_records = [
        {"$report_type": "IsolatedUnitReport", "target": parent, "attempt": 0},
        {
            "$report_type": "TestReport",
            "nodeid": raw_relative,
            "when": "call",
            "outcome": "failed",
            "longrepr": "provider finding",
        },
    ]
    passed_records = [
        {"$report_type": "IsolatedUnitReport", "target": child, "attempt": 0},
        {
            "$report_type": "TestReport",
            "nodeid": child,
            "when": "call",
            "outcome": "passed",
        },
    ]
    original_records = [dict(record) for record in [*failed_records, *passed_records]]
    failed_detail = report_records_mod._build_detail_from_report_records(failed_records)
    passed_detail = report_records_mod._build_detail_from_report_records(passed_records)
    assert failed_detail is not None
    assert passed_detail is not None
    aliases = report_records_mod._build_report_owner_aliases([parent, child])

    groups = unit_details_mod._group_results_by_file(
        [
            FileRunResult(parent, "failed", 1, 0.1),
            FileRunResult(child, "passed", 0, 0.1),
        ],
        {parent: failed_detail, child: passed_detail},
        owner_aliases=aliases,
    )

    assert groups[0][2]["counts"]["failed"] == 1
    assert groups[0][2]["counts"]["passed"] == 0
    assert [dict(record) for record in [*failed_records, *passed_records]] == original_records


def test_synthetic_timeout_stays_additive_with_logical_case_metadata(tmp_path: Path) -> None:
    target = tmp_path / "test_demo.py"
    nodeid = f"{target}::test_case"
    target.write_text("def test_case(): pass\n", encoding="utf-8")
    detail = report_records_mod._build_detail_from_report_records(
        [
            {
                "$report_type": "TestReport",
                "nodeid": nodeid,
                "when": "call",
                "outcome": "passed",
            }
        ]
    )
    assert detail is not None
    detail = unit_details_mod._ensure_timeout_recorded(detail, str(target))
    aliases = report_records_mod._build_report_owner_aliases(
        [str(target)],
        [CollectedPytestItem(nodeid, str(target), [])],
    )

    groups = unit_details_mod._group_results_by_file(
        [FileRunResult(str(target), "timeout", 124, 0.1)],
        {str(target): detail},
        owner_aliases=aliases,
    )

    counts = groups[0][2]["counts"]
    assert counts["passed"] == 1
    assert counts["timeout"] == 1
    assert sum(counts.values()) == 2


def test_read_jsonl_results_handles_collect_error(tmp_path: Path) -> None:
    """CollectReport with outcome=error is recorded as an error."""

    lines = [
        _jsonl_line(
            nodeid="test_broken.py",
            when="collect",
            outcome="failed",
            report_type="CollectReport",
            longrepr="SyntaxError: invalid syntax",
        ),
    ]
    p = tmp_path / "report.jsonl"
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")

    result = _read_jsonl_results(p)
    assert result is not None
    assert result["counts"]["error"] == 1
    assert len(result["tests"]) == 1
    assert result["tests"][0]["outcome"] == "error"


def test_junit_collection_error_is_error_even_when_completion_is_verified(tmp_path: Path) -> None:
    state = FileRunState(
        units=["test_broken.py"],
        fingerprint="abc123",
        results=[FileRunResult("test_broken.py", "failed", 1, 0.1)],
    )
    junit_path = tmp_path / "results.xml"

    write_isolated_junit_report(
        junit_path,
        state,
        per_unit_details={
            "test_broken.py": {
                "counts": {"error": 1},
                "incomplete": True,
                "tests": [{"outcome": "error", "longrepr": "SyntaxError: invalid syntax"}],
            }
        },
    )

    junit = junit_path.read_text(encoding="utf-8")
    assert 'failures="0"' in junit
    assert 'errors="1"' in junit
    assert 'type="collection"' in junit
    assert "SyntaxError: invalid syntax" in junit


@pytest.mark.parametrize(
    ("status", "provider_outcome", "expected_failures", "expected_errors"),
    [
        ("failed", "failed", 1, 1),
        ("crashed", "crashed", 0, 2),
    ],
)
def test_junit_collection_error_is_additive_to_provider_evidence(
    tmp_path: Path,
    status: str,
    provider_outcome: str,
    expected_failures: int,
    expected_errors: int,
) -> None:
    target = "test_backend.py"
    junit_path = tmp_path / "results.xml"
    write_isolated_junit_report(
        junit_path,
        FileRunState(
            units=[target],
            fingerprint="abc123",
            results=[
                FileRunResult(
                    target,
                    status,
                    1 if status == "failed" else -11,
                    0.1,
                    completion_verified=False,
                )
            ],
        ),
        per_unit_details={
            target: {
                "counts": {provider_outcome: 1, "error": 1},
                "incomplete": True,
                "incomplete_files": [target],
                "tests": [
                    {
                        "nodeid": f"{target}::test_provider",
                        "outcome": provider_outcome,
                        "longrepr": "provider diagnostic",
                    },
                    {
                        "nodeid": target,
                        "outcome": "error",
                        "longrepr": "collection diagnostic",
                    },
                ],
            }
        },
    )

    junit = junit_path.read_text(encoding="utf-8")
    assert 'tests="2"' in junit
    assert f'failures="{expected_failures}"' in junit
    assert f'errors="{expected_errors}"' in junit
    assert "provider diagnostic" in junit
    assert "collection diagnostic" in junit


@pytest.mark.parametrize(
    ("status", "completion_verified", "provider_outcome", "expected_failures", "expected_errors"),
    [
        ("failed", False, "failed", 1, 1),
        ("crashed", False, "crashed", 0, 2),
        ("crashed", True, "crashed", 0, 2),
        ("failed", False, "error", 0, 1),
        ("failed", True, "error", 0, 1),
    ],
    ids=[
        "unverified-provider-failure",
        "unverified-provider-crash",
        "verified-provider-crash",
        "harness-only-unverified",
        "harness-only-verified",
    ],
)
def test_junit_generic_harness_evidence_is_additive(
    tmp_path: Path,
    status: str,
    completion_verified: bool,
    provider_outcome: str,
    expected_failures: int,
    expected_errors: int,
) -> None:
    target = "test_backend.py"
    junit_path = tmp_path / "results.xml"
    tests = [
        {
            "nodeid": f"{target}::test_provider",
            "outcome": provider_outcome,
            "longrepr": (
                "provider diagnostic" if provider_outcome != "error" else "late harness diagnostic"
            ),
        }
    ]
    counts = {provider_outcome: 1}
    if provider_outcome != "error":
        counts["error"] = 1
        tests.append(
            {
                "nodeid": target,
                "outcome": "error",
                "longrepr": "late harness diagnostic",
            }
        )
    write_isolated_junit_report(
        junit_path,
        FileRunState(
            units=[target],
            fingerprint="abc123",
            results=[
                FileRunResult(
                    target,
                    status,
                    1 if status == "failed" else -11,
                    0.1,
                    completion_verified=completion_verified,
                )
            ],
        ),
        per_unit_details={
            target: {
                "counts": counts,
                "incomplete": True,
                "harness_error": True,
                "tests": tests,
            }
        },
    )

    root = ET.parse(junit_path).getroot()
    cases = root.findall("testcase")
    assert len(cases) == (1 if provider_outcome == "error" else 2)
    assert root.attrib["tests"] == str(len(cases))
    assert root.attrib["failures"] == str(expected_failures)
    assert root.attrib["errors"] == str(expected_errors)
    provider_diagnostic = (
        "provider diagnostic" if provider_outcome != "error" else "late harness diagnostic"
    )
    if provider_outcome != "error":
        provider_case = next(
            case for case in cases if provider_diagnostic in ET.tostring(case, encoding="unicode")
        )
        harness_cases = [
            case for case in cases if case.find("error[@type='incomplete']") is not None
        ]
        assert len(harness_cases) == 1
        assert "late harness diagnostic" in ET.tostring(harness_cases[0], encoding="unicode")
    else:
        provider_case = cases[0]
        assert provider_diagnostic in ET.tostring(provider_case, encoding="unicode")
        assert cases[0].find("error[@type='incomplete']") is not None


def test_junit_collection_and_harness_are_separate_without_provider(
    tmp_path: Path,
) -> None:
    target = "test_backend.py"
    junit_path = tmp_path / "results.xml"
    write_isolated_junit_report(
        junit_path,
        FileRunState(
            units=[target],
            fingerprint="abc123",
            results=[FileRunResult(target, "failed", 2, 0.1, completion_verified=False)],
        ),
        per_unit_details={
            target: {
                "counts": {"error": 2},
                "incomplete": True,
                "harness_error": True,
                "tests": [
                    {
                        "nodeid": target,
                        "outcome": "error",
                        "evidence_type": "collection",
                        "longrepr": "collection diagnostic",
                    },
                    {
                        "nodeid": target,
                        "outcome": "error",
                        "evidence_type": "harness",
                        "longrepr": "harness diagnostic",
                    },
                ],
            }
        },
    )

    root = ET.parse(junit_path).getroot()
    cases = root.findall("testcase")
    assert len(cases) == 2
    assert root.attrib["tests"] == "2"
    assert root.attrib["failures"] == "0"
    assert root.attrib["errors"] == "2"
    collection_case = next(
        case for case in cases if case.find("error[@type='collection']") is not None
    )
    harness_case = next(
        case for case in cases if case.find("error[@type='incomplete']") is not None
    )
    assert "collection diagnostic" in ET.tostring(collection_case, encoding="unicode")
    assert "harness diagnostic" not in ET.tostring(collection_case, encoding="unicode")
    assert "harness diagnostic" in ET.tostring(harness_case, encoding="unicode")
    assert "collection diagnostic" not in ET.tostring(harness_case, encoding="unicode")


def test_report_record_cache_keeps_provider_collection_and_harness_evidence_typed(
    tmp_path: Path,
) -> None:
    """All independent evidence survives the cache boundary with its origin intact."""
    target = "test_backend.py"
    records: list[dict[str, Any]] = [
        {"$report_type": "SessionStart"},
        {
            "$report_type": "TestReport",
            "nodeid": f"{target}::test_provider",
            "when": "call",
            "outcome": "failed",
            "longrepr": "provider diagnostic",
        },
        {
            "$report_type": "CollectReport",
            "nodeid": target,
            "when": "collect",
            "outcome": "failed",
            "longrepr": "collection diagnostic",
        },
        {
            "$report_type": "HarnessError",
            "nodeid": target,
            "outcome": "error",
            "returncode": 2,
            "completion_verified": False,
            "longrepr": "harness diagnostic",
        },
        {"$report_type": "SessionFinish", "exitstatus": 2},
    ]
    state_file = tmp_path / "state.json"
    _write_unit_report_record_cache(state_file, target, records)

    cached = _load_cached_report_records_by_unit(state_file, [target])[target]
    details = report_records_mod._build_detail_from_report_records(cached)

    assert details is not None
    assert details["incomplete"] is True
    assert details["harness_error"] is True
    assert details["counts"]["failed"] == 1
    assert details["counts"]["error"] == 2
    by_type = {entry.get("evidence_type"): entry for entry in details["tests"]}
    provider = next(entry for entry in details["tests"] if "evidence_type" not in entry)
    assert provider["longrepr"] == "provider diagnostic"
    assert by_type["collection"]["longrepr"] == "collection diagnostic"
    assert by_type["harness"]["longrepr"] == "harness diagnostic"
    assert by_type["harness"]["returncode"] == 2
    assert by_type["harness"]["completion_verified"] is False

    junit_path = tmp_path / "results.xml"
    write_isolated_junit_report(
        junit_path,
        FileRunState(
            units=[target],
            fingerprint="abc123",
            results=[FileRunResult(target, "failed", 2, 0.1, completion_verified=False)],
        ),
        per_unit_details={target: details},
    )
    root = ET.parse(junit_path).getroot()
    cases = root.findall("testcase")
    assert len(cases) == 3
    assert root.attrib["tests"] == "3"
    assert root.attrib["failures"] == "1"
    assert root.attrib["errors"] == "2"
    xml = ET.tostring(root, encoding="unicode")
    assert "provider diagnostic" in xml
    assert "collection diagnostic" in xml
    assert "harness diagnostic" in xml


def test_read_jsonl_results_returns_none_for_missing(tmp_path: Path) -> None:
    """Missing file returns None."""

    result = _read_jsonl_results(tmp_path / "does_not_exist.jsonl")
    assert result is None


def test_read_jsonl_results_skips_truncated_lines(tmp_path: Path) -> None:
    """Truncated/invalid JSON lines are skipped without error."""

    lines = [
        _jsonl_line(nodeid="t::good", outcome="passed"),
        '{"nodeid": "t::truncated", "when": "call", "outcome":',  # truncated
        _jsonl_line(nodeid="t::also_good", outcome="failed", longrepr="fail"),
    ]
    p = tmp_path / "report.jsonl"
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")

    result = _read_jsonl_results(p)
    assert result is not None
    assert result["counts"]["passed"] == 1
    assert result["counts"]["failed"] == 1
    # Truncated line should be silently skipped
    total = sum(result["counts"].values())
    assert total == 2


# ---------------------------------------------------------------------------
# _identify_crash_culprit
# ---------------------------------------------------------------------------


def test_identify_crash_culprit_from_jsonl(tmp_path: Path) -> None:
    """Crash culprit is the test with setup but no teardown."""
    jsonl = tmp_path / "report.jsonl"
    lines = [
        _jsonl_line(nodeid="t.py::test_a", when="setup"),
        _jsonl_line(nodeid="t.py::test_a", when="call"),
        _jsonl_line(nodeid="t.py::test_a", when="teardown"),
        _jsonl_line(nodeid="t.py::test_b", when="setup"),
        # crash — no call or teardown for test_b
    ]
    jsonl.write_text("\n".join(lines) + "\n", encoding="utf-8")
    culprit, completed = _identify_crash_culprit(jsonl)
    assert culprit == "t.py::test_b"
    assert completed == ["t.py::test_a"]


def test_identify_crash_culprit_mid_call(tmp_path: Path) -> None:
    """Crash during call phase — has setup+call but no teardown."""
    jsonl = tmp_path / "report.jsonl"
    lines = [
        _jsonl_line(nodeid="t.py::test_a", when="setup"),
        _jsonl_line(nodeid="t.py::test_a", when="call"),
        _jsonl_line(nodeid="t.py::test_a", when="teardown"),
        _jsonl_line(nodeid="t.py::test_b", when="setup"),
        _jsonl_line(nodeid="t.py::test_b", when="call"),
        # crash during call — no teardown
    ]
    jsonl.write_text("\n".join(lines) + "\n", encoding="utf-8")
    culprit, completed = _identify_crash_culprit(jsonl)
    assert culprit == "t.py::test_b"
    assert completed == ["t.py::test_a"]


def test_identify_crash_culprit_empty_jsonl(tmp_path: Path) -> None:
    """Empty JSONL — no culprit, no completed."""
    jsonl = tmp_path / "report.jsonl"
    jsonl.write_text("", encoding="utf-8")
    culprit, completed = _identify_crash_culprit(jsonl)
    assert culprit is None
    assert completed == []


def test_identify_crash_culprit_all_completed(tmp_path: Path) -> None:
    """All tests completed — no culprit."""
    jsonl = tmp_path / "report.jsonl"
    lines = [
        _jsonl_line(nodeid="t.py::test_a", when="setup"),
        _jsonl_line(nodeid="t.py::test_a", when="call"),
        _jsonl_line(nodeid="t.py::test_a", when="teardown"),
    ]
    jsonl.write_text("\n".join(lines) + "\n", encoding="utf-8")
    culprit, completed = _identify_crash_culprit(jsonl)
    assert culprit is None
    assert completed == ["t.py::test_a"]


def test_identify_crash_culprit_missing_file(tmp_path: Path) -> None:
    """Missing JSONL file — no culprit, no completed."""
    culprit, completed = _identify_crash_culprit(tmp_path / "nope.jsonl")
    assert culprit is None
    assert completed == []


# ---------------------------------------------------------------------------
# Integration tests — fixture dedup, postprocess, write_report_jsonl, etc.
# ---------------------------------------------------------------------------


def test_read_jsonl_results_preserves_fixture_error_identities(tmp_path: Path) -> None:
    """Identical setup errors remain inspectable for every affected testcase."""
    shared_longrepr = "fixture 'db_session' raised RuntimeError: connection failed"
    lines = [
        _jsonl_line(
            nodeid="tests/test_a.py::test_one",
            when="setup",
            outcome="error",
            longrepr=shared_longrepr,
        ),
        _jsonl_line(
            nodeid="tests/test_a.py::test_two",
            when="setup",
            outcome="error",
            longrepr=shared_longrepr,
        ),
        _jsonl_line(
            nodeid="tests/test_a.py::test_three",
            when="setup",
            outcome="error",
            longrepr=shared_longrepr,
        ),
    ]
    p = tmp_path / "report.jsonl"
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")

    result = _read_jsonl_results(p)
    assert result is not None
    assert result["counts"]["error"] == 3
    error_entries = [t for t in result["tests"] if t["outcome"] == "error"]
    assert {entry["nodeid"] for entry in error_entries} == {
        "tests/test_a.py::test_one",
        "tests/test_a.py::test_two",
        "tests/test_a.py::test_three",
    }


def test_identify_crash_culprit_with_completed_and_partial(tmp_path: Path) -> None:
    """Multiple completed tests + one partial = correct culprit + completed list."""
    lines = [
        # test_a: fully completed (setup + call + teardown)
        _jsonl_line(nodeid="t.py::test_a", when="setup"),
        _jsonl_line(nodeid="t.py::test_a", when="call"),
        _jsonl_line(nodeid="t.py::test_a", when="teardown"),
        # test_b: fully completed
        _jsonl_line(nodeid="t.py::test_b", when="setup"),
        _jsonl_line(nodeid="t.py::test_b", when="call"),
        _jsonl_line(nodeid="t.py::test_b", when="teardown"),
        # test_c: fully completed
        _jsonl_line(nodeid="t.py::test_c", when="setup"),
        _jsonl_line(nodeid="t.py::test_c", when="call"),
        _jsonl_line(nodeid="t.py::test_c", when="teardown"),
        # test_d: setup + call but no teardown (crash during teardown)
        _jsonl_line(nodeid="t.py::test_d", when="setup"),
        _jsonl_line(nodeid="t.py::test_d", when="call"),
        # test_e: only setup (never reached call)
        _jsonl_line(nodeid="t.py::test_e", when="setup"),
    ]
    jsonl = tmp_path / "report.jsonl"
    jsonl.write_text("\n".join(lines) + "\n", encoding="utf-8")

    culprit, completed = _identify_crash_culprit(jsonl)
    assert culprit == "t.py::test_d"
    assert sorted(completed) == ["t.py::test_a", "t.py::test_b", "t.py::test_c"]


def test_postprocess_jsonl_to_unified_groups_by_file(tmp_path: Path) -> None:
    """JSONL from --isolation none is grouped by file into unified format."""
    lines = [
        # a.py::test_1 — passed
        _jsonl_line(nodeid="a.py::test_1", when="setup"),
        _jsonl_line(nodeid="a.py::test_1", when="call", outcome="passed"),
        _jsonl_line(nodeid="a.py::test_1", when="teardown"),
        # a.py::test_2 — xfailed
        _jsonl_line(nodeid="a.py::test_2", when="setup"),
        _jsonl_line(
            nodeid="a.py::test_2",
            when="call",
            outcome="skipped",
            wasxfail="known issue",
            longrepr="known issue",
        ),
        _jsonl_line(nodeid="a.py::test_2", when="teardown"),
        # b.py::test_3 — failed
        _jsonl_line(nodeid="b.py::test_3", when="setup"),
        _jsonl_line(
            nodeid="b.py::test_3",
            when="call",
            outcome="failed",
            longrepr="AssertionError: expected 1 got 2",
        ),
        _jsonl_line(nodeid="b.py::test_3", when="teardown"),
    ]
    jsonl = tmp_path / "input.jsonl"
    jsonl.write_text("\n".join(lines) + "\n", encoding="utf-8")
    output = tmp_path / "results.json"

    postprocess_jsonl_to_unified(jsonl, output)

    report = json.loads(output.read_text(encoding="utf-8"))
    assert report["tool"] == "pkcs11-check"
    assert report["kind"] == "test-run"
    assert len(report["units"]) == 2

    units_by_target = {u["target"]: u for u in report["units"]}
    assert "a.py" in units_by_target
    assert "b.py" in units_by_target

    # a.py: 1 passed + 1 xfailed
    a_counts = units_by_target["a.py"]["counts"]
    assert a_counts["passed"] == 1
    assert a_counts["xfailed"] == 1

    # b.py: 1 failed
    b_counts = units_by_target["b.py"]["counts"]
    assert b_counts["failed"] == 1

    # xfailed test should have wasxfail field
    a_tests = units_by_target["a.py"].get("tests", [])
    xfailed_entries = [t for t in a_tests if t.get("outcome") == "xfailed"]
    assert len(xfailed_entries) == 1
    assert "wasxfail" in xfailed_entries[0]


def test_read_jsonl_results_strict_xfail_stays_failed(tmp_path: Path) -> None:
    """Strict xfail: outcome=failed + wasxfail -> still failed (not xpassed)."""
    lines = [
        _jsonl_line(
            nodeid="t.py::test_strict",
            when="call",
            outcome="failed",
            wasxfail="strict: should not pass yet",
            longrepr="strict xfail unexpectedly passed",
        ),
    ]
    p = tmp_path / "report.jsonl"
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")

    result = _read_jsonl_results(p)
    assert result is not None
    assert result["counts"]["failed"] == 1
    assert result["counts"].get("xpassed", 0) == 0

    failed_entries = [t for t in result["tests"] if t["outcome"] == "failed"]
    assert len(failed_entries) == 1
    assert failed_entries[0]["nodeid"] == "t.py::test_strict"


def test_write_report_jsonl_streaming_concat(tmp_path: Path) -> None:
    """write_report_jsonl concatenates multiple JSONL files atomically."""
    src_a = tmp_path / "a.jsonl"
    src_b = tmp_path / "b.jsonl"
    src_c = tmp_path / "c.jsonl"
    src_a.write_text('{"line": "a1"}\n{"line": "a2"}\n', encoding="utf-8")
    src_b.write_text('{"line": "b1"}\n', encoding="utf-8")
    src_c.write_text('{"line": "c1"}\n{"line": "c2"}\n{"line": "c3"}\n', encoding="utf-8")

    output = tmp_path / "out" / "combined.jsonl"
    write_report_jsonl([src_a, src_b, src_c], output)

    assert output.exists()
    lines = output.read_text(encoding="utf-8").strip().split("\n")
    assert len(lines) == 6
    # Verify order: a lines, then b, then c
    assert json.loads(lines[0])["line"] == "a1"
    assert json.loads(lines[1])["line"] == "a2"
    assert json.loads(lines[2])["line"] == "b1"
    assert json.loads(lines[3])["line"] == "c1"
    assert json.loads(lines[4])["line"] == "c2"
    assert json.loads(lines[5])["line"] == "c3"

    # Source files should be deleted
    assert not src_a.exists()
    assert not src_b.exists()
    assert not src_c.exists()


def test_collection_args_strips_report_log(tmp_path: Path) -> None:
    """_collection_args strips --report-log and --report-log=path from args."""
    args = [
        "--p11-module",
        "/usr/lib/softhsm2.so",
        "--report-log=/tmp/bar.jsonl",
        "-v",
        "--tb=short",
        "--p11-pin",
        "1234",
    ]
    result = _collection_args(args)

    # --report-log=path (equals form) stripped
    assert "--report-log=/tmp/bar.jsonl" not in result

    # -v and --tb=short also stripped by _collection_args
    assert "-v" not in result
    assert "--tb=short" not in result

    # Real args are preserved
    assert "--p11-module" in result
    assert "/usr/lib/softhsm2.so" in result
    assert "--p11-pin" in result
    assert "1234" in result

    # Always ends with --collect-only -q (single -q lists node-ids on pytest 8 and 9)
    assert result[-2:] == ["--collect-only", "-q"]


# --- 0.3.8 Task 2 slice 1: tokenizing collection scrub ---


def test_collection_args_drops_bare_report_log_value() -> None:
    """Bare `--report-log <file>` must not leak its value as a target."""
    result = _collection_args(["--report-log", "x.log"])
    assert "--report-log" not in result
    assert "x.log" not in result


@pytest.mark.parametrize(
    "spelling",
    [
        ["--verbose"],
        ["-vv"],
        ["-vvv"],
        ["--quiet"],
        ["-qv"],
        ["--verbosity", "2"],
        ["--verbosity=2"],
    ],
)
def test_collection_args_drops_verbosity_spellings(spelling: list[str]) -> None:
    """Every verbosity spelling leaves zero residue (Task-0 list)."""
    result = _collection_args(spelling)
    for token in spelling:
        assert token not in result


def test_collection_args_drops_bundled_xvs() -> None:
    """A bundled `-xvs` is neutralized whole (contains -v and -s)."""
    assert "-xvs" not in _collection_args(["-xvs"])


@pytest.mark.parametrize(
    "spelling",
    [["--junitxml=x.xml"], ["--junitxml", "x.xml"]],
)
def test_collection_args_drops_junitxml_forms(spelling: list[str]) -> None:
    """The unhyphenated junit alias is scrubbed like the dashed one."""
    result = _collection_args(spelling)
    for token in spelling:
        assert token not in result


@pytest.mark.parametrize(
    "spelling",
    [["--tb", "short"], ["--tb=short"], ["--junit-xml", "x"], ["--junit-xml=x"]],
)
def test_collection_args_keeps_scrubbed_spellings_scrubbed(
    spelling: list[str],
) -> None:
    """Controls: already-scrubbed spellings stay scrubbed."""
    result = _collection_args(spelling)
    for token in spelling:
        assert token not in result


@pytest.mark.parametrize(
    "spelling",
    [["-s"], ["--capture=no"], ["--capture", "no"], ["--capture=tee-sys"]],
)
def test_collection_args_drops_capture_forms(spelling: list[str]) -> None:
    """Capture spellings never reach the collection child."""
    result = _collection_args(spelling)
    for token in spelling:
        assert token not in result


def test_collection_args_skips_known_option_values_verbatim() -> None:
    """Control: option-looking values of known options are preserved."""
    args = [
        "--p11-pin",
        "-1234",
        "-k",
        "-expr",
        "-m",
        "mark",
        "--p11-wrap-key-label",
        "-L",
        "--p11-external-provision-cmd",
        "-C",
        "--p11-module",
        "-m.so",
    ]
    result = _collection_args(args)
    for token in args:
        assert token in result


def test_collection_args_drops_interfering_o_keys_keeps_others() -> None:
    """`-o addopts/verbosity_test_cases` pairs die; other keys pass."""
    result = _collection_args(["-o", "addopts=-v", "-o", "verbosity_test_cases=5"])
    assert "addopts=-v" not in result
    assert "verbosity_test_cases=5" not in result
    # Only our own two -o insertions remain.
    assert result.count("-o") == 2
    kept = _collection_args(["-o", "console_output_style=classic"])
    assert kept[:2] == ["-o", "console_output_style=classic"]


def test_collection_args_orders_verbosity_reset_overrides_quiet() -> None:
    """Spanning order: caller args, reset, overrides, final -q."""
    result = _collection_args(["-k", "expr"])
    assert result == [
        "-k",
        "expr",
        "--verbosity=0",
        "-o",
        "verbosity_test_cases=-1",
        "-o",
        "addopts=",
        "--collect-only",
        "-q",
    ]


def test_collection_neutralized_spellings_yield_exact_ids(
    tmp_path: Path,
    isolated_collection_args: list[str],
) -> None:
    """Neutralized `-xvs` / `--verbosity=2` still collect exact IDs."""
    target = tmp_path / "test_demo.py"
    target.write_text("def test_case():\n    assert True\n", encoding="utf-8")
    # Cross-drive rule (tier-2 R8: P): absolute repair spelling there.
    head = target.name if Path.cwd().drive.lower() == target.drive.lower() else target.as_posix()
    expected = [f"{head}::test_case"]
    assert collect_pytest_nodeids([str(target)], [*isolated_collection_args, "-xvs"]) == expected
    assert (
        collect_pytest_nodeids([str(target)], [*isolated_collection_args, "--verbosity=2"])
        == expected
    )


@pytest.mark.parametrize(
    "spelling",
    [["--capture", "no"], ["--capture=no"], ["--capture=tee-sys"]],
)
def test_collection_capture_forms_yield_exact_ids(tmp_path: Path, spelling: list[str]) -> None:
    """Capture spellings never admit phantom IDs (noisy import)."""
    pkg = tmp_path / "noisepkg"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "test_noise.py").write_text(
        'print("diagnostic::message")\ndef test_n():\n    assert True\n',
        encoding="utf-8",
    )
    (tmp_path / "test_demo.py").write_text("def test_case():\n    assert True\n", encoding="utf-8")
    import os

    cwd = os.getcwd()
    os.chdir(tmp_path)
    try:
        assert collect_pytest_nodeids(["noisepkg/test_noise.py"], spelling) == [
            "noisepkg/test_noise.py::test_n"
        ]
    finally:
        os.chdir(cwd)


def test_collection_noisy_bundled_spelling_yields_exact_ids(
    tmp_path: Path,
) -> None:
    """Bundled `-xvs` with a noisy import still collects exact IDs."""
    pkg = tmp_path / "noisepkg"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "test_noise.py").write_text(
        'print("diagnostic::message")\ndef test_n():\n    assert True\n',
        encoding="utf-8",
    )
    import os

    cwd = os.getcwd()
    os.chdir(tmp_path)
    try:
        assert collect_pytest_nodeids(["noisepkg/test_noise.py"], ["-xvs"]) == [
            "noisepkg/test_noise.py::test_n"
        ]
    finally:
        os.chdir(cwd)


def test_collection_junitxml_spelling_leaves_no_output_file(
    tmp_path: Path,
) -> None:
    """A `--junitxml=` bypass must not write stray files."""
    target = tmp_path / "test_demo.py"
    target.write_text("def test_case():\n    assert True\n", encoding="utf-8")
    out = tmp_path / "stray.xml"
    collect_pytest_nodeids([str(target)], [f"--junitxml={out}"])
    assert not out.exists()
    assert list(tmp_path.glob("*.xml")) == []


def test_collection_o_verbosity_spellings_neutralized(
    tmp_path: Path,
    isolated_collection_args: list[str],
) -> None:
    """CLI `-o verbosity_test_cases=` cannot override the renderer."""
    target = tmp_path / "test_demo.py"
    target.write_text("def test_case():\n    assert True\n", encoding="utf-8")
    # Cross-drive rule (tier-2 R8: P): absolute repair spelling there.
    head = target.name if Path.cwd().drive.lower() == target.drive.lower() else target.as_posix()
    assert collect_pytest_nodeids(
        [str(target)], [*isolated_collection_args, "-o", "verbosity_test_cases=5"]
    ) == [f"{head}::test_case"]


def test_collection_config_verbosity_spellings_neutralized(
    tmp_path: Path,
) -> None:
    """Config-file `verbosity_test_cases` cannot override the renderer."""
    target = tmp_path / "test_demo.py"
    target.write_text("def test_case():\n    assert True\n", encoding="utf-8")
    (tmp_path / "pytest.ini").write_text("[pytest]\nverbosity_test_cases = 5\n", encoding="utf-8")
    import os

    cwd = os.getcwd()
    os.chdir(tmp_path)
    try:
        assert collect_pytest_nodeids([str(target)], []) == [f"{target.name}::test_case"]
    finally:
        os.chdir(cwd)


def test_collect_pytest_nodeids_rejects_option_looking_target_as_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Live: `-s` with no such file fails as a PATH, not a flag.

    If `-s` were parsed as the pytest flag, collection would succeed
    over the cwd; as a literal path it is file-not-found (rc 4).
    """
    (tmp_path / "test_demo.py").write_text("def test_case():\n    assert True\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    with pytest.raises(ValueError, match="(?s)exit code 4.*-s"):
        collect_pytest_nodeids(["-s"], [], env=_fresh_env())


def test_collect_pytest_nodeids_collects_dash_named_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Live: a directory literally named `-s` collects (literal transport).

    No `-`-leading probe can be a FILE (collectible names start with
    `test_`), so a dash-named dir is the positive smuggling control:
    parsed as a flag it would collect the cwd instead.
    """
    dash = tmp_path / "-s"
    dash.mkdir()
    _write_demo_test(dash / "test_demo.py")
    monkeypatch.chdir(tmp_path)
    got = collect_pytest_nodeids(["-s"], [], env=_fresh_env())
    assert got == ["-s/test_demo.py::test_case"]


def test_collect_pytest_nodeids_helper_input_carries_raw_targets(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Helper input carries targets raw; literal spelling applies in-helper."""
    import json
    import subprocess

    seen: list[list[str]] = []

    def fake_run(cmd: list[str], **kwargs: object) -> SimpleNamespace:
        payload = json.loads(Path(cmd[cmd.index("--input") + 1]).read_text(encoding="utf-8"))
        seen.append(list(payload["targets"]))
        output = Path(cmd[cmd.index("--output") + 1])
        output.write_text(
            json.dumps(
                {
                    "items": [],
                    "collection_skips": [],
                    "completion": {
                        "completed": True,
                        "count": 0,
                        "exit_code": 5,
                        "raw": 0,
                        "pre": 0,
                        "final": 0,
                        "deselected": 0,
                        "collect_failed": False,
                    },
                }
            ),
            encoding="utf-8",
        )
        return SimpleNamespace(returncode=5, stdout="", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)  # type: ignore[arg-type]
    assert collect_pytest_nodeids(["-s", "@evil.txt", "a.py::t"], []) == []
    assert seen == [["-s", "@evil.txt", "a.py::t"]]


def test_run_isolated_unit_transports_unit_literally(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The isolated child command carries the unit as a literal path."""
    seen_cmds: list[list[str]] = []

    def fake_run(
        cmd: list[str],
        *,
        env: dict[str, str] | None = None,
        timeout: int = 0,
    ) -> tuple[int, str, str]:
        del env, timeout
        seen_cmds.append(list(cmd))
        return (0, "", "")

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)
    state_file = tmp_path / "state.json"
    run_isolated_pytest_units(
        ["@evil"],
        ["--p11-module", "/tmp/module.so"],
        timeout=12,
        state_file=state_file,
        policy_file=None,
        report_config=IsolatedReportConfig(
            "json",
            tmp_path / "results.json",
            jsonl_path=tmp_path / "report.jsonl",
        ),
        resume=False,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="file",
    )
    assert seen_cmds
    assert seen_cmds[0][3] == "./@evil"


_BUILDER_DEFAULTS: dict[str, object] = {
    "module": Path("/tmp/test.so"),
    "interface": "auto",
    "timeout": 180,
    "category": None,
    "match": None,
    "marker": None,
    "include_pin_arg": False,
    "pin": None,
    "so_pin": None,
    "slot": 0,
    "destructive": False,
    "ckr_strict": False,
    "rv_trace": False,
    "rv_trace_compact": None,
    "output": "rich",
    "output_file": None,
    "include_machine_report_args": False,
    "verbose": False,
    "key_inject": "off",
    "wrap_key_source": "bootstrap",
    "wrap_key_label": None,
    "wrap_key_handle": None,
    "wrap_mech": None,
    "wrap_rsa_bits": 2048,
    "wrap_oaep_hash": "auto",
    "allow_external_provision": False,
    "external_provision_cmd": None,
    "vendor_mechanism": None,
}


@pytest.mark.parametrize(
    ("kwarg", "value", "attached"),
    [
        ("module", Path("-m.so"), "--p11-module=-m.so"),
        ("pin", "-1234", "--p11-pin=-1234"),
        ("wrap_key_label", "-L", "--p11-wrap-key-label=-L"),
        (
            "external_provision_cmd",
            "-C provision",
            "--p11-external-provision-cmd=-C provision",
        ),
    ],
)
def test_build_pytest_args_attaches_option_looking_values(
    kwarg: str, value: object, attached: str
) -> None:
    """Option-looking values ride attached (`--opt=value`), never separate."""
    from pkcs11_check.cli.test_cmd import _build_pytest_args

    kwargs = dict(_BUILDER_DEFAULTS)
    kwargs[kwarg] = value
    if kwarg == "pin":
        kwargs["include_pin_arg"] = True
    if kwarg == "external_provision_cmd":
        kwargs["allow_external_provision"] = True
    args = _build_pytest_args(**kwargs)  # type: ignore[arg-type]
    assert attached in args
    assert value not in args


def test_prefixed_module_filename_parses_through_real_pytest(
    tmp_path: Path,
) -> None:
    """Built args with a `-`-prefixed module collect through real pytest."""
    import subprocess
    import sys

    from pkcs11_check.cli.test_cmd import _build_pytest_args

    target = tmp_path / "test_demo.py"
    target.write_text("def test_case():\n    assert True\n", encoding="utf-8")
    kwargs = dict(_BUILDER_DEFAULTS)
    kwargs["module"] = Path("-m.so")
    args = _build_pytest_args(**kwargs)  # type: ignore[arg-type]
    completed = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            str(target),
            "-p",
            "pkcs11-check",
            *args,
            "--collect-only",
            "-o",
            "addopts=",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        cwd=tmp_path,
    )
    assert completed.returncode == 0, completed.stderr
    assert f"{target.name}::test_case" in completed.stdout


def test_builder_emissions_are_all_classified() -> None:
    """Meta-test: every built long option is scrub-classified.

    Builds twice: defaults (always-on options) plus enable-all
    (optional emissions like pin/wrap/provision/vendor/junit would
    otherwise escape the guard entirely — tier-1 N2).
    """
    from pkcs11_check.cli.test_cmd import _build_pytest_args
    from pkcs11_check.core._unit_discovery import (
        _COLLECTION_DROP_FLAGS,
        _COLLECTION_DROP_VALUE_OPTIONS,
        _COLLECTION_KEEP_VALUE_OPTIONS,
    )
    from tests.test_list_tests_cmd import _args as _list_args

    known_flags = {
        "--p11-destructive",
        "--p11-rv-trace",
        "--ckr-strict",
        "--p11-allow-external-provision",
    }
    enabled = dict(_BUILDER_DEFAULTS)
    enabled.update(
        {
            "category": "c",
            "match": "m",
            "marker": "x",
            "include_pin_arg": True,
            "pin": "1",
            "so_pin": "2",
            "destructive": True,
            "ckr_strict": True,
            "rv_trace": True,
            "rv_trace_compact": 3,
            "output": "junit",
            "output_file": "o.xml",
            "include_machine_report_args": True,
            "verbose": True,
            "key_inject": "on",
            "wrap_key_source": "existing",
            "wrap_key_label": "L",
            "wrap_key_handle": 7,
            "wrap_mech": "AES",
            "wrap_rsa_bits": 4096,
            "wrap_oaep_hash": "SHA256",
            "allow_external_provision": True,
            "external_provision_cmd": "C",
            "vendor_mechanism": "V",
        }
    )
    emitted: set[str] = set()
    for built in (
        _build_pytest_args(**_BUILDER_DEFAULTS),  # type: ignore[arg-type]
        _build_pytest_args(**enabled),  # type: ignore[arg-type]
        _list_args(match="-m", marker="-x", category="-c"),
    ):
        emitted.update(token.split("=", 1)[0] for token in built if token.startswith("--"))
    unclassified = emitted - (
        _COLLECTION_DROP_FLAGS
        | _COLLECTION_DROP_VALUE_OPTIONS
        | _COLLECTION_KEEP_VALUE_OPTIONS
        | known_flags
    )
    assert not unclassified, unclassified


def test_unit_timeout_seconds_with_num_tests() -> None:
    from pkcs11_check.core.file_runner import _unit_timeout_seconds

    # Per-test granularity ignores num_tests
    assert _unit_timeout_seconds(120, "test", num_tests=100) == 180

    # Per-file count-aware budgets never shrink the existing fallback.
    assert _unit_timeout_seconds(120, "file", num_tests=100) == 3600  # fallback wins
    assert _unit_timeout_seconds(120, "file", num_tests=10) == 3600  # fallback wins
    assert _unit_timeout_seconds(120, "file", num_tests=1000) == 5060  # 1000*5+60
    assert _unit_timeout_seconds(120, "file", num_tests=30000) == 14400  # cap

    # Per-file without num_tests uses legacy formula
    assert _unit_timeout_seconds(120, "file") == 3600  # 120*30
    assert _unit_timeout_seconds(120, "file", num_tests=0) == 3600  # same as no num_tests

    # The 4h cap applies to the final budget, including the fallback half (F16).
    assert _unit_timeout_seconds(600, "file") == 14400  # was 600*30 = 18000
    assert _unit_timeout_seconds(600, "file", num_tests=10) == 14400


def test_file_unit_timeout_uses_collected_item_count(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    target = tmp_path / "test_many.py"
    target.write_text("def test_case():\n    assert True\n", encoding="utf-8")
    seen_timeouts: list[int] = []

    def fake_run(
        cmd: list[str], *, env: dict[str, str] | None = None, timeout: int = 0
    ) -> tuple[int, str, str]:
        del cmd, env
        seen_timeouts.append(timeout)
        return 0, "", ""

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)
    items = [
        CollectedPytestItem(
            nodeid=f"{target}::test_case_{index}",
            file_path=str(target),
            markers=[],
        )
        for index in range(1000)
    ]

    run_isolated_pytest_units(
        [str(target)],
        [],
        timeout=120,
        state_file=tmp_path / "state.json",
        policy_file=None,
        report_config=None,
        resume=False,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="mixed",
        collected_items=items,
    )

    assert seen_timeouts == [5060]


# ---------------------------------------------------------------------------
# Progressive timeout retry tests
# ---------------------------------------------------------------------------


def test_progressive_timeout_retry_succeeds(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """When a file times out, progressive retry deselects completed + culprit
    and retries.  If the retry succeeds the file is NOT escalated."""
    units = ["test_a.py"]
    pytest_args = ["--p11-module", "/tmp/module.so"]
    state_file = tmp_path / "state.json"
    confirmation_target = f"{Path('test_a.py').resolve()}::test_slow"
    calls: list[tuple[str, list[str]]] = []
    seen_envs: list[dict[str, str]] = []
    call_count = 0

    def fake_run(
        cmd: list[str],
        *,
        env: dict[str, str] | None = None,
        timeout: int = 0,
    ) -> tuple[int, str, str]:
        nonlocal call_count
        call_count += 1
        target = cmd[3]
        calls.append((target, list(cmd)))
        report_log_path: Path | None = None
        for i, arg in enumerate(cmd):
            if arg == "--report-log" and i + 1 < len(cmd):
                report_log_path = Path(cmd[i + 1])
                break

        if target == "test_a.py":
            assert env is not None
            seen_envs.append(env)
        # First call: file run that times out with partial JSONL
        if target == "test_a.py" and (env is None or "PKCS11_CHECK_DESELECT_FILE" not in env):
            assert report_log_path is not None
            report_log_path.write_text(
                "\n".join(
                    [
                        # test_done1 completed
                        _jsonl_line(
                            nodeid="test_a.py::test_done1",
                            when="setup",
                            outcome="passed",
                        ),
                        _jsonl_line(
                            nodeid="test_a.py::test_done1",
                            when="call",
                            outcome="passed",
                        ),
                        _jsonl_line(
                            nodeid="test_a.py::test_done1",
                            when="teardown",
                            outcome="passed",
                        ),
                        # test_done2 completed
                        _jsonl_line(
                            nodeid="test_a.py::test_done2",
                            when="setup",
                            outcome="passed",
                        ),
                        _jsonl_line(
                            nodeid="test_a.py::test_done2",
                            when="call",
                            outcome="passed",
                        ),
                        _jsonl_line(
                            nodeid="test_a.py::test_done2",
                            when="teardown",
                            outcome="passed",
                        ),
                        # test_slow started but did not finish (culprit)
                        _jsonl_line(
                            nodeid="test_a.py::test_slow",
                            when="setup",
                            outcome="passed",
                        ),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            raise subprocess.TimeoutExpired(cmd, timeout=12)

        # Second call: culprit confirmation (test_slow alone) - passes
        if target == confirmation_target:
            return (0, "", "")

        # Third call: retry file with deselect - succeeds
        if target == "test_a.py" and env is not None and "PKCS11_CHECK_DESELECT_FILE" in env:
            assert report_log_path is not None
            report_log_path.write_text(
                "\n".join(
                    [
                        _jsonl_line(
                            nodeid="test_a.py::test_remaining",
                            when="call",
                            outcome="passed",
                        ),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            return (0, "", "")

        raise AssertionError(f"unexpected subprocess invocation: {cmd!r} env={env!r}")

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)
    monkeypatch.setattr(file_runner_mod, "_unit_plugin_addopts", lambda _path: "-p pkcs11-check")

    exit_code = run_isolated_pytest_units(
        units,
        pytest_args,
        timeout=12,
        state_file=state_file,
        policy_file=None,
        report_config=None,
        resume=False,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="mixed",
    )

    saved = load_run_state(state_file)
    assert saved is not None
    # File was NOT escalated - progressive retry handled it
    assert call_count == 3
    assert calls[0][0] == "test_a.py"
    assert calls[1][0] == confirmation_target
    assert calls[2][0] == "test_a.py"
    # No per-test units should appear in the state (no escalation)
    assert all("::" not in u for u in saved.units)
    # The result should reflect successful retry, not escalation
    statuses = [r.status for r in saved.results]
    assert "escalated" not in statuses
    assert exit_code == 1
    assert saved.results[0].status == "timeout"
    assert saved.results[0].returncode == file_runner_mod._TIMEOUT_RETURN_CODE
    assert len(seen_envs) == 2
    for env in seen_envs:
        assert env["PKCS11_CHECK_UNIT_CHILD"] == "1"
        assert env["PYTEST_DISABLE_PLUGIN_AUTOLOAD"] == "1"
        assert "-p pkcs11-check" in env["PYTEST_ADDOPTS"]


def test_progressive_timeout_retry_exhausted_escalates_remaining(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """When progressive timeout retries are exhausted, fall back to escalation
    but only for tests NOT already completed."""
    module = tmp_path / "module.so"
    module.write_text("", encoding="utf-8")
    target = tmp_path / "test_demo.py"
    target.write_text("def test_case():\n    assert True\n", encoding="utf-8")
    units = [str(target)]
    pytest_args = ["--p11-module", str(module)]
    state_file = tmp_path / "state.json"
    report_path = tmp_path / "results.json"
    calls: list[tuple[str, list[str]]] = []
    timeout_count = 0

    def fake_run(
        cmd: list[str],
        *,
        env: dict[str, str] | None = None,
        timeout: int = 0,
    ) -> tuple[int, str, str]:
        nonlocal timeout_count
        t = cmd[3]
        calls.append((t, list(cmd)))
        report_log_path: Path | None = None
        for i, arg in enumerate(cmd):
            if arg == "--report-log" and i + 1 < len(cmd):
                report_log_path = Path(cmd[i + 1])
                break

        # File-level calls always timeout, with one completed + one culprit each time
        if t == str(target) and "::" not in t:
            timeout_count += 1
            assert report_log_path is not None
            # Each iteration: test_doneN completed, test_slowN is culprit
            report_log_path.write_text(
                "\n".join(
                    [
                        _jsonl_line(
                            nodeid=f"{target}::test_done{timeout_count}",
                            when="setup",
                            outcome="passed",
                        ),
                        _jsonl_line(
                            nodeid=f"{target}::test_done{timeout_count}",
                            when="call",
                            outcome="passed",
                        ),
                        _jsonl_line(
                            nodeid=f"{target}::test_done{timeout_count}",
                            when="teardown",
                            outcome="passed",
                        ),
                        *(
                            [
                                _jsonl_line(
                                    nodeid=f"{target}::test_failed4",
                                    when="setup",
                                    outcome="passed",
                                ),
                                _jsonl_line(
                                    nodeid=f"{target}::test_failed4",
                                    when="call",
                                    outcome="failed",
                                    longrepr="final-attempt failure",
                                ),
                                _jsonl_line(
                                    nodeid=f"{target}::test_failed4",
                                    when="teardown",
                                    outcome="passed",
                                ),
                                _jsonl_line(
                                    nodeid=f"{target}::test_xfailed4",
                                    when="setup",
                                    outcome="passed",
                                ),
                                _jsonl_line(
                                    nodeid=f"{target}::test_xfailed4",
                                    when="call",
                                    outcome="skipped",
                                    wasxfail="expected provider deviation",
                                ),
                                _jsonl_line(
                                    nodeid=f"{target}::test_xfailed4",
                                    when="teardown",
                                    outcome="passed",
                                ),
                            ]
                            if timeout_count == 4
                            else []
                        ),
                        _jsonl_line(
                            nodeid=f"{target}::test_slow{timeout_count}",
                            when="setup",
                            outcome="passed",
                        ),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            raise subprocess.TimeoutExpired(cmd, timeout=12)

        # Culprit confirmations pass
        if "::" in t and "test_slow" in t:
            assert report_log_path is not None
            report_log_path.write_text(
                "\n".join(_session_bookends([_jsonl_line(nodeid=t, when="call", outcome="passed")]))
                + "\n",
                encoding="utf-8",
            )
            return (0, "", "")

        # Escalated per-test units pass
        _write_session_report(cmd, finish=0)
        return (0, "", "")

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)

    def _fake_discover(targets, default_root, *, granularity, pytest_args, env=None):
        return (
            [  # type: ignore[arg-type]
                f"{target}::test_done1",
                f"{target}::test_done2",
                f"{target}::test_done3",
                f"{target}::test_done4",
                f"{target}::test_failed4",
                f"{target}::test_xfailed4",
                f"{target}::test_slow1",
                f"{target}::test_slow2",
                f"{target}::test_slow3",
                f"{target}::test_slow4",
                f"{target}::test_remaining",
            ]
            if granularity == "test"
            else list(targets)
        )

    monkeypatch.setattr(file_runner_mod, "discover_pytest_units", _fake_discover)
    monkeypatch.setattr(unit_discovery_mod, "discover_pytest_units", _fake_discover)
    monkeypatch.setattr(escalation_mod, "discover_pytest_units", _fake_discover)
    monkeypatch.setattr(
        escalation_mod,
        "collect_pytest_item_metadata",
        lambda *_args, **_kwargs: [
            CollectedPytestItem(nodeid, str(target), [])
            for nodeid in _fake_discover(
                [str(target)],
                target.parent,
                granularity="test",
                pytest_args=pytest_args,
            )
        ],
    )

    exit_code = run_isolated_pytest_units(
        units,
        pytest_args,
        timeout=12,
        state_file=state_file,
        policy_file=None,
        report_config=IsolatedReportConfig("json", report_path),
        resume=False,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="mixed",
    )

    saved = load_run_state(state_file)
    assert saved is not None
    assert exit_code == 1
    # File should be escalated
    file_results = [r for r in saved.results if r.target == str(target)]
    assert any(r.status == "escalated" for r in file_results)
    # Escalated units should NOT include completed tests (test_done1..4)
    # or confirmed culprits (test_slow1..4)
    escalated_targets = [u for u in saved.units if "::" in u]
    completed_and_culprits = {
        f"{target}::test_done1",
        f"{target}::test_done2",
        f"{target}::test_done3",
        f"{target}::test_done4",
        f"{target}::test_failed4",
        f"{target}::test_xfailed4",
        f"{target}::test_slow1",
        f"{target}::test_slow2",
        f"{target}::test_slow3",
        f"{target}::test_slow4",
    }
    for nodeid in escalated_targets:
        assert nodeid not in completed_and_culprits, (
            f"Escalated unit {nodeid} should have been excluded"
        )
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert any(
        test["nodeid"] == f"{target}::test_slow4"
        for unit in report["units"]
        for test in unit.get("tests", [])
    )
    final_attempt_findings = {
        test["nodeid"]: test["outcome"]
        for unit in report["units"]
        for test in unit.get("tests", [])
        if test["nodeid"] in {f"{target}::test_failed4", f"{target}::test_xfailed4"}
    }
    assert final_attempt_findings == {
        f"{target}::test_failed4": "failed",
        f"{target}::test_xfailed4": "xfailed",
    }
    # The file itself is no further test that reached the limit: each hanging one is named.
    outcomes = [
        (test["nodeid"].rpartition("::")[2], test["outcome"])
        for unit in report["units"]
        for test in unit.get("tests", [])
        if test["outcome"] == "timeout"
    ]
    assert sorted(outcomes) == [(f"test_slow{number}", "timeout") for number in range(1, 5)]
    assert report["summary"]["timeout"] == 4
    assert report["summary"]["total"] == 11


def test_timeout_does_not_promote_to_policy(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Timeouts should NOT promote the file in the isolation policy.
    Only crashes should trigger policy promotion."""
    units = ["test_a.py"]
    pytest_args = ["--p11-module", "/tmp/module.so"]
    state_file = tmp_path / "state.json"
    policy_file = tmp_path / "policy.json"

    def fake_run(
        cmd: list[str],
        *,
        env: dict[str, str] | None = None,
        timeout: int = 0,
    ) -> tuple[int, str, str]:
        del env, timeout
        report_log_path: Path | None = None
        for i, arg in enumerate(cmd):
            if arg == "--report-log" and i + 1 < len(cmd):
                report_log_path = Path(cmd[i + 1])
                break
        if report_log_path is not None:
            report_log_path.write_text("", encoding="utf-8")
        raise subprocess.TimeoutExpired(cmd, timeout=12)

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)

    exit_code = run_isolated_pytest_units(
        units,
        pytest_args,
        timeout=12,
        state_file=state_file,
        policy_file=policy_file,
        report_config=None,
        resume=False,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="file",
    )

    assert exit_code == 1
    # Policy file should either not exist or have no promoted files.
    # _promote_crashing_unit normalises the key to an absolute path, so
    # check that NO policy has any promoted files at all.
    policies = load_isolation_policy(policy_file)
    for _fp, policy in policies.items():
        assert len(policy.promoted_files) == 0, (
            f"Timeout should not promote anything to policy, "
            f"but found promoted_files={policy.promoted_files}"
        )


def test_file_skip_for_missing_mechanism(tmp_path: Path) -> None:
    """File with REQUIRED_MECHANISMS absent from manifest gets file-skipped."""
    from pkcs11_check.core.test_selection import extract_required_mechanisms

    test_file = tmp_path / "test_example.py"
    test_file.write_text(
        'import pytest\nREQUIRED_MECHANISMS = ["AES_CCM"]\ndef test_dummy(): pass\n',
        encoding="utf-8",
    )
    manifest = tmp_path / "manifest.json"
    manifest.write_text(
        json.dumps(
            {
                "status": "ok",
                "module_path": "/lib/mod.so",
                "requested_interface": "PKCS11",
                "interface_version": "2.40",
                "slot_index": 0,
                "slot_count": 1,
                "mechanisms": ["CKM_AES_CBC", "CKM_AES_ECB"],
            }
        ),
        encoding="utf-8",
    )

    mechs = _load_available_mechanisms(["--p11-manifest", str(manifest)])
    required = extract_required_mechanisms(str(test_file))
    assert required is not None
    assert required == ["AES_CCM"]
    assert mechs is not None
    missing = [m for m in required if m not in mechs]
    assert missing == ["AES_CCM"]


def test_file_skip_counts_collected_tests_as_skipped(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    test_file = tmp_path / "test_example.py"
    test_file.write_text(
        'REQUIRED_MECHANISMS = ["AES_CCM"]\ndef test_a(): pass\ndef test_b(): pass\n',
        encoding="utf-8",
    )
    report_path = tmp_path / "results.json"
    report_jsonl_path = tmp_path / "report.jsonl"

    monkeypatch.setattr(file_runner_mod, "_load_available_mechanisms", lambda _args: {"AES_CBC"})

    def _fake_collect(
        targets, pytest_args, *, env=None, worker_effective=False, require_parseable=False
    ):
        return [
            f"{test_file}::test_a",
            f"{test_file}::test_b",
        ]

    monkeypatch.setattr(file_runner_mod, "collect_pytest_nodeids", _fake_collect)
    monkeypatch.setattr(unit_details_mod, "collect_pytest_nodeids", _fake_collect)
    monkeypatch.setattr(unit_discovery_mod, "collect_pytest_nodeids", _fake_collect)

    def _unexpected_run(*_args: Any, **_kwargs: Any) -> tuple[int, str, str]:
        pytest.fail("file-skipped unit must not invoke pytest")

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", _unexpected_run)

    exit_code = run_isolated_pytest_units(
        [str(test_file)],
        ["--p11-manifest", str(tmp_path / "manifest.json")],
        timeout=12,
        state_file=tmp_path / "state.json",
        policy_file=None,
        report_config=IsolatedReportConfig("json", report_path, jsonl_path=report_jsonl_path),
        resume=False,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="file",
    )

    assert exit_code == 0
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["summary"]["skipped"] == 2
    assert report["summary"]["total"] == 2
    unit = report["units"][0]
    assert unit["file_skip"] is True
    assert unit["counts"]["skipped"] == 2
    assert unit["skip_reasons"] == {"AES_CCM not supported by module": 2}
    quality = json.loads((tmp_path / "quality.json").read_text(encoding="utf-8"))
    assert quality["file_skipped_units"] == [
        {"target": str(test_file), "reason": "AES_CCM not supported by module"}
    ]
    report_records = [
        json.loads(line) for line in report_jsonl_path.read_text(encoding="utf-8").splitlines()
    ]
    assert report_records == [
        {
            "$report_type": "IsolatedUnitReport",
            "target": str(test_file),
            "attempt": 0,
            "reason": "AES_CCM not supported by module",
            "skipped": 2,
        },
        _expected_parent_provenance(),
    ]
    observability = quality["classification_observability"]
    assert observability["status"] == "complete"
    assert observability["expected_sources"] == 1
    assert observability["readable_sources"] == 1
    assert observability["missing_sources"] == 0


def test_file_skip_refusal_is_counted_harness_error(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """A typed collection refusal during static skip is a LOUD harness error.

    Zero invented skips, one counted error, failing status, nonzero
    exit, and an unprovable marker carrying the evidence (not a skip).
    """
    from pkcs11_check.core.nodeids import AmbiguousCollectionError

    test_file = tmp_path / "test_example.py"
    test_file.write_text(
        'REQUIRED_MECHANISMS = ["AES_CCM"]\ndef test_a(): pass\n',
        encoding="utf-8",
    )
    report_path = tmp_path / "results.json"
    report_jsonl_path = tmp_path / "report.jsonl"

    monkeypatch.setattr(file_runner_mod, "_load_available_mechanisms", lambda _args: [])

    def _refusing_collect(
        targets, pytest_args, *, env=None, worker_effective=False, require_parseable=False
    ):
        raise AmbiguousCollectionError(
            "collection count unprovable for targets=['x']: raw=1 pre=1 final=0"
        )

    monkeypatch.setattr(file_runner_mod, "collect_pytest_nodeids", _refusing_collect)
    monkeypatch.setattr(unit_details_mod, "collect_pytest_nodeids", _refusing_collect)
    monkeypatch.setattr(unit_discovery_mod, "collect_pytest_nodeids", _refusing_collect)

    def _unexpected_run(*_args: Any, **_kwargs: Any) -> tuple[int, str, str]:
        pytest.fail("refused unit must not invoke pytest")

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", _unexpected_run)

    exit_code = run_isolated_pytest_units(
        [str(test_file)],
        ["--p11-manifest", str(tmp_path / "manifest.json")],
        timeout=12,
        state_file=tmp_path / "state.json",
        policy_file=None,
        report_config=IsolatedReportConfig("json", report_path, jsonl_path=report_jsonl_path),
        resume=False,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="file",
    )

    assert exit_code == 1
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["summary"]["error"] == 1
    assert report["summary"]["skipped"] == 0
    (unit,) = report["units"]
    assert unit["status"] == "failed"
    assert unit["counts"]["error"] == 1
    assert unit["counts"]["skipped"] == 0
    assert unit["file_skip"] is True
    assert unit["incomplete"] is True
    assert unit["harness_error"] is True
    assert "skip_reasons" not in unit
    (row,) = unit["tests"]
    assert row["outcome"] == "error"
    assert row["evidence_type"] == "harness"
    assert "AES_CCM not supported by module" in row["longrepr"]
    quality = json.loads((tmp_path / "quality.json").read_text(encoding="utf-8"))
    assert quality["file_skipped_units"] == []
    report_records = [
        json.loads(line) for line in report_jsonl_path.read_text(encoding="utf-8").splitlines()
    ]
    marker = report_records[0]
    assert marker["$report_type"] == "IsolatedUnitReport"
    assert marker["target"] == str(test_file)
    assert marker["skipped"] == 0
    assert marker["reason"].startswith("unprovable-AES_CCM not supported by module")


def test_file_skip_collection_failure_is_counted_harness_error(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """A plain collection failure takes the same unknown-count disposition."""
    test_file = tmp_path / "test_example.py"
    test_file.write_text(
        'REQUIRED_MECHANISMS = ["AES_CCM"]\ndef test_a(): pass\n',
        encoding="utf-8",
    )
    report_path = tmp_path / "results.json"

    monkeypatch.setattr(file_runner_mod, "_load_available_mechanisms", lambda _args: [])

    def _failing_collect(
        targets, pytest_args, *, env=None, worker_effective=False, require_parseable=False
    ):
        raise ValueError("pytest collection failed with exit code 4.")

    monkeypatch.setattr(file_runner_mod, "collect_pytest_nodeids", _failing_collect)
    monkeypatch.setattr(unit_details_mod, "collect_pytest_nodeids", _failing_collect)
    monkeypatch.setattr(unit_discovery_mod, "collect_pytest_nodeids", _failing_collect)

    exit_code = run_isolated_pytest_units(
        [str(test_file)],
        ["--p11-manifest", str(tmp_path / "manifest.json")],
        timeout=12,
        state_file=tmp_path / "state.json",
        policy_file=None,
        report_config=IsolatedReportConfig("json", report_path),
        resume=False,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="file",
    )

    assert exit_code == 1
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["summary"]["error"] == 1
    assert report["summary"]["skipped"] == 0
    (unit,) = report["units"]
    assert unit["status"] == "failed"
    assert unit["harness_error"] is True


def test_file_skip_proved_zero_skips_nothing_loudly(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Proved-zero static skip: exit 0, zero skips, (reason, 0) marker."""
    test_file = tmp_path / "test_example.py"
    test_file.write_text('REQUIRED_MECHANISMS = ["AES_CCM"]\n', encoding="utf-8")
    report_path = tmp_path / "results.json"
    report_jsonl_path = tmp_path / "report.jsonl"

    monkeypatch.setattr(file_runner_mod, "_load_available_mechanisms", lambda _args: [])

    def _empty_collect(
        targets, pytest_args, *, env=None, worker_effective=False, require_parseable=False
    ):
        return []

    monkeypatch.setattr(file_runner_mod, "collect_pytest_nodeids", _empty_collect)
    monkeypatch.setattr(unit_details_mod, "collect_pytest_nodeids", _empty_collect)
    monkeypatch.setattr(unit_discovery_mod, "collect_pytest_nodeids", _empty_collect)

    def _unexpected_run(*_args: Any, **_kwargs: Any) -> tuple[int, str, str]:
        pytest.fail("skipped unit must not invoke pytest")

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", _unexpected_run)

    exit_code = run_isolated_pytest_units(
        [str(test_file)],
        ["--p11-manifest", str(tmp_path / "manifest.json")],
        timeout=12,
        state_file=tmp_path / "state.json",
        policy_file=None,
        report_config=IsolatedReportConfig("json", report_path, jsonl_path=report_jsonl_path),
        resume=False,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="file",
    )

    assert exit_code == 0
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["summary"]["skipped"] == 0
    assert report["summary"]["error"] == 0
    (unit,) = report["units"]
    assert unit["status"] == "passed"
    # All-zero counts are dropped by writer convention; the zero-count
    # reason entry stays, proving the zero (not an absent unit).
    assert "counts" not in unit
    assert unit["skip_reasons"] == {"AES_CCM not supported by module": 0}
    assert unit["file_skip"] is True
    assert "incomplete" not in unit
    quality = json.loads((tmp_path / "quality.json").read_text(encoding="utf-8"))
    assert quality["file_skipped_units"] == [
        {"target": str(test_file), "reason": "AES_CCM not supported by module"}
    ]
    report_records = [
        json.loads(line) for line in report_jsonl_path.read_text(encoding="utf-8").splitlines()
    ]
    assert report_records[0]["skipped"] == 0
    assert report_records[0]["reason"] == "AES_CCM not supported by module"


def test_mechanism_coverage_buckets_required_mechanisms_for_unit_outcomes(
    tmp_path: Path,
) -> None:
    skipped_file = tmp_path / "test_skip.py"
    skipped_file.write_text(
        'REQUIRED_MECHANISMS = ["AES_CCM"]\ndef test_x(): pass\n', encoding="utf-8"
    )
    crashed_file = tmp_path / "test_crash.py"
    crashed_file.write_text(
        'REQUIRED_MECHANISMS = ["HKDF_DERIVE"]\ndef test_x(): pass\n', encoding="utf-8"
    )
    timeout_file = tmp_path / "test_timeout.py"
    timeout_file.write_text(
        'REQUIRED_MECHANISMS = ["CKM_ML_DSA"]\ndef test_x(): pass\n', encoding="utf-8"
    )
    coverage = {
        "mechanism_coverage": {
            "available_names": ["CKM_AES_CCM", "CKM_HKDF_DERIVE", "CKM_ML_DSA"],
            "invoked_names": [],
            "not_invoked_names": ["CKM_AES_CCM", "CKM_HKDF_DERIVE", "CKM_ML_DSA"],
            "skipped_by_capability_names": [],
            "crashed_names": [],
            "timeout_names": [],
        }
    }
    state = FileRunState(
        units=[str(skipped_file), str(crashed_file), str(timeout_file)],
        fingerprint="fp",
        results=[
            FileRunResult(str(skipped_file), "passed", 0, 0.0),
            FileRunResult(str(crashed_file), "crashed", -11, 1.0),
            FileRunResult(str(timeout_file), "timeout", file_runner_mod._TIMEOUT_RETURN_CODE, 1.0),
        ],
    )

    augmented = file_runner_mod._augment_mechanism_coverage_from_unit_outcomes(
        coverage,
        state,
        per_unit_details={str(skipped_file): {"file_skip": True}},
    )

    mechanism_coverage = augmented["mechanism_coverage"]
    assert mechanism_coverage["skipped_by_capability_names"] == ["CKM_AES_CCM"]
    assert mechanism_coverage["crashed_names"] == ["CKM_HKDF_DERIVE"]
    assert mechanism_coverage["timeout_names"] == ["CKM_ML_DSA"]


def test_nodeid_unit_with_missing_required_mechanism_is_skipped_before_pytest(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    test_file = tmp_path / "test_example.py"
    test_file.write_text(
        'REQUIRED_MECHANISMS = ["HKDF_DERIVE"]\ndef test_a(): pass\n', encoding="utf-8"
    )
    nodeid = f"{test_file}::test_a"
    report_path = tmp_path / "results.json"

    monkeypatch.setattr(file_runner_mod, "_load_available_mechanisms", lambda _args: {"AES_CBC"})

    def _fake_collect(
        targets, pytest_args, *, env=None, worker_effective=False, require_parseable=False
    ):
        return [nodeid]

    monkeypatch.setattr(file_runner_mod, "collect_pytest_nodeids", _fake_collect)
    monkeypatch.setattr(unit_details_mod, "collect_pytest_nodeids", _fake_collect)
    monkeypatch.setattr(unit_discovery_mod, "collect_pytest_nodeids", _fake_collect)

    def _unexpected_run(*_args: Any, **_kwargs: Any) -> tuple[int, str, str]:
        pytest.fail("missing REQUIRED_MECHANISMS nodeid unit must not invoke pytest")

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", _unexpected_run)

    exit_code = run_isolated_pytest_units(
        [nodeid],
        ["--p11-manifest", str(tmp_path / "manifest.json")],
        timeout=12,
        state_file=tmp_path / "state.json",
        policy_file=None,
        report_config=IsolatedReportConfig("json", report_path),
        resume=False,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="mixed",
    )

    assert exit_code == 0
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["summary"]["skipped"] == 1
    assert report["summary"]["total"] == 1
    unit = report["units"][0]
    assert unit["target"] == str(test_file)
    assert unit["file_skip"] is True
    assert unit["counts"]["skipped"] == 1
    assert unit["skip_reasons"] == {"HKDF_DERIVE not supported by module": 1}


def test_file_skip_for_any_missing_required_mechanism_counts_collected_tests(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    test_file = tmp_path / "test_example.py"
    test_file.write_text(
        'REQUIRED_MECHANISMS = ["ML_DSA", "ML_DSA_KEY_PAIR_GEN"]\n'
        "def test_a(): pass\n"
        "def test_b(): pass\n",
        encoding="utf-8",
    )
    report_path = tmp_path / "results.json"
    calls: list[list[str]] = []

    def fake_run(
        cmd: list[str],
        *,
        env: dict[str, str] | None = None,
        timeout: int = 0,
    ) -> tuple[int, str, str]:
        del env, timeout
        calls.append(cmd)
        return (0, "", "")

    monkeypatch.setattr(file_runner_mod, "_load_available_mechanisms", lambda _args: {"ML_DSA"})
    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)

    def _fake_collect(
        targets, pytest_args, *, env=None, worker_effective=False, require_parseable=False
    ):
        return [
            f"{test_file}::test_a",
            f"{test_file}::test_b",
        ]

    monkeypatch.setattr(file_runner_mod, "collect_pytest_nodeids", _fake_collect)
    monkeypatch.setattr(unit_details_mod, "collect_pytest_nodeids", _fake_collect)
    monkeypatch.setattr(unit_discovery_mod, "collect_pytest_nodeids", _fake_collect)

    exit_code = run_isolated_pytest_units(
        [str(test_file)],
        ["--p11-module", "/tmp/module.so", "--p11-manifest", str(tmp_path / "manifest.json")],
        timeout=12,
        state_file=tmp_path / "state.json",
        policy_file=None,
        report_config=IsolatedReportConfig("json", report_path),
        resume=False,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="file",
    )

    assert exit_code == 0
    assert calls == []
    report = json.loads(report_path.read_text(encoding="utf-8"))
    unit = report["units"][0]
    assert unit["file_skip"] is True
    assert unit["counts"]["skipped"] == 2
    assert unit["skip_reasons"] == {"ML_DSA_KEY_PAIR_GEN not supported by module": 2}


def test_file_skip_counts_survive_report_jsonl_merge(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    skipped_file = tmp_path / "test_skipped.py"
    skipped_file.write_text(
        'REQUIRED_MECHANISMS = ["EDDSA"]\ndef test_a(): pass\ndef test_b(): pass\n',
        encoding="utf-8",
    )
    passed_file = tmp_path / "test_passed.py"
    passed_file.write_text("def test_ok(): pass\n", encoding="utf-8")
    report_path = tmp_path / "results.json"
    report_jsonl_path = tmp_path / "report.jsonl"

    monkeypatch.setattr(file_runner_mod, "_load_available_mechanisms", lambda _args: {"AES_CBC"})

    def _fake_collect(
        targets, pytest_args, *, env=None, worker_effective=False, require_parseable=False
    ):
        return [
            f"{skipped_file}::test_a",
            f"{skipped_file}::test_b",
        ]

    monkeypatch.setattr(file_runner_mod, "collect_pytest_nodeids", _fake_collect)
    monkeypatch.setattr(unit_details_mod, "collect_pytest_nodeids", _fake_collect)
    monkeypatch.setattr(unit_discovery_mod, "collect_pytest_nodeids", _fake_collect)

    def fake_run(
        cmd: list[str],
        *,
        env: dict[str, str] | None = None,
        timeout: int = 0,
    ) -> tuple[int, str, str]:
        del env, timeout
        assert str(passed_file) in cmd
        report_log_idx = cmd.index("--report-log")
        unit_jsonl_path = Path(cmd[report_log_idx + 1])
        unit_jsonl_path.write_text(
            "\n".join(
                _session_bookends([_jsonl_line(nodeid=f"{passed_file}::test_ok", outcome="passed")])
            )
            + "\n",
            encoding="utf-8",
        )
        return (0, "", "")

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)

    exit_code = run_isolated_pytest_units(
        [str(skipped_file), str(passed_file)],
        ["--p11-module", "/tmp/module.so"],
        timeout=12,
        state_file=tmp_path / "state.json",
        policy_file=None,
        report_config=IsolatedReportConfig("json", report_path, jsonl_path=report_jsonl_path),
        resume=False,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="file",
    )

    assert exit_code == 0
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["summary"]["passed"] == 1
    assert report["summary"]["skipped"] == 2
    assert report["summary"]["total"] == 3
    units = {unit["target"]: unit for unit in report["units"]}
    skipped_unit = units[str(skipped_file)]
    assert skipped_unit["file_skip"] is True
    assert skipped_unit["counts"]["skipped"] == 2
    assert skipped_unit["skip_reasons"] == {"EDDSA not supported by module": 2}
    assert units[str(passed_file)]["counts"]["passed"] == 1


def test_file_not_skipped_when_mechanism_present(tmp_path: Path) -> None:
    """File with REQUIRED_MECHANISMS present in manifest is NOT skipped."""
    from pkcs11_check.core.test_selection import extract_required_mechanisms

    test_file = tmp_path / "test_example.py"
    test_file.write_text('REQUIRED_MECHANISMS = ["AES_CBC"]\n', encoding="utf-8")
    manifest = tmp_path / "manifest.json"
    manifest.write_text(
        json.dumps(
            {
                "status": "ok",
                "module_path": "/lib/mod.so",
                "requested_interface": "PKCS11",
                "interface_version": "2.40",
                "slot_index": 0,
                "slot_count": 1,
                "mechanisms": ["CKM_AES_CBC", "CKM_AES_ECB"],
            }
        ),
        encoding="utf-8",
    )
    mechs = _load_available_mechanisms(["--p11-manifest", str(manifest)])
    required = extract_required_mechanisms(str(test_file))
    assert required is not None
    assert required == ["AES_CBC"]
    assert mechs is not None
    missing = [m for m in required if m not in mechs]
    assert missing == []


def test_load_available_mechanisms_from_manifest(tmp_path: Path) -> None:
    manifest = tmp_path / "manifest.json"
    manifest.write_text(
        json.dumps(
            {
                "status": "ok",
                "module_path": "/lib/mod.so",
                "requested_interface": "PKCS11",
                "interface_version": "2.40",
                "slot_index": 0,
                "slot_count": 1,
                "mechanisms": ["CKM_AES_CBC", "CKM_AES_ECB", "CKM_RSA_PKCS"],
            }
        ),
        encoding="utf-8",
    )
    result = _load_available_mechanisms(["--p11-manifest", str(manifest)])
    assert result is not None
    assert "AES_CBC" in result
    assert "CKM_AES_CBC" in result
    assert "RSA_PKCS" in result


def test_load_available_mechanisms_no_manifest() -> None:
    result = _load_available_mechanisms(["--p11-module", "/lib/mod.so"])
    assert result is None


def test_incomplete_is_true_when_a_unit_times_out() -> None:
    # A timeout abandons the rest of that unit's tests, so coverage is incomplete even with zero
    # crash_limited. The single-run payload must agree with merge.py (crash_limited > 0 OR
    # timeout > 0) so the INCOMPLETE-COVERAGE banner fires for non-pool runs too.
    state = FileRunState(
        units=["t.py"],
        fingerprint="abc",
        results=[
            FileRunResult(target="t.py", status="timeout", returncode=124, duration_s=1.0),
        ],
    )
    s = _build_isolated_json_payload(state)["summary"]
    assert s["timeout"] >= 1
    assert s["crash_limited"] == 0
    assert s["incomplete"] is True  # timeout > 0, even with no crash_limited


def test_status_only_unit_timeout_keeps_partial_counts_without_synthetic_timeout() -> None:
    """A watchdog timeout after partial results keeps status and detail counts separate."""
    state = FileRunState(
        units=["test_wycheproof_ecdsa.py"],
        fingerprint="abc",
        results=[
            FileRunResult(
                target="test_wycheproof_ecdsa.py",
                status="timeout",
                returncode=124,
                duration_s=5400.1,
            ),
        ],
    )
    details = {
        "test_wycheproof_ecdsa.py": {
            "counts": {"passed": 3809},
            "tests": [],
        }
    }

    payload = _build_isolated_json_payload(state, per_unit_details=details)
    summary = payload["summary"]

    assert payload["units"][0]["status"] == "timeout"
    assert summary["passed"] == 3809
    assert summary["timeout"] == 1
    assert summary["incomplete"] is True


def test_child_metrics_and_incomplete_excluded_from_total() -> None:
    # Two test-level results so _group_results_by_file uses the test-level grouping
    # path (has_test_level=True): test_x ran and failed (child-crash marker),
    # test_b was abandoned as crash_limited (triggers incomplete=True).
    state = FileRunState(
        units=["t.py"],
        fingerprint="abc",
        results=[
            FileRunResult(target="t.py::test_x", status="failed", returncode=1, duration_s=0.1),
            FileRunResult(
                target="t.py::test_b", status="crash_limited", returncode=0, duration_s=0.0
            ),
        ],
    )
    # inject a failed test bearing a child-crash marker via per_unit_details;
    # key matches r.target in the per-result detail lookup
    details: dict[str, Any] = {
        "t.py::test_x": {
            "counts": {"failed": 1},
            "tests": [
                {
                    "nodeid": "t.py::test_x",
                    "outcome": "failed",
                    "longrepr": "module crashed with signal 11",
                },
            ],
        }
    }
    payload = _build_isolated_json_payload(state, per_unit_details=details)
    s = payload["summary"]
    assert s["child_crash"] == 1
    assert s["child_timeout"] == 0
    assert s["incomplete"] is True  # crash_limited > 0
    # child_* must NOT inflate total
    assert s["total"] == sum(
        s[k]
        for k in (
            "passed",
            "failed",
            "skipped",
            "xfailed",
            "xpassed",
            "error",
            "crashed",
            "timeout",
            "crash_limited",
        )
    )


# ---------------------------------------------------------------------------
# Exact case batching runner tests
# ---------------------------------------------------------------------------


def test_runner_selected_batch_produces_single_outer_tee_and_overrides_timeout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from io import StringIO

    from rich.console import Console

    from pkcs11_check.core import file_runner as file_runner_mod
    from pkcs11_check.core._run_units import IsolatedReportConfig
    from pkcs11_check.core.collection import CollectedPytestItem
    from pkcs11_check.core.file_runner import run_isolated_pytest_units

    target_file = tmp_path / "test_kat.py"
    target_file.write_text("def test_dummy(): pass\n", encoding="utf-8")
    target_str = str(target_file)

    # 5,000 full items collected during baseline discovery
    collected = [
        CollectedPytestItem(nodeid=f"{target_str}::test_{i}", file_path=target_str, markers=[])
        for i in range(5000)
    ]

    outer_tee_calls: list[dict[str, Any]] = []

    def fake_run_outer_tee(
        cmd: list[str],
        *,
        env: dict[str, str],
        timeout: int,
        state: Any,
        state_file: Path,
        target: str,
        role: str,
        timeout_evidence: object = None,
    ) -> tuple[int, str, str]:
        outer_tee_calls.append(
            {
                "cmd": cmd,
                "timeout": timeout,
                "target": target,
                "role": role,
            }
        )
        return (0, "", "")

    monkeypatch.setattr(file_runner_mod, "_run_outer_tee", fake_run_outer_tee)

    state_file = tmp_path / "state.json"
    results_path = tmp_path / "results.json"
    report_config = IsolatedReportConfig("json", results_path)

    # 1,000 selected cases for this batch
    unit_test_counts = {target_str: 1000}

    pytest_args = ["--timeout", "180", "--p11-module", "/tmp/fake.so"]
    run_isolated_pytest_units(
        units=[target_str],
        pytest_args=pytest_args,
        deselect_by_file={target_str: {f"{target_str}::test_0"}},
        timeout=180,
        state_file=state_file,
        policy_file=None,
        report_config=report_config,
        resume=False,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="file",
        collected_items=collected,
        unit_test_counts=unit_test_counts,
    )

    # Exactly ONE outer tee call with the bare file target
    assert len(outer_tee_calls) == 1
    call = outer_tee_calls[0]
    assert call["target"] == target_str

    # Timeout passed to runner must be based on 1000 items:
    # min(max(1000 * 5 + 60, 300), 14400) = 5060s, max(fallback=5400, 5060) = 5400s
    # If 5000 items had been used, min(5000*5+60, 14400) = 14400s
    expected_timeout = file_runner_mod._unit_timeout_seconds(180, "file", num_tests=1000)
    assert call["timeout"] == expected_timeout
    assert call["timeout"] != file_runner_mod._unit_timeout_seconds(180, "file", num_tests=5000)

    # Pytest --timeout arg is untouched
    assert "--timeout" in call["cmd"]
    idx = call["cmd"].index("--timeout")
    assert call["cmd"][idx + 1] == "180"


def test_runner_resume_rejects_changed_selection_same_count_accepts_unchanged(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from io import StringIO

    from rich.console import Console

    from pkcs11_check.core import file_runner as file_runner_mod
    from pkcs11_check.core._run_state import FileRunState, build_state_fingerprint, save_run_state
    from pkcs11_check.core._run_units import FileRunResult
    from pkcs11_check.core.file_runner import run_isolated_pytest_units

    target = str(tmp_path / "test_kat.py")
    units = [target]
    pytest_args = ["--timeout", "180", "--p11-module", "/tmp/fake.so"]

    state_file = tmp_path / "state.json"

    # Initial state with selection batch A
    batch_id_a = "a" * 64
    digest_a = "1" * 64
    fp_a = build_state_fingerprint(
        units,
        pytest_args,
        selection_batch_id=batch_id_a,
        selection_digest=digest_a,
    )
    save_run_state(state_file, FileRunState(units=units, fingerprint=fp_a, results=[]))

    console = Console(file=StringIO(), force_terminal=False)

    # 1. Resume with selection batch B (same count, different batch/digest) is rejected
    batch_id_b = "b" * 64
    digest_b = "2" * 64
    with pytest.raises(ValueError, match="belongs to a different isolated run"):
        run_isolated_pytest_units(
            units=units,
            pytest_args=pytest_args,
            timeout=180,
            state_file=state_file,
            policy_file=None,
            report_config=None,
            resume=True,
            stop_on_failure=False,
            console=console,
            granularity="file",
            selection_batch_id=batch_id_b,
            selection_digest=digest_b,
        )

    # 2. Resume with unchanged selection batch A succeeds and honors continuation-only behavior
    outer_calls: list[str] = []
    result_completed = FileRunResult(
        target=target,
        status="passed",
        returncode=0,
        duration_s=1.0,
        completion_verified=True,
    )
    save_run_state(
        state_file,
        FileRunState(units=units, fingerprint=fp_a, results=[result_completed]),
    )

    _write_unit_report_record_cache(state_file, target, [_SESSION_ENDED])

    monkeypatch.setattr(
        file_runner_mod,
        "_run_outer_tee",
        lambda *args, **kwargs: outer_calls.append(str(kwargs.get("target", ""))),
    )

    # Resuming with unchanged selection A does not raise and does not re-run completed unit
    rc = run_isolated_pytest_units(
        units=units,
        pytest_args=pytest_args,
        timeout=180,
        state_file=state_file,
        policy_file=None,
        report_config=None,
        resume=True,
        stop_on_failure=False,
        console=console,
        granularity="file",
        selection_batch_id=batch_id_a,
        selection_digest=digest_a,
    )
    assert rc == 0
    assert outer_calls == []  # continuation-only: already completed unit was skipped


def test_isolated_json_report_emits_selection_and_batch_id(tmp_path: Path) -> None:
    from pkcs11_check.core._report_writers import write_isolated_json_report
    from pkcs11_check.core._run_state import FileRunState
    from pkcs11_check.core._run_units import FileRunResult
    from pkcs11_check.core.test_selection import CaseSelection

    selection = CaseSelection(
        schema=1,
        plan_id="0" * 64,
        batch_id="1" * 64,
        source="test_encrypt.py",
        source_collection_count=10,
        source_collection_sha256="2" * 64,
        nodeids=("test_encrypt.py::test_a", "test_encrypt.py::test_b"),
    )

    state = FileRunState(
        units=["test_encrypt.py"],
        fingerprint="fp",
        results=[
            FileRunResult(
                target="test_encrypt.py",
                status="passed",
                returncode=0,
                duration_s=0.5,
                completion_verified=True,
            )
        ],
    )

    out_file = tmp_path / "results.json"
    payload = write_isolated_json_report(out_file, state, selection=selection)

    assert "selection" in payload
    assert payload["selection"] == selection.to_dict()
    assert len(payload["units"]) == 1
    assert payload["units"][0]["target"] == "test_encrypt.py"
    assert payload["units"][0]["selection_batch_id"] == selection.batch_id

    # Verify written JSON file on disk
    loaded = json.loads(out_file.read_text(encoding="utf-8"))
    assert loaded["selection"] == selection.to_dict()
    assert loaded["units"][0]["selection_batch_id"] == selection.batch_id


# --- 0.3.8 Task 1: primary JUnit sanitizer wave (A#1) ---


def _dirty_primary_state() -> FileRunState:
    return FileRunState(
        units=["a.py"],
        fingerprint="dirty",
        results=[
            FileRunResult(
                "a.py",
                "failed",
                1,
                0.5,
                stdout="plain-out",
                stderr="\x1b[31mred\x00",
            )
        ],
    )


def test_junit_primary_dirty_bytes_parse_with_escaped_evidence(
    tmp_path: Path,
) -> None:
    """ESC/NUL in stderr, longrepr, and target render escaped and parse."""
    state = FileRunState(
        units=["a\x1bb.py"],
        fingerprint="dirty",
        results=[
            FileRunResult(
                "a\x1bb.py",
                "failed",
                1,
                0.5,
                stdout="plain-out",
                stderr="\x1b[31mred\x00",
            )
        ],
    )
    details = {
        "a\x1bb.py": {
            "counts": {"failed": 1},
            "tests": [
                {
                    "nodeid": "a\x1bb.py::test_x",
                    "outcome": "failed",
                    "longrepr": "bad\x00news",
                }
            ],
        }
    }
    out = tmp_path / "primary.xml"
    write_isolated_junit_report(out, state, per_unit_details=details)
    root = ET.parse(out).getroot()
    assert int(root.get("tests", "-1")) == 1
    assert int(root.get("failures", "-1")) == 1
    case = root.find("testcase")
    assert case is not None
    assert "\\x1b" in (case.get("classname") or "") + (case.get("name") or "")
    failure = case.find("failure")
    assert failure is not None
    assert "\\x00" in (failure.text or "")
    assert "\x00" not in out.read_text(encoding="utf-8")


def test_junit_primary_system_out_json_round_trip_intact(
    tmp_path: Path,
) -> None:
    """finding: lines stay valid JSON; XML escapes live on direct nodes."""
    state = _dirty_primary_state()
    details = {
        "a.py": {
            "counts": {"failed": 1},
            "tests": [
                {
                    "nodeid": "a.py::test_x",
                    "outcome": "failed",
                    "longrepr": "esc-\x1b-here",
                }
            ],
        }
    }
    out = tmp_path / "primary.xml"
    write_isolated_junit_report(out, state, per_unit_details=details)
    root = ET.parse(out).getroot()
    system_out = root.find("testcase/system-out")
    assert system_out is not None and system_out.text
    findings = [
        json.loads(line.removeprefix("finding: "))
        for line in system_out.text.splitlines()
        if line.startswith("finding: ")
    ]
    assert findings and findings[0]["outcome"] == "failed"
    # No-pre-escape requirement: the decoded finding keeps the REAL ESC —
    # pre-escaping fields before json.dumps would decode differently.
    assert findings[0]["detail"] == "esc-\x1b-here"
    failure = root.find("testcase/failure")
    assert failure is not None
    assert "\\x1b" in (failure.text or "")


def test_junit_primary_vtab_only_stderr_escapes_in_error_node(
    tmp_path: Path,
) -> None:
    """A \\x0b-only stderr (no longrepr) must survive strip-and-select."""
    state = FileRunState(
        units=["a.py"],
        fingerprint="dirty",
        results=[FileRunResult("a.py", "crashed", 11, 0.5, stderr="\x0b")],
    )
    out = tmp_path / "primary.xml"
    write_isolated_junit_report(out, state, per_unit_details={})
    root = ET.parse(out).getroot()
    error = root.find("testcase/error")
    assert error is not None
    assert "\\x0b" in (error.text or "")


def test_junit_primary_legal_longrepr_precedence_over_stderr(
    tmp_path: Path,
) -> None:
    """Control: a legal longrepr still wins over captured stderr."""
    state = FileRunState(
        units=["a.py"],
        fingerprint="clean",
        results=[FileRunResult("a.py", "crashed", 11, 0.5, stderr="cap")],
    )
    details = {
        "a.py": {
            "counts": {"error": 1},
            "tests": [
                {
                    "nodeid": "a.py::test_x",
                    "outcome": "error",
                    "longrepr": "legal-traceback",
                }
            ],
        }
    }
    out = tmp_path / "primary.xml"
    write_isolated_junit_report(out, state, per_unit_details=details)
    root = ET.parse(out).getroot()
    error = root.find("testcase/error")
    assert error is not None
    assert "legal-traceback" in (error.text or "")


def test_junit_primary_dirty_suite_skip_recovery_emit_escaped(
    tmp_path: Path,
) -> None:
    """Dirty suite name + skip reason + recovery fields pin through emit."""
    state = FileRunState(
        units=["s.py"],
        fingerprint="dirty",
        results=[FileRunResult("s.py", "passed", 0, 0.1)],
        recovery_events=[{"event_id": "r\x001", "trigger_unit": "t\x1bx", "label": "lab\x00el"}],
    )
    details = {
        "s.py": {
            "counts": {"skipped": 1},
            "tests": [],
            "skip_reasons": {"no-\x00-cap": 1},
        }
    }
    out = tmp_path / "primary.xml"
    write_isolated_junit_report(out, state, per_unit_details=details, suite_name="suite-\x1b")
    root = ET.parse(out).getroot()
    assert "\\x1b" in (root.get("name") or "")
    skipped = root.find("testcase/skipped")
    assert skipped is not None
    assert "\\x00" in (skipped.text or "")
    recovery = [
        case
        for case in root.findall("testcase")
        if (case.get("classname") or "") == "pkcs11_check.recovery"
    ]
    assert len(recovery) == 1
    assert "\\x00" in (recovery[0].get("name") or "")
    error = recovery[0].find("error")
    assert error is not None
    assert "\\x1b" in (error.get("message") or "")
    assert "\\x00" in (error.text or "")
    cases = root.findall("testcase")
    assert [c.get("name") for c in cases] == ["s.py", recovery[0].get("name")]
    assert int(root.get("tests", "-1")) == 2


def _capture_primary_tree(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    """Capture the primary writer's ElementTree before serialization."""
    from xml.etree.ElementTree import ElementTree

    captured: dict[str, Any] = {}

    def _spy(self: Any, *args: Any, **kwargs: Any) -> None:
        captured["tree"] = self
        return None

    monkeypatch.setattr(ElementTree, "write", _spy)
    return captured


def _projected_primary_identities(tree: Any) -> list[tuple[str, str]]:
    """Escape-only projection of captured (classname, name) attributes."""
    from pkcs11_check.core._report_writers import _junit_sanitize_xml_text

    return [
        (
            _junit_sanitize_xml_text(case.get("classname") or ""),
            _junit_sanitize_xml_text(case.get("name") or ""),
        )
        for case in tree.getroot().findall("testcase")
    ]


def _collision_pair_states(first: str, second: str) -> FileRunState:
    return FileRunState(
        units=[first, second],
        fingerprint="collision",
        results=[
            FileRunResult(first, "failed", 1, 0.1),
            FileRunResult(second, "failed", 1, 0.1),
        ],
    )


# Baseline witness (recorded, not committed as a test): on the pre-fix
# tree the raw pair ("c.py::test<ESC>c" vs the literal-backslash twin)
# projects to two EQUAL identities, proving the oracle collides for the
# right reason. The committed acceptance assertion is pairwise
# DISTINCTNESS (next test).
@pytest.mark.parametrize("dirty_first", [True, False])
def test_junit_primary_sanitizer_collision_disambiguated(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, dirty_first: bool
) -> None:
    """Sanitizer-introduced collisions render distinctly; dirty suffixes."""
    captured = _capture_primary_tree(monkeypatch)
    out = tmp_path / "primary.xml"
    dirty, clean = "c.py::test\x1bc", "c.py::test\\x1bc"
    first, second = (dirty, clean) if dirty_first else (clean, dirty)
    write_isolated_junit_report(out, _collision_pair_states(first, second))
    projected = _projected_primary_identities(captured["tree"])
    assert len(set(projected)) == 2
    raw_names = [case.get("name") for case in captured["tree"].getroot().findall("testcase")]
    clean_name = "test\\x1bc"
    assert clean_name in raw_names
    dirty_rendered = [name for name in raw_names if name != clean_name][0] or ""
    assert dirty_rendered != clean_name and "#" in dirty_rendered
    cases = captured["tree"].getroot().findall("testcase")
    assert [c.get("classname") for c in cases] == ["c", "c"]
    assert all(c.find("failure") is not None for c in cases)


def test_junit_primary_dirty_vs_dirty_escape_collision(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Real-NUL+literal vs literal+real-ESC: first retains, second suffixes."""
    captured = _capture_primary_tree(monkeypatch)
    out = tmp_path / "primary.xml"
    first = "c.py::A\x00B\\x1b"
    second = "c.py::A\\x00B\x1b"
    write_isolated_junit_report(out, _collision_pair_states(first, second))
    projected = _projected_primary_identities(captured["tree"])
    assert len(set(projected)) == 2
    names = [case.get("name") for case in captured["tree"].getroot().findall("testcase")]
    assert names[0] == "A\\x00B\\x1b"
    assert (names[1] or "").startswith("A\\x00B\\x1b#")


def test_junit_primary_same_dirty_identity_outcomes_unsuffixed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Same raw dirty identity twice: same escape, NO suffix, order kept."""
    captured = _capture_primary_tree(monkeypatch)
    out = tmp_path / "primary.xml"
    state = FileRunState(
        units=["c.py::t\x00"],
        fingerprint="repeat",
        results=[
            FileRunResult("c.py::t\x00", "failed", 1, 0.1),
            FileRunResult("c.py::t\x00", "timeout", 124, 0.2),
        ],
    )
    write_isolated_junit_report(out, state)
    names = [case.get("name") for case in captured["tree"].getroot().findall("testcase")]
    assert names == ["t\\x00", "t\\x00"]
    cases = captured["tree"].getroot().findall("testcase")
    assert cases[0].find("failure") is not None
    assert cases[1].find("error") is not None


def test_junit_primary_clean_collision_pinned_as_is(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Pre-existing clean collision (dotted classnames) is NOT suffixed."""
    captured = _capture_primary_tree(monkeypatch)
    out = tmp_path / "primary.xml"
    write_isolated_junit_report(
        out, _collision_pair_states("a/b.py::test_case", "a.b.py::test_case")
    )
    names = [
        (case.get("classname"), case.get("name"))
        for case in captured["tree"].getroot().findall("testcase")
    ]
    assert names == [("a.b", "test_case"), ("a.b", "test_case")]


@pytest.mark.skipif(os.name == "nt", reason="POSIX path/classname semantics")
def test_junit_primary_classname_only_collision_suffixes_dirty(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Escaping-equalized dirty classnames: suffix lands on the dirty name."""
    captured = _capture_primary_tree(monkeypatch)
    out = tmp_path / "primary.xml"
    write_isolated_junit_report(
        out,
        _collision_pair_states("a\x1bb/c.py::test_t", "a\\x1bb/c.py::test_t"),
    )
    projected = _projected_primary_identities(captured["tree"])
    assert len(set(projected)) == 2
    names = [case.get("name") for case in captured["tree"].getroot().findall("testcase")]
    assert "test_t" in names
    suffixed = [name for name in names if name != "test_t"][0] or ""
    assert "#" in suffixed


def test_junit_primary_sibling_collision_keeps_clean_case(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Dirty sibling vs clean testcase: clean keeps identity, dirty moves."""
    captured = _capture_primary_tree(monkeypatch)
    out = tmp_path / "primary.xml"
    dirty_base = "c.py::test\x00c"
    clean_literal = "c.py::test\\x00c::collection-error"
    state = FileRunState(
        units=[dirty_base, clean_literal],
        fingerprint="sibling",
        results=[
            FileRunResult(dirty_base, "failed", 1, 0.1),
            FileRunResult(clean_literal, "failed", 1, 0.1),
        ],
    )
    details = {
        dirty_base: {
            "counts": {"failed": 1},
            "tests": [
                {
                    "nodeid": dirty_base,
                    "outcome": "failed",
                    "longrepr": "boom",
                    "evidence_type": "collection",
                }
            ],
        },
        clean_literal: {
            "counts": {"failed": 1},
            "tests": [
                {
                    "nodeid": clean_literal,
                    "outcome": "failed",
                    "longrepr": "clean-boom",
                }
            ],
        },
    }
    write_isolated_junit_report(out, state, per_unit_details=details)
    cases = captured["tree"].getroot().findall("testcase")
    names = [case.get("name") for case in cases]
    # The clean literal keeps its identity; the dirty UNIT (base + derived
    # sibling) moves — the sibling derives from the FINAL base name.
    assert "test\\x00c::collection-error" in names
    dirty_names = [name for name in names if name != "test\\x00c::collection-error"]
    assert len(dirty_names) == 2
    base = [name for name in dirty_names if not (name or "").endswith("::collection-error")]
    sibling = [name for name in dirty_names if (name or "").endswith("::collection-error")]
    assert len(base) == 1 and len(sibling) == 1
    assert "#" in (base[0] or "")
    assert sibling[0] == f"{base[0]}::collection-error"
    assert len(cases) == 3
    assert names == [base[0], sibling[0], "test\\x00c::collection-error"]
    projected = _projected_primary_identities(captured["tree"])
    assert len(set(projected)) == len(projected)


def test_junit_primary_suffix_acceptance_checks_derived_siblings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A free base candidate with an occupied sibling still advances."""
    from pkcs11_check.core._report_writers import _junit_unique_identity

    captured = _capture_primary_tree(monkeypatch)
    out = tmp_path / "primary.xml"
    dirty = "c.py::test\x1bc"
    clean_base = "c.py::test\\x1bc"
    # First AND second suffix candidates under the shared digest
    # construction with the allocator's contracted disambiguator (the
    # raw target string) — the occupier blocks candidate one.
    _, candidate_one = _junit_unique_identity({("c", "test\\x1bc")}, "c", "test\\x1bc", dirty)
    _, candidate_two = _junit_unique_identity(
        {("c", "test\\x1bc"), ("c", candidate_one)},
        "c",
        "test\\x1bc",
        dirty,
    )
    assert "#" in candidate_one and "#" in candidate_two
    assert candidate_one != candidate_two
    occupier = f"c.py::{candidate_one}::collection-error"
    state = FileRunState(
        units=[dirty, clean_base, occupier],
        fingerprint="acceptance",
        results=[
            FileRunResult(dirty, "failed", 1, 0.1),
            FileRunResult(clean_base, "failed", 1, 0.1),
            FileRunResult(occupier, "failed", 1, 0.1),
        ],
    )
    details = {
        dirty: {
            "counts": {"failed": 1},
            "tests": [
                {
                    "nodeid": dirty,
                    "outcome": "failed",
                    "longrepr": "boom",
                    "evidence_type": "collection",
                }
            ],
        },
    }
    write_isolated_junit_report(out, state, per_unit_details=details)
    names = [case.get("name") for case in captured["tree"].getroot().findall("testcase")]
    # Base `test\x1bc` is taken by the clean case; candidate one's base is
    # free but its derived sibling is occupied by the clean occupier — the
    # dirty base must advance past candidate one.
    assert "test\\x1bc" in names
    assert f"{candidate_one}::collection-error" in names
    dirty_names = [
        name for name in names if name not in ("test\\x1bc", f"{candidate_one}::collection-error")
    ]
    assert len(dirty_names) == 2
    dirty_base = [name for name in dirty_names if not (name or "").endswith("::collection-error")][
        0
    ]
    assert dirty_base == candidate_two
    projected = _projected_primary_identities(captured["tree"])
    assert len(set(projected)) == len(projected)


def test_junit_primary_global_reservation_orders_dirty_groups(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Reservation precedes allocation: later unaffected natural wins."""
    from pkcs11_check.core._report_writers import _junit_unique_identity

    captured = _capture_primary_tree(monkeypatch)
    out = tmp_path / "primary.xml"
    dirty_a = "c.py::test\x1bA"
    clean = "c.py::test\\x1bA"
    _, candidate_one = _junit_unique_identity({("c", "test\\x1bA")}, "c", "test\\x1bA", dirty_a)
    _, candidate_two = _junit_unique_identity(
        {("c", "test\\x1bA"), ("c", candidate_one)},
        "c",
        "test\\x1bA",
        dirty_a,
    )
    # B is dirty (real ESC) with natural escaped form == A's candidate one.
    digest_one = candidate_one.rsplit("#", 1)[1]
    dirty_b = f"c.py::test\x1bA#{digest_one}"
    assert dirty_b != f"c.py::{candidate_one}"
    state = FileRunState(
        units=[dirty_a, clean, dirty_b],
        fingerprint="reservation",
        results=[
            FileRunResult(dirty_a, "failed", 1, 0.1),
            FileRunResult(clean, "failed", 1, 0.1),
            FileRunResult(dirty_b, "failed", 1, 0.1),
        ],
    )
    write_isolated_junit_report(out, state)
    names = [case.get("name") for case in captured["tree"].getroot().findall("testcase")]
    # A (earlier, needs suffix) must NOT claim candidate one: B (later,
    # unaffected) retains it as its natural name; A advances to candidate
    # two. Sequential allocation would invert this. Emission order kept.
    assert names == [candidate_two, "test\\x1bA", candidate_one]


def test_junit_primary_emission_order_results_then_siblings(
    tmp_path: Path,
) -> None:
    """Emission stays in state.results order; siblings follow owning case."""
    state = FileRunState(
        units=["b.py", "a.py"],
        fingerprint="order",
        results=[
            FileRunResult("b.py", "failed", 1, 0.1),
            FileRunResult("a.py", "passed", 0, 0.1),
        ],
    )
    out = tmp_path / "primary.xml"
    write_isolated_junit_report(out, state, per_unit_details={})
    names = [case.get("name") for case in ET.parse(out).getroot().findall("testcase")]
    assert names == ["b.py", "a.py"]


_PRIMARY_CLEAN_CORPUS_GOLDEN = (
    "<?xml version='1.0' encoding='utf-8'?>\n"
    '<testsuite name="pkcs11-check-isolated" tests="3" failures="1" '
    'errors="0" skipped="1" time="1.850000">\n'
    '  <testcase classname="pkcs11-check" name="a.py" time="0.500000" />\n'
    '  <testcase classname="pkcs11-check" name="b.py" time="1.250000">\n'
    '    <failure message="pytest exited with code 1" '
    'type="failure">assert 1 == 2</failure>\n'
    '    <system-out>counts: {"failed": 1}\n'
    'finding: {"detail": "assert 1 == 2", '
    '"nodeid": "b.py::test_x", '
    '"outcome": "failed"}</system-out>\n'
    "  </testcase>\n"
    '  <testcase classname="pkcs11-check" name="c.py" time="0.100000">\n'
    '    <skipped message="tests were skipped" type="skip">'
    "no-capability (1)</skipped>\n"
    "  </testcase>\n"
    "</testsuite>"
)


def test_junit_primary_clean_corpus_byte_identical(tmp_path: Path) -> None:
    """Clean input renders byte-identical before/after the sanitizer wave."""
    state = FileRunState(
        units=["a.py", "b.py", "c.py"],
        fingerprint="golden",
        results=[
            FileRunResult("a.py", "passed", 0, 0.5),
            FileRunResult("b.py", "failed", 1, 1.25, stdout="out", stderr="err"),
            FileRunResult("c.py", "passed", 0, 0.1),
        ],
    )
    details = {
        "a.py": {"counts": {"passed": 2}, "tests": []},
        "b.py": {
            "counts": {"failed": 1},
            "tests": [
                {
                    "nodeid": "b.py::test_x",
                    "outcome": "failed",
                    "longrepr": "assert 1 == 2",
                }
            ],
        },
        "c.py": {
            "counts": {"skipped": 1},
            "tests": [],
            "skip_reasons": {"no-capability": 1},
        },
    }
    out = tmp_path / "primary.xml"
    write_isolated_junit_report(out, state, per_unit_details=details)
    assert out.read_text(encoding="utf-8") == _PRIMARY_CLEAN_CORPUS_GOLDEN


def test_junit_primary_fallback_diagnostic_keeps_raw_target(tmp_path: Path) -> None:
    """Tier-2 #8a: fallback diagnostics render the raw result target.

    With owner aliases resolving absolute->relative, the failure text
    must still name the absolute target (base behavior); the alias is
    for identities, not diagnostics. No longrepr/captured output, so
    the fallback renders.
    """
    from pkcs11_check.core._report_records import _ReportOwnerAliases

    abs_target = "/work/x/tests/test_demo.py"
    rel_alias = "tests/test_demo.py"
    aliases = _ReportOwnerAliases(
        file_identities_by_alias={abs_target: abs_target, rel_alias: abs_target},
        file_identities_by_candidate={},
        candidates_by_alias={},
        candidates_by_canonical_nodeid={},
        file_owners={},
        report_targets={abs_target: rel_alias},
    )
    state = FileRunState(
        units=[abs_target],
        fingerprint="8a",
        results=[
            FileRunResult(abs_target, "failed", 1, 0.5, stdout="", stderr=""),
        ],
    )
    out = tmp_path / "primary.xml"
    write_isolated_junit_report(
        out, state, per_unit_details={abs_target: {"counts": {}}}, owner_aliases=aliases
    )
    failure = ET.parse(out).getroot().find("testcase/failure")
    assert failure is not None
    assert abs_target in (failure.text or "")


def test_junit_primary_identity_parses_before_escaping(tmp_path: Path) -> None:
    """Tier-2 #8b: identities parse the raw target, then escape components.

    Sanitizing first introduces backslashes that Windows path parsing
    treats as separators (`foo.bar.x1b`); parse-first yields
    `foo.bar\\x1b`. Windows semantics via patched os.sep (input has no
    `/`, so posix/Windows Path agree on parent/name).
    """
    from unittest import mock

    raw = "foo\\bar\x1b::test_x"
    state = FileRunState(
        units=[raw],
        fingerprint="8b",
        results=[FileRunResult(raw, "failed", 1, 0.5)],
    )
    out = tmp_path / "primary.xml"
    with mock.patch.object(os, "sep", "\\"):
        write_isolated_junit_report(out, state, per_unit_details={raw: {"counts": {}}})
    case = ET.parse(out).getroot().find("testcase")
    assert case is not None
    assert case.get("classname") == "foo.bar\\x1b"
    assert case.get("name") == "test_x"


def test_collect_pytest_nodeids_refuses_unprovable_count(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Live: a hook clearing the item set refuses with signal evidence."""
    _write_demo_test(tmp_path / "test_demo.py")
    (tmp_path / "conftest.py").write_text(
        "def pytest_collection_modifyitems(items):\n    del items[:]\n",
        encoding="utf-8",
    )
    monkeypatch.chdir(tmp_path)
    with pytest.raises(AmbiguousCollectionError, match="(?s)unprovable.*raw=1"):
        collect_pytest_nodeids(["test_demo.py"], [], env=_fresh_env())


def test_collect_pytest_nodeids_empty_dir_proves_zero(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Live: an empty dir lists [] (proved zero, no refusal)."""
    (tmp_path / "empty").mkdir()
    monkeypatch.chdir(tmp_path)
    assert collect_pytest_nodeids(["empty"], [], env=_fresh_env()) == []


def test_synthetic_file_skip_propagates_typed_refusal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A typed collection refusal propagates (never substituted)."""
    from pkcs11_check.core.nodeids import AmbiguousCollectionError

    def _refusing_collect(
        targets, pytest_args, *, env=None, worker_effective=False, require_parseable=False
    ):
        raise AmbiguousCollectionError("count unprovable for targets=['x.py']")

    monkeypatch.setattr(unit_details_mod, "collect_pytest_nodeids", _refusing_collect)
    with pytest.raises(AmbiguousCollectionError, match="unprovable"):
        unit_details_mod._synthetic_file_skip_detail("x.py", "some reason", [], {})


def test_synthetic_file_skip_propagates_collection_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A plain collection failure propagates too (count equally unknown)."""

    def _failing_collect(
        targets, pytest_args, *, env=None, worker_effective=False, require_parseable=False
    ):
        raise ValueError("pytest collection failed with exit code 4.")

    monkeypatch.setattr(unit_details_mod, "collect_pytest_nodeids", _failing_collect)
    with pytest.raises(ValueError, match="exit code 4"):
        unit_details_mod._synthetic_file_skip_detail("x.py", "some reason", [], {})


def test_synthetic_file_skip_empty_is_proved_zero(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An empty (proved-zero) collection skips 0 -- no invented skip."""

    def _empty_collect(
        targets, pytest_args, *, env=None, worker_effective=False, require_parseable=False
    ):
        return []

    monkeypatch.setattr(unit_details_mod, "collect_pytest_nodeids", _empty_collect)
    detail = unit_details_mod._synthetic_file_skip_detail("x.py", "some reason", [], {})
    assert detail["counts"]["skipped"] == 0
    assert detail["skip_reasons"] == {"some reason": 0}
    assert detail["file_skip"] is True
    assert detail["tests"] == []


def test_synthetic_file_skip_counts_known_ids(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A known collection counts its ids (success control)."""

    def _known_collect(
        targets, pytest_args, *, env=None, worker_effective=False, require_parseable=False
    ):
        return ["x.py::test_a", "x.py::test_b"]

    monkeypatch.setattr(unit_details_mod, "collect_pytest_nodeids", _known_collect)
    detail = unit_details_mod._synthetic_file_skip_detail("x.py", "some reason", [], {})
    assert detail["counts"]["skipped"] == 2
    assert detail["skip_reasons"] == {"some reason": 2}


def _refusal_detail_fresh() -> dict[str, Any]:
    from pkcs11_check.core._report_records import unprovable_count_detail

    return unprovable_count_detail(
        "test_example.py",
        "unprovable-AES_CCM not supported by module: collection count unprovable",
    )


def _refusal_detail_rebuilt() -> dict[str, Any]:
    detail = report_records_mod._build_detail_from_report_records(
        [
            {
                "$report_type": "IsolatedUnitReport",
                "target": "test_example.py",
                "attempt": 0,
                "reason": (
                    "unprovable-AES_CCM not supported by module: collection count unprovable"
                ),
                "skipped": 0,
            }
        ]
    )
    assert detail is not None
    return detail


def _proved_zero_detail_fresh() -> dict[str, Any]:
    return {
        "counts": {
            "passed": 0,
            "failed": 0,
            "skipped": 0,
            "xfailed": 0,
            "xpassed": 0,
            "error": 0,
            "crashed": 0,
            "timeout": 0,
        },
        "tests": [],
        "skip_reasons": {"AES_CCM not supported by module": 0},
        "file_skip": True,
    }


def _proved_zero_detail_rebuilt() -> dict[str, Any]:
    detail = report_records_mod._build_detail_from_report_records(
        [
            {
                "$report_type": "IsolatedUnitReport",
                "target": "test_example.py",
                "attempt": 0,
                "reason": "AES_CCM not supported by module",
                "skipped": 0,
            }
        ]
    )
    assert detail is not None
    return detail


def test_junit_unknown_count_renders_harness_error(tmp_path: Path) -> None:
    """Unknown-count (fresh): <error>, suite errors=1, diagnostic text."""
    target = "test_example.py"
    state = FileRunState(
        units=[target],
        fingerprint="abc123",
        results=[FileRunResult(target, "failed", 1, 0.0, completion_verified=True)],
    )
    junit_path = tmp_path / "results.xml"
    write_isolated_junit_report(
        junit_path, state, per_unit_details={target: _refusal_detail_fresh()}
    )
    root = ET.parse(junit_path).getroot()
    assert root.attrib["errors"] == "1"
    assert root.attrib["failures"] == "0"
    (case,) = list(root.findall("testcase"))
    error = case.find("error")
    assert error is not None
    assert "static-skip count unprovable" in (error.text or "")


def test_junit_unknown_count_rebuilt_matches_fresh(tmp_path: Path) -> None:
    """Unknown-count (rebuilt): identical error rendering to fresh."""
    target = "test_example.py"
    state = FileRunState(
        units=[target],
        fingerprint="abc123",
        results=[FileRunResult(target, "failed", 1, 0.0, completion_verified=True)],
    )
    fresh_path = tmp_path / "fresh.xml"
    write_isolated_junit_report(
        fresh_path, state, per_unit_details={target: _refusal_detail_fresh()}
    )
    rebuilt_path = tmp_path / "rebuilt.xml"
    write_isolated_junit_report(
        rebuilt_path, state, per_unit_details={target: _refusal_detail_rebuilt()}
    )
    fresh_case = ET.parse(fresh_path).getroot().find("testcase")
    rebuilt_case = ET.parse(rebuilt_path).getroot().find("testcase")
    assert fresh_case is not None and rebuilt_case is not None
    assert ET.tostring(fresh_case) == ET.tostring(rebuilt_case)
    assert ET.parse(fresh_path).getroot().attrib["errors"] == "1"
    assert ET.parse(rebuilt_path).getroot().attrib["errors"] == "1"


def test_junit_proved_zero_renders_childless_pass(tmp_path: Path) -> None:
    """Proved-zero (fresh): childless passing testcase, zero totals."""
    target = "test_example.py"
    state = FileRunState(
        units=[target],
        fingerprint="abc123",
        results=[FileRunResult(target, "passed", 0, 0.0, completion_verified=True)],
    )
    junit_path = tmp_path / "results.xml"
    write_isolated_junit_report(
        junit_path, state, per_unit_details={target: _proved_zero_detail_fresh()}
    )
    root = ET.parse(junit_path).getroot()
    assert root.attrib["tests"] == "1"
    assert root.attrib["errors"] == "0"
    assert root.attrib["failures"] == "0"
    assert root.attrib["skipped"] == "0"
    (case,) = list(root.findall("testcase"))
    assert list(case) == []


def test_junit_proved_zero_rebuilt_matches_fresh(tmp_path: Path) -> None:
    """Proved-zero (rebuilt): identical childless rendering to fresh."""
    target = "test_example.py"
    state = FileRunState(
        units=[target],
        fingerprint="abc123",
        results=[FileRunResult(target, "passed", 0, 0.0, completion_verified=True)],
    )
    fresh_path = tmp_path / "fresh.xml"
    write_isolated_junit_report(
        fresh_path, state, per_unit_details={target: _proved_zero_detail_fresh()}
    )
    rebuilt_path = tmp_path / "rebuilt.xml"
    write_isolated_junit_report(
        rebuilt_path, state, per_unit_details={target: _proved_zero_detail_rebuilt()}
    )
    fresh_case = ET.parse(fresh_path).getroot().find("testcase")
    rebuilt_case = ET.parse(rebuilt_path).getroot().find("testcase")
    assert fresh_case is not None and rebuilt_case is not None
    assert ET.tostring(fresh_case) == ET.tostring(rebuilt_case)


def _fresh_refusal_state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Run a fresh refusal (mocked collect) and return its state file."""
    from pkcs11_check.core.nodeids import AmbiguousCollectionError

    test_file = tmp_path / "test_example.py"
    test_file.write_text(
        'REQUIRED_MECHANISMS = ["AES_CCM"]\ndef test_a(): pass\n',
        encoding="utf-8",
    )
    state_file = tmp_path / "state.json"
    monkeypatch.setattr(file_runner_mod, "_load_available_mechanisms", lambda _args: [])

    def _refusing_collect(
        targets, pytest_args, *, env=None, worker_effective=False, require_parseable=False
    ):
        raise AmbiguousCollectionError("collection count unprovable: raw=1 pre=1")

    monkeypatch.setattr(file_runner_mod, "collect_pytest_nodeids", _refusing_collect)
    monkeypatch.setattr(unit_details_mod, "collect_pytest_nodeids", _refusing_collect)
    monkeypatch.setattr(unit_discovery_mod, "collect_pytest_nodeids", _refusing_collect)
    exit_code = run_isolated_pytest_units(
        [str(test_file)],
        ["--p11-manifest", str(tmp_path / "manifest.json")],
        timeout=12,
        state_file=state_file,
        policy_file=None,
        report_config=IsolatedReportConfig("json", tmp_path / "results.json"),
        resume=False,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="file",
    )
    assert exit_code == 1
    return state_file


def test_reconstruction_exit_is_nonzero_for_refusal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Rebuilt-from-cache refusal exits nonzero without re-execution."""
    state_file = _fresh_refusal_state(tmp_path, monkeypatch)
    assert unit_details_mod._resume_exit_code(state_file, 0) == 1


def test_reconstruction_detail_reproduces_refusal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Record sources rebuild the refusal (error, incomplete, harness)."""
    from pkcs11_check.core._report_records import (
        _build_per_unit_details_from_record_sources,
    )
    from pkcs11_check.core._run_state import load_run_state

    state_file = _fresh_refusal_state(tmp_path, monkeypatch)
    state = load_run_state(state_file)
    assert state is not None
    details = _build_per_unit_details_from_record_sources(
        state_file,
        units=list(state.units),
        inline_records_by_unit=dict(state.report_records_by_unit),
    )
    (detail,) = details.values()
    assert detail["counts"]["error"] == 1
    assert detail["counts"]["skipped"] == 0
    assert detail["incomplete"] is True
    assert detail["harness_error"] is True
    assert detail["file_skip"] is True
    (row,) = detail["tests"]
    assert row["outcome"] == "error"
    assert row["evidence_type"] == "harness"


def test_reconstruction_proved_zero_stays_green(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Rebuilt proved-zero exits 0 with the zero-skip detail (control)."""
    from pkcs11_check.core._report_records import (
        _build_per_unit_details_from_record_sources,
    )
    from pkcs11_check.core._run_state import load_run_state

    test_file = tmp_path / "test_example.py"
    test_file.write_text('REQUIRED_MECHANISMS = ["AES_CCM"]\n', encoding="utf-8")
    state_file = tmp_path / "state.json"
    monkeypatch.setattr(file_runner_mod, "_load_available_mechanisms", lambda _args: [])

    def _empty_collect(
        targets, pytest_args, *, env=None, worker_effective=False, require_parseable=False
    ):
        return []

    monkeypatch.setattr(file_runner_mod, "collect_pytest_nodeids", _empty_collect)
    monkeypatch.setattr(unit_details_mod, "collect_pytest_nodeids", _empty_collect)
    monkeypatch.setattr(unit_discovery_mod, "collect_pytest_nodeids", _empty_collect)
    exit_code = run_isolated_pytest_units(
        [str(test_file)],
        ["--p11-manifest", str(tmp_path / "manifest.json")],
        timeout=12,
        state_file=state_file,
        policy_file=None,
        report_config=IsolatedReportConfig("json", tmp_path / "results.json"),
        resume=False,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="file",
    )
    assert exit_code == 0
    assert unit_details_mod._resume_exit_code(state_file, 0) == 0
    state = load_run_state(state_file)
    assert state is not None
    details = _build_per_unit_details_from_record_sources(
        state_file,
        units=list(state.units),
        inline_records_by_unit=dict(state.report_records_by_unit),
    )
    (detail,) = details.values()
    assert detail["counts"]["skipped"] == 0
    assert detail["file_skip"] is True
    assert "incomplete" not in detail


def test_crash_escalation_keeps_disabled_out_under_degraded_spellings(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Full run: escalation re-schedules by identity, disabled never runs.

    The planner saved relative ids; the escalation recollection under a
    degraded root spells them absolutely. The disabled case must stay
    out of the new schedule while the crash culprit and the survivor
    execute.
    """
    target = tmp_path / "test_a.py"
    target.write_text(
        "def test_disabled():\n    assert True\n"
        "def test_crash():\n    assert True\n"
        "def test_survivor():\n    assert True\n",
        encoding="utf-8",
    )
    monkeypatch.chdir(tmp_path)
    culprit = f"{target.resolve()}::test_crash"
    survivor = f"{target.resolve()}::test_survivor"
    report_path = tmp_path / "results.json"
    calls: list[str] = []
    file_runs = 0

    def fake_run(
        cmd: list[str],
        *,
        env: dict[str, str] | None = None,
        timeout: int = 0,
    ) -> tuple[int, str, str]:
        del env, timeout
        nonlocal file_runs
        unit = cmd[3]
        calls.append(unit)
        report_log_path = Path(cmd[cmd.index("--report-log") + 1])
        if unit == str(target):
            file_runs += 1
            if file_runs == 1:
                report_log_path.write_text(
                    "\n".join(
                        [
                            json.dumps({"$report_type": "SessionStart"}),
                            _jsonl_line(nodeid=culprit, when="setup"),
                        ]
                    )
                    + "\n",
                    encoding="utf-8",
                )
            else:
                report_log_path.write_text("", encoding="utf-8")
            return -11, "", "segmentation fault"
        if unit == culprit:
            report_log_path.write_text(
                "\n".join(
                    [
                        json.dumps({"$report_type": "SessionStart"}),
                        _jsonl_line(nodeid=culprit, when="setup"),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            return -11, "", "segmentation fault"
        report_log_path.write_text(
            "\n".join(
                [
                    json.dumps({"$report_type": "SessionStart"}),
                    _jsonl_line(nodeid=survivor, when="setup", outcome="passed"),
                    _jsonl_line(nodeid=survivor, when="call", outcome="passed"),
                    _jsonl_line(nodeid=survivor, when="teardown", outcome="passed"),
                    json.dumps({"$report_type": "SessionFinish", "exitstatus": 0}),
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        return 0, "", ""

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)
    monkeypatch.setattr(
        escalation_mod,
        "collect_pytest_item_metadata",
        lambda *_args, **_kwargs: [
            CollectedPytestItem(f"{target.resolve()}::test_disabled", str(target), []),
            CollectedPytestItem(culprit, str(target), []),
            CollectedPytestItem(survivor, str(target), []),
        ],
    )

    exit_code = run_isolated_pytest_units(
        [str(target)],
        ["--p11-module", "/tmp/module.so"],
        timeout=12,
        state_file=tmp_path / "state.json",
        policy_file=None,
        report_config=IsolatedReportConfig("json", report_path),
        resume=False,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="mixed",
        deselect_by_file={str(target): {"test_a.py::test_disabled"}},
    )

    assert exit_code == 1
    # File crashes, culprit isolated, file retried once, survivor runs;
    # the disabled case is scheduled nowhere and never executes.
    assert calls == [str(target), culprit, str(target), survivor]
    report = json.loads(report_path.read_text(encoding="utf-8"))
    (parent,) = report["units"]
    # The survivor executed and passed (passes count, rows carry failures);
    # the disabled case appears nowhere.
    assert parent["counts"]["passed"] == 1
    rows = {test["nodeid"] for test in parent.get("tests", [])}
    assert not any("test_disabled" in nodeid for nodeid in rows)
    assert any("test_crash" in nodeid for nodeid in rows)


def test_collect_healthy_corpus_matches_pytest_spelling(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Healthy layouts keep byte-identical nodeids (compat contract).

    The switched listing must spell every id exactly as pytest's own
    --collect-only prints it: nested files, classes, parametrization.
    """
    import subprocess
    import sys

    pkg = tmp_path / "pkg"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "test_demo.py").write_text(
        "import pytest\n"
        "def test_plain(): pass\n"
        "class TestGroup:\n"
        "    def test_method(self): pass\n"
        "    @pytest.mark.parametrize('n', [1, 2])\n"
        "    def test_param(self, n): pass\n",
        encoding="utf-8",
    )
    (tmp_path / "test_top.py").write_text("def test_top(): pass\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    env = _fresh_env()

    raw = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "pkg",
            "test_top.py",
            "--collect-only",
            "-q",
            "-o",
            "addopts=",
            "-p",
            "no:cacheprovider",
        ],
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        env={k: v for k, v in env.items() if k != "PKCS11_CHECK_NO_COLLECTION_CACHE"},
    )
    assert raw.returncode == 0
    expected = [line.strip() for line in raw.stdout.splitlines() if line.strip() and "::" in line]
    assert collect_pytest_nodeids(["pkg", "test_top.py"], [], env=env) == expected
    assert expected == [
        "pkg/test_demo.py::test_plain",
        "pkg/test_demo.py::TestGroup::test_method",
        "pkg/test_demo.py::TestGroup::test_param[1]",
        "pkg/test_demo.py::TestGroup::test_param[2]",
        "test_top.py::test_top",
    ]


def test_collect_skipped_module_lists_proved_zero(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Live: a module-skipped file lists [] (proved zero, no refusal)."""
    (tmp_path / "test_skipped_mod.py").write_text(
        'import pytest\npytest.skip("vectors not cloned", allow_module_level=True)\n',
        encoding="utf-8",
    )
    monkeypatch.chdir(tmp_path)
    assert collect_pytest_nodeids(["test_skipped_mod.py"], [], env=_fresh_env()) == []


def test_file_skip_with_skipped_collector_is_proved_zero(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Live collect: mechanism skip over a skipped module proves zero."""
    test_file = tmp_path / "test_example.py"
    test_file.write_text(
        'REQUIRED_MECHANISMS = ["AES_CCM"]\n'
        "import pytest\n"
        'pytest.skip("vectors not cloned", allow_module_level=True)\n',
        encoding="utf-8",
    )
    report_path = tmp_path / "results.json"
    report_jsonl_path = tmp_path / "report.jsonl"
    monkeypatch.setattr(file_runner_mod, "_load_available_mechanisms", lambda _args: [])

    def _unexpected_run(*_args: Any, **_kwargs: Any) -> tuple[int, str, str]:
        pytest.fail("skipped unit must not invoke pytest")

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", _unexpected_run)

    exit_code = run_isolated_pytest_units(
        [str(test_file)],
        ["--p11-manifest", str(tmp_path / "manifest.json")],
        timeout=60,
        state_file=tmp_path / "state.json",
        policy_file=None,
        report_config=IsolatedReportConfig("json", report_path, jsonl_path=report_jsonl_path),
        resume=False,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="file",
    )

    assert exit_code == 0
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["summary"]["skipped"] == 0
    (unit,) = report["units"]
    assert unit["status"] == "passed"
    assert unit["skip_reasons"] == {"AES_CCM not supported by module": 0}
    report_records = [
        json.loads(line) for line in report_jsonl_path.read_text(encoding="utf-8").splitlines()
    ]
    assert report_records[0]["skipped"] == 0
    assert report_records[0]["reason"] == "AES_CCM not supported by module"


def test_collect_live_directory_pair_refusal_carries_row_counts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Live: a multi-test dir-pair refusal states rows and shared ids."""
    for pkg in ("left_pkg", "right_pkg"):
        directory = tmp_path / pkg
        directory.mkdir()
        (directory / "__init__.py").write_text("", encoding="utf-8")
        (directory / "test_demo.py").write_text(
            "def test_one():\n    assert True\ndef test_two():\n    assert True\n",
            encoding="utf-8",
        )
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.chdir(tmp_path)
    with pytest.raises(AmbiguousCollectionError, match=r"4 row\(s\) sharing 2 node-id\(s\)"):
        collect_pytest_nodeids(
            ["left_pkg", "right_pkg"],
            _outside_root_args(elsewhere),
            env=_fresh_env(),
        )


def test_collect_live_directory_pair_different_selectors_refuses(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Live: dir-pair with disjoint tests refuses on the shared head."""
    left = tmp_path / "left_pkg"
    right = tmp_path / "right_pkg"
    for pkg in (left, right):
        pkg.mkdir()
        (pkg / "__init__.py").write_text("", encoding="utf-8")
    (left / "test_demo.py").write_text("def test_alpha():\n    assert True\n", encoding="utf-8")
    (right / "test_demo.py").write_text("def test_beta():\n    assert True\n", encoding="utf-8")
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.chdir(tmp_path)
    with pytest.raises(AmbiguousCollectionError, match="test_demo.py"):
        collect_pytest_nodeids(
            ["left_pkg", "right_pkg"],
            _outside_root_args(elsewhere),
            env=_fresh_env(),
        )


def test_proved_zero_fresh_matches_rebuilt_constructor(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Fresh and rebuilt proved-zero share one constructor (tier-1 F7)."""

    def _empty_collect(
        targets, pytest_args, *, env=None, worker_effective=False, require_parseable=False
    ):
        return []

    monkeypatch.setattr(unit_details_mod, "collect_pytest_nodeids", _empty_collect)
    fresh = unit_details_mod._synthetic_file_skip_detail("x.py", "r", [], {})
    rebuilt = report_records_mod._build_detail_from_report_records(
        [
            {
                "$report_type": "IsolatedUnitReport",
                "target": "x.py",
                "attempt": 0,
                "reason": "r",
                "skipped": 0,
            }
        ]
    )
    assert fresh == report_records_mod.proved_zero_detail("r")
    assert rebuilt == report_records_mod.proved_zero_detail("r")


def test_group_results_preserves_proved_zero_skip_reasons() -> None:
    """Empty-logical details keep direct skip_reasons through grouping.

    The logical-derivation branch would otherwise drop the zero-count
    reason of proved-zero marker details (tier-1 F7).
    """
    aliases = report_records_mod._build_report_owner_aliases(["x.py"], [])
    results = [FileRunResult("x.py", "passed", 0, 0.0)]
    details = {"x.py": report_records_mod.proved_zero_detail("r")}
    (grouped_target, _, merged), *_ = unit_details_mod._group_results_by_file(
        results, details, owner_aliases=aliases
    )
    assert grouped_target == "x.py"
    assert merged["skip_reasons"] == {"r": 0}
    assert merged["file_skip"] is True


def test_synthetic_file_skip_counts_worker_effective_selection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Live: the static-skip count excludes baseline-disabled tests.

    Same file, same reason: without the unit's disabled set the count
    is 2; with one id disabled the count is EXACTLY 1 (tier-1 F5).
    The helper child applies the SAME deselect file the worker would.
    """
    target = tmp_path / "test_demo.py"
    target.write_text(
        "def test_keep():\n    assert True\ndef test_drop():\n    assert True\n",
        encoding="utf-8",
    )
    monkeypatch.chdir(tmp_path)
    env = dict(os.environ)
    env["PKCS11_CHECK_NO_COLLECTION_CACHE"] = "1"
    full = unit_details_mod._synthetic_file_skip_detail(
        "test_demo.py", "r", [], env, disabled_nodeids=None
    )
    assert full["counts"]["skipped"] == 2
    partial = unit_details_mod._synthetic_file_skip_detail(
        "test_demo.py",
        "r",
        [],
        env,
        disabled_nodeids={"test_demo.py::test_drop"},
    )
    assert partial["counts"]["skipped"] == 1
    assert partial["skip_reasons"] == {"r": 1}


def _two_test_file(tmp_path: Path) -> None:
    (tmp_path / "test_demo.py").write_text(
        "def test_keep():\n    assert True\ndef test_drop():\n    assert True\n",
        encoding="utf-8",
    )


def _count_env() -> dict[str, str]:
    env = dict(os.environ)
    env["PKCS11_CHECK_NO_COLLECTION_CACHE"] = "1"
    return env


def test_synthetic_file_skip_counts_ambient_addopts_selection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Tier-2 #3: ambient -k reaches the count child like the worker.

    The worker preserves PYTEST_ADDOPTS; the count helper must not pop
    it, or the static-skip count over-counts deselected tests.
    """
    _two_test_file(tmp_path)
    monkeypatch.chdir(tmp_path)
    env = _count_env()
    env["PYTEST_ADDOPTS"] = "-k test_keep"
    detail = unit_details_mod._synthetic_file_skip_detail("test_demo.py", "r", [], env)
    assert detail["counts"]["skipped"] == 1


def test_synthetic_file_skip_refuses_collection_mutating_plugin(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Tier-2 #3: a collection-mutating -p plugin fails closed, not miscounted.

    The count child loads ambient -p plugins like the worker; when one
    alters the item set outside the deselect mechanism, the completion
    gate refuses (typed) instead of reporting the worker-divergent
    count. The scheduler turns this into the loud unprovable-count
    disposition.
    """
    _two_test_file(tmp_path)
    (tmp_path / "dropplugin.py").write_text(
        "def pytest_collection_modifyitems(items):\n"
        "    items[:] = [i for i in items if i.name != 'test_drop']\n",
        encoding="utf-8",
    )
    monkeypatch.chdir(tmp_path)
    env = _count_env()
    env["PYTEST_ADDOPTS"] = "-p dropplugin"
    env["PYTHONPATH"] = str(tmp_path) + os.pathsep + env.get("PYTHONPATH", "")
    with pytest.raises(AmbiguousCollectionError, match="unprovable"):
        unit_details_mod._synthetic_file_skip_detail("test_demo.py", "r", [], env)


def test_synthetic_file_skip_counts_repo_ini_selection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Tier-2 #3: repo-ini addopts apply to the count child like the worker."""
    _two_test_file(tmp_path)
    (tmp_path / "pytest.ini").write_text("[pytest]\naddopts = -k test_keep\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    env = _count_env()
    detail = unit_details_mod._synthetic_file_skip_detail("test_demo.py", "r", [], env)
    assert detail["counts"]["skipped"] == 1


def test_synthetic_file_skip_honors_flag_conditional_deselect(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Tier-2 R2: the count child carries the worker's unit-child flag.

    A -p plugin that deselects only when the flag is set must affect
    the count exactly as it affects the worker (count 1, reconciled
    through the deselect mechanism -- not silently 2, not a refusal).
    """
    _two_test_file(tmp_path)
    (tmp_path / "flagplugin.py").write_text(
        "import os\n"
        "def pytest_collection_modifyitems(items, config):\n"
        '    if os.environ.get("PKCS11_CHECK_UNIT_CHILD") != "1":\n'
        "        return\n"
        "    kept = [i for i in items if i.name != 'test_drop']\n"
        "    dropped = [i for i in items if i.name == 'test_drop']\n"
        "    if dropped:\n"
        "        config.hook.pytest_deselected(items=dropped)\n"
        "    items[:] = kept\n",
        encoding="utf-8",
    )
    monkeypatch.chdir(tmp_path)
    env = _count_env()
    env["PYTEST_ADDOPTS"] = "-p flagplugin"
    env["PYTHONPATH"] = str(tmp_path) + os.pathsep + env.get("PYTHONPATH", "")
    detail = unit_details_mod._synthetic_file_skip_detail("test_demo.py", "r", [], env)
    assert detail["counts"]["skipped"] == 1


def test_synthetic_file_skip_refuses_repo_ini_mutating_plugin(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Tier-2 #3: repo-ini -p plugins apply (no reset), then fail closed.

    Repo addopts are visible to the count child like the worker; a
    collection-mutating plugin refuses typed instead of miscounting.
    """
    _two_test_file(tmp_path)
    (tmp_path / "dropplugin.py").write_text(
        "def pytest_collection_modifyitems(items):\n"
        "    items[:] = [i for i in items if i.name != 'test_drop']\n",
        encoding="utf-8",
    )
    (tmp_path / "pytest.ini").write_text("[pytest]\naddopts = -p dropplugin\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    env = _count_env()
    env["PYTHONPATH"] = str(tmp_path) + os.pathsep + env.get("PYTHONPATH", "")
    with pytest.raises(AmbiguousCollectionError, match="unprovable"):
        unit_details_mod._synthetic_file_skip_detail("test_demo.py", "r", [], env)


def test_file_skip_partial_disable_counts_exact_remaining(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Live scheduler: partially-disabled static skip counts survivors."""
    test_file = tmp_path / "test_example.py"
    test_file.write_text(
        'REQUIRED_MECHANISMS = ["AES_CCM"]\n'
        "def test_keep():\n    assert True\n"
        "def test_drop():\n    assert True\n",
        encoding="utf-8",
    )
    monkeypatch.chdir(tmp_path)
    report_path = tmp_path / "results.json"
    monkeypatch.setattr(file_runner_mod, "_load_available_mechanisms", lambda _args: [])

    def _unexpected_run(*_args: Any, **_kwargs: Any) -> tuple[int, str, str]:
        pytest.fail("skipped unit must not invoke pytest")

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", _unexpected_run)

    exit_code = run_isolated_pytest_units(
        [str(test_file)],
        ["--p11-manifest", str(tmp_path / "manifest.json")],
        timeout=60,
        state_file=tmp_path / "state.json",
        policy_file=None,
        report_config=IsolatedReportConfig("json", report_path),
        resume=False,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="file",
        deselect_by_file={str(test_file): {"test_example.py::test_drop"}},
    )

    assert exit_code == 0
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["summary"]["skipped"] == 1
    (unit,) = report["units"]
    assert unit["counts"]["skipped"] == 1


def test_retry_pytest_cmd_transports_unit_literally() -> None:
    """Retry commands carry the unit literal (tier-1 R2 F1).

    Both crash/timeout retry sites share one constructor, so the
    `./`-transport cannot drift between them again.
    """
    import sys

    from pkcs11_check.core.file_runner import _retry_pytest_cmd

    # The report-log path goes through str(Path) (native spelling);
    # only the unit transport is pinned literally here.
    log_arg = str(Path("/tmp/r.jsonl"))
    assert _retry_pytest_cmd("@evil", ["--p11-module", "m"], Path("/tmp/r.jsonl")) == [
        sys.executable,
        "-m",
        "pytest",
        "./@evil",
        "--p11-module",
        "m",
        "--report-log",
        log_arg,
    ]
    assert _retry_pytest_cmd("a.py::t", [], Path("/tmp/r.jsonl"))[3] == "a.py::t"


# ---------------------------------------------------------------------------
# 039 Task 2: isolated summary-write rollback (A#7, MX3 parity, 4 arms).
# Runner arms (resume no-pending + final-reports) live here; the CLI arms
# (collection + early) live in tests/test_cli.py. The runner raises
# PublicationError (chained from the fault) after rolling back, and fires
# on_summary_saved at each durable-summary point; every pin below asserts
# the channel strictly (no pre-fix fallbacks).
# ---------------------------------------------------------------------------


def _resume_new_unit_records(unit: str) -> list[dict[str, Any]]:
    """Per-unit cache records whose extractors land every sibling (039)."""
    return [
        {"$report_type": "SessionStart"},
        {
            "$report_type": "TestReport",
            "nodeid": f"{unit}::test_case",
            "when": "call",
            "outcome": "passed",
            "duration": 0.1,
        },
        {"$report_type": "SessionFinish", "exitstatus": 0},
        {
            "$report_type": "CoverageReport",
            "function_coverage": {
                "available": 1,
                "called_names": ["C_Encrypt"],
                "uncalled_names": [],
                "called_counts": {"C_Encrypt": 1},
                "bootstrap_counts": {},
            },
            "mechanism_coverage": {
                "available": 1,
                "available_names": ["CKM_AES_CBC"],
                "invoked": 1,
                "invoked_names": ["CKM_AES_CBC"],
                "invoked_counts": {"CKM_AES_CBC": 1},
                "not_invoked": 0,
                "not_invoked_names": [],
                "invoked_detail": ["newrun"],
                "invoked_detail_counts": {"newrun": 1},
            },
        },
        {
            "$report_type": "ProvisioningReport",
            "by_class": {"symmetric": {"ran_via_create": 1}},
        },
    ]


def _shard_old_stream_bytes(unit: str) -> bytes:
    """Prior-batch stream bytes (same unit names, old-batch records)."""
    return "".join(
        json.dumps(record) + "\n"
        for record in [
            {"$report_type": "SessionStart"},
            {
                "$report_type": "TestReport",
                "nodeid": f"{unit}::test_old",
                "when": "call",
                "outcome": "passed",
                "duration": 0.1,
            },
            {"$report_type": "SessionFinish", "exitstatus": 0},
            {
                "$report_type": "CoverageReport",
                "function_coverage": {
                    "available": 1,
                    "called_names": ["C_Old"],
                    "uncalled_names": [],
                    "called_counts": {"C_Old": 1},
                    "bootstrap_counts": {},
                },
                "mechanism_coverage": {
                    "available": 1,
                    "available_names": ["CKM_OLD"],
                    "invoked": 1,
                    "invoked_names": ["CKM_OLD"],
                    "invoked_counts": {"CKM_OLD": 1},
                    "not_invoked": 0,
                    "not_invoked_names": [],
                    "invoked_detail": ["oldrun"],
                    "invoked_detail_counts": {"oldrun": 1},
                },
            },
            {
                "$report_type": "ProvisioningReport",
                "by_class": {"symmetric": {"ran_via_unwrap": 1}},
            },
        ]
    ).encode("utf-8")


_SHARD_PRIOR_SUMMARY = b'{"summary": {"total": 1, "passed": 1, "old_tag": true}, "units": []}\n'
_SHARD_PRIOR_COVERAGE = b'{"old": "coverage"}\n'
_SHARD_PRIOR_PROVISIONING = b'{"old": "provisioning"}\n'


def _resume_shard_setup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, pending: bool
) -> dict[str, Any]:
    """Completed (or one-passed-one-pending) resume shard with priors (039).

    Returns the run inputs plus planted priors. The receipt REDs above
    stay self-contained; every other 039 runner test builds on this.
    """
    units = ["test_a.py", "test_b.py"] if pending else ["test_a.py"]
    pytest_args = ["--p11-module", "/tmp/module.so"]
    state_file = tmp_path / "state.json"
    results_path = tmp_path / "results.json"
    report_jsonl_path = tmp_path / "report.jsonl"
    coverage_path = tmp_path / "coverage.json"
    provisioning_path = tmp_path / "provisioning.json"
    save_run_state(
        state_file,
        FileRunState(
            units=units,
            fingerprint=build_state_fingerprint(units, pytest_args),
            results=[FileRunResult("test_a.py", "passed", 0, 0.1)],
        ),
    )
    _write_unit_report_record_cache(state_file, "test_a.py", _resume_new_unit_records("test_a.py"))
    prior_stream = _shard_old_stream_bytes("test_a.py")
    results_path.write_bytes(_SHARD_PRIOR_SUMMARY)
    report_jsonl_path.write_bytes(prior_stream)
    coverage_path.write_bytes(_SHARD_PRIOR_COVERAGE)
    provisioning_path.write_bytes(_SHARD_PRIOR_PROVISIONING)
    if pending:

        def fake_run(
            cmd: list[str],
            *,
            env: dict[str, str] | None = None,
            timeout: int = 0,
        ) -> tuple[int, str, str]:
            del env, timeout
            _write_session_report(cmd, finish=0)
            return (0, "", "")

        monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)
    else:
        monkeypatch.setattr(
            file_runner_mod,
            "_run_subprocess_tee",
            lambda *_args, **_kwargs: pytest.fail("a completed resume must not execute"),
        )
    return {
        "units": units,
        "pytest_args": pytest_args,
        "state_file": state_file,
        "results_path": results_path,
        "report_jsonl_path": report_jsonl_path,
        "coverage_path": coverage_path,
        "provisioning_path": provisioning_path,
        "prior_stream": prior_stream,
    }


def _resume_run(shard: dict[str, Any], console_output: StringIO, **extra: Any) -> int:
    """Invoke the real runner over a 039 resume shard (JSON reports)."""
    return run_isolated_pytest_units(
        shard["units"],
        shard["pytest_args"],
        timeout=12,
        state_file=shard["state_file"],
        policy_file=None,
        report_config=IsolatedReportConfig(
            "json", shard["results_path"], jsonl_path=shard["report_jsonl_path"]
        ),
        resume=True,
        stop_on_failure=False,
        console=Console(file=console_output, force_terminal=False),
        granularity="file",
        **extra,
    )


def _is_temporary_of(path: Path, target: Path) -> bool:
    """True for the file that write_whole_text fills and then renames onto ``target``."""
    return path.parent == target.parent and path.name.startswith(f"{target.name}.tmp-")


def _publication_onestore_deny(
    monkeypatch: pytest.MonkeyPatch, target: Path, message: str
) -> list[bool]:
    """One-shot refused write of the new content of exactly one file (039 sibling REDs)."""
    fired: list[bool] = []
    real_write_text = Path.write_text

    def _denied(self: Path, *args: object, **kwargs: object) -> int:
        if _is_temporary_of(self, target) and not fired:
            fired.append(True)
            raise PermissionError(message)
        return real_write_text(self, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(Path, "write_text", _denied)
    return fired


def _publication_onestore_torn(
    monkeypatch: pytest.MonkeyPatch, target: Path, prefix: bytes, message: str
) -> list[bool]:
    """One-shot torn write of the new content of one file (close-before-raise, 039)."""
    fired: list[bool] = []
    real_open = Path.open

    def _torn(self: Path, *args: object, **kwargs: object) -> Any:
        mode = args[0] if args else kwargs.get("mode", "")
        if _is_temporary_of(self, target) and "w" in str(mode) and not fired:
            handle = real_open(self, *args, **kwargs)
            try:
                if "b" in str(mode):
                    handle.write(prefix)
                else:
                    handle.write(prefix.decode("utf-8"))
                handle.flush()
            finally:
                handle.close()
            fired.append(True)
            raise OSError(message)
        return real_open(self, *args, **kwargs)

    monkeypatch.setattr(Path, "open", _torn)
    return fired


def _publication_onestore_no_rename(
    monkeypatch: pytest.MonkeyPatch, target: Path, message: str
) -> list[bool]:
    """One-shot refused rename of the new content onto one file."""
    fired: list[bool] = []
    real_replace = Path.replace

    def _refused(self: Path, other: Any) -> Path:
        if _is_temporary_of(self, target) and Path(other) == target and not fired:
            fired.append(True)
            raise OSError(message)
        return real_replace(self, other)

    monkeypatch.setattr(Path, "replace", _refused)
    return fired


@pytest.mark.parametrize("pending", [False, True], ids=["completed", "pending"])
@pytest.mark.parametrize("sibling", ["results_path", "coverage_path", "provisioning_path"])
def test_resume_refused_rename_restores_prior_shard(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, pending: bool, sibling: str
) -> None:
    """The last step of a write fails: the prior shard stays, and no temporary file."""
    shard = _resume_shard_setup(tmp_path, monkeypatch, pending=pending)
    fired = _publication_onestore_no_rename(monkeypatch, shard[sibling], "rename refused")
    console_output = StringIO()
    with pytest.raises(PublicationError, match="rename refused"):
        _resume_run(shard, console_output)
    assert fired == [True]
    assert shard["results_path"].read_bytes() == _SHARD_PRIOR_SUMMARY
    assert shard["report_jsonl_path"].read_bytes() == shard["prior_stream"]
    assert shard["coverage_path"].read_bytes() == _SHARD_PRIOR_COVERAGE
    assert shard["provisioning_path"].read_bytes() == _SHARD_PRIOR_PROVISIONING
    assert "could not be restored" not in console_output.getvalue()
    assert not [path.name for path in tmp_path.iterdir() if ".tmp-" in path.name]


def test_resume_completed_denied_summary_write_restores_prior_shard(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """039 R1 (receipt): denied summary write restores the prior shard.

    Resume arm (no pending units): stream + coverage + provisioning
    publish BEFORE the summary; a denied summary write rolls all four
    back to the exact pre-run bytes (MX3 parity). Pre-fix the new
    siblings sit beside the old summary (silent mix) and the raise is
    the raw PermissionError.
    """
    units = ["test_a.py"]
    pytest_args = ["--p11-module", "/tmp/module.so"]
    state_file = tmp_path / "state.json"
    results_path = tmp_path / "results.json"
    report_jsonl_path = tmp_path / "report.jsonl"
    coverage_path = tmp_path / "coverage.json"
    provisioning_path = tmp_path / "provisioning.json"
    save_run_state(
        state_file,
        FileRunState(
            units=units,
            fingerprint=build_state_fingerprint(units, pytest_args),
            results=[FileRunResult("test_a.py", "passed", 0, 0.1)],
        ),
    )
    _write_unit_report_record_cache(state_file, "test_a.py", _resume_new_unit_records("test_a.py"))
    results_path.write_bytes(_SHARD_PRIOR_SUMMARY)
    report_jsonl_path.write_bytes(_shard_old_stream_bytes("test_a.py"))
    coverage_path.write_bytes(_SHARD_PRIOR_COVERAGE)
    provisioning_path.write_bytes(_SHARD_PRIOR_PROVISIONING)
    monkeypatch.setattr(
        file_runner_mod,
        "_run_subprocess_tee",
        lambda *_args, **_kwargs: pytest.fail("a completed resume must not execute"),
    )
    landed: dict[str, bool] = {}
    fired: list[bool] = []

    def _denied_summary(path: Path, *args: object, **kwargs: object) -> dict[str, Any]:
        del path, args, kwargs
        landed["stream"] = report_jsonl_path.read_bytes() != _shard_old_stream_bytes("test_a.py")
        landed["coverage"] = coverage_path.read_bytes() != _SHARD_PRIOR_COVERAGE
        landed["provisioning"] = provisioning_path.read_bytes() != _SHARD_PRIOR_PROVISIONING
        fired.append(True)
        raise PermissionError("039 R1: denied summary write")

    monkeypatch.setattr(file_runner_mod, "write_isolated_json_report", _denied_summary)
    console_output = StringIO()
    committed: list[bool] = []
    with pytest.raises(PublicationError, match="denied summary write") as excinfo:
        run_isolated_pytest_units(
            units,
            pytest_args,
            timeout=12,
            state_file=state_file,
            policy_file=None,
            report_config=IsolatedReportConfig("json", results_path, jsonl_path=report_jsonl_path),
            resume=True,
            stop_on_failure=False,
            console=Console(file=console_output, force_terminal=False),
            granularity="file",
            on_summary_saved=lambda: committed.append(True),
        )
    assert fired == [True]
    assert landed == {"stream": True, "coverage": True, "provisioning": True}
    _publication_assert_runner_carrier(excinfo.value, raw=PermissionError, arm="no-pending")
    assert committed == []
    assert results_path.read_bytes() == _SHARD_PRIOR_SUMMARY
    assert report_jsonl_path.read_bytes() == _shard_old_stream_bytes("test_a.py")
    assert coverage_path.read_bytes() == _SHARD_PRIOR_COVERAGE
    assert provisioning_path.read_bytes() == _SHARD_PRIOR_PROVISIONING
    assert "could not be restored" not in console_output.getvalue()
    from pkcs11_check.core.merge import _load_shard_payload

    warnings: list[str] = []
    payload = _load_shard_payload(tmp_path, warnings)
    assert payload is not None
    assert payload["summary"].get("old_tag") is True
    assert warnings == []


def test_resume_completed_partial_summary_write_restores_prior_shard(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """039 R2: torn summary write restores the prior shard (resume arm).

    Partial-write twin of R1: the summary write lands a torn prefix
    then faults; post-fix the full prior shard is byte-identical and
    the restored pair reads as the prior batch with no salvage.
    """
    units = ["test_a.py"]
    pytest_args = ["--p11-module", "/tmp/module.so"]
    state_file = tmp_path / "state.json"
    results_path = tmp_path / "results.json"
    report_jsonl_path = tmp_path / "report.jsonl"
    coverage_path = tmp_path / "coverage.json"
    provisioning_path = tmp_path / "provisioning.json"
    save_run_state(
        state_file,
        FileRunState(
            units=units,
            fingerprint=build_state_fingerprint(units, pytest_args),
            results=[FileRunResult("test_a.py", "passed", 0, 0.1)],
        ),
    )
    _write_unit_report_record_cache(state_file, "test_a.py", _resume_new_unit_records("test_a.py"))
    prior_stream = _shard_old_stream_bytes("test_a.py")
    results_path.write_bytes(_SHARD_PRIOR_SUMMARY)
    report_jsonl_path.write_bytes(prior_stream)
    coverage_path.write_bytes(_SHARD_PRIOR_COVERAGE)
    provisioning_path.write_bytes(_SHARD_PRIOR_PROVISIONING)
    monkeypatch.setattr(
        file_runner_mod,
        "_run_subprocess_tee",
        lambda *_args, **_kwargs: pytest.fail("a completed resume must not execute"),
    )
    fired = _publication_onestore_torn(
        monkeypatch, results_path, b'{"torn": "prefix", ', "039 R2: torn summary write"
    )
    console_output = StringIO()
    with pytest.raises(PublicationError, match="torn summary write") as excinfo:
        run_isolated_pytest_units(
            units,
            pytest_args,
            timeout=12,
            state_file=state_file,
            policy_file=None,
            report_config=IsolatedReportConfig("json", results_path, jsonl_path=report_jsonl_path),
            resume=True,
            stop_on_failure=False,
            console=Console(file=console_output, force_terminal=False),
            granularity="file",
        )
    assert fired == [True]
    _publication_assert_runner_carrier(excinfo.value, raw=OSError, arm="no-pending")
    assert results_path.read_bytes() == _SHARD_PRIOR_SUMMARY
    assert report_jsonl_path.read_bytes() == prior_stream
    assert coverage_path.read_bytes() == _SHARD_PRIOR_COVERAGE
    assert provisioning_path.read_bytes() == _SHARD_PRIOR_PROVISIONING
    assert "could not be restored" not in console_output.getvalue()
    from pkcs11_check.core.merge import _load_shard_payload

    warnings: list[str] = []
    payload = _load_shard_payload(tmp_path, warnings)
    assert payload is not None
    assert payload["summary"].get("old_tag") is True
    assert warnings == []


def test_resume_pending_denied_summary_write_restores_prior_shard(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """039 F1 (receipt): denied summary write restores priors (final arm).

    Final-reports arm (one passed + one pending unit): the pending unit
    executes, the arm publishes stream + siblings, then the denied
    summary write rolls all four back to the exact pre-run bytes.
    """
    units = ["test_a.py", "test_b.py"]
    pytest_args = ["--p11-module", "/tmp/module.so"]
    state_file = tmp_path / "state.json"
    results_path = tmp_path / "results.json"
    report_jsonl_path = tmp_path / "report.jsonl"
    coverage_path = tmp_path / "coverage.json"
    provisioning_path = tmp_path / "provisioning.json"
    save_run_state(
        state_file,
        FileRunState(
            units=units,
            fingerprint=build_state_fingerprint(units, pytest_args),
            results=[FileRunResult("test_a.py", "passed", 0, 0.1)],
        ),
    )
    _write_unit_report_record_cache(state_file, "test_a.py", _resume_new_unit_records("test_a.py"))
    prior_stream = _shard_old_stream_bytes("test_a.py")
    results_path.write_bytes(_SHARD_PRIOR_SUMMARY)
    report_jsonl_path.write_bytes(prior_stream)
    coverage_path.write_bytes(_SHARD_PRIOR_COVERAGE)
    provisioning_path.write_bytes(_SHARD_PRIOR_PROVISIONING)

    def fake_run(
        cmd: list[str],
        *,
        env: dict[str, str] | None = None,
        timeout: int = 0,
    ) -> tuple[int, str, str]:
        del env, timeout
        _write_session_report(cmd, finish=0)
        return (0, "", "")

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)
    landed: dict[str, bool] = {}
    fired: list[bool] = []

    def _denied_summary(path: Path, *args: object, **kwargs: object) -> dict[str, Any]:
        del path, args, kwargs
        landed["stream"] = report_jsonl_path.read_bytes() != prior_stream
        landed["coverage"] = coverage_path.read_bytes() != _SHARD_PRIOR_COVERAGE
        landed["provisioning"] = provisioning_path.read_bytes() != _SHARD_PRIOR_PROVISIONING
        fired.append(True)
        raise PermissionError("039 F1: denied summary write")

    monkeypatch.setattr(file_runner_mod, "write_isolated_json_report", _denied_summary)
    console_output = StringIO()
    committed: list[bool] = []
    with pytest.raises(PublicationError, match="denied summary write") as excinfo:
        run_isolated_pytest_units(
            units,
            pytest_args,
            timeout=12,
            state_file=state_file,
            policy_file=None,
            report_config=IsolatedReportConfig("json", results_path, jsonl_path=report_jsonl_path),
            resume=True,
            stop_on_failure=False,
            console=Console(file=console_output, force_terminal=False),
            granularity="file",
            on_summary_saved=lambda: committed.append(True),
        )
    assert fired == [True]
    assert landed == {"stream": True, "coverage": True, "provisioning": True}
    _publication_assert_runner_carrier(excinfo.value, raw=PermissionError, arm="final-reports")
    assert committed == []
    assert results_path.read_bytes() == _SHARD_PRIOR_SUMMARY
    assert report_jsonl_path.read_bytes() == prior_stream
    assert coverage_path.read_bytes() == _SHARD_PRIOR_COVERAGE
    assert provisioning_path.read_bytes() == _SHARD_PRIOR_PROVISIONING
    assert "could not be restored" not in console_output.getvalue()
    from pkcs11_check.core.merge import _load_shard_payload

    warnings: list[str] = []
    payload = _load_shard_payload(tmp_path, warnings)
    assert payload is not None
    assert payload["summary"].get("old_tag") is True
    assert warnings == []


def test_resume_pending_partial_summary_write_restores_prior_shard(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """039 F2: torn summary write restores the prior shard (final arm).

    Partial-write twin of F1 on the final-reports arm.
    """
    units = ["test_a.py", "test_b.py"]
    pytest_args = ["--p11-module", "/tmp/module.so"]
    state_file = tmp_path / "state.json"
    results_path = tmp_path / "results.json"
    report_jsonl_path = tmp_path / "report.jsonl"
    coverage_path = tmp_path / "coverage.json"
    provisioning_path = tmp_path / "provisioning.json"
    save_run_state(
        state_file,
        FileRunState(
            units=units,
            fingerprint=build_state_fingerprint(units, pytest_args),
            results=[FileRunResult("test_a.py", "passed", 0, 0.1)],
        ),
    )
    _write_unit_report_record_cache(state_file, "test_a.py", _resume_new_unit_records("test_a.py"))
    prior_stream = _shard_old_stream_bytes("test_a.py")
    results_path.write_bytes(_SHARD_PRIOR_SUMMARY)
    report_jsonl_path.write_bytes(prior_stream)
    coverage_path.write_bytes(_SHARD_PRIOR_COVERAGE)
    provisioning_path.write_bytes(_SHARD_PRIOR_PROVISIONING)

    def fake_run(
        cmd: list[str],
        *,
        env: dict[str, str] | None = None,
        timeout: int = 0,
    ) -> tuple[int, str, str]:
        del env, timeout
        _write_session_report(cmd, finish=0)
        return (0, "", "")

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)
    fired = _publication_onestore_torn(
        monkeypatch, results_path, b'{"torn": "prefix", ', "039 F2: torn summary write"
    )
    console_output = StringIO()
    with pytest.raises(PublicationError, match="torn summary write") as excinfo:
        run_isolated_pytest_units(
            units,
            pytest_args,
            timeout=12,
            state_file=state_file,
            policy_file=None,
            report_config=IsolatedReportConfig("json", results_path, jsonl_path=report_jsonl_path),
            resume=True,
            stop_on_failure=False,
            console=Console(file=console_output, force_terminal=False),
            granularity="file",
        )
    assert fired == [True]
    _publication_assert_runner_carrier(excinfo.value, raw=OSError, arm="final-reports")
    assert results_path.read_bytes() == _SHARD_PRIOR_SUMMARY
    assert report_jsonl_path.read_bytes() == prior_stream
    assert coverage_path.read_bytes() == _SHARD_PRIOR_COVERAGE
    assert provisioning_path.read_bytes() == _SHARD_PRIOR_PROVISIONING
    assert "could not be restored" not in console_output.getvalue()
    from pkcs11_check.core.merge import _load_shard_payload

    warnings: list[str] = []
    payload = _load_shard_payload(tmp_path, warnings)
    assert payload is not None
    assert payload["summary"].get("old_tag") is True
    assert warnings == []


_PUBLICATION_TYPED_PARTIAL = b'{"torn": "typed", '


def _publication_assert_runner_carrier(
    carrier: PublicationError, *, raw: type[BaseException], arm: str
) -> None:
    """Strict PublicationError pin: type/cause/fault/arm/committed/restored (039)."""
    assert type(carrier) is PublicationError
    assert type(carrier.__cause__) is raw
    assert carrier.fault is carrier.__cause__
    assert carrier.arm == arm
    assert carrier.committed is False
    assert carrier.restored == ("stream", "coverage", "provisioning", "summary")


def test_resume_completed_value_error_summary_write_restores_prior_shard(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """039 R-VE (typed RED): a mutating ValueError rolls the resume arm back.

    The summary seam lands torn partial bytes, THEN raises ValueError:
    the ANY-fault transaction restores all four files byte-exact and
    wraps the fault in PublicationError (identical carrier shape to the
    OSError case, so the CLI unwrap routes identically).
    """
    shard = _resume_shard_setup(tmp_path, monkeypatch, pending=False)
    landed: dict[str, bool] = {}
    partial_at_fault: list[bytes] = []
    fired: list[bool] = []

    def _mutating_summary(path: Path, *args: object, **kwargs: object) -> dict[str, Any]:
        del args, kwargs
        landed["stream"] = shard["report_jsonl_path"].read_bytes() != shard["prior_stream"]
        landed["coverage"] = shard["coverage_path"].read_bytes() != _SHARD_PRIOR_COVERAGE
        landed["provisioning"] = (
            shard["provisioning_path"].read_bytes() != _SHARD_PRIOR_PROVISIONING
        )
        path.write_bytes(_PUBLICATION_TYPED_PARTIAL)
        partial_at_fault.append(path.read_bytes())
        fired.append(True)
        raise ValueError("039 R-VE: mutating summary fault")

    monkeypatch.setattr(file_runner_mod, "write_isolated_json_report", _mutating_summary)
    console_output = StringIO()
    committed: list[bool] = []
    with pytest.raises(PublicationError, match="mutating summary fault") as excinfo:
        _resume_run(shard, console_output, on_summary_saved=lambda: committed.append(True))
    assert fired == [True]
    assert partial_at_fault == [_PUBLICATION_TYPED_PARTIAL]
    assert landed == {"stream": True, "coverage": True, "provisioning": True}
    _publication_assert_runner_carrier(excinfo.value, raw=ValueError, arm="no-pending")
    assert committed == []
    _rollback_assert_prior_shard(shard, console_output)
    from pkcs11_check.core.merge import _load_shard_payload

    warnings: list[str] = []
    payload = _load_shard_payload(tmp_path, warnings)
    assert payload is not None
    assert payload["summary"].get("old_tag") is True
    assert warnings == []


def test_resume_completed_counter_persistence_error_summary_write_restores_prior_shard(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """039 R-CPE (typed RED): a mutating CounterPersistenceError rolls back.

    Resume-arm twin of R-VE for the counter-persistence fault class:
    partial bytes land first, then the typed fault; the transaction
    restores the exact priors and wraps identically to the OSError case.
    """
    shard = _resume_shard_setup(tmp_path, monkeypatch, pending=False)
    landed: dict[str, bool] = {}
    partial_at_fault: list[bytes] = []
    fired: list[bool] = []

    def _mutating_summary(path: Path, *args: object, **kwargs: object) -> dict[str, Any]:
        del args, kwargs
        landed["stream"] = shard["report_jsonl_path"].read_bytes() != shard["prior_stream"]
        landed["coverage"] = shard["coverage_path"].read_bytes() != _SHARD_PRIOR_COVERAGE
        landed["provisioning"] = (
            shard["provisioning_path"].read_bytes() != _SHARD_PRIOR_PROVISIONING
        )
        path.write_bytes(_PUBLICATION_TYPED_PARTIAL)
        partial_at_fault.append(path.read_bytes())
        fired.append(True)
        raise CounterPersistenceError("039 R-CPE: mutating summary fault")

    monkeypatch.setattr(file_runner_mod, "write_isolated_json_report", _mutating_summary)
    console_output = StringIO()
    committed: list[bool] = []
    with pytest.raises(PublicationError, match="mutating summary fault") as excinfo:
        _resume_run(shard, console_output, on_summary_saved=lambda: committed.append(True))
    assert fired == [True]
    assert partial_at_fault == [_PUBLICATION_TYPED_PARTIAL]
    assert landed == {"stream": True, "coverage": True, "provisioning": True}
    _publication_assert_runner_carrier(excinfo.value, raw=CounterPersistenceError, arm="no-pending")
    assert committed == []
    _rollback_assert_prior_shard(shard, console_output)
    from pkcs11_check.core.merge import _load_shard_payload

    warnings: list[str] = []
    payload = _load_shard_payload(tmp_path, warnings)
    assert payload is not None
    assert payload["summary"].get("old_tag") is True
    assert warnings == []


def test_resume_pending_value_error_summary_write_restores_prior_shard(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """039 F-VE (typed RED): a mutating ValueError rolls the final arm back.

    Final-reports-arm twin of R-VE: the pending unit executes, the arm
    publishes stream + siblings, then the mutating ValueError restores
    all four priors and wraps identically to the OSError case.
    """
    shard = _resume_shard_setup(tmp_path, monkeypatch, pending=True)
    landed: dict[str, bool] = {}
    partial_at_fault: list[bytes] = []
    fired: list[bool] = []

    def _mutating_summary(path: Path, *args: object, **kwargs: object) -> dict[str, Any]:
        del args, kwargs
        landed["stream"] = shard["report_jsonl_path"].read_bytes() != shard["prior_stream"]
        landed["coverage"] = shard["coverage_path"].read_bytes() != _SHARD_PRIOR_COVERAGE
        landed["provisioning"] = (
            shard["provisioning_path"].read_bytes() != _SHARD_PRIOR_PROVISIONING
        )
        path.write_bytes(_PUBLICATION_TYPED_PARTIAL)
        partial_at_fault.append(path.read_bytes())
        fired.append(True)
        raise ValueError("039 F-VE: mutating summary fault")

    monkeypatch.setattr(file_runner_mod, "write_isolated_json_report", _mutating_summary)
    console_output = StringIO()
    committed: list[bool] = []
    with pytest.raises(PublicationError, match="mutating summary fault") as excinfo:
        _resume_run(shard, console_output, on_summary_saved=lambda: committed.append(True))
    assert fired == [True]
    assert partial_at_fault == [_PUBLICATION_TYPED_PARTIAL]
    assert landed == {"stream": True, "coverage": True, "provisioning": True}
    _publication_assert_runner_carrier(excinfo.value, raw=ValueError, arm="final-reports")
    assert committed == []
    _rollback_assert_prior_shard(shard, console_output)
    from pkcs11_check.core.merge import _load_shard_payload

    warnings: list[str] = []
    payload = _load_shard_payload(tmp_path, warnings)
    assert payload is not None
    assert payload["summary"].get("old_tag") is True
    assert warnings == []


def test_resume_pending_counter_persistence_error_summary_write_restores_prior_shard(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """039 F-CPE (typed RED): a mutating CounterPersistenceError rolls back.

    Final-reports-arm twin of R-CPE for the counter-persistence fault
    class: partial bytes land first, then the typed fault; the priors
    restore byte-exact and the carrier matches the OSError shape.
    """
    shard = _resume_shard_setup(tmp_path, monkeypatch, pending=True)
    landed: dict[str, bool] = {}
    partial_at_fault: list[bytes] = []
    fired: list[bool] = []

    def _mutating_summary(path: Path, *args: object, **kwargs: object) -> dict[str, Any]:
        del args, kwargs
        landed["stream"] = shard["report_jsonl_path"].read_bytes() != shard["prior_stream"]
        landed["coverage"] = shard["coverage_path"].read_bytes() != _SHARD_PRIOR_COVERAGE
        landed["provisioning"] = (
            shard["provisioning_path"].read_bytes() != _SHARD_PRIOR_PROVISIONING
        )
        path.write_bytes(_PUBLICATION_TYPED_PARTIAL)
        partial_at_fault.append(path.read_bytes())
        fired.append(True)
        raise CounterPersistenceError("039 F-CPE: mutating summary fault")

    monkeypatch.setattr(file_runner_mod, "write_isolated_json_report", _mutating_summary)
    console_output = StringIO()
    committed: list[bool] = []
    with pytest.raises(PublicationError, match="mutating summary fault") as excinfo:
        _resume_run(shard, console_output, on_summary_saved=lambda: committed.append(True))
    assert fired == [True]
    assert partial_at_fault == [_PUBLICATION_TYPED_PARTIAL]
    assert landed == {"stream": True, "coverage": True, "provisioning": True}
    _publication_assert_runner_carrier(
        excinfo.value, raw=CounterPersistenceError, arm="final-reports"
    )
    assert committed == []
    _rollback_assert_prior_shard(shard, console_output)
    from pkcs11_check.core.merge import _load_shard_payload

    warnings: list[str] = []
    payload = _load_shard_payload(tmp_path, warnings)
    assert payload is not None
    assert payload["summary"].get("old_tag") is True
    assert warnings == []


def _rollback_assert_prior_shard(shard: dict[str, Any], console_output: StringIO) -> None:
    """The 039 prior-shard oracle: four files byte-identical, no warning."""
    assert shard["results_path"].read_bytes() == _SHARD_PRIOR_SUMMARY
    assert shard["report_jsonl_path"].read_bytes() == shard["prior_stream"]
    assert shard["coverage_path"].read_bytes() == _SHARD_PRIOR_COVERAGE
    assert shard["provisioning_path"].read_bytes() == _SHARD_PRIOR_PROVISIONING
    assert "could not be restored" not in console_output.getvalue()


def test_resume_completed_denied_coverage_write_restores_prior_shard(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """039 RC1: denied coverage write restores priors (resume arm)."""
    shard = _resume_shard_setup(tmp_path, monkeypatch, pending=False)
    stream_at_fault: list[bytes] = []
    real_write_text = Path.write_text

    def _denied(self: Path, *args: object, **kwargs: object) -> int:
        if _is_temporary_of(self, shard["coverage_path"]) and not stream_at_fault:
            stream_at_fault.append(shard["report_jsonl_path"].read_bytes())
            raise PermissionError("039 RC1: denied coverage write")
        return real_write_text(self, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(Path, "write_text", _denied)
    console_output = StringIO()
    with pytest.raises(PublicationError, match="denied coverage write") as excinfo:
        _resume_run(shard, console_output)
    _publication_assert_runner_carrier(excinfo.value, raw=PermissionError, arm="no-pending")
    assert len(stream_at_fault) == 1
    assert stream_at_fault[0] != shard["prior_stream"]
    _rollback_assert_prior_shard(shard, console_output)


def test_resume_completed_torn_coverage_write_restores_prior_shard(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """039 RC2: torn coverage write restores priors (resume arm)."""
    shard = _resume_shard_setup(tmp_path, monkeypatch, pending=False)
    fired = _publication_onestore_torn(
        monkeypatch, shard["coverage_path"], b'{"torn": "cov", ', "039 RC2: torn coverage write"
    )
    console_output = StringIO()
    with pytest.raises(PublicationError, match="torn coverage write") as excinfo:
        _resume_run(shard, console_output)
    assert fired == [True]
    _publication_assert_runner_carrier(excinfo.value, raw=OSError, arm="no-pending")
    _rollback_assert_prior_shard(shard, console_output)


def test_resume_pending_denied_coverage_write_restores_prior_shard(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """039 FC1: denied coverage write restores priors (final arm)."""
    shard = _resume_shard_setup(tmp_path, monkeypatch, pending=True)
    fired = _publication_onestore_deny(
        monkeypatch, shard["coverage_path"], "039 FC1: denied coverage write"
    )
    console_output = StringIO()
    with pytest.raises(PublicationError, match="denied coverage write") as excinfo:
        _resume_run(shard, console_output)
    assert fired == [True]
    _publication_assert_runner_carrier(excinfo.value, raw=PermissionError, arm="final-reports")
    _rollback_assert_prior_shard(shard, console_output)


def test_resume_pending_torn_coverage_write_restores_prior_shard(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """039 FC2: torn coverage write restores priors (final arm)."""
    shard = _resume_shard_setup(tmp_path, monkeypatch, pending=True)
    fired = _publication_onestore_torn(
        monkeypatch, shard["coverage_path"], b'{"torn": "cov", ', "039 FC2: torn coverage write"
    )
    console_output = StringIO()
    with pytest.raises(PublicationError, match="torn coverage write") as excinfo:
        _resume_run(shard, console_output)
    assert fired == [True]
    _publication_assert_runner_carrier(excinfo.value, raw=OSError, arm="final-reports")
    _rollback_assert_prior_shard(shard, console_output)


def test_resume_completed_denied_provisioning_write_restores_prior_shard(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """039 RP1: denied provisioning write restores priors (resume arm)."""
    shard = _resume_shard_setup(tmp_path, monkeypatch, pending=False)
    landed: dict[str, bool] = {}
    real_write_text = Path.write_text

    def _denied(self: Path, *args: object, **kwargs: object) -> int:
        if _is_temporary_of(self, shard["provisioning_path"]) and "stream" not in landed:
            landed["stream"] = shard["report_jsonl_path"].read_bytes() != shard["prior_stream"]
            landed["coverage"] = shard["coverage_path"].read_bytes() != _SHARD_PRIOR_COVERAGE
            raise PermissionError("039 RP1: denied provisioning write")
        return real_write_text(self, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(Path, "write_text", _denied)
    console_output = StringIO()
    with pytest.raises(PublicationError, match="denied provisioning write") as excinfo:
        _resume_run(shard, console_output)
    assert landed == {"stream": True, "coverage": True}
    _publication_assert_runner_carrier(excinfo.value, raw=PermissionError, arm="no-pending")
    _rollback_assert_prior_shard(shard, console_output)


def test_resume_completed_torn_provisioning_write_restores_prior_shard(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """039 RP2: torn provisioning write restores priors (resume arm)."""
    shard = _resume_shard_setup(tmp_path, monkeypatch, pending=False)
    fired = _publication_onestore_torn(
        monkeypatch,
        shard["provisioning_path"],
        b'{"torn": "prov", ',
        "039 RP2: torn provisioning write",
    )
    console_output = StringIO()
    with pytest.raises(PublicationError, match="torn provisioning write") as excinfo:
        _resume_run(shard, console_output)
    assert fired == [True]
    _publication_assert_runner_carrier(excinfo.value, raw=OSError, arm="no-pending")
    _rollback_assert_prior_shard(shard, console_output)


def test_resume_pending_denied_provisioning_write_restores_prior_shard(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """039 FP1: denied provisioning write restores priors (final arm)."""
    shard = _resume_shard_setup(tmp_path, monkeypatch, pending=True)
    fired = _publication_onestore_deny(
        monkeypatch, shard["provisioning_path"], "039 FP1: denied provisioning write"
    )
    console_output = StringIO()
    with pytest.raises(PublicationError, match="denied provisioning write") as excinfo:
        _resume_run(shard, console_output)
    assert fired == [True]
    _publication_assert_runner_carrier(excinfo.value, raw=PermissionError, arm="final-reports")
    _rollback_assert_prior_shard(shard, console_output)


def test_resume_pending_torn_provisioning_write_restores_prior_shard(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """039 FP2: torn provisioning write restores priors (final arm)."""
    shard = _resume_shard_setup(tmp_path, monkeypatch, pending=True)
    fired = _publication_onestore_torn(
        monkeypatch,
        shard["provisioning_path"],
        b'{"torn": "prov", ',
        "039 FP2: torn provisioning write",
    )
    console_output = StringIO()
    with pytest.raises(PublicationError, match="torn provisioning write") as excinfo:
        _resume_run(shard, console_output)
    assert fired == [True]
    _publication_assert_runner_carrier(excinfo.value, raw=OSError, arm="final-reports")
    _rollback_assert_prior_shard(shard, console_output)


def _rollback_fault_stream_swap(
    monkeypatch: pytest.MonkeyPatch, jsonl_path: Path, message: str
) -> list[bool]:
    """One-shot OSError on the .jsonl.tmp -> report.jsonl swap (039 S1)."""
    fired: list[bool] = []
    real_replace = Path.replace

    def _faulty_replace(self: Path, target: object, *args: object, **kwargs: object) -> None:
        if not fired and isinstance(target, Path) and target == jsonl_path:
            fired.append(True)
            raise OSError(message)
        real_replace(self, target, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(Path, "replace", _faulty_replace)
    return fired


def test_resume_completed_stream_swap_failure_keeps_prior_stream(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """039 S1 (control): a faulted stream swap keeps the prior stream.

    tmp+replace atomicity: the original is intact, the tmp is cleaned,
    the fault stays loud. Green on both revisions (the repaired tree
    additionally rolls back, which is a byte-identical no-op here).
    """
    shard = _resume_shard_setup(tmp_path, monkeypatch, pending=False)
    fired = _rollback_fault_stream_swap(
        monkeypatch, shard["report_jsonl_path"], "039 S1: stream swap fault"
    )
    console_output = StringIO()
    with pytest.raises(PublicationError, match="stream swap fault") as excinfo:
        _resume_run(shard, console_output)
    assert fired == [True]
    _publication_assert_runner_carrier(excinfo.value, raw=OSError, arm="no-pending")
    assert shard["report_jsonl_path"].read_bytes() == shard["prior_stream"]
    assert shard["results_path"].read_bytes() == _SHARD_PRIOR_SUMMARY
    assert list(tmp_path.glob("report.jsonl.tmp*")) == []
    assert "could not be restored" not in console_output.getvalue()


def test_resume_pending_stream_swap_failure_keeps_prior_stream(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """039 S1 (control): a faulted stream swap keeps priors (final arm)."""
    shard = _resume_shard_setup(tmp_path, monkeypatch, pending=True)
    fired = _rollback_fault_stream_swap(
        monkeypatch, shard["report_jsonl_path"], "039 S1: stream swap fault"
    )
    console_output = StringIO()
    with pytest.raises(PublicationError, match="stream swap fault") as excinfo:
        _resume_run(shard, console_output)
    assert fired == [True]
    _publication_assert_runner_carrier(excinfo.value, raw=OSError, arm="final-reports")
    assert shard["report_jsonl_path"].read_bytes() == shard["prior_stream"]
    assert shard["results_path"].read_bytes() == _SHARD_PRIOR_SUMMARY
    assert list(tmp_path.glob("report.jsonl.tmp*")) == []
    assert "could not be restored" not in console_output.getvalue()


def _publication_assert_durable_new_summary(results_path: Path) -> dict[str, Any]:
    """The post-commit secondary oracle: the NEW summary landed (039)."""
    payload = json.loads(results_path.read_bytes().decode("utf-8"))
    assert payload["summary"].get("old_tag") is None
    assert payload["summary"]["passed"] >= 1
    return payload


def test_resume_completed_quality_failure_after_commit_keeps_new_summary(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """039 Q1 (control): post-commit quality fault keeps the summary (OSError)."""
    shard = _resume_shard_setup(tmp_path, monkeypatch, pending=False)
    fired: list[bool] = []

    def _fault_quality(*args: object, **kwargs: object) -> None:
        del args, kwargs
        fired.append(True)
        raise OSError("039 Q1: quality write fault")

    monkeypatch.setattr(file_runner_mod, "write_quality_json_report", _fault_quality)
    console_output = StringIO()
    committed: list[bool] = []
    with pytest.raises(OSError, match="quality write fault") as excinfo:
        _resume_run(shard, console_output, on_summary_saved=lambda: committed.append(True))
    assert type(excinfo.value) is OSError
    assert fired == [True]
    _publication_assert_durable_new_summary(shard["results_path"])
    assert not (tmp_path / "quality.json").exists()
    assert committed == [True]


def test_resume_completed_quality_failure_propagates_typed_raw(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """039 Q1-FNF (control): a typed secondary fault propagates RAW (no wrap)."""
    shard = _resume_shard_setup(tmp_path, monkeypatch, pending=False)
    fired: list[bool] = []

    def _fault_quality(*args: object, **kwargs: object) -> None:
        del args, kwargs
        fired.append(True)
        raise FileNotFoundError("039 Q1-FNF: quality path fault")

    monkeypatch.setattr(file_runner_mod, "write_quality_json_report", _fault_quality)
    console_output = StringIO()
    with pytest.raises(FileNotFoundError, match="quality path fault") as excinfo:
        _resume_run(shard, console_output)
    assert type(excinfo.value) is FileNotFoundError
    assert fired == [True]
    _publication_assert_durable_new_summary(shard["results_path"])


def test_resume_completed_junit_failure_after_commit_keeps_new_summary(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """039 J1 (control): post-commit JUnit fault keeps the summary (OSError)."""
    shard = _resume_shard_setup(tmp_path, monkeypatch, pending=False)
    junit_path = tmp_path / "results.xml"
    fired: list[bool] = []

    def _fault_junit(*args: object, **kwargs: object) -> None:
        del args, kwargs
        fired.append(True)
        raise OSError("039 J1: junit write fault")

    monkeypatch.setattr(file_runner_mod, "write_junit_from_results_payload", _fault_junit)
    console_output = StringIO()
    committed: list[bool] = []
    with pytest.raises(OSError, match="junit write fault") as excinfo:
        run_isolated_pytest_units(
            shard["units"],
            shard["pytest_args"],
            timeout=12,
            state_file=shard["state_file"],
            policy_file=None,
            report_config=IsolatedReportConfig(
                "json",
                shard["results_path"],
                jsonl_path=shard["report_jsonl_path"],
                junit_path=junit_path,
            ),
            resume=True,
            stop_on_failure=False,
            console=Console(file=console_output, force_terminal=False),
            granularity="file",
            on_summary_saved=lambda: committed.append(True),
        )
    assert type(excinfo.value) is OSError
    assert fired == [True]
    _publication_assert_durable_new_summary(shard["results_path"])
    assert not junit_path.exists()
    assert committed == [True]


def test_resume_completed_junit_failure_propagates_typed_raw(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """039 J1-FNF (control): a typed JUnit fault propagates RAW (no wrap)."""
    shard = _resume_shard_setup(tmp_path, monkeypatch, pending=False)
    junit_path = tmp_path / "results.xml"
    fired: list[bool] = []

    def _fault_junit(*args: object, **kwargs: object) -> None:
        del args, kwargs
        fired.append(True)
        raise FileNotFoundError("039 J1-FNF: junit path fault")

    monkeypatch.setattr(file_runner_mod, "write_junit_from_results_payload", _fault_junit)
    console_output = StringIO()
    with pytest.raises(FileNotFoundError, match="junit path fault") as excinfo:
        run_isolated_pytest_units(
            shard["units"],
            shard["pytest_args"],
            timeout=12,
            state_file=shard["state_file"],
            policy_file=None,
            report_config=IsolatedReportConfig(
                "json",
                shard["results_path"],
                jsonl_path=shard["report_jsonl_path"],
                junit_path=junit_path,
            ),
            resume=True,
            stop_on_failure=False,
            console=Console(file=console_output, force_terminal=False),
            granularity="file",
        )
    assert type(excinfo.value) is FileNotFoundError
    assert fired == [True]
    _publication_assert_durable_new_summary(shard["results_path"])


def test_resume_pending_quality_failure_after_commit_keeps_new_summary(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """039 Q1 (control): post-commit quality fault keeps summary (final arm)."""
    shard = _resume_shard_setup(tmp_path, monkeypatch, pending=True)
    fired: list[bool] = []

    def _fault_quality(*args: object, **kwargs: object) -> None:
        del args, kwargs
        fired.append(True)
        raise OSError("039 Q1: quality write fault")

    monkeypatch.setattr(file_runner_mod, "write_quality_json_report", _fault_quality)
    console_output = StringIO()
    with pytest.raises(OSError, match="quality write fault") as excinfo:
        _resume_run(shard, console_output)
    assert type(excinfo.value) is OSError
    assert fired == [True]
    _publication_assert_durable_new_summary(shard["results_path"])


def test_resume_pending_quality_failure_propagates_typed_raw(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """039 Q1-FNF (control): a typed quality fault stays raw (final arm)."""
    shard = _resume_shard_setup(tmp_path, monkeypatch, pending=True)
    fired: list[bool] = []

    def _fault_quality(*args: object, **kwargs: object) -> None:
        del args, kwargs
        fired.append(True)
        raise FileNotFoundError("039 Q1-FNF: quality path fault")

    monkeypatch.setattr(file_runner_mod, "write_quality_json_report", _fault_quality)
    console_output = StringIO()
    with pytest.raises(FileNotFoundError, match="quality path fault") as excinfo:
        _resume_run(shard, console_output)
    assert type(excinfo.value) is FileNotFoundError
    assert fired == [True]
    _publication_assert_durable_new_summary(shard["results_path"])


def test_resume_pending_junit_failure_propagates_typed_raw(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """039 J1-FNF (control): a typed JUnit fault stays raw (final arm)."""
    shard = _resume_shard_setup(tmp_path, monkeypatch, pending=True)
    junit_path = tmp_path / "results.xml"
    fired: list[bool] = []

    def _fault_junit(*args: object, **kwargs: object) -> None:
        del args, kwargs
        fired.append(True)
        raise FileNotFoundError("039 J1-FNF: junit path fault")

    monkeypatch.setattr(file_runner_mod, "write_junit_from_results_payload", _fault_junit)
    console_output = StringIO()
    with pytest.raises(FileNotFoundError, match="junit path fault") as excinfo:
        run_isolated_pytest_units(
            shard["units"],
            shard["pytest_args"],
            timeout=12,
            state_file=shard["state_file"],
            policy_file=None,
            report_config=IsolatedReportConfig(
                "json",
                shard["results_path"],
                jsonl_path=shard["report_jsonl_path"],
                junit_path=junit_path,
            ),
            resume=True,
            stop_on_failure=False,
            console=Console(file=console_output, force_terminal=False),
            granularity="file",
        )
    assert type(excinfo.value) is FileNotFoundError
    assert fired == [True]
    _publication_assert_durable_new_summary(shard["results_path"])


def test_resume_pending_junit_failure_after_commit_keeps_new_summary(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """039 J1 (control): post-commit JUnit fault keeps summary (final arm)."""
    shard = _resume_shard_setup(tmp_path, monkeypatch, pending=True)
    junit_path = tmp_path / "results.xml"
    fired: list[bool] = []

    def _fault_junit(*args: object, **kwargs: object) -> None:
        del args, kwargs
        fired.append(True)
        raise OSError("039 J1: junit write fault")

    monkeypatch.setattr(file_runner_mod, "write_junit_from_results_payload", _fault_junit)
    console_output = StringIO()
    with pytest.raises(OSError, match="junit write fault") as excinfo:
        run_isolated_pytest_units(
            shard["units"],
            shard["pytest_args"],
            timeout=12,
            state_file=shard["state_file"],
            policy_file=None,
            report_config=IsolatedReportConfig(
                "json",
                shard["results_path"],
                jsonl_path=shard["report_jsonl_path"],
                junit_path=junit_path,
            ),
            resume=True,
            stop_on_failure=False,
            console=Console(file=console_output, force_terminal=False),
            granularity="file",
        )
    assert type(excinfo.value) is OSError
    assert fired == [True]
    _publication_assert_durable_new_summary(shard["results_path"])


def test_resume_completed_healthy_run_publishes_without_warnings(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """039 healthy (control): a clean resume publishes with no warnings."""
    shard = _resume_shard_setup(tmp_path, monkeypatch, pending=False)
    console_output = StringIO()
    exit_code = _resume_run(shard, console_output)
    assert exit_code == 0
    _publication_assert_durable_new_summary(shard["results_path"])
    assert shard["report_jsonl_path"].exists()
    assert shard["coverage_path"].exists()
    assert shard["provisioning_path"].exists()
    assert (tmp_path / "quality.json").exists()
    assert "Warning" not in console_output.getvalue()
    assert "could not be restored" not in console_output.getvalue()


def test_resume_pending_healthy_run_publishes_without_warnings(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """039 healthy (control): a clean pending resume publishes, no warnings."""
    shard = _resume_shard_setup(tmp_path, monkeypatch, pending=True)
    console_output = StringIO()
    exit_code = _resume_run(shard, console_output)
    assert exit_code == 0
    _publication_assert_durable_new_summary(shard["results_path"])
    assert shard["report_jsonl_path"].exists()
    assert shard["coverage_path"].exists()
    assert shard["provisioning_path"].exists()
    assert (tmp_path / "quality.json").exists()
    assert "Warning" not in console_output.getvalue()
    assert "could not be restored" not in console_output.getvalue()


def test_fresh_run_denied_summary_write_restores_post_reset_absence(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """039 fresh pin (RED): a fresh fault restores post-reset absence.

    Fresh runs reset priors before publishing, so there are no
    predecessors: a denied summary write leaves every publication
    output absent (the post-reset baseline), never a partial shard.
    """
    units = ["test_a.py"]
    pytest_args = ["--p11-module", "/tmp/module.so"]
    state_file = tmp_path / "state.json"
    results_path = tmp_path / "results.json"
    report_jsonl_path = tmp_path / "report.jsonl"

    def fake_run(
        cmd: list[str],
        *,
        env: dict[str, str] | None = None,
        timeout: int = 0,
    ) -> tuple[int, str, str]:
        del env, timeout
        _write_session_report(cmd, finish=0)
        return (0, "", "")

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)
    fired: list[bool] = []

    def _denied_summary(path: Path, *args: object, **kwargs: object) -> dict[str, Any]:
        del path, args, kwargs
        fired.append(True)
        raise PermissionError("039 fresh: denied summary write")

    monkeypatch.setattr(file_runner_mod, "write_isolated_json_report", _denied_summary)
    console_output = StringIO()
    with pytest.raises(PublicationError, match="denied summary write") as excinfo:
        run_isolated_pytest_units(
            units,
            pytest_args,
            timeout=12,
            state_file=state_file,
            policy_file=None,
            report_config=IsolatedReportConfig("json", results_path, jsonl_path=report_jsonl_path),
            resume=False,
            stop_on_failure=False,
            console=Console(file=console_output, force_terminal=False),
            granularity="file",
        )
    assert fired == [True]
    _publication_assert_runner_carrier(excinfo.value, raw=PermissionError, arm="final-reports")
    assert not results_path.exists()
    assert not report_jsonl_path.exists()
    assert not (tmp_path / "coverage.json").exists()
    assert not (tmp_path / "provisioning.json").exists()
    assert "could not be restored" not in console_output.getvalue()


def test_failed_publication_then_resume_executes_each_unit_once(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """039 exactly-once (control): rollback never strands completed state.

    A publication fault after execution still persists the completed
    units; the follow-up resume republishes from state without
    re-executing them. Green on both revisions.
    """
    units = ["test_a.py", "test_b.py"]
    pytest_args = ["--p11-module", "/tmp/module.so"]
    state_file = tmp_path / "state.json"
    results_path = tmp_path / "results.json"
    report_jsonl_path = tmp_path / "report.jsonl"
    save_run_state(
        state_file,
        FileRunState(
            units=units,
            fingerprint=build_state_fingerprint(units, pytest_args),
            results=[FileRunResult("test_a.py", "passed", 0, 0.1)],
        ),
    )
    _write_unit_report_record_cache(state_file, "test_a.py", _resume_new_unit_records("test_a.py"))
    executed: list[str] = []

    def fake_run(
        cmd: list[str],
        *,
        env: dict[str, str] | None = None,
        timeout: int = 0,
    ) -> tuple[int, str, str]:
        del env, timeout
        executed.append(cmd[3] if len(cmd) > 3 else "?")
        _write_session_report(cmd, finish=0)
        return (0, "", "")

    monkeypatch.setattr(file_runner_mod, "_run_subprocess_tee", fake_run)
    armed = {"on": True}
    real_summary = file_runner_mod.write_isolated_json_report

    def _denied_once(path: Path, *args: object, **kwargs: object) -> dict[str, Any]:
        if armed["on"]:
            armed["on"] = False
            raise PermissionError("039 exactly-once: first publication denied")
        return real_summary(path, *args, **kwargs)

    monkeypatch.setattr(file_runner_mod, "write_isolated_json_report", _denied_once)
    first_output = StringIO()
    with pytest.raises(PublicationError, match="first publication") as excinfo:
        run_isolated_pytest_units(
            units,
            pytest_args,
            timeout=12,
            state_file=state_file,
            policy_file=None,
            report_config=IsolatedReportConfig("json", results_path, jsonl_path=report_jsonl_path),
            resume=True,
            stop_on_failure=False,
            console=Console(file=first_output, force_terminal=False),
            granularity="file",
        )
    _publication_assert_runner_carrier(excinfo.value, raw=PermissionError, arm="final-reports")
    saved = load_run_state(state_file)
    assert saved is not None
    assert [result.target for result in saved.results] == ["test_a.py", "test_b.py"]
    first_run_executions = list(executed)
    assert first_run_executions != []
    second_output = StringIO()
    exit_code = run_isolated_pytest_units(
        units,
        pytest_args,
        timeout=12,
        state_file=state_file,
        policy_file=None,
        report_config=IsolatedReportConfig("json", results_path, jsonl_path=report_jsonl_path),
        resume=True,
        stop_on_failure=False,
        console=Console(file=second_output, force_terminal=False),
        granularity="file",
    )
    assert exit_code == 0
    assert executed == first_run_executions
    _publication_assert_durable_new_summary(results_path)
    assert report_jsonl_path.exists()


def test_resume_same_path_stream_and_summary_summary_wins(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """039 KX2 (control): report.jsonl as --output-file keeps the summary."""
    shard = _resume_shard_setup(tmp_path, monkeypatch, pending=False)
    shared = tmp_path / "shared.json"
    stream_calls: list[bool] = []
    summary_calls: list[bool] = []
    real_stream = file_runner_mod._write_report_jsonl_from_record_sources
    real_summary = file_runner_mod.write_isolated_json_report

    def _recording_stream(*args: object, **kwargs: object) -> bool:
        stream_calls.append(True)
        return real_stream(*args, **kwargs)  # type: ignore[arg-type]

    def _recording_summary(path: Path, *args: object, **kwargs: object) -> dict[str, Any]:
        summary_calls.append(True)
        return real_summary(path, *args, **kwargs)

    monkeypatch.setattr(
        file_runner_mod, "_write_report_jsonl_from_record_sources", _recording_stream
    )
    monkeypatch.setattr(file_runner_mod, "write_isolated_json_report", _recording_summary)
    console_output = StringIO()
    exit_code = run_isolated_pytest_units(
        shard["units"],
        shard["pytest_args"],
        timeout=12,
        state_file=shard["state_file"],
        policy_file=None,
        report_config=IsolatedReportConfig("json", shared, jsonl_path=shared),
        resume=True,
        stop_on_failure=False,
        console=Console(file=console_output, force_terminal=False),
        granularity="file",
    )
    assert exit_code == 0
    assert stream_calls == [True]
    assert summary_calls == [True]
    payload = json.loads(shared.read_bytes().decode("utf-8"))
    assert "summary" in payload and "units" in payload


def test_resume_summary_aliasing_coverage_summary_wins(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """039 KX2 (control): a summary aliasing coverage.json keeps the summary."""
    shard = _resume_shard_setup(tmp_path, monkeypatch, pending=True)
    alias_output = shard["coverage_path"]
    stream_calls: list[bool] = []
    summary_calls: list[bool] = []
    real_stream = file_runner_mod._write_report_jsonl_from_record_sources
    real_summary = file_runner_mod.write_isolated_json_report

    def _recording_stream(*args: object, **kwargs: object) -> bool:
        stream_calls.append(True)
        return real_stream(*args, **kwargs)  # type: ignore[arg-type]

    def _recording_summary(path: Path, *args: object, **kwargs: object) -> dict[str, Any]:
        summary_calls.append(True)
        return real_summary(path, *args, **kwargs)

    monkeypatch.setattr(
        file_runner_mod, "_write_report_jsonl_from_record_sources", _recording_stream
    )
    monkeypatch.setattr(file_runner_mod, "write_isolated_json_report", _recording_summary)
    console_output = StringIO()
    exit_code = run_isolated_pytest_units(
        shard["units"],
        shard["pytest_args"],
        timeout=12,
        state_file=shard["state_file"],
        policy_file=None,
        report_config=IsolatedReportConfig(
            "json", alias_output, jsonl_path=shard["report_jsonl_path"]
        ),
        resume=True,
        stop_on_failure=False,
        console=Console(file=console_output, force_terminal=False),
        granularity="file",
    )
    assert exit_code == 0
    assert stream_calls == [True]
    assert summary_calls == [True]
    payload = json.loads(alias_output.read_bytes().decode("utf-8"))
    assert "summary" in payload and "units" in payload
