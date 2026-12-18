"""Provider-free checks through the fresh characterization report command."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.core._jsonl_extract import postprocess_jsonl_to_unified
from pkcs11_check.core.merge import merge_shard_dirs
from tests.test_characterization_native_profile import (
    SECOND,
    capture,
    observation,
    phase,
    session,
    special,
)

_HIDDEN = "synthetic-private-marker"


def _cli(tmp_path: Path, *args: str | Path) -> subprocess.CompletedProcess[str]:
    checkout = Path(__file__).resolve().parents[1]
    return subprocess.run(
        [sys.executable, "-m", "pkcs11_check.report", "profile", *map(str, args)],
        cwd=tmp_path,
        env={
            **os.environ,
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONIOENCODING": "utf-8",
            "PYTHONPATH": str(checkout / "src"),
        },
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
    )


def _bucket(function: str, entries: int, by_ckr: dict[str, int]) -> dict[str, Any]:
    return {
        "calls": entries,
        "by_fn": {
            function: {
                "calls": entries,
                "by_rv": {ckr: {"name": _HIDDEN, "count": count} for ckr, count in by_ckr.items()},
            },
        },
    }


def _raw(tmp_path: Path) -> Path:
    return capture(
        tmp_path / "report.jsonl",
        session(phase("setup"), phase("call", facts=[observation()]), phase("teardown")),
    )


def _results(tmp_path: Path, filename: str = "results.json", **fields: Any) -> Path:
    path = tmp_path / filename
    payload = {"tool": "pkcs11-check", "kind": "test-run", "summary": {"passed": 1}, **fields}
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def test_native_exporter_counters_are_visible_without_pooling_or_fabricating_observations(
    tmp_path: Path,
) -> None:
    raw = capture(
        tmp_path / "report.jsonl",
        session(
            phase("setup"),
            phase("call", facts=[observation()]),
            phase("teardown"),
            {
                "$report_type": "CallCountersReport",
                "pid": 7,
                "probes_lost": 0,
                "total_calls": 7,
                "by_module": {
                    "alpha-" + _HIDDEN: {
                        "calls": 6,
                        "buckets": {
                            "test": _bucket("C_Digest", 3, {"0": 1, str(2**64 - 1): 1}),
                            "setup_teardown": _bucket("C_SessionCancel", 1, {"84": 1}),
                            "module_init": _bucket("C_Initialize", 1, {"0": 1}),
                            "session_provisioning": _bucket("C_" + _HIDDEN, 1, {}),
                        },
                    },
                    "beta-" + _HIDDEN: {
                        "calls": 1,
                        "buckets": {"test": _bucket("C_Digest", 1, {"0": 1})},
                    },
                },
            },
        ),
    )
    results = tmp_path / "results.json"
    native = postprocess_jsonl_to_unified(raw, results)
    assert native["call_counters"]["total_calls"] == 7

    other = capture(tmp_path / "other.jsonl", session(phase("call", "skipped")))
    zero = _results(
        tmp_path,
        "zero.json",
        call_counters={
            "total_calls": 0,
            "by_module": {"total_calls": 0, "by_module": {}},
            "complete": True,
            "probes_lost": 0,
        },
    )

    report = _cli(
        tmp_path,
        "--report",
        f"first={raw}",
        "--report",
        f"second={other}",
        "--results-json",
        f"first={results}",
        "--results-json",
        f"second={zero}",
        "--json",
    )
    assert report.returncode == 0, report.stderr
    assert _HIDDEN not in report.stdout + report.stderr
    data = json.loads(report.stdout)
    assert data["input_errors"] == []
    first = data["profiles"]["first"]["diagnostic_summary"]
    assert first["binding"] == "unverified"
    assert first["sha256"] == hashlib.sha256(results.read_bytes()).hexdigest()
    counter = first["call_counters"]
    assert counter["status"] == "complete"
    assert counter["reported_total_calls"] == 7
    assert counter["probes_lost"] == 0
    a, b = counter["modules"]
    assert a["module"] == 1 and a["entries"] == 6
    assert b["module"] == 2 and b["entries"] == 1
    assert a["buckets"]["test"]["functions"] == [
        {
            "function": "C_Digest",
            "entries": 3,
            "returned": 2,
            "no_recorded_return": 1,
            "by_ckr": {"0": 1, str(2**64 - 1): 1},
        }
    ]
    assert a["buckets"]["setup_teardown"]["functions"][0]["by_ckr"] == {"84": 1}
    assert a["buckets"]["module_init"]["functions"][0]["function"] == "C_Initialize"
    assert a["buckets"]["session_provisioning"]["unlisted_function_entries"] == 1
    assert b["buckets"]["test"]["functions"][0]["entries"] == 1
    second = data["profiles"]["second"]["diagnostic_summary"]["call_counters"]
    assert second["status"] == "complete" and second["reported_total_calls"] == 0
    assert second["modules"] == []
    assert len(data["matrix"]) == 1
    assert data["matrix"][0]["profiles"]["first"]["recorded"] == {"match": 1}
    assert data["matrix"][0]["profiles"]["second"] is None

    text = _cli(tmp_path, "--report", raw, "--results-json", results)
    assert text.returncode == 0, text.stderr
    assert _HIDDEN not in text.stdout + text.stderr
    assert "Native C-function counters (summary only; binding unverified)" in text.stdout
    assert "C_Digest: entries=3, returned=2, no recorded return=1" in text.stdout
    assert "C_SessionCancel: entries=1, returned=1, no recorded return=0" in text.stdout
    assert "CKR 0x54=1" in text.stdout
    assert "unlisted function entries=1" in text.stdout


@pytest.mark.parametrize(
    ("fields", "expected"),
    [
        ({}, "absent"),
        (
            {
                "call_counters": {
                    "total_calls": 0,
                    "by_module": {"total_calls": 0, "by_module": {}},
                    "complete": False,
                    "probes_lost": 0,
                    "unattributed_segments": [{"unit": _HIDDEN}],
                }
            },
            "incomplete",
        ),
        (
            {
                "call_counters": {
                    "total_calls": 0,
                    "by_module": {"total_calls": 0, "by_module": {}},
                }
            },
            "unknown",
        ),
        (
            {
                "call_counters": {
                    "total_calls": 0,
                    "by_module": {"total_calls": 0, "by_module": {}},
                    "probes_lost": 2,
                }
            },
            "incomplete",
        ),
        (
            {
                "call_counters": {
                    "total_calls": 1,
                    "by_bucket": {"test": _bucket("C_Digest", 1, {})},
                    "complete": False,
                    "probes_lost": 1,
                }
            },
            "incomplete",
        ),
    ],
)
def test_missing_unknown_and_incomplete_are_not_zero_or_success(
    tmp_path: Path,
    fields: dict[str, Any],
    expected: str,
) -> None:
    raw = _raw(tmp_path)
    results = _results(tmp_path, **fields)
    report = _cli(tmp_path, "--report", raw, "--results-json", results, "--json")
    assert report.returncode == 0, report.stderr
    assert _HIDDEN not in report.stdout + report.stderr
    summary = json.loads(report.stdout)["profiles"]["profile"]["diagnostic_summary"]
    counter = summary["call_counters"]
    assert counter["status"] == expected
    if expected == "absent":
        assert "reported_total_calls" not in counter
    elif "by_bucket" in fields["call_counters"]:
        assert counter["reported_total_calls"] == 1
        assert counter["modules"][0]["buckets"]["test"]["functions"][0]["no_recorded_return"] == 1
    else:
        assert counter["reported_total_calls"] == 0


@pytest.mark.parametrize(
    "counter",
    [
        None,
        {"total_calls": 1, "by_module": {"total_calls": 0, "by_module": {}}},
        {"total_calls": False, "by_module": {"total_calls": 0, "by_module": {}}},
        {"total_calls": 0, "by_module": {"total_calls": 0, "by_module": {}}, "complete": "true"},
        {
            "total_calls": 0,
            "by_module": {"total_calls": 0, "by_module": {}},
            "complete": True,
            "probes_lost": 2,
        },
        {"total_calls": 0, "by_module": {"total_calls": 0, "by_module": {}}, "by_bucket": {}},
        {"total_calls": 1, "by_bucket": {"test": _bucket("C_Digest", 1, {"0": 2})}},
        {"total_calls": 1, "by_bucket": {"test": _bucket("C_Digest", 1, {str(2**64): 1})}},
        {
            "total_calls": 0,
            "by_module": {"total_calls": 0, "by_module": {}},
            "complete": True,
            "lost_processes": [{"unit": _HIDDEN}],
        },
    ],
)
def test_invalid_counters_fail_without_erasing_raw_observations(
    tmp_path: Path,
    counter: object,
) -> None:
    raw = _raw(tmp_path)
    results = _results(tmp_path, call_counters=counter)
    report = _cli(tmp_path, "--report", raw, "--results-json", results, "--json")
    assert report.returncode == 2
    assert _HIDDEN not in report.stdout + report.stderr
    data = json.loads(report.stdout)
    summary = data["profiles"]["profile"]["diagnostic_summary"]
    assert summary["reported_summary"]["passed"] == 1
    assert summary["call_counters"] == {"status": "malformed"}
    assert data["input_errors"][0]["artifact"] == "results.json"
    assert "call_counters" in data["input_errors"][0]["error"]
    assert data["profiles"]["profile"]["attempts"][0]["collection"] == "passed"
    assert data["matrix"][0]["profiles"]["profile"]["recorded"] == {"match": 1}


def test_unsupplied_companion_does_not_infer_counters_from_raw_calls(tmp_path: Path) -> None:
    report = _cli(tmp_path, "--report", _raw(tmp_path), "--json")
    assert report.returncode == 0, report.stderr
    data = json.loads(report.stdout)
    assert "diagnostic_summary" not in data["profiles"]["profile"]
    assert data["matrix"][0]["profiles"]["profile"]["recorded"] == {"match": 1}


def test_native_shard_aggregate_reports_retained_calls_only(tmp_path: Path) -> None:
    first, second = tmp_path / "first", tmp_path / "second"
    first.mkdir()
    second.mkdir()
    one = capture(
        first / "report.jsonl",
        session(
            phase("setup"),
            phase("call", facts=[observation()]),
            phase("teardown"),
            special(
                "CallCountersReport",
                pid=7,
                probes_lost=0,
                total_calls=1,
                by_module={"": {"calls": 1, "buckets": {"test": _bucket("C_Digest", 1, {"0": 1})}}},
            ),
        ),
    )
    two = capture(
        second / "report.jsonl",
        [
            special("IsolatedUnitReport", target=SECOND, attempt=0),
            *session(phase("setup", node=SECOND), closed=False),
        ],
    )
    postprocess_jsonl_to_unified(one, first / "results.json")
    partial = postprocess_jsonl_to_unified(two, second / "results.json")
    assert partial["call_counters"]["complete"] is False
    merged = tmp_path / "merged"
    merge_shard_dirs([first, second], merged)

    report = _cli(
        tmp_path,
        "--report",
        merged / "report.jsonl",
        "--results-json",
        merged / "results.json",
        "--json",
    )
    assert report.returncode == 0, report.stderr
    data = json.loads(report.stdout)
    profile = data["profiles"]["profile"]
    assert profile["source"]["phase_binding"] == "call-only"
    summary = profile["diagnostic_summary"]
    assert summary["reported_merged"] is True
    assert summary["call_counters"]["status"] == "incomplete"
    assert summary["call_counters"]["reported_total_calls"] == 1
    assert data["matrix"][0]["profiles"]["profile"]["recorded"] == {"match": 1}
    assert data["matrix"][0]["profiles"]["profile"]["partial"] == 1
