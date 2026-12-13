"""One compliance report must not include another run's evidence."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.cli import compliance_cmd
from pkcs11_check.cli.app import app
from pkcs11_check.compliance_report import _called_functions_from_payload
from tests._plain_cli_runner import PlainCliRunner

_ROOT = "src/pkcs11_check/testcases/"
_DIGEST = _ROOT + "test_digest.py::TestDigestProperties::test_sha256_empty_data"
_SIGN = _ROOT + "test_sign.py::TestRSASignature::test_rsa_pkcs_sign_verify"


def _note(node: str) -> dict[str, str]:
    return {"nodeid": node, "description": "saved observation", "level": "vendor"}


def _coverage(fn: str, info_count: int) -> dict[str, Any]:
    counts = {fn: 1, "C_GetInfo": info_count}
    return {
        "function_coverage": {
            "available": 3,
            "called": 2,
            "called_names": sorted(counts),
            "called_counts": counts,
            "uncalled_names": sorted({"C_Digest", "C_Sign"} - counts.keys()),
        }
    }


def _read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, log: str = "", coverage: bool = False
) -> dict[str, Any]:
    module = tmp_path / "offline.so"
    module.touch()
    monkeypatch.setattr(
        compliance_cmd,
        "_run_isolated",
        lambda *a, **k: {"interface_version": "3.2", "mechanisms": {}},
    )
    before = tmp_path / "before.json"
    unit = {
        "target": _DIGEST.split("::")[0],
        "status": "failed",
        "returncode": 1,
        "duration_s": 0.1,
        "counts": {"failed": 1},
        "tests": [{"nodeid": _DIGEST, "outcome": "failed"}],
        "compliance_notes": [_note(_DIGEST)],
    }
    payload = {
        "tool": "pkcs11-check",
        "kind": "test-run",
        "contract_version": "1",
        "summary": {"failed": 1, "total": 1, "incomplete": False},
        "coverage": _coverage("C_Digest", 1),
        "units": [unit],
    }
    before.write_text(json.dumps(payload), encoding="utf-8")
    if coverage:
        (tmp_path / "coverage.json").write_text(
            json.dumps(_coverage("C_Sign", 4)), encoding="utf-8"
        )
    if log:
        node, fn = (_DIGEST, "C_Digest") if log == "matching" else (_SIGN, "C_Sign")
        record: dict[str, Any] = {
            "$report_type": "TestReport",
            "nodeid": node,
            "when": "call",
            "outcome": "failed" if log == "matching" else "skipped",
            "user_properties": [
                ["pkcs11_rv_trace", [{"fn": fn, "rv": 0}]],
                ["pkcs11_compliance_notes", [_note(node)]],
            ],
        }
        if log != "matching":
            record["wasxfail"] = "expected deviation"
        (tmp_path / "report.jsonl").write_text(json.dumps(record) + "\n", encoding="utf-8")
    result = PlainCliRunner().invoke(
        app, ["compliance-report", "--module", str(module), "--results", str(before)]
    )
    assert result.exit_code == 0, result.output
    return json.loads(result.stdout)


def _trace_record(node: str, when: str, outcome: str, fn: str | None = None) -> dict[str, Any]:
    record: dict[str, Any] = {
        "$report_type": "TestReport",
        "nodeid": node,
        "when": when,
        "outcome": outcome,
        "user_properties": [],
    }
    if fn is not None:
        record["user_properties"] = [["pkcs11_rv_trace", [{"fn": fn, "rv": 0}]]]
    return record


def _coverage_for(called: tuple[str, ...]) -> dict[str, Any]:
    counts = {fn: 1 for fn in called}
    return {
        "function_coverage": {
            "available": len(called),
            "called": len(called),
            "called_names": sorted(counts),
            "called_counts": counts,
            "uncalled_names": [],
        }
    }


def _read_records(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    outcome: str,
    counts: dict[str, int],
    records: list[dict[str, Any]],
    called: tuple[str, ...] | None = ("C_Digest", "C_Sign", "C_GetInfo"),
) -> dict[str, Any]:
    module = tmp_path / "offline.so"
    module.touch()
    monkeypatch.setattr(
        compliance_cmd,
        "_run_isolated",
        lambda *a, **k: {"interface_version": "3.2", "mechanisms": {}},
    )
    unit = {
        "target": _DIGEST.split("::")[0],
        "status": outcome,
        "returncode": 1,
        "duration_s": 0.1,
        "counts": counts,
        "tests": [{"nodeid": _DIGEST, "outcome": outcome}],
        "compliance_notes": [_note(_DIGEST)],
    }
    payload: dict[str, Any] = {
        "tool": "pkcs11-check",
        "kind": "test-run",
        "contract_version": "1",
        "summary": {"total": 1, "incomplete": False},
        "units": [unit],
    }
    if called is not None:
        payload["coverage"] = _coverage_for(called)
    before = tmp_path / "before.json"
    before.write_text(json.dumps(payload), encoding="utf-8")
    (tmp_path / "report.jsonl").write_text(
        "".join(json.dumps(record) + "\n" for record in records), encoding="utf-8"
    )
    result = PlainCliRunner().invoke(
        app, ["compliance-report", "--module", str(module), "--results", str(before)]
    )
    assert result.exit_code == 0, result.output
    return json.loads(result.stdout)


def test_disjoint_log_cannot_supply_a_function_outcome(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    report = _read(tmp_path, monkeypatch, log="foreign")
    assert report["functions"]["C_Sign"]["xfailed"] == 0
    assert report["functions"]["C_Sign"]["tests"] == 0


def test_disjoint_log_cannot_supply_notes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    report = _read(tmp_path, monkeypatch, log="foreign")
    ids = [n.get("nodeid") for n in report["compliance_notes"]]
    foreign = ids.count(_SIGN)
    assert foreign == 0
    assert ids.count(_DIGEST) == 1


def test_embedded_count_wins_over_a_contradictory_sibling(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    report = _read(tmp_path, monkeypatch, coverage=True)
    assert report["functions"]["C_GetInfo"]["tests"] == 1
    assert report["functions"]["C_Sign"]["tests"] == 0


def test_matching_log_supplies_trace_and_deduplicates_notes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    report = _read(tmp_path, monkeypatch, log="matching")
    assert report["functions"]["C_Digest"]["failed"] == 1
    assert report["functions"]["C_Digest"]["status"] == "FAIL"
    assert [n.get("nodeid") for n in report["compliance_notes"]].count(_DIGEST) == 1


def test_passing_call_with_failing_teardown_keeps_its_trace(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    report = _read_records(
        tmp_path,
        monkeypatch,
        outcome="error",
        counts={"error": 1},
        records=[
            _trace_record(_DIGEST, "call", "passed", "C_Digest"),
            _trace_record(_DIGEST, "teardown", "failed"),
        ],
    )
    assert report["functions"]["C_Digest"]["error"] == 1
    assert report["functions"]["C_Digest"]["tests"] == 1


def test_call_contradicting_summary_without_teardown_evidence_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    report = _read_records(
        tmp_path,
        monkeypatch,
        outcome="error",
        counts={"error": 1},
        records=[_trace_record(_DIGEST, "call", "passed", "C_Digest")],
    )
    # The refused trace credits no outcome; embedded coverage alone shows
    # the function was called in this run, with no pass/fail verdict.
    assert report["functions"]["C_Digest"]["error"] == 0
    assert report["functions"]["C_Digest"]["failed"] == 0
    assert report["functions"]["C_Digest"]["passed"] == 0
    assert report["functions"]["C_Digest"]["status"] == "NOT_TESTED"


def test_independent_sessions_do_not_merge_function_outcomes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    report = _read_records(
        tmp_path,
        monkeypatch,
        outcome="failed",
        counts={"failed": 1},
        records=[
            {"$report_type": "SessionStart"},
            _trace_record(_DIGEST, "call", "failed", "C_Digest"),
            {"$report_type": "SessionStart"},
            _trace_record(_DIGEST, "call", "passed", "C_Sign"),
        ],
    )
    assert report["functions"]["C_Digest"]["failed"] == 1
    assert report["functions"]["C_Digest"]["passed"] == 0
    assert report["functions"]["C_Sign"]["passed"] == 1
    assert report["functions"]["C_Sign"]["failed"] == 0
    assert report["functions"]["C_Sign"]["tests"] == 1


def _trace_record_fns(node: str, when: str, outcome: str, fns: list[str]) -> dict[str, Any]:
    return {
        "$report_type": "TestReport",
        "nodeid": node,
        "when": when,
        "outcome": outcome,
        "user_properties": [["pkcs11_rv_trace", [{"fn": fn, "rv": 0} for fn in fns]]],
    }


def _fn_mismatch(report: dict[str, Any]) -> bool:
    return any(
        entry.get("kind") == "inconsistent_function_report_record"
        and entry.get("nodeid") == _DIGEST
        for entry in report["artifact_mismatches"]
    )


def test_same_node_foreign_function_is_refused_and_recorded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Codex S15 round 2: same node, same outcome (failed), but the trace
    # credits C_Sign while the summary's embedded coverage says this run
    # only called C_Digest/C_GetInfo. The function must not be credited.
    report = _read_records(
        tmp_path,
        monkeypatch,
        outcome="failed",
        counts={"failed": 1},
        records=[_trace_record(_DIGEST, "call", "failed", "C_Sign")],
        called=("C_Digest", "C_GetInfo"),
    )
    assert report["functions"]["C_Sign"]["failed"] == 0
    assert report["functions"]["C_Sign"]["tests"] == 0
    assert _fn_mismatch(report)


def test_mixed_record_keeps_consistent_function_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    report = _read_records(
        tmp_path,
        monkeypatch,
        outcome="failed",
        counts={"failed": 1},
        records=[_trace_record_fns(_DIGEST, "call", "failed", ["C_Digest", "C_Sign"])],
        called=("C_Digest", "C_GetInfo"),
    )
    assert report["functions"]["C_Digest"]["failed"] == 1
    assert report["functions"]["C_Sign"]["failed"] == 0
    assert report["functions"]["C_Sign"]["tests"] == 0
    assert _fn_mismatch(report)


def test_purely_inconsistent_record_supplies_no_notes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    record = _trace_record_fns(_DIGEST, "call", "failed", ["C_Sign"])
    record["user_properties"].append(
        [
            "pkcs11_compliance_notes",
            [{"nodeid": _DIGEST, "description": "foreign observation", "level": "vendor"}],
        ]
    )
    report = _read_records(
        tmp_path,
        monkeypatch,
        outcome="failed",
        counts={"failed": 1},
        records=[record],
        called=("C_Digest", "C_GetInfo"),
    )
    descriptions = [n.get("description") for n in report["compliance_notes"]]
    assert "foreign observation" not in descriptions
    assert descriptions.count("saved observation") == 1
    assert _fn_mismatch(report)


def test_without_embedded_coverage_function_gate_stays_membership_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Known limitation, pinned: a summary with no embedded coverage carries
    # no called-function set, so same-node/same-outcome evidence keeps the
    # historical membership-only treatment.
    report = _read_records(
        tmp_path,
        monkeypatch,
        outcome="failed",
        counts={"failed": 1},
        records=[_trace_record(_DIGEST, "call", "failed", "C_Sign")],
        called=None,
    )
    assert report["functions"]["C_Sign"]["failed"] == 1
    assert not _fn_mismatch(report)


def test_function_called_elsewhere_in_run_stays_aggregate_consistent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Known limitation, pinned: the embedded called set is run-aggregate,
    # not per-node. A function called by other nodes in this run cannot be
    # distinguished from one called by this node.
    report = _read_records(
        tmp_path,
        monkeypatch,
        outcome="failed",
        counts={"failed": 1},
        records=[_trace_record(_DIGEST, "call", "failed", "C_Sign")],
        called=("C_Sign", "C_GetInfo"),
    )
    assert report["functions"]["C_Sign"]["failed"] == 1
    assert not _fn_mismatch(report)


def test_called_functions_gate_data_shapes() -> None:
    # Gate-active shapes carry a called set (possibly empty); shapes
    # without called data return None and stay membership-only.
    assert _called_functions_from_payload(None) is None
    assert _called_functions_from_payload({}) is None
    assert (
        _called_functions_from_payload(
            {"coverage": {"function_coverage": {"uncalled_names": ["C_Sign"]}}}
        )
        is None
    )
    assert (
        _called_functions_from_payload(
            {"coverage": {"function_coverage": {"called_names": [], "called_counts": {}}}}
        )
        == frozenset()
    )
    assert _called_functions_from_payload(
        {
            "coverage": {
                "function_coverage": {
                    "called_names": ["C_Digest"],
                    "ok_counts": {"C_GetInfo": 3},
                    "bootstrap_counts": {"C_Initialize": 1},
                }
            }
        }
    ) == frozenset({"C_Digest", "C_GetInfo", "C_Initialize"})


def test_counts_without_a_trace_are_not_a_success(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    report = _read(tmp_path, monkeypatch)
    assert report["functions"]["C_Digest"]["passed"] == 0
    assert report["functions"]["C_Sign"]["tests"] == 0
    assert [n.get("nodeid") for n in report["compliance_notes"]].count(_DIGEST) == 1
