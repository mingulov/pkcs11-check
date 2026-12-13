"""One compliance report must not include another run's evidence."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.cli import compliance_cmd
from pkcs11_check.cli.app import app
from pkcs11_check.compliance_report import _called_functions_from_payload, _inventory_complete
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
    incomplete: bool = False,
    include_tests: bool = True,
    extra_units: list[dict[str, Any]] | None = None,
    kind: str = "test-run",
) -> dict[str, Any]:
    module = tmp_path / "offline.so"
    module.touch()
    monkeypatch.setattr(
        compliance_cmd,
        "_run_isolated",
        lambda *a, **k: {"interface_version": "3.2", "mechanisms": {}},
    )
    unit: dict[str, Any] = {
        "target": _DIGEST.split("::")[0],
        "status": outcome,
        "returncode": 1,
        "duration_s": 0.1,
        "counts": counts,
        "compliance_notes": [_note(_DIGEST)],
    }
    if include_tests:
        unit["tests"] = [{"nodeid": _DIGEST, "outcome": outcome}]
    payload: dict[str, Any] = {
        "tool": "pkcs11-check",
        "kind": kind,
        "contract_version": "1",
        "summary": {"total": 1, "incomplete": incomplete},
        "units": [unit, *(extra_units or [])],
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


_OTHER_DIGEST = _ROOT + "test_digest.py::TestDigestProperties::test_unrecorded"


def _fn_mismatch_for(report: dict[str, Any], node: str) -> bool:
    return any(
        entry.get("kind") == "inconsistent_function_report_record" and entry.get("nodeid") == node
        for entry in report["artifact_mismatches"]
    )


def _crashed_sign_unit(**extra: Any) -> dict[str, Any]:
    unit: dict[str, Any] = {
        "target": _SIGN.split("::")[0],
        "status": "crashed",
        "returncode": 1,
        "duration_s": 0.1,
        "counts": {"crashed": 1},
        "tests": [{"nodeid": _SIGN, "outcome": "crashed"}],
        "compliance_notes": [_note(_SIGN)],
    }
    unit.update(extra)
    return unit


def _sign_failure_record() -> dict[str, Any]:
    record = _trace_record_fns(_SIGN, "call", "failed", ["C_Sign"])
    record["user_properties"].append(
        [
            "pkcs11_compliance_notes",
            [
                {
                    "nodeid": _SIGN,
                    "description": "crashed-session observation",
                    "level": "vendor",
                }
            ],
        ]
    )
    return record


def test_incomplete_summary_keeps_traced_function_evidence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Codex S15 round 3: a completed C_Digest session emitted coverage
    # (inventory only C_Digest), then a crashed session logged a C_Sign
    # failure without a CoverageReport, so the run reads incomplete.
    # An incomplete inventory cannot prove C_Sign was never called, so
    # the function gate must not discard the crashed session's evidence.
    report = _read_records(
        tmp_path,
        monkeypatch,
        outcome="failed",
        counts={"failed": 1},
        records=[
            _trace_record(_DIGEST, "call", "failed", "C_Digest"),
            _sign_failure_record(),
        ],
        called=("C_Digest", "C_GetInfo"),
        incomplete=True,
        extra_units=[_crashed_sign_unit()],
    )
    assert report["functions"]["C_Digest"]["failed"] == 1
    assert report["functions"]["C_Sign"]["failed"] == 1
    descriptions = [n.get("description") for n in report["compliance_notes"]]
    assert "crashed-session observation" in descriptions
    assert not _fn_mismatch_for(report, _SIGN)


def test_unit_incomplete_flag_also_keeps_traced_function_evidence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Completeness is derived from the summary's own fields (the same
    # signals run_is_incomplete reads), not only the top-level flag:
    # an incomplete unit makes the run inventory incomplete.
    report = _read_records(
        tmp_path,
        monkeypatch,
        outcome="failed",
        counts={"failed": 1},
        records=[_sign_failure_record()],
        called=("C_Digest", "C_GetInfo"),
        extra_units=[_crashed_sign_unit(incomplete=True)],
    )
    assert report["functions"]["C_Sign"]["failed"] == 1
    assert not _fn_mismatch_for(report, _SIGN)


def test_unrecorded_node_in_fully_tallied_file_keeps_file_association(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Codex S15 round 4: a fully tallied batch of one file must not make
    # the reader treat the whole file as enumerated. Disjoint same-file
    # shard merges are supported (core/merge.py), and a second batch's
    # genuine trace for a node legitimately omitted from tests[] keeps
    # the historical file association instead of being refused.
    report = _read_records(
        tmp_path,
        monkeypatch,
        outcome="failed",
        counts={"failed": 1},
        records=[_trace_record(_OTHER_DIGEST, "call", "failed", "C_Digest")],
        called=("C_Digest", "C_GetInfo"),
    )
    assert report["functions"]["C_Digest"]["failed"] == 1
    assert not any(
        entry.get("kind") == "foreign_report_record" and entry.get("nodeid") == _OTHER_DIGEST
        for entry in report["artifact_mismatches"]
    )


def test_unrecorded_node_in_aggregate_file_keeps_file_association(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Control: a per-file aggregate unit (no recorded test rows) also
    # keeps the historical file association for a same-file record.
    report = _read_records(
        tmp_path,
        monkeypatch,
        outcome="failed",
        counts={"failed": 1},
        records=[_trace_record(_OTHER_DIGEST, "call", "failed", "C_Digest")],
        called=("C_Digest", "C_GetInfo"),
        include_tests=False,
    )
    assert report["functions"]["C_Digest"]["failed"] == 1


def test_two_call_records_keep_historical_outcome_treatment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Known limitation, pinned (Codex S15 round 3 (b)): the outcome
    # refusal applies only when the sidecar holds a single call record
    # for the node. With two call records the historical treatment
    # keeps both (the counter merges them under the strongest outcome);
    # the summary carries no per-attempt outcome authority to do better.
    report = _read_records(
        tmp_path,
        monkeypatch,
        outcome="failed",
        counts={"failed": 1},
        records=[
            _trace_record(_DIGEST, "call", "failed", "C_Digest"),
            _trace_record(_DIGEST, "call", "passed", "C_Sign"),
        ],
        called=("C_Digest", "C_Sign", "C_GetInfo"),
    )
    assert report["functions"]["C_Digest"]["failed"] == 1
    assert report["functions"]["C_Sign"]["failed"] == 1
    assert report["functions"]["C_Sign"]["passed"] == 0
    assert not any(
        entry.get("kind") == "contradictory_report_record"
        for entry in report["artifact_mismatches"]
    )


def test_unrecorded_pass_in_untallied_file_keeps_association(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Writers list only non-passing tests, so a genuine passing
    # same-file record (its nodeid unrecorded) keeps the historical
    # file association.
    report = _read_records(
        tmp_path,
        monkeypatch,
        outcome="failed",
        counts={"failed": 1, "passed": 1},
        records=[
            _trace_record(_DIGEST, "call", "failed", "C_Digest"),
            _trace_record(_OTHER_DIGEST, "call", "passed", "C_Digest"),
        ],
        called=("C_Digest", "C_GetInfo"),
    )
    assert report["functions"]["C_Digest"]["failed"] == 1
    assert report["functions"]["C_Digest"]["passed"] == 1


def test_non_test_run_summary_with_units_keeps_historical_matching(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Codex S15 round 3 (c): association enforcement requires a
    # test-run summary with recorded units. A non-test-run summary
    # that still carries units is not enforced -- pinned so the
    # changelog carve-out stays exact.
    report = _read_records(
        tmp_path,
        monkeypatch,
        outcome="failed",
        counts={"failed": 1},
        records=[_trace_record(_SIGN, "call", "failed", "C_Sign")],
        called=("C_Digest", "C_GetInfo"),
        kind="partial-run",
    )
    assert report["functions"]["C_Sign"]["failed"] == 1


def test_inventory_completeness_data_shapes() -> None:
    # The completeness signal mirrors run_is_incomplete: summary flag,
    # crash/timeout scalars, and per-unit signals all read incomplete.
    assert _inventory_complete({"incomplete": False}, [{"status": "passed"}])
    assert _inventory_complete({}, [])
    assert _inventory_complete(None, [])
    assert not _inventory_complete({"incomplete": True}, [])
    assert not _inventory_complete({"crash_limited": 1}, [])
    assert not _inventory_complete({"timeout": 2}, [])
    assert not _inventory_complete({}, [{"incomplete": True}])
    assert not _inventory_complete({}, [{"status": "timeout"}])
    assert not _inventory_complete({}, [{"completion_verified": False}])
    assert _inventory_complete({}, [{"completion_verified": True}, {"status": "passed"}])
    assert not _inventory_complete({"crash_limited": "unreadable"}, [])


_SLOT_RNG = _ROOT + "test_slot.py::TestSessionManagement::test_generate_random_different_each_time"
_SLOT_MECHANISMS = _ROOT + "test_slot.py::TestMechanismDiscovery::test_slot_has_mechanisms"


def test_merged_disjoint_batches_credit_unrecorded_passing_trace(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Durable regression for Codex S15 round 4: two disjoint batches of
    # the same file merge through the production reducer. Batch 1 holds
    # a fully tallied RNG failure; batch 2 holds a passing mechanism
    # test whose node is legitimately omitted from tests[]. The merged
    # report must credit the mechanism trace (C_GetMechanismList PASS),
    # not refuse it as foreign.
    from pkcs11_check.core.merge import merge_results_payloads

    module = tmp_path / "offline.so"
    module.touch()
    monkeypatch.setattr(
        compliance_cmd,
        "_run_isolated",
        lambda *a, **k: {"interface_version": "3.2", "mechanisms": {}},
    )
    batch_rng: dict[str, Any] = {
        "tool": "pkcs11-check",
        "kind": "test-run",
        "contract_version": "1",
        "summary": {"failed": 1, "total": 1, "incomplete": False},
        "units": [
            {
                "target": _SLOT_RNG,
                "status": "failed",
                "returncode": 1,
                "duration_s": 0.1,
                "counts": {"failed": 1},
                "tests": [{"nodeid": _SLOT_RNG, "outcome": "failed"}],
            }
        ],
    }
    batch_mech: dict[str, Any] = {
        "tool": "pkcs11-check",
        "kind": "test-run",
        "contract_version": "1",
        "summary": {"passed": 1, "total": 1, "incomplete": False},
        "units": [
            {
                "target": _SLOT_MECHANISMS,
                "status": "passed",
                "returncode": 0,
                "duration_s": 0.1,
                "counts": {"passed": 1},
            }
        ],
    }
    called = ("C_GenerateRandom", "C_GetMechanismList", "C_GetInfo")
    merged = merge_results_payloads([batch_rng, batch_mech], coverage=_coverage_for(called))
    before = tmp_path / "before.json"
    before.write_text(json.dumps(merged), encoding="utf-8")
    records = [
        _trace_record(_SLOT_RNG, "call", "failed", "C_GenerateRandom"),
        _trace_record(_SLOT_MECHANISMS, "call", "passed", "C_GetMechanismList"),
    ]
    (tmp_path / "report.jsonl").write_text(
        "".join(json.dumps(record) + "\n" for record in records), encoding="utf-8"
    )
    result = PlainCliRunner().invoke(
        app, ["compliance-report", "--module", str(module), "--results", str(before)]
    )
    assert result.exit_code == 0, result.output
    report = json.loads(result.stdout)
    assert report["functions"]["C_GetMechanismList"]["passed"] == 1
    assert report["functions"]["C_GetMechanismList"]["status"] == "PASS"
    assert not any(
        entry.get("kind") == "foreign_report_record" and entry.get("nodeid") == _SLOT_MECHANISMS
        for entry in report["artifact_mismatches"]
    )


def _separator_alias(nodeid: str) -> str:
    file_part, sep, selector = nodeid.partition("::")
    return file_part.replace("/", "\\") + sep + selector


def test_call_contradicting_failed_summary_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Control for the separator-alias test below: a sole passing call
    # record against a fully accounted failed summary is refused when
    # the nodeid spelling matches exactly.
    report = _read_records(
        tmp_path,
        monkeypatch,
        outcome="failed",
        counts={"failed": 1},
        records=[_trace_record(_DIGEST, "call", "passed", "C_Digest")],
    )
    assert report["functions"]["C_Digest"]["passed"] == 0
    assert report["functions"]["C_Digest"]["failed"] == 0
    assert report["functions"]["C_Digest"]["status"] == "NOT_TESTED"
    assert any(
        entry.get("kind") == "contradictory_report_record" and entry.get("nodeid") == _DIGEST
        for entry in report["artifact_mismatches"]
    )


def test_separator_alias_contradicting_summary_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Codex S77 round 1 (F3): membership folds backslashes in the file
    # portion, so a separator-only alias passes membership; the outcome
    # lookup must fold the same way, refusing the contradictory record
    # exactly like the same-spelling record instead of a false PASS.
    alias = _separator_alias(_DIGEST)
    assert alias != _DIGEST
    report = _read_records(
        tmp_path,
        monkeypatch,
        outcome="failed",
        counts={"failed": 1},
        records=[_trace_record(alias, "call", "passed", "C_Digest")],
    )
    assert report["functions"]["C_Digest"]["passed"] == 0
    assert report["functions"]["C_Digest"]["failed"] == 0
    assert report["functions"]["C_Digest"]["status"] == "NOT_TESTED"
    assert any(
        entry.get("kind") == "contradictory_report_record" and entry.get("nodeid") == alias
        for entry in report["artifact_mismatches"]
    )


def test_path_association_fold_shapes() -> None:
    # Guards for the F3/F8 folding helper: either separator spelling
    # matches, the selector is never rewritten, suffix matching keeps
    # its "/" boundary, and non-matches stay non-matches.
    from pkcs11_check.compliance_report import _path_associated

    knowns = frozenset({"a/b/test_x.py::test_t"})
    assert _path_associated("a\\b\\test_x.py::test_t", knowns)
    assert _path_associated("a/b/test_x.py::test_t", frozenset({"a\\b\\test_x.py::test_t"}))
    assert _path_associated("src/tree/a/b/test_x.py::test_t", knowns)
    assert not _path_associated("a/b/test_ckr_x.py::test_t", frozenset({"a/b/test_x.py::test_t"}))
    assert not _path_associated("", knowns)
    assert not _path_associated("a/b/test_x.py::test_t", frozenset())


def test_path_association_reuses_folded_inventory() -> None:
    # Codex S77 round 1 (F8): the folded inventory must be built once
    # per knowns set, not rebuilt on every lookup.
    from pkcs11_check.compliance_report import _folded_knowns, _path_associated

    knowns = frozenset(f"tests/test_{index}.py::test_x" for index in range(100))
    _folded_knowns.cache_clear()
    assert _path_associated("tests/test_3.py::test_x", knowns)
    assert not _path_associated("tests/test_other.py::test_x", knowns)
    info = _folded_knowns.cache_info()
    assert info.misses == 1
    assert info.hits >= 1


def test_alias_call_pass_with_teardown_fail_reduces_to_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Codex S77 round 2 (F3): phase reduction must fold the same way
    # refusal does. A passing call with a digest trace plus a failing
    # teardown under a separator-only alias is one logical node with
    # outcome error, not a passing node plus an untraced error.
    alias = _separator_alias(_DIGEST)
    assert alias != _DIGEST
    report = _read_records(
        tmp_path,
        monkeypatch,
        outcome="error",
        counts={"error": 1},
        records=[
            _trace_record(_DIGEST, "call", "passed", "C_Digest"),
            _trace_record(alias, "teardown", "failed"),
        ],
    )
    assert report["functions"]["C_Digest"]["error"] == 1
    assert report["functions"]["C_Digest"]["passed"] == 0
    assert report["functions"]["C_Digest"]["tests"] == 1
    assert report["functions"]["C_Digest"]["status"] == "ERROR"


def test_path_association_suffix_and_miss_large_inventory() -> None:
    # Codex S77 round 2 (F8): suffix and miss lookups must stay correct
    # on a large inventory (indexed, not a per-lookup linear scan).
    from pkcs11_check.compliance_report import _path_associated

    knowns = frozenset(f"src/pkg/test_{index}.py::test_x" for index in range(2000))
    assert _path_associated("src/pkg/test_5.py::test_x", knowns)
    assert _path_associated("checkout/src/pkg/test_5.py::test_x", knowns)
    assert _path_associated("test_5.py::test_x", knowns)
    assert _path_associated("src\\pkg\\test_5.py::test_x", knowns)
    assert _path_associated("checkout\\src/pkg\\test_5.py::test_x", knowns)
    assert not _path_associated("src/pkg/test_other.py::test_x", knowns)
    assert not _path_associated("test_other.py::test_x", knowns)
    assert not _path_associated("src/pkg/test_5.py::test_other", knowns)
    assert not _path_associated("src/pkg/test_5.py_extra::test_x", knowns)
    assert not _path_associated("", knowns)


def test_path_association_suffix_index_is_cached() -> None:
    # Codex S77 round 2 (F8): the suffix index must be built once per
    # knowns set, so suffix and miss lookups stay near O(depth).
    from pkcs11_check.compliance_report import _path_associated, _suffixes_of_knowns

    knowns = frozenset(f"src/pkg/test_{index}.py::test_x" for index in range(2000))
    _suffixes_of_knowns.cache_clear()
    assert _path_associated("test_7.py::test_x", knowns)
    assert not _path_associated("test_other.py::test_x", knowns)
    info = _suffixes_of_knowns.cache_info()
    assert info.misses == 1
    assert info.hits >= 1
