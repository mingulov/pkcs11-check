"""Publish closed stock-shaped arithmetic vector artifacts, without a child."""

from __future__ import annotations

import json
import subprocess
from dataclasses import replace
from pathlib import Path
from xml.etree import ElementTree

import pytest
from rich.console import Console

from pkcs11_check.core import independent_attempt_publication as pub
from pkcs11_check.core import shard_execution as se
from pkcs11_check.core._report_records import _build_detail_from_report_records
from pkcs11_check.core._run_guard import run_artifact_guard
from pkcs11_check.core.collection import CollectedPytestItem
from pkcs11_check.core.file_runner import (
    FileRunResult,
    FileRunState,
    IndependentUnitDisposition,
    IsolatedReportConfig,
    _write_final_reports,
)
from pkcs11_check.core.independent_receipt_evidence import ReceiptWorkerBinding
from pkcs11_check.core.independent_vector_evidence import VectorBatchReport
from pkcs11_check.core.local_workers import Assignment, PreparedTarget, WorkUnit
from pkcs11_check.core.vector_coverage import EVIDENCE
from pkcs11_check.core.vector_partition import vector_id
from pkcs11_check.core.worker_observations import ClientModuleObservation, WorkerResourceObservation
from tests.test_independent_attempt_publication import _harness
from tests.test_independent_vector_scope import scenario as scenario
from tests.test_receipt_index import invoke, packet, sha

_ALIASES = ("one", "two")
_LEAVES = (
    "report.jsonl",
    "results.json",
    "outcomes.jsonl",
    "diagnostics.jsonl",
    se.RECEIPT_FILENAME,
)


@pytest.fixture(autouse=True)
def no_subprocess(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_args, **_kwargs):
        pytest.fail("pure vector receipt publication may not launch any subprocess")

    monkeypatch.setattr(subprocess, "Popen", refuse)


def _records(batch, finding):
    records = [{"$report_type": "SessionStart"}]
    for node in batch.display_ids:
        for phase in ("setup", "call", "teardown"):
            records.append(
                {
                    "$report_type": "TestReport",
                    "nodeid": node,
                    "when": phase,
                    "outcome": "failed" if finding and phase == "call" else "passed",
                    "duration": 0.001,
                    "user_properties": [
                        [
                            EVIDENCE,
                            {
                                "schema": 1,
                                "id": vector_id(node),
                                "stage": "attempted" if finding else "checked",
                                "reason": None,
                            },
                        ]
                    ]
                    if phase == "call"
                    else [],
                }
            )
    records.append({"$report_type": "SessionFinish", "exitstatus": int(finding)})
    return records


def _setup(scenario, tmp_path: Path, mode: str):
    directory = tmp_path / "attempt"
    directory.mkdir(mode=0o700)
    private = directory / "private"
    private.mkdir(mode=0o700)
    sources = private / "parent"
    sources.mkdir(mode=0o700)
    paths = tuple(directory / leaf for leaf in _LEAVES)
    booked = tuple(ReceiptWorkerBinding(alias, i, None) for i, alias in enumerate(_ALIASES))
    final = tuple(replace(worker, raw_slot_id=4 * i) for i, worker in enumerate(booked))
    binding = replace(scenario.binding, attempt_dir=directory, worker_bindings=booked)
    batches = replace(scenario, binding=binding).freeze()
    assert batches[0].source == batches[1].source
    assert len(batches[0].display_ids) == len(batches[1].display_ids) == 2
    workers = tuple(
        PreparedTarget(alias, f"toy-reservation-{i}", f"toy-generation-{i}")
        for i, alias in enumerate(_ALIASES)
    )
    resources = tuple(
        WorkerResourceObservation(
            worker.worker_id,
            binding.attempt_id,
            slot_index=worker.slot_index,
            raw_slot_id=worker.raw_slot_id,
        )
        for worker in final
    )
    scheduled = tuple(
        WorkUnit(batch.key, (worker.alias,)) for batch, worker in zip(batches, workers, strict=True)
    )
    scope = [work.key for work in scheduled]
    report_records, details = {}, {}
    observations, dispositions, results = [], [], []
    for i, batch in enumerate(batches):
        if mode == "absent":
            continue
        unknown = mode == "partial" and i == 1
        finding = mode == "finding" and i == 1
        raw = 2 if unknown else int(finding)
        assignment = Assignment(scheduled[i], i, workers[i], i)
        dispositions.append(
            IndependentUnitDisposition(
                assignment,
                batch.portable_ids,
                "unconfirmed" if unknown else "verified",
                raw,
                None if unknown else "e" * 64,
                "unconfirmed" if unknown else None,
            )
        )
        results.append(
            FileRunResult(
                batch.key,
                "failed" if raw else "passed",
                raw,
                0.003,
                completion_verified=not unknown,
            )
        )
        if unknown:
            report_records[batch.key] = [_harness(batch.key)]
            continue
        records = _records(batch, finding)
        unit_dir = private / f"unit-arithmetic-{i}"
        unit_dir.mkdir(mode=0o700)
        verified = unit_dir / "verified"
        verified.mkdir(mode=0o700)
        retained = verified / "report.jsonl"
        _write_rows(retained, records)
        _write_object(
            unit_dir / "issue.json",
            {"issue": i, "unit": i, "worker": workers[i].alias, "unit_key": batch.key},
        )
        _write_object(
            unit_dir / "verdict.json",
            {
                "status": "verified",
                "raw_code": raw,
                "reason": None,
                "target_observation_sha256": "e" * 64,
                "report_sha256": sha(retained),
            },
        )
        observations.append(VectorBatchReport(assignment, raw, retained))
        report_records[batch.key] = records
        details[batch.key] = _build_detail_from_report_records(records)
    if mode == "partial":
        marker = "<independent-workers>"
        scope.append(marker)
        report_records[marker] = [_harness(marker)]
        results.append(FileRunResult(marker, "failed", 1, 0.0, completion_verified=False))
    with run_artifact_guard(*paths):
        se.write_shard_receipt(paths[-1], se.build_started_receipt(binding))
        if mode != "absent":
            _write_final_reports(
                per_unit_details=details,
                report_config=IsolatedReportConfig(
                    "json",
                    sources / "results.json",
                    jsonl_path=sources / "report.jsonl",
                ),
                state=FileRunState(
                    scope,
                    "synthetic arithmetic vector",
                    results,
                    report_records_by_unit=report_records,
                ),
                state_file=private / "state.json",
                collected_items=[
                    CollectedPytestItem(node, str(batch.source), [])
                    for batch in batches
                    for node in batch.display_ids
                ],
                resume=False,
                executed_units=set(scope),
                provenance=None,
                parent_provenance_record=None,
                console=Console(quiet=True),
            )
    return (
        binding,
        paths,
        {
            "batches": batches,
            "reports": tuple(reversed(observations)),
            "root": scenario.root,
            "scheduled": scheduled,
            "prepared_targets": workers,
            "worker_bindings": final,
            "local_module": ClientModuleObservation(unavailable_reason="unreadable"),
            "resources": resources,
            "dispositions": tuple(dispositions),
            "observed_nodeids": None if mode == "absent" else binding.assignment.nodeids,
            "stock_exit_code": {"healthy": 0, "finding": 1, "partial": 1, "absent": 2}[mode],
            "cleanup_evidence": "unknown" if mode in {"absent", "partial"} else "verified",
            "source_dir": sources,
        },
    )


def _rows(path):
    return [json.loads(row) for row in path.read_bytes().splitlines()]


def _write_rows(path, rows):
    path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")


def _write_object(path, row):
    path.write_text(json.dumps(row, sort_keys=True) + "\n", encoding="utf-8")


@pytest.mark.parametrize("mode", ["healthy", "finding", "partial"])
def test_vector_publication_exact_stock_indexed_merge(scenario, tmp_path, mode):
    binding, paths, facts = _setup(scenario, tmp_path, mode)
    original_report = facts["source_dir"] / "report.jsonl"
    original_results = facts["source_dir"] / "results.json"
    frozen_report, frozen_results = original_report.read_bytes(), original_results.read_bytes()
    markers = [row for row in _rows(original_report) if row["$report_type"] == "IsolatedUnitReport"]
    assert {row["target"] for row in markers} == (
        {batch.key for batch in facts["batches"]}
        | ({"<independent-workers>"} if mode == "partial" else set())
    )
    assert all(row["attempt"] == 0 for row in markers)
    originals = {report.records: report.records.read_bytes() for report in facts["reports"]}
    with run_artifact_guard(*paths):
        result = pub.finalize_independent_vector_attempt(binding, **facts)
    assert {path: path.read_bytes() for path in originals} == originals
    assert se.load_shard_receipt(paths[-1]) == result
    assert result.state == ("incomplete" if mode == "partial" else "completed")
    assert result.worker_exit_code == facts["stock_exit_code"]
    assert result.cleanup_evidence == facts["cleanup_evidence"]
    assert result.artifact_sha256 == dict(
        zip(
            ("report", "results", "outcomes", "diagnostics"),
            map(sha, paths[:4]),
            strict=True,
        )
    )
    assert paths[0].read_bytes() == original_report.read_bytes() == frozen_report
    assert original_results.read_bytes() == frozen_results
    ledger = {row["nodeid"]: row["outcome"] for row in _rows(paths[2])}
    batch_a, batch_b = facts["batches"]
    expected = dict.fromkeys(batch_a.portable_ids, "passed")
    if mode != "partial":
        expected.update(
            dict.fromkeys(batch_b.portable_ids, "failed" if mode == "finding" else "passed")
        )
    assert ledger == expected
    assert result.unaccounted_nodeids == tuple(
        sorted(set(binding.assignment.nodeids) - ledger.keys())
    )
    assert str(tmp_path) not in paths[2].read_text() + paths[3].read_text()

    index = packet(binding.plan, [paths[-1].parent])
    index["shards"].append(dict(shard_id=1, attempt_id=None, resource_id=None, receipt_sha256=None))
    sealed = paths[-1].read_bytes()
    merged = invoke(tmp_path, [paths[-1].parent], index=index, code=1, flags=("--case-junit",))
    plan = merged["shards"]["plan"]
    assert plan["missing_shard_ids"] == [1] and plan["shards"][0]["included"]
    count = merged["summary"]
    assert count["passed"] == list(expected.values()).count("passed")
    assert count["failed"] == list(expected.values()).count("failed")
    assert plan["vector_coverage"]["positive_checks"] == (
        count["passed"] if mode != "partial" else 0
    )
    units = plan["shards"][0]["worker_units"]
    assert {row["worker_id"]: set(row["nodeids"]) for row in units} == {
        "one": set(batch_a.portable_ids),
        "two": set() if mode == "partial" else set(batch_b.portable_ids),
    }
    cells = {
        row.attrib["name"]: row
        for row in ElementTree.parse(tmp_path / "merged/junit.xml").findall(".//testcase")
        if row.get("classname") == "pkcs11-check.cases"
    }
    assert set(cells) == set(binding.plan.admitted)
    assert {node for node, row in cells.items() if not len(row)} == (
        {node for node, outcome in expected.items() if outcome == "passed"}
        if mode != "partial"
        else set()
    )
    assert {node for node, row in cells.items() if row.find("failure") is not None} == {
        node for node, outcome in expected.items() if outcome == "failed"
    }
    assert paths[-1].read_bytes() == sealed


@pytest.mark.parametrize(
    "change", ["swap-marker", "omit-marker", "rebind-witness", "omit-witness", "different-effect"]
)
def test_vector_publication_refuses_before_copying_unreconciled_canonical(
    scenario, tmp_path, change
):
    binding, paths, facts = _setup(
        scenario, tmp_path, "finding" if change == "different-effect" else "healthy"
    )
    original_started = paths[-1].read_bytes()
    original_report = facts["source_dir"] / "report.jsonl"
    original_results = facts["source_dir"] / "results.json"
    rows = _rows(original_report)
    first, second = facts["batches"]
    if change == "swap-marker":
        swap = {first.key: second.key, second.key: first.key}
        for row in rows:
            if row["$report_type"] == "IsolatedUnitReport":
                row["target"] = swap[row["target"]]
    elif change == "omit-marker":
        rows = [
            r
            for r in rows
            if not (r["$report_type"] == "IsolatedUnitReport" and r["target"] == first.key)
        ]
    else:
        needle = second.display_ids[0] if change == "different-effect" else first.display_ids[0]
        call = next(r for r in rows if r.get("nodeid") == needle and r.get("when") == "call")
        if change == "omit-witness":
            call["user_properties"] = []
        elif change == "rebind-witness":
            call["user_properties"][0][1]["id"] = vector_id(second.display_ids[0])
        else:
            assert call["outcome"] == "failed"
            # Independent, stock-valid witnesses with the same case vote are
            # still different observations (attempted vs actually checked).
            call["user_properties"][0][1]["stage"] = "checked"
    _write_rows(original_report, rows)
    originals = original_report.read_bytes(), original_results.read_bytes()
    refusal = {
        "swap-marker": "Canonical case does not match the stocked vector batch marker",
        "omit-marker": "Canonical case does not match the stocked vector batch marker",
        "rebind-witness": "invalid vector effect identity or schema",
        "omit-witness": "expected exactly one vector effect witness",
        "different-effect": "Canonical vector evidence disagrees with verified batch reports",
    }
    with run_artifact_guard(*paths), pytest.raises(ValueError, match=refusal[change]):
        pub.finalize_independent_vector_attempt(binding, **facts)
    assert paths[-1].read_bytes() == original_started
    assert se.load_shard_receipt(paths[-1]).state == "started"
    assert not any(path.exists() for path in paths[:4])
    assert (original_report.read_bytes(), original_results.read_bytes()) == originals


def test_vector_publication_absent_generation_cannot_invent_case_evidence(scenario, tmp_path):
    binding, paths, facts = _setup(scenario, tmp_path, "absent")
    with run_artifact_guard(*paths):
        receipt = pub.finalize_independent_vector_attempt(binding, **facts)
    assert receipt.state == "incomplete" and receipt.worker_exit_code == 2
    assert receipt.cleanup_evidence == "unknown" and receipt.outcome_count == 0
    assert receipt.unaccounted_nodeids == tuple(sorted(binding.assignment.nodeids))
    assert receipt.artifact_sha256 == dict.fromkeys(
        ("report", "results", "outcomes", "diagnostics")
    )
    assert not any(path.exists() for path in paths[:4])
    assert se.load_shard_receipt(paths[-1]) == receipt


@pytest.mark.parametrize(
    "change",
    [
        "tuple",
        "foreign",
        "swapped-paths",
        "swapped-tickets",
        "symlink",
        "sha",
        "bool-issue",
        "bool-exit",
    ],
)
def test_vector_publication_rejects_unbound_retained_report_identification(
    scenario, tmp_path, change
):
    binding, paths, facts = _setup(scenario, tmp_path, "healthy")
    started = paths[-1].read_bytes()
    reports = facts["reports"]
    first, second = sorted(reports, key=lambda report: report.assignment.unit_index)
    first_unit, second_unit = first.records.parent.parent, second.records.parent.parent
    if change == "tuple":
        facts["reports"] = (replace(first, records=tuple(_rows(first.records))), second)
    elif change == "foreign":
        copy = tmp_path / "elsewhere" / "unit-copy"
        copy.mkdir(mode=0o700, parents=True)
        (copy / "verified").mkdir(mode=0o700)
        retained = copy / "verified" / "report.jsonl"
        retained.write_bytes(first.records.read_bytes())
        for leaf in ("issue.json", "verdict.json"):
            (copy / leaf).write_bytes((first_unit / leaf).read_bytes())
        facts["reports"] = (replace(first, records=retained), second)
    elif change == "swapped-paths":
        facts["reports"] = (
            replace(first, records=second.records),
            replace(second, records=first.records),
        )
    elif change == "swapped-tickets":
        for leaf in ("issue.json", "verdict.json"):
            f, s = first_unit / leaf, second_unit / leaf
            previous_first, previous_second = f.read_bytes(), s.read_bytes()
            f.write_bytes(previous_second)
            s.write_bytes(previous_first)
    elif change == "symlink":
        same_bytes = first.records.with_name("same-arithmetic.jsonl")
        first.records.rename(same_bytes)
        first.records.symlink_to(same_bytes.name)
    else:
        sidecar = first_unit / ("issue.json" if change == "bool-issue" else "verdict.json")
        data = json.loads(sidecar.read_bytes())
        if change == "sha":
            data["report_sha256"] = "0" * 64
        elif change == "bool-issue":
            data["issue"] = False  # False must not alias stock issue ordinal zero.
        else:
            data["raw_code"] = False
        _write_object(sidecar, data)
    with run_artifact_guard(*paths), pytest.raises(ValueError, match="retained vector"):
        pub.finalize_independent_vector_attempt(binding, **facts)
    assert paths[-1].read_bytes() == started
    assert not any(path.exists() for path in paths[:4])


def test_vector_publication_rechecks_original_report_after_reconciliation(
    scenario, tmp_path, monkeypatch
):
    from pkcs11_check.core import independent_vector_evidence as evidence

    binding, paths, facts = _setup(scenario, tmp_path, "healthy")
    started = paths[-1].read_bytes()
    check = evidence.project_independent_vector_attempt

    def restaged_after_projection(*args, **kwargs):
        original = check(*args, **kwargs)
        report = facts["reports"][0].records
        with report.open("ab") as stream:
            stream.write(b"\n")  # Same audited votes; different original report generation.
        verdict = report.parent.parent / "verdict.json"
        data = json.loads(verdict.read_bytes())
        data["report_sha256"] = sha(report)
        _write_object(verdict, data)
        return original

    monkeypatch.setattr(evidence, "project_independent_vector_attempt", restaged_after_projection)
    with run_artifact_guard(*paths), pytest.raises(ValueError, match="retained vector"):
        pub.finalize_independent_vector_attempt(binding, **facts)
    assert paths[-1].read_bytes() == started
    assert not any(path.exists() for path in paths[:4])
