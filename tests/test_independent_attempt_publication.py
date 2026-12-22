"""Publish real stock arithmetic-shaped artifacts without launching any child."""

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
    IndependentFileUnit,
    IndependentUnitDisposition,
    IsolatedReportConfig,
    _write_final_reports,
)
from pkcs11_check.core.independent_receipt_evidence import ReceiptWorkerBinding
from pkcs11_check.core.local_workers import Assignment, PreparedTarget, WorkUnit
from pkcs11_check.core.worker_observations import ClientModuleObservation, WorkerResourceObservation
from tests.test_independent_plan import _options
from tests.test_receipt_index import invoke, packet, sha
from tests.test_shard_plan import _build
from tests.test_shard_plan_merge import _merge_cli

_NODES = (
    "arithmetic/test_add.py::test_two_plus_three",
    "arithmetic/test_product.py::test_two_times_three",
)
_FILES = (
    "report.jsonl",
    "results.json",
    "outcomes.jsonl",
    "diagnostics.jsonl",
    se.RECEIPT_FILENAME,
)
_HEX = "a" * 64


@pytest.fixture(autouse=True)
def no_subprocess(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_args, **_kwargs):
        pytest.fail("pure report publication/merge must not launch a subprocess")

    monkeypatch.setattr(subprocess, "Popen", refuse)


def _setup(root: Path, mode: str, *, private_sources: bool = False):
    groups = tuple((n.partition("::")[0], (n,)) for n in _NODES)
    plan = _build(
        root / "plan",
        **_options(
            eligible=_NODES,
            selected=_NODES,
            admitted=_NODES,
            exclusions={},
            affinity_groups=groups,
            num_shards=1,
        ),
    )
    parent = root / "parent"
    parent.mkdir(mode=0o700)
    attempts = (
        ReceiptWorkerBinding("worker-a", 1, None),
        ReceiptWorkerBinding("worker-b", 2, None),
    )
    actual = (ReceiptWorkerBinding("worker-a", 1, 0), ReceiptWorkerBinding("worker-b", 2, 5))
    binding = se.ShardBinding(
        plan,
        0,
        "attempt-a",
        "resource-a",
        attempt_dir=parent,
        worker_bindings=attempts,
    )
    workers = (
        PreparedTarget("worker-a", "private-reservation-a", "private-generation-a"),
        PreparedTarget("worker-b", "private-reservation-b", "private-generation-b"),
    )
    resources = tuple(
        WorkerResourceObservation(
            w.worker_id,
            binding.attempt_id,
            slot_index=w.slot_index,
            raw_slot_id=w.raw_slot_id,
            interface="3.2",
            token_model=f"Arithmetic {i}",
            token_firmware=(0, i),
        )
        for i, w in enumerate(actual)
    )
    specs = tuple(IndependentFileUnit(root / "testcases" / f, ids, ids) for f, ids in groups)
    dispositions = []
    results = []
    report_records = {}
    detail = {}
    for i, unit in enumerate(specs):
        key = str(unit.source)
        unit.source.parent.mkdir(exist_ok=True, parents=True)
        unit.source.write_text("def test_identity():\n    assert 2 + 3 == 5\n")
        if mode == "absent":
            continue
        unknown = mode == "partial" and i == 1
        raw = 2 if unknown else int(mode == "finding" and i == 1)
        assignment = Assignment(WorkUnit(key), i, workers[i], i)
        dispositions.append(
            IndependentUnitDisposition(
                assignment,
                unit.portable_ids,
                "unconfirmed" if unknown else "verified",
                raw,
                None if unknown else _HEX,
                "not sealed" if unknown else None,
            )
        )
        results.append(
            FileRunResult(
                key,
                "failed" if raw else "passed",
                raw,
                0.1,
                completion_verified=not unknown,
            )
        )
        if unknown:
            report_records[key] = [_harness(key)]
            continue
        phase_records = [
            {"$report_type": "SessionStart"},
            *(
                {
                    "$report_type": "TestReport",
                    "nodeid": unit.display_ids[0],
                    "when": phase,
                    "outcome": "failed" if raw and phase == "call" else "passed",
                }
                for phase in ("setup", "call", "teardown")
            ),
            {"$report_type": "SessionFinish", "exitstatus": raw},
        ]
        report_records[key] = phase_records
        detail[key] = _build_detail_from_report_records(phase_records)
    scope = [str(x.source) for x in specs]
    if mode == "partial":
        marker = "<independent-workers>"
        scope.append(marker)
        report_records[marker] = [_harness(marker)]
        results.append(FileRunResult(marker, "failed", 1, 0.0, completion_verified=False))
    files = tuple(parent / name for name in _FILES)
    sources = parent
    if private_sources:
        (parent / "private").mkdir(mode=0o700)
        sources = parent / "private" / "parent"
        sources.mkdir(mode=0o700)
    with run_artifact_guard(*files):
        se.write_shard_receipt(files[-1], se.build_started_receipt(binding))
        if mode != "absent":
            state = FileRunState(
                scope, "arithmetic-only", results, report_records_by_unit=report_records
            )
            _write_final_reports(
                per_unit_details=detail,
                report_config=IsolatedReportConfig(
                    "json",
                    sources / "results.json",
                    jsonl_path=sources / "report.jsonl",
                ),
                state=state,
                state_file=parent / "state.json",
                collected_items=[
                    CollectedPytestItem(x.display_ids[0], str(x.source), []) for x in specs
                ],
                resume=False,
                executed_units=set(scope),
                provenance=None,
                parent_provenance_record={
                    "$report_type": "ProvenanceReport",
                    "framework": {"version": "0.4.0", "source": "installed"},
                },
                console=Console(quiet=True),
            )
    return (
        binding,
        files,
        dict(
            units=specs,
            prepared_targets=workers,
            worker_bindings=actual,
            local_module=ClientModuleObservation(unavailable_reason="unreadable"),
            resources=resources,
            dispositions=tuple(dispositions),
            observed_nodeids=None if mode == "absent" else _NODES,
            stock_exit_code={"healthy": 0, "finding": 1, "partial": 1, "absent": 2}[mode],
            cleanup_evidence="verified" if mode in {"healthy", "finding"} else "unknown",
        ),
    )


def _harness(node: str) -> dict[str, object]:
    return {
        "$report_type": "HarnessError",
        "nodeid": node,
        "outcome": "error",
        "completion_verified": False,
        "longrepr": "arithmetic handback incomplete",
    }


@pytest.mark.parametrize(
    ("mode", "merged_rc", "passes", "failures", "unaccounted"),
    [("healthy", 0, 2, 0, 0), ("finding", 1, 1, 1, 0), ("partial", 1, 1, 0, 1)],
)
def test_independent_publication_merges_exact_stock_parent_artifacts(
    tmp_path: Path,
    mode: str,
    merged_rc: int,
    passes: int,
    failures: int,
    unaccounted: int,
) -> None:
    binding, files, facts = _setup(tmp_path, mode)
    report, results, outcomes, diagnostics, receipt = files
    before_report = report.read_bytes()
    before_results = json.loads(results.read_bytes())
    assert before_results["summary"]["passed"] == passes
    assert before_results["summary"]["failed"] == failures
    with run_artifact_guard(*files):
        final = pub.finalize_independent_attempt(binding, **facts)
    assert se.load_shard_receipt(receipt) == final
    assert final.state == ("incomplete" if unaccounted else "completed")
    assert final.worker_exit_code == facts["stock_exit_code"]
    assert final.outcome_count == 2 - unaccounted
    assert final.unaccounted_nodeids == (_NODES[-1:] if unaccounted else ())
    assert final.artifact_sha256 == dict(
        report=sha(report),
        results=sha(results),
        outcomes=sha(outcomes),
        diagnostics=sha(diagnostics),
    )
    assert report.read_bytes() == before_report
    payload = json.loads(results.read_bytes())
    owners = payload.pop("independent_worker_units")
    assert payload == before_results
    assert owners == [
        {"nodeids": [node], "ordinal": i, "worker_id": f"worker-{alias}"}
        for i, (node, alias) in enumerate(zip(_NODES, "ab", strict=True))
    ]
    assert [json.loads(row) for row in outcomes.read_text().splitlines()] == [
        {"nodeid": n, "outcome": "failed" if failures and i == 1 else "passed"}
        for i, n in enumerate(_NODES[: 2 - unaccounted])
    ]
    diags = [json.loads(row) for row in diagnostics.read_text().splitlines()]
    assert sum(r["count"] for r in diags if r["kind"] == "harness" and r["outcome"] == "error") == (
        2 if unaccounted else 0
    )
    assert str(tmp_path) not in diagnostics.read_text()
    merged = invoke(
        tmp_path,
        [receipt.parent],
        index=packet(binding.plan, [receipt.parent]),
        code=merged_rc,
        flags=("--case-junit",),
    )
    assert merged["summary"]["passed"] == passes and merged["summary"]["failed"] == failures
    plan_block = merged["shards"]["plan"]
    advisory = plan_block["worker_comparison"]
    assert advisory["workers"] == 2 - unaccounted
    assert advisory["scope"] == "workers-with-verified-units"
    fields = advisory["fields"]
    assert fields["token_model"] == {
        "state": "unavailable" if unaccounted else "different",
        "known": 2 - unaccounted,
        "unknown": 0,
    }
    assert fields["token_firmware"] == fields["token_model"]
    assert fields["interface"]["state"] == ("unavailable" if unaccounted else "same")
    assert fields["provider_version"] == {
        "state": "unavailable",
        "known": 0,
        "unknown": 2 - unaccounted,
    }
    assert "Arithmetic" not in str(advisory) and "raw_slot_id" not in fields
    plan_row = plan_block["shards"][0]
    assert plan_row["included"] is True
    assert {node for unit in plan_row["worker_units"] for node in unit["nodeids"]} == set(
        _NODES[: 2 - unaccounted]
    )
    case_junit = ElementTree.parse(tmp_path / "merged" / "junit.xml")
    exact_cases = [
        node
        for node in case_junit.findall(".//testcase")
        if node.get("classname") == "pkcs11-check.cases"
    ]
    assert sorted(node.get("name") for node in exact_cases) == sorted(_NODES)
    by_name = {node.get("name"): node for node in exact_cases}
    if unaccounted:
        # The stock Case JUnit policy never credits a pass from an
        # incomplete shard, even when its sealed prefix is salvageable.
        assert all(node.find("error").get("type") == "unfinished" for node in exact_cases)
    elif failures:
        assert by_name[_NODES[1]].find("failure") is not None
        assert len(by_name[_NODES[0]]) == 0
    else:
        assert all(len(node) == 0 for node in exact_cases)


def test_independent_publication_with_no_observed_reports_is_receipt_only(tmp_path: Path) -> None:
    binding, files, facts = _setup(tmp_path, "absent")
    with run_artifact_guard(*files):
        terminal = pub.finalize_independent_attempt(binding, **facts)
    assert terminal.state == "incomplete" and terminal.worker_exit_code == 2
    assert terminal.observed_count is None and terminal.observed_digest is None
    assert terminal.unaccounted_nodeids == _NODES
    assert terminal.outcome_count == 0 and terminal.completion_evidence == "none"
    assert terminal.cleanup_evidence == "unknown"
    assert all(value is None for value in terminal.artifact_sha256.values())
    assert not any(path.exists() for path in files[:-1])
    index = tmp_path / "receipt-index.json"
    index.write_text(json.dumps(packet(binding.plan, [files[-1].parent])))
    merged = tmp_path / "merged"
    cli = _merge_cli(
        [
            str(files[-1].parent),
            "--plan",
            str(tmp_path / "plan"),
            "--expect-receipts",
            str(index),
            "--case-junit",
            "-o",
            str(merged),
        ]
    )
    # Stock merge may publish a disposition-only bundle and still preserve
    # the worker's infrastructure exit code; distinct from a refused input.
    assert cli.exit_code == 2, cli.output
    result = json.loads((merged / "results.json").read_bytes())
    row = result["shards"]["plan"]["shards"][0]
    assert row["exclusion_reason"] == "unbound-artifact" and row["included"] is False
    assert row["receipt_sha256"] == sha(files[-1])
    assert result["summary"]["incomplete"] is True


@pytest.mark.parametrize(
    "change",
    [
        "one-artifact-absent",
        "report-tail",
        "wrong-counts",
        "wrong-roster",
        "wrong-start",
        "clean-code-with-finding",
        "verified-cleanup-over-unknown",
        "already-projected",
    ],
)
def test_refused_independent_publication_keeps_original_started_and_no_ledgers(
    tmp_path: Path,
    change: str,
) -> None:
    mode = {"clean-code-with-finding": "finding", "verified-cleanup-over-unknown": "partial"}.get(
        change, "healthy"
    )
    binding, files, facts = _setup(tmp_path, mode)
    if change == "one-artifact-absent":
        files[0].unlink()
    elif change == "report-tail":
        with files[0].open("ab") as stream:
            stream.write(b"{unfinished\n")
    elif change == "wrong-counts":
        bad = json.loads(files[1].read_bytes())
        bad["summary"].update(passed=3, total=3)
        files[1].write_text(json.dumps(bad))
    elif change == "wrong-roster":
        facts["observed_nodeids"] = (_NODES[0], _NODES[0])
    elif change == "wrong-start":
        binding = replace(binding, resource_id="different-resource")
    elif change == "clean-code-with-finding":
        facts["stock_exit_code"] = 0
    elif change == "verified-cleanup-over-unknown":
        facts["cleanup_evidence"] = "verified"
    elif change == "already-projected":
        bad = json.loads(files[1].read_bytes())
        bad["independent_worker_units"] = []
        files[1].write_text(json.dumps(bad))
    originals = [p.read_bytes() if p.exists() else None for p in files]
    with run_artifact_guard(*files), pytest.raises(ValueError):
        pub.finalize_independent_attempt(binding, **facts)
    assert [p.read_bytes() if p.exists() else None for p in files] == originals
    assert se.load_shard_receipt(files[-1]).state == "started"


def test_failed_terminal_write_does_not_promote_started(tmp_path: Path, monkeypatch) -> None:
    binding, files, facts = _setup(tmp_path, "healthy")
    original = files[-1].read_bytes()

    def unavailable(*_args):
        raise OSError("ordinary storage refusal")

    monkeypatch.setattr(pub, "write_shard_receipt", unavailable)
    with run_artifact_guard(*files), pytest.raises(OSError):
        pub.finalize_independent_attempt(binding, **facts)
    assert files[-1].read_bytes() == original
    assert se.load_shard_receipt(files[-1]).state == "started"


def test_indexed_merge_refuses_bytes_changed_after_terminal_publication(tmp_path: Path) -> None:
    binding, files, facts = _setup(tmp_path, "healthy")
    with run_artifact_guard(*files):
        pub.finalize_independent_attempt(binding, **facts)
    sealed = packet(binding.plan, [files[-1].parent])
    with files[0].open("ab") as output:
        output.write(b"\n")
    invoke(tmp_path, [files[-1].parent], index=sealed, code=2, label="refusal")


def test_independent_publication_does_not_seal_if_artifact_reread_fails(
    tmp_path: Path, monkeypatch
):
    binding, files, facts = _setup(tmp_path, "healthy")
    original_started = files[-1].read_bytes()
    real = pub.shard_file_sha256

    def reread(path: Path):
        if path == files[2]:
            raise OSError("closed outcome ledger cannot be read back")
        return real(path)

    monkeypatch.setattr(pub, "shard_file_sha256", reread)
    with run_artifact_guard(*files), pytest.raises(OSError):
        pub.finalize_independent_attempt(binding, **facts)
    assert files[2].is_file()  # publication staged; no receipt blesses it
    assert files[-1].read_bytes() == original_started
    assert se.load_shard_receipt(files[-1]).state == "started"


def test_private_parent_publication_keeps_originals_and_merges_exact_bytes(tmp_path: Path):
    binding, files, facts = _setup(tmp_path, "healthy", private_sources=True)
    source = files[0].parent / "private" / "parent"
    originals = [(source / p.name).read_bytes() for p in files[:2]]
    assert not any(path.exists() for path in files[:-1])
    with run_artifact_guard(*files):
        final = pub.finalize_independent_attempt(binding, source_dir=source, **facts)
    assert final.state == "completed" and final.artifact_sha256["report"] == sha(files[0])
    assert files[0].read_bytes() == originals[0]
    assert [(source / p.name).read_bytes() for p in files[:2]] == originals
    assert not (source / se.RECEIPT_FILENAME).exists()
    merged = invoke(
        tmp_path,
        [files[-1].parent],
        index=packet(binding.plan, [files[-1].parent]),
        code=0,
        flags=("--case-junit",),
    )
    assert merged["summary"]["passed"] == 2 and merged["summary"]["incomplete"] is False


def test_invalid_private_parent_summary_never_exposes_public_artifacts(tmp_path: Path):
    binding, files, facts = _setup(tmp_path, "healthy", private_sources=True)
    source = files[0].parent / "private" / "parent"
    bad = json.loads((source / "results.json").read_bytes())
    bad["summary"].update(passed=3, total=3)
    (source / "results.json").write_text(json.dumps(bad))
    originals = [(source / p.name).read_bytes() for p in files[:2]]
    started = files[-1].read_bytes()
    with run_artifact_guard(*files), pytest.raises(ValueError, match="summary contradicts"):
        pub.finalize_independent_attempt(binding, source_dir=source, **facts)
    assert [(source / p.name).read_bytes() for p in files[:2]] == originals
    assert not any(path.exists() for path in files[:-1])
    assert files[-1].read_bytes() == started


def test_private_parent_requires_an_owned_private_directory(tmp_path: Path):
    binding, files, facts = _setup(tmp_path, "healthy", private_sources=True)
    source = files[0].parent / "private" / "parent"
    source.parent.chmod(0o750)
    started = files[-1].read_bytes()
    with run_artifact_guard(*files), pytest.raises(ValueError, match="owned and private"):
        pub.finalize_independent_attempt(binding, source_dir=source, **facts)
    assert not any(path.exists() for path in files[:-1])
    assert files[-1].read_bytes() == started
