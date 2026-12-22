"""Recorded independent planned parent; no helper or provider processes."""

from pathlib import Path
from unittest.mock import Mock

from rich.console import Console

from pkcs11_check.cli import _independent_plan_test as pilot
from pkcs11_check.core.shard_execution import RECEIPT_FILENAME, load_shard_receipt
from pkcs11_check.core.worker_config import parse_worker_config
from tests.test_independent_planned_admission import _prepared


def test_preparation_refusal_preserves_zero_observed_incomplete_attempt(
    tmp_path: Path, monkeypatch
) -> None:
    binding, root, package, data, files = _prepared(tmp_path)
    admission = pilot.freeze_independent_plan_admission(
        binding, root, package, data, public_files=files
    )
    module = tmp_path / "not-loaded"
    module.write_bytes(b"synthetic module identity")
    output = tmp_path / "new" / "results.json"
    workers = parse_worker_config('[[worker]]\nid="lab"\nslot=0\n')
    request = pilot.PlannedIndependentRequest(admission, module, output, workers, 2)

    def interrupted(*args, **kwargs):
        assert (output.parent / RECEIPT_FILENAME).is_file()
        assert load_shard_receipt(output.parent / RECEIPT_FILENAME).state == "started"
        raise ValueError("private synthetic provider diagnostic")

    preparation = Mock(side_effect=interrupted)
    execute = Mock()
    monkeypatch.setattr(pilot, "prepare_local_workers", preparation)
    monkeypatch.setattr(pilot, "run_independent_file_units", execute)
    assert pilot.run_planned_independent_test(request, Console()) == 2
    preparation.assert_called_once()
    execute.assert_not_called()
    terminal = load_shard_receipt(output.parent / RECEIPT_FILENAME)
    assert terminal.state == "incomplete" and terminal.cleanup_evidence == "unknown"
    assert terminal.observed_count is None and terminal.outcome_count == 0
    assert terminal.unaccounted_nodeids == tuple(sorted(binding.assignment.nodeids))
    assert terminal.worker_evidence is not None
    assert not terminal.worker_evidence.resources and not terminal.worker_evidence.units
    assert all(value is None for value in terminal.artifact_sha256.values())
    assert not output.exists()


def test_planned_cli_selects_distinct_independent_path(tmp_path: Path, monkeypatch) -> None:
    from typer.testing import CliRunner

    from pkcs11_check.cli.app import app
    from pkcs11_check.core import shard_execution
    from pkcs11_check.core._counters_durability import COUNTERS_FLUSH_K_ENV

    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv(COUNTERS_FLUSH_K_ENV, raising=False)
    (tmp_path / "pkcs11_check.toml").write_text('log_level="INFO"\n', encoding="utf-8")
    monkeypatch.setenv("P11TEST_DESTRUCTIVE", "false")
    binding, root, package, data, files = _prepared(tmp_path)
    admission = pilot.freeze_independent_plan_admission(
        binding, root, package, data, public_files=files
    )
    module = tmp_path / "not-loaded"
    module.write_bytes(b"synthetic module identity")
    config = tmp_path / "workers.toml"
    config.write_text('[[worker]]\nid="lab"\nslot=0\n', encoding="utf-8")
    config.chmod(0o600)
    output = tmp_path / "new" / "results.json"
    workers = parse_worker_config(config.read_text(encoding="utf-8"))
    gate = Mock(return_value=binding)
    prepare = Mock(
        return_value=pilot.PlannedIndependentRequest(admission, module, output, workers, 2)
    )
    execute = Mock(return_value=1)
    monkeypatch.setattr(shard_execution, "admit_shard_binding", gate)
    monkeypatch.setattr(pilot, "admit_planned_independent_test", prepare)
    monkeypatch.setattr(pilot, "run_planned_independent_test", execute)
    result = CliRunner().invoke(
        app,
        [
            "test",
            "--module",
            str(module),
            "--isolation",
            "file",
            "--worker-config",
            str(config),
            "--workers",
            "2",
            "--shard-plan",
            str(tmp_path / "plan"),
            "--shard-index",
            "1",
            "--shard-attempt-id",
            binding.attempt_id,
            "--shard-resource-id",
            binding.resource_id,
            "--output",
            "json",
            "--output-file",
            str(output),
        ],
    )
    assert result.exit_code == 1, result.output
    assert "one configured target runs serially" not in result.output
    gate.assert_called_once()
    prepare.assert_called_once()
    execute.assert_called_once()
    assert prepare.call_args.args[1] is binding
    assert not output.parent.exists()


def _record_positive_attempt(tmp_path: Path, monkeypatch, *, drift: bool):
    import re
    import subprocess

    import pytest

    from pkcs11_check.core._run_state import FileRunResult, FileRunState
    from pkcs11_check.core.collection import CollectedPytestItem, CollectionCompletion
    from pkcs11_check.core.file_runner import (
        IndependentUnitDisposition,
        _build_detail_from_report_records,
        _write_final_reports,
    )
    from pkcs11_check.core.independent_ordinary import confirm_independent_file_collection
    from pkcs11_check.core.local_workers import Assignment, ScheduleResult, WorkUnit
    from pkcs11_check.core.preflight import CapabilityManifest
    from pkcs11_check.core.target_runtime import (
        bind_request_module,
        private_target_request,
        seal_target,
    )
    from pkcs11_check.core.target_selection import SlotObservation, TokenInventory, resolve_target
    from pkcs11_check.core.worker_preparation import PreparedWorker

    def refuse_process(*a, **k):
        pytest.fail("Recorded arithmetic planned parent must not spawn a process")

    monkeypatch.setattr(subprocess, "Popen", refuse_process)
    binding, root, package, data, files = _prepared(tmp_path, shards=1)
    admission = pilot.freeze_independent_plan_admission(
        binding, root, package, data, public_files=files
    )
    module = tmp_path / "not-loaded"
    module.write_bytes(b"synthetic module identity")
    output = tmp_path / "new" / "results.json"
    records = parse_worker_config(
        '[[worker]]\nid="lab-a"\nslot=0\n[[worker]]\nid="lab-b"\nslot=1\n'
    )

    def fake_prepare(module_path, interface, environments, directory, *, timeout):
        assert timeout == 120
        started = load_shard_receipt(output.parent / RECEIPT_FILENAME)
        assert [x.worker_id for x in started.worker_evidence.bindings] == ["lab-a", "lab-b"]
        result = []
        inventory = TokenInventory(
            (SlotObservation(0, token="mock-a"), SlotObservation(4, token="mock-b"))
        )
        for config in environments:
            selector = config.spec.selector
            path = directory / (config.spec.id + ".json")
            path.write_bytes(b"not read by the fixture")
            observed = resolve_target(selector, inventory)
            request = bind_request_module(private_target_request(selector), module_path, interface)
            proof = seal_target(request, observed)
            manifest = CapabilityManifest(
                "ok",
                str(module_path),
                interface,
                "3.2",
                proof.slot_index,
                2,
                [],
                selected_slot_id=proof.raw_id,
                target_proof=proof,
            )
            result.append(PreparedWorker(config.spec.id, (request, proof), path, manifest, config))
        return tuple(result)

    def fake_confirm(
        root_path, paths, workers, *, bind_environment, collection_timeout, collection_cwd
    ):
        def collect(names, _args, *, env, timeout, cwd):
            assert cwd == collection_cwd == output.parent / "private/collection"
            assert not (cwd / "pkcs11_check.toml").exists()
            assert env["PKCS11_CHECK_DATA_DIR"] == str(data) and timeout == 120
            assert env["PYTHONSAFEPATH"] == "1"
            selected = [
                CollectedPytestItem(f"{Path(name).name}::test_case", name, []) for name in names
            ]
            return selected, [], CollectionCompletion(True, 2, 0, 2, 2, 2, 0, False)

        return confirm_independent_file_collection(
            root_path,
            paths,
            workers,
            collection=collect,
            bind_environment=bind_environment,
            collection_timeout=collection_timeout,
            collection_cwd=collection_cwd,
        )

    def fake_execute(units, workers, **kw):
        report_config = kw["report_config"]
        assert report_config.output_path.parent == output.parent / "private/parent"
        assert not output.exists()
        assert re.fullmatch(r"[0-9]{8}T[0-9]{12}Z-p[0-9]+-[0-9a-f]{8}", kw["accounting"].run_id)
        scope, results, phases, details = [], [], {}, {}
        for i, unit in enumerate(units):
            target = str(unit.source)
            scope.append(target)
            phases[target] = [
                {"$report_type": "SessionStart"},
                *(
                    {
                        "$report_type": "TestReport",
                        "nodeid": unit.display_ids[0],
                        "when": step,
                        "outcome": "passed",
                    }
                    for step in ("setup", "call", "teardown")
                ),
                {"$report_type": "SessionFinish", "exitstatus": 0},
            ]
            details[target] = _build_detail_from_report_records(phases[target])
            results.append(FileRunResult(target, "passed", 0, 0.1, completion_verified=True))
            kw["retain_disposition"](
                IndependentUnitDisposition(
                    Assignment(WorkUnit(target), i, workers[i].target, i),
                    unit.portable_ids,
                    "verified",
                    0,
                    "a" * 64,
                    None,
                )
            )
        _write_final_reports(
            per_unit_details=details,
            report_config=report_config,
            state=FileRunState(scope, "arithmetic", results, report_records_by_unit=phases),
            state_file=kw["state_file"],
            collected_items=[
                CollectedPytestItem(unit.display_ids[0], str(unit.source), []) for unit in units
            ],
            resume=False,
            executed_units=set(scope),
            provenance=None,
            parent_provenance_record={"$report_type": "ProvenanceReport"},
            console=Console(quiet=True),
        )
        if drift:
            (data / "arithmetic" / "records.json").write_text("[16]\n", encoding="utf-8")
        return 0, ScheduleResult(2, 2, 2, (), (), False)

    monkeypatch.setattr(pilot, "prepare_local_workers", fake_prepare)
    capability_gate = Mock()
    monkeypatch.setattr(pilot, "verify_worker_capabilities", capability_gate)
    monkeypatch.setattr(pilot, "confirm_independent_file_collection", fake_confirm)
    monkeypatch.setattr(pilot, "run_independent_file_units", fake_execute)
    request = pilot.PlannedIndependentRequest(admission, module, output, records, 2)
    return request, capability_gate


def test_planned_parent_stock_writer_to_exact_indexed_merge(tmp_path: Path, monkeypatch) -> None:
    from tests.test_receipt_index import invoke, packet

    request, capability = _record_positive_attempt(tmp_path, monkeypatch, drift=False)
    assert pilot.run_planned_independent_test(request, Console(quiet=True)) == 0
    capability.assert_called_once()
    assert (
        capability.call_args.kwargs["expected"].observed_flags == request.admission.expected_flags
    )
    result_dir = request.output.parent
    terminal = load_shard_receipt(result_dir / RECEIPT_FILENAME)
    assert terminal.state == "completed" and terminal.outcome_count == 2
    assert [row.raw_slot_id for row in terminal.worker_evidence.bindings] == [0, 4]
    plan = request.admission.binding.plan
    merged = invoke(
        tmp_path, [result_dir], index=packet(plan, [result_dir]), code=0, flags=("--case-junit",)
    )
    assert merged["summary"]["passed"] == 2
    assert merged["summary"]["incomplete"] is False


def test_planned_parent_invalid_closing_corpus_never_exposes_unbound_results(
    tmp_path: Path, monkeypatch
) -> None:
    import pytest

    request, _capability = _record_positive_attempt(tmp_path, monkeypatch, drift=True)
    with pytest.raises(ValueError, match="corpus"):
        pilot.run_planned_independent_test(request, Console(quiet=True))
    dir_ = request.output.parent
    assert load_shard_receipt(dir_ / RECEIPT_FILENAME).state == "started"
    assert (dir_ / "private/parent/results.json").is_file()
    assert not any(
        (dir_ / name).exists() for name in ("results.json", "report.jsonl", "outcomes.jsonl")
    )
