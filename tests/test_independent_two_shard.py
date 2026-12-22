"""One stock plan and two logical attempts; all five child handbacks are recorded arithmetic."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
from dataclasses import replace
from pathlib import Path
from xml.etree import ElementTree

import pytest
from rich.console import Console

from pkcs11_check import provenance
from pkcs11_check.cli import _independent_plan_test as pilot
from pkcs11_check.core import file_runner
from pkcs11_check.core._counters_durability import register_worker
from pkcs11_check.core.cleanup_evidence import cleanup_sidecar_for
from pkcs11_check.core.collection import CollectedPytestItem, CollectionCompletion
from pkcs11_check.core.collection_identity import collection_identity_v2, isolation_policy_sha256
from pkcs11_check.core.independent_ordinary import confirm_independent_file_collection
from pkcs11_check.core.preflight import CapabilityManifest, capability_identity_v1
from pkcs11_check.core.private_target_attestation import publish_target_attestation
from pkcs11_check.core.process_observation import build_process_observation
from pkcs11_check.core.shard_execution import RECEIPT_FILENAME, ShardBinding, load_shard_receipt
from pkcs11_check.core.shard_plan import load_shard_plan
from pkcs11_check.core.target_runtime import (
    bind_request_module,
    private_target_request,
    read_child_target,
    seal_target,
)
from pkcs11_check.core.target_selection import SlotObservation, TokenInventory, resolve_target
from pkcs11_check.core.worker_config import parse_worker_config
from pkcs11_check.core.worker_preparation import PreparedWorker
from pkcs11_check.provenance import corpus_receipt_v1
from tests.test_independent_plan import _options
from tests.test_receipt_index import invoke, packet, sha
from tests.test_shard_plan import _build, _selection

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Linux independent worker pilot")
_PHASES = ("setup", "call", "teardown")


def _rows(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_bytes().splitlines() if line.strip()]


def _case_junit(path: Path) -> dict[str, ElementTree.Element]:
    cases = [
        item
        for item in ElementTree.parse(path).findall(".//testcase")
        if item.get("classname") == "pkcs11-check.cases"
    ]
    by_name = {item.attrib["name"]: item for item in cases}
    assert len(by_name) == len(cases)
    return by_name


def _workload(tmp_path: Path):
    package = tmp_path / "package"
    root = package / "testcases"
    root.mkdir(parents=True)
    data = tmp_path / "corpus"
    (data / "arithmetic").mkdir(parents=True)
    values = {f"test_number_{n}.py": n for n in (3, 5, 7, 9, 11)}
    for name, n in values.items():
        (root / name).write_text(
            f"def test_square():\n    assert sum(range(1, {2 * n}, 2)) == {n * n}\n",
            encoding="ascii",
        )
    (data / "arithmetic" / "records.json").write_text(json.dumps(list(values.values())))
    (data / "versions.json").write_text(
        json.dumps(
            {
                "arithmetic": {
                    "repo": "example/arithmetic",
                    "commit": "a" * 40,
                    "archive_sha256": "b" * 64,
                    "fetched_at": "2026-01-01T00:00:00Z",
                }
            }
        )
    )
    nodes = tuple(f"{name}::test_square" for name in values)
    scope = tuple((name, (node,)) for name, node in zip(values, nodes, strict=True))
    corpus = corpus_receipt_v1(data)
    assert corpus.state == "present"
    bundle = tmp_path / "plan"
    _build(
        bundle,
        **_options(
            selection=replace(
                _selection(), isolation_policy_sha256=isolation_policy_sha256("file")
            ),
            capability_identity=capability_identity_v1(
                CapabilityManifest("ok", "arithmetic", "auto", "3.2", 0, 1, [])
            ),
            product_tree_sha256=collection_identity_v2(package, root).payload_sha256(),
            corpus_receipt_sha256=corpus.sha256,
            eligible=nodes,
            selected=nodes,
            admitted=nodes,
            exclusions={},
            affinity_groups=scope,
            num_shards=2,
        ),
    )
    return root, package, data, values, nodes, load_shard_plan(bundle, testcases_root=root)


def _saved_clean_handback(report: Path, env: dict[str, str], node: str, square: int, n: int):
    # This process is the test harness: the PID is only counter accounting data.
    # No fake PID lookup, signals, provider calls, or launched subprocess.
    pid = os.getpid()
    run = env["PKCS11_CHECK_RUN_ID"]
    worker = f"{n:032x}"
    register_worker(
        Path(env["PKCS11_CHECK_COUNTERS_DIR"]),
        run_id=run,
        unit=env["PKCS11_CHECK_COUNTERS_UNIT"],
        attempt=0,
        role="unit",
        isolation="file",
        worker_uuid=worker,
        pid=pid,
    )
    events = [
        {"$report_type": "SessionStart"},
        *(
            {
                "$report_type": "TestReport",
                "nodeid": node,
                "when": phase,
                "outcome": "passed",
                "user_properties": [["arithmetic_square", square]] if phase == "call" else [],
            }
            for phase in _PHASES
        ),
        {
            "$report_type": "CallCountersReport",
            "pid": pid,
            "worker_uuid": worker,
            "run_id": run,
            "isolation": "file",
            "total_calls": 0,
            "probes_lost": 0,
            "by_module": {},
        },
        {"$report_type": "SessionFinish", "exitstatus": 0},
    ]
    report.write_text("".join(json.dumps(row) + "\n" for row in events), encoding="utf-8")
    evidence = []
    for kind in ("session_close", "module_finalize"):
        for phase in ("intent", "outcome"):
            evidence.append(
                {
                    "schema": 1,
                    "kind": kind,
                    "phase": phase,
                    "seq": len(evidence) + 1,
                    "pid": pid,
                    **({"rv": 0, "outcome": "ok"} if phase == "outcome" else {}),
                }
            )
    cleanup_sidecar_for(report).write_text(
        "".join(json.dumps(row) + "\n" for row in evidence), encoding="utf-8"
    )
    process = build_process_observation("", "unit", 0, 0)
    process["pid"] = pid
    return 0, "", "", process


def test_two_outer_shards_keep_three_and_two_local_assignments_and_merge_exactly(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def refuse_process(*_args, **_kwargs):
        pytest.fail("The recorded integration must not spawn a process")

    monkeypatch.setattr(subprocess, "Popen", refuse_process)
    monkeypatch.setattr(provenance, "framework_repo_root", lambda: None)
    root, package, data, values, nodes, plan = _workload(tmp_path)
    expected = [set(shard.nodeids) for shard in plan.shards]
    assert list(map(len, expected)) == [3, 2]
    assert expected[0].isdisjoint(expected[1]) and expected[0] | expected[1] == set(nodes)
    module = tmp_path / "not-loaded"
    module.write_bytes(b"arithmetic fixture: never loaded\n")
    outputs = []
    exact_owners = []
    expected_squares = {node: values[node.partition("::")[0]] ** 2 for node in nodes}

    for shard, width in zip(plan.shards, (3, 2), strict=True):
        i = shard.shard_id
        binding = ShardBinding(plan, i, f"attempt-{i}", f"logical-host-{i}")
        admission = pilot.freeze_independent_plan_admission(
            binding, root, package, data, public_files=frozenset(values)
        )
        workers = parse_worker_config(
            "".join(f'[[worker]]\nid="shard-{i}-worker-{j}"\nslot={j}\n' for j in range(width))
        )
        output = tmp_path / f"attempt-{i}"
        outputs.append(output)
        confirmed = {}
        mapped = {}
        gate = threading.Barrier(width, timeout=5)

        def prepare(module_path, interface, environments, directory, *, timeout):
            started = load_shard_receipt(output / RECEIPT_FILENAME)
            assert (started.shard_id, started.attempt_id, started.resource_id, started.state) == (
                i,
                binding.attempt_id,
                binding.resource_id,
                "started",
            )
            assert [r.worker_id for r in started.worker_evidence.bindings] == [
                w.id for w in workers
            ]
            inventory = TokenInventory(
                tuple(SlotObservation(100 * i + j, token=f"toy-{i}-{j}") for j in range(width))
            )
            result = []
            for environment in environments:
                spec = environment.spec
                target = resolve_target(spec.selector, inventory)
                intent = bind_request_module(
                    private_target_request(spec.selector), module_path, interface
                )
                proof = seal_target(intent, target)
                child = (intent, proof)
                confirmed[child] = (spec.id, target)
                sidecar = directory / f"{spec.id}.json"
                sidecar.write_bytes(b"{}\n")
                manifest = CapabilityManifest(
                    "ok",
                    str(module_path),
                    interface,
                    "3.2",
                    proof.slot_index,
                    width,
                    [],
                    selected_slot_id=target.raw_id,
                    target_proof=proof,
                    local_token_model="Arithmetic" if proof.raw_id else "private/path",
                    local_token_firmware=(0, 0) if proof.raw_id else None,
                )
                result.append(PreparedWorker(spec.id, child, sidecar, manifest, environment))
            return tuple(result)

        def collect(
            collect_root, files, prepared, *, bind_environment, collection_timeout, collection_cwd
        ):
            def observed(names, args, *, env, timeout, cwd):
                assert cwd == collection_cwd == output / "private/collection"
                assert not (cwd / "pkcs11_check.toml").exists()
                assert read_child_target(env) in confirmed
                assert env["PKCS11_CHECK_DATA_DIR"] == str(data)
                found = [
                    CollectedPytestItem(f"{Path(name).name}::test_square", name, [])
                    for name in names
                ]
                assert {row.nodeid for row in found} == expected[i]
                return (
                    found,
                    [],
                    CollectionCompletion(True, width, 0, width, width, width, 0, False),
                )

            return confirm_independent_file_collection(
                collect_root,
                files,
                prepared,
                collection=observed,
                bind_environment=bind_environment,
                collection_timeout=collection_timeout,
                collection_cwd=collection_cwd,
            )

        def recorded_child(argv, *, cwd, env, **_kwargs):
            assert cwd.parent == output / "private"
            assert argv[1:3] == ["-m", "pytest"] and Path(argv[-1]) == cwd / "report.jsonl"
            source = Path(argv[3])
            assert source.parent == root
            (node,) = Path(env["PKCS11_CHECK_SHARD_ALLOWED_NODEIDS"]).read_text().splitlines()
            assert node == f"{source.name}::test_square" and node in expected[i]
            child = read_child_target(env)
            alias, target = confirmed[child]
            n = values[source.name]
            square = sum(2 * k + 1 for k in range(n))
            assert square == n**2
            mapped[alias] = node
            # Every fake callback must be live before any can record a handback.
            # This establishes scheduler callback overlap only, not OS overlap.
            gate.wait()
            assert len(mapped) == width
            publish_target_attestation(env, child, target)
            return _saved_clean_handback(cwd / "report.jsonl", env, node, square, n)

        monkeypatch.setattr(pilot, "_host_bound", lambda: width)
        monkeypatch.setattr(pilot, "prepare_local_workers", prepare)
        monkeypatch.setattr(pilot, "confirm_independent_file_collection", collect)
        monkeypatch.setattr(file_runner, "_run_subprocess_tee", recorded_child)
        console = Console(record=True)
        request = pilot.PlannedIndependentRequest(
            admission, module, output / "results.json", workers, width
        )
        assert pilot.run_planned_independent_test(request, console) == 0
        console_output = " ".join(console.export_text().split())
        assert f"requested {width}, admitted {width}, peak {width} in flight" in console_output
        assert "observed owned-child peak: unavailable" in console_output
        assert (
            set(mapped) == {worker.id for worker in workers} and set(mapped.values()) == expected[i]
        )
        exact_owners.append(mapped.copy())

        terminal = load_shard_receipt(output / RECEIPT_FILENAME)
        assert (terminal.shard_id, terminal.attempt_id, terminal.resource_id) == (
            i,
            binding.attempt_id,
            binding.resource_id,
        )
        assert terminal.state == "completed" and terminal.cleanup_evidence == "verified"
        assert terminal.worker_exit_code == 0 and terminal.unaccounted_nodeids == ()
        assert terminal.outcome_count == width
        assert terminal.worker_evidence is not None
        assert [row.raw_slot_id for row in terminal.worker_evidence.resources] == [
            100 * i + j for j in range(width)
        ]
        for entry in terminal.worker_evidence.resources:
            assert entry.token_model == ("Arithmetic" if entry.raw_slot_id else None)
            assert entry.token_firmware == ((0, 0) if entry.raw_slot_id else None)
            assert entry.provider_description is None and entry.provider_version is None
        assert "private/path" not in (output / RECEIPT_FILENAME).read_text(encoding="utf-8")
        summary = json.loads((output / "results.json").read_bytes())["call_counters"]
        assert summary["complete"] is True and summary["total_calls"] == 0
        assert terminal.artifact_sha256 == {
            kind: sha(output / f"{kind}.{'json' if kind == 'results' else 'jsonl'}")
            for kind in ("report", "results", "outcomes", "diagnostics")
        }
        _assert_passed_report(output / "report.jsonl", expected[i], expected_squares)
        assert sorted(
            (row["nodeid"], row["outcome"]) for row in _rows(output / "outcomes.jsonl")
        ) == [(node, "passed") for node in sorted(expected[i])]

    index = packet(plan, outputs)
    original_receipts = [sha(output / RECEIPT_FILENAME) for output in outputs]
    for supplied, name, missing in ((outputs[::-1], "full", []), (outputs[:1], "missing", [1])):
        covered = expected[0] if missing else set(nodes)
        merged = invoke(
            tmp_path,
            supplied,
            index=index,
            label=name,
            code=int(bool(missing)),
            flags=("--case-junit",),
        )
        details = merged["shards"]["plan"]
        assert details["missing_shard_ids"] == missing
        assert details["missing_nodeids"] == (sorted(expected[1]) if missing else [])
        assert details["receipt_set"]["not_supplied"] == missing
        assert merged["summary"]["passed"] == len(covered)
        assert merged["summary"]["incomplete"] is bool(missing)
        _assert_passed_report(tmp_path / name / "report.jsonl", covered, expected_squares)
        for row in details["shards"]:
            assert row["included"] is True
            assert all(
                unit["disposition"] == "verified" and len(unit["nodeids"]) == 1
                for unit in row["worker_units"]
            )
            assert len(row["worker_units"]) == len(exact_owners[row["shard_id"]])
            assert {unit["worker_id"]: unit["nodeids"][0] for unit in row["worker_units"]} == (
                exact_owners[row["shard_id"]]
            )
        cases = _case_junit(tmp_path / name / "junit.xml")
        assert set(cases) == set(nodes)
        assert all(len(cases[node]) == 0 for node in covered)
        for node in set(nodes) - covered:
            error = cases[node].find("error")
            assert error is not None and error.get("type") == "missing"
        assert [sha(output / RECEIPT_FILENAME) for output in outputs] == original_receipts


def _assert_passed_report(path: Path, expected: set[str], squares: dict[str, int]) -> None:
    result: dict[str, list[str]] = {}
    for row in _rows(path):
        if row.get("$report_type") != "TestReport":
            continue
        assert row["outcome"] == "passed"
        node, phase = row["nodeid"], row["when"]
        result.setdefault(node, []).append(phase)
        if phase == "call":
            assert row["user_properties"] == [["arithmetic_square", squares[node]]]
    assert result == {node: list(_PHASES) for node in expected}
