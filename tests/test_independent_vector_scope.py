"""Pure local batch authority for one declared synthetic arithmetic source."""

from dataclasses import dataclass, replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.core import shard_plan
from pkcs11_check.core.preflight import CapabilityIdentityV1
from pkcs11_check.core.shard_execution import ShardBinding
from pkcs11_check.core.vector_dispatch import INVALID_VECTOR, select_items, write_scope
from pkcs11_check.core.vector_partition import VECTOR_MARK, vector_id
from pkcs11_check.core.worker_observations import ClientModuleObservation

_FILE = "arithmetic/test_products.py"
_CANDIDATES = tuple(f"{_FILE}::test_product[n{i}]" for i in range(8))
_WORKERS = ("one", "two")


@dataclass(frozen=True)
class _Fixture:
    binding: ShardBinding
    root: Path

    @property
    def scope(self) -> tuple[tuple[str, ...], ...]:
        assigned = self.binding.plan.shards[self.binding.shard_index].nodeids
        return assigned[::2], assigned[1::2]

    def rows(self) -> tuple[tuple[str, str, str, tuple[str, ...]], ...]:
        return tuple(
            (
                node,
                node,
                f"{(self.root / _FILE).as_posix()}::{node.partition('::')[2]}",
                (VECTOR_MARK,),
            )
            for node in _CANDIDATES
        )

    def freeze(self, **overrides: Any):
        from pkcs11_check.core.independent_vector_scope import freeze_independent_vector_batches

        args = {
            "binding": self.binding,
            "root": self.root,
            "worker_ids": _WORKERS,
            "worker_collections": dict.fromkeys(_WORKERS, self.rows()),
            "batches": self.scope,
        }
        return freeze_independent_vector_batches(**(args | overrides))


@pytest.fixture
def scenario(tmp_path: Path) -> _Fixture:
    root = tmp_path.resolve() / "suite"
    file = root / _FILE
    file.parent.mkdir(parents=True)
    file.write_text(
        "import pytest\n"
        "@pytest.mark.independent_vector\n"
        "@pytest.mark.parametrize('vec_id,left,right,expected', [\n"
        "    pytest.param(f'n{i}', i, i+1, i*(i+1), id=f'n{i}') for i in range(8)\n"
        "])\n"
        "def test_product(vec_id, left, right, expected):\n"
        "    assert left * right == expected\n",
        encoding="utf-8",
    )
    bundle = tmp_path / "plan"
    plan = shard_plan.build_shard_plan(
        bundle,
        eligible=_CANDIDATES,
        selected=_CANDIDATES,
        admitted=_CANDIDATES,
        exclusions={},
        affinity_groups=((_FILE, _CANDIDATES),),
        num_shards=2,
        selection=shard_plan.SelectionIdentity(
            None, None, None, False, False, None, "file", "a" * 64, False, False
        ),
        capability_identity=CapabilityIdentityV1(),
        corpus_receipt_sha256="b" * 64,
        product_tree_sha256="c" * 64,
        package_version="0.0",
        module_sha256=None,
        runtime_equivalence_sha256=None,
        requested_interface="auto",
        slot_selector_value=None,
        duration_history=shard_plan.DurationHistory("absent", None, None),
        planner_preflight_raw=b'{"status":"ok"}',
        vector_files=(_FILE,),
        schema=shard_plan.INDEPENDENT_SCHEMA,
        target_policy=shard_plan.TargetPolicy(),
        planner_module_observation=ClientModuleObservation(unavailable_reason="not_available"),
    )
    verified = shard_plan.load_shard_plan(bundle, testcases_root=root)
    assert plan == verified
    return _Fixture(ShardBinding(verified, 0, "attempt", "resource"), root)


@dataclass(frozen=True)
class _ArithmeticItem:
    nodeid: str

    @property
    def callspec(self):
        label = vector_id(self.nodeid)
        return SimpleNamespace(params={"vec_id": label}, id=label)

    def iter_markers(self):
        return (SimpleNamespace(name=VECTOR_MARK),)


def test_two_batches_same_source_project_exact_stock_child_scope(
    scenario: _Fixture, tmp_path: Path
) -> None:
    first, second = scenario.freeze()
    assert first.source == second.source == scenario.root / _FILE
    assert first.key != second.key
    assert all(str(first.source) not in batch.key for batch in (first, second))
    assert tuple(batch.portable_ids for batch in (first, second)) == scenario.scope
    assert first.parent_portable_ids == second.parent_portable_ids == _CANDIDATES
    assert len({*first.portable_ids, *second.portable_ids}) == 4
    for i, batch in enumerate((first, second)):
        scope = tmp_path / f"child-{i}.vectors.json"
        write_scope(scope, batch.parent_display_ids, batch.display_ids)
        items = [_ArithmeticItem(node) for node in _CANDIDATES]
        kept, dropped = select_items(scope, items, final=False)
        assert tuple(item.nodeid for item in kept) == batch.display_ids
        assert set(item.nodeid for item in dropped) == set(_CANDIDATES) - set(batch.display_ids)
        assert select_items(scope, kept, final=True) == (kept, [])


def test_keys_follow_the_exact_batch_not_local_path_worker_or_ordinal(scenario: _Fixture) -> None:
    original = scenario.freeze()
    relocated = replace(
        scenario,
        root=scenario.root.parent / "another-physical-root",
        binding=replace(scenario.binding, attempt_id="fresh", resource_id="different"),
    )
    keys = [batch.key for batch in original]
    assert [batch.key for batch in relocated.freeze(batches=tuple(reversed(scenario.scope)))] == (
        keys[::-1]
    )
    assert [
        batch.key
        for batch in scenario.freeze(
            worker_ids=("fresh-a", "fresh-b"),
            worker_collections=dict.fromkeys(("fresh-a", "fresh-b"), scenario.rows()),
            batches=tuple(tuple(reversed(ids)) for ids in scenario.scope),
        )
    ] == keys
    first, second = scenario.scope
    crossed = scenario.freeze(batches=((first[0], second[0]), (first[1], second[1])))
    assert set(keys).isdisjoint(batch.key for batch in crossed)


@pytest.mark.parametrize(
    "problem", ("overlap", "duplicate", "omission", "empty", "external-sibling")
)
def test_local_partition_cannot_widen_duplicate_or_drop_external_assignment(
    scenario: _Fixture, problem: str
) -> None:
    first, second = scenario.scope
    replacement = {
        "overlap": (first, (*second, first[0])),
        "duplicate": ((*first, first[0]), second),
        "omission": (first,),
        "empty": (first, second, ()),
        "external-sibling": (first, (scenario.binding.plan.shards[1].nodeids[0], *second[1:])),
    }[problem]
    with pytest.raises(ValueError, match="batch|assignment"):
        scenario.freeze(batches=replacement)


@pytest.mark.parametrize("problem", ("missing-worker", "unbooked-worker", "worker-alias"))
def test_every_expected_worker_must_confirm(scenario: _Fixture, problem: str) -> None:
    workers = _WORKERS if problem != "worker-alias" else ("one", "ONE")
    supplied = {
        "missing-worker": {"one": scenario.rows()},
        "unbooked-worker": dict.fromkeys(("one", "two", "three"), scenario.rows()),
        "worker-alias": dict.fromkeys(workers, scenario.rows()),
    }[problem]
    with pytest.raises(ValueError, match="worker"):
        scenario.freeze(worker_ids=workers, worker_collections=supplied)


@pytest.mark.parametrize(
    "change",
    (
        "missing-parent",
        "duplicate-parent",
        "extra-parent",
        "changed-order",
        "marker-drift",
        "partial-declaration",
        "protected",
        "invalid-callspec",
        "display-source",
        "physical-source",
        "parameter-tail",
    ),
)
def test_fresh_collection_cannot_substitute_parent_or_weaken_declaration(
    scenario: _Fixture, change: str
) -> None:
    rows = scenario.rows()
    portable, display, canonical, marks = rows[-1]
    edited = {
        "missing-parent": rows[:-1],
        "duplicate-parent": (*rows, rows[0]),
        "extra-parent": (
            *rows,
            tuple(n.replace("[n7]", "[n8]") for n in (portable, display, canonical)) + (marks,),
        ),
        "changed-order": rows[::-1],
        "marker-drift": (*rows[:-1], (portable, display, canonical, (*marks, "unrelated"))),
        "partial-declaration": (*rows[:-1], (portable, display, canonical, ())),
        "protected": (*rows[:-1], (portable, display, canonical, (*marks, "thread_safe"))),
        "invalid-callspec": (*rows[:-1], (portable, display, canonical, (*marks, INVALID_VECTOR))),
        "display-source": (
            *rows[:-1],
            (portable, display.replace("arithmetic/", "other/"), canonical, marks),
        ),
        "physical-source": (
            *rows[:-1],
            (portable, display, canonical.replace("/suite/", "/another/"), marks),
        ),
        "parameter-tail": (
            *rows[:-1],
            (portable, display.replace("[n7]", "[n8]"), canonical, marks),
        ),
    }[change]
    with pytest.raises(ValueError, match="collection|declaration"):
        scenario.freeze(worker_collections={"one": rows, "two": edited})


def test_legacy_or_forged_external_shard_is_not_local_authority(scenario: _Fixture) -> None:
    plan = scenario.binding.plan
    shard = plan.shards[0]
    for changed in (
        replace(plan, schema=shard_plan.VECTOR_SCHEMA),
        replace(plan, vector_files=()),
        replace(plan, shards=(replace(shard, node_digest="a" * 64), plan.shards[1])),
    ):
        with pytest.raises(ValueError, match="assignment|plan"):
            scenario.freeze(binding=replace(scenario.binding, plan=changed))


@pytest.mark.parametrize(
    "mode", ["complete", "partial", "not-started", "swapped", "raw-code", "stale", "duplicate"]
)
def test_vector_scope_projects_only_original_issued_worker_receipt(
    scenario: _Fixture, mode: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import subprocess

    from pkcs11_check.core import independent_vector_evidence as evidence
    from pkcs11_check.core.file_runner import IndependentUnitDisposition
    from pkcs11_check.core.independent_receipt_evidence import ReceiptWorkerBinding
    from pkcs11_check.core.local_workers import Assignment, PreparedTarget, WorkUnit
    from pkcs11_check.core.vector_coverage import EVIDENCE
    from pkcs11_check.core.worker_observations import WorkerResourceObservation

    def reject_process(*_args, **_kwargs):
        pytest.fail("Pure vector receipt test dispatched a subprocess")

    monkeypatch.setattr(subprocess, "Popen", reject_process)
    started = tuple(ReceiptWorkerBinding(worker, i, None) for i, worker in enumerate(_WORKERS))
    final = tuple(replace(worker, raw_slot_id=i * 4) for i, worker in enumerate(started))
    binding = replace(scenario.binding, worker_bindings=started)
    batches = replace(scenario, binding=binding).freeze()
    targets = tuple(
        PreparedTarget(w, f"reservation-{i}", f"generation-{i}") for i, w in enumerate(_WORKERS)
    )
    scheduled = tuple(
        WorkUnit(batch.key, (target.alias,)) for batch, target in zip(batches, targets, strict=True)
    )
    assignments = tuple(Assignment(unit, i, targets[i], i) for i, unit in enumerate(scheduled))
    resources = tuple(
        WorkerResourceObservation(
            row.worker_id,
            binding.attempt_id,
            slot_index=row.slot_index,
            raw_slot_id=row.raw_slot_id,
        )
        for row in final
    )
    dispositions = tuple(
        IndependentUnitDisposition(a, batches[i].portable_ids, "verified", 0, "d" * 64, None)
        for i, a in enumerate(assignments)
    )

    def recorded(i: int) -> evidence.VectorBatchReport:
        rows = [
            {
                "$report_type": "TestReport",
                "nodeid": node,
                "when": phase,
                "outcome": "passed",
                "duration": 0.001,
                "user_properties": [
                    [
                        EVIDENCE,
                        {"schema": 1, "id": vector_id(node), "stage": "checked", "reason": None},
                    ]
                ]
                if phase == "call"
                else [],
            }
            for node in batches[i].display_ids
            for phase in ("setup", "call", "teardown")
        ]
        return evidence.VectorBatchReport(
            assignments[i],
            0,
            (
                {"$report_type": "SessionStart"},
                *rows,
                {"$report_type": "SessionFinish", "exitstatus": 0},
            ),
        )

    reports = (recorded(1), recorded(0))
    if mode in ("partial", "not-started"):
        reports = reports[:1]
        dispositions = (
            replace(
                dispositions[0],
                status="unconfirmed" if mode == "partial" else "not-started",
                target_observation_sha256=None,
                reason="incomplete",
                raw_code=2 if mode == "partial" else None,
            ),
            dispositions[1],
        )
    elif mode == "swapped":
        reports = replace(reports[0], records=reports[1].records), reports[1]
    elif mode == "raw-code":
        dispositions = replace(dispositions[0], raw_code=1), dispositions[1]
    elif mode == "stale":
        job = replace(assignments[0], target=replace(targets[0], generation="new-generation"))
        dispositions = replace(dispositions[0], assignment=job), dispositions[1]
        reports = reports[0], replace(reports[1], assignment=job)
    elif mode == "duplicate":
        reports = reports[0], reports[0]

    def project():
        return evidence.project_independent_vector_attempt(
            binding,
            batches,
            reports,
            root=scenario.root,
            scheduled=scheduled,
            prepared_targets=targets,
            worker_bindings=final,
            local_module=ClientModuleObservation(unavailable_reason="not_available"),
            resources=resources,
            dispositions=tuple(reversed(dispositions)),
        )

    if mode in {"swapped", "raw-code", "stale", "duplicate"}:
        with pytest.raises(ValueError):
            project()
        return
    result, portable = project()
    qualified = (
        set(batches[1].portable_ids) if mode != "complete" else set(binding.assignment.nodeids)
    )
    missing = tuple(sorted(set(binding.assignment.nodeids) - qualified))
    assert result.outcomes == dict.fromkeys(qualified, "passed")
    assert result.unaccounted_nodeids == portable.unaccounted_nodeids == missing
    assert {row.ordinal: row.disposition for row in portable.worker_evidence.units} == (
        {0: "verified", 1: "verified"}
        if mode == "complete"
        else {0: "unconfirmed", 1: "verified"}
        if mode == "partial"
        else {1: "verified"}
    )
    assert [row["worker_id"] for row in portable.independent_worker_units] == (
        ["two"] if mode == "not-started" else ["one", "two"]
    )
    assert all(
        "generation" not in str(row) and str(scenario.root) not in str(row)
        for row in portable.independent_worker_units
    )

    snapshot = []
    for report in sorted(reports, key=lambda report: report.assignment.unit_index):
        snapshot.append(
            {
                "$report_type": "IsolatedUnitReport",
                "target": report.assignment.unit.key,
                "attempt": 0,
            }
        )
        snapshot.extend(report.records)

    def canonical(rows):
        return evidence.read_independent_vector_canonical(
            rows,
            binding=binding,
            batches=batches,
            root=scenario.root,
            dispositions=dispositions,
        )

    assert canonical(snapshot) == result
    with pytest.raises(ValueError):
        canonical([*snapshot, {"$report_type": "TimeoutExpired"}])
    with pytest.raises(ValueError):
        canonical(
            [*snapshot[:2], {"$report_type": "CollectReport", "outcome": "skipped"}, *snapshot[2:]]
        )
    with pytest.raises(ValueError):
        canonical(snapshot[1:])  # Exact case phases are not proof of their issuing batch.
    wrong_key = batches[0 if mode != "complete" else 1].key
    with pytest.raises(ValueError):
        canonical([{**snapshot[0], "target": wrong_key}, *snapshot[1:]])
    tampered = [
        ({**row, "duration": 0.002} if row.get("when") == "call" else row) for row in snapshot
    ]
    changed = canonical(tampered)
    assert (
        changed.outcomes == result.outcomes
        and changed.case_evidence_sha256 != result.case_evidence_sha256
    )
    _verify_indexed_vector_projection(tmp_path, binding, batches, reports, result, portable, mode)


def _verify_indexed_vector_projection(tmp_path, binding, batches, reports, result, portable, mode):
    import json
    from xml.etree import ElementTree

    from pkcs11_check.core import shard_execution
    from tests.test_receipt_index import invoke, packet, sha

    # The test constructs stock terminal artifacts from inert observations. It
    # does not act as a product publisher or claim native cleanup evidence.
    output = tmp_path / "arithmetic-attempt"
    output.mkdir()
    snapshot = {
        "report.jsonl": b"".join(
            json.dumps(row).encode() + b"\n"
            for report in sorted(reports, key=lambda report: report.assignment.unit_index)
            for row in report.records
        ),
        "results.json": json.dumps(
            {
                "tool": "pkcs11-check",
                "kind": "test-run",
                "units": [],
                "summary": {
                    "passed": len(result.outcomes),
                    "total": len(result.outcomes),
                    "incomplete": mode != "complete",
                },
                "independent_worker_units": portable.independent_worker_units,
            }
        ).encode(),
        "outcomes.jsonl": b"".join(
            json.dumps({"nodeid": node, "outcome": vote}).encode() + b"\n"
            for node, vote in result.outcomes.items()
        ),
        "diagnostics.jsonl": b"",
    }
    for leaf, content in snapshot.items():
        (output / leaf).write_bytes(content)
    stock = shard_execution.build_terminal_receipt(
        binding,
        state="completed" if mode == "complete" else "incomplete",
        observed_module_sha256=None,
        observed_count=binding.expected_count,
        observed_digest=binding.expected_digest,
        accounted_nodeids=result.outcomes,
        unaccounted_nodeids=portable.unaccounted_nodeids,
        artifact_sha256={leaf.partition(".")[0]: sha(output / leaf) for leaf in snapshot},
        completion_evidence="complete" if mode == "complete" else "prefix",
        cleanup_evidence="verified" if mode == "complete" else "unknown",
        terminal_reason=None if mode == "complete" else "interrupted",
        public_exit_class="clean" if mode == "complete" else "finding_or_incomplete",
        worker_exit_code=int(mode != "complete"),
        worker_evidence=portable.worker_evidence,
    )
    receipt_path = output / shard_execution.RECEIPT_FILENAME
    shard_execution.write_shard_receipt(
        receipt_path, shard_execution.build_started_receipt(binding)
    )
    shard_execution.write_shard_receipt(receipt_path, stock)
    assert shard_execution.load_shard_receipt(receipt_path) == stock
    receipt_hash = sha(receipt_path)
    index = packet(binding.plan, [output])
    index["shards"].append(dict(shard_id=1, attempt_id=None, resource_id=None, receipt_sha256=None))
    merged = invoke(tmp_path, [output], index=index, code=1, flags=("--case-junit",))
    shard = merged["shards"]["plan"]
    assert shard["missing_shard_ids"] == [1] and shard["shards"][0]["included"]
    assert merged["summary"]["passed"] == len(result.outcomes) and merged["summary"]["incomplete"]
    assert {
        row["worker_id"]: row["nodeids"]
        for row in shard["shards"][0]["worker_units"]
        if row["disposition"] == "verified"
    } == {
        ("one" if i == 0 else "two"): sorted(batches[i].portable_ids)
        for i in ((0, 1) if mode == "complete" else (1,))
    }
    assert all(
        not row["nodeids"]
        for row in shard["shards"][0]["worker_units"]
        if row["disposition"] == "unconfirmed"
    )
    coverage = shard["vector_coverage"]
    assert coverage["positive_checks"] == (len(result.outcomes) if mode == "complete" else 0)
    assert coverage["resource_attribution"] == "shard-attempt"
    assert set(coverage["states"]) == (
        {"checked", "missing"} if mode == "complete" else {"unfinished", "missing"}
    )
    cases = {
        row.attrib["name"]: row
        for row in ElementTree.parse(tmp_path / "merged/junit.xml").findall(".//testcase")
        if row.get("classname") == "pkcs11-check.cases"
    }
    assert set(cases) == set(binding.plan.admitted)
    assert {node for node, row in cases.items() if not len(row)} == (
        set(result.outcomes) if mode == "complete" else set()
    )
    assert sha(receipt_path) == receipt_hash


@pytest.mark.parametrize("width", (1, 2, 3))
def test_cold_local_width_changes_batches_not_external_assignment(
    scenario: _Fixture, width: int
) -> None:
    workers = ("one", "two", "three")[:width]
    binding = scenario.binding
    assigned = binding.assignment.nodeids
    other = binding.plan.shards[1].nodeids

    batches = scenario.freeze(
        batches=None,
        admitted_width=width,
        worker_ids=workers,
        worker_collections=dict.fromkeys(workers, scenario.rows()),
    )

    assert len(batches) == width
    assert tuple(batch.portable_ids for batch in batches) == tuple(
        assigned[start::width] for start in range(width)
    )
    covered = tuple(node for batch in batches for node in batch.portable_ids)
    assert sorted(covered) == sorted(assigned)
    assert set(covered).isdisjoint(other)
    assert all(batch.parent_portable_ids == _CANDIDATES for batch in batches)
    assert binding.assignment.nodeids == assigned
    if width == 2:
        assert batches == scenario.freeze()


@pytest.mark.parametrize("width", (0, -1, True, 3))
def test_cold_local_width_requires_positive_admitted_slot_capacity(
    scenario: _Fixture, width: int
) -> None:
    with pytest.raises(ValueError, match="admitted width"):
        scenario.freeze(batches=None, admitted_width=width)


def test_cold_and_explicit_batch_placement_cannot_be_combined(scenario: _Fixture) -> None:
    with pytest.raises(ValueError, match="batch placement"):
        scenario.freeze(admitted_width=2)


def test_cold_local_width_still_refuses_worker_collection_drift(scenario: _Fixture) -> None:
    with pytest.raises(ValueError, match="entire parent roster"):
        scenario.freeze(
            batches=None,
            admitted_width=2,
            worker_collections={"one": scenario.rows(), "two": scenario.rows()[:-1]},
        )
