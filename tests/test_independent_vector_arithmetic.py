"""Off-path vector projection with real pytest and inert arithmetic, never PKCS#11."""

from __future__ import annotations

import json
import sys
from dataclasses import replace
from pathlib import Path

import pytest

from pkcs11_check.core.file_runner import (
    _execute_local_process,
    _LocalProcess,
    _LocalProcessOutcome,
    _prepare_local_process,
)
from pkcs11_check.core.independent_receipt_evidence import ReceiptWorkerBinding
from pkcs11_check.core.independent_vector_evidence import (
    VectorBatchReport,
    reconcile_vector_batches,
)
from pkcs11_check.core.independent_vector_scope import freeze_independent_vector_batches
from pkcs11_check.core.local_workers import (
    Assignment,
    Handback,
    PreparedTarget,
    UnitOutcome,
    WorkerStop,
    WorkUnit,
    schedule_units,
)
from pkcs11_check.core.preflight import CapabilityIdentityV1
from pkcs11_check.core.shard_execution import ShardBinding
from pkcs11_check.core.shard_plan import (
    INDEPENDENT_SCHEMA,
    DurationHistory,
    SelectionIdentity,
    TargetPolicy,
    build_shard_plan,
    load_shard_plan,
)
from pkcs11_check.core.vector_dispatch import write_scope
from pkcs11_check.core.worker_observations import ClientModuleObservation

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="owned POSIX child control")
_CONTEST = r"""
from pathlib import Path
import pytest
from pkcs11_check.core.vector_dispatch import select_items
from pkcs11_check.core.vector_coverage import EVIDENCE

@pytest.hookimpl(wrapper=True)
def pytest_runtest_makereport(item, call):
    report = yield
    # This never claims a provider result: only the fixed toy arithmetic body
    # was run. Emit the real evidence format only on its completed call.
    if report.when == "call" and report.passed:
        report.user_properties = [*report.user_properties, (EVIDENCE, {
            "schema": 1, "id": item.callspec.params["vec_id"],
            "stage": "checked", "reason": None,
        })]
    return report

def pytest_addoption(parser):
    parser.addoption("--arithmetic-scope")

def pytest_collection_modifyitems(config, items):
    scope = Path(config.getoption("--arithmetic-scope"))
    try:
        kept, discarded = select_items(scope, items, final=False)
    except ValueError as exc:
        raise pytest.UsageError(str(exc)) from None
    items[:] = kept
    config.hook.pytest_deselected(items=discarded)

def pytest_collection_finish(session):
    try:
        scope = Path(session.config.getoption("--arithmetic-scope"))
        select_items(scope, session.items, final=True)
    except ValueError as exc:
        raise pytest.UsageError(str(exc)) from None
"""
_CASES = r"""
import os
from pathlib import Path
import time
import pytest

@pytest.mark.independent_vector
@pytest.mark.parametrize("vec_id", ["case00", "case01", "case02", "case03"])
def test_square(vec_id):
    num = int(vec_id[4:]) + 3
    assert sum(range(1, 2 * num, 2)) == num * num
    coord = Path(os.environ["ARITHMETIC_COORD"])
    role = os.environ["ARITHMETIC_ROLE"]
    (coord / role).touch(exist_ok=True)
    (coord / (role + "-" + vec_id)).touch(exist_ok=False)
    cutoff = time.monotonic() + 5
    while not all((coord / name).is_file() for name in ("left", "right")):
        assert time.monotonic() < cutoff
        time.sleep(0.01)
"""


def _inputs(tmp: Path) -> tuple[Path, Path, Path, tuple[str, ...]]:
    root, private, coord = (tmp / name for name in ("suite", "private", "coord"))
    for directory in (root, private, coord):
        directory.mkdir(mode=0o700)
    (root / "conftest.py").write_text(_CONTEST, encoding="utf-8")
    (root / "test_arithmetic.py").write_text(_CASES, encoding="utf-8")
    (root / "pytest.ini").write_text(
        "[pytest]\nmarkers =\n    independent_vector: arithmetic projection\n", encoding="ascii"
    )
    return (
        root,
        private,
        coord,
        tuple(f"test_arithmetic.py::test_square[case{i:02}]" for i in range(4)),
    )


def _command(
    root: Path,
    private: Path,
    coord: Path,
    role: str,
    parent: tuple[str, ...],
    selected: tuple[str, ...],
) -> _LocalProcess:
    scope = coord / (role + "-scope.json")
    write_scope(scope, parent, selected)
    return _prepare_local_process(
        lambda report: (
            sys.executable,
            "-B",
            "-P",
            "-m",
            "pytest",
            "-q",
            "--strict-markers",
            "-p",
            "no:cacheprovider",
            "-p",
            "pytest_reportlog.plugin",
            "-c",
            str(root / "pytest.ini"),
            f"--rootdir={root}",
            f"--confcutdir={root}",
            f"--report-log={report}",
            f"--arithmetic-scope={scope}",
            str(root / "test_arithmetic.py"),
        ),
        env={"PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1", "PYTHONDONTWRITEBYTECODE": "1"},
        target_environment=lambda base: {
            **base,
            "ARITHMETIC_COORD": str(coord),
            "ARITHMETIC_ROLE": role,
        },
        timeout=9,
        private_root=private,
    )


def test_two_actual_fixture_free_batches_use_one_source_without_case_overlap(
    tmp_path: Path,
) -> None:
    root, private, coord, parent = _inputs(tmp_path)
    roles = ("left", "right")
    filename = "test_arithmetic.py"
    bundle = tmp_path / "verified-plan"
    build_shard_plan(
        bundle,
        eligible=parent,
        selected=parent,
        admitted=parent,
        exclusions={},
        affinity_groups=((filename, parent),),
        num_shards=1,
        selection=SelectionIdentity(
            None, None, None, False, False, None, "file", "a" * 64, False, False
        ),
        capability_identity=CapabilityIdentityV1(),
        corpus_receipt_sha256="b" * 64,
        product_tree_sha256="c" * 64,
        requested_interface="auto",
        slot_selector_value=None,
        package_version="0.0",
        module_sha256=None,
        runtime_equivalence_sha256=None,
        duration_history=DurationHistory("absent", None, None),
        planner_preflight_raw=b'{"status": "ok"}',
        vector_files=(filename,),
        schema=INDEPENDENT_SCHEMA,
        target_policy=TargetPolicy(),
        planner_module_observation=ClientModuleObservation(unavailable_reason="not_available"),
    )
    plan = load_shard_plan(bundle, testcases_root=root)
    forms = tuple(
        (node, node, f"{root / filename}::{node.partition('::')[2]}", ("independent_vector",))
        for node in parent
    )
    binding = ShardBinding(
        plan,
        0,
        "arithmetic-attempt",
        "arithmetic-host",
        worker_bindings=tuple(ReceiptWorkerBinding(role, None, None) for role in roles),
    )
    batches = freeze_independent_vector_batches(
        binding,
        root=root,
        worker_ids=roles,
        worker_collections=dict.fromkeys(roles, forms),
        batches=(parent[::2], parent[1::2]),
    )
    assert batches[0].source == batches[1].source == root / filename
    assert batches[0].key != batches[1].key
    temporary: dict[int, _LocalProcess] = {}
    observed: list[UnitOutcome[_LocalProcessOutcome]] = []
    issued: list[Assignment] = []

    def issue(job: Assignment) -> None:
        issued.append(job)
        i = job.unit_index
        batch = batches[i]
        temporary[job.issue_order] = _command(
            root, private, coord, roles[i], batch.parent_display_ids, batch.display_ids
        )

    def execute(job: Assignment, stop: WorkerStop) -> Handback[_LocalProcessOutcome]:
        actual = _execute_local_process(temporary[job.issue_order], stop)
        return Handback(job, actual.raw_code, actual.state == "reaped", actual)

    def verify(job: Assignment, handback: Handback[_LocalProcessOutcome]) -> bool:
        path = temporary[job.issue_order].report
        if not path.is_file() or not handback.payload.retained:
            return False
        rows = [json.loads(row) for row in path.read_bytes().splitlines()]
        actual = [
            (r["nodeid"], r["when"], r["outcome"])
            for r in rows
            if r.get("$report_type") == "TestReport"
        ]
        expected = [
            (node, phase, "passed")
            for node in batches[job.unit_index].display_ids
            for phase in ("setup", "call", "teardown")
        ]
        return actual == expected and [
            r["exitstatus"] for r in rows if r.get("$report_type") == "SessionFinish"
        ] == [0]

    result = schedule_units(
        tuple(WorkUnit(batch.key, (role,)) for batch, role in zip(batches, roles, strict=True)),
        tuple(PreparedTarget(role, role, "arithmetic") for role in roles),
        requested=2,
        host_limit=2,
        record_issue=issue,
        execute=execute,
        stage=lambda _row: None,
        commit=observed.append,
        verify=verify,
    )
    assert result.admitted == result.peak == 2
    assert len(temporary) == 2 and len({plan.directory for plan in temporary.values()}) == 2
    assert [row.assignment.unit.key for row in observed] == [batch.key for batch in batches]
    assert all(
        row.accepted and row.handback is not None and row.handback.raw_code == 0 for row in observed
    )
    assert sorted(p.name for p in coord.iterdir() if "-case" in p.name) == [
        "left-case00",
        "left-case02",
        "right-case01",
        "right-case03",
    ]
    earned: list[VectorBatchReport] = []
    for unit in observed:
        assert unit.handback is not None and type(unit.handback.raw_code) is int
        report = temporary[unit.assignment.issue_order].report
        rows = tuple(json.loads(line) for line in report.read_bytes().splitlines())
        earned.append(VectorBatchReport(unit.assignment, unit.handback.raw_code, rows))
    received = tuple(reversed(earned))  # completion order is not canonical
    reconciled = reconcile_vector_batches(
        binding, batches, received, issued=tuple(issued), root=root
    )
    assert tuple(reconciled.batch_owners.items()) == tuple(
        (batch.key, role) for batch, role in zip(batches, roles, strict=True)
    )
    assert reconciled.outcomes == dict.fromkeys(parent, "passed")
    assert reconciled.checked_nodeids == tuple(sorted(parent))
    assert not reconciled.unaccounted_nodeids
    partial = reconcile_vector_batches(
        binding, batches, (earned[1],), issued=tuple(issued), root=root
    )
    assert partial.outcomes == dict.fromkeys(batches[1].portable_ids, "passed")
    assert partial.unaccounted_nodeids == tuple(sorted(batches[0].portable_ids))
    assert partial.checked_nodeids == tuple(sorted(batches[1].portable_ids))
    first, second = earned
    no_effect = tuple(
        {**row, "user_properties": []} if row.get("when") == "call" else row
        for row in first.records
    )
    for corrupted in (
        (first, first),
        (replace(first, records=second.records), second),
        (replace(first, raw_code=1), second),
        (
            replace(first, assignment=replace(first.assignment, target=second.assignment.target)),
            second,
        ),
        (
            replace(
                first,
                assignment=replace(
                    first.assignment,
                    target=replace(first.assignment.target, generation="unexpected-generation"),
                ),
            ),
            second,
        ),
        (replace(first, records=first.records + ({"$report_type": "TimeoutExpired"},)), second),
        (
            replace(
                first,
                records=({"$report_type": "TeardownFinalize", "outcome": "failed"},)
                + first.records,
            ),
            second,
        ),
        (replace(first, records=first.records[:-1]), second),
        (replace(first, records=no_effect), second),
    ):
        with pytest.raises(ValueError):
            reconcile_vector_batches(binding, batches, corrupted, issued=tuple(issued), root=root)


def test_foreign_arithmetic_case_refuses_before_any_body(tmp_path: Path) -> None:
    root, private, coord, parent = _inputs(tmp_path)
    job = _command(
        root, private, coord, "left", parent, ("test_arithmetic.py::test_square[foreign]",)
    )
    run = _execute_local_process(job, WorkerStop())
    assert run.state == "reaped" and run.retained and run.raw_code == 4
    assert not (coord / "left").exists()
    streams = "\n".join(
        path.read_text(encoding="utf-8")
        for path in (job.directory / "stdout.txt", job.directory / "stderr.txt")
        if path.is_file()
    )
    assert "outside admitted scope" in streams
    if job.report.exists():
        assert not any(
            json.loads(row).get("$report_type") == "TestReport"
            for row in job.report.read_bytes().splitlines()
        )
