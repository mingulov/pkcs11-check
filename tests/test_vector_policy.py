"""Coverage policy is separate from case outcomes and never masks cleanup."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.core.vector_partition import vector_id
from tests.test_shard_plan import _build
from tests.test_shard_plan_merge import _merge_cli, _planned_shard
from tests.test_vector_costs import attempt
from tests.test_vector_merge import reports
from tests.test_vector_shard_cli import (
    SOURCE,
    run_panel,
)
from tests.test_vector_shard_cli import (
    _planner_env as _planner_env,
)
from tests.test_vector_shard_cli import (
    arithmetic as arithmetic,
)
from tests.test_vector_shard_plan import CHAIN, FILE, vector_plan


def invoke(
    root: Path,
    worker: Path,
    policy: str | None,
    *,
    code: int,
    tag: str = "result",
    with_plan: bool = True,
    project: bool = False,
) -> dict[str, Any]:
    out = root / tag
    args = [str(worker), "-o", str(out)]
    if with_plan:
        args.extend(["--plan", str(root / "plan")])
    if policy is not None:
        args.extend(["--require-vectors", policy])
    if project:
        args.extend(["--project-vector-costs", str(root / "plan")])
    result = _merge_cli(args)
    assert result.exit_code == code, (result.exception, result.output)
    if code == 2:
        assert not out.exists()
        if policy is None:
            assert "vector evidence refused" in result.output
        elif with_plan:
            assert "needs a vector plan" in result.output
        else:
            assert "requires --plan" in result.output
        return {}
    obj: dict[str, Any] = json.loads((out / "results.json").read_bytes())
    block = obj["shards"]["plan"]
    if policy is None:
        assert "vector_requirement" not in block
    else:
        assert "vector-requirement:" in result.output
        assert block["vector_requirement"]["schema"] == 1
        assert block["vector_requirement"]["policy"] == policy
    return obj


@pytest.mark.parametrize("unsupported", [(), (0, 2), (0, 1, 2, 3)])
@pytest.mark.parametrize("policy", ["applicable", "all"])
def test_acceptance_gate_does_not_change_accounting(
    tmp_path: Path, unsupported: tuple[int, ...], policy: str
) -> None:
    plan = vector_plan(tmp_path / "plan", 1, 4, extra=2)
    worker = attempt(tmp_path, plan, 0, unsupported=unsupported)
    baseline = invoke(tmp_path, worker, None, code=0, tag="normal")
    ok = not unsupported if policy == "all" else len(unsupported) < 4
    result = invoke(tmp_path, worker, policy, code=int(not ok), project=True)
    block = result["shards"]["plan"]
    assert block["vector_requirement"] == {
        "schema": 1,
        "policy": policy,
        "satisfied": ok,
        "without_checks": [FILE] if len(unsupported) == 4 else [],
    }
    assert block["vector_coverage"] == baseline["shards"]["plan"]["vector_coverage"]
    assert block["vector_coverage"]["accounting_complete"]
    assert block["vector_cost_projection"]["status"] == ("projected" if ok else "ignored")
    assert result["summary"] == baseline["summary"]
    assert (tmp_path / "normal/vector-coverage.jsonl").read_bytes() == (
        tmp_path / "result/vector-coverage.jsonl"
    ).read_bytes()


def test_positive_case_in_one_file_does_not_certify_another(tmp_path: Path) -> None:
    plan = vector_plan(tmp_path / "plan", 1, 4, extra=3, vector_files=(CHAIN, FILE))
    raw = reports(plan, 0)
    verdicts = dict.fromkeys(plan.admitted, "passed")
    for row in raw:
        if row["when"] != "call":
            continue
        node = row["nodeid"]
        if node.startswith(FILE + "::"):
            row["outcome"] = verdicts[node] = "skipped"
            row["user_properties"][0][1].update(
                stage="unsupported",
                reason={"kind": "mechanism-not-advertised", "name": "CKM_ABSENT", "id": 9},
            )
        else:
            row["user_properties"] = [
                ["pkcs11_vector", dict(schema=1, id=vector_id(node), stage="checked", reason=None)]
            ]
    worker = _planned_shard(tmp_path, plan, 0, report_rows=raw, outcomes=verdicts)
    result = invoke(tmp_path, worker, "applicable", code=1)
    block = result["shards"]["plan"]
    assert block["vector_requirement"]["without_checks"] == [FILE]
    assert not block["vector_requirement"]["satisfied"]
    assert block["vector_coverage"]["status"] == "partial_applicability"
    assert block["vector_coverage"]["checked"] == 3


@pytest.mark.parametrize("kind", ["xfail", "failure"])
@pytest.mark.parametrize("policy", ["applicable", "all"])
def test_requirement_does_not_relabel_findings_or_expected_deviations(
    tmp_path: Path, kind: str, policy: str
) -> None:
    plan = vector_plan(tmp_path / "plan", 1, 4)
    worker = attempt(tmp_path, plan, 0, xfail=kind == "xfail", failure=kind == "failure")
    result = invoke(tmp_path, worker, policy, code=1)
    assert result["summary"]["xfailed" if kind == "xfail" else "failed"] == 1
    assert not result["shards"]["plan"]["vector_requirement"]["satisfied"]


@pytest.mark.parametrize("policy", ["applicable", "all"])
def test_failed_comparisons_cannot_grant_coverage_or_cost_credit(
    tmp_path: Path, policy: str
) -> None:
    plan = vector_plan(tmp_path / "plan", 1, 2)
    raw = reports(plan, 0)
    for row in raw:
        if row["when"] == "call":
            row["outcome"] = "failed"
    worker = _planned_shard(
        tmp_path,
        plan,
        0,
        outcomes=dict.fromkeys(plan.admitted, "failed"),
        report_rows=raw,
        worker_exit_code=1,
        public_exit_class="finding_or_incomplete",
    )
    result = invoke(tmp_path, worker, policy, code=1, project=True)
    block = result["shards"]["plan"]
    coverage = block["vector_coverage"]
    assert coverage["attempted"] == coverage["checked"] == 2
    assert coverage["positive_checks"] == 0 and coverage["without_checks"] == [FILE]
    assert coverage["states"] == {"failed": 2} and coverage["status"] == "findings"
    assert not coverage["fully_checked"] and not block["vector_requirement"]["satisfied"]
    assert block["vector_cost_projection"]["status"] == "ignored"
    assert result["summary"]["failed"] == 2


@pytest.mark.parametrize("kind", ["whole", "without-plan", "unknown"])
def test_requirements_refuse_unsupported_modes_without_publication(
    tmp_path: Path, kind: str
) -> None:
    plan = _build(tmp_path / "plan") if kind == "whole" else vector_plan(tmp_path / "plan", 1, 3)
    worker = _planned_shard(tmp_path, plan, 0) if kind == "whole" else attempt(tmp_path, plan, 0)
    invoke(
        tmp_path,
        worker,
        "guess" if kind == "unknown" else "all",
        code=2,
        with_plan=kind != "without-plan",
    )


@pytest.mark.parametrize("idx", [0, 2])
def test_effect_witness_outside_call_is_a_contradiction(tmp_path: Path, idx: int) -> None:
    plan = vector_plan(tmp_path / "plan", 1, 2)
    raw = reports(plan, 0)
    raw[idx]["user_properties"] = raw[1]["user_properties"]
    worker = _planned_shard(tmp_path, plan, 0, report_rows=raw)
    invoke(tmp_path, worker, None, code=2)


@pytest.mark.parametrize("unsupported", [False, True])
def test_native_cleanup_skip_cannot_be_hidden_by_a_comparison_or_typed_absence(
    arithmetic: dict[str, Path], monkeypatch: pytest.MonkeyPatch, unsupported: bool
) -> None:
    source = SOURCE.replace(
        'emit("teardown")', 'emit("teardown")\n    pytest.skip("fixture cleanup not completed")'
    )
    if unsupported:
        source = source.replace(
            "# Admission", "if vec_id=='v6': p11_vector.unsupported_mechanism('CKM_ABSENT',9)"
        )
    rows = run_panel(
        arithmetic,
        monkeypatch,
        k=1,
        source=source,
        overrides={"v6": "unsupported"} if unsupported else {},
        status="incomplete",
        exit_code=1,
    )
    assert rows[-1]["phase_outcomes"] == [
        "passed",
        "skipped" if unsupported else "passed",
        "skipped",
    ]
    assert rows[-1]["checked"] is not unsupported
    result = json.loads((arithmetic["root"] / "out/results.json").read_bytes())
    coverage = result["shards"]["plan"]["vector_coverage"]
    assert coverage["skipped_teardowns"] == 1 and not coverage["fully_checked"]
    assert coverage["checked"] == 7 - int(unsupported)


@pytest.mark.parametrize("kind", ["missing", "worker-diagnostic"])
def test_requirement_cannot_promote_a_lost_attempt_or_mask_a_diagnostic(
    tmp_path: Path, kind: str
) -> None:
    plan = vector_plan(tmp_path / "plan", 2, 4)
    workers = [attempt(tmp_path, plan, 0)]
    if kind == "worker-diagnostic":
        nodes = plan.shards[1].nodeids
        workers.append(
            _planned_shard(
                tmp_path,
                plan,
                1,
                outcomes={nodes[0]: "failed"},
                state="incomplete",
                terminal_reason="harness_error",
                public_exit_class="harness_or_config",
                worker_exit_code=2,
                unaccounted=nodes[1:],
            )
        )
    out = tmp_path / "result"
    result = _merge_cli(
        [
            *map(str, workers),
            "--plan",
            str(tmp_path / "plan"),
            "-o",
            str(out),
            "--require-vectors",
            "applicable",
        ]
    )
    assert result.exit_code == (2 if kind == "worker-diagnostic" else 1), result.output
    obj = json.loads((out / "results.json").read_bytes())
    block = obj["shards"]["plan"]
    assert block["vector_coverage"]["checked"] == 2
    assert block["vector_coverage"]["status"] == "incomplete"
    assert obj["summary"]["incomplete"]
    assert not block["vector_requirement"]["satisfied"]
    rows = [json.loads(line) for line in (out / "vector-coverage.jsonl").read_bytes().splitlines()]
    assert [row["phase_outcomes"] for row in rows if row["shard_id"] == 1] == [
        [None, None, None]
    ] * 2


def test_expected_teardown_skip_is_not_an_observed_cleanup(tmp_path: Path) -> None:
    plan = vector_plan(tmp_path / "plan", 1, 2)
    raw = reports(plan, 0)
    verdicts = dict.fromkeys(plan.admitted, "passed")
    raw[2].update(outcome="skipped", wasxfail="fixture stage")
    verdicts[raw[2]["nodeid"]] = "xfailed"
    worker = _planned_shard(tmp_path, plan, 0, report_rows=raw, outcomes=verdicts)
    result = invoke(tmp_path, worker, None, code=1)
    assert result["summary"]["xfailed"] == 1
    coverage = result["shards"]["plan"]["vector_coverage"]
    assert coverage["skipped_teardowns"] == 1 and not coverage["accounting_complete"]
    assert coverage["positive_checks"] == 1 and coverage["checked"] == 2
