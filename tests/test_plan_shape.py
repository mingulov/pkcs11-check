"""Read-only planner diagnostics. No provider, pytest dispatch or mounted corpus."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.cli.app import app
from pkcs11_check.core import shard_plan as sp
from tests._plain_cli_runner import PIPED, PlainCliRunner
from tests.test_shard_plan import N_EXCLUDED, _build
from tests.test_vector_shard_plan import CHAIN, FILE, cases, vector_plan

CLI = PlainCliRunner()


def review(plan: sp.ShardPlan, **entries: Any) -> dict[str, Any]:
    return dict(schema=1, plan_id=plan.plan_id, **entries)


def inspect(
    root: Path, *args: str, code: int = 0, policy: dict[str, Any] | bytes | None = None
) -> dict[str, Any]:
    commands = ["inspect-plan", str(root), *args]
    if policy is not None:
        p = root.parent / "review.json"
        p.write_bytes(policy if isinstance(policy, bytes) else json.dumps(policy).encode())
        commands.extend(["--review", str(p)])
    result = PIPED.invoke(app, commands)
    assert result.exit_code == code, result.output
    obj: dict[str, Any] = json.loads(result.output)
    assert obj["schema"] == 1
    assert obj["status"] == {0: "ok", 1: "review-required", 2: "error"}[code]
    return obj


def test_machine_readable_first_use_and_exclusions(tmp_path: Path) -> None:
    root = tmp_path / "plan"
    plan = _build(root)
    report = inspect(root)
    assert report == inspect(root)
    assert report["plan_id"] == plan.plan_id and report["transport_id"] == plan.transport_id
    assert report["pool"] == {
        "product_tree_sha256": plan.product_tree_sha256,
        "corpus_receipt_sha256": plan.corpus_receipt_sha256,
        "module_sha256": plan.module_sha256,
        "capability_sha256": plan.capability_identity.digest(),
        "runtime_equivalence_sha256": plan.runtime_equivalence_sha256,
        "requested_interface": plan.requested_interface,
        "slot_selector_value": plan.slot_selector_value,
        "isolation": plan.selection.isolation,
        "package_version": plan.package_version,
        "isolation_policy_sha256": plan.selection.isolation_policy_sha256,
        "destructive": plan.selection.destructive,
        "ckr_strict": plan.selection.ckr_strict,
    }
    assert report["basis"] == "whole-file-policy"
    assert report["history"] == plan.duration_history.to_dict()
    assert report["predicted_wall_s"] is None
    assert report["uncertainty"] == {"duration": "unknown", "applicability": "unknown"}
    assert report["vector_algorithm"] is None
    assert report["counts"] == dict(
        eligible=len(plan.eligible),
        selected=len(plan.selected),
        excluded=1,
        admitted=len(plan.admitted),
        declared_vectors=0,
    )
    assert [r["shard_id"] for r in report["jobs"]] == [0, 1]
    assert [r["node_digest"] for r in report["jobs"]] == [s.node_digest for s in plan.shards]
    assert N_EXCLUDED not in json.dumps(report)
    for name, row in report["files"].items():
        assert row["eligible_nodes"] == sum(n.split("::")[0] == name for n in plan.eligible)
        assert row["selected_nodes"] == row["nodes"] + row["excluded_nodes"]
    for r, shard in zip(report["jobs"], plan.shards, strict=True):
        assert r["weight"] == shard.estimated_cost
        assert r["nodes"] == len(shard.nodeids) and r["vector_nodes"] == 0
        assert r["files"] == len(shard.files)
    assert sp.load_shard_plan(root) == plan and not report["review_required"]


def test_vector_partition_bound_is_per_assigned_file_bundle(tmp_path: Path) -> None:
    root = tmp_path / "plan"
    plan = vector_plan(root, 6, n=360, extra=124)
    out = inspect(root, "--review-above", "60", code=1)
    assert out["vector_algorithm"] == "spread-vectors-v1"
    assert out["basis"] == "admitted-node-count" and out["counts"]["declared_vectors"] == 360
    assert out["review_required"] == [CHAIN]
    assert out["files"][CHAIN]["disposition"] == "unknown"
    assert out["files"][CHAIN]["largest_bundle"] == 124
    assert out["files"][FILE]["largest_bundle"] == 60
    assert out["files"][FILE]["disposition"] == "independent-vector"
    assert sum(r["vector_nodes"] for r in out["jobs"]) == 360
    assert [r["nodes"] for r in out["jobs"]] == [184, 60, 60, 60, 60, 60]
    policy = review(
        plan,
        atomic={CHAIN: "Whole feedback chain and one designated reporter."},
        elapsed_ms={CHAIN: 30000, FILE: 1},
    )
    ok = inspect(root, "--review-above", "60", "--warn-above-ms", "120", policy=policy)
    assert ok["files"][CHAIN]["reason"] == policy["atomic"][CHAIN]
    assert ok["files"][CHAIN]["disposition"] == "reviewed-atomic"
    assert ok["elapsed_warnings"] == [CHAIN] and ok["jobs"] == out["jobs"]
    too_big = inspect(root, "--review-above", "59", policy=policy, code=1)
    assert too_big["review_required"] == [FILE]
    assert sp.load_shard_plan(root) == plan


def test_one_node_can_hide_many_independent_cases(tmp_path: Path) -> None:
    root = tmp_path / "plan"
    plan = vector_plan(root, 3, n=9, extra=1)
    node = cases(CHAIN, 1)[0]
    stock = inspect(root, "--review-above", "1000")
    assert stock["files"][CHAIN]["disposition"] == "unknown"
    policy = review(plan, independent_cases={node: 8000})
    out = inspect(root, "--review-above", "1000", policy=policy, code=1)
    assert out["review_required"] == [CHAIN]
    row = out["files"][CHAIN]
    assert row["nodes"] == 1 and row["largest_bundle"] == 8000
    assert row["disposition"] == "reported-loop"
    assert out["jobs"] == stock["jobs"] and out["counts"] == stock["counts"]
    assert out["counts"]["declared_vectors"] == 9
    assert out["counts"]["admitted"] == 10


def test_explicit_history_not_seconds_proof(tmp_path: Path) -> None:
    root = tmp_path / "plan"
    history = sp.DurationHistory(status="accepted", receipt_sha256="b" * 64, ignored_reason=None)
    plan = vector_plan(
        root, 1, n=3, vector_files=(), duration_history=history, estimated_costs={FILE: 0.0}
    )
    out = inspect(
        root,
        "--review-above",
        "3",
        "--warn-above-ms",
        "250",
        policy=review(plan, elapsed_ms={FILE: 250}),
    )
    assert out["basis"] == "file-history-weight" and out["predicted_wall_s"] is None
    assert out["uncertainty"] == {"duration": "supplied-history", "applicability": "unknown"}
    assert out["jobs"][0]["weight"] == 0.0
    assert not out["elapsed_warnings"] and not out["review_required"]


@pytest.mark.parametrize(
    "case",
    [
        "duplicate",
        "missing",
        "stale",
        "extra",
        "bad_reason",
        "unknown_file",
        "unknown_id",
        "atomic_vector",
        "vector_loop",
        "atomic_loop",
        "empty_why",
        "bad_integer",
        "zero",
        "fraction",
        "negative_time",
        "bool_time",
        "bad_schema",
        "bad_utf8",
        "oversize",
        "bad_table",
        "elapsed_without_file",
        "file_under_exclusion",
        "bad_reason_encoding",
    ],
)
def test_review_does_not_authorize_or_reclassify(tmp_path: Path, case: str) -> None:
    root = tmp_path / "plan"
    plan = vector_plan(root, 3, n=9, extra=1)
    node = cases(CHAIN, 1)[0]
    policy: dict[str, Any] | bytes = {
        "bad_table": review(plan, atomic=[]),
        "elapsed_without_file": review(plan, elapsed_ms={"unknown.py": 10}),
        "file_under_exclusion": review(plan, independent_cases={N_EXCLUDED: 100}),
        "bad_reason_encoding": review(plan, atomic={CHAIN: "bad\ud800"}),
        "duplicate": b'{"schema":1,"schema":1,"plan_id":"' + plan.plan_id.encode() + b'"}',
        "missing": {},
        "stale": {"schema": 1, "plan_id": "a" * 64},
        "extra": review(plan, weight={CHAIN: 1}),
        "bad_reason": review(plan, atomic={CHAIN: True}),
        "unknown_file": review(plan, atomic={"orphan": "ordered"}),
        "unknown_id": review(plan, independent_cases={node + "x": 170}),
        "atomic_vector": review(plan, atomic={FILE: "an assertion cannot revoke the declaration"}),
        "vector_loop": review(plan, independent_cases={cases(FILE, 1)[0]: 50}),
        "atomic_loop": review(
            plan, atomic={CHAIN: "feedback chain"}, independent_cases={node: 100}
        ),
        "empty_why": review(plan, atomic={CHAIN: "  "}),
        "bad_integer": review(plan, independent_cases={node: True}),
        "zero": review(plan, independent_cases={node: 0}),
        "fraction": review(plan, independent_cases={node: 2.0}),
        "negative_time": review(plan, elapsed_ms={CHAIN: -1}),
        "bool_time": review(plan, elapsed_ms={CHAIN: False}),
        "bad_schema": {"schema": True, "plan_id": plan.plan_id},
        "bad_utf8": b"\xff",
        "oversize": json.dumps(review(plan)).encode() + b" " * (1024 * 1024),
    }[case]
    assert inspect(root, code=2, policy=policy)["errors"]
    assert sp.load_shard_plan(root) == plan


@pytest.mark.parametrize("flag", ["--review-above", "--warn-above-ms"])
def test_threshold_and_plan_must_be_valid(tmp_path: Path, flag: str) -> None:
    root = tmp_path / "plan"
    vector_plan(root, 2)
    assert inspect(root, flag, "0", code=2)["errors"]
    (root / "plan.json").write_text("{}", encoding="utf-8")
    assert inspect(root, code=2)["errors"]


def test_pair_job_summary_and_soft_durations(tmp_path: Path) -> None:
    root = tmp_path / "pair"
    plan = vector_plan(
        root, 3, n=48, extra=192, vector_files=(CHAIN, FILE), vector_algorithm="pair-minimax-v1"
    )
    out = inspect(root, "--warn-above-ms", "1", policy=review(plan, elapsed_ms={FILE: 5000}))
    assert out["elapsed_warnings"] == [FILE] and not out["review_required"]
    assert out["vector_algorithm"] == "pair-minimax-v1"
    assert [r["files"] for r in out["jobs"]] == [1, 1, 2]
    assert out["files"][CHAIN]["assigned_slots"] == out["files"][FILE]["assigned_slots"] == 2
    assert [out["files"][n]["largest_bundle"] for n in (CHAIN, FILE)] == [128, 32]
    assert out["files"][CHAIN]["elapsed_ms"] is None
    assert out["predicted_wall_s"] is None


def test_no_composite_silently_exempts_other_files(tmp_path: Path) -> None:
    root = tmp_path / "plan"
    plan = vector_plan(root, 2, n=21, extra=50)
    choices = review(plan, atomic={CHAIN: "Interdependent runs."}, elapsed_ms={CHAIN: 0})
    report = inspect(root, "--review-above", "10", policy=choices, code=1)
    assert report["review_required"] == [FILE]
    assert report["files"][CHAIN]["largest_bundle"] == 50
    assert report["files"][FILE]["largest_bundle"] == 11


def test_eligible_only_files_and_zero_ownership_are_explicit(tmp_path: Path) -> None:
    root = tmp_path / "plan"
    from tests.test_shard_plan import ALL_NODES

    plan = _build(root, eligible=ALL_NODES + ("test_filtered.py::test_rejected",))
    out = inspect(root, "--review-above", "1", code=1)
    assert out["review_required"] == ["test_beta.py"]
    rows = out["files"]
    for column, count in (
        ("eligible_nodes", "eligible"),
        ("selected_nodes", "selected"),
        ("excluded_nodes", "excluded"),
        ("nodes", "admitted"),
    ):
        assert sum(row[column] for row in rows.values()) == out["counts"][count]
    for name in ("test_filtered.py", "test_delta.py"):
        row = rows[name]
        assert row["disposition"] == "not-admitted"
        assert row["nodes"] == row["assigned_slots"] == row["largest_bundle"] == 0
        assert row["eligible_nodes"] == 1
    assert rows["test_delta.py"]["excluded_nodes"] == rows["test_delta.py"]["selected_nodes"] == 1
    assert (
        rows["test_filtered.py"]["excluded_nodes"]
        == rows["test_filtered.py"]["selected_nodes"]
        == 0
    )
    assert inspect(
        root, code=2, policy=review(plan, atomic={"test_filtered.py": "not eligible for exemption"})
    )["errors"]
