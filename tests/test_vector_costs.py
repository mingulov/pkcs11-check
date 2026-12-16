"""No provider, no real dataset: project verified phases onto another plan."""

from __future__ import annotations

import hashlib
import json
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.core.shard_plan import ShardPlan
from tests.test_shard_plan import _capability, _selection
from tests.test_shard_plan_merge import _merge_cli, _planned_shard
from tests.test_vector_merge import reports
from tests.test_vector_shard_cli import _planner_env as _planner_env
from tests.test_vector_shard_cli import arithmetic as arithmetic
from tests.test_vector_shard_plan import FILE, vector_plan


def attempt(
    root: Path,
    plan: ShardPlan,
    shard: int,
    *,
    unsupported: tuple[int, ...] = (),
    below: tuple[int, ...] = (),
    xfail: bool = False,
    failure: bool = False,
) -> Path:
    raw = reports(plan, shard)
    verdicts = dict.fromkeys(plan.shards[shard].nodeids, "passed")
    for row in raw:
        nodeid = row["nodeid"]
        if row["when"] != "call" or not nodeid.startswith(FILE + "::"):
            continue
        i = int(nodeid.rsplit("-tc", 1)[1][:-1])
        row["duration"] = 0.0 if i in below else (i + 1) * 0.0001
        prop = row["user_properties"][0][1]
        if i in unsupported:
            row["outcome"] = verdicts[nodeid] = "skipped"
            prop.update(
                stage="unsupported",
                reason={"kind": "mechanism-not-advertised", "name": "CKM_ABSENT", "id": 9},
            )
        elif i == 0 and xfail:
            row["outcome"] = "skipped"
            row["wasxfail"] = "known issue"
            verdicts[nodeid] = "xfailed"
            prop.update(stage="attempted")
        elif i == 0 and failure:
            row["outcome"] = verdicts[nodeid] = "failed"
            prop.update(stage="attempted")
    return _planned_shard(
        root,
        plan,
        shard,
        outcomes=verdicts,
        report_rows=raw,
        worker_exit_code=int(failure),
        public_exit_class="finding_or_incomplete" if failure else "clean",
    )


def project(
    root: Path, *workers: Path, code: int = 0, target: str = "next", out: str = "result"
) -> dict[str, Any]:
    result = _merge_cli(
        [
            "--plan",
            str(root / "plan"),
            "--project-vector-costs",
            str(root / target),
            *map(str, workers),
            "--output",
            str(root / out),
        ]
    )
    assert result.exit_code == code, (result.exception, result.output)
    if code == 2:
        assert "projected" not in result.output
        return {}
    obj = json.loads((root / out / "results.json").read_bytes())
    block = obj["shards"]["plan"]
    projection = block["vector_cost_projection"]
    assert projection["schema"] == 1
    assert "vector-costs:" in result.output
    assert projection["status"] in result.output
    return projection


def tree(path: Path) -> dict[str, str]:
    return {
        str(p.relative_to(path)): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in path.rglob("*")
        if p.is_file()
    }


def test_replay_one_to_three_separates_applicability_and_setup(tmp_path: Path) -> None:
    first = vector_plan(tmp_path / "plan", 1, 6)
    next_plan = vector_plan(tmp_path / "next", 3, 6)
    old = tree(tmp_path / "plan")
    new = tree(tmp_path / "next")
    worker = attempt(tmp_path, first, 0, unsupported=(1, 3))
    before = tree(worker)
    obj = project(tmp_path, worker, target="next/plan.json")
    assert obj["status"] == "projected" and obj["basis"] == "single-prior-vector-call"
    assert obj["source_plan_id"] == first.plan_id and obj["target_plan_id"] == next_plan.plan_id
    assert obj["source_transport_id"] == first.transport_id
    assert obj["target_transport_id"] == next_plan.transport_id
    assert obj["coverage_sha256"] == tree(tmp_path / "result")["vector-coverage.jsonl"]
    assert obj["prior_setup_us"] == obj["prior_teardown_us"] == 6000
    assert obj["peak_vector_call_us"] == 900
    assert obj["predicted_wall_us"] is None
    shards = obj["shards"]
    assert [s["shard_id"] for s in shards] == [0, 1, 2]
    assert [s["checked"]["count"] for s in shards] == [1, 1, 2]
    assert [s["checked"]["known_call_us"] for s in shards] == [100, 500, 900]
    assert [s["unsupported"]["count"] for s in shards] == [1, 1, 0]
    assert [s["unsupported"]["known_call_us"] for s in shards] == [400, 200, None]
    assert [s["projected_vector_call_us"] for s in shards] == [500, 700, 900]
    assert all(s["ordinary_unknown"] == 0 for s in shards)
    assert (
        old == tree(tmp_path / "plan") and new == tree(tmp_path / "next") and before == tree(worker)
    )


def test_no_prior_support_does_not_make_an_operation_free(tmp_path: Path) -> None:
    plan = vector_plan(tmp_path / "plan", 1, 6, extra=2)
    vector_plan(tmp_path / "next", 2, 6, extra=2)
    obj = project(tmp_path, attempt(tmp_path, plan, 0, unsupported=tuple(range(6))))
    assert obj["status"] == "projected"
    assert obj["applicability"] == "no_applicable"
    assert sum(s["ordinary_unknown"] for s in obj["shards"]) == 2
    assert all(s["checked"]["known_call_us"] is None for s in obj["shards"])
    assert sum(s["unsupported"]["known_call_us"] for s in obj["shards"]) == 2100
    assert obj["predicted_wall_us"] is None


def test_zero_stays_unresolved(tmp_path: Path) -> None:
    plan = vector_plan(tmp_path / "plan", 1, 6)
    vector_plan(tmp_path / "next", 2, 6)
    obj = project(tmp_path, attempt(tmp_path, plan, 0, below=(0,)))
    assert obj["status"] == "projected" and obj["peak_vector_call_us"] is None
    assert obj["shards"][0]["checked"] == {"count": 3, "known_call_us": 800, "below_resolution": 1}
    assert obj["shards"][0]["projected_vector_call_us"] is None
    assert obj["shards"][1]["projected_vector_call_us"] == 1200


@pytest.mark.parametrize(
    "change",
    [
        {"module_sha256": "e" * 64},
        {"runtime_equivalence_sha256": "e" * 64},
        {"corpus_receipt_sha256": "e" * 64},
        {"product_tree_sha256": "e" * 64},
        {"package_version": "0.4.1"},
        {"slot_selector_value": 1},
        {"requested_interface": "3.0"},
        {"capability_identity": replace(_capability(), advertised_mechanisms=("OTHER",))},
        {"selection": replace(_selection(), match="test_value")},
        {"selection": replace(_selection(), ckr_strict=True)},
        {"selection": replace(_selection(), disabled_baseline_sha256="e" * 64)},
        {"n": 5},
        {"n": 7},
        {"extra": 1},
    ],
)
def test_incompatible_target_is_advisory_only(tmp_path: Path, change: dict[str, Any]) -> None:
    plan = vector_plan(tmp_path / "plan", 1, 6)
    vector_plan(tmp_path / "next", 2, **{"n": 6, **change})
    obj = project(tmp_path, attempt(tmp_path, plan, 0))
    assert obj == {"schema": 1, "status": "ignored", "reason": "incompatible-workload"}


@pytest.mark.parametrize(
    "error", ["missing", "invalid", "incomplete", "failure", "xfail", "alias", "duplicate"]
)
def test_failed_estimate_cannot_convert_a_verdict(tmp_path: Path, error: str) -> None:
    plan = vector_plan(tmp_path / "plan", 2, 6)
    target = tmp_path / "next"
    if error != "missing":
        vector_plan(target, 1, 6)
    if error == "invalid":
        (target / "plan.json").write_bytes(b"{}")
    before = tree(target)
    workers = [attempt(tmp_path, plan, 0, failure=error == "failure", xfail=error == "xfail")]
    if error != "incomplete":
        workers.append(attempt(tmp_path, plan, 1))
    if error == "duplicate":
        workers.append(workers[0])
    code = 2 if error in ("alias", "duplicate") else int(error in ("incomplete", "failure"))
    obj = project(tmp_path, *workers, code=code, out="next" if error == "alias" else "result")
    if code != 2:
        assert obj["status"] == "ignored" and "shards" not in obj
    else:
        assert not (tmp_path / "result").exists()
    assert tree(target) == before


def test_project_complete_native_cli(
    arithmetic: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    from pkcs11_check.cli.app import app
    from pkcs11_check.core.shard_plan import load_shard_plan
    from tests.test_shard_planner import _plan_args
    from tests.test_vector_shard_cli import CLI, IDS, SOURCE, run_panel

    absent = ("v0", "v4")
    source = SOURCE.replace(
        "# Admission", f"if vec_id in {absent!r}: p11_vector.unsupported_mechanism('CKM_ABSENT',9)"
    )
    rows = run_panel(
        arithmetic,
        monkeypatch,
        k=1,
        source=source,
        overrides=dict.fromkeys(absent, "unsupported"),
        status="partial_applicability",
    )
    root = arithmetic["root"]
    # Replan without reading past attempts. The projection is optional
    # and has no path to election, dispatch, or acceptance.
    args = _plan_args(arithmetic, root / "next", "--isolation", "file")
    args[args.index("--shards") + 1] = "3"
    result = CLI.invoke(app, args)
    assert result.exit_code == 0, (result.exception, result.output)
    target = load_shard_plan(root / "next", testcases_root=arithmetic["tree"])
    assert target.admitted == IDS
    old = (root / "events.txt").read_bytes()
    obj = project(root, root / "attempt-0")
    assert obj["status"] == "projected" and obj["applicability"] == "partial_applicability"
    raw = [
        json.loads(line) for line in (root / "attempt-0" / "report.jsonl").read_bytes().splitlines()
    ]
    calls = {
        event["nodeid"].rsplit("/", 1)[-1]: round(1_000_000 * event["duration"])
        for event in raw
        if event.get("$report_type") == "TestReport" and event.get("when") == "call"
    }
    assert sorted(calls) == list(IDS)
    assert len(rows) == 7
    for assigned, estimate in zip(target.shards, obj["shards"], strict=True):
        for kind in ("checked", "unsupported"):
            times = [
                calls[node]
                for node in assigned.nodeids
                if (node.split("[")[-1][:-1] in absent) == (kind == "unsupported")
            ]
            assert estimate[kind] == {
                "count": len(times),
                "known_call_us": sum(times) or None,
                "below_resolution": times.count(0),
            }
    assert (root / "events.txt").read_bytes() == old
    assert (root / "result" / "vector-coverage.jsonl").read_bytes() == (
        root / "out" / "vector-coverage.jsonl"
    ).read_bytes()


def test_not_a_legacy_merge_flag(tmp_path: Path) -> None:
    result = _merge_cli(
        ["--project-vector-costs", str(tmp_path / "next"), "-o", str(tmp_path / "out")]
    )
    assert result.exit_code == 2
    assert "requires --plan" in result.output
    assert not (tmp_path / "out").exists()


@pytest.mark.parametrize("damage", ["digest", "missing", "extra", "attempt", "swapped"])
def test_damage_to_newly_staged_evidence_is_fatal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, damage: str
) -> None:
    from pkcs11_check.core import vector_receipts

    plan = vector_plan(tmp_path / "plan", 1, 6)
    vector_plan(tmp_path / "next", 3, 6)
    old = vector_receipts.write_vector_coverage

    def changed(*args: Any, **kw: Any) -> dict[str, Any]:
        coverage = old(*args, **kw)
        path = args[0] / "vector-coverage.jsonl"
        rows = path.read_bytes().splitlines(keepends=True)
        if damage == "digest":
            rows[-1] = rows[-1][:-1] + b" \n"
        elif damage == "missing":
            rows.pop()
        elif damage == "extra":
            rows.append(rows[0])
        elif damage == "attempt":
            rows[0] = json.dumps({**json.loads(rows[0]), "attempt_id": "other"}).encode() + b"\n"
        else:
            rows.reverse()
        path.write_bytes(b"".join(rows))
        return coverage

    monkeypatch.setattr(vector_receipts, "write_vector_coverage", changed)
    out = tmp_path / "result"
    out.mkdir()
    (out / "old").write_bytes(b"unchanged")
    before = tree(out)
    project(tmp_path, attempt(tmp_path, plan, 0), code=2)
    assert tree(out) == before
