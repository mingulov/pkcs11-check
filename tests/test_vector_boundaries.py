"""A positive case needs one occurrence, not three compatible rows."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.core.vector_coverage import VectorAudit
from tests.test_shard_plan import _capability
from tests.test_shard_plan_merge import _merge_cli, _planned_shard
from tests.test_vector_coverage import N, event, normal
from tests.test_vector_merge import reports
from tests.test_vector_shard_plan import FILE, vector_plan

_START = {"$report_type": "SessionStart"}
_FINISH = {"$report_type": "SessionFinish", "exitstatus": 0}
_UNIT = {"$report_type": "IsolatedUnitReport", "target": FILE, "attempt": 0}


def _split(raw: list[dict[str, Any]], kind: str, cut: int) -> None:
    if kind == "session":
        raw[cut:cut] = [_FINISH, _START]
    elif kind == "origin":
        for row in raw[cut:]:
            row["nodeid"] = "another/worker/" + row["nodeid"]
    elif kind in ("attempt", "repeat"):
        raw.insert(cut, dict(_UNIT, attempt=int(kind == "attempt")))
        raw.insert(0, _UNIT)
    else:
        raise AssertionError(kind)


def _require(root: Path, worker: Path, *, accepted: bool, policy: str = "all") -> dict[str, Any]:
    out = root / "out"
    result = _merge_cli(
        [
            "--plan",
            str(root / "plan"),
            str(worker),
            "--require-vectors",
            policy,
            "--output",
            str(out),
        ]
    )
    if not accepted:
        assert result.exit_code == 2, (result.output, result.exception)
        assert "vector phase" in result.output.lower(), result.output
        assert not (out / "results.json").exists()
        assert not (out / "vector-coverage.jsonl").exists()
        return {}
    assert result.exit_code == 0, (result.output, result.exception)
    block = json.loads((out / "results.json").read_bytes())["shards"]["plan"]
    assert block["vector_requirement"]["satisfied"]
    return block["vector_coverage"]


@pytest.mark.parametrize("kind", ["session", "attempt", "repeat", "origin"])
@pytest.mark.parametrize("cut", [1, 2, 3], ids=["after-setup", "after-call", "between-cases"])
@pytest.mark.parametrize("unsupported", [False, True])
def test_boundaries_belong_between_cases(
    tmp_path: Path, kind: str, cut: int, unsupported: bool
) -> None:
    plan = vector_plan(tmp_path / "plan", 1, 2)
    raw = reports(plan, 0)
    outcomes = dict.fromkeys(plan.admitted, "passed")
    if unsupported:
        call = raw[1]
        call["outcome"] = outcomes[call["nodeid"]] = "skipped"
        call["user_properties"][0][1].update(
            stage="unsupported",
            reason={"kind": "mechanism-not-advertised", "name": "CKM_ABSENT", "id": 9},
        )
    _split(raw, kind, cut)
    shard = _planned_shard(tmp_path, plan, 0, outcomes=outcomes, report_rows=raw)
    block = _require(
        tmp_path, shard, accepted=cut == 3, policy="applicable" if unsupported else "all"
    )
    if cut == 3:
        assert block["planned"] == 2
        assert block["positive_checks"] == 2 - int(unsupported)
        assert block["states"].get("unsupported", 0) == int(unsupported)


@pytest.mark.parametrize(
    "change",
    [
        {"target": ""},
        {"attempt": True},
        {"attempt": -1},
        {"supplement": True},
        {"skipped": 1, "reason": "not selected"},
    ],
)
def test_nonlaunch_markers_cannot_own_vector_phases(tmp_path: Path, change: dict[str, Any]) -> None:
    plan = vector_plan(tmp_path / "plan", 1, 2)
    raw = [dict(_UNIT, **change), *reports(plan, 0)]
    shard = _planned_shard(tmp_path, plan, 0, report_rows=raw)
    _require(tmp_path, shard, accepted=False)


@pytest.mark.parametrize(
    "before,after",
    [
        ([], []),
        ([], [_FINISH]),
        ([_START], []),
        ([_START], [_START, _FINISH]),
        ([_START], [dict(_FINISH, exitstatus=True)]),
        ([_START], [dict(_FINISH, exitstatus=5)]),
    ],
)
def test_no_orphan_or_unfinished_vector_session(
    before: list[dict[str, Any]], after: list[dict[str, Any]]
) -> None:
    obj = VectorAudit(assigned=(N,), vector_files=("kat/test_row.py",), capability=_capability())
    with pytest.raises(ValueError, match="session"):
        for row in [*before, *normal(), *after]:
            obj.observe(row)
        obj.finish({N: "passed"})


def test_setup_error_belongs_to_its_session_even_without_a_call() -> None:
    obj = VectorAudit(assigned=(N,), vector_files=("kat/test_row.py",), capability=_capability())
    for row in [
        _START,
        event("setup", "failed"),
        event("teardown"),
        dict(_FINISH, exitstatus=1),
    ]:
        obj.observe(row)
    result = obj.finish({N: "error"})[N]
    assert result["state"] == "error" and not result["attempted"] and not result["checked"]

    obj = VectorAudit(assigned=(N,), vector_files=("kat/test_row.py",), capability=_capability())
    obj.observe(_START)
    obj.observe(event("setup", "failed"))
    with pytest.raises(ValueError, match="vector phases cross SessionFinish"):
        obj.observe(dict(_FINISH, exitstatus=1))


def test_recovery_metadata_may_precede_an_independent_launch(tmp_path: Path) -> None:
    plan = vector_plan(tmp_path / "plan", 1, 2)
    raw = reports(plan, 0)
    raw[1]["nodeid"] = raw[1]["nodeid"].replace("/", "\\")
    raw[:0] = [dict(_UNIT, supplement=True), _FINISH, _START, dict(_UNIT, attempt=1)]
    worker = _planned_shard(tmp_path, plan, 0, report_rows=raw)
    assert _require(tmp_path, worker, accepted=True)["positive_checks"] == 2
