"""Whole-file placement evidence; collection uses only generated tests."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from pkcs11_check.cli import shard_cmd
from pkcs11_check.cli.app import app
from pkcs11_check.core.shard_plan import load_shard_plan
from pkcs11_check.core.sharding import DEFAULT_HEAVY_BASENAMES, plan_shards
from tests.test_shard_planner import (
    _plan_args,
    _workload_sha,
    runner,
)
from tests.test_shard_planner import _planner_env as _planner_env


@pytest.mark.parametrize(("k", "peak", "ceiling"), [(5, 54, 54), (6, 264, 45), (8, 88, 34)])
def test_file_concentration_is_not_a_wall_estimate(k: int, peak: int, ceiling: int) -> None:
    names = [*DEFAULT_HEAVY_BASENAMES[:5], *(f"test_plain_{i}.py" for i in range(264))]
    placements = plan_shards(sorted(names), k)
    assert sorted(x for group in placements for x in group) == sorted(names)
    assert all(placements) and max(map(len, placements)) == peak
    warning = shard_cmd._cold_file_advisory(placements)
    if peak == ceiling:
        assert warning is None
    else:
        assert warning and f"peak_files={peak}/269" in warning
        assert f"equal-count ceiling={ceiling}" in warning
        assert "not a time estimate" in warning


def test_cheap_and_expensive_tagged_files_reverse_the_preference() -> None:
    """Additive cost counterexample, not a wall-clock claim."""
    tagged = DEFAULT_HEAVY_BASENAMES[:5]
    ordinary = [f"test_plain_{i}.py" for i in range(264)]
    names = [*tagged, *ordinary]
    cold = plan_shards(sorted(names), 6)
    # A count-only control still isolates the five labels from one another.
    spread = [names[i::6] for i in range(6)]
    for groups in (cold, spread):
        assert sorted(x for group in groups for x in group) == sorted(names)
        assert all(groups)

    def peak(groups: list[list[str]], tagged_cost: int) -> int:
        return max(sum(tagged_cost if x in tagged else 1 for x in group) for group in groups)

    assert (peak(cold, 0), peak(spread, 0)) == (264, 44)
    assert (peak(cold, 660), peak(spread, 660)) == (660, 704)
    # Measured zero is data, not a reason to discard the file or restore the hint.
    prices = {x: 0.0 if x in tagged else 1.0 for x in names}
    measured = plan_shards(sorted(names), 6, duration_by_unit=prices)
    assert sorted(x for group in measured for x in group) == sorted(names)
    assert peak(measured, 0) == 44


def test_file_advisory_precedes_publication(
    _planner_env: dict[str, Path],
) -> None:
    env = _planner_env
    out = env["root"] / "plan"
    name = DEFAULT_HEAVY_BASENAMES[0]
    (env["tree"] / name).write_text("def test_only(): pass\n", encoding="ascii")
    printed = shard_cmd._err.print
    seen = []

    def before(message: str, **kwargs: Any) -> None:
        if "peak_files=" in message:
            seen.append(out.exists())
        printed(message, **kwargs)

    with patch.object(shard_cmd._err, "print", side_effect=before):
        result = runner.invoke(app, _plan_args(env, out))
    assert result.exit_code == 0, result.output
    assert seen == [False]
    assert "peak_files=3/4" in result.stderr
    plan = load_shard_plan(out)
    assert plan.shards[0].files == (name,)
    assert len(plan.shards[1].files) == 3
    assert "shard 0: ids=1 files=1" in result.stdout
    assert "shard 1: ids=4 files=3" in result.stdout


@pytest.mark.parametrize(
    ("profile", "status", "weights"),
    [
        ("absent", "absent", "basename-hints"),
        ("partial", "ignored", "basename-hints"),
        ("nonzero", "accepted", "file-duration-history"),
        ("zero", "accepted", "file-duration-history"),
    ],
)
def test_file_weight_source_and_binding(
    _planner_env: dict[str, Path],
    profile: str,
    status: str,
    weights: str,
) -> None:
    env = _planner_env
    out = env["root"] / "plan"
    identity = _workload_sha(env)
    args = _plan_args(env, out)
    if profile != "absent":
        costs = {"test_alpha.py": 40.0, "test_beta.py": 1.0, "test_gamma.py": 2.0}
        if profile == "zero":
            costs = dict.fromkeys(costs, 0.0)
        elif profile == "partial":
            del costs["test_gamma.py"]
        history = env["root"] / "history.json"
        history.write_text(
            json.dumps(
                {
                    "schema": 1,
                    "selection_identity_sha256": identity,
                    "files": costs,
                }
            ),
            encoding="ascii",
        )
        args.extend(("--duration-history", str(history)))
    result = runner.invoke(app, args)
    assert result.exit_code == 0, result.output
    plan = load_shard_plan(out)
    assert plan.duration_history.status == status
    assert f"weights={weights} history={status}" in result.stdout
    assert f"selection_identity_sha256: {identity}" in result.stdout.splitlines()
    assert "peak_files=" not in result.stderr
    assert all(s.files for s in plan.shards)
    assert sorted(n for s in plan.shards for n in s.nodeids) == list(plan.admitted)
    assert sorted(f for s in plan.shards for f in s.files) == [
        "test_alpha.py",
        "test_beta.py",
        "test_gamma.py",
    ]
    if profile == "zero":
        assert all(s.estimated_cost == 0 for s in plan.shards)
    if profile == "nonzero":
        assert sorted(s.estimated_cost for s in plan.shards) == [3.0, 40.0]
