"""CI leaves room for the other repositories of the account.

The free plan runs 20 jobs at a time for the whole account. The workflows that run for a
push or a pull request share one queue, and no run of them has more than 12 jobs at a time.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import yaml  # type: ignore[import-untyped]

_WORKFLOWS = Path(__file__).resolve().parents[1] / ".github" / "workflows"
_MOST_JOBS = 12


def _workflow(path: Path) -> dict[str, Any]:
    # BaseLoader keeps `on` a string instead of the YAML 1.1 boolean True.
    loaded: dict[str, Any] = yaml.load(path.read_text(encoding="utf-8"), Loader=yaml.BaseLoader)
    return loaded


_AUTOMATIC = [
    path.name
    for path in sorted(_WORKFLOWS.glob("*.yml"))
    if {"push", "pull_request"} & set(_workflow(path)["on"])
]


def _width(job: dict[str, Any]) -> int:
    """How many machines the job takes at a time."""
    strategy = job.get("strategy", {})
    matrix = strategy.get("matrix")
    if matrix is None:
        return 1
    assert len(matrix) == 1, "count the combinations of a larger matrix here"
    (values,) = matrix.values()
    return min(len(values), int(strategy.get("max-parallel", len(values))))


def test_both_ordinary_workflows_are_looked_at() -> None:
    assert _AUTOMATIC == ["ci.yml", "provider-profile-smoke.yml"]


@pytest.mark.parametrize("name", _AUTOMATIC)
def test_runs_wait_in_one_queue_and_none_is_dropped(name: str) -> None:
    assert _workflow(_WORKFLOWS / name)["concurrency"] == {
        "group": "ci",
        "queue": "max",
        "cancel-in-progress": "false",
    }


@pytest.mark.parametrize("name", _AUTOMATIC)
def test_a_run_may_only_read_the_repository(name: str) -> None:
    workflow = _workflow(_WORKFLOWS / name)
    only_read = {"contents": "read"}
    assert workflow["permissions"] == only_read
    assert all(job.get("permissions", only_read) == only_read for job in workflow["jobs"].values())


@pytest.mark.parametrize("name", _AUTOMATIC)
def test_a_run_has_few_jobs_at_a_time(name: str) -> None:
    jobs = _workflow(_WORKFLOWS / name)["jobs"]
    first = {job for job, body in jobs.items() if "needs" not in body}
    later = set(jobs) - first
    # A job that waits for one job of the second stage takes over its machine.
    follows = {job: jobs[job]["needs"] for job in later if isinstance(jobs[job]["needs"], str)}
    second = later - set(follows)
    assert set(follows.values()) <= second and len(set(follows.values())) == len(follows)
    assert all(_width(jobs[job]) <= _width(jobs[before]) for job, before in follows.items())
    # The second stage waits for all of the first one, so the two never overlap.
    assert all(set(jobs[job]["needs"]) == first for job in second)
    for stage in (first, second):
        assert sum(_width(jobs[job]) for job in stage) <= _MOST_JOBS, sorted(stage)


def test_a_failure_does_not_hide_the_result_of_the_job_that_follows() -> None:
    """A job that only waits for its turn runs after a failure too.

    It does not run after a cancel, or if the first stage failed and the other job never began.
    """
    jobs = _workflow(_WORKFLOWS / "ci.yml")["jobs"]
    waiting = {job: body for job, body in jobs.items() if isinstance(body.get("needs"), str)}
    assert waiting
    for job, body in waiting.items():
        began = f"needs.{body['needs']}.result != 'skipped'"
        assert body.get("if") == f"${{{{ !cancelled() && {began} }}}}", job


def test_macos_starts_only_by_hand_for_a_branch_or_a_pull_request() -> None:
    """A free macOS machine can take hours, so neither a merge nor a release waits for one."""
    workflow = _workflow(_WORKFLOWS / "macos.yml")
    assert set(workflow["on"]) == {"workflow_dispatch"}
    assert set(workflow["on"]["workflow_dispatch"]["inputs"]) == {"pull_request"}
    assert workflow["permissions"] == {"contents": "read"}
    (job,) = workflow["jobs"].values()
    # Code from a fork must leave nothing behind that a run for `main` uses.
    with_options = {
        step.get("uses", "").partition("@")[0]: step.get("with") for step in job["steps"]
    }
    assert with_options["astral-sh/setup-uv"] == {"enable-cache": "false"}
    assert with_options["actions/checkout"]["persist-credentials"] == "false"
    # The number goes into no command: it only names what is checked out.
    text = (_WORKFLOWS / "macos.yml").read_text(encoding="utf-8")
    assert "inputs." not in "".join(step.get("run", "") for step in job["steps"])
    assert text.count("format('refs/pull/{0}/merge', inputs.pull_request)") == 1
    for name in _AUTOMATIC:
        runners = [job.get("runs-on", "") for job in _workflow(_WORKFLOWS / name)["jobs"].values()]
        assert not [runner for runner in runners if "macos" in runner], name
