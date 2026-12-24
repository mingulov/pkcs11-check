"""Each CI lane must run the whole meta-test suite, not a narrowed slice."""

from __future__ import annotations

from pathlib import Path

import pytest

#: The four broad lanes: (job name) -> (runner, verbosity flag).
_BROAD_JOBS = {
    "meta-tests": ("ubuntu-latest", "-v"),
    "meta-tests-ascii-locale": ("ubuntu-latest", "-q"),
    "meta-macos": ("macos-latest", "-v"),
    "smoke-windows": ("windows-latest", "-v"),
}
#: Each file stays whole and in order on one process; a lost process is never replaced.
#: A test that hangs prints its stack shortly before its own time limit (tests/_stack_dump.py).
#: No ``faulthandler_timeout``: its watchdog reads frames without the GIL and can crash a
#: busy test, which a test with a longer limit of its own is after 50 s.
_PARALLEL = "-n 2 --dist=loadfile --max-worker-restart=0"
#: Lanes that run the suite in two parts side by side. macOS runners are scarce: one job.
_IN_PARTS = ("meta-tests", "meta-tests-ascii-locale", "smoke-windows")
_PART = "--ci-part=${{ matrix.part }}/2"
_WORKFLOW = Path(__file__).resolve().parents[1] / ".github" / "workflows" / "ci.yml"


@pytest.mark.parametrize("lane", list(_BROAD_JOBS))
def test_broad_lane_runs_the_full_suite(lane: str) -> None:
    """The pinned broad-step command rejects silent narrowing.

    An addopts-only guard cannot see ``--collect-only`` appended to the
    command, a narrowed target, or a step the workflow allows to fail, so
    this pins the exact simple command per lane instead of parsing shell.
    Deliberate lane changes -- a resharding included -- must update this
    contract together with a coverage review, not just relax it.
    """
    import yaml

    workflow = yaml.safe_load(_WORKFLOW.read_text(encoding="utf-8"))
    job = workflow["jobs"][lane]
    runner, verbosity = _BROAD_JOBS[lane]
    assert job["runs-on"] == runner
    broad = [
        step
        for step in job["steps"]
        if str(step.get("run", "")).split()[:4] == ["uv", "run", "pytest", "tests/"]
    ]
    assert len(broad) == 1
    step = broad[0]
    for scope in (job, step):
        assert "if" not in scope
        assert scope.get("continue-on-error", "false") == "false"
    env = {**workflow.get("env", {}), **job.get("env", {}), **step.get("env", {})}
    assert env.get("PKCS11_CHECK_REQUIRE_GIT_GUARDS") == "1"
    assert not env.get("PYTEST_ADDOPTS")
    if lane == "meta-tests-ascii-locale":
        assert env["LANG"] == env["LC_ALL"] == "C"
        assert env["PYTHONUTF8"] == env["PYTHONCOERCECLOCALE"] == "0"

    command = f"uv run pytest tests/ {verbosity} --tb=short --timeout=60 -o addopts= {_PARALLEL}"
    later = job["steps"][job["steps"].index(step) + 1 :]
    if lane in _IN_PARTS:
        # Every part runs, whatever the other does; what follows the suite runs once.
        # On Linux one after the other: together they take no longer than one part on Windows.
        limit = {} if lane == "smoke-windows" else {"max-parallel": 1}
        assert job["strategy"] == {"fail-fast": False, **limit, "matrix": {"part": [1, 2]}}
        assert all(other.get("if") == "matrix.part == 1" for other in later)
        command = f"{command} {_PART}"
    else:
        assert "strategy" not in job
        assert all("if" not in other for other in later)
    assert all("if" not in other for other in job["steps"][: job["steps"].index(step)])
    assert step["run"].strip() in (
        command,
        f"{command} --durations=25 --durations-min=0.25",
    )


def test_the_parts_are_checked_to_add_up_to_the_whole_collection() -> None:
    """A test that no part selects would silently never run."""
    import yaml

    job = yaml.safe_load(_WORKFLOW.read_text(encoding="utf-8"))["jobs"]["meta-tests"]
    parts = len(job["strategy"]["matrix"]["part"])
    guards = [s for s in job["steps"] if "tests._ci_parts" in str(s.get("run", ""))]
    assert len(guards) == 1
    assert guards[0]["run"].strip() == f"uv run python -m tests._ci_parts {parts}"
    # Part 1 always exists. No status function, so a failed earlier step skips it.
    assert guards[0]["if"] == "matrix.part == 1"
    # No failure is forgiven: a skipped guard always comes with a red job.
    for scope in (job, *job["steps"]):
        assert scope.get("continue-on-error", False) is False
