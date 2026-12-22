"""Each CI lane must retain the full meta-test suite across both scopes."""

from __future__ import annotations

from pathlib import Path

import pytest

from scripts.ci_meta_scope import read_parallel_files, write_meta_partition

_BROAD_JOBS = {
    "meta-tests": ("ubuntu-latest", "-v"),
    "meta-tests-ascii-locale": ("ubuntu-latest", "-q"),
    "meta-macos": ("macos-latest", "-v"),
    "smoke-windows": ("windows-latest", "-v"),
}
_ROOT = Path(__file__).resolve().parents[1]
_WORKFLOW = _ROOT / ".github" / "workflows" / "ci.yml"


@pytest.mark.parametrize("lane", list(_BROAD_JOBS))
def test_broad_lane_runs_the_full_suite(lane: str) -> None:
    """The safe batch is the exact complement of --ignore in the stock serial suite."""
    import yaml

    workflow = yaml.safe_load(_WORKFLOW.read_text(encoding="utf-8"))
    job = workflow["jobs"][lane]
    runner, verbosity = _BROAD_JOBS[lane]
    assert job["runs-on"] == runner
    steps = job["steps"]
    names = ("Prepare meta-test scopes", "File-affine meta-tests", "Serial meta-test remainder")
    matching = [step for step in steps if step.get("name") in names]
    assert [step["name"] for step in matching] == list(names)
    plan, parallel, serial = matching
    assert plan["id"] == "meta_scopes"
    assert plan["run"].strip() == "uv run python scripts/ci_meta_scope.py"
    assert "if" not in plan and "if" not in parallel and "if" not in job
    assert serial["if"] == "${{ !cancelled() && steps.meta_scopes.outcome == 'success' }}"
    flags = f"{verbosity} --tb=short --timeout=60 -o addopts="
    assert parallel["run"].strip() == (
        'uv run pytest "@.ci-meta-scope/parallel.args" '
        f"{flags} -n 3 --dist=loadfile --max-worker-restart=0"
    )
    assert serial["run"].strip() == f'uv run pytest tests/ "@.ci-meta-scope/serial.args" {flags}'
    assert [
        s for s in steps if str(s.get("run", "")).split()[:4] == ["uv", "run", "pytest", "tests/"]
    ] == [serial]
    if lane == "smoke-windows":
        assert parallel["shell"] == serial["shell"] == "pwsh"
    for scope in (job, plan, parallel, serial):
        assert scope.get("continue-on-error", False) is False
    for step in (parallel, serial):
        env = {**workflow.get("env", {}), **job.get("env", {}), **step.get("env", {})}
        assert env.get("PKCS11_CHECK_REQUIRE_GIT_GUARDS") == "1"
        assert not env.get("PYTEST_ADDOPTS")
        if lane == "meta-tests-ascii-locale":
            assert env["LANG"] == env["LC_ALL"] == "C"
            assert env["PYTHONUTF8"] == env["PYTHONCOERCECLOCALE"] == "0"


def test_partition_excludes_exactly_the_admitted_whole_files(tmp_path: Path) -> None:
    roster = read_parallel_files(_ROOT)
    assert len(roster) >= 3
    out = tmp_path / "scopes"
    write_meta_partition(_ROOT, out)
    assert (out / "parallel.args").read_text(encoding="ascii").splitlines() == list(roster)
    assert (out / "serial.args").read_text(encoding="ascii").splitlines() == [
        f"--ignore={file}" for file in roster
    ]
    with pytest.raises(FileExistsError):
        write_meta_partition(_ROOT, out)


@pytest.mark.parametrize(
    "manifest",
    [
        "",
        "tests/test_a.py\ntests/test_a.py",
        "--collect-only",
        "tests/sub/test_a.py",
        "tests/test_a.py::test_a",
        "../test_a.py",
        "tests/test_missing.py",
    ],
)
def test_partition_refuses_invalid_or_missing_whole_files(tmp_path: Path, manifest: str) -> None:
    sub = tmp_path / "tests"
    sub.mkdir()
    (sub / "test_a.py").write_text("def test_sum():\n    assert 8 + 1 == 9\n", encoding="utf-8")
    (sub / "_ci_parallel_meta_files.txt").write_text(manifest, encoding="ascii")
    out = tmp_path / "scopes"
    with pytest.raises(ValueError):
        write_meta_partition(tmp_path, out)
    assert not out.exists()
