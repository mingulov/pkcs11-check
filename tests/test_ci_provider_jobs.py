"""CI jobs that run the whole suite against a pinned module."""

from __future__ import annotations

import ast
import re
from pathlib import Path
from typing import Any

import pytest
import yaml  # type: ignore[import-untyped]

from pkcs11_check.core.expected_failures import load_policy

_ROOT = Path(__file__).resolve().parents[1]
_WORKFLOW = _ROOT / ".github" / "workflows" / "ci.yml"
#: job: (folder under .github, commit variable, marker expression or None for every test)
_JOBS = {
    "provider-tessera": ("tessera", "TESSERA_COMMIT", "not (wycheproof or acvp)"),
    "provider-freehsm": ("freehsm", "FREEHSM_COMMIT", "${{ matrix.marker }}"),
}


#: jobs with a list of known findings
_LISTED = ["provider-tessera"]
#: job: how many tests it does not run for now
_LEFT_OUT = {"provider-tessera": 7, "provider-freehsm": 64}


def _job(name: str) -> dict[str, Any]:
    return yaml.safe_load(_WORKFLOW.read_text(encoding="utf-8"))["jobs"][name]


@pytest.mark.parametrize("name", list(_JOBS))
def test_provider_job_is_pinned_and_cannot_forgive_a_failure(name: str) -> None:
    folder, variable, marker = _JOBS[name]
    job = _job(name)
    assert re.fullmatch(r"[0-9a-f]{40}", job["env"][variable])
    assert job["permissions"] == {"contents": "read"}
    for scope in (job, *job["steps"]):
        assert scope.get("continue-on-error", False) is False
    keys = [s["with"]["key"] for s in job["steps"] if "cache" in s.get("uses", "")]
    assert any(f"env.{variable}" in key for key in keys)
    # Neither the module nor a report leaves the runner.
    assert not any("upload" in s.get("uses", "") for s in job["steps"])
    run = job["steps"][-1]["run"]
    assert "if" not in job["steps"][-1]
    assert f'--marker "{marker}"' in run
    listed = f"--expected-failures .github/{folder}/expected-failures.toml"
    # A job without a list of known findings takes none: any failed test is red.
    assert (listed in run) if name in _LISTED else ("--expected-failures" not in run)
    assert "scripts/check_gate_results.py" in run
    floor = r'(\d{4,}|"\$\{\{ matrix\.min-%s \}\}")'
    assert re.search(
        rf'--exit-code "\$status" --min-total {floor % "total"} '
        rf"--min-passed {floor % 'passed'}",
        run,
    )


@pytest.mark.parametrize("name", _LISTED)
def test_known_findings_name_existing_tests(name: str) -> None:
    folder = _ROOT / ".github" / _JOBS[name][0]
    nodes = list(load_policy(folder / "expected-failures.toml").cases)
    assert len(nodes) == len(set(nodes))
    for node in nodes:
        path, *parts = node.split("[")[0].split("::")
        source = (_ROOT / "src/pkcs11_check/testcases" / path).read_text(encoding="utf-8")
        scope: list[ast.stmt] = ast.parse(source).body
        for part in parts:
            found = [n for n in scope if getattr(n, "name", None) == part]
            assert found, node
            scope = getattr(found[0], "body", [])


def _check_left_out(listing: str, count: int) -> None:
    lines = (_ROOT / listing).read_text(encoding="utf-8").splitlines()
    nodes = [line for line in lines if line and not line.startswith("#")]
    # Adding one more is a decision, not an edit of the list.
    assert len(nodes) == len(set(nodes)) == count
    for node in nodes:
        path, *parts = node.split("[")[0].split("::")
        scope: list[ast.stmt] = ast.parse((_ROOT / path).read_text(encoding="utf-8")).body
        for part in parts:
            found = [n for n in scope if getattr(n, "name", None) == part]
            assert found, node
            scope = getattr(found[0], "body", [])


@pytest.mark.parametrize("name", list(_JOBS))
def test_the_left_out_tests_are_counted_and_the_job_says_so(name: str) -> None:
    step = _job(name)["steps"][-1]
    _check_left_out(step["env"]["P11TEST_DISABLED_TESTS_FILE"], _LEFT_OUT[name])
    assert "Not run in this job for now" in step["run"]
    assert "grep -v '^#' \"$P11TEST_DISABLED_TESTS_FILE\"" in step["run"]


def test_the_freehsm_parts_together_select_every_test() -> None:
    parts = _job("provider-freehsm")["strategy"]["matrix"]["include"]
    *vectors, rest = (part["marker"] for part in parts)
    assert vectors == ["wycheproof", "(acvp or cctv) and not wycheproof"]
    # The last part is the complement of the others, so no test is left over.
    assert rest == "not (wycheproof or acvp or cctv)"
    assert all(part["min-total"] >= 1000 and part["min-passed"] >= 1000 for part in parts)
    assert "fetch-data all" in "".join(s.get("run", "") for s in _job("provider-freehsm")["steps"])


#: modules of provider-released, in the order of its last steps
_RELEASED = ("haskoki", "bouncyhsm")


def test_released_modules_are_pinned() -> None:
    job = _job("provider-released")
    assert job["permissions"] == {"contents": "read"}
    for scope in (job, *job["steps"]):
        assert scope.get("continue-on-error", False) is False
    assert not any("upload" in step.get("uses", "") for step in job["steps"])
    (get,) = (s["run"] for s in job["steps"] if s.get("name") == "Get the released modules")
    # The archive is one exact file, whatever the release page offers later.
    assert len(re.findall(r"^VERSION=[0-9.]+ \\$", get, re.M)) == len(_RELEASED)
    assert len(re.findall(r"^SHA256=[0-9a-f]{64} \\$", get, re.M)) == len(_RELEASED)
    for module in _RELEASED:
        assert f'bash .github/{module}/fetch.sh "$HOME/{module}"' in get
        fetch = (_ROOT / ".github" / module / "fetch.sh").read_text(encoding="utf-8")
        assert "sha256sum --check --strict" in fetch and "v$VERSION/" in fetch


@pytest.mark.parametrize("module", _RELEASED)
def test_a_failed_test_of_a_released_module_is_red(module: str) -> None:
    job = _job("provider-released")
    step = job["steps"][_RELEASED.index(module) - len(_RELEASED)]
    # The second module also runs when the first one failed.
    assert step.get("if", "${{ !cancelled() }}") == "${{ !cancelled() }}"
    run = step["run"]
    assert f'bash .github/{module}/with-tokens.sh "$HOME/{module}" 4 ' in run
    assert "--expected-failures" not in run
    floors = re.search(r'--exit-code "\$status" --min-total (\d+) --min-passed (\d+)', run)
    assert floors and int(floors[1]) >= 3900 and int(floors[2]) >= 1400
    names = f"{job['env']['SHARED_TESTS']} {step['env']['MORE_TESTS']}".split()
    assert len(names) == len(set(names))
    for name in names:
        assert (_ROOT / f"src/pkcs11_check/testcases/test_{name}.py").is_file(), name
