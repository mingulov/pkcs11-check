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


#: lists of known findings: they run, and the job names them
_LISTED = ("tessera", "freehsm", "haskoki", "bouncyhsm")
#: list of tests that do not run: how many there are. The other lists are for NSS.
_LEFT_OUT = {
    "freehsm/left-out-tests.txt": 1,
    "bouncyhsm/left-out-tests.txt": 4,
    "nss-smoke/arm64-deselected.txt": 16,
    "nss-smoke/eddsa-deselected.txt": 3,
    "nss-smoke/nss-3.120-deselected.txt": 8,
    "nss-smoke/seed-deselected.txt": 5,
    "nss-smoke/slot0-deselected.txt": 15,
}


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
    # The module is not published, and a report only gets into the cache of this repository.
    assert not any("upload" in s.get("uses", "") for s in job["steps"])
    *_, gate, compare = job["steps"]
    assert "if" not in gate and compare["uses"] == "./.github/compare-with-main"
    run = gate["run"]
    assert f'--marker "{marker}"' in run
    listed = f"--expected-failures .github/{folder}/expected-failures.toml"
    assert run.count("--expected-failures") == 1 and listed in run
    assert "scripts/check_gate_results.py" in run
    floor = r'(\d{4,}|"\$\{\{ matrix\.min-%s \}\}")'
    assert re.search(
        rf'--exit-code "\$status" --min-total {floor % "total"} '
        rf"--min-passed {floor % 'passed'}",
        run,
    )


@pytest.mark.parametrize("folder", _LISTED)
def test_known_findings_name_existing_tests(folder: str) -> None:
    nodes = list(load_policy(_ROOT / ".github" / folder / "expected-failures.toml").cases)
    assert len(nodes) == len(set(nodes))
    for node in nodes:
        path, *parts = node.split("[")[0].split("::")
        source = (_ROOT / "src/pkcs11_check/testcases" / path).read_text(encoding="utf-8")
        scope: list[ast.stmt] = ast.parse(source).body
        for part in parts:
            found = [n for n in scope if getattr(n, "name", None) == part]
            assert found, node
            scope = getattr(found[0], "body", [])


@pytest.mark.parametrize("listing", _LEFT_OUT)
def test_a_test_that_does_not_run_has_an_open_reason(listing: str) -> None:
    text = (_ROOT / ".github" / listing).read_text(encoding="utf-8")
    lines = text.splitlines()
    # "Not run for now" says nothing. A known failure that can run is in expected-failures.toml.
    assert lines[0].startswith("# ") and "for now" not in text
    count = _LEFT_OUT[listing]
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


def test_every_list_of_tests_that_do_not_run_is_known_here() -> None:
    folder = _ROOT / ".github"
    lists = {p.relative_to(folder).as_posix() for p in folder.glob("*/*.txt")}
    assert {x for x in lists if "left-out" in x or "deselected" in x} == set(_LEFT_OUT)
    # A job that leaves a test out prints the reason.
    for name in ("provider-freehsm", "provider-released"):
        step = _job(name)["steps"][-2]
        assert step["env"]["P11TEST_DISABLED_TESTS_FILE"].removeprefix(".github/") in _LEFT_OUT
        assert 'cat "$P11TEST_DISABLED_TESTS_FILE"' in step["run"]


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
    # The last step compares with main.
    step = job["steps"][_RELEASED.index(module) - len(_RELEASED) - 1]
    # The second module also runs when the first one failed.
    assert step.get("if", "${{ !cancelled() }}") == "${{ !cancelled() }}"
    run = step["run"]
    assert f'bash .github/{module}/with-tokens.sh "$HOME/{module}" 4 ' in run
    listed = f"--expected-failures .github/{module}/expected-failures.toml"
    assert (listed in run) if module in _LISTED else ("--expected-failures" not in run)
    floors = re.search(r'--exit-code "\$status" --min-total (\d+) --min-passed (\d+)', run)
    assert floors and int(floors[1]) >= 3900 and int(floors[2]) >= 1400
    names = f"{job['env']['SHARED_TESTS']} {step['env']['MORE_TESTS']}".split()
    assert len(names) == len(set(names))
    for name in names:
        assert (_ROOT / f"src/pkcs11_check/testcases/test_{name}.py").is_file(), name
