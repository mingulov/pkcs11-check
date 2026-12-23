"""CI jobs that run the whole suite against a pinned module with known findings."""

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
_JOBS = {"provider-tessera": ("tessera", "TESSERA_COMMIT", "not (wycheproof or acvp)")}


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
    assert f"--expected-failures .github/{folder}/expected-failures.toml" in run
    assert "scripts/check_gate_results.py" in run
    assert re.search(r'--exit-code "\$status" --min-total \d{4,} --min-passed \d{4,}', run)


@pytest.mark.parametrize("name", list(_JOBS))
def test_known_findings_name_existing_tests(name: str) -> None:
    folder = _ROOT / ".github" / _JOBS[name][0]
    nodes = list(load_policy(folder / "expected-failures.toml").cases)
    listing = folder / "unclassified-failures.txt"
    if listing.exists():
        lines = listing.read_text(encoding="utf-8").splitlines()
        nodes += [line.rsplit(" ", 1)[0] for line in lines if not line.startswith("#")]
    assert len(nodes) == len(set(nodes))
    for node in nodes:
        path, *parts = node.split("[")[0].split("::")
        source = (_ROOT / "src" / "pkcs11_check" / path).read_text(encoding="utf-8")
        scope: list[ast.stmt] = ast.parse(source).body
        for part in parts:
            found = [n for n in scope if getattr(n, "name", None) == part]
            assert found, node
            scope = getattr(found[0], "body", [])


def test_exactly_one_test_is_left_out_and_the_job_says_so() -> None:
    step = _job("provider-tessera")["steps"][-1]
    listing = step["env"]["P11TEST_DISABLED_TESTS_FILE"]
    lines = (_ROOT / listing).read_text(encoding="utf-8").splitlines()
    nodes = [line for line in lines if line and not line.startswith("#")]
    # Adding a second one is a decision, not an edit of the list.
    assert len(nodes) == 1
    path, *parts = nodes[0].split("::")
    scope: list[ast.stmt] = ast.parse((_ROOT / path).read_text(encoding="utf-8")).body
    for part in parts:
        found = [n for n in scope if getattr(n, "name", None) == part]
        assert found, nodes[0]
        scope = getattr(found[0], "body", [])
    assert "Not run in this job for now" in step["run"]
    assert 'grep -v \'^#\' "$P11TEST_DISABLED_TESTS_FILE"' in step["run"]
