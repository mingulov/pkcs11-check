"""S016: the PyPI gate Summarize block keeps each slice readable on its own."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

import yaml  # type: ignore[import-untyped]

REPO_ROOT = Path(__file__).resolve().parents[1]
WORKFLOW_PATH = REPO_ROOT / ".github/workflows/pypi-gate.yml"


def _summary_script(tmp_path: Path) -> Path:
    workflow = yaml.load(WORKFLOW_PATH.read_text(encoding="utf-8"), Loader=yaml.BaseLoader)
    assert isinstance(workflow, dict)
    jobs = workflow["jobs"]
    assert isinstance(jobs, dict)
    for job in jobs.values():
        if not isinstance(job, dict):
            continue
        for step in job.get("steps") or []:
            if isinstance(step, dict) and step.get("name") == "Summarize":
                run = str(step["run"])
                body = re.search(r"<<'PY'[^\n]*\n(.*?)\n\s*PY(?:\n|$)", run, re.DOTALL)
                assert body is not None
                script = re.sub(r"\$\{\{.*?\}\}", "wheel", body.group(1))
                path = tmp_path / "summarize.py"
                path.write_text(script, encoding="utf-8")
                return path
    raise AssertionError("Summarize step not found")


def _run(tmp_path: Path, smoke: dict | None, vec: dict | None) -> str:
    script = _summary_script(tmp_path)
    paths: list[str] = []
    for name, payload in (("smoke.json", smoke), ("vec.json", vec)):
        p = tmp_path / name
        if payload is not None:
            p.write_text(json.dumps(payload), encoding="utf-8")
        paths.append(str(p))
    env = {
        **os.environ,
        "VERSION": "0.0.0",
        "INDEX": "testpypi",
        "RUNNER_OS": "Linux",
    }
    proc = subprocess.run(
        [sys.executable, str(script), *paths],
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=env,
        check=False,
    )
    return proc.stdout + proc.stderr


def test_smoke_counts_survive_missing_vector_file(tmp_path: Path) -> None:
    out = _run(
        tmp_path,
        {"summary": {"passed": 4, "failed": 1, "xfailed": 2, "total": 7}},
        None,
    )
    assert "4/7" in out
    assert "2 xfailed" in out
    assert "no JSON report" not in out


def test_vector_xfailed_count_reaches_summary(tmp_path: Path) -> None:
    out = _run(
        tmp_path,
        {"summary": {"passed": 4, "failed": 0, "total": 4}},
        {"summary": {"passed": 2, "failed": 0, "xfailed": 3, "total": 5}},
    )
    assert "3 xfailed" in out


def test_empty_summary_is_invalid_not_zero_of_zero(tmp_path: Path) -> None:
    out = _run(tmp_path, {"summary": {}}, {"summary": {}})
    assert "0/0" not in out
    assert "nvalid" in out


def test_timeout_and_incomplete_statuses_are_shown(tmp_path: Path) -> None:
    out = _run(
        tmp_path,
        {
            "summary": {
                "passed": 2,
                "failed": 0,
                "timeout": 1,
                "total": 3,
                "incomplete": True,
            }
        },
        {"summary": {"passed": 1, "failed": 0, "total": 1}},
    )
    assert "timeout" in out
    assert "incomplete" in out
