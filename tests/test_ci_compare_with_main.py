"""Each provider job shows what changed since the last green run of main."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
import yaml  # type: ignore[import-untyped]

from scripts.ci_compare_with_main import main

_ROOT = Path(__file__).resolve().parents[1]
_ACTION = ".github/compare-with-main"
_FILE = "test_a.py"


def _write(folder: Path, *, passed: int, xfailed: int = 0, failed: int = 0) -> Path:
    folder.mkdir(parents=True)
    total = passed + xfailed + failed
    counts = {"passed": passed, "xfailed": xfailed, "failed": failed}
    unit = {
        "target": f"src/pkcs11_check/testcases/{_FILE}",
        "status": "failed" if failed else "passed",
        "returncode": 1 if failed else 0,
        "counts": counts,
        "tests": [],
    }
    summary = {"total": total, **counts, "skipped": 0, "error": 0, "crashed": 0, "timeout": 0}
    text = json.dumps({"summary": summary, "units": [unit]})
    (folder / "results.json").write_text(text, encoding="utf-8")
    (folder / "report.jsonl").write_text("", encoding="utf-8")
    return folder


@pytest.fixture
def summary(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    path = tmp_path / "summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(path))
    return path


def test_a_pass_that_became_an_xfail_is_shown_and_stays_green(
    tmp_path: Path, summary: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    before = tmp_path / "before"
    _write(before / "module", passed=9)
    now = _write(tmp_path / "now/module", passed=8, xfailed=1)
    assert main([str(before), str(now)]) == 0
    out = capsys.readouterr().out
    assert "::warning title=module::" in out
    assert "NO LONGER PASSING (1)" in out and _FILE in out
    assert "NO LONGER PASSING (1)" in summary.read_text(encoding="utf-8")
    # The next run compares with this one.
    assert (before / "module/results.json").read_bytes() == (now / "results.json").read_bytes()
    assert (before / "module/report.jsonl").is_file()


def test_no_change_gives_no_warning(
    tmp_path: Path, summary: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    before = tmp_path / "before"
    _write(before / "module", passed=9)
    assert main([str(before), str(_write(tmp_path / "now/module", passed=9))]) == 0
    assert "::warning" not in capsys.readouterr().out
    assert "NO REGRESSIONS" in summary.read_text(encoding="utf-8")


def test_the_first_run_has_nothing_to_compare_with(
    tmp_path: Path, summary: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    before = tmp_path / "before"
    assert main([str(before), str(_write(tmp_path / "now/module", passed=9))]) == 0
    assert "::warning" not in capsys.readouterr().out
    assert "no earlier results of main" in summary.read_text(encoding="utf-8")
    assert (before / "module/results.json").is_file()


def test_earlier_results_that_cannot_be_read_are_said_and_replaced(
    tmp_path: Path, summary: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    before = tmp_path / "before"
    _write(before / "module", passed=9)
    (before / "module/results.json").write_text("{", encoding="utf-8")
    now = _write(tmp_path / "now/module", passed=9)
    assert main([str(before), str(now)]) == 0
    assert "::warning title=module::could not be compared" in capsys.readouterr().out
    assert (before / "module/results.json").read_bytes() == (now / "results.json").read_bytes()


def test_a_run_without_results_keeps_the_earlier_ones(
    tmp_path: Path, summary: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    before = tmp_path / "before"
    kept = (_write(before / "module", passed=9) / "results.json").read_bytes()
    assert main([str(before), str(tmp_path / "now/module")]) == 0
    assert "this run left no results" in capsys.readouterr().out
    assert (before / "module/results.json").read_bytes() == kept


def _steps() -> dict[str, list[dict[str, Any]]]:
    text = (_ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    return {
        name: [step for step in job.get("steps", ()) if step.get("uses") == f"./{_ACTION}"]
        for name, job in yaml.safe_load(text)["jobs"].items()
    }


def test_every_provider_job_compares_all_its_modules() -> None:
    used = {name: steps for name, steps in _steps().items() if steps}
    assert {name: [step["with"]["folders"] for step in steps] for name, steps in used.items()} == {
        "provider-tessera": ["tessera"],
        "provider-freehsm": ["freehsm"],
        "provider-released": ["haskoki bouncyhsm"],
    }
    names = [step["with"]["name"] for (step,) in used.values()]
    assert len(set(names)) == len(names)
    assert "matrix.part" in used["provider-freehsm"][0]["with"]["name"]
    for (step,) in used.values():
        # Also after a red gate. But only a green run of main is what later runs compare with.
        assert step["if"] == "${{ !cancelled() }}"
        assert step["with"]["keep"] == (
            "${{ github.ref == 'refs/heads/main' && job.status == 'success' }}"
        )


def test_the_action_reads_and_keeps_the_same_folder() -> None:
    action = yaml.safe_load((_ROOT / _ACTION / "action.yml").read_text(encoding="utf-8"))
    restore, compare, save = action["runs"]["steps"]
    assert "cache/restore@" in restore["uses"] and "cache/save@" in save["uses"]
    assert restore["with"]["path"] == save["with"]["path"]
    assert save["with"]["key"] == restore["with"]["key"]
    # No run has the key of another one, so the newest that begins alike is taken.
    assert restore["with"]["key"].startswith(restore["with"]["restore-keys"].strip())
    assert "github.run_id" in save["with"]["key"] and "github.run_attempt" in save["with"]["key"]
    assert save["if"] == "inputs.keep == 'true'"
    assert "scripts/ci_compare_with_main.py" in compare["run"]
