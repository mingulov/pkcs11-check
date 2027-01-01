"""`pkcs11-check-report compare` as it is installed: its options, files and exit codes."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from tests._saved_runs import SAVED


def _call(*args: str | Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "pkcs11_check.report", "compare", *map(str, args)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        env={**os.environ, "NO_COLOR": "1", "PYTHONIOENCODING": "utf-8"},
        check=False,
    )


def _ci(output: Path) -> dict[str, Any]:
    found: dict[str, Any] = json.loads((output / "ci.json").read_text(encoding="utf-8"))
    return found


def test_one_report_with_a_baseline_and_a_release(tmp_path: Path) -> None:
    out = tmp_path / "new" / "out"
    old, now = SAVED / "with-ecdsa", SAVED / "without-ecdsa"
    run = _call(
        now, "--output-dir", out, "--id", "linux", "--baseline", old, "--baseline-name", "main",
        "--since", old, "--since-name", "v2.7.0",
    )  # fmt: skip
    assert run.returncode == 1, run.stderr
    headline = "CI FAIL · 4 regressions against main · 1 mechanism is gone: ECDSA"
    assert run.stdout.splitlines()[0] == headline == _ci(out)["headline"]
    assert _ci(out)["facts"]["variant_id"] == "linux"
    names = {"ci.json", "outputs.txt", "summary.md", "page.md"}
    assert {path.name for path in out.iterdir()} == names
    page = (out / "page.md").read_text(encoding="utf-8")
    assert "### Since main" in page and "### Since v2.7.0" in page


def test_a_baseline_that_nobody_found_is_a_reason(tmp_path: Path) -> None:
    missing = ("--baseline-name", "main", "--baseline-missing", "the artifact has expired")
    run = _call(SAVED / "with-ecdsa", "--output-dir", tmp_path / "out", *missing)
    assert run.returncode == 0
    assert "NOT COMPARED with main: the artifact has expired" in run.stdout
    run = _call(
        SAVED / "with-ecdsa", "--output-dir", tmp_path / "b", *missing, "--require-baseline"
    )
    assert run.returncode == 1


def test_what_a_report_says_is_no_command_for_the_ci_service(tmp_path: Path) -> None:
    said = "gone\r\n::error::x\n##vso[task.complete]###[group]\x1b[2J"
    run = _call(
        SAVED / "with-ecdsa", "--output-dir", tmp_path / "out", "--baseline-name", "main",
        "--baseline-missing", said,
    )  # fmt: skip
    first, path = run.stdout.splitlines()
    assert first.startswith("CI PASS") and path == str(tmp_path / "out" / "page.md")
    assert "##" not in first and first.isprintable()


def test_damaged_input_is_a_result_and_stays_as_it_is(tmp_path: Path) -> None:
    source = tmp_path / "source"
    source.mkdir()
    (source / "results.json").write_text("not JSON", encoding="utf-8")
    run = _call("--output-dir", tmp_path / "out", source)
    assert run.returncode == 2
    assert _ci(tmp_path / "out")["result"] == "error"
    assert (source / "results.json").read_text(encoding="utf-8") == "not JSON"


@pytest.mark.parametrize("inside", [".", "below"])
def test_a_saved_report_is_never_overwritten(tmp_path: Path, inside: str) -> None:
    receipt = tmp_path / "ci.json"
    receipt.write_text("an older one", encoding="utf-8")
    run = _call("--output-dir", tmp_path / inside, tmp_path)
    assert run.returncode == 2 and "must be apart" in run.stderr
    assert receipt.read_text(encoding="utf-8") == "an older one"


def test_a_folder_with_files_is_not_used(tmp_path: Path) -> None:
    (tmp_path / "file").write_text("x", encoding="utf-8")
    run = _call("--output-dir", tmp_path, SAVED / "with-ecdsa")
    assert run.returncode == 2 and "must be new or empty" in run.stderr


@pytest.mark.parametrize("option", ["--baseline", "--since", "--id"])
def test_several_builds_have_no_older_report(tmp_path: Path, option: str) -> None:
    run = _call("--output-dir", tmp_path / "out", SAVED / "crash", SAVED / "timeout", option, SAVED)
    assert run.returncode == 2 and "exactly one report" in run.stderr
    assert not (tmp_path / "out").exists()


def test_several_builds(tmp_path: Path) -> None:
    run = _call(
        "--output-dir", tmp_path / "out", SAVED / "with-ecdsa", SAVED / "without-ecdsa",
        "--expected", '["with-ecdsa", "without-ecdsa"]', "--jobs-result", "success",
    )  # fmt: skip
    assert run.returncode == 0, run.stdout + run.stderr
    assert [one["id"] for one in _ci(tmp_path / "out")["builds"]] == ["with-ecdsa", "without-ecdsa"]
