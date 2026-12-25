"""Reports of an earlier run beside a run that could not start."""

from __future__ import annotations

from pathlib import Path

import pytest

from pkcs11_check.core._report_writers import IsolatedReportConfig
from pkcs11_check.core.file_runner import _reset_fresh_run_artifacts
from tests.test_run_supervision import _run

JSON = ("-o", "json", "--output-file", "r.json", "--junit-file", "r.xml")
JUNIT = ("-o", "junit", "--output-file", "r.xml")


@pytest.mark.parametrize(
    ("args", "old"), [(JSON, "r.json, r.xml"), (JUNIT, "r.xml"), (("-o", "rich"), None)]
)
def test_old_reports_are_named_if_the_module_is_missing(
    tmp_path: Path, args: tuple[str, ...], old: str | None
) -> None:
    for name in ("r.json", "r.xml"):
        (tmp_path / name).write_text("OLD", encoding="utf-8")
    done = _run(tmp_path, "", *args, "--module", "no.so")
    assert done.returncode == 3
    said = done.stdout + done.stderr
    assert (f"still from an earlier run: {old}\n" in said) if old else "earlier run" not in said
    assert (tmp_path / "r.xml").read_text(encoding="utf-8") == "OLD"


def test_nothing_is_said_without_old_reports(tmp_path: Path) -> None:
    done = _run(tmp_path, "", *JSON, "--module", "no.so")
    assert done.returncode == 3 and "earlier run" not in done.stdout + done.stderr


def test_an_isolated_run_removes_the_old_junit_file_with_the_json_files(tmp_path: Path) -> None:
    results, junit = tmp_path / "r.json", tmp_path / "r.xml"
    for file in (results, junit):
        file.write_text("OLD", encoding="utf-8")
    config = IsolatedReportConfig("json", results, junit_path=junit)
    assert _reset_fresh_run_artifacts(tmp_path / "state.json", config)
    assert not results.exists() and not junit.exists()
    junit.mkdir()  # nothing that we wrote
    assert _reset_fresh_run_artifacts(tmp_path / "state.json", config) and junit.is_dir()
