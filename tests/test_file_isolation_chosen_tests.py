"""With ``--isolation file``, a file without a chosen test gets no process."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.core._unit_discovery import files_with_tests
from pkcs11_check.core.collection import CollectedPytestItem, CollectedSkip
from tests.test_resume_same_run import run as run

FILES = ["test_good.py", "test_bad.py"]


@pytest.mark.parametrize(
    ("args", "files", "code"), [(["--match", "test_good"], FILES[:1], 0), ([], FILES, 1)]
)
def test_only_the_files_of_the_chosen_tests_run(
    tmp_path: Path, run: Any, args: list[str], files: list[str], code: int
) -> None:
    assert run(*FILES, "--isolation", "file", *args)[0] == code
    payload = json.loads((tmp_path / "results.json").read_text(encoding="utf-8"))
    assert [Path(unit["target"]).name for unit in payload["units"]] == files


def test_a_choice_of_tests_can_be_resumed(run: Any) -> None:
    args = [*FILES, "--isolation", "file", "--match", "test_good"]
    assert run(*args)[0] == 0
    code, said, summary = run(*args, "--resume")
    assert (code, summary["passed"]) == (0, 1), said


def test_a_file_that_was_skipped_as_a_whole_stays(tmp_path: Path) -> None:
    units = [str(tmp_path / f"test_{name}.py") for name in "abc"]
    items = [CollectedPytestItem("test_a.py::test_x", units[0], [])]
    skips = [CollectedSkip("sub/test_c.py", "no such library")]
    assert files_with_tests(units, items, skips) == [units[0], units[2]]
