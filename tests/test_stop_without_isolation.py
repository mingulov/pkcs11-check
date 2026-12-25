"""``--stop-on-failure`` with ``--isolation none`` ends the run after the first failing test."""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

import pytest

from tests.test_run_supervision import _command, _run

BAD = "def test_bad(): assert False\ndef test_after(): pass\ndef test_last(): pass\n"
SAID = "2 test(s): no final result, the run stopped at a failure"


def _results(folder: Path) -> dict[str, Any]:
    payload: dict[str, Any] = json.loads((folder / "out/r.json").read_text(encoding="utf-8"))
    return payload


def _incomplete(folder: Path) -> list[str | None]:
    errors = ET.parse(folder / "out/r.xml").getroot().findall(".//error[@type='incomplete']")
    return [error.get("message") for error in errors]


def test_the_run_stops_and_names_the_tests_without_a_result(tmp_path: Path) -> None:
    out = ["-o", "json", "--output-file", "out/r.json", "--junit-file", "out/r.xml"]
    done = _run(tmp_path, BAD, *out, "--stop-on-failure")
    assert done.returncode == 1 and SAID in done.stdout + done.stderr
    payload = _results(tmp_path)
    summary = payload["summary"]
    assert (summary["passed"], summary["failed"], summary["incomplete"]) == (1, 1, True)
    names = [name.rpartition("::")[2] for name in payload["unfinished_tests"]]
    assert names == ["test_after", "test_last"] and payload["unfinished_units"] == 2
    assert _incomplete(tmp_path) == [SAID]


def test_the_junit_report_is_incomplete(tmp_path: Path) -> None:
    done = _run(tmp_path, BAD, "-o", "junit", "--output-file", "out/r.xml", "--stop-on-failure")
    assert done.returncode == 1
    assert _incomplete(tmp_path) == [SAID]


@pytest.mark.parametrize(
    ("body", "code"),
    [
        ("def test_good(): pass\n", 0),
        ("import pytest\n@pytest.mark.xfail\ndef test_x(): assert 0\ndef test_y(): pass\n", 0),
        ("def test_y(): pass\ndef test_bad_at_the_end(): assert False\n", 1),
    ],
)
def test_nothing_is_missing_if_no_test_is_left(tmp_path: Path, body: str, code: int) -> None:
    done = _run(tmp_path, body, "-o", "json", "--output-file", "out/r.json", "--stop-on-failure")
    assert done.returncode == code
    payload = _results(tmp_path)
    assert payload["summary"]["incomplete"] is False and "unfinished_tests" not in payload


def test_files_that_cannot_be_collected_keep_their_exit_code(tmp_path: Path) -> None:
    _command(tmp_path, "")
    (tmp_path / "test_b.py").write_text("import no_such_module_b\n", encoding="utf-8")
    codes = [
        _run(tmp_path, "import no_such_module_a\n", "test_b.py", *args).returncode
        for args in ([], ["--stop-on-failure"])
    ]
    assert codes == [2, 2]
