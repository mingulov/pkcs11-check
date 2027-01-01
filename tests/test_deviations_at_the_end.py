"""A run with deviations does not end like a clean pass: it names their number and their causes."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from pkcs11_check.report.at_the_end import deviation_lines
from tests._run_folders import finding, run_folder
from tests.test_report_failures import RUNS, command, folder  # noqa: F401  # a fixture

_REFUSED = {"function": "C_SignInit", "answer": "CKR_MECHANISM_INVALID"}


def _log(place: Path) -> Path:
    def says(text: str, reason: str) -> tuple[str, dict[str, object]]:
        return "xfailed", finding("xfail", text, reason=reason, call=_REFUSED)

    run_folder(
        place,
        {
            "test_a": says("refused", "not_operational"),
            "test_b": says("refused again", "not_operational"),
            "test_c": says("another code", "nonspec_reject"),
            "test_d": ("passed", ""),
        },
    )
    return place / "report.jsonl"


def test_the_line_has_the_number_the_causes_and_the_kinds(tmp_path: Path) -> None:
    assert deviation_lines(3, _log(tmp_path / "run")) == [
        "Look at 3 deviations from the standard (2 causes): "
        "2 offered, but does not work; 1 wrong error code"
    ]


@pytest.mark.parametrize("number", [1, 4])
def test_without_a_fitting_log_it_has_only_the_number(tmp_path: Path, number: int) -> None:
    only = [f"Look at {number} deviation{'s' if number > 1 else ''} from the standard"]
    assert deviation_lines(number, None) == only
    assert deviation_lines(number, tmp_path / "gone.jsonl") == only
    assert deviation_lines(number, _log(tmp_path / "run")) == only


def test_a_damaged_line_costs_only_the_causes(tmp_path: Path) -> None:
    log = _log(tmp_path / "run")
    with log.open("ab") as more:
        more.write(b'{"wasxfail": \xff\n["wasxfail"]\n{"wasxfail": 1}\n')
    assert deviation_lines(3, log)[0].startswith("Look at 3 deviations from the standard (2 causes")


def test_without_deviations_there_is_no_line(tmp_path: Path) -> None:
    assert deviation_lines(0, _log(tmp_path / "run")) == []


@pytest.mark.parametrize("kind", ["json", "junit"])
@pytest.mark.parametrize("mode", list(RUNS))
def test_a_green_run_names_them(
    folder: Path,  # noqa: F811  # the fixture
    mode: str,
    kind: str,
) -> None:
    text = "import pytest\ndef test_it(): pytest.xfail('the module differs')\ndef test_b(): pass\n"
    (folder / "test_c.py").write_text(text, encoding="utf-8")
    argv, env = command(folder)
    argv = argv[: argv.index("-o")]
    out = ["-o", kind, "--output-file", f"out/results.{kind}"]
    done = subprocess.run(
        [*argv, *out, *RUNS[mode], "test_c.py"],
        cwd=folder,
        env={**env, "COLUMNS": "200"} | {"PATH": os.environ["PATH"]},
        capture_output=True,
        encoding="utf-8",
        timeout=240,
    )
    assert done.returncode == 0, done.stderr
    lines = done.stderr.splitlines()
    (line,) = [one for one in lines if one.startswith("Look at ")]
    # A run with isolation has a whole log only if it writes the JSON report.
    causes = " (1 cause): 1 " if kind == "json" or mode == "none" else ""
    assert line.startswith(f"Look at 1 deviation from the standard{causes}")
    if mode != "none":  # Without isolation pytest itself shows the numbers, in its own words.
        assert "Report counters: 1 passed, 1 deviation" in lines
        passed = next(one for one in lines if one.startswith("PASSED ") and "test_c.py" in one)
        assert passed.endswith("s, 1 deviation)")
