"""Test files on another drive than the current folder keep their file in every test name.

On Windows two drives have no common folder. pytest then takes the current folder as its
root, finds no relative path from it to the file, and calls the test ``::test_one``. Tests of
the same name in different files look like one in the reports. The drive of the files as root
folder keeps the names apart.
"""

from __future__ import annotations

import json
import ntpath
import posixpath
from pathlib import Path

import pytest

from pkcs11_check.core import nodeids
from tests._child_crash import CRASH
from tests.test_request_history import _run

_HERE = r"D:\work"


@pytest.mark.parametrize(
    ("targets", "root"),
    [
        ([r"C:\pkg\test_a.py"], "C:\\"),
        ([r"C:\pkg\test_a.py::test_one[C:\x]"], "C:\\"),
        ([r"C:\pkg\test_a.py", "c:/pkg/ckr"], "C:\\"),
        ([r"\\server\share\pkg\test_a.py"], "\\\\server\\share\\"),
        ([r"d:\pkg\test_a.py"], None),
        (["test_a.py", r"..\pkg\test_b.py::test_one[C:\x]"], None),
        # One root folder cannot name the files of two drives.
        ([r"C:\pkg\test_a.py", "test_b.py"], None),
        ([r"C:\pkg\test_a.py", r"E:\pkg\test_b.py"], None),
        ([], None),
    ],
)
def test_the_root_folder_is_the_drive_of_the_files(targets: list[str], root: str | None) -> None:
    assert nodeids.drive_of_targets(targets, _HERE, ntpath) == root


def test_without_drives_pytest_chooses_the_root_folder() -> None:
    assert nodeids.drive_of_targets(["/pkg/test_a.py", "//x/b.py"], "/work", posixpath) is None


def test_the_targets_stay_literal(monkeypatch: pytest.MonkeyPatch) -> None:
    targets = ["@a.py", "-k.py", "b.py::test_one"]
    literal = ["./@a.py", "./-k.py", "b.py::test_one"]
    assert nodeids.pytest_target_args(targets) == literal
    monkeypatch.setattr(nodeids, "drive_of_targets", lambda *_: "C:\\")
    assert nodeids.pytest_target_args(targets) == [*literal, "--rootdir=C:\\"]


@pytest.mark.timeout(300)
@pytest.mark.parametrize("granularity", ["file", "mixed", "test"])
def test_every_process_of_a_run_gets_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, granularity: str
) -> None:
    """Also the ones that repeat a crash: each test has its file in the report."""
    folder = tmp_path / "suite"
    folder.mkdir()
    for name in ("test_a.py", "test_b.py"):
        (folder / name).write_text(
            f"def test_one(): pass\ndef test_dies(): {CRASH}\ndef test_two(): assert False\n",
            encoding="utf-8",
        )
    monkeypatch.setattr(nodeids, "drive_of_targets", lambda *_: folder.anchor)
    files = [str(folder / name) for name in ("test_a.py", "test_b.py")]
    units = files
    if granularity == "test":
        units = [f"{file}::{test}" for file in files for test in ("test_one", "test_dies")]
    out = tmp_path / "out"
    _run(out, units, granularity=granularity)
    lines = (out / "report.jsonl").read_text(encoding="utf-8").splitlines()
    records = [json.loads(line) for line in lines]
    names = {each["nodeid"] for each in records if each["$report_type"] == "TestReport"}
    inside = folder.relative_to(folder.anchor).as_posix()
    assert {name.partition("::")[0].replace("\\", "/") for name in names} == {
        f"{inside}/test_a.py",
        f"{inside}/test_b.py",
    }
    results = json.loads((out / "results.json").read_text(encoding="utf-8"))
    # A file that died in one process for all its tests has no list of them.
    told = [test["nodeid"] for unit in results["units"] for test in unit.get("tests", ())]
    assert bool(told) == (granularity != "file")
    assert all(inside in name.replace("\\", "/") for name in told)
