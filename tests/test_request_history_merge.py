"""Merged shards of a module that contradicts itself: other names, split files, damage."""

from __future__ import annotations

import json
import textwrap
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.core import request_history as history
from pkcs11_check.core.merge import merge_shard_dirs
from tests.test_request_history import _ASK, _load, _run, _verdicts

pytestmark = [pytest.mark.timeout(300), pytest.mark.independent_tests]

_TAKES = """
def test_a():
    rv.note_request(rv.OBJECT_TAKEN, ("object",))
    ask(ck.CKR_OK, 0)
"""
_REFUSES = "def test_no(): ask(NO, 0)\ndef test_ok(): pass\n"
#: A correct module without this size. Another object of the kind was accepted.
_MENTIONS = """
def test_no():
    rv.note_request(rv.OBJECT_REFUSED, ("object",))
    ask(NO, 77)
def test_ok(): pass
"""


def _suite(folder: Path, **files: str) -> dict[str, str]:
    folder.mkdir()
    for name, body in files.items():
        text = _ASK + textwrap.dedent(body)
        (folder / f"test_{name}.py").write_text(text, encoding="utf-8")
    return {name: str(folder / f"test_{name}.py") for name in files}


def _merged(tmp_path: Path, *shards: Path) -> tuple[dict[str, Any], dict[str, str]]:
    out = tmp_path / "merged"
    merge_shard_dirs(list(shards), out)
    results = _load(out / "results.json")
    return results, _verdicts(results, out / "report.jsonl")


def _counts(results: dict[str, Any]) -> dict[str, int]:
    return {key: value for key, value in results["summary"].items() if value}


@pytest.mark.parametrize("granularity", ["test", "mixed"])
@pytest.mark.parametrize("fails", [True, False], ids=["contradicts", "only-mentioned"])
def test_a_shard_of_single_tests_is_merged(
    tmp_path: Path, granularity: str, fails: bool, capsys: pytest.CaptureFixture[str]
) -> None:
    """The report names the test that was run, and results.json its file."""
    files = _suite(tmp_path / "suite", a=_TAKES, b=_REFUSES if fails else _MENTIONS)
    first, second = tmp_path / "first", tmp_path / "second"
    _run(first, [files["a"] + "::test_a"], granularity=granularity)
    code, _ = _run(
        second, [files["b"] + "::test_no", files["b"] + "::test_ok"], granularity=granularity
    )
    assert code == 0
    results, verdicts = _merged(tmp_path, first, second)
    assert "WARNING" not in capsys.readouterr().err
    refused = "failed" if fails else "xfailed"
    assert _counts(results) == {"passed": 2, refused: 1, "total": 3}
    assert verdicts["test_b.py::test_no"] == refused
    (told,) = [
        test
        for unit in results["units"]
        for test in unit.get("tests", ())
        if test["nodeid"].endswith("test_no")
    ]
    assert "earlier in this run, in " in told["longrepr"]


def test_a_result_without_its_unit_is_kept_and_warned_about(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The results of a shard that died can lack a unit that its report has."""
    files = _suite(tmp_path / "suite", a=_TAKES, b=_REFUSES)
    shards = [tmp_path / "first", tmp_path / "second"]
    for shard, name in zip(shards, "ab", strict=True):
        _run(shard, [files[name]])
    path = shards[1] / "results.json"
    payload = _load(path)
    payload["units"] = []
    payload["summary"] = dict.fromkeys(payload["summary"], 0) | {"incomplete": True}
    payload["partial"] = {"completed_units": 0, "planned_units": 1, "reason": "guest died"}
    path.write_text(json.dumps(payload), encoding="utf-8")
    results, verdicts = _merged(tmp_path, *shards)
    assert results["summary"]["incomplete"] is True and results["summary"]["passed"] == 1
    assert verdicts["test_b.py::test_no"] == "failed", "the report has the corrected result"
    assert "test_b.py::test_no" in capsys.readouterr().err.partition("WARNING")[2]


def test_a_report_that_cannot_be_copied_does_not_end_the_merge(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    files = _suite(tmp_path / "suite", a=_TAKES, b=_REFUSES)
    shards = [tmp_path / "first", tmp_path / "second"]
    for shard, name in zip(shards, "ab", strict=True):
        _run(shard, [files[name]])

    def full(*_args: object) -> None:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(history, "replace_when_free", full)
    results, verdicts = _merged(tmp_path, *shards)
    assert _counts(results) == {"passed": 2, "xfailed": 1, "total": 3, "incomplete": True}
    assert verdicts["test_b.py::test_no"] == "xfailed"
    assert any("No space left" in line for line in results["shards"]["warnings"])


@pytest.mark.parametrize(
    ("unit", "nodeid", "name"),
    [
        ("/x/testcases/test_a.py", "", "/x/testcases/test_a.py"),
        ("src/testcases/test_a.py::test_1", "", "/x/testcases/test_a.py"),
        ("", "src\\testcases\\test_a.py::test_1", "/x/testcases/test_a.py"),
        ("", "test_a.py::test_2", "/x/testcases/sub/test_a.py::test_2"),
        ("", "sub/test_b.py::test_1[a::b]", "C:\\y\\sub\\test_b.py"),
        ("", "test_b.py::test_1", None),  # there are two of them
        ("", "testcases/test_c.py::test_1", None),
        ("", "", None),
    ],
)
def test_units_are_found_by_the_name_of_their_file(
    unit: str, nodeid: str, name: str | None
) -> None:
    names = [
        "/x/testcases/test_a.py",
        "/x/testcases/sub/test_a.py::test_2",
        "C:\\y\\sub\\test_b.py",
        "/y/other/test_b.py",
    ]
    assert history._Units(names).find(unit, nodeid) == name
