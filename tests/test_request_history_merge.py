"""Merged shards of a module that contradicts itself: other names, split files, damage."""

from __future__ import annotations

import json
import textwrap
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.core import request_history as history
from pkcs11_check.core.merge import merge_shard_dirs
from pkcs11_check.raw import rv
from pkcs11_check.raw import types_std as ck
from tests.test_request_history import _ASK, _load, _run, _run_plain, _verdicts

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


_SPLIT = """
class TestIt:
    def test_1(self): ask(ck.CKR_OK, 1)
    @pytest.mark.parametrize("n", range(3))
    def test_2(self, n): ask(NO, 1 if n == 1 else 50 + n)
def test_3(): ask(NO, 2, lambda: None)
def test_4(): ask(ck.CKR_OK, 2)
"""
_PARTS = (
    ["TestIt::test_2[1]", "test_3"],
    ["TestIt::test_1", "TestIt::test_2[0]", "TestIt::test_2[2]", "test_4"],
)


@pytest.mark.parametrize("order", [(0, 1), (1, 0)], ids=["in-order", "swapped"])
@pytest.mark.parametrize("kind", ["one-process", "a-process-per-file", "a-process-per-test"])
def test_the_place_in_a_split_file_counts(
    tmp_path: Path, kind: str, order: tuple[int, int]
) -> None:
    """Which shard is given first says nothing about the tests of a file."""
    path = _suite(tmp_path / "suite", a=_SPLIT)["a"]
    assert _run(tmp_path / "one", [path])[0] == 1
    one = _load(tmp_path / "one" / "results.json")
    expected = _verdicts(one, tmp_path / "one" / "report.jsonl")
    assert {name[-3:]: each for name, each in expected.items() if each != "xfailed"} == {
        "t_1": "passed",
        "[1]": "failed",
        "t_3": "passed",
        "t_4": "passed",
    }
    shards = []
    for number, part in enumerate(_PARTS):
        shard = tmp_path / f"shard{number}"
        units = [f"{path}::{test}" for test in part]
        if kind == "one-process":
            _run_plain(shard, *units)
        elif kind == "a-process-per-test":
            _run(shard, units, granularity="test")
        else:
            others = {f"{path}::{test}" for each in _PARTS if each is not part for test in each}
            _run(shard, [path], granularity="file", deselect_by_file={path: others})
        shards.append(shard)
    assert _merged(tmp_path, *(shards[number] for number in order))[1] == expected


def test_shards_with_one_process_are_compared_by_file(tmp_path: Path) -> None:
    """Files a and c, and b and d: what c had accepted came after b."""
    bodies = [
        (ck.CKR_OK, 1),
        (ck.CKR_KEY_SIZE_RANGE, 7),
        (ck.CKR_OK, 7),
        (ck.CKR_KEY_SIZE_RANGE, 1),
    ]
    files = _suite(
        tmp_path / "suite",
        **{
            name: f"def test_{name}(): ask({int(rv)}, {kind})\n"
            for name, (rv, kind) in zip("abcd", bodies, strict=True)
        },
    )
    shards = [tmp_path / "ac", tmp_path / "bd"]
    for shard in shards:
        _run_plain(shard, *(files[name] for name in shard.name))
    for given in (shards, shards[::-1]):
        assert _merged(tmp_path, *given)[1] == {
            "test_a.py::test_a": "passed",
            "test_b.py::test_b": "xfailed",
            "test_c.py::test_c": "passed",
            "test_d.py::test_d": "failed",
        }


def _note(nodeid: str, field: str, kind: str = "k", **more: Any) -> dict[str, Any]:
    return {"$report_type": rv.REQUEST_REPORT, "nodeid": nodeid, field: kind, **more}


def _judge(tmp_path: Path, *logs: list[dict[str, Any]]) -> set[str]:
    """The tests that fail if each of ``logs`` is the report of a shard."""
    paths = []
    for number, records in enumerate(logs):
        paths.append(tmp_path / f"{number}.jsonl")
        paths[-1].write_text("".join(json.dumps(each) + "\n" for each in records), encoding="utf-8")
    found = history._compare(
        process for run, log in enumerate(paths) for process in history._processes(log, run=run)
    )
    return {change.nodeid for changes in found.values() for change in changes.values()}


def test_an_unknown_place_is_not_judged_within_a_file(tmp_path: Path) -> None:
    taken, relied = rv.ACCEPTED, rv.ASSUMED_NEW
    first = _note("test_v.py::a", taken, place=[0])
    later = _note("test_v.py::b", relied, place=[1])
    assert _judge(tmp_path, [first], [later]) == {"test_v.py::b"}
    assert _judge(tmp_path, [later], [first]) == {"test_v.py::b"}
    unknown = _note("test_v.py::b", relied)
    assert not _judge(tmp_path, [first], [unknown])
    assert not _judge(tmp_path, [_note("test_v.py::a", taken)], [later])
    assert _judge(tmp_path, [_note("test_u.py::a", taken)], [unknown]) == {"test_v.py::b"}
    # Of several that had it accepted, an unknown place hides no known one.
    assert _judge(tmp_path, [_note("test_v.py::z", taken)], [first], [later]) == {"test_v.py::b"}
    # One file, seen from two folders.
    assert not _judge(tmp_path, [_note("suite/test_v.py::a", taken)], [unknown])
    # A test that was run again after its process died, and the same test in two shards.
    same = [_note("test_v.py::b", taken, place=[1]), {"$report_type": "SessionStart"}, later]
    assert _judge(tmp_path, same) == {"test_v.py::b"}
    assert not _judge(tmp_path, same[:1], same[2:])
    assert not _judge(tmp_path, same[:1], same[1:]), "the number of a process is of its own shard"


@pytest.mark.parametrize("order", [1, -1])
def test_of_two_changes_of_a_test_the_failure_counts(tmp_path: Path, order: int) -> None:
    known = {rv.ACCEPTED: "k", rv.OBJECT_TAKEN: "o"}
    before = {"$report_type": rv.REQUEST_REPORT, "nodeid": "test_a.py::a", "place": [0], **known}
    relied = [("k", rv.ASSUMED_NEW), ("o", rv.OBJECT_REFUSED)][::order]
    notes = [_note("test_b.py::b", field, kind, place=[0]) for kind, field in relied]
    log = tmp_path / "log.jsonl"
    log.write_text("".join(json.dumps(each) + "\n" for each in [before, *notes]), encoding="utf-8")
    ((change,),) = [each.values() for each in history._compare(history._processes(log)).values()]
    assert change.fails is True


def test_no_trace_is_kept_for_the_totals_of_a_unit(tmp_path: Path) -> None:
    """The traces are the largest part of a report, and a unit may be a file of many tests."""
    log = tmp_path / "report.jsonl"
    others: list[Any] = [["pkcs11_claimed_op", "C_Sign"], []]
    record = {"$report_type": "TestReport", "nodeid": "test_a.py::test_a", "when": "call"}
    lines = [
        {"$report_type": "IsolatedUnitReport", "target": "test_a.py"},
        record | {"user_properties": [["pkcs11_rv_trace", ["C_Sign"]], *others]},
        record | {"user_properties": None},
    ]
    log.write_text("".join(json.dumps(each) + "\n" for each in lines), encoding="utf-8")
    kept = history._records_of(log, history._Units(["test_a.py"]), ["test_a.py"])["test_a.py"]
    assert [each.get("user_properties") for each in kept[-2:]] == [others, None]
