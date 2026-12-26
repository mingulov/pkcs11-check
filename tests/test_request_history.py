"""A module that contradicts itself between two files, however the files were run.

The files run in real test processes with the real runner. ``ask`` stands in for the module:
it gives an answer to a request, and a refusal is judged like in any test case.
"""

from __future__ import annotations

import io
import json
import os
import re
import stat
import subprocess
import sys
import textwrap
import time
import xml.etree.ElementTree as ET
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from rich.console import Console

from pkcs11_check.core import file_runner
from pkcs11_check.core import request_history as history
from pkcs11_check.core._jsonl_extract import postprocess_jsonl_to_unified
from pkcs11_check.core._run_units import IsolatedReportConfig
from pkcs11_check.core.merge import merge_shard_dirs
from pkcs11_check.core.provider_workers import WORKER_ENV, RunWorker
from pkcs11_check.core.report_log import iter_report_log_records
from pkcs11_check.raw import known_state, recipes, rv
from pkcs11_check.raw import types_std as ck
from tests._child_crash import CRASH

pytestmark = [pytest.mark.timeout(300), pytest.mark.independent_tests]

_ASK = """
import os, time, pytest
from pathlib import Path
from pkcs11_check.classification import xfail_as
from pkcs11_check.raw import rv
from pkcs11_check.raw import types_std as ck

def ask(code, kind, end=None):
    try:
        rv.expect_rv(int(code), ck.CKR_OK, operation="C_Thing", request=("C_Thing", kind))
    except rv.CkrAssertionError as exc:
        if end is not None and not exc.accepted_before:
            return end()
        xfail_as("not_operational", label="a thing", operation="C_Thing", expected=ck.CKR_OK,
                 actual=exc.rv, summary="a thing is refused")
NO = ck.CKR_KEY_SIZE_RANGE
DONE = Path(__file__).with_name("done")
"""
_FILES = {
    # With several workers this file is the last one in time, and still the first one of the run.
    "test_a.py": f"""
        def test_accepted():
            until = time.monotonic() + 15
            while {WORKER_ENV!r} in os.environ and not DONE.exists() and time.monotonic() < until:
                time.sleep(0.05)
            for kind in range(4): ask(ck.CKR_OK, kind)
        def test_refused_within_the_file(): ask(NO, 0)
        """,
    "test_b.py": """
        def test_xfail(): ask(NO, 0)
        def test_skip(): ask(NO, 1, lambda: pytest.skip("not offered"))
        def test_pass(): ask(NO, 2, lambda: None)
        def test_other(): ask(NO, 77)
        def test_plain(): pass
        def test_failed_already():
            ask(NO, 3, lambda: None)
            assert False, "another finding"
        """,
    "test_c.py": f"""
        def test_accepted(): ask(ck.CKR_OK, 40)
        def test_dies(): {CRASH}
        def test_after(): pass
        """,
    "test_d.py": """
        @pytest.fixture
        def thing(): ask(NO, 40)
        def test_one(thing): pass
        def test_two(thing): pass
        def test_last(): DONE.touch()
        """,
}
#: What a run has to say about these tests, whichever process was first.
_EXPECTED = {
    "test_a.py::test_accepted": "passed",
    "test_a.py::test_refused_within_the_file": "failed",
    "test_b.py::test_xfail": "failed",
    "test_b.py::test_skip": "failed",
    "test_b.py::test_pass": "failed",
    "test_b.py::test_other": "xfailed",
    "test_b.py::test_plain": "passed",
    "test_b.py::test_failed_already": "failed",
    "test_c.py::test_accepted": "passed",
    "test_c.py::test_dies": "crashed",
    "test_c.py::test_after": "passed",
    "test_d.py::test_one": "error",  # as for every other failure in a fixture
    "test_d.py::test_two": "error",
    "test_d.py::test_last": "passed",
}
_ARGS = ["-q", "--p11-module=none.so", "-p", "no:cacheprovider"]


@pytest.fixture(name="units")
def _units(tmp_path: Path) -> list[str]:
    folder = tmp_path / "suite"
    folder.mkdir()
    for name, body in _FILES.items():
        (folder / name).write_text(_ASK + textwrap.dedent(body), encoding="utf-8")
    return [str(folder / name) for name in _FILES]


def _run(out: Path, units: list[str], workers: int = 0, **more: Any) -> tuple[int, str]:
    out.mkdir(parents=True, exist_ok=True)
    (Path(units[0]).parent / "done").unlink(missing_ok=True)
    shown = io.StringIO()
    given: dict[str, Any] = {
        "report_config": IsolatedReportConfig("json", out / "results.json", out / "report.jsonl"),
        "resume": False,
        "granularity": "mixed",
        "max_crashes_per_file": 2,
    }
    code = file_runner.run_isolated_pytest_units(
        list(units),
        _ARGS,
        timeout=60,
        state_file=out / "state.json",
        policy_file=None,
        stop_on_failure=False,
        console=Console(file=shown, width=10_000),
        workers=[
            RunWorker(id=f"w{n}", pytest_args=tuple(_ARGS), env={WORKER_ENV: f"w{n}"})
            for n in range(workers)
        ],
        **(given | more),
    )
    return code, shown.getvalue()


def _run_plain(out: Path, *units: str) -> None:
    """Run ``units`` in one process, as ``--isolation none`` does."""
    out.mkdir()
    log = out / "report.jsonl"
    subprocess.run(
        [sys.executable, "-m", "pytest", *_ARGS, f"--report-log={log}", *units],
        cwd=out.parent,
        capture_output=True,
        check=False,
        timeout=240,
    )
    postprocess_jsonl_to_unified(log, out / "results.json")


def _load(path: Path) -> dict[str, Any]:
    loaded: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return loaded


def _verdicts(results: dict[str, Any], report: Path) -> dict[str, str]:
    """The result of every test: from the details, or from the report if it passed."""
    found = {}
    for line in report.read_text(encoding="utf-8").splitlines():
        record = json.loads(line)
        if record["$report_type"] == "TestReport" and record["when"] == "call":
            found[_short(record["nodeid"])] = record["outcome"]
    for unit in results["units"]:
        for test in unit.get("tests", ()):
            found[_short(test["nodeid"])] = test["outcome"]
    return found


def _short(nodeid: str) -> str:
    return nodeid.replace("\\", "/").rsplit("/", 1)[-1]


def _check_reports(out: Path) -> dict[str, Any]:
    results = _load(out / "results.json")
    assert _verdicts(results, out / "report.jsonl") == _EXPECTED
    counts = {key: value for key, value in results["summary"].items() if value}
    assert counts["failed"] == 5 and counts["error"] == 2
    assert counts["xfailed"] == 1 and counts["crashed"] == 1
    assert counts["passed"] == 5 and counts["total"] == 14 and "skipped" not in counts
    by_file = {_short(unit["target"]): unit for unit in results["units"]}
    assert [by_file[name]["status"] for name in _FILES] == ["failed", "failed", "crashed", "failed"]
    assert "skip_reasons" not in by_file["test_b.py"]
    (told,) = [
        test for test in by_file["test_b.py"]["tests"] if test["nodeid"].endswith("test_xfail")
    ]
    assert "accepted the same request" in told["longrepr"] and "wasxfail" not in told
    assert "test_a.py::test_accepted" in told["longrepr"]
    return results


@pytest.mark.parametrize("workers", [0, 2, 3])
def test_the_files_are_compared_in_their_order(
    tmp_path: Path, units: list[str], workers: int
) -> None:
    out = tmp_path / "out"
    code, shown = _run(out, units, workers)
    assert code == 1
    results = _check_reports(out)
    lines = [line for line in shown.splitlines() if ": the module accepted the same" in line]
    assert len(lines) == 5, shown
    assert all("test_a.py::test_accepted" in line for line in lines[:3])
    assert all("test_c.py::test_accepted" in line for line in lines[3:])
    if not workers:
        assert "on the token of worker" not in shown
    (unit,) = [unit for unit in results["units"] if unit["target"] == units[1]]
    assert "3 more failed" in unit["stdout"]


def test_junit_quality_and_the_exit_code_say_the_same(tmp_path: Path, units: list[str]) -> None:
    out = tmp_path / "out"
    out.mkdir()
    # A file without another failure, so that only the comparison can make it fail.
    Path(units[1]).write_text(
        _ASK + "def test_no(): ask(NO, 0)\ndef test_ok(): pass\n", encoding="utf-8"
    )
    config = IsolatedReportConfig(
        "json", out / "results.json", out / "report.jsonl", junit_path=out / "tests.xml"
    )
    assert _run(out, units[:2], report_config=config)[0] == 1
    cases = {str(case.get("name")): case for case in _cases(out / "tests.xml")}
    assert cases["test_no"].find("failure") is not None
    quality = _load(out / "quality.json")["summary"]
    assert (quality["failed"], quality["xfailed"], quality["passed"]) == (2, 0, 2)
    # What the files are compared with is a hash of a request, and only the report log has it.
    log = (out / "report.jsonl").read_text(encoding="utf-8")
    notes = [json.loads(line) for line in log.splitlines() if rv.REQUEST_REPORT in line]
    kinds = {note[name] for note in notes for name in (rv.ACCEPTED, rv.ASSUMED_NEW) if name in note}
    assert kinds
    for name in ("results.json", "quality.json", "tests.xml"):
        assert not [kind for kind in kinds if kind in (out / name).read_text(encoding="utf-8")]

    config = IsolatedReportConfig("junit", out / "files.xml", out / "report.jsonl")
    assert _run(out, units[:2], report_config=config)[0] == 1
    assert [case.find("failure") is not None for case in _cases(out / "files.xml")] == [True] * 2

    # Nothing but the exit code and the console says it without a report.
    code, shown = _run(out, units[:2], report_config=None)
    assert code == 1 and shown.count(": the module accepted the same request") == 1


def _cases(path: Path) -> list[ET.Element]:
    return list(ET.parse(path).iter("testcase"))  # noqa: S314  # written by the runner


def test_a_run_that_could_not_be_compared_does_not_end_well(
    tmp_path: Path, units: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    def full(*_args: object) -> None:
        raise OSError(28, "No space left on device")

    Path(units[0]).write_text(_ASK + "def test_yes(): ask(ck.CKR_OK, 0)\n", encoding="utf-8")
    assert _run(tmp_path / "good", units[:1])[0] == 0
    monkeypatch.setattr(file_runner, "settle_run", full)
    code, shown = _run(tmp_path / "bad", units[:1])
    assert code == 1 and "the files were not compared" in shown


def test_only_a_contradiction_fails_the_run(tmp_path: Path, units: list[str]) -> None:
    """The first file is clean here, and nothing else in the run fails."""
    Path(units[0]).write_text(_ASK + "def test_yes(): ask(ck.CKR_OK, 0)\n", encoding="utf-8")
    Path(units[1]).write_text(_ASK + "def test_no(): ask(NO, 0)\n", encoding="utf-8")
    for name, order, code in (("one", units[:2], 1), ("other", units[1::-1], 0)):
        assert _run(tmp_path / name, order)[0] == code, order
        assert _run(tmp_path / f"{name}-w", order, 2)[0] == code, order


def test_a_resumed_run_says_the_same(tmp_path: Path, units: list[str]) -> None:
    out = tmp_path / "out"
    _run(out, units[:2])
    state = _load(out / "state.json")
    whole = tmp_path / "whole"
    _run(whole, units)
    # As if the run had ended after two files, which were compared already. The second time it
    # ended before the state was saved, so the state still has what the processes returned.
    complete = _load(whole / "state.json")
    kept = [result for result in complete["results"] if result["target"] in units[:2]]
    assert [each["status"] for each in kept] == [each["status"] for each in state["results"]]
    for saved in (kept, [kept[0], kept[1] | {"status": "passed", "returncode": 0}]):
        text = json.dumps(complete | {"results": saved})
        (whole / "state.json").write_text(text, encoding="utf-8")
        code, shown = _run(whole, units, resume=True)
        assert code == 1 and shown.count(": the module accepted the same request") == 5
        results = _check_reports(whole)
        (unit,) = [unit for unit in results["units"] if unit["target"] == units[1]]
        assert unit["stdout"].count("3 more failed") == 1


@pytest.mark.parametrize("report", [True, False], ids=["with-report", "without"])
def test_a_run_that_died_before_the_comparison_is_compared_by_a_resume(
    tmp_path: Path, units: list[str], monkeypatch: pytest.MonkeyPatch, report: bool
) -> None:
    """All files are done, so nothing is left to run. That does not make it a clean run."""
    Path(units[0]).write_text(_ASK + "def test_yes(): ask(ck.CKR_OK, 0)\n", encoding="utf-8")
    Path(units[1]).write_text(_ASK + "def test_no(): ask(NO, 0)\n", encoding="utf-8")
    out = tmp_path / "out"
    more: dict[str, Any] = {} if report else {"report_config": None}

    def killed(*_args: object) -> None:
        raise KeyboardInterrupt

    with monkeypatch.context() as patch:
        patch.setattr(file_runner, "settle_run", killed)
        with pytest.raises(KeyboardInterrupt):
            _run(out, units[:2], **more)
    for _ in range(2):
        code, shown = _run(out, units[:2], resume=True, **more)
        assert code == 1 and shown.count(": the module accepted the same request") == 1
    if report:
        results = _load(out / "results.json")
        assert (results["summary"]["failed"], results["summary"]["xfailed"]) == (1, 0)
        assert _verdicts(results, out / "report.jsonl")["test_b.py::test_no"] == "failed"

    def full(*_args: object) -> None:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(file_runner, "settle_run", full)
    code, shown = _run(out, units[:2], resume=True, **more)
    assert code == 1 and "the files were not compared" in shown


@pytest.mark.parametrize("plain", [False, True], ids=["isolated", "one-process"])
def test_merged_shards_say_the_same(
    tmp_path: Path, units: list[str], plain: bool, capsys: pytest.CaptureFixture[str]
) -> None:
    """Each file was a run of its own. The order of the shards does not matter."""
    reports = []
    for number, unit in reversed(list(enumerate(units))):
        out = tmp_path / f"shard{number}"
        if plain and number != 2:  # one process does not survive a crash
            _run_plain(out, unit)
        else:
            assert _run(out, [unit])[0] == (1 if number in (0, 1, 2) else 0)
        reports.append(out / "report.jsonl")
    before = [path.read_bytes() for path in reports]
    out = tmp_path / "merged"
    merge_shard_dirs([path.parent for path in reports], out)
    assert [path.read_bytes() for path in reports] == before, "the shards stay as they are"
    _check_reports(out)
    assert capsys.readouterr().err.count(": the module accepted the same request") == 5


_ACCEPTS = """
from pkcs11_check.raw import rv
def test_accepted():
    rv.note_kind_accepted(("worked", "a thing"))
"""
_REFUSES = """
import pytest
from pkcs11_check.raw import rv
def test_refused():
    rv.note_request(rv.ASSUMED_NEVER, ("worked", "a thing"))
    pytest.skip("no PIN")
def test_other():
    rv.note_request(rv.ASSUMED_NEVER, ("worked", "another thing"))
    pytest.skip("no PIN")
"""


@pytest.fixture(name="logins")
def _logins(units: list[str]) -> list[str]:
    """Two files: the second one gets what the first one was refused for want of a login."""
    for unit, text in zip(units, (_REFUSES, _ACCEPTS), strict=False):
        Path(unit).write_text(text, encoding="utf-8")
    return units[:2]


def _says_so(out: Path, when: str) -> None:
    results = _load(out / "results.json")
    verdicts = _verdicts(results, out / "report.jsonl")
    assert verdicts["test_a.py::test_refused"] == "failed"
    assert verdicts["test_a.py::test_other"] == "skipped"
    assert f"accepted the same request {when} in this run, in " in json.dumps(results)
    summary = results["summary"]
    assert (summary["failed"], summary["skipped"], summary["passed"]) == (1, 1, 1)


@pytest.mark.parametrize("workers", [0, 2])
@pytest.mark.parametrize("backwards", [False, True])
def test_a_refusal_for_want_of_a_login_is_compared_with_later_files_too(
    tmp_path: Path, logins: list[str], workers: int, backwards: bool
) -> None:
    out = tmp_path / "out"
    code, shown = _run(out, logins[:: -1 if backwards else 1], workers)
    assert code == 1 and shown.count(": the module accepted the same request") == 1
    _says_so(out, "earlier" if backwards else "later")


@pytest.mark.parametrize("backwards", [False, True])
def test_so_it_is_with_merged_shards(tmp_path: Path, logins: list[str], backwards: bool) -> None:
    outs = [tmp_path / "shard0", tmp_path / "shard1"]
    for out, unit in zip(outs, logins, strict=True):
        assert _run(out, [unit])[0] == 0
    merge_shard_dirs(outs[:: -1 if backwards else 1], tmp_path / "merged")
    _says_so(tmp_path / "merged", "later")
    assert "(in shard shard1, this test was in shard shard0)" in _shown(tmp_path / "merged")


def _respell(log: Path, compact: Callable[[str], bool]) -> None:
    """Write ``log`` again as another JSON tool would, with the same records in the same order."""
    records = list(iter_report_log_records(log))
    lines = [
        json.dumps(each, separators=(",", ":") if compact(each["$report_type"]) else None)
        for each in records
    ]
    log.write_text("".join(f"{line}\n" for line in lines), encoding="utf-8")
    assert list(iter_report_log_records(log)) == records


_LAYOUTS: dict[str, Callable[[str], bool]] = {
    "requests": lambda kind: kind == rv.REQUEST_REPORT,
    "tests": lambda kind: kind == "TestReport",
    "borders": lambda kind: kind in ("SessionStart", "IsolatedUnitReport"),
    "all": lambda _kind: True,
}


@pytest.mark.parametrize("layout", _LAYOUTS)
@pytest.mark.parametrize("plain", [False, True], ids=["isolated", "one-process"])
def test_the_spelling_of_the_report_does_not_matter(
    tmp_path: Path, logins: list[str], layout: str, plain: bool
) -> None:
    outs = [tmp_path / "shard0", tmp_path / "shard1"]
    for out, unit in zip(outs, logins, strict=True):
        if plain:
            _run_plain(out, unit)
        else:
            assert _run(out, [unit])[0] == 0
        _respell(out / "report.jsonl", _LAYOUTS[layout])
    files = [out / name for out in outs for name in ("report.jsonl", "results.json")]
    before = [path.read_bytes() for path in files]
    for name, order in (("one", outs), ("other", outs[::-1])):
        merged = tmp_path / name
        merge_shard_dirs(order, merged)
        _says_so(merged, "later")
        kept = set((merged / "report.jsonl").read_bytes().splitlines())
        for path in files[::2]:
            for line in path.read_bytes().splitlines():
                record = json.loads(line)
                if record["$report_type"] == "TestReport" and "test_other" in record["nodeid"]:
                    assert line in kept, "what does not change stays as it was written"
        # The same once more, from the merged report in the same spelling.
        _respell(merged / "report.jsonl", _LAYOUTS[layout])
        merge_shard_dirs([merged], tmp_path / f"{name}-again")
        _says_so(tmp_path / f"{name}-again", "later")
    assert [path.read_bytes() for path in files] == before, "the shards stay as they are"


@pytest.mark.parametrize("layout", _LAYOUTS)
def test_a_settled_log_in_another_spelling_is_not_written_again(
    tmp_path: Path, logins: list[str], layout: str
) -> None:
    out = tmp_path / "out"
    _run_plain(out, *logins)
    log = out / "report.jsonl"
    _respell(log, _LAYOUTS[layout])
    assert [change.fails for change in history.settle_log(log)] == [True]
    _respell(log, _LAYOUTS[layout])
    before = log.read_bytes()
    assert [change.fails for change in history.settle_log(log)] == [True]
    assert log.read_bytes() == before


@pytest.mark.parametrize("escaped", [False, True], ids=["plain", "escaped"])
def test_only_the_type_of_the_record_itself_counts(tmp_path: Path, escaped: bool) -> None:
    """Text and data of a test can look like a record, and a name can be written with escapes."""

    def write(record: dict[str, Any]) -> bytes:
        line = json.dumps(record)
        if escaped:
            line = line.replace("$report_type", "\\u0024report_type")
            line = line.replace("RequestReport", "\\u0052equestReport")
            line = line.replace("SessionStart", "\\u0053essionStart")
        assert json.loads(line) == record
        return line.encode() + b"\n"

    start = {"$report_type": "SessionStart"}
    unit = {"$report_type": "IsolatedUnitReport", "target": "real.py"}
    note = {"$report_type": rv.REQUEST_REPORT, "nodeid": "t", rv.ASSUMED_NEVER: "kind"}
    accepted = {"$report_type": rv.REQUEST_REPORT, "nodeid": "u", rv.ACCEPTED: "kind"}
    alike = [start, unit | {"target": "false.py"}, note | {rv.ACCEPTED: "other"}]
    false = _record("passed", user_properties=[["data", alike]], sections=[["out", str(alike)]])
    log = tmp_path / "report.jsonl"
    log.write_bytes(b"".join(map(write, [start, false, unit, note, false, start, accepted])))
    before, first, second = history._processes(log)
    assert (before.number, first.number, second.number) == (0, 1, 2)
    assert first.target == "real.py" and not first.first and len(first.never) == 1
    assert list(second.first) == [(rv.ACCEPTED, "kind")]


_ONLY_SIMILAR = """
import pytest
from pkcs11_check.raw import rv
def test_refused():
    rv.note_request(rv.OBJECT_REFUSED, ("an object",))
    pytest.xfail("no")
"""
_MISSING = """
import pytest
from pkcs11_check.raw import rv
CALL = rv.ObjectCall("C_CopyObject", session=(-1, True, 1))
def test_refused():
    assert not rv.same_was_accepted(CALL)
    pytest.skip("no")
"""


@pytest.mark.parametrize(
    ("accepts", "refuses", "backwards"),
    [
        ("rv.note_kind_accepted(('worked',))", _REFUSES.replace('", "a thing"', '",'), False),
        ("rv.note_object_call(CALL)", _MISSING, False),
        ("rv.note_object_call(CALL)", _MISSING, True),
        ("rv.note_request(rv.OBJECT_TAKEN, ('an object',))", _ONLY_SIMILAR, False),
    ],
    ids=["login", "function", "function-later", "similar"],
)
def test_the_other_shard_is_named(
    tmp_path: Path, units: list[str], accepts: str, refuses: str, backwards: bool
) -> None:
    """The shards may have used different tokens, so the reader has to know which run it was."""
    accepts = f"{_MISSING.partition('def ')[0]}def test_accepted():\n    {accepts}\n"
    texts = (refuses, accepts) if backwards else (accepts, refuses)
    outs = [tmp_path / "one" / "shard", tmp_path / "two" / "shard"]  # equal names are told apart
    for out, unit, text in zip(outs, units, texts, strict=False):
        Path(unit).write_text(text, encoding="utf-8")
        _run(out, [unit])
    merged, again = tmp_path / "merged", tmp_path / "again"
    merge_shard_dirs(outs, merged)
    found = re.findall(
        r"\(in shard (shard@\w+), this test was in shard (shard@\w+)\)", _shown(merged)
    )
    assert found and all(here != there for here, there in found)
    merge_shard_dirs([merged], again)  # nothing is said twice
    assert _shown(again).count(" in this run, in ") == _shown(merged).count(" in this run, in ")


def test_the_workers_of_two_shards_are_named_too() -> None:
    change = history.Change("t", "u", fails=True, workers=("w1", "w1"), shards=("one", "two"))
    assert change.text.endswith(
        "in u (in shard two on the token of worker w1, "
        "this test was in shard one on the token of worker w1)"
    )
    assert replace(change, shards=("", "")).text == change.finding


def _shown(out: Path) -> str:
    return (out / "report.jsonl").read_text(encoding="utf-8")


def test_so_it_is_in_one_process(tmp_path: Path, logins: list[str]) -> None:
    out = tmp_path / "out"
    _run_plain(out, *logins)
    texts = set()
    for _ in range(2):  # nothing changes the second time
        (change,) = history.settle_log(out / "report.jsonl")
        assert change.fails and "later in this run" in change.text
        texts.add((out / "report.jsonl").read_bytes())
    assert len(texts) == 1
    postprocess_jsonl_to_unified(out / "report.jsonl", out / "results.json")
    _says_so(out, "later")


@pytest.mark.skipif(os.name == "nt", reason="needs links and the rights of POSIX")
@pytest.mark.parametrize("mode", [0o600, 0o644, 0o640])
def test_the_new_log_has_the_rights_of_the_old_one_and_follows_no_link(
    tmp_path: Path, logins: list[str], mode: int
) -> None:
    """The report can be in a folder where others can write and could prepare a link."""
    out = tmp_path / "out"
    _run_plain(out, *logins)
    log, other = out / "report.jsonl", tmp_path / "other"
    log.chmod(mode)
    other.write_text("not ours", encoding="utf-8")
    (out / "report.jsonl.settled").symlink_to(other)
    names = sorted(path.name for path in out.iterdir())
    assert len(history.settle_log(log)) == 1
    assert other.read_text(encoding="utf-8") == "not ours"
    assert not log.is_symlink() and stat.S_IMODE(log.stat().st_mode) == mode
    assert sorted(path.name for path in out.iterdir()) == names


def _record(outcome: str, when: str = "call", **more: Any) -> dict[str, Any]:
    return {"$report_type": "TestReport", "nodeid": "t", "outcome": outcome, "when": when, **more}


def _refused(reason: str) -> dict[str, Any]:
    """An expected failure with a classification."""
    found = [{"reason": reason, "summary": "refused"}]
    return _record(
        "skipped",
        wasxfail="reason: refused",
        longrepr="_pytest.outcomes.XFailed: refused",
        user_properties=[["pkcs11_classification", found]],
    )


NOTE = history.Change("t", "test_a.py::test_one", fails=False)


@pytest.mark.parametrize(
    ("record", "shown"),
    [
        (_record("skipped", wasxfail="reason: no", longrepr="_pytest.outcomes.XFailed: no"), True),
        (_record("skipped", "setup", longrepr=["test_t.py", 3, "Skipped: no"]), True),
        (_record("passed"), False),
        (_record("failed", longrepr="no"), False),
        (_refused("not_operational"), True),
        # Here the test wanted a refusal, and only the code is another one.
        (_refused("nonspec_reject"), False),
        (_refused("honest_deviation"), False),
    ],
)
def test_a_similar_object_is_only_mentioned(record: dict[str, Any], shown: bool) -> None:
    before = json.loads(json.dumps(record))
    for _ in range(2):  # it is written once, also if the run is resumed
        assert history._change_record(record, NOTE) is shown
        assert record["outcome"] == before["outcome"]
        assert (record != before) is shown
        places = 1 + ("wasxfail" in record) + ("user_properties" in before)
        assert json.dumps(record).count("took a similar object") == places * shown


@pytest.mark.parametrize("reason", ["not_operational", "nonspec_reject", "honest_deviation"])
def test_a_contradiction_is_a_failure_whatever_the_test_said(reason: str) -> None:
    record = _refused(reason)
    assert history._change_record(record, replace(NOTE, fails=True))
    assert record["outcome"] == "failed" and "wasxfail" not in record


def test_many_changes_are_counted_and_not_listed() -> None:
    lines = list(history.describe_changes([replace(NOTE, fails=True)] * 25 + [NOTE]))
    assert len(lines) == 22 and "5 more" in lines[20]
    assert lines[21].startswith("NOTE t: the token took a similar object")
    assert "same class, key type, curve and names of attributes" in lines[21]


def test_a_large_run_is_compared_quickly(tmp_path: Path) -> None:
    """Only the lines with notes are parsed, and what is kept is one entry for each kind."""
    line = json.dumps(_record("passed", user_properties=["x" * 900])).encode() + b"\n"
    logs = []
    for number in range(20):
        logs.append(tmp_path / f"{number}.jsonl")
        note = {"$report_type": rv.REQUEST_REPORT, "nodeid": "t", rv.ACCEPTED: f"kind{number}"}
        logs[-1].write_bytes(line * 5000 + json.dumps(note).encode() + b"\n")
    start = time.monotonic()
    assert not history._compare(process for log in logs for process in history._processes(log))
    assert time.monotonic() - start < 20


def _kinds_of_object(attrs: dict[Any, Any]) -> set[str]:
    """What is noted when the module accepts an object with ``attrs``."""
    raw: Any = SimpleNamespace(C_CreateObject=lambda *_args: int(ck.CKR_OK))
    notes: list[dict[str, str]] = []
    rv.ever_accepted.clear()
    known_state.session_opened(1, 0, True)
    rv.share_requests(notes.append)
    recipes.create_object(raw, 1, attrs)
    accepted = {note[rv.ACCEPTED] for note in notes if rv.ACCEPTED in note}
    its_class = _noted(rv.note_object_call, recipes.import_call(1, attrs))
    assert its_class < accepted
    return accepted - its_class


def _noted(note: Any, *args: Any) -> set[str]:
    notes: list[dict[str, str]] = []
    rv.ever_accepted.clear()
    rv.share_requests(notes.append)
    note(*args)
    return {found[rv.ACCEPTED] for found in notes if rv.ACCEPTED in found}


def test_one_object_has_one_hash_however_it_is_written() -> None:
    value = bytes(range(16))
    usual = {
        ck.CKA_CLASS: ck.CKO_SECRET_KEY,
        ck.CKA_KEY_TYPE: ck.CKK_AES,
        ck.CKA_TOKEN: False,
        ck.CKA_LABEL: "a name",
        ck.CKA_VALUE: value,
        ck.CKA_ALLOWED_MECHANISMS: [ck.CKM_AES_CBC],
    }
    written = {
        int(ck.CKA_ALLOWED_MECHANISMS): (int(ck.CKM_AES_CBC),),
        int(ck.CKA_VALUE): bytearray(value),
        int(ck.CKA_LABEL): b"a name",
        int(ck.CKA_TOKEN): False,
        int(ck.CKA_KEY_TYPE): int(ck.CKK_AES),
        int(ck.CKA_CLASS): int(ck.CKO_SECRET_KEY),
    }
    assert len(_kinds_of_object(usual) & _kinds_of_object(written)) == 2
    # 0 and False are the same byte for the module; only the hash of the whole object knows.
    assert _kinds_of_object(usual) & _kinds_of_object(usual | {ck.CKA_TOKEN: 0})
    for other in ({ck.CKA_VALUE: value[::-1]}, {ck.CKA_LABEL: "other"}):
        assert len(_kinds_of_object(usual) & _kinds_of_object(usual | other)) == 1
    assert not _kinds_of_object(usual) & _kinds_of_object(usual | {ck.CKA_TOKEN: True})
