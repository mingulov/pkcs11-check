"""The calls of the preflight are in the report and the results, and a large report is read once."""

from __future__ import annotations

import io
import json
import re
from pathlib import Path
from typing import Any

import pytest
from rich.console import Console

from pkcs11_check.cli import _preflight_calls
from pkcs11_check.cli._preflight_calls import PreflightCalls, splice_preflight_evidence
from pkcs11_check.core import file_runner
from pkcs11_check.core._durability_io import COUNTERS_DIR_ENV
from pkcs11_check.core._jsonl_extract import extract_call_counters_from_jsonl
from pkcs11_check.core._report_records import _isolated_unit_report
from pkcs11_check.core._run_units import FileRunResult, FileRunState, IsolatedReportConfig
from pkcs11_check.core.call_counters import RUN_ID_ENV
from pkcs11_check.core.preflight import append_preflight_evidence, collect_preflight_counters
from tests.test_call_counters_preflight import _RUN, _counters, _plant_producer
from tests.test_counts_after_an_interrupt import COUNTS, _record

RAN, SKIPPED = "test_one.py", "test_two.py"
#: Who brings the calls in: the command when the runner has ended, or the runner itself.
COMMAND, RUNNER = "command", "runner"


def _console() -> Console:
    return Console(file=io.StringIO(), width=200)


def _preflights(folder: Path, *ends: str) -> Path:
    """The file with what preflights that ended like this had called, 85 times each."""
    for number, end in enumerate(ends):
        counters = _counters(folder, attempt=number)
        uuid = f"{number:032x}"
        _plant_producer(counters.counters_dir, attempt=number, pid=4000 + number, uuid=uuid)
        records, consume = collect_preflight_counters(
            counters,
            child_pid=4000 + number,
            returncode=0 if end == "ok" else -11,
            timed_out=False,
            manifest_status=end,
            manifest_reason=None,
        )
        append_preflight_evidence(counters.evidence_path, records)
        consume()
    return _counters(folder).evidence_path


def _of_a_test_file(*, calls: bool = True) -> list[dict[str, Any]]:
    """What a file leaves whose test called the module 7 times."""
    rows = [_isolated_unit_report(RAN, 0), {"$report_type": "SessionStart"}]
    rows += [
        {
            "$report_type": "TestReport",
            "nodeid": f"{RAN}::test_a",
            "when": when,
            "outcome": "passed",
        }
        for when in ("setup", "call", "teardown")
    ]
    rows += [_record("b", 7) | {"run_id": _RUN}] if calls else []
    return [*rows, {"$report_type": "SessionFinish", "exitstatus": 0}]


def _state(*, calls: bool, named: bool) -> FileRunState:
    """One file ran. The other one was skipped before."""
    return FileRunState(
        [RAN, SKIPPED],
        "synthetic",
        [FileRunResult(unit, "passed", 0, 0.1) for unit in (RAN, SKIPPED)],
        report_records_by_unit={
            RAN: _of_a_test_file(calls=calls),
            SKIPPED: [_isolated_unit_report(SKIPPED, 0, reason="unavailable", skipped=3)],
        },
        run_ids=[_RUN] if named else [],
    )


def _write(folder: Path, config: IsolatedReportConfig | None, state: FileRunState) -> None:
    file_runner._write_final_reports(
        per_unit_details={},
        report_config=config,
        state=state,
        state_file=folder / "state.json",
        collected_items=None,
        resume=False,
        executed_units={RAN},
        provenance=None,
        parent_provenance_record={"framework": {"version": "1"}},
        console=_console(),
    )


def _config(folder: Path) -> IsolatedReportConfig:
    return IsolatedReportConfig("json", folder / "results.json", folder / "report.jsonl")


def _sums(folder: Path) -> dict[str, Any]:
    results = json.loads((folder / "results.json").read_text(encoding="utf-8"))
    sums: dict[str, Any] = results["call_counters"]
    return sums


@pytest.fixture
def added_up_again(monkeypatch: pytest.MonkeyPatch) -> list[Path]:
    """The reports whose calls were all added up again after the runner had done it."""
    seen: list[Path] = []
    real = _preflight_calls.refresh_results_call_counters

    def refresh(results: Path, report: Path) -> bool:
        seen.append(report)
        return real(results, report)

    monkeypatch.setattr(_preflight_calls, "refresh_results_call_counters", refresh)
    return seen


@pytest.mark.parametrize("ends", [("ok",), ("crashed",), ("ok", "crashed", "ok")], ids="-".join)
@pytest.mark.parametrize(
    ("calls", "named"),
    [(True, True), (False, True), (True, False)],
    ids=["usual", "no-test-called", "no-name-of-the-run"],
)
def test_every_file_is_the_same_as_when_the_calls_are_added_after_the_runner(
    tmp_path: Path, added_up_again: list[Path], ends: tuple[str, ...], calls: bool, named: bool
) -> None:
    written = {}
    for way in (COMMAND, RUNNER):
        folder = tmp_path / way
        folder.mkdir()
        config = _config(folder)
        evidence = _preflights(folder, *ends)
        preflight = PreflightCalls(evidence, _console())
        given = preflight.for_runner(config) if way == RUNNER else config
        _write(folder, given, _state(calls=calls, named=named))
        preflight.finish(config)
        written[way] = {each.name: each.read_bytes() for each in folder.iterdir() if each.is_file()}
    assert written[RUNNER] == written[COMMAND]
    assert {"results.json", "report.jsonl", "quality.json"} <= written[RUNNER].keys()

    report, records = written[RUNNER]["report.jsonl"], written[RUNNER][evidence.name]
    assert report.endswith(records)
    assert report.count(records) == 1
    sums = _sums(tmp_path / RUNNER)
    assert sums["total_calls"] == (7 if calls else 0) + 85 * len(ends)
    assert sums["complete"] is ("crashed" not in ends)
    again = [COMMAND] if calls and named else [COMMAND, RUNNER]
    assert added_up_again == [tmp_path / way / "report.jsonl" for way in again]


def test_a_real_run_adds_up_all_calls_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, added_up_again: list[Path]
) -> None:
    monkeypatch.setenv(COUNTERS_DIR_ENV, str(tmp_path / "counters-of-the-run"))
    monkeypatch.setenv(RUN_ID_ENV, _RUN)
    unit = tmp_path / "test_0.py"
    unit.write_text(COUNTS, encoding="utf-8")
    config = _config(tmp_path)
    evidence = _preflights(tmp_path, "ok")
    preflight = PreflightCalls(evidence, _console())
    code = file_runner.run_isolated_pytest_units(
        [str(unit)],
        # Only with a module does a test process write all its calls at its end.
        ["-q", "--p11-module=none.so", "-p", "no:cacheprovider", "--timeout-method=thread"],
        state_file=tmp_path / "state.json",
        policy_file=None,
        report_config=preflight.for_runner(config),
        console=_console(),
        resume=False,
        stop_on_failure=False,
        granularity="file",
        timeout=30,
    )
    assert code == 0
    before = {name: (tmp_path / name).read_bytes() for name in ("results.json", "report.jsonl")}
    preflight.finish(config)
    assert before == {name: (tmp_path / name).read_bytes() for name in before}
    assert added_up_again == []
    assert before["report.jsonl"].endswith(evidence.read_bytes())
    sums = _sums(tmp_path)
    assert (sums["total_calls"], sums["complete"]) == (7 + 85, True)


@pytest.mark.parametrize("asked", [False, True], ids=["before", "after"])
def test_ctrl_c_before_or_after_the_runner_asked_for_them(tmp_path: Path, asked: bool) -> None:
    """Then the results can still have the sums of the tests alone."""
    config = _config(tmp_path)
    evidence = _preflights(tmp_path, "ok")
    report = tmp_path / "report.jsonl"
    of_tests = json.dumps(_record("b", 7) | {"run_id": _RUN}).encode() + b"\n"
    report.write_bytes(of_tests)
    config.output_path.write_text('{"call_counters": {"total_calls": 7}}', encoding="utf-8")
    preflight = PreflightCalls(evidence, _console())
    given = preflight.for_runner(config)
    assert given is not None and given.before_counting is not None
    if asked:
        given.before_counting()
    preflight.finish(config, interrupted=True)
    assert report.read_bytes() == of_tests + evidence.read_bytes()
    assert _sums(tmp_path)["total_calls"] == 7 + 85


def test_what_the_runner_could_not_add_is_added_later(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, added_up_again: list[Path]
) -> None:
    config = _config(tmp_path)
    evidence = _preflights(tmp_path, "ok")
    console = _console()
    preflight = PreflightCalls(evidence, console)
    errors = [OSError("no space left")]

    def splice(report: Path, records: Path) -> int:
        if errors:
            raise errors.pop()
        return splice_preflight_evidence(report, records)

    monkeypatch.setattr(_preflight_calls, "splice_preflight_evidence", splice)
    _write(tmp_path, preflight.for_runner(config), _state(calls=True, named=True))
    assert _sums(tmp_path)["total_calls"] == 7
    preflight.finish(config)
    assert _sums(tmp_path)["total_calls"] == 7 + 85
    assert added_up_again == [tmp_path / "report.jsonl"]
    assert isinstance(console.file, io.StringIO) and not console.file.getvalue()


@pytest.mark.parametrize("ends", [("ok",), ("crashed",), ("ok", "crashed", "ok")], ids="-".join)
def test_what_a_first_try_left_in_the_report_does_not_count_twice(
    tmp_path: Path, ends: tuple[str, ...]
) -> None:
    """A full disk ended it somewhere, or Ctrl-C came when it was done and before that was noted."""
    evidence = _preflights(tmp_path, *ends)
    records = evidence.read_bytes()
    of_tests = b"".join(json.dumps(each).encode() + b"\n" for each in _of_a_test_file())
    report = tmp_path / "report.jsonl"
    totals, sums = set(), set()
    for end in {0, *range(1, len(records), 97), len(records)}:
        report.write_bytes(of_tests + records[:end])
        splice_preflight_evidence(report, evidence)
        found = extract_call_counters_from_jsonl(report)
        assert found is not None
        totals.add(found["total_calls"])
        # In which part of the report a lost process is. A first try has begun one more.
        sums.add(re.sub(r'"scope_index": \d+', "", json.dumps(found)))
    assert totals == {7 + 85 * len(ends)} and len(sums) == 1


def test_results_in_the_place_of_the_report_stay_whole(tmp_path: Path) -> None:
    both = tmp_path / "report.jsonl"
    config = IsolatedReportConfig("json", both, both)
    preflight = PreflightCalls(_preflights(tmp_path, "ok"), _console())
    given = preflight.for_runner(config)
    assert given is not None and given.before_counting is not None
    both.write_text(json.dumps(_record("b", 7)), encoding="utf-8")
    given.before_counting()
    assert json.loads(both.read_text(encoding="utf-8")) == _record("b", 7)


def test_a_report_that_cannot_be_published_gives_the_old_one_back(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def full(*_args: Any, **_options: Any) -> Any:
        raise OSError("no space left")

    monkeypatch.setattr(file_runner, "write_isolated_json_report", full)
    report = tmp_path / "report.jsonl"
    report.write_text("the report of an earlier run\n", encoding="utf-8")
    preflight = PreflightCalls(_preflights(tmp_path, "ok"), _console())
    with pytest.raises(file_runner.PublicationError):
        _write(tmp_path, preflight.for_runner(_config(tmp_path)), _state(calls=True, named=True))
    assert report.read_text(encoding="utf-8") == "the report of an earlier run\n"


def test_without_a_report_or_a_preflight_the_settings_stay(tmp_path: Path) -> None:
    evidence = _preflights(tmp_path, "ok")
    junit = IsolatedReportConfig("junit", tmp_path / "results.xml")
    assert PreflightCalls(evidence, _console()).for_runner(None) is None
    assert PreflightCalls(evidence, _console()).for_runner(junit) is junit
    config = _config(tmp_path)
    assert PreflightCalls(None, _console()).for_runner(config) is config
