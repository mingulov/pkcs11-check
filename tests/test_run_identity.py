"""The results, the quality file and the report log of a run name the same run."""

from __future__ import annotations

import json
from io import StringIO
from pathlib import Path
from typing import Any

import pytest
from rich.console import Console

from pkcs11_check.core import file_runner
from pkcs11_check.core._jsonl_extract import (
    extract_run_ids_from_jsonl,
    postprocess_jsonl_to_unified,
)
from pkcs11_check.core._run_units import IsolatedReportConfig
from pkcs11_check.core.call_counters import RUN_ID_ENV
from pkcs11_check.core.merge import merge_shard_dirs
from pkcs11_check.provenance import build_provenance_record, same_runs


def _passing_run(cmd: list[str], **_: object) -> tuple[int, str, str]:
    target = cmd[3]
    records: list[dict[str, object]] = [{"$report_type": "SessionStart"}]
    records += [
        {
            "$report_type": "TestReport",
            "nodeid": f"{target}::test_case",
            "when": when,
            "outcome": "passed",
        }
        for when in ("setup", "call", "teardown")
    ]
    records.append({"$report_type": "SessionFinish", "exitstatus": 0})
    log = Path(cmd[cmd.index("--report-log") + 1])
    log.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")
    return 0, "", ""


class _Runs:
    """Runs in folders of ``tmp_path``, each with its own files to test."""

    def __init__(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        self._patch = monkeypatch
        self._root = tmp_path
        monkeypatch.setattr(file_runner, "_run_subprocess_tee", _passing_run)

    def __call__(self, name: str, run_id: str | None, *, resume: bool = False) -> Path:
        out = self._root / name
        out.mkdir(exist_ok=True)
        units = [str(out / f"test_{name}_{letter}.py") for letter in "ab"]
        for unit in units if not resume else ():
            Path(unit).write_text("def test_case():\n    pass\n", encoding="utf-8")
        if run_id is None:
            self._patch.delenv(RUN_ID_ENV, raising=False)
        else:
            self._patch.setenv(RUN_ID_ENV, run_id)
        file_runner.run_isolated_pytest_units(
            units,
            ["--p11-module", "/tmp/module.so"],
            timeout=12,
            state_file=out / "state.json",
            policy_file=None,
            report_config=IsolatedReportConfig("json", out / "results.json", out / "report.jsonl"),
            resume=resume,
            stop_on_failure=False,
            console=Console(file=StringIO(), force_terminal=False, width=1000),
            granularity="file",
            provenance={"test_data": []},
        )
        return out


@pytest.fixture
def run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> _Runs:
    return _Runs(tmp_path, monkeypatch)


def _load(path: Path) -> dict[str, Any]:
    loaded: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return loaded


def _forget_last_unit(out: Path, *, without: str = "") -> None:
    state = _load(out / "state.json")
    state["results"] = state["results"][:1]
    state.pop(without, None)
    (out / "state.json").write_text(json.dumps(state), encoding="utf-8")


def _agree(out: Path, *expected: str) -> None:
    """All three files say that the results are from the runs ``expected``."""
    log = extract_run_ids_from_jsonl(out / "report.jsonl")
    for name in ("results.json", "quality.json"):
        payload = _load(out / name)
        assert payload.get("run_ids") == (list(expected) or None), name
        assert same_runs(payload, log) is (True if expected else None), name


def test_the_files_of_a_run_name_it_and_no_other_run(run: _Runs) -> None:
    one, other = run("one", "run-1"), run("other", "run-2")
    _agree(one, "run-1")
    _agree(other, "run-2")
    for here, there in ((one, other), (other, one)):
        log = extract_run_ids_from_jsonl(here / "report.jsonl")
        for name in ("results.json", "quality.json"):
            assert same_runs(_load(there / name), log) is False


def test_a_resume_adds_its_run_only_if_it_ran_tests(run: _Runs, tmp_path: Path) -> None:
    out = run("one", "run-1")
    early_log = extract_run_ids_from_jsonl(out / "report.jsonl")
    early_results = _load(out / "results.json")
    _agree(run("one", "run-2", resume=True), "run-1")
    _forget_last_unit(out)
    _agree(run("one", "run-3", resume=True), "run-1", "run-3")
    _agree(run("one", "run-4", resume=True), "run-1", "run-3")
    # What was written before the resume does not belong to what is there now.
    assert same_runs(_load(out / "results.json"), early_log) is False
    late_log = extract_run_ids_from_jsonl(out / "report.jsonl")
    assert same_runs(early_results, late_log) is False


def test_a_new_run_in_the_same_folder_starts_again(run: _Runs) -> None:
    run("one", "run-1")
    _agree(run("one", "run-2"), "run-2")


@pytest.mark.parametrize("pending", [False, True])
def test_a_state_of_an_earlier_release_names_no_run_that_is_not_known(
    run: _Runs, pending: bool
) -> None:
    out = run("one", None)
    _agree(out)
    if pending:
        _forget_last_unit(out, without="run_ids")
    _agree(run("one", "run-2", resume=True), *(["run-2"] if pending else []))


def test_a_merge_names_all_runs(run: _Runs, tmp_path: Path) -> None:
    shards = [run("one", "run-1"), run("two", "run-2")]
    merged = tmp_path / "merged"
    merge_shard_dirs(shards, merged)
    _agree(merged, "run-1", "run-2")
    assert "run_ids_not_in_report" not in _load(merged / "results.json")
    for shard in shards:
        log = extract_run_ids_from_jsonl(shard / "report.jsonl")
        assert same_runs(_load(merged / "results.json"), log) is False
    again = tmp_path / "again"
    merge_shard_dirs([merged, run("three", "run-3")], again)
    _agree(again, "run-1", "run-2", "run-3")


def test_a_merge_says_which_run_has_no_report(run: _Runs, tmp_path: Path) -> None:
    shards = [run("one", "run-1"), run("two", "run-2")]
    (shards[1] / "report.jsonl").unlink()
    merged = tmp_path / "merged"
    merge_shard_dirs(shards, merged)
    _agree(merged, "run-1", "run-2")
    assert _load(merged / "results.json")["run_ids_not_in_report"] == ["run-2"]
    again = tmp_path / "again"
    merge_shard_dirs([merged], again)
    _agree(again, "run-1", "run-2")


def test_a_merge_takes_the_run_from_the_report_if_the_results_are_old_or_lost(
    run: _Runs, tmp_path: Path
) -> None:
    old, lost = run("old", "run-1"), run("lost", "run-2")
    payload = _load(old / "results.json")
    del payload["run_ids"]
    (old / "results.json").write_text(json.dumps(payload), encoding="utf-8")
    (lost / "results.json").unlink()
    merged = tmp_path / "merged"
    merge_shard_dirs([old, lost], merged)
    assert _load(merged / "results.json")["run_ids"] == ["run-1", "run-2"]


def _merge_error(shards: list[Path], out: Path) -> str:
    with pytest.raises(ValueError) as caught:
        merge_shard_dirs(shards, out)
    assert not out.exists()
    return str(caught.value)


def test_a_shard_with_files_of_two_runs_is_not_merged(run: _Runs, tmp_path: Path) -> None:
    good, one, other = run("good", "run-0"), run("one", "run-1"), run("other", "run-2")
    (one / "report.jsonl").write_bytes((other / "report.jsonl").read_bytes())
    error = _merge_error([good, one], tmp_path / "merged")
    assert "different runs" in error and str(one) in error


@pytest.mark.parametrize("name", ["results.json", "report.jsonl"])
def test_a_merge_keeps_the_doubt_about_a_pair(run: _Runs, tmp_path: Path, name: str) -> None:
    """One file of a shard does not name its run, so nothing proves that they belong together."""
    good, old = run("good", "run-0"), run("old", "run-1")
    lines = (old / name).read_text(encoding="utf-8")
    if name == "results.json":
        payload = json.loads(lines)
        del payload["run_ids"]
        text = json.dumps(payload)
    else:
        records = [json.loads(line) for line in lines.splitlines()]
        text = "".join(
            json.dumps({k: v for k, v in each.items() if k != "run_ids"}) + "\n" for each in records
        )
    (old / name).write_text(text, encoding="utf-8")
    merged, again = tmp_path / "merged", tmp_path / "again"
    merge_shard_dirs([good, old], merged)
    merge_shard_dirs([merged, run("more", "run-2")], again)
    for out, more in ((merged, []), (again, ["run-2"])):
        log = extract_run_ids_from_jsonl(out / "report.jsonl")
        for each in ("results.json", "quality.json"):
            payload = _load(out / each)
            assert payload["run_ids"] == ["run-0", "run-1", *more]
            assert payload["run_pairs_unproven"] is True
            assert same_runs(payload, log) is None
            assert same_runs(payload, ["run-9"]) is False


def test_a_merge_of_proven_or_incomplete_shards_has_no_doubt(run: _Runs, tmp_path: Path) -> None:
    """Without one of the files there is no pair; the merge says that it is not there."""
    shards = [run("one", "run-1"), run("two", "run-2"), run("three", "run-3")]
    (shards[1] / "report.jsonl").unlink()
    (shards[2] / "results.json").unlink()
    merged = tmp_path / "merged"
    assert "run_pairs_unproven" not in merge_shard_dirs(shards, merged)
    _agree(merged, "run-1", "run-2", "run-3")


def test_one_process_for_all_files_names_the_run_too(tmp_path: Path) -> None:
    log = tmp_path / "report.jsonl"
    record = build_provenance_record(env={RUN_ID_ENV: "run-1"}, repo_root=None)
    log.write_text(json.dumps({"$report_type": "ProvenanceReport", **record}), encoding="utf-8")
    assert postprocess_jsonl_to_unified(log, tmp_path / "results.json")["run_ids"] == ["run-1"]
    assert "run_ids" not in build_provenance_record(env={RUN_ID_ENV: ""}, repo_root=None)


def test_the_counters_name_the_run_if_nothing_else_does(tmp_path: Path) -> None:
    """So it is in a log of 0.3.0, and in one of a run that ended early."""
    log = tmp_path / "report.jsonl"
    lines: list[Any] = [
        {"$report_type": "CallCountersReport", "run_id": "run-1"},
        {"$report_type": "CallCountersReport", "run_id": "run-1"},
        {"$report_type": "CallCountersReport", "run_id": ""},
        {"$report_type": "CallCountersReport", "run_id": ["run-2"]},
        {"$report_type": "TestReport", "nodeid": "t", "run_id": "text of a test"},
        {"$report_type": "TestReport", "user_properties": [["run_id", {"run_id": "run-3"}]]},
    ]
    log.write_text("".join(json.dumps(line) + "\n" for line in lines), encoding="utf-8")
    assert extract_run_ids_from_jsonl(log) == ["run-1"]
    # The counters of a call that ran no test are there as well, so the record has priority.
    lines.append({"$report_type": "ProvenanceReport", "run_ids": ["run-0", 7]})
    log.write_text("".join(json.dumps(line) + "\n" for line in lines), encoding="utf-8")
    assert extract_run_ids_from_jsonl(log) == ["run-0"]
    assert extract_run_ids_from_jsonl(tmp_path / "missing.jsonl") == []


@pytest.mark.parametrize(
    ("payload", "log", "expected"),
    [
        ({}, ["a"], None),
        ({"run_ids": ["a"]}, [], None),
        ({"run_ids": "a"}, ["a"], None),
        ({"run_ids": ["b", "a"]}, ["a", "b"], True),
        ({"run_ids": ["a", "b"]}, ["a"], False),
        ({"run_ids": ["a"]}, ["a", "b"], False),
        ({"run_ids": ["a", "b"], "run_ids_not_in_report": ["b"]}, ["a"], True),
        ({"run_ids": ["a", "b"], "run_ids_not_in_report": ["b"]}, ["c"], False),
        ({"run_ids": ["b"], "run_ids_not_in_report": ["b"]}, [], None),
        ({"run_ids": ["b"], "run_ids_not_in_report": ["b"]}, ["a"], False),
    ],
)
def test_same_runs(payload: dict[str, Any], log: list[str], expected: bool | None) -> None:
    assert same_runs(payload, log) is expected
