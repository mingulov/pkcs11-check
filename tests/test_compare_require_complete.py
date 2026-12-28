"""compare-results --require-complete: is every test of the baseline accounted for?"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.cli.app import app
from pkcs11_check.core.moved_tests import shipped_moved_tests
from tests._plain_cli_runner import PIPED, PlainCliRunner
from tests.test_compare_lost_passes import _ALL_PASS, _FILE
from tests.test_compare_lost_passes import _run as _run_without_id

_OTHER = "src/pkcs11_check/testcases/test_slot.py"
_REPLACED = {"test_a": "passed", "test_b": "passed", "test_new": "passed"}


def _add_log_id(directory: Path, run_id: str) -> None:
    log = directory / "report.jsonl"
    record = {"$report_type": "ProvenanceReport", "run_ids": [run_id]}
    log.write_text(json.dumps(record) + "\n" + log.read_text(encoding="utf-8"), encoding="utf-8")


def _run(directory: Path, files: dict[str, dict[str, str]], **options: Any) -> Path:
    """A run whose two files name it."""
    path = _run_without_id(directory, files, run_ids=[directory.name], **options)
    if options.get("log", True):
        _add_log_id(directory, directory.name)
    return path


def _compare(base: Path, curr: Path) -> tuple[int, dict[str, Any], str]:
    """Exit code, JSON and text with the option; without it, code 4 and the key do not exist."""
    command = ["compare-results", str(base), str(curr)]
    plain = PIPED.invoke(app, [*command, "--output", "json"])
    text = PlainCliRunner().invoke(app, [*command, "--require-complete"])
    result = PIPED.invoke(app, [*command, "--output", "json", "--require-complete"])
    assert result.exit_code == text.exit_code, text.output
    report = json.loads(result.stdout)
    evidence = report.pop("evidence")
    assert report == json.loads(plain.stdout)
    assert plain.exit_code == (0 if result.exit_code == 4 else result.exit_code)
    assert evidence["complete"] is not bool(evidence["gaps"])
    for gap in evidence["gaps"]:
        assert f"  {gap['side']}: {gap['detail']}" in text.output
    return result.exit_code, evidence, text.output


def _reasons(evidence: dict[str, Any]) -> list[tuple[str, str]]:
    return [(gap["side"], gap["reason"]) for gap in evidence["gaps"]]


def _edit(path: Path, **top: Any) -> None:
    data = json.loads(path.read_text(encoding="utf-8"))
    path.write_text(json.dumps({**data, **top}), encoding="utf-8")


def _add_summary(path: Path, **values: Any) -> None:
    data = json.loads(path.read_text(encoding="utf-8"))
    _edit(path, summary={**data["summary"], **values})


@pytest.mark.parametrize(
    "after",
    [
        _ALL_PASS,
        {**_ALL_PASS, "test_new": "passed"},
        {**_ALL_PASS, "test_new": "skipped"},
    ],
    ids=["identical", "new-pass", "new-skip"],
)
def test_every_test_of_the_baseline_is_there(tmp_path: Path, after: dict[str, str]) -> None:
    base = _run(tmp_path / "a", {_FILE: _ALL_PASS})
    curr = _run(tmp_path / "b", {_FILE: after})
    code, evidence, text = _compare(base, curr)
    assert code == 0
    assert evidence == {"complete": True, "gaps": [], "compared_by_number": []}
    assert "EVIDENCE: COMPLETE" in text


def _with_own_files(
    directory: Path, tests: dict[str, dict[str, str]], targets: dict[str, str]
) -> Path:
    """A run of ``tests``, whose results have another path for each file than the log has."""
    path = _run(directory, tests)
    data = json.loads(path.read_text(encoding="utf-8"))
    for unit in data["units"]:
        unit["target"] = targets[unit["target"].removeprefix(f"/{directory.name}/")]
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


@pytest.mark.parametrize(
    "targets",
    [
        ("tests/test_a.py", "tests/sub/tests/test_a.py"),
        ("/home/me/tests/test_a.py", "/home/me/tests/sub/tests/test_a.py"),
        (r"tests\test_a.py", r"tests\sub\tests\test_a.py"),
    ],
    ids=["from-the-folder", "absolute", "windows"],
)
def test_own_test_files_may_have_another_root_in_the_log(
    tmp_path: Path, targets: tuple[str, str]
) -> None:
    """Pytest can take ``/`` for its root, because the path of the module is an argument too."""
    names = ("home/me/tests/test_a.py", "home/me/tests/sub/tests/test_a.py")
    tests = {name: {**_ALL_PASS, "test_f": "failed"} for name in names}
    paths = dict(zip(names, targets, strict=True))
    base, curr = (_with_own_files(tmp_path / side, tests, paths) for side in "ab")
    assert _compare(base, curr)[:2] == (
        0,
        {"complete": True, "gaps": [], "compared_by_number": []},
    )


def test_a_name_that_fits_two_own_files_is_not_known(tmp_path: Path) -> None:
    tests = {"test_a.py": _ALL_PASS, "b/test_b.py": _ALL_PASS}
    paths = {"test_a.py": "one/test_a.py", "b/test_b.py": "two/test_a.py"}
    base, curr = (_with_own_files(tmp_path / side, tests, paths) for side in "ab")
    assert _compare(base, curr)[0] == 4


def test_known_failures_on_both_sides_are_accounted_for(tmp_path: Path) -> None:
    tests = {**_ALL_PASS, "test_f": "failed", "test_x": "xfailed", "test_s": "skipped"}
    base, curr = (_run(tmp_path / name, {_FILE: tests}) for name in "ab")
    assert _compare(base, curr)[0] == 0


@pytest.mark.parametrize("side", ["baseline", "current"])
def test_an_incomplete_side_is_no_clean_comparison(tmp_path: Path, side: str) -> None:
    base, curr = (_run(tmp_path / name, {_FILE: _ALL_PASS}) for name in "ab")
    _add_summary(base if side == "baseline" else curr, incomplete=True)
    code, evidence, _text = _compare(base, curr)
    assert code == 4
    assert _reasons(evidence) == [(side, "incomplete_run")]


def test_a_missing_shard_blocks(tmp_path: Path) -> None:
    base, curr = (_run(tmp_path / name, {_FILE: _ALL_PASS}) for name in "ab")
    _edit(curr, shards={"plan": {"missing_nodeids": ["test_slot.py::test_x"]}})
    code, evidence, _text = _compare(base, curr)
    assert code == 4
    assert _reasons(evidence) == [("current", "incomplete_run")]
    assert "1 test(s) in missing shards" in evidence["gaps"][0]["detail"]


@pytest.mark.parametrize("outcome", ["failed", "skipped"])
def test_a_regression_comes_first_and_the_gap_stays_visible(tmp_path: Path, outcome: str) -> None:
    base = _run(tmp_path / "a", {_FILE: _ALL_PASS})
    curr = _run(tmp_path / "b", {_FILE: {**_ALL_PASS, "test_a": outcome}})
    _add_summary(curr, incomplete=True)
    code, evidence, text = _compare(base, curr)
    assert code == 1
    assert "REGRESSIONS DETECTED" in text
    assert _reasons(evidence) == [("current", "incomplete_run")]


@pytest.mark.parametrize("outcome", ["passed", "failed", "skipped"])
def test_a_test_without_a_result_now_is_named(tmp_path: Path, outcome: str) -> None:
    base = _run(tmp_path / "a", {_FILE: {**_ALL_PASS, "test_gone": outcome}})
    curr = _run(tmp_path / "b", {_FILE: _ALL_PASS})
    code, evidence, _text = _compare(base, curr)
    assert code == 4
    assert _reasons(evidence) == [("current", "missing_tests")]
    assert evidence["gaps"][0]["targets"] == ["test_digest.py::test_gone"]


@pytest.mark.parametrize(
    ("base_log", "curr_log", "reasons"),
    [
        (True, True, [("current", "missing_tests")]),
        (False, False, [("baseline", "names_unknown"), ("current", "names_unknown")]),
        (True, False, [("current", "names_unknown")]),
        (False, True, [("baseline", "names_unknown")]),
    ],
)
def test_equal_numbers_do_not_hide_a_replaced_test(
    tmp_path: Path, base_log: bool, curr_log: bool, reasons: list[tuple[str, str]]
) -> None:
    base = _run(tmp_path / "a", {_FILE: _ALL_PASS}, log=base_log)
    curr = _run(tmp_path / "b", {_FILE: _REPLACED}, log=curr_log)
    code, evidence, _text = _compare(base, curr)
    assert code == 4
    assert _reasons(evidence) == reasons
    if not base_log:
        assert evidence["gaps"][0]["targets"] == ["test_digest.py"]
        assert "report.jsonl" in evidence["gaps"][0]["detail"]


def test_an_old_file_without_names_of_its_skipped_tests_is_not_enough(tmp_path: Path) -> None:
    tests = {**_ALL_PASS, "test_s": "skipped"}
    base, curr = (_run(tmp_path / name, {_FILE: tests}) for name in "ab")
    data = json.loads(base.read_text(encoding="utf-8"))
    del data["units"][0]["_logical_skip_reasons"]
    (base.parent / "report.jsonl").write_text(
        "".join(
            json.dumps({"$report_type": "TestReport", "nodeid": f"{_FILE}::{name}", **phase}) + "\n"
            for name in _ALL_PASS
            for phase in (
                {"when": "setup", "outcome": "passed"},
                {"when": "call", "outcome": "passed"},
            )
        ),
        encoding="utf-8",
    )
    _add_log_id(base.parent, "a")
    base.write_text(json.dumps(data), encoding="utf-8")
    code, evidence, _text = _compare(base, curr)
    assert code == 4
    assert _reasons(evidence) == [("baseline", "names_unknown")]


def test_a_file_without_counts_is_not_enough(tmp_path: Path) -> None:
    base, curr = (_run(tmp_path / name, {_FILE: _ALL_PASS}) for name in "ab")
    data = json.loads(base.read_text(encoding="utf-8"))
    del data["units"][0]["counts"]
    _edit(base, units=data["units"])
    code, evidence, _text = _compare(base, curr)
    assert code == 4
    assert ("baseline", "names_unknown") in _reasons(evidence)


@pytest.mark.parametrize(
    ("reasons", "code"),
    [({"AES_CCM not supported by module": 0}, 0), ({"AES_CCM not supported by module": 2}, 4)],
)
def test_a_file_that_was_skipped_with_no_test_in_it_has_a_known_number(
    tmp_path: Path, reasons: dict[str, int], code: int
) -> None:
    """Without the vectors a file has no test. The runner says so in the reasons only."""
    run = _run(tmp_path / "a", {_FILE: _ALL_PASS})
    data = json.loads(run.read_text(encoding="utf-8"))
    unit = {"target": _OTHER, "status": "passed", "returncode": 0, "file_skip": True}
    _edit(run, units=[*data["units"], {**unit, "skip_reasons": reasons}])
    result, evidence, _text = _compare(run, run)
    assert result == code
    assert bool(_reasons(evidence)) is bool(code)


def test_a_file_with_only_skips_that_is_gone_is_a_gap(tmp_path: Path) -> None:
    base = _run(tmp_path / "a", {_FILE: _ALL_PASS, _OTHER: {"test_s": "skipped"}})
    curr = _run(tmp_path / "b", {_FILE: _ALL_PASS})
    code, evidence, _text = _compare(base, curr)
    assert code == 4
    assert _reasons(evidence) == [("current", "missing_files")]
    assert evidence["gaps"][0]["targets"] == ["test_slot.py"]


@pytest.mark.parametrize(("now", "code"), [(5, 0), (6, 0), (4, 4)])
def test_a_file_skipped_before_it_started_is_compared_by_number(
    tmp_path: Path, now: int, code: int
) -> None:
    base = _run(tmp_path / "a", {_OTHER: {}}, unnamed_skips=5)
    curr = _run(tmp_path / "b", {_OTHER: {}}, unnamed_skips=now)
    result, evidence, text = _compare(base, curr)
    assert result == code
    assert evidence["compared_by_number"] == ["test_slot.py"]
    assert "compared by number" in text
    assert _reasons(evidence) == ([("current", "missing_tests")] if code else [])


_SKIPS = {f"test_s{number}": "skipped" for number in range(5)}
_THREE = dict(list(_SKIPS.items())[:3])


@pytest.mark.parametrize(
    ("before", "after", "gap"),
    [
        (5, _THREE, "missing_tests"),
        (5, _SKIPS, None),
        (_SKIPS, 3, "missing_tests"),
        (5, None, "missing_files"),
        (5, 5, None),
        (5, {"test_s0": "passed"}, "missing_tests"),
    ],
    ids=["fewer-named", "same-named", "named-then-fewer", "gone", "same", "fewer-passed"],
)
def test_a_side_with_only_a_number_is_compared_by_its_total(
    tmp_path: Path, before: Any, after: Any, gap: str | None
) -> None:
    def run(name: str, tests: Any) -> Path:
        if tests is None:
            return _run(tmp_path / name, {_FILE: _ALL_PASS})
        if isinstance(tests, int):
            path = _run(tmp_path / name, {_OTHER: {}}, unnamed_skips=tests)
        else:
            path = _run(tmp_path / name, {_OTHER: tests})
        return path

    code, evidence, _text = _compare(run("a", before), run("b", after))
    assert code == (4 if gap else 0)
    assert _reasons(evidence) == ([("current", gap)] if gap else [])
    if gap == "missing_tests":
        lost = 5 - (after if isinstance(after, int) else len(after))
        assert evidence["gaps"][0]["detail"].startswith(f"{lost} test(s)")
        assert evidence["gaps"][0]["targets"] == ["test_slot.py"]


def test_a_baseline_without_tests_proves_nothing(tmp_path: Path) -> None:
    base, curr = (_run(tmp_path / name, {}) for name in "ab")
    code, evidence, _text = _compare(base, curr)
    assert code == 4
    assert _reasons(evidence) == [("baseline", "no_tests")]


def test_another_tool_version_or_none_is_no_gap(tmp_path: Path) -> None:
    """The option is about results, not about who made them."""
    base, curr = (_run(tmp_path / name, {_FILE: _ALL_PASS}) for name in "ab")
    _edit(curr, provenance={"framework": {"version": "0.4.1"}})
    assert _compare(base, curr)[0] == 0


@pytest.mark.parametrize(("log", "code"), [(True, 0), (False, 1)])
def test_a_recorded_move_is_followed(tmp_path: Path, log: bool, code: int) -> None:
    old, new = next(iter(shipped_moved_tests().files.items()))
    base = _run(tmp_path / "a", {f"src/pkcs11_check/{old}": _ALL_PASS}, log=log)
    curr = _run(tmp_path / "b", {f"src/pkcs11_check/{new}": _ALL_PASS}, log=log)
    result, evidence, _text = _compare(base, curr)
    assert result == code
    assert evidence["complete"] is log


@pytest.mark.parametrize("side", ["baseline", "current"])
def test_the_log_of_another_run_is_no_evidence(tmp_path: Path, side: str) -> None:
    """The numbers agree, so only the run IDs tell that a test is gone."""
    base = _run(tmp_path / "a", {_FILE: _ALL_PASS})
    curr = _run(tmp_path / "b", {_FILE: _REPLACED})
    source, target = (curr, base) if side == "baseline" else (base, curr)
    log = (source.parent / "report.jsonl").read_text(encoding="utf-8")
    (target.parent / "report.jsonl").write_text(log, encoding="utf-8")
    code, evidence, text = _compare(base, curr)
    assert code == 4
    assert _reasons(evidence) == [(side, "other_run"), (side, "names_unknown")]
    assert "another run" in text


def test_the_log_of_another_run_blocks_also_when_no_name_comes_from_it(tmp_path: Path) -> None:
    base, curr = (_run(tmp_path / name, {_FILE: {"test_f": "failed"}}) for name in "ab")
    _edit(curr, run_ids=["another"])
    code, evidence, _text = _compare(base, curr)
    assert code == 4
    assert _reasons(evidence) == [("current", "other_run")]


@pytest.mark.parametrize("missing", ["results", "log", "both"])
def test_files_that_do_not_name_their_run_are_not_proven(tmp_path: Path, missing: str) -> None:
    ids = {} if missing in ("results", "both") else {"run_ids": ["a"]}
    base = _run_without_id(tmp_path / "a", {_FILE: _ALL_PASS}, **ids)
    if missing == "results":
        _add_log_id(tmp_path / "a", "a")
    curr = _run(tmp_path / "b", {_FILE: _ALL_PASS})
    code, evidence, text = _compare(base, curr)
    assert code == 4
    assert _reasons(evidence) == [("baseline", "run_not_proven")]
    assert "no run ID" in text


def test_a_merge_with_a_shard_without_a_log_is_the_same_run(tmp_path: Path) -> None:
    base, curr = (_run(tmp_path / name, {_FILE: _ALL_PASS}) for name in "ab")
    _edit(curr, run_ids=["b", "c"], run_ids_not_in_report=["c"])
    assert _compare(base, curr)[0] == 0


def test_a_moved_file_is_not_followed_by_the_log_of_another_run(tmp_path: Path) -> None:
    old, new = next(iter(shipped_moved_tests().files.items()))
    base = _run(tmp_path / "a", {f"src/pkcs11_check/{old}": _ALL_PASS})
    curr = _run(tmp_path / "b", {f"src/pkcs11_check/{new}": _ALL_PASS})
    _edit(curr, run_ids=["another"])
    code, evidence, _text = _compare(base, curr)
    assert code == 1
    assert ("current", "other_run") in _reasons(evidence)


@pytest.mark.parametrize("output", ["text", "json"])
def test_no_fail_is_refused(tmp_path: Path, output: str) -> None:
    base, curr = (_run(tmp_path / name, {_FILE: _ALL_PASS}) for name in "ab")
    options = ["--require-complete", "--no-fail", "--output", output]
    result = PIPED.invoke(app, ["compare-results", str(base), str(curr), *options])
    assert result.exit_code == 2
    if output == "json":
        (error,) = json.loads(result.stdout)["errors"]
    else:
        (error,) = result.stdout.splitlines()
    assert "--require-complete and --no-fail" in error


def test_an_unreadable_file_keeps_exit_2(tmp_path: Path) -> None:
    base = _run(tmp_path / "a", {_FILE: _ALL_PASS})
    broken = tmp_path / "broken.json"
    broken.write_text("{", encoding="utf-8")
    result = PIPED.invoke(app, ["compare-results", str(base), str(broken), "--require-complete"])
    assert result.exit_code == 2


def test_long_lists_of_a_gap_are_cut_without_verbose(tmp_path: Path) -> None:
    many = {f"test_{number}": "passed" for number in range(60)}
    base = _run(tmp_path / "a", {_FILE: {**_ALL_PASS, **many}})
    curr = _run(tmp_path / "b", {_FILE: _ALL_PASS})
    command = ["compare-results", str(base), str(curr), "--require-complete"]
    short = PlainCliRunner().invoke(app, command).output.partition("EVIDENCE")[2]
    full = PlainCliRunner().invoke(app, [*command, "-v"]).output.partition("EVIDENCE")[2]
    assert short.count("::test_") == 50 and "... and 10 more" in short
    assert full.count("::test_") == 60


@pytest.mark.parametrize("side", ["baseline", "current"])
def test_a_summary_with_tests_that_no_file_has_proves_nothing(tmp_path: Path, side: str) -> None:
    base, curr = (_run(tmp_path / name, {_FILE: _ALL_PASS}) for name in "ab")
    _add_summary(base if side == "baseline" else curr, total=len(_ALL_PASS) + 2)
    code, evidence, text = _compare(base, curr)
    assert code == 4
    assert _reasons(evidence) == [(side, "tests_without_file")]
    assert "2 test(s) that no file of the results has" in text


@pytest.mark.parametrize(("log", "code"), [(True, 4), (False, 1)])
def test_a_replaced_test_in_a_file_that_only_skips_now(
    tmp_path: Path, log: bool, code: int
) -> None:
    """The report log names the skipped test also when the results only count it."""
    base = _run(tmp_path / "a", {_FILE: {"test_previous": "passed"}})
    curr = _run(tmp_path / "b", {_FILE: {"test_replacement": "skipped"}}, log=log)
    units = json.loads(curr.read_text(encoding="utf-8"))["units"]
    _edit(curr, units=[{**unit, "_logical_skip_reasons": {}} for unit in units])
    result, evidence, text = _compare(base, curr)
    assert result == code
    assert ("skipped before they started" in text) is not log
    if log:
        assert _reasons(evidence) == [("current", "missing_tests")]
        assert evidence["gaps"][0]["targets"] == ["test_digest.py::test_previous"]


def test_a_record_without_an_outcome_is_no_passed_test(tmp_path: Path) -> None:
    base, curr = (_run(tmp_path / name, {_FILE: _ALL_PASS}) for name in "ab")
    log = curr.with_name("report.jsonl")
    records = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
    assert records[-1].pop("outcome") == "passed"
    log.write_text("".join(json.dumps(record) + "\n" for record in records), encoding="utf-8")
    code, evidence, _text = _compare(base, curr)
    assert code == 4
    assert _reasons(evidence) == [("current", "names_unknown")]
    assert "has a test without an outcome" in evidence["gaps"][0]["detail"]
