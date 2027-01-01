"""What a page knows about the end of a run, from real runs that did not end well."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from pkcs11_check.core.characterization.profile_selection import bind_selection
from pkcs11_check.report.page.compose import not_complete, page
from pkcs11_check.report.page.measured import Ending
from pkcs11_check.report.page.run import read_run
from tests._run_folders import run_folder
from tests._saved_runs import SAVED, saved_run

_LOG = "report.jsonl"


def test_a_worker_that_lost_its_token_is_named() -> None:
    run = read_run(SAVED / "lost-token")
    assert not_complete(run) == [
        "worker w2: another token is in its place, 1 file is not confirmed (test_slot.py)"
    ]
    assert run.unconfirmed == {"test_slot.py"}


def test_a_run_that_was_stopped_says_how_much_is_missing() -> None:
    assert not_complete(read_run(SAVED / "stopped")) == ["3 test unit(s) without a final result"]


def test_a_time_limit_alone_leaves_no_test_without_a_result() -> None:
    run = read_run(SAVED / "timeout")
    assert run.results["summary"]["incomplete"] is True
    assert not_complete(run) == []
    assert "no answer in time in `C_GetSessionInfo` · 1 test" in page(run)


def test_a_crash_is_read_from_a_log_that_was_cut_off() -> None:
    run = read_run(SAVED / "crash")
    assert not_complete(run) == []
    assert "the process died in `C_FindObjects` · 1 test" in page(run)
    assert run.number("failed") == 3 == sum(c.outcome == "failed" for c in run.cases.values())


@pytest.mark.parametrize("change", ["a test less", "another result"])
def test_a_log_that_does_not_fit_the_results_is_a_problem(tmp_path: Path, change: str) -> None:
    def log(rows: list[dict[str, object]]) -> None:
        mine = [row for row in rows if row.get("when") == "call"]
        if change == "a test less":
            rows[:] = [row for row in rows if row.get("nodeid") != mine[0]["nodeid"]]
        else:
            mine[0]["outcome"] = "failed"

    run = read_run(saved_run(tmp_path / "run", "with-ecdsa", log=log))
    assert run.problems == [
        "report.jsonl does not fit results.json: 9 tests passed in the one, 10 in the other"
    ]


def test_a_summary_that_hides_a_failure_is_a_problem(tmp_path: Path) -> None:
    folder = run_folder(tmp_path / "run", {"test_a": ("passed", None), "test_b": ("failed", "no")})
    path = folder / "results.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data["units"][0]["counts"] = {"passed": 1, "failed": 1}
    data["summary"] |= {"passed": 2, "failed": 0}
    path.write_text(json.dumps(data), encoding="utf-8")
    assert read_run(folder).problems == [
        "results.json does not fit itself: 2 tests passed in all, 1 in its files"
    ]


def _profile(tmp_path: Path) -> Path:
    folder = tmp_path / "run" / "profile"
    shutil.copytree(SAVED / "profile", folder)
    shutil.copy(SAVED / "with-ecdsa" / "results.json", tmp_path / "run")
    return folder


def _cut(profile: Path, lines: int) -> None:
    """Keep the first lines of the log and bind the plan to what is left, as after a stop."""
    log, plan = profile / _LOG, profile / "profile-selection.json"
    log.write_bytes(b"".join(log.read_bytes().splitlines(keepends=True)[:lines]))
    bind_selection(plan, json.loads(plan.read_text(encoding="utf-8")), log)


def test_a_measurement_that_failed_is_a_result(tmp_path: Path) -> None:
    run = read_run(_profile(tmp_path).parent)
    assert run.ending == Ending(failed=1)
    assert not_complete(run) == ["report.jsonl is missing, so the page has only the numbers"]


def test_a_profile_that_was_cut_off_counts_what_is_missing(tmp_path: Path) -> None:
    profile = _profile(tmp_path)
    _cut(profile, 8)
    run = read_run(profile.parent)
    assert run.ending == Ending(missing=1)
    assert not_complete(run)[-1] == "1 measurement of the profile without a result"


def test_a_profile_with_a_damaged_log_is_a_problem(tmp_path: Path) -> None:
    profile = _profile(tmp_path)
    (profile / _LOG).write_text("{", encoding="utf-8")
    run = read_run(profile.parent)
    assert run.ending is not None and run.ending.problem
    assert any(one.startswith("the profile cannot be used (") for one in not_complete(run))


@pytest.mark.parametrize("plan", [None, b'{"schema": 1}'])
def test_a_profile_without_a_plan_that_fits_may_have_gaps(
    tmp_path: Path, plan: bytes | None
) -> None:
    """The measurements are there, but nobody knows how many there should be."""
    profile = _profile(tmp_path)
    (profile / "profile-selection.json").unlink()
    if plan is not None:
        (profile / "profile-selection.json").write_bytes(plan)
    gap = not_complete(read_run(profile.parent))[-1]
    assert gap.startswith("the profile may have gaps, its plan cannot be used (")


def test_a_run_without_a_profile_has_no_ending() -> None:
    assert read_run(SAVED / "with-ecdsa").ending is None
