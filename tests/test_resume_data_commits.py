"""A resumed run names the vector data its results came from."""

from __future__ import annotations

import json
from io import StringIO
from pathlib import Path
from typing import Any

import pytest
from rich.console import Console

from pkcs11_check.cli.differential_cmd import _check_sibling
from pkcs11_check.core import file_runner
from pkcs11_check.core.differential import provenance_fingerprint, provenance_fingerprints_agree
from pkcs11_check.core.file_runner import IsolatedReportConfig, run_isolated_pytest_units
from pkcs11_check.report.render import _provenance_line

_OLD = "a" * 40
_NEW = "b" * 40


def _provenance(commit: str | None) -> dict[str, Any]:
    entry: dict[str, Any] = {"name": "acvp", "commit": "f" * 40, "present": True}
    if commit is not None:
        entry["fetched"] = {"repo": "r", "commit": commit, "archive_sha256": "0"}
    return {"test_data": [entry]}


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


class _Run:
    def __init__(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(file_runner, "_run_subprocess_tee", _passing_run)
        self.units = [str(tmp_path / name) for name in ("test_a.py", "test_b.py")]
        for unit in self.units:
            Path(unit).write_text("def test_case():\n    pass\n", encoding="utf-8")
        self.state = tmp_path / "state.json"
        self.results = tmp_path / "results.json"
        self.output = ""
        self.absent: list[str] = []
        self.extra = ""

    def __call__(self, commit: str | None, *, resume: bool) -> str:
        """Run with data of this commit; return the report's data line."""
        console = StringIO()
        run_isolated_pytest_units(
            self.units,
            ["--p11-module", "/tmp/module.so"],
            timeout=12,
            state_file=self.state,
            policy_file=None,
            report_config=IsolatedReportConfig("json", self.results),
            resume=resume,
            stop_on_failure=False,
            console=Console(file=console, force_terminal=False, width=1000),
            granularity="file",
            provenance=self.provenance(commit),
        )
        self.output = console.getvalue()
        payload = json.loads(self.results.read_text(encoding="utf-8"))
        return _provenance_line(payload["provenance"])

    def provenance(self, commit: str | None) -> dict[str, Any]:
        """The data on disk: acvp, plus sets that are absent or fetched later."""
        out = _provenance(commit)
        out["test_data"] += [{"name": n, "commit": _OLD, "present": False} for n in self.absent]
        if self.extra:
            entry = {"name": self.extra, "commit": _OLD, "present": True}
            out["test_data"].append({**entry, "fetched": {"commit": "d" * 40}})
        return out

    def forget_last_unit(self) -> None:
        state = json.loads(self.state.read_text(encoding="utf-8"))
        state["results"] = state["results"][:1]
        self.state.write_text(json.dumps(state), encoding="utf-8")

    def drop_data_field(self) -> None:
        state = json.loads(self.state.read_text(encoding="utf-8"))
        del state["data_used"]
        self.state.write_text(json.dumps(state), encoding="utf-8")


@pytest.fixture
def run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> _Run:
    return _Run(tmp_path, monkeypatch)


def test_resume_with_nothing_pending_keeps_the_commit_of_the_results(run: _Run) -> None:
    assert run(_OLD, resume=False) == f"data: acvp@{_OLD[:8]}"
    assert run(_NEW, resume=True) == f"data: acvp@{_OLD[:8]}"
    assert "mixed" not in run.output


def test_resume_with_other_data_is_reported_as_mixed(run: _Run) -> None:
    run(_OLD, resume=False)
    run.forget_last_unit()
    mixed = f"data: acvp mixed ({_OLD[:8]}, {_NEW[:8]})"
    assert run(_NEW, resume=True) == mixed
    assert run.output.count("different commits") == 1
    assert run(_NEW, resume=True) == mixed
    assert run.output.count("different commits") == 1


def test_resume_with_the_same_data_is_not_mixed(run: _Run) -> None:
    run(_OLD, resume=False)
    run.forget_last_unit()
    assert run(_OLD, resume=True) == f"data: acvp@{_OLD[:8]}"
    assert "different commits" not in run.output


@pytest.mark.parametrize(
    ("pending", "expected"),
    [
        (False, "data: acvp (commit not recorded)"),
        (True, f"data: acvp@{_NEW[:8]} (commit not recorded for some results)"),
    ],
)
def test_old_state_file_leaves_the_earlier_part_unknown(
    run: _Run, pending: bool, expected: str
) -> None:
    run(_OLD, resume=False)
    run.drop_data_field()
    if pending:
        run.forget_last_unit()
    assert run(_NEW, resume=True) == expected
    assert run(_NEW, resume=True) == expected


def test_results_of_two_commits_are_not_compared_across_providers() -> None:
    entry = {"name": "acvp", "repo": "r", "commit": _OLD, "archive_sha256": "0", "present": True}
    payload = {"provenance": {"framework": {"version": "1", "dirty": False}, "test_data": [entry]}}
    assert provenance_fingerprint(payload) is not None
    entry["used_commits"] = [_OLD, _NEW]
    assert provenance_fingerprint(payload) is None


@pytest.mark.parametrize("field", ["fetched", "fetched_commit"])
def test_other_fetched_commit_does_not_compare_equal_to_the_pin(field: str) -> None:
    def fingerprint(commit: str) -> Any:
        entry: dict[str, Any] = {
            "name": "acvp",
            "repo": "r",
            "commit": _NEW,
            "archive_sha256": "0",
            "present": True,
        }
        entry[field] = {"commit": commit} if field == "fetched" else commit
        framework = {"version": "1", "dirty": False}
        return provenance_fingerprint(
            {"provenance": {"framework": framework, "test_data": [entry]}}
        )

    assert provenance_fingerprints_agree([fingerprint(_NEW), fingerprint(_NEW)])
    assert not provenance_fingerprints_agree([fingerprint(_OLD), fingerprint(_NEW)])


def test_data_fetched_after_the_run_is_not_reported_as_used(run: _Run) -> None:
    run.absent = ["cctv"]
    run(_OLD, resume=False)
    run.absent = []
    run.extra = "cctv"
    line = run(_OLD, resume=True)
    assert line == f"data: acvp@{_OLD[:8]}, cctv (not used by this run)"
    assert run(_OLD, resume=True) == line


def test_data_absent_throughout_stays_left_out(run: _Run) -> None:
    run.absent = ["cctv"]
    run(_OLD, resume=False)
    assert run(_OLD, resume=True) == f"data: acvp@{_OLD[:8]}"


def test_old_state_does_not_claim_that_absent_data_was_unused(run: _Run) -> None:
    run.absent = ["cctv"]
    run(_OLD, resume=False)
    run.drop_data_field()
    run.forget_last_unit()
    run(_OLD, resume=True)
    run.absent, run.extra = [], "cctv"
    assert "cctv (commit not recorded)" in run(_OLD, resume=True)


def test_differential_says_what_to_do_about_a_resumed_run(tmp_path: Path) -> None:
    results = tmp_path / "results.json"
    entry = {"name": "acvp", "present": True, "used_commits": [None]}
    results.write_text(
        json.dumps(
            {
                "summary": {"incomplete": False},
                "provenance": {"framework": {"version": "1"}, "test_data": [entry]},
            }
        ),
        encoding="utf-8",
    )
    log = tmp_path / "report.jsonl"
    log.write_text("", encoding="utf-8")
    with pytest.raises(
        ValueError, match="without --resume.*--allow-unverified-provenance.*every provenance check"
    ):
        _check_sibling(log, verify_provenance=True)
