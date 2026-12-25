"""A run that ends before all of its units ran says so in every report."""

from __future__ import annotations

import io
import json
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

import pytest
from rich.console import Console

from pkcs11_check.core import file_runner
from pkcs11_check.core._durability_io import COUNTERS_DIR_ENV
from pkcs11_check.core._run_units import IsolatedReportConfig
from pkcs11_check.core.merge import merge_results_payloads
from pkcs11_check.report.__main__ import main as report_main
from tests._child_crash import CRASH


def _units(tmp_path: Path, *bodies: str) -> list[str]:
    folder = tmp_path / "suite"
    folder.mkdir()
    for n, body in enumerate(bodies):
        (folder / f"test_{n}.py").write_text(
            f"import time\ndef test_it(): {body}\n", encoding="utf-8"
        )
    return [str(path) for path in sorted(folder.glob("test_*.py"))]


def _run(
    tmp_path: Path,
    units: list[str],
    output: str = "json",
    junit: Path | None = None,
    **options: Any,
) -> int:
    main = tmp_path / ("results.json" if output == "json" else "results.xml")
    return file_runner.run_isolated_pytest_units(
        units,
        ["-q", "-p", "no:cacheprovider", "--timeout=5", "--timeout-method=thread"],
        state_file=tmp_path / "state.json",
        policy_file=None,
        report_config=IsolatedReportConfig(
            output, main, tmp_path / "report.jsonl", junit_path=junit
        ),
        console=options.pop("console", None) or Console(file=io.StringIO()),
        **{
            "resume": False,
            "stop_on_failure": False,
            "granularity": "file",
            "timeout": 30,
            **options,
        },
    )


def _summary(tmp_path: Path) -> dict[str, Any]:
    summary: dict[str, Any] = json.loads((tmp_path / "results.json").read_text(encoding="utf-8"))[
        "summary"
    ]
    return summary


def _unfinished(tmp_path: Path) -> int | None:
    count: int | None = json.loads((tmp_path / "results.json").read_text(encoding="utf-8")).get(
        "unfinished_units"
    )
    return count


@pytest.fixture()
def interrupt_at(monkeypatch: pytest.MonkeyPatch) -> Any:
    """Raise what Ctrl-C raises when the given child process would start."""
    real = file_runner._run_outer_tee
    started: list[int] = []

    def arm(position: int | None, error: type[BaseException] = KeyboardInterrupt) -> None:
        started.clear()

        def run(*args: Any, **kwargs: Any) -> Any:
            started.append(1)
            if len(started) == position:
                raise error
            return real(*args, **kwargs)

        monkeypatch.setattr(file_runner, "_run_outer_tee", run)

    return arm


@pytest.mark.parametrize("position", [1, 2, 3])
def test_an_interrupted_run_is_incomplete_until_it_is_resumed(
    tmp_path: Path, interrupt_at: Any, position: int
) -> None:
    units = _units(tmp_path, "pass", "pass", "pass")
    interrupt_at(position)
    with pytest.raises(KeyboardInterrupt):
        _run(tmp_path, units)
    summary = _summary(tmp_path)
    assert summary["incomplete"] is True
    assert (summary["passed"], summary["total"]) == (position - 1, position - 1)
    assert _unfinished(tmp_path) == 4 - position

    interrupt_at(None)
    assert _run(tmp_path, units, resume=True) == 0
    summary = _summary(tmp_path)
    assert summary["incomplete"] is False and summary["passed"] == 3
    assert _unfinished(tmp_path) is None


def test_a_run_that_breaks_off_with_an_error_is_incomplete(
    tmp_path: Path, interrupt_at: Any
) -> None:
    interrupt_at(2, OSError)
    with pytest.raises(OSError):
        _run(tmp_path, _units(tmp_path, "pass", "pass"))
    assert _summary(tmp_path)["incomplete"] is True


@pytest.mark.parametrize("ending", ["assert 0", "__import__('os')._exit(0)", "time.sleep(60)"])
@pytest.mark.parametrize("position", ["first", "last"])
def test_stop_on_failure_counts_only_the_units_that_are_left(
    tmp_path: Path, ending: str, position: str
) -> None:
    bodies = (ending, "pass") if position == "first" else ("pass", ending)
    units = _units(tmp_path, *bodies)
    assert _run(tmp_path, units, stop_on_failure=True) == 1
    assert _unfinished(tmp_path) == (1 if position == "first" else None)
    if ending == "assert 0":
        summary = _summary(tmp_path)
        assert summary["failed"] == 1 and summary["incomplete"] is (position == "first")


@pytest.mark.parametrize("skipped", [1, 2])
def test_a_unit_that_resume_refuses_to_rerun_is_unfinished(
    tmp_path: Path, interrupt_at: Any, monkeypatch: pytest.MonkeyPatch, skipped: int
) -> None:
    counters = tmp_path / "counters"
    monkeypatch.setenv(COUNTERS_DIR_ENV, str(counters))
    units = _units(tmp_path, "pass", "pass", "pass")
    interrupt_at(2)
    with pytest.raises(KeyboardInterrupt):
        _run(tmp_path, units)
    interrupt_at(None)
    held = units[-skipped:]
    plan = {
        "barrier_ok": True,
        "fenced": [],
        "unresolved": [],
        "retained_uuids": [],
        "skipped_units": held,
        "skipped_live": held,
        "cache_records": {},
        "collected_runs": [],
        "consumed": 0,
        "counters_dir": str(counters),
        "cleanup_held": ["held"],
        "staging_gen": None,
    }
    junit = tmp_path / "results.xml"
    with pytest.warns(UserWarning, match="retained"):
        assert _run(tmp_path, units, resume=True, junit=junit, counters_barrier_plan=plan) == 1
    summary = _summary(tmp_path)
    assert summary["passed"] == 3 - skipped and summary["incomplete"] is True
    assert _unfinished(tmp_path) == skipped
    assert [e.get("type") for e in ET.parse(junit).iter("error")] == ["incomplete"]


def test_an_interrupted_retry_after_a_crash_is_unfinished(
    tmp_path: Path, interrupt_at: Any
) -> None:
    units = _units(tmp_path, "pass")
    Path(units[0]).write_text(
        f"def test_a(): pass\ndef test_b(): {CRASH}\ndef test_c(): pass\n",
        encoding="utf-8",
    )
    interrupt_at(2)
    with pytest.raises(KeyboardInterrupt):
        _run(tmp_path, units, granularity="mixed")
    summary = _summary(tmp_path)
    assert summary["incomplete"] is True and _unfinished(tmp_path) == 1
    assert summary["crashed"] == 1  # the finding itself is not lost

    interrupt_at(None)
    assert _run(tmp_path, units, granularity="mixed", resume=True) == 1
    summary = _summary(tmp_path)
    assert summary["incomplete"] is True and summary["crashed"] == 1


def test_a_file_split_after_crashes_is_finished(tmp_path: Path) -> None:
    units = _units(tmp_path, "pass", "pass")
    Path(units[0]).write_text(
        f"import os\ndef test_a(): {CRASH}\ndef test_b(): os._exit(3)\ndef test_c(): pass\n",
        encoding="utf-8",
    )
    assert _run(tmp_path, units, granularity="mixed") == 1
    assert _unfinished(tmp_path) is None


def test_the_line_says_how_the_tests_can_run(tmp_path: Path) -> None:
    units = _units(tmp_path, "pass")
    Path(units[0]).write_text(f"def test_a(): {CRASH}\ndef test_b(): pass\n", encoding="utf-8")
    said = io.StringIO()
    console = Console(file=said, width=1000)
    _run(tmp_path, units, stop_on_failure=True, console=console)
    assert "; --resume does not run them, a new run does" in said.getvalue()
    _run(tmp_path, units, console=console)
    assert "; use --isolation auto" in said.getvalue()


def test_a_merge_adds_up_and_the_report_says_why(
    tmp_path: Path, interrupt_at: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    interrupt_at(2)
    units = _units(tmp_path, "pass", "pass", "pass")
    with pytest.raises(KeyboardInterrupt):
        _run(tmp_path, units)
    payload = json.loads((tmp_path / "results.json").read_text(encoding="utf-8"))
    payload["unfinished_tests"] = ["test_0.py::test_b"]
    other = json.loads(json.dumps(payload).replace("test_0.py", "test_9.py"))
    merged = merge_results_payloads([payload, other], coverage=None)
    assert merged["unfinished_units"] == 4 and merged["summary"]["incomplete"] is True
    assert merged["unfinished_tests"] == ["test_0.py::test_b", "test_9.py::test_b"]

    payload["shards"] = {"plan": {"missing_nodeids": ["test_7.py::test_a", "test_7.py::test_b"]}}
    (tmp_path / "results.json").write_text(json.dumps(payload), encoding="utf-8")
    report = ["--report-log", f"demo={tmp_path / 'report.jsonl'}"]
    report += ["--results-json", f"demo={tmp_path / 'results.json'}"]
    assert report_main([*report, "--out", str(tmp_path / "out")]) == 0
    text = "".join(path.read_text(encoding="utf-8") for path in (tmp_path / "out").glob("*.md"))
    said = (
        "INCOMPLETE COVERAGE: 1 test(s) without a final result and 1 test unit(s) without a "
        "final result and 2 test(s) in missing shards"
    )
    assert said in text


def test_the_junit_report_of_an_interrupted_run_has_an_error(
    tmp_path: Path, interrupt_at: Any
) -> None:
    interrupt_at(2)
    with pytest.raises(KeyboardInterrupt):
        _run(tmp_path, _units(tmp_path, "pass", "pass"), output="junit")
    errors = [e.get("type") for e in ET.parse(tmp_path / "results.xml").iter("error")]
    assert errors == ["incomplete"]


def test_a_complete_run_is_not_incomplete(tmp_path: Path) -> None:
    assert _run(tmp_path, _units(tmp_path, "pass", "assert 0")) == 1
    summary = _summary(tmp_path)
    assert (summary["passed"], summary["failed"], summary["incomplete"]) == (1, 1, False)


@pytest.mark.parametrize("ending", [CRASH, "time.sleep(60)"], ids=["crash", "timeout"])
def test_a_runner_killed_during_a_retry_leaves_the_unit_marked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ending: str
) -> None:
    units = _units(tmp_path, "pass")
    Path(units[0]).write_text(
        f"import os, time\ndef test_a(): pass\ndef test_b(): {ending}\ndef test_c(): pass\n",
        encoding="utf-8",
    )
    real = file_runner._run_outer_tee
    stored: list[str] = []

    def run(*args: Any, **kwargs: Any) -> Any:
        if (tmp_path / "state.json").exists():
            # What a killed runner would leave behind when this child starts.
            stored.append((tmp_path / "state.json").read_text(encoding="utf-8"))
        return real(*args, **kwargs)

    monkeypatch.setattr(file_runner, "_run_outer_tee", run)
    assert _run(tmp_path, units, granularity="mixed", timeout=8) == 1
    assert _unfinished(tmp_path) is None and "cut_off" not in (tmp_path / "state.json").read_text(
        encoding="utf-8"
    )

    during_retry = next(text for text in stored if json.loads(text)["results"])
    (tmp_path / "state.json").write_text(during_retry, encoding="utf-8")
    monkeypatch.setattr(file_runner, "_run_outer_tee", real)
    assert _run(tmp_path, units, granularity="mixed", timeout=8, resume=True) == 1
    assert _summary(tmp_path)["incomplete"] is True and _unfinished(tmp_path) == 1
