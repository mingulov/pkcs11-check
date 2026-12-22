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
from pkcs11_check.core._run_units import IsolatedReportConfig


def _units(tmp_path: Path, *bodies: str) -> list[str]:
    folder = tmp_path / "suite"
    folder.mkdir()
    for n, body in enumerate(bodies):
        (folder / f"test_{n}.py").write_text(f"def test_it(): {body}\n", encoding="utf-8")
    return [str(path) for path in sorted(folder.glob("test_*.py"))]


def _run(tmp_path: Path, units: list[str], output: str = "json", **options: Any) -> int:
    main = tmp_path / ("results.json" if output == "json" else "results.xml")
    return file_runner.run_isolated_pytest_units(
        units,
        ["-q", "-p", "no:cacheprovider"],
        timeout=30,
        state_file=tmp_path / "state.json",
        policy_file=None,
        report_config=IsolatedReportConfig(output, main, tmp_path / "report.jsonl"),
        console=Console(file=io.StringIO()),
        granularity="file",
        **{"resume": False, "stop_on_failure": False, **options},
    )


def _summary(tmp_path: Path) -> dict[str, Any]:
    summary: dict[str, Any] = json.loads((tmp_path / "results.json").read_text("utf-8"))["summary"]
    return summary


def _unfinished(tmp_path: Path) -> int | None:
    count: int | None = json.loads((tmp_path / "results.json").read_text("utf-8")).get(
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


@pytest.mark.parametrize(
    ("bodies", "incomplete"),
    [(("assert 0", "pass"), True), (("pass", "assert 0"), False)],
    ids=["tests-left", "last-unit"],
)
def test_stop_on_failure_is_incomplete_when_units_are_left(
    tmp_path: Path, bodies: tuple[str, str], incomplete: bool
) -> None:
    assert _run(tmp_path, _units(tmp_path, *bodies), stop_on_failure=True) == 1
    summary = _summary(tmp_path)
    assert summary["failed"] == 1 and summary["incomplete"] is incomplete
    assert _unfinished(tmp_path) == (1 if incomplete else None)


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
