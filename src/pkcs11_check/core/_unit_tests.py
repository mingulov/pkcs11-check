"""Which tests a file, class or function unit has, and which of them have a result."""

from __future__ import annotations

from collections import Counter
from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pkcs11_check.core._report_records import _report_record_cache_path
from pkcs11_check.core._run_units import (
    FileRunState,
    _empty_counts,
    _unit_file_key,
)
from pkcs11_check.core.crash_codes import is_crash_returncode
from pkcs11_check.core.report_log import iter_report_log_records

#: Stands for the tests of a unit that could not be collected at the crash limit.
UNCOLLECTED = "[pkcs11-check-crash-limited-uncollected]"


@dataclass(frozen=True)
class WithoutResult:
    """What a run has no final result for."""

    #: Units that never ran or were cut off.
    units: int = 0
    #: Tests that did not run, because their process crashed, hung or ended early.
    tests: tuple[str, ...] = ()
    #: Units with such tests that could not be collected.
    uncollected: int = 0

    @property
    def total(self) -> int:
        return self.units + len(self.tests) + self.uncollected


def name_in_file(nodeid: str) -> str:
    """The part of a node-id after its file; the file has more than one spelling."""
    return nodeid.partition("::")[2]


def is_inside(test: str, selector: str) -> bool:
    """Whether ``test`` belongs to the class or function ``selector`` of the same file."""
    return test.startswith((f"{selector}::", f"{selector}["))


def tests_in_unit(unit: str, tests_by_file: Mapping[str, Iterable[str]]) -> list[str]:
    """Return the collected tests of a unit, by their name in the file."""
    selector = name_in_file(unit)
    return [
        test
        for test in tests_by_file.get(_unit_file_key(unit), ())
        if not selector or test == selector or is_inside(test, selector)
    ]


def tests_with_a_result(state: FileRunState, state_file: Path, unit: str) -> set[str]:
    """Return the tests of the unit's file that started or have a result of their own.

    A test counts as soon as one phase of it has a report, as in a shard receipt.
    """
    file_key = _unit_file_key(unit)
    found: set[str] = set()
    for result in state.results:
        if _unit_file_key(result.target) != file_key:
            continue
        found.add(name_in_file(result.target))
        records: Iterable[Mapping[str, Any]] = state.report_records_by_unit.get(
            result.target, ()
        ) or iter_report_log_records(_report_record_cache_path(state_file, result.target))
        found.update(
            name_in_file(str(record.get("nodeid", "")))
            for record in records
            if record.get("$report_type") == "TestReport"
        )
    return found


def unit_deaths(state: FileRunState, target: str) -> Counter[str]:
    """Count the crashes and timeouts of a unit and its retries, also those before a resume."""
    deaths: Counter[str] = Counter()
    for process in state.process_observations:
        end = process.get("termination")
        if process.get("target") != target or not isinstance(end, Mapping):
            continue
        if process.get("role") in {"unit", "retry"}:
            code = end.get("raw_code")
            if end.get("kind") == "timeout":
                deaths["timeout"] += 1
            elif isinstance(code, int) and is_crash_returncode(code):
                deaths["crashed"] += 1
    return deaths


def restore_crash_counts(
    state: FileRunState, details: dict[str, dict[str, Any]], executed: Collection[str] = ()
) -> None:
    """Count the crashes of units that ran before a resume; their logs do not name them."""
    for result in state.results:
        if result.status not in {"crashed", "timeout"} or result.target in executed:
            continue
        counts = details.setdefault(result.target, {"counts": _empty_counts(), "tests": []})
        counts = counts.setdefault("counts", _empty_counts())
        deaths = unit_deaths(state, result.target)
        # Hangs also have test reports, so they count once, as in the first run.
        for status, number in (
            ("crashed", deaths["crashed"]),
            ("timeout", min(deaths["timeout"], 1)),
        ):
            if status == result.status:
                # The report adds one entry for a ``path::node`` unit itself.
                number = max(number, 1) - ("::" in result.target)
            counts[status] = max(counts.get(status, 0), number)
