"""Which tests a file, class or function unit has, and which of them have a result."""

from __future__ import annotations

from collections import Counter, defaultdict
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
from pkcs11_check.core._unit_details import _merge_special_entries_into_detail
from pkcs11_check.core.crash_codes import is_crash_returncode
from pkcs11_check.core.report_log import iter_report_log_records

#: Stands for the tests of a unit that could not be collected at the crash limit.
UNCOLLECTED = "[pkcs11-check-crash-limited-uncollected]"


@dataclass(frozen=True)
class WithoutResult:
    """What a run has no final result for."""

    #: Units that never ran or were cut off.
    units: int = 0
    #: Tests without a final result, because their process crashed, hung or ended early.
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


def _records_of(state: FileRunState, state_file: Path, unit: str) -> Iterable[Mapping[str, Any]]:
    """Return the report records that the run has saved for a unit."""
    return state.report_records_by_unit.get(unit, ()) or iter_report_log_records(
        _report_record_cache_path(state_file, unit)
    )


def session_cut_off(state: FileRunState, state_file: Path, unit: str, returncode: int) -> bool:
    """Whether the unit's last pytest session started, but did not end with this exit code.

    The code is then not the one of pytest: something else ended the process.
    """
    started, exitstatus = False, None
    for record in _records_of(state, state_file, unit):
        if record.get("$report_type") == "SessionStart":
            started, exitstatus = True, None
        elif record.get("$report_type") == "SessionFinish":
            exitstatus = record.get("exitstatus")
    return started and exitstatus != returncode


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
        found.update(
            name_in_file(str(record.get("nodeid", "")))
            for record in _records_of(state, state_file, result.target)
            if record.get("$report_type") == "TestReport"
        )
    return found


def unit_deaths(state: FileRunState) -> Mapping[str, Counter[str]]:
    """Count the crashes and timeouts of each unit and its retries, also those before a resume.

    A unit starts a second time when the runner was killed before it saved a result, or after
    a daemon recovery. Only the last start and its retries belong to the unit's result.
    """
    deaths: defaultdict[str, Counter[str]] = defaultdict(Counter)
    for process in state.process_observations:
        if process.get("role") == "unit":
            deaths.pop(str(process.get("target")), None)
        end = process.get("termination")
        if process.get("role") in {"unit", "retry"} and isinstance(end, Mapping):
            code = end.get("raw_code")
            if end.get("kind") == "timeout":
                deaths[str(process.get("target"))]["timeout"] += 1
            elif isinstance(code, int) and is_crash_returncode(code):
                deaths[str(process.get("target"))]["crashed"] += 1
    return deaths


def remember_dead_tests(
    state: FileRunState,
    unit: str,
    detail: Mapping[str, Any] | None,
    unconfirmed: tuple[str, str, int] | None = None,
) -> None:
    """Keep the entries of a unit's crashed and hung tests for a report after a resume.

    ``unconfirmed`` is a test with its outcome and exit code before it has run alone.
    """
    entries = [
        entry
        for entry in (detail or {}).get("tests", ())
        if entry.get("outcome") in {"crashed", "timeout"}
        or (entry.get("outcome") == "error" and entry.get("evidence_type") == "harness")
    ]
    if unconfirmed is not None:
        nodeid, outcome, returncode = unconfirmed
        entries.append(
            {
                "nodeid": nodeid,
                "outcome": outcome,
                "evidence_type": "provider",
                "returncode": returncode,
                "longrepr": (
                    "The test process ended while this test was active; "
                    "the run was cut off before the test ran alone."
                ),
            }
        )
    state.dead_tests[unit] = entries


def restore_dead_tests(state: FileRunState, details: dict[str, dict[str, Any]]) -> None:
    """Name the remembered tests in the report; an entry that is there stays the only one."""
    for unit, entries in state.dead_tests.items():
        if entries:
            details[unit] = _merge_special_entries_into_detail(details.get(unit), entries)


def restore_crash_counts(
    state: FileRunState, details: dict[str, dict[str, Any]], executed: Collection[str] = ()
) -> None:
    """Name and count the crashes of units that ran before a resume; their logs do not."""
    restore_dead_tests(state, details)
    deaths_by_unit = unit_deaths(state)
    for result in state.results:
        if result.status not in {"crashed", "timeout"} or result.target in executed:
            continue
        counts = details.setdefault(result.target, {"counts": _empty_counts(), "tests": []})
        counts = counts.setdefault("counts", _empty_counts())
        deaths = deaths_by_unit[result.target]
        # Hangs also have test reports, so they count once, as in the first run.
        for status, number in (
            ("crashed", deaths["crashed"]),
            ("timeout", min(deaths["timeout"], 1)),
        ):
            if status == result.status:
                # The report adds one entry for a ``path::node`` unit itself.
                number = max(number, 1) - ("::" in result.target)
            counts[status] = max(counts.get(status, 0), number)
