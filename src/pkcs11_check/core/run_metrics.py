"""Shared run-quality constants and derived-metric helpers.

Single source of truth for the result outcome keys (so the three summary-building
paths agree) and for the child-subprocess crash/timeout markers (so the framework
and the docker pool count them identically).
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from pathlib import PurePosixPath
from typing import Any, Literal

from pkcs11_check.core.crash_codes import ctypes_access_violation_from_stderr

# The full set of test-outcome counters carried in a results.json ``summary`` and
# summed into ``summary["total"]``. ``crash_limited`` (a skipped-class outcome for
# tests abandoned after the per-file crash budget is exhausted) is last so the
# legacy eight keep their order for any positional reader.
RESULT_OUTCOME_KEYS: tuple[str, ...] = (
    "passed",
    "failed",
    "skipped",
    "xfailed",
    "xpassed",
    "error",
    "crashed",
    "timeout",
    "crash_limited",
)

#: Merged-summary outcomes that fail the merge exit code. Passed, skipped,
#: xfailed, and xpassed (non-strict default) are clean; timeout and
#: crash_limited already force ``incomplete`` via run_is_incomplete, and are
#: listed explicitly so the policy does not depend on that recomputation.
MERGE_FAILURE_OUTCOMES: tuple[str, ...] = (
    "failed",
    "error",
    "crashed",
    "timeout",
    "crash_limited",
)

# Markers that identify a crash-safe child subprocess finding living *inside* a
# test that pytest still recorded as outcome=="failed" (the security suite runs an
# untrusted child; its crash/timeout is the finding). Matched case-insensitively.
_CHILD_CRASH_MARKERS = (
    # All child-crash emitters phrase it as "<what> crashed with signal <n>" (module /
    # subprocess / reload cycle), so match the common substring rather than each prefix.
    "crashed with signal",
    # A child that something else ended, as in the structured counts below.
    "was killed from outside with signal",
)
_CHILD_TIMEOUT_MARKERS = (
    "subprocess.timeoutexpired",
    "subprocess timeout",
    "timed out after",
    # Every text of a probe that hung, for a planned shard: there the row of the probe is in
    # another unit than its test.
    "module hung",
)


type _ChildFinding = tuple[str, Literal["crash", "timeout"]]


def child_subprocess_findings(units: Iterable[Mapping[str, Any]]) -> list[_ChildFinding]:
    """The failed tests in ``units`` whose child process crashed or hung.

    Associates nested structured executions with failed ``tests[]`` by parent nodeid. The
    contributing row per parent comes from the D7 occurrence rule (counted occurrence
    decides; keyless parents keep the historical latest-wins). Unmatched failed tests
    fall back to legacy ``longrepr`` markers. Returns the nodeid and the kind of each;
    the nodeid is empty if the artifact does not have it.
    """
    # Deferred import: _report_records pulls _run_units/quality_audit, which import
    # this module; a top-level import would cycle.
    from pkcs11_check.core._report_records import (
        _occurrence_index,
        associable_executions_for_parent,
        counted_execution_for_parent,
    )

    found: list[_ChildFinding] = []
    for unit in units:
        tests = unit.get("tests")
        test_records = (
            [record for record in tests if isinstance(record, Mapping)]
            if isinstance(tests, list)
            else []
        )
        # First failed record per nodeid (the counted occurrence's diagnostic)
        # plus the latest (the legacy diagnostic read) plus the per-nodeid
        # failed-entry count (single entry vs retry tie).
        failed_records: dict[str, Mapping[str, Any]] = {}
        failed_records_last: dict[str, Mapping[str, Any]] = {}
        failed_entry_counts: dict[str, int] = {}
        for record in test_records:
            if record.get("outcome") != "failed":
                continue
            nodeid = record.get("nodeid")
            if not nodeid:
                continue
            key = str(nodeid)
            failed_entry_counts[key] = failed_entry_counts.get(key, 0) + 1
            if key not in failed_records:
                failed_records[key] = record
            failed_records_last[key] = record
        failed_nodeids = set(failed_records)
        structured = unit.get("executions")
        structured_nested = (
            [
                record
                for record in structured
                if isinstance(record, Mapping) and record.get("parent_nodeid")
            ]
            if isinstance(structured, list)
            else []
        )
        rows_by_parent: dict[str, list[Mapping[str, Any]]] = {}
        for record in structured_nested:
            rows_by_parent.setdefault(str(record.get("parent_nodeid") or ""), []).append(record)
        structured_by_parent: dict[str, Mapping[str, Any]] = {}
        associable_rows: list[Mapping[str, Any]] = []
        for parent_nodeid, rows in rows_by_parent.items():
            associable_rows.extend(associable_executions_for_parent(rows))
            if parent_nodeid not in failed_nodeids:
                continue
            winner = counted_execution_for_parent(rows, failed_entry_counts[parent_nodeid])
            if winner is not None:
                structured_by_parent[parent_nodeid] = winner
        if structured_by_parent:
            for parent, record in structured_by_parent.items():
                termination = record.get("termination")
                kind = termination.get("kind") if isinstance(termination, Mapping) else None
                if kind in {"signal", "exception", "external-kill"}:
                    found.append((parent, "crash"))
                elif (
                    isinstance(termination, Mapping)
                    and kind == "exit"
                    and termination.get("raw_code") == 1
                    and (
                        parent_record := (
                            failed_records_last
                            if _occurrence_index(record) is None
                            else failed_records
                        ).get(parent)
                    )
                    is not None
                    and ctypes_access_violation_from_stderr(str(parent_record.get("longrepr", "")))
                    is not None
                ):
                    found.append((parent, "crash"))
                elif kind == "timeout":
                    found.append((parent, "timeout"))
        counted_fallback_nodeids: set[str] = set()
        for record in test_records:
            if record.get("outcome") != "failed":
                continue
            nodeid = str(record.get("nodeid") or "")
            # Old unified artifacts may omit the failed test's nodeid. With associable
            # structured executions present there is no safe ownership match, so keep
            # their precedence; unproven rows never suppress fallback evidence.
            if nodeid in structured_by_parent or (not nodeid and associable_rows):
                continue
            # One logical testcase contributes at most one legacy count, read from
            # its counted (first) diagnostic; nodeid-less records cannot dedup.
            if nodeid:
                if nodeid in counted_fallback_nodeids:
                    continue
                counted_fallback_nodeids.add(nodeid)
            longrepr = str(record.get("longrepr", "")).lower()
            if any(marker in longrepr for marker in _CHILD_CRASH_MARKERS):
                found.append((nodeid, "crash"))
            elif any(marker in longrepr for marker in _CHILD_TIMEOUT_MARKERS):
                found.append((nodeid, "timeout"))
    return found


def compute_child_subprocess_counts(units: Iterable[Mapping[str, Any]]) -> tuple[int, int]:
    """Count :func:`child_subprocess_findings`. Returns ``(child_crash, child_timeout)``.

    These are a SUBSET of ``failed`` and must never be added to ``summary["total"]``.
    """
    kinds = [kind for _nodeid, kind in child_subprocess_findings(units)]
    return kinds.count("crash"), kinds.count("timeout")


def unit_is_evidence_only(unit: Mapping[str, Any]) -> bool:
    """Whether a unit carries only dropped-execution evidence, no counted results.

    Shared shape: a nonempty ``executions`` list with no ``tests`` records
    and absent-or-all-zero ``counts``. No healthy unit matches it (crashed
    units carry counts); malformed shapes fail closed and keep claiming
    coverage. Both the merger (coverage claims) and the compliance reader
    (test credit) must read this carrier identically, so it lives here
    rather than in either consumer.
    """
    executions = unit.get("executions")
    if not isinstance(executions, list) or not executions:
        return False
    tests = unit.get("tests")
    if isinstance(tests, list):
        if tests:
            return False
    elif tests is not None:
        return False
    counts = unit.get("counts")
    if counts is None:
        return True
    if not isinstance(counts, Mapping):
        return False
    return all(type(value) is int and value == 0 for value in counts.values())


#: Fields of a report that tell of tests that did not run, or not against the right token.
_WORK_LEFT_UNDONE = ("execution_limit", "unfinished_units", "unfinished_tests", "lost_targets")

#: Units that stand for a whole run, not for a test file.
RUN_UNITS = frozenset({"<collection>", "<lifecycle>"})


def unit_has_no_test(unit: Mapping[str, Any]) -> bool:
    """Whether a unit stands for the whole run and has nothing to report.

    A planned shard, and a merge of such shards, has one that passed; an ordinary run has
    none. It is no test target, so its absence is no lost coverage. A failure stays one.
    """
    counts = unit.get("counts")
    return (
        unit.get("target") in RUN_UNITS
        and unit.get("status") in ("passed", "empty")
        and not unit.get("tests")
        and not (any(counts.values()) if isinstance(counts, Mapping) else counts)
    )


def run_is_incomplete(summary: Mapping[str, Any], units: Iterable[Mapping[str, Any]]) -> bool:
    """Return whether a run abandoned test coverage.

    A watchdog may time out after pytest has already reported partial test counts. In that
    case the unit status carries the timeout while the test-level timeout counter correctly
    remains zero.
    """
    return (
        bool(summary.get("incomplete", False))
        or int(summary.get("crash_limited", 0) or 0) > 0
        or int(summary.get("timeout", 0) or 0) > 0
        or any(
            unit.get("status") == "timeout"
            or unit.get("incomplete") is True
            or unit.get("completion_verified") is False
            for unit in units
        )
    )


def only_a_time_limit_is_open(results: Mapping[str, Any]) -> bool:
    """Whether nothing but a time limit makes this report incomplete.

    A report cannot say what a process that was ended would still have done. If each test has
    a result all the same, because the rest ran in another process, then nothing is missing.
    """
    summary, units = results.get("summary"), results.get("units")
    if not isinstance(summary, Mapping) or not isinstance(units, list):
        return False
    units = [unit for unit in units if isinstance(unit, Mapping)]
    return (
        bool(summary.get("timeout") or any(unit.get("status") == "timeout" for unit in units))
        and not summary.get("crash_limited")
        and not any(results.get(name) for name in _WORK_LEFT_UNDONE)
        and not any(
            unit.get("incomplete") is True or unit.get("completion_verified") is False
            for unit in units
        )
    )


def coverage_gap(coverage: Mapping[str, Any] | None) -> str:
    """Why the coverage of a run is incomplete, in words, or an empty string."""
    if not coverage or coverage.get("incomplete") is not True:
        return ""
    rows = coverage.get("lost_processes")
    rows = [row for row in rows if isinstance(row, Mapping)] if isinstance(rows, list) else []
    number = sum(row["processes"] for row in rows if type(row.get("processes")) is int)
    files = dict.fromkeys(
        PurePosixPath(str(row.get("target") or "").replace("\\", "/")).name for row in rows
    )
    where = ", ".join(name for name in files if name)
    return f"{number or 'some'} test process(es) ended before they saved their calls" + (
        f" ({where})" if where else ""
    )
