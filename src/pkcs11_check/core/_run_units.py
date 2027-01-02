"""Shared unit/run types, constants, and pure helpers for the isolated pytest runner.

Moved verbatim from file_runner.py (god-module split, 2026-07-17).  Base module of the
file_runner sibling extractions: siblings import from here (or from earlier siblings),
never from file_runner, so the re-export surface in file_runner stays cycle-free.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING, Any, Literal

if TYPE_CHECKING:
    from pkcs11_check.core.test_selection import CaseSelection

from pkcs11_check.core.crash_codes import is_external_kill
from pkcs11_check.core.deviations import deviations
from pkcs11_check.core.run_metrics import RESULT_OUTCOME_KEYS
from pkcs11_check.core.time_factor import IN_PLANNED_SHARDS, MEMORY_NOTE, slow_module_advice
from pkcs11_check.refused_cleanups import end_of_run_lines

IsolationGranularity = Literal["file", "test"]

RunnerGranularity = Literal["file", "test", "mixed"]

CrashStatus = Literal["crashed", "timeout"]

# Priority-ordered set of unit-level statuses _overall_unit_status can return.
# Single source of truth: the results-comparison tool binds its status classifier
# to this so the two cannot drift (see core/compare_results.py).
UNIT_STATUS_PRIORITY: tuple[str, ...] = (
    "timeout",
    "crashed",
    "failed",
    "crash_limited",
    "passed",
    "empty",
    "escalated",
)

_RESUME_COMPLETE_STATUSES = {"passed", "empty", "escalated", "crash_limited"}

_DETAIL_COUNT_KEYS = RESULT_OUTCOME_KEYS

_SPECIAL_DETAIL_OUTCOMES = {"crashed", "timeout", "passed-in-isolation"}


def _empty_counts() -> dict[str, int]:
    """A fresh per-unit outcome-counts dict, every canonical outcome key zeroed."""
    return dict.fromkeys(_DETAIL_COUNT_KEYS, 0)


# Match the conventional GNU timeout exit code; pytest itself uses only 0-5.
_TIMEOUT_RETURN_CODE = 124

_DISABLE_COLLECTION_PROBES_ENV = "PKCS11_CHECK_DISABLE_COLLECTION_PROBES"


@dataclass(frozen=True)
class FileRunResult:
    """Result for one isolated pytest target."""

    target: str
    status: str
    returncode: int
    duration_s: float
    stdout: str = ""
    stderr: str = ""
    completion_verified: bool = True
    # The run was interrupted while this unit was still being worked on, for example during
    # the retry after a crash. What is known is reported, and the run stays incomplete.
    cut_off: bool = False


@dataclass(frozen=True)
class RanBy:
    """What the state says about its results as soon as this invocation has one."""

    data_used: dict[str, list[str | None]] | None
    versions_used: list[dict[str, Any] | None] | None
    run_ids: list[str]


#: In ``FileRunState.interrupted``: a resumed run found fewer records than had been saved.
RECORDS_LOST = -1


@dataclass
class FileRunState:
    """Persistent state for resumable isolated runs."""

    units: list[str]
    fingerprint: str
    results: list[FileRunResult]
    report_records_by_unit: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    process_observations: list[dict[str, Any]] = field(default_factory=list)
    process_observations_complete: bool = True
    # What the runner itself knows about a unit's crashes and hangs: the entries of the tests
    # and the counts. The report log of a dead process does not say how the process ended.
    dead_tests: dict[str, dict[str, Any]] = field(default_factory=dict)
    # The size of the saved records of each unit that an interrupt cut off, or RECORDS_LOST.
    interrupted: dict[str, int] = field(default_factory=dict)
    # Attempts superseded by daemon recovery remain visible here even though their ordinary
    # results are removed before retry.  Keep this as JSON-shaped data for legacy state files and
    # forward-compatible additions to the recovery evidence contract.
    attempt_history: list[dict[str, Any]] = field(default_factory=list)
    recovery_events: list[dict[str, Any]] = field(default_factory=list)
    # Durable counter-evidence home (rc2 Task 3): the counters dir this run
    # engaged, so resume finds it even when the environment differs. None
    # when durability was never engaged (old states read as None).
    counters_dir: str | None = None
    # Module identity (B1/R2-F2): the _path_snapshot() dict (resolved path +
    # size + mtime + sha256) of the --p11-module this state belongs to, so an
    # early-failure resume can refuse a cross-provider merge the full
    # fingerprint gate would refuse downstream. None for legacy states, which
    # stay unverifiable and merge as before.
    module_snapshot: dict[str, Any] | None = None
    # Run timing chain (issue #138 provenance): first invocation's start (UTC RFC 3339 Z)
    # plus one segment per completed invocation
    # ({started_at, finished_at, wall_seconds}). A resume keeps the first
    # start and appends its segment; legacy states (both absent) restart the
    # chain at the current invocation.
    run_started_at: str | None = None
    run_segments: list[dict[str, Any]] = field(default_factory=list)
    # Data set name -> the commits of the invocations that ran tests (None: not
    # recorded). None as a whole: a state with results from an earlier release.
    data_used: dict[str, list[str | None]] | None = field(default_factory=dict)
    # The IDs of the invocations that ran tests, as far as they are known.
    run_ids: list[str] = field(default_factory=list)
    # The versions of pkcs11-check of these invocations (None: not recorded), as `data_used`.
    versions_used: list[dict[str, Any] | None] | None = field(default_factory=list)
    # Not saved. An invocation that ends before its first result has no part in the results.
    ran_by: RanBy | None = None
    # The files and options that chose the tests of the run, see cli/_resume.py. None if
    # the state is from an earlier release.
    choice: dict[str, Any] | None = None
    # File names of the JSON results that this run wrote or was about to write. A resume may
    # replace such a file; see the admission of a shard attempt folder.
    output_names: list[str] = field(default_factory=list)


@dataclass
class BackendIsolationPolicy:
    """Persistent adaptive isolation policy for one backend fingerprint."""

    fingerprint: str
    promoted_files: list[str]
    crashed_tests: list[str]


@dataclass(frozen=True)
class IsolatedReportConfig:
    """Output configuration for aggregated isolated-run reports."""

    output_format: Literal["json", "junit"]
    output_path: Path
    jsonl_path: Path | None = None
    selection: CaseSelection | None = None
    # H-7 loud deselected-count reporting: machine-auditable baseline block
    # (fingerprint + excluded/deselected counts), or None when no baseline.
    disabled_baseline: Mapping[str, Any] | None = None
    # #134: JUnit sidecar path (--junit-file), rendered from the JSON
    # payload after the summary lands. None disables the sidecar.
    junit_path: Path | None = None
    # Called when only the calls in jsonl_path are still to be added up. It can append more of
    # them, for example those of the preflight, which no other evaluation may see.
    before_counting: Callable[[], None] | None = None


def _absolute_nodeid(file_key: str, nodeid: str) -> str:
    """Rebuild a per-test nodeid with an absolute, resolved file path.

    pytest emits the path part of a nodeid relative to its ``rootdir``, and that
    base is not always the CWD: when a stray absolute path rides on the pytest
    command line (e.g. the ``--p11-manifest /tmp/...`` value), pytest's early
    rootdir scan can settle on ``/`` for an installed package with no config file
    above it, yielding slash-less paths like ``home/user/...``. Such a path does
    not round-trip through ``normalize_policy_file_key`` (which resolves against
    the CWD) and is not runnable from the CWD. Pinning the path part to the
    already-resolved ``file_key`` makes the unit both rootdir-independent and
    runnable. The test part (after ``::``) is rootdir-independent and preserved.
    """
    _, sep, test_part = nodeid.partition("::")
    return f"{file_key}::{test_part}" if sep else file_key


def _nodeid_spellings(file_unit: str, canonical: str) -> tuple[str, ...]:
    """Every spelling of one test that a run of ``file_unit`` can record.

    A plan spells the path with ``/``. The runner puts the test behind the path of its
    file, and on Windows that path has backslashes.
    """
    native = _absolute_nodeid(file_unit, canonical)
    return (canonical,) if native == canonical else (canonical, native)


def _counters_line(summary: Mapping[str, Any], *, partial: bool) -> str:
    counters = ", ".join(
        deviations(summary[key]) if key == "xfailed" else f"{summary[key]} {key}"
        for key in RESULT_OUTCOME_KEYS
        if summary.get(key)
    )
    if partial and not counters:
        return "Report counters: unavailable (incomplete detail)"
    suffix = " (incomplete)" if partial else ""
    return f"Report counters{suffix}: {counters or '0 recorded outcomes'}"


def passed_line(unit: str, status: str, seconds: float, detail: Mapping[str, Any] | None) -> str:
    """The line of a file without a failure. Its deviations are named: it is no clean pass."""
    from rich.markup import escape  # the offline commands run without it

    number = ((detail or {}).get("counts") or {}).get("xfailed")
    more = f", {deviations(number)}" if number else ""
    return f"[green]{status.upper()}[/green] {escape(unit)} ({seconds:.1f}s{more})"


def _report_counter_lines(
    state: FileRunState,
    details: Mapping[str, Mapping[str, Any]],
    summary: Mapping[str, Any],
) -> list[str]:
    """Describe the assembled report, not a reconstruction from phases or attempts."""
    if not state.results:
        return []
    # The report has already reconciled aliases, retries and diagnostics.
    # Only use current per-target detail to identify the static-skip subset:
    # grouping by file could conflate those with ordinary runtime skips.
    targets = {result.target for result in state.results}
    partial = bool(summary.get("incomplete")) or not targets.issuperset(state.units)
    # The process of one test has no report then, but its crash or hang is counted. A file
    # without a selected test has none either, and nothing to count.
    counted = {
        result.target
        for result in state.results
        if result.status == "empty"
        or ("::" in result.target and result.status in {"crashed", "timeout", "crash_limited"})
    }
    skipped = empty = unproved = 0
    for target in targets:
        detail = details.get(target)
        if not detail:
            partial |= target not in counted
            continue
        if not detail.get("file_skip"):
            continue
        count = detail.get("counts", {}).get("skipped")
        reasons = detail.get("skip_reasons")
        if (
            detail.get("incomplete")
            or detail.get("harness_error")
            or type(count) is not int
            or count < 0
            or not isinstance(reasons, Mapping)
            or not reasons
            or not all(type(n) is int and n >= 0 for n in reasons.values())
            or sum(reasons.values()) != count
        ):
            unproved += 1
        elif count:
            skipped += count
        else:
            empty += 1

    partial |= unproved > 0
    lines = [_counters_line(summary, partial=partial)]
    pre = []
    if skipped:
        pre.append(f"{skipped} skipped case{'s' if skipped != 1 else ''}")
    if empty:
        pre.append(f"{empty} proved-empty unit{'s' if empty != 1 else ''}")
    if unproved:
        pre.append(f"{unproved} unproved count{'s' if unproved != 1 else ''}")
    if pre:
        lines.append("Pre-execution: " + ", ".join(pre))
    return lines + end_of_run_lines(details.values())


#: How many names the end of a run shows. A broken module fails thousands of tests.
_SHOWN_FAILED_TESTS = 50


def _failed_test_lines(payload: Mapping[str, Any], report: Path | None) -> list[str]:
    """The complete names of the failed and crashed tests, for the end of a run."""

    def word(test: Mapping[str, Any]) -> str:
        killed = test["outcome"] == "crashed" and is_external_kill(test.get("returncode"))
        return "KILLED" if killed else str(test["outcome"]).upper()

    def reason(test: Mapping[str, Any]) -> str:
        # The last C_Finalize is no test, so nothing before these lines has shown its error.
        text = str(test.get("longrepr") or "") if test.get("lifecycle") else ""
        return f": {text.splitlines()[0]}" if text.strip() else ""

    names = [
        f"  {word(test)} {test['nodeid']}{reason(test)}"
        for unit in payload.get("units", ())
        for test in unit.get("tests", ())
        if test.get("outcome") in ("failed", "error", "crashed", "timeout")
    ]
    if not names:
        return []
    lines = [f"Failed and crashed tests ({len(names)}):", *names[:_SHOWN_FAILED_TESTS]]
    if (more := len(names) - _SHOWN_FAILED_TESTS) > 0:
        place = f"see {report}" if report else "a run with --output json writes them all to a file"
        lines.append(f"  and {more} more, {place}")
    return lines


def time_limit_lines(payload: Mapping[str, Any], *, planned: bool = False) -> list[str]:
    """What to do about tests and probes that did not end in time, if the module is only slow."""
    summary = payload.get("summary", {})
    count = sum(int(summary.get(key) or 0) for key in ("timeout", "child_timeout"))
    count -= sum(
        test.get("outcome") == "failed" and MEMORY_NOTE in str(test.get("longrepr") or "")
        for unit in payload.get("units", ())
        for test in unit.get("tests", ())
    )
    if count <= 0:
        return []
    advice = IN_PLANNED_SHARDS if planned else slow_module_advice()
    return [f"{count} test{'s' if count != 1 else ''} reached a time limit; {advice}"]


def _incomplete_lines(payload: Mapping[str, Any], gaps: Sequence[str]) -> list[str]:
    """Why a run is incomplete; ``gaps`` are the reasons that only the runner knows."""
    summary = payload.get("summary", {})
    if not (summary.get("incomplete") or gaps):
        return []

    def files(units: Iterable[Mapping[str, Any]]) -> str:
        names = dict.fromkeys(
            PurePosixPath(str(unit.get("target")).split("::")[0].replace("\\", "/")).name
            for unit in units
        )
        more = f" and {len(names) - 5} more" if len(names) > 5 else ""
        return ", ".join(list(names)[:5]) + more

    units = [unit for unit in payload.get("units", ()) if isinstance(unit, Mapping)]
    reasons = list(gaps)
    if limited := [u for u in units if (u.get("counts") or {}).get("crash_limited")]:
        number = summary.get("crash_limited", 0)
        reasons.append(f"{number} test(s) not run after the last allowed crash of {files(limited)}")
    timeouts = [
        u for u in units if u.get("status") == "timeout" or (u.get("counts") or {}).get("timeout")
    ]
    if timeouts:
        reasons.append(f"a test or its process timed out in {files(timeouts)}")
    for target in payload.get("lost_targets", ()):
        reasons.append(f"the token of worker {target.get('id')} was lost")
    if limit := payload.get("execution_limit"):
        reasons.append(f"{limit.get('unstarted_units')} test unit(s) were not started")
    if not reasons:
        unproved = [
            u for u in units if u.get("incomplete") or u.get("completion_verified") is False
        ]
        where = f": {files(unproved)}" if unproved else ""
        reasons.append(f"reported units are incomplete{where}")
    return [f"INCOMPLETE {reason}" for reason in reasons]


def _unit_totals_line(state: FileRunState) -> str:
    counts: dict[str, int] = {}
    for result in state.results:
        counts[result.status] = counts.get(result.status, 0) + 1
    parts = ", ".join(f"{n} {status}" for status, n in sorted(counts.items()))
    return f"Scheduler units | Totals: {parts} ({len(state.results)} total)"


def _reports_line(*reports: Path | str | None) -> str:
    """Where the reports of a run are."""
    names = [str(report) for report in reports if report is not None]
    return f"Reports: {', '.join(names) or 'none, --output json --output-file FILE writes them'}"


def _state_summary(state: FileRunState) -> dict[str, int]:
    summary: dict[str, int] = {}
    for result in state.results:
        summary[result.status] = summary.get(result.status, 0) + 1
    summary["incomplete"] = sum(not result.completion_verified for result in state.results)
    summary["total"] = len(state.results)
    return summary


def _extract_option_value(args: list[str], option: str) -> str | None:
    for index, arg in enumerate(args):
        if arg == option:
            if index + 1 < len(args):
                return args[index + 1]
            return None
        if arg.startswith(f"{option}="):
            return arg.split("=", 1)[1]
    return None


def normalize_policy_file_key(path_str: str) -> str:
    """Normalize a test file path for policy matching."""
    return str(Path(path_str).resolve())


class FileKeys(dict[str, str]):
    """`normalize_policy_file_key` for one loop over the tests of a run.

    It asks the system for each part of a path, and the tests of a file all have the same one.
    """

    def __missing__(self, path: str) -> str:
        key = self[path] = normalize_policy_file_key(path)
        return key


def _flatten_longrepr_detail(longrepr: Any) -> tuple[str, bool]:
    """Flatten a longrepr value, reporting malformed fragments.

    Returns ``(text, damaged)``. Malformed fragments (non-string crash
    message, non-list entries/lines, non-string line items) are skipped
    individually — valid siblings survive in order, duplicates included —
    and flagged via ``damaged`` so callers can degrade the surrounding
    evidence to incomplete instead of aborting report writing. Never
    raises, whatever the input shape.
    """
    if longrepr is None:
        return "", False
    if isinstance(longrepr, str):
        return longrepr, False
    # Skip-style: [path, lineno, "Skipped: reason"] or (path, lineno, reason)
    if isinstance(longrepr, (list, tuple)):
        if len(longrepr) >= 3:
            damaged = not (
                isinstance(longrepr[0], str)
                and isinstance(longrepr[1], int)
                and not isinstance(longrepr[1], bool)
                and isinstance(longrepr[2], str)
            )
            return str(longrepr[2]), damaged
        return str(longrepr), True
    if isinstance(longrepr, dict):
        damaged = False
        parts: list[str] = []
        reprcrash = longrepr.get("reprcrash")
        if reprcrash is not None and not isinstance(reprcrash, dict):
            damaged = True
        if isinstance(reprcrash, dict):
            # ReprFileLocation requires a string message: missing,
            # null, or non-string is damage (traceback siblings still
            # render). A null/missing reprcrash OBJECT stays clean --
            # pytest emits that for non-exception outcomes.
            msg = reprcrash.get("message")
            if isinstance(msg, str):
                if msg:
                    parts.append(msg)
            else:
                damaged = True
        reprtraceback = longrepr.get("reprtraceback")
        if reprtraceback is not None and not isinstance(reprtraceback, dict):
            damaged = True
        if isinstance(reprtraceback, dict):
            entries = reprtraceback.get("reprentries", [])
            if isinstance(entries, (list, tuple)):
                for entry in entries:
                    if not isinstance(entry, dict):
                        damaged = True
                        continue
                    # pytest-reportlog serializes entries as
                    # {"type": "ReprEntry", "data": {"lines": [...]}};
                    # flat {"lines": [...]} entries are the legacy shape.
                    # Serialized entries REQUIRE lines (both pytest
                    # entry classes carry it); missing/null is damage.
                    serialized = "data" in entry or entry.get("type") in (
                        "ReprEntry",
                        "ReprEntryNative",
                    )
                    entry_data = entry.get("data", entry)
                    if not isinstance(entry_data, dict):
                        damaged = True
                        continue
                    lines = entry_data.get("lines")
                    if serialized and lines is None:
                        damaged = True
                        continue
                    if lines is None:
                        lines = []
                    if isinstance(lines, str):
                        # pytest serializes lines as list[str]; a bare
                        # string is a damaged shape (text preserved),
                        # flagged independently of its truthiness.
                        damaged = True
                        if lines:
                            parts.append(lines)
                    elif isinstance(lines, (list, tuple)):
                        text_lines = [line for line in lines if isinstance(line, str)]
                        if len(text_lines) != len(lines):
                            damaged = True
                        # A lone "" line is pytest's value-repr shape ([""]),
                        # not damage; only multi-line all-empty entries are.
                        if len(text_lines) > 1 and all(line == "" for line in text_lines):
                            damaged = True
                        if text_lines:
                            # ReprEntryNative lines already carry their
                            # separators; ReprEntry lines are joined.
                            if entry.get("type") == "ReprEntryNative":
                                parts.append("".join(text_lines))
                            else:
                                parts.append("\n".join(text_lines))
                    elif lines is not None:
                        damaged = True
            elif "reprentries" in reprtraceback:
                damaged = True
        return ("\n".join(parts) if parts else ""), damaged
    return str(longrepr), True


def _flatten_longrepr(longrepr: Any) -> str:
    """Flatten a JSONL longrepr value to a plain string.

    longrepr can be a dict (with reprcrash/reprtraceback), a string,
    a list/tuple ``[path, lineno, reason]`` (for skips), or None.
    Malformed fragments are skipped, never raised on; see
    :func:`_flatten_longrepr_detail` for the damage-reporting variant.
    """
    text, _damaged = _flatten_longrepr_detail(longrepr)
    return text


def _unit_file_key(unit: str) -> str:
    return normalize_policy_file_key(unit.split("::", 1)[0])
