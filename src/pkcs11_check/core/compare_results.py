"""Pure results-comparison logic for pkcs11-check.

Ported verbatim from scripts/compare-results.py with these targeted hardening changes:

1. ``status_class`` returns ``"unknown"`` for unrecognised statuses instead of silently
   falling through to ``"pass"``.  Dead legacy branches (``error``/``skipped``/
   ``xfailed``/``xpassed``) are removed; behaviour for all current unit statuses is
   identical to the original script.
2. Unknown statuses in either baseline or current are collected in
   ``ResultsComparison.unknown_statuses`` and included in ``has_regressions``
   (conservative: never silently pass an unrecognised status).
3. ``lost_coverage`` tracks ``status_class(base_status) == "pass"`` only (``"xfail"``
   class removed; no change for any real unit status).
4. No ``print`` / ``sys.exit`` — this is pure logic; the CLI task wires exit codes.
5. F21: targets are keyed testcases-root-relative, so runs from different
   checkouts compare cleanly instead of reporting every absolute-path target
   as simultaneously a new failure and lost coverage.
6. :func:`follow_moved_files` compares again under the new names when a
   reviewed record says that a whole test file moved and the case records of
   both sides could be compared. Otherwise the raw result stands.
"""

from __future__ import annotations

import functools
import json
from collections import Counter
from collections.abc import Callable, Collection, Iterable, Mapping
from dataclasses import dataclass, field, replace
from io import StringIO
from pathlib import Path
from typing import Any, Literal

from pkcs11_check.core._compare_cases import (
    NOT_PASSED,
    CaseChange,
    CaseChanges,
    CaseSide,
    compare_cases,
    log_is_of_this_run,
    total,
    with_known_files,
)
from pkcs11_check.core._report_records import _static_skip_from_markers
from pkcs11_check.core._run_units import UNIT_STATUS_PRIORITY
from pkcs11_check.core.deviations import outcome_word
from pkcs11_check.core.moved_tests import MovedTests, shipped_moved_tests
from pkcs11_check.core.nodeids import testcases_tail
from pkcs11_check.core.report_log import (
    has_outcome,
    iter_report_log_records,
    map_report_record_outcome,
    marker_attempt_scope,
)
from pkcs11_check.core.run_metrics import (
    RESULT_OUTCOME_KEYS,
    child_subprocess_findings,
    compute_child_subprocess_counts,
    run_is_incomplete,
    unit_has_no_test,
)
from pkcs11_check.provenance import RESULTS_CONTRACT_VERSION

StatusClass = Literal["failure", "skipped", "pass", "unknown"]

_FAILURE_STATUSES = frozenset({"failed", "crashed", "timeout"})
_SKIPPED_STATUSES = frozenset({"empty", "crash_limited", "escalated"})


def status_class(status: str) -> StatusClass:
    """Map a unit status string to its broad class.

    All seven current unit statuses (``passed``, ``failed``, ``crashed``,
    ``timeout``, ``empty``, ``crash_limited``, ``escalated``) map to a
    non-``"unknown"`` class.  Any other string returns ``"unknown"``.
    """
    if status in _FAILURE_STATUSES:
        return "failure"
    if status in _SKIPPED_STATUSES:
        return "skipped"
    if status == "passed":
        return "pass"
    return "unknown"


@functools.lru_cache(maxsize=1024)  # A log has the same test several times in a row.
def normalize_target(target: str) -> str:
    """Key a unit target testcases-root-relative for cross-checkout comparison.

    Unit targets embed the absolute source path (and ``::daemon-recovery-N``
    synthetics embed the trigger path), so two runs of identical code from
    different checkouts key every target differently. When the file part of a
    target passes through a ``testcases`` directory, the comparison key is the
    path relative to that root (``test_x.py``, ``sub/test_y.py``); anything
    else (pseudo-units, unknown layouts) keys unchanged. The root boundary is
    shared with :func:`testcases_tail` (the ``pkcs11_check/testcases`` pair
    wins over an outer directory literally named ``testcases``); only the
    returned root segment is dropped here, the suffix after ``::`` stays
    byte-identical.
    """
    head = target.partition("::")[0]
    if "testcases" not in head.replace("\\", "/").split("/"):
        return target
    tail_head, tail_sep, tail_rest = testcases_tail(target).partition("::")
    key = tail_head.partition("/")[2]
    return key + tail_sep + tail_rest if tail_sep else key


_MERGED_STATUS_RANK = {status: rank for rank, status in enumerate(UNIT_STATUS_PRIORITY)}


def _fold_merged_status(kept: str, incoming: str) -> str:
    """Fold two same-target unit statuses from a merged artifact by unit priority.

    Lower :data:`UNIT_STATUS_PRIORITY` rank (worse outcome) wins, matching
    ``_overall_unit_status``; ties keep the first row, so the fold is
    associative and shard-order-independent. Unrecognised statuses rank above
    every known status (conservative: an unknown row is never silently
    dropped by the fold, it surfaces via ``unknown_statuses`` downstream).
    """
    kept_rank = _MERGED_STATUS_RANK.get(kept, -1)
    incoming_rank = _MERGED_STATUS_RANK.get(incoming, -1)
    return kept if kept_rank <= incoming_rank else incoming


def read_results(path: Path) -> Mapping[str, Any]:
    """Load a results file; ValueError says why the file is none."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid results JSON: {path}: {exc}") from exc
    except RecursionError as exc:
        raise ValueError(f"invalid results JSON: {path}: nested too deeply") from exc
    except (OSError, UnicodeDecodeError) as exc:
        raise ValueError(f"cannot read {path}: {exc}") from exc
    if (problem := shape_problem(data)) is not None:
        raise ValueError(f"{path} is not a results.json of pkcs11-check test: {problem}")
    assert isinstance(data, dict)
    return data


def check_contract(sides: Iterable[tuple[Path, Mapping[str, Any]]]) -> None:
    """ValueError if a file says it follows a results contract that is not known here.

    A file without ``contract_version`` is from before the stamp and is read as it
    always was. A stamp of any other value, or of another type, cannot be
    interpreted, also when both files have the same one.
    """
    stated, unknown = [], False
    for path, data in sides:
        if "contract_version" not in data:
            stated.append(f"{path} has no contract_version")
            continue
        version = data["contract_version"]
        unknown = unknown or version != RESULTS_CONTRACT_VERSION
        stated.append(f"{path} has contract_version {version!r}")
    if unknown:
        raise ValueError(
            f"cannot compare: {' and '.join(stated)}; this pkcs11-check reads "
            f"contract_version {RESULTS_CONTRACT_VERSION!r} and files without one"
        )


def shape_problem(data: object) -> str | None:
    """What a loaded file lacks to be compared, or None."""
    if not isinstance(data, dict):
        return "it is not a JSON object"
    units, summary = data.get("units"), data.get("summary")
    if not isinstance(units, list):
        return "it has no list 'units'"
    if not isinstance(summary, dict):
        return "it has no object 'summary'"
    if not summary and not units:
        return "it has no results: 'summary' and 'units' are empty"
    if not isinstance(data.get("unfinished_units") or 0, int):
        return "'unfinished_units' is not a whole number"
    if not isinstance(data.get("unfinished_tests") or [], list):
        return "'unfinished_tests' is not a list"
    return counts_problem(summary, units)


def counts_problem(summary: Mapping[str, Any], units: list[Any]) -> str | None:
    """What is wrong with the counts and tests of a loaded file, or None."""
    for key, value in summary.items():
        if not isinstance(value, int):
            return f"'summary' has no whole number for {key!r}"
    for unit in units:
        if not isinstance(unit, dict) or not isinstance(unit.get("target"), str):
            return "an entry of 'units' has no 'target'"
        counts, tests = unit.get("counts"), unit.get("tests")
        if counts is not None and not (
            isinstance(counts, dict) and all(isinstance(value, int) for value in counts.values())
        ):
            return f"the counts of {unit['target']!r} are not whole numbers"
        if tests is not None and not (
            isinstance(tests, list) and all(isinstance(test, dict) for test in tests)
        ):
            return f"the tests of {unit['target']!r} are not a list of objects"
    return None


def load_results(path: Path) -> tuple[dict[str, str], dict[str, int]]:
    """Load a results JSON file; return ``(target→status map, summary dict)``.

    Verbatim port of ``_load_results`` from ``scripts/compare-results.py``,
    plus F21 target normalisation (see :func:`normalize_target`).
    Merged artifacts (a ``shards`` block, whose same-file rows the merge
    accepted only on proven-disjoint executed nodes) fold repeated
    normalized targets by unit priority instead of input position, so the
    verdict cannot depend on shard order. Unmerged files keep the legacy
    last-row-wins projection: a bare path match there proves no common
    ownership, so no fold is attempted.
    """
    return project_results(json.loads(path.read_text(encoding="utf-8")))


def project_results(data: Mapping[str, Any]) -> tuple[dict[str, str], dict[str, int]]:
    """:func:`load_results` for a file that is already loaded."""
    units: list[dict[str, Any]] = data.get("units", [])
    merged = bool(data.get("shards"))
    target_map: dict[str, str] = {}
    for unit in units:
        if unit_has_no_test(unit):
            continue
        target = normalize_target(str(unit.get("target", "")))
        status = str(unit.get("status", "unknown"))
        if merged and target in target_map:
            status = _fold_merged_status(target_map[target], status)
        target_map[target] = status
    raw_summary: dict[str, Any] = data.get("summary", {})
    summary: dict[str, int] = {k: int(v) for k, v in raw_summary.items()}
    # Counted again, so that both sides follow the same rule when they are of two versions.
    summary["child_crash"], summary["child_timeout"] = compute_child_subprocess_counts(units)
    return target_map, summary


def files_with_only_skips(data: Mapping[str, Any]) -> frozenset[str]:
    """Targets of which no test ran, as their counts say. Their status can be ``passed``."""
    ran: Counter[str] = Counter()
    skipped: Counter[str] = Counter()
    for unit in data.get("units", []):
        target, counts = normalize_target(str(unit.get("target", ""))), unit.get("counts")
        if not isinstance(counts, Mapping):
            ran[target] += 1  # nothing says so
            continue
        skipped[target] += counts.get("skipped") or 0
        ran[target] += sum(number or 0 for key, number in counts.items() if key != "skipped")
    return frozenset(target for target in skipped if skipped[target] and not ran[target])


@dataclass(frozen=True)
class ResultsSideInfo:
    """One input file's JSON-only fields: incompleteness + recorded tool version."""

    incomplete: bool
    tool_version: str | None
    #: What an incomplete run says about the tests that it has no result for.
    missing: tuple[str, ...] = ()
    #: Tests in the summary that no entry of ``units`` has.
    without_file: int = 0


def _extract_tool_version(data: Mapping[str, Any]) -> str | None:
    """Read ``provenance.framework.version``; None when unrecorded or malformed.

    Legacy payloads carry no provenance and mixed-provenance merges carry no
    single version BY DESIGN (the merge refused attribution) -- both read
    None. A malformed blob (non-mapping hops, non-string version) also reads
    None: ``load_results`` compares such files fine, so failing here would
    make JSON mode error where text mode succeeds.
    """
    provenance = data.get("provenance")
    if not isinstance(provenance, Mapping):
        return None
    framework = provenance.get("framework")
    if not isinstance(framework, Mapping):
        return None
    version = framework.get("version")
    return version if isinstance(version, str) else None


def load_results_extras(path: Path) -> ResultsSideInfo:
    """Read only one file's JSON-side fields."""
    return project_side_info(json.loads(path.read_text(encoding="utf-8")))


def project_side_info(data: Mapping[str, Any]) -> ResultsSideInfo:
    """The JSON-only fields of one loaded results file."""
    units: list[dict[str, Any]] = data.get("units", [])
    raw_summary: dict[str, Any] = data.get("summary", {})
    return ResultsSideInfo(
        incomplete=run_is_incomplete(raw_summary, units),
        tool_version=_extract_tool_version(data),
        missing=missing_results(data),
        without_file=_tests_without_a_file(data),
    )


def _tests_without_a_file(data: Mapping[str, Any]) -> int:
    """How many tests the summary has more than the files; 0 if a file has no counts."""
    units = [unit for unit in data.get("units", []) if not unit_has_no_test(unit)]
    if any(not isinstance(unit.get("counts"), Mapping) for unit in units):
        return 0
    listed = sum(unit["counts"].get(key) or 0 for unit in units for key in RESULT_OUTCOME_KEYS)
    return max(0, int((data.get("summary") or {}).get("total") or 0) - listed)


def missing_results(data: Mapping[str, Any]) -> tuple[str, ...]:
    """Count the tests of an incomplete run that have no result, by cause."""
    named, number = data.get("unfinished_tests"), data.get("unfinished_units")
    tests = len(named) if isinstance(named, list) else 0
    units = (number if isinstance(number, int) else 0) - tests  # the number includes the tests
    limited = int((data.get("summary") or {}).get("crash_limited") or 0)
    shards = data.get("shards")
    plan = shards.get("plan") if isinstance(shards, Mapping) else None
    plan = plan if isinstance(plan, Mapping) else {}
    not_merged = len(plan.get("missing_nodeids") or ())
    refused = len(plan.get("excluded_nodeids") or ())
    expected, given = (
        shards.get(key) if isinstance(shards, Mapping) else None
        for key in ("expected_count", "count")
    )
    absent = expected - given if isinstance(expected, int) and isinstance(given, int) else 0
    return tuple(
        f"{number} {what}"
        for number, what in (
            (tests, "test(s) without a final result"),
            (units, "test unit(s) without a final result"),
            (limited, "test(s) left out by the crash limit"),
            (not_merged, "test(s) in missing shards"),
            (refused, "test(s) in shards that were not merged"),
            (absent, "missing shard(s)"),
        )
        if number > 0
    )


@dataclass(frozen=True)
class MovedFile:
    """One moved test file and what the case records say about its tests.

    ``lost``, ``added`` and ``changed`` name ``case (phase)``. All three are
    None when the cases could not be compared; ``problems`` then says which file
    is missing or not usable, and the file is not compared under its new name.
    """

    old: str
    new: str
    lost: tuple[str, ...] | None = None
    added: tuple[str, ...] | None = None
    changed: tuple[str, ...] | None = None
    problems: tuple[str, ...] = ()

    @property
    def cases(self) -> Literal["same", "different", "unknown"]:
        if self.lost is None:
            return "unknown"
        return "different" if self.lost or self.added or self.changed else "same"


@dataclass(frozen=True)
class ResultsComparison:
    """Outcome of comparing a baseline results set to a current results set."""

    # Per-target crossings
    new_failures: list[str]
    """Targets whose status crossed into ``"failure"`` (or appeared as a failure)."""
    lost_coverage: list[str]
    """Previously-passing targets that are now absent."""
    new_passes: list[str]
    """Targets that crossed from ``"failure"`` to ``"pass"``."""
    new_skips: list[str]
    """Targets whose status crossed into ``"skipped"``."""
    unknown_statuses: list[tuple[str, str]]
    """``(target, status)`` pairs where a non-absent status is unrecognised."""
    status_changes: list[tuple[str, str, str]]
    """``(target, old_status, new_status)`` for other status changes."""

    # Full transition map (target → (base_status, curr_status)) for every target
    # whose status differed; used by ``render_text`` to show old→new detail lines.
    transitions: dict[str, tuple[str, str]]

    # Summary counters: metric → (base_value, curr_value)
    summary: dict[str, tuple[int, int]]
    """Keys: ``total``, ``passed``, ``failed``, ``crash``, ``skipped``, ``xfailed``, ``xpassed``,
    ``child_crash``."""

    # Verdict
    has_regressions: bool

    moved_files: tuple[MovedFile, ...] = ()
    """Moved files; one with known cases is compared under its new name."""
    raw: ResultsComparison | None = None
    """The comparison without any mapping, when a file moved."""
    new_failing_tests: tuple[str, ...] = ()
    """Tests that fail or crash now and did not before, in files that ran in both."""
    newly_crashing_tests: tuple[str, ...] = ()
    """Tests that failed before and also crash or hang now, themselves or in a probe."""
    cases: CaseChanges = CaseChanges()
    """Tests that no longer pass or have no result, in files that ran in both."""

    @property
    def vanished_failing_files(self) -> list[str]:
        """Files without a result now that had a failure, a crash or tests given up."""
        return [
            target
            for target, old, new in self.status_changes
            if new == "absent" and old not in ("absent", "empty", "skipped")
        ]


#: A results path, its loaded data, and the targets and summary from that data.
type _LoadedResults = tuple[Path, Mapping[str, Any], dict[str, str], dict[str, int]]

_FAILING_OUTCOMES = ("failed", "error", "crashed", "timeout")


def _names_after_the_move(
    moved: MovedTests | None, renamed: Collection[str]
) -> Callable[[str], str]:
    """Key a target as :func:`normalize_target`, those in the ``renamed`` files by the new name."""

    def normalize(name: str) -> str:
        path = f"testcases/{(name := normalize_target(name))}"
        if moved is None or path.partition("::")[0] not in renamed:
            return name
        return (moved.new_nodeid(path) or path).removeprefix("testcases/")

    return normalize


def _failing_tests(
    data: Mapping[str, Any], normalize: Callable[[str], str]
) -> dict[str, tuple[set[str], bool]]:
    """Per file: the names of its failing tests, and whether every failure has a name."""
    normalize = with_known_files(normalize, data.get("units", []))
    names: dict[str, set[str]] = {}
    unnamed: Counter[str] = Counter()
    for unit in data.get("units", []):
        counts = unit.get("counts")
        if not isinstance(counts, Mapping):
            continue  # nothing says how many names there should be
        file = normalize(str(unit.get("target", ""))).partition("::")[0]
        failing = [
            normalize(str(test.get("nodeid", "")))
            for test in unit.get("tests") or ()
            if test.get("outcome") in _FAILING_OUTCOMES
        ]
        names.setdefault(file, set()).update(failing)
        counted = sum(int(counts.get(outcome, 0) or 0) for outcome in _FAILING_OUTCOMES)
        unnamed[file] += max(0, counted - len(failing))
    return {file: (found, not unnamed[file]) for file, found in names.items()}


@dataclass
class _Crashes:
    """The failing tests of one file, by whether they or their probes crashed or hung."""

    crashed: set[str] = field(default_factory=set)
    only_failed: set[str] = field(default_factory=set)
    named: bool = True
    """Whether every crash has the name of its test."""


def _crashes(data: Mapping[str, Any], normalize: Callable[[str], str]) -> dict[str, _Crashes]:
    normalize = with_known_files(normalize, data.get("units", []))
    files: dict[str, _Crashes] = {}
    for unit in data.get("units", []):
        name = normalize(str(unit.get("target", ""))).partition("::")[0]
        file = files.setdefault(name, _Crashes())
        tests = [(str(t.get("nodeid") or ""), t.get("outcome")) for t in unit.get("tests") or ()]
        own = [nodeid for nodeid, outcome in tests if outcome in ("crashed", "timeout")]
        crashed = [*own, *(nodeid for nodeid, _kind in child_subprocess_findings([unit]))]
        counts = unit.get("counts") or {}
        counted = (counts.get("crashed") or 0) + (counts.get("timeout") or 0)
        if unit.get("status") in ("crashed", "timeout"):
            counted = max(counted, 1)
        file.named = file.named and all(crashed) and len(own) >= counted
        file.crashed.update(map(normalize, crashed))
        file.only_failed.update(
            normalize(n) for n, outcome in tests if outcome in _FAILING_OUTCOMES
        )
    for file in files.values():
        file.only_failed -= file.crashed
    return files


def _with_newly_crashing_tests(
    comparison: ResultsComparison,
    base: Mapping[str, Any],
    curr: Mapping[str, Any],
    normalize: Callable[[str], str],
) -> ResultsComparison:
    """Add the tests that failed before and crash now: their number can stay the same."""
    before = _crashes(base, normalize)
    new = tuple(
        sorted(
            name
            for file, now in _crashes(curr, normalize).items()
            # A crash without a name may be the one that has a name now.
            if file in before and before[file].named
            for name in now.crashed & before[file].only_failed
        )
    )
    if not new:
        return comparison
    return replace(comparison, newly_crashing_tests=new, has_regressions=True)


def _with_new_failing_tests(
    comparison: ResultsComparison,
    base: Mapping[str, Any],
    curr: Mapping[str, Any],
    normalize: Callable[[str], str] = normalize_target,
) -> ResultsComparison:
    """Add the tests that began to fail or crash: a file that stays red hides them otherwise."""
    comparison = _with_newly_crashing_tests(comparison, base, curr, normalize)
    before = _failing_tests(base, normalize)
    new = tuple(
        sorted(
            name
            for file, (names, _complete) in _failing_tests(curr, normalize).items()
            # A failure without a name may be the one that has a name now.
            if file in before and before[file][1]
            for name in names - before[file][0]
        )
    )
    if not new:
        return comparison
    return replace(comparison, new_failing_tests=new, has_regressions=True)


def _with_case_changes(
    comparison: ResultsComparison,
    baseline: _LoadedResults,
    current: _LoadedResults,
    moved: MovedTests | None = None,
    renamed: Mapping[str, str] | None = None,
) -> ResultsComparison:
    """Add the tests that no longer pass or have no result now.

    ``renamed`` maps the moved files whose cases are known to their new names. The
    lost cases of these are in ``moved_files``.
    """
    renamed = renamed or {}
    normalize = _names_after_the_move(moved, renamed)
    base, curr = (CaseSide(side[1], side[0], normalize) for side in (baseline, current))
    # The cases of a moved file are compared by both logs.
    base.log_used = curr.log_used = bool(renamed)
    cases = compare_cases(baseline[1], current[1], base, curr)
    new_names = {normalize_target(new) for new in renamed.values()}
    cases = replace(
        cases,
        missing=tuple(c for c in cases.missing if c.name.partition("::")[0] not in new_names),
    )
    known = {change.name.partition("::")[0] for change in cases.no_longer_passing}
    # Without test counts, a file that passed and has no test now says it all.
    emptied = tuple(
        CaseChange(target, "passed", comparison.transitions[target][1])
        for target in comparison.new_skips
        if comparison.transitions[target][0] == "passed"
        and target not in known
        and "all files" not in known
        and target in base.files
        and not base.files[target].counted
    )
    cases = replace(cases, no_longer_passing=(*cases.no_longer_passing, *emptied))
    return replace(
        comparison,
        cases=cases,
        has_regressions=comparison.has_regressions or bool(cases.no_longer_passing),
    )


def compare_results(
    base_map: dict[str, str],
    base_summary: dict[str, int],
    curr_map: dict[str, str],
    curr_summary: dict[str, int],
    base_only_skips: Collection[str] = (),
) -> ResultsComparison:
    """Compare two target→status maps and their summaries.

    ``base_only_skips`` are the baseline targets of which no test ran: when such a target is
    absent now, no coverage is lost.

    The per-target crossing logic is ported verbatim from
    ``scripts/compare-results.py`` (lines 68-102), with the targeted changes
    described in the module docstring.
    """
    new_failures: list[str] = []
    new_passes: list[str] = []
    new_skips: list[str] = []
    lost_coverage: list[str] = []
    status_changes: list[tuple[str, str, str]] = []
    unknown_statuses: list[tuple[str, str]] = []
    transitions: dict[str, tuple[str, str]] = {}

    all_targets = sorted(set(base_map) | set(curr_map))
    for target in all_targets:
        base_status = base_map.get(target, "absent")
        curr_status = curr_map.get(target, "absent")

        if base_status == curr_status:
            # An unrecognized status identical in both files still must not slip through: the
            # equality short-circuit would otherwise hide it from the unknown-status report.
            if base_status != "absent" and status_class(base_status) == "unknown":
                unknown_statuses.append((target, base_status))
            continue

        transitions[target] = (base_status, curr_status)

        if base_status == "absent":
            if status_class(curr_status) == "unknown":
                unknown_statuses.append((target, curr_status))
            elif status_class(curr_status) == "failure":
                new_failures.append(target)
            else:
                status_changes.append((target, base_status, curr_status))
            continue

        if curr_status == "absent":
            if status_class(base_status) == "unknown":
                unknown_statuses.append((target, base_status))
            elif status_class(base_status) == "pass" and target in base_only_skips:
                status_changes.append((target, "skipped", curr_status))
            elif status_class(base_status) == "pass":
                # A target that was passing and is now gone is lost coverage — its
                # findings are no longer observed.  A previously skipped/failing
                # target going absent is only an informational status change.
                lost_coverage.append(target)
            else:
                status_changes.append((target, base_status, curr_status))
            continue

        base_cls = status_class(base_status)
        curr_cls = status_class(curr_status)

        # Record any unrecognised status and skip the standard crossing logic so
        # an unknown never silently falls through to a benign bucket.
        if base_cls == "unknown":
            unknown_statuses.append((target, base_status))
        if curr_cls == "unknown":
            unknown_statuses.append((target, curr_status))
        if base_cls == "unknown" or curr_cls == "unknown":
            continue

        if curr_cls == "failure" and base_cls != "failure":
            new_failures.append(target)
        elif base_cls == "failure" and curr_cls == "pass":
            new_passes.append(target)
        elif curr_cls == "skipped" and base_cls != "skipped":
            new_skips.append(target)
        else:
            status_changes.append((target, base_status, curr_status))

    # Summary deltas — identical to the script.
    # A file's unit status collapses to "failed" when ANY test in it fails, so
    # per-file crossings miss an INCREASE in the number of failing/crashing tests
    # inside already-red files.  Fold the summary-level count deltas into the
    # verdict so a 3→50 failure jump, or any new crash, is never reported as
    # "no regressions".  Crashes are weighed on their own: more crashes is a
    # regression even if total failures dropped.
    base_total = base_summary.get("total", len(base_map))
    curr_total = curr_summary.get("total", len(curr_map))
    base_pass = base_summary.get("passed", 0)
    curr_pass = curr_summary.get("passed", 0)
    base_fail = sum(base_summary.get(k, 0) for k in ("failed", "error", "crashed", "timeout"))
    curr_fail = sum(curr_summary.get(k, 0) for k in ("failed", "error", "crashed", "timeout"))
    base_crash = base_summary.get("crashed", 0) + base_summary.get("timeout", 0)
    curr_crash = curr_summary.get("crashed", 0) + curr_summary.get("timeout", 0)
    # A failed test whose own child process crashed or hung: not a test more, but a crash more.
    base_child, curr_child = (
        side.get("child_crash", 0) + side.get("child_timeout", 0)
        for side in (base_summary, curr_summary)
    )
    base_skip = base_summary.get("skipped", 0)
    curr_skip = curr_summary.get("skipped", 0)

    summary: dict[str, tuple[int, int]] = {
        "total": (base_total, curr_total),
        "passed": (base_pass, curr_pass),
        "failed": (base_fail, curr_fail),
        "crash": (base_crash, curr_crash),
        "skipped": (base_skip, curr_skip),
        "xfailed": (base_summary.get("xfailed", 0), curr_summary.get("xfailed", 0)),
        "xpassed": (base_summary.get("xpassed", 0), curr_summary.get("xpassed", 0)),
        "child_crash": (base_child, curr_child),
    }

    has_regressions = (
        bool(new_failures)
        or bool(lost_coverage)
        or (curr_fail > base_fail)
        or (curr_crash > base_crash)
        or (curr_crash + curr_child > base_crash + base_child)
        or bool(unknown_statuses)
    )

    return ResultsComparison(
        new_failures=new_failures,
        lost_coverage=lost_coverage,
        new_passes=new_passes,
        new_skips=new_skips,
        unknown_statuses=unknown_statuses,
        status_changes=status_changes,
        transitions=transitions,
        summary=summary,
        has_regressions=has_regressions,
    )


#: One occurrence of a case and phase: its attempt and its outcome.
_Occurrences = dict[tuple[str, str], Counter[tuple[int, str]]]


def _case_records(
    results_path: Path, data: Mapping[str, Any], files: Mapping[str, str], moved: MovedTests
) -> tuple[dict[str, tuple[_Occurrences, int]], dict[str, str]]:
    """Case records beside a results file, and why there are none for a file.

    ``files`` maps each file as this side names it to its new name, which is the
    key of both results. Records are used only when they name exactly as many
    cases as the results count: another log, or a part of one, does not. A unit
    that was skipped before it started has one record with the number of its
    tests; that number is returned next to the named cases.
    """
    totals: dict[str, int] = dict.fromkeys(files, 0)
    problems: dict[str, str] = {}
    for unit in data.get("units", []):
        file = f"testcases/{normalize_target(str(unit.get('target', '')))}".partition("::")[0]
        if file not in files:
            continue
        counts = unit.get("counts")
        if isinstance(counts, Mapping):
            totals[file] += sum(count for count in counts.values() if type(count) is int)
        else:
            problems[file] = f"{results_path}: no test counts for {normalize_target(file)}"
    log = results_path.with_name("report.jsonl")
    log_problems: list[str] = []
    if log_is_of_this_run(data, log) is False:
        log_problems.append("is of another run than the results")
    found: dict[str, _Occurrences] = {file: {} for file in files}
    skipped_units: dict[str, int] = {}
    attempt = 0
    try:
        for record in iter_report_log_records(
            log,
            on_open_error=lambda exc: log_problems.append(
                "not found" if isinstance(exc, FileNotFoundError) else f"cannot be read ({exc})"
            ),
            on_invalid=lambda: log_problems.append("has damaged lines"),
        ):
            kind = record.get("$report_type")
            if kind == "IsolatedUnitReport":
                attempt = marker_attempt_scope(record)[1] or 0
                if (skip := _static_skip_from_markers([record])) is not None:
                    skipped_units[normalize_target(str(record.get("target", "")))] = skip[1]
            if kind != "TestReport":
                continue
            nodeid = f"testcases/{normalize_target(str(record.get('nodeid', '')))}"
            occurrences = found.get(nodeid.partition("::")[0])
            if occurrences is None:
                continue
            if not has_outcome(record):
                log_problems.append("has a test without an outcome")
            key = (moved.new_nodeid(nodeid) or nodeid, str(record.get("when", "call")))
            outcome = map_report_record_outcome(record)
            occurrences.setdefault(key, Counter())[(attempt, outcome)] += 1
    except OSError as exc:
        log_problems.append(f"cannot be read ({exc})")
    unnamed = dict.fromkeys(files, 0)
    for target, number in skipped_units.items():
        if (file := f"testcases/{target}".partition("::")[0]) in files:
            unnamed[file] += number
    for file, occurrences in found.items():
        cases = len({case for case, _phase in occurrences}) + unnamed[file]
        if log_problems:
            problems.setdefault(file, f"{log}: {log_problems[0]}")
        elif cases != totals[file]:
            problems.setdefault(
                file,
                f"{log}: names {cases} of {totals[file]} test cases in {normalize_target(file)}",
            )
    return (
        {
            files[file]: (occurrences, unnamed[file])
            for file, occurrences in found.items()
            if file not in problems
        },
        {files[file]: problem for file, problem in problems.items()},
    )


def _compare_cases(moved_file: MovedFile, base: _Occurrences, curr: _Occurrences) -> MovedFile:
    def names(keys: Iterable[tuple[str, str]]) -> tuple[str, ...]:
        return tuple(f"{normalize_target(case)} ({phase})" for case, phase in sorted(keys))

    return replace(
        moved_file,
        lost=names(base.keys() - curr.keys()),
        added=names(curr.keys() - base.keys()),
        changed=names(key for key in base.keys() & curr.keys() if base[key] != curr[key]),
    )


def follow_moved_files(
    raw: ResultsComparison,
    baseline: _LoadedResults,
    current: _LoadedResults,
) -> tuple[ResultsComparison, dict[str, str], dict[str, str]]:
    """Compare again with every moved file under its new name.

    ``baseline`` and ``current`` are a results path, its loaded data, and the
    targets and summary from that data. Returns the comparison and both target
    maps it used; without a moved file these are the inputs. A case that has
    records only in the baseline is a regression, because the file is then not
    only moved. So is a file whose cases cannot be compared: it keeps its old
    name and its raw result.
    """
    raw = _with_new_failing_tests(raw, baseline[1], current[1])
    moved = shipped_moved_tests()
    # Targets are keyed below testcases/; the ledger names that directory.
    sides = [
        (
            path,
            data,
            {f"testcases/{target}".partition("::")[0] for target in names},
        )
        for path, data, names, _summary in (baseline, current)
    ]
    rename = moved.between(sides[0][2], sides[1][2])
    if not rename:
        return _with_case_changes(raw, baseline, current), baseline[2], current[2]
    places = {**rename, **{new: new for new in rename.values()}}
    (base_cases, base_problems), (curr_cases, curr_problems) = (
        _case_records(path, data, {f: places[f] for f in names if f in places}, moved)
        for path, data, names in sides
    )
    files: list[MovedFile] = []
    for old, new in sorted(rename.items()):
        moved_file = MovedFile(normalize_target(old), normalize_target(new))
        problems = [side[new] for side in (base_problems, curr_problems) if new in side]
        if not problems and base_cases[new][1] != curr_cases[new][1]:
            problems = [
                f"tests skipped without names: {base_cases[new][1]} in the baseline, "
                f"{curr_cases[new][1]} in the current run"
            ]
        if problems:
            del rename[old]
            moved_file = replace(moved_file, problems=tuple(problems))
        else:
            moved_file = _compare_cases(moved_file, base_cases[new][0], curr_cases[new][0])
        files.append(moved_file)

    def view(targets: dict[str, str]) -> dict[str, str]:
        return {
            (moved.new_nodeid(path) or path).removeprefix("testcases/")
            if (path := f"testcases/{target}").partition("::")[0] in rename
            else target: status
            for target, status in targets.items()
        }

    base_view, curr_view = view(baseline[2]), view(current[2])
    mapped = _with_new_failing_tests(
        compare_results(
            base_view,
            baseline[3],
            curr_view,
            current[3],
            view(dict.fromkeys(files_with_only_skips(baseline[1]), "")),
        ),
        baseline[1],
        current[1],
        _names_after_the_move(moved, rename),
    )
    mapped = _with_case_changes(mapped, baseline, current, moved, rename)
    # A file that moved is not new, also if nothing more is known about its tests.
    unknown = {name for file in files if file.problems for name in (file.old, file.new)}
    first = mapped.cases.newly_xfailed
    first = tuple(change for change in first if change.name.partition("::")[0] not in unknown)
    mapped = replace(mapped, cases=replace(mapped.cases, newly_xfailed=first))
    comparison = replace(
        mapped,
        has_regressions=mapped.has_regressions
        or any(file.lost or file.cases == "unknown" for file in files),
        moved_files=tuple(files),
        raw=raw,
    )
    return comparison, base_view, curr_view


def compare_loaded(
    baseline: tuple[Path, Mapping[str, Any]], current: tuple[Path, Mapping[str, Any]]
) -> tuple[ResultsComparison, dict[str, str], dict[str, str]]:
    """Everything that got worse or better between two results files, and their targets.

    The report log beside each path has the names of the tests that passed.
    """
    (base_path, base), (curr_path, curr) = baseline, current
    base_map, base_summary = project_results(base)
    curr_map, curr_summary = project_results(curr)
    return follow_moved_files(
        compare_results(
            base_map, base_summary, curr_map, curr_summary, files_with_only_skips(base)
        ),
        (base_path, base, base_map, base_summary),
        (curr_path, curr, curr_map, curr_summary),
    )


#: Longer lists of tests are cut in the text without ``--verbose``.
SHOWN_CASES = 50


def _not_passed_yet(cases: CaseChanges, file: str) -> int:
    """How many tests of ``file`` failed before and are xfailed or skipped now."""
    changes = (one for one in cases.no_longer_failing if one.name.partition("::")[0] == file)
    return sum(one.number for one in changes if one.before != "xfailed" and one.after != "passed")


def _tell_what_fails_no_more(
    cmp: ResultsComparison,
    p: Callable[[str], None],
    list_cases: Callable[[tuple[CaseChange, ...]], None],
) -> None:
    if cmp.new_passes:
        p(f"\nNEW PASSES ({len(cmp.new_passes)}):")
        for t in cmp.new_passes:
            base_s, curr_s = cmp.transitions.get(t, ("?", "?"))
            if rest := _not_passed_yet(cmp.cases, t):
                p(f"  {t}: no failed test now, but {rest} of them did not pass")
            else:
                p(f"  FIXED: {t}: {base_s} -> {curr_s}")

    changed = cmp.cases.no_longer_failing
    for now, title in (
        ("xfailed", "FAILED BEFORE, A DEVIATION NOW"),
        ("skipped", "A FAILURE OR DEVIATION BEFORE, NOT TESTED NOW"),
        ("passed", "NO LONGER A FAILURE OR DEVIATION"),
    ):
        if these := tuple(change for change in changed if change.after == now):
            p(f"\n{title} ({total(these)}):")
            list_cases(these)


def render_text(
    cmp: ResultsComparison,
    *,
    baseline_name: str,
    current_name: str,
    verbose: bool,
    base_side: ResultsSideInfo,
    curr_side: ResultsSideInfo,
) -> str:
    """Render a human-readable comparison report as a string.

    Reproduces the exact ``print(...)`` output of ``scripts/compare-results.py``
    (same headings, same ``+d`` deltas, same section order) with two additions:
    an ``UNKNOWN STATUSES (n)`` section when ``cmp.unknown_statuses`` is non-empty,
    and the corresponding reason appended to the ``RESULT:`` line; and an ``INCOMPLETE``
    line for each side that is incomplete.
    """
    buf = StringIO()

    base_total, curr_total = cmp.summary["total"]
    base_pass, curr_pass = cmp.summary["passed"]
    base_fail, curr_fail = cmp.summary["failed"]
    base_crash, curr_crash = cmp.summary["crash"]
    base_skip, curr_skip = cmp.summary["skipped"]
    # The summary counts a crash as a failure too. In the text each test has one line.
    all_failures_increase = curr_fail > base_fail
    base_fail, curr_fail = base_fail - base_crash, curr_fail - curr_crash

    fail_increase = all_failures_increase and curr_fail > base_fail
    crash_increase = curr_crash > base_crash
    base_child, curr_child = cmp.summary["child_crash"]
    child_increase = curr_crash + curr_child > base_crash + base_child and curr_child > base_child

    def p(line: str = "") -> None:
        buf.write(line + "\n")

    p("=== Result Comparison ===")
    p(f"Baseline: {baseline_name}")
    p(f"Current:  {current_name}")
    p()
    p("Summary:")
    p(f"  Total tests: {base_total} -> {curr_total} ({curr_total - base_total:+d})")
    p(f"  Passed:      {base_pass} -> {curr_pass} ({curr_pass - base_pass:+d})")
    p(f"  Failed:      {base_fail} -> {curr_fail} ({curr_fail - base_fail:+d})")
    p(f"  Crashed+TO:  {base_crash} -> {curr_crash} ({curr_crash - base_crash:+d})")
    if base_child or curr_child:
        change = f"{base_child} -> {curr_child} ({curr_child - base_child:+d})"
        p(f"  In probes:   {change} crashed or hung child processes of failed tests")
    p(f"  Skipped:     {base_skip} -> {curr_skip} ({curr_skip - base_skip:+d})")
    base_xfail, curr_xfail = cmp.summary["xfailed"]
    p(f"  Deviations:  {base_xfail} -> {curr_xfail} ({curr_xfail - base_xfail:+d})")
    base_xpass, curr_xpass = cmp.summary["xpassed"]
    if base_xpass or curr_xpass:
        p(f"  Xpassed:     {base_xpass} -> {curr_xpass} ({curr_xpass - base_xpass:+d})")

    if cmp.moved_files:
        p(f"\nMOVED TEST FILES ({len(cmp.moved_files)}):")
        for moved in cmp.moved_files:
            p(f"  {moved.old} -> {moved.new}: test cases {moved.cases}")
            for label, cases in (
                ("REGRESSION: lost", moved.lost),
                ("added", moved.added),
                ("changed", moved.changed),
            ):
                for case in cases or ():
                    p(f"    {label}: {case}")
            if moved.problems:
                p("    REGRESSION: a lost case cannot be ruled out. To compare the cases, fix:")
                for problem in moved.problems:
                    p(f"      {problem}")
        hidden = {
            t: change
            for t, change in (cmp.raw.transitions if cmp.raw else {}).items()
            if cmp.transitions.get(t) != change
        }
        if hidden:
            p("  Without this mapping:")
            for t, (base_s, curr_s) in hidden.items():
                p(f"    {t}: {base_s} -> {curr_s}")

    if cmp.new_failures:
        p(f"\nNEW FAILURES ({len(cmp.new_failures)}):")
        for t in cmp.new_failures:
            base_s, curr_s = cmp.transitions.get(t, ("absent", "?"))
            p(f"  REGRESSION: {t}: {base_s} -> {curr_s}")

    if cmp.lost_coverage:
        p(f"\nLOST COVERAGE ({len(cmp.lost_coverage)} previously-exercised target(s) now absent):")
        for t in cmp.lost_coverage:
            base_s, _ = cmp.transitions.get(t, ("?", "absent"))
            p(f"  REGRESSION: {t}: {base_s} -> absent")

    if cmp.new_failing_tests:
        p(f"\nNEW FAILING TESTS ({len(cmp.new_failing_tests)}):")
        for name in cmp.new_failing_tests:
            p(f"  REGRESSION: {name}")

    if cmp.newly_crashing_tests:
        p(f"\nFAILING TESTS THAT CRASH OR HANG NOW ({len(cmp.newly_crashing_tests)}):")
        for name in cmp.newly_crashing_tests:
            p(f"  REGRESSION: {name}")

    def list_cases(changes: tuple[CaseChange, ...], label: str = "") -> None:
        shown = changes if verbose else changes[:SHOWN_CASES]
        for change in shown:
            least = "at least " if change.after == NOT_PASSED else ""
            if change.named or (change.number == 1 and change.after and not least):
                name = change.name
            else:
                name = f"{change.name}: {least}{change.number} test(s), names not known"
            if change.perhaps_twice:
                name += (
                    f"; {change.perhaps_twice} of them can be a test that counted twice "
                    "because it crashed"
                )
            before, after = outcome_word(change.before), outcome_word(change.after)
            told = f": {before} -> {after}" if after else f" ({before} before)" if before else ""
            p(f"  {label}{name}{told}")
        if left := total(changes) - total(shown):
            p(f"  ... and {left} more; --verbose shows all")

    if worse := cmp.cases.no_longer_passing:
        p(f"\nNO LONGER PASSING ({total(worse)}):")
        list_cases(worse, "REGRESSION: ")

    if missing := cmp.cases.missing:
        p(f"\nTESTS WITHOUT A RESULT NOW ({total(missing)}; renamed, removed or not run):")
        list_cases(missing)

    if vanished := cmp.vanished_failing_files:
        p(f"\nFAILING FILES WITHOUT A RESULT NOW ({len(vanished)}):")
        for t in vanished:
            p(f"  {t}: {cmp.transitions[t][0]} -> absent")

    if unclear := cmp.cases.earlier_result_unknown:
        p(f"\nA DEVIATION OR SKIPPED NOW, EARLIER RESULT NOT KNOWN ({total(unclear)}):")
        list_cases(unclear)

    if fail_increase:
        p(f"\nFAILURE COUNT INCREASED: {base_fail} -> {curr_fail} ({curr_fail - base_fail:+d})")

    if crash_increase:
        p(
            f"\nCRASH/TIMEOUT COUNT INCREASED: {base_crash} -> {curr_crash} "
            f"({curr_crash - base_crash:+d})"
        )

    if child_increase:
        p(
            f"\nCRASHES/TIMEOUTS IN PROBES INCREASED: {base_child} -> {curr_child} "
            f"({curr_child - base_child:+d})"
        )

    _tell_what_fails_no_more(cmp, p, list_cases)

    if first := cmp.cases.newly_xfailed:
        p(f"\nA DEVIATION NOW, SKIPPED OR ABSENT BEFORE ({total(first)}):")
        list_cases(first)

    if cmp.new_skips:
        p(f"\nNEW SKIPS ({len(cmp.new_skips)}):")
        for t in cmp.new_skips:
            base_s, curr_s = cmp.transitions.get(t, ("absent", "?"))
            p(f"  {t}: {base_s} -> {curr_s}")

    others = [change for change in cmp.status_changes if change[0] not in vanished]
    if verbose and others:
        p(f"\nOTHER CHANGES ({len(others)}):")
        for t, old, new in others:
            p(f"  {t}: {old} -> {new}")

    if cmp.unknown_statuses:
        p(f"\nUNKNOWN STATUSES ({len(cmp.unknown_statuses)}):")
        for t, s in cmp.unknown_statuses:
            p(f"  {t}: {s}")

    unnamed = cmp.cases.names_unknown
    said = "NOTE: the names of the passed tests of"
    if unnamed and cmp.cases.one_log:
        p(f"\n{said} both runs are not known: {unnamed['baseline']}.")
        p("      Each run writes its own report.jsonl next to its results: use a folder for each")
        p("      run. The report of the earlier run is lost here. Without the names of the tests")
        p("      only numbers are compared. A test that another one replaced is then not")
    elif unnamed:
        p()
        for side_name, problem in unnamed.items():
            p(f"{said} the {side_name} run are not known: {problem}.")
        p("      They come from the report.jsonl of that run, next to its results.json. Without")
        p("      them only numbers are compared. A test that another one replaced is then not")
    if unnamed:
        p("      noticed, or counts as no longer passing if the other one does not pass.")

    incomplete = [
        (name, side)
        for name, side in (("baseline", base_side), ("current", curr_side))
        if side.incomplete
    ]
    if incomplete:
        p()
    for name, side in incomplete:
        what = ", ".join(side.missing) or "the number of missing tests is not known"
        p(f"INCOMPLETE: {name} run: {what}")

    if cmp.has_regressions:
        reasons: list[str] = []
        if cmp.new_failures:
            reasons.append(f"{len(cmp.new_failures)} new failure(s)")
        if cmp.lost_coverage:
            reasons.append(f"{len(cmp.lost_coverage)} lost-coverage target(s)")
        if cmp.new_failing_tests:
            reasons.append(f"{len(cmp.new_failing_tests)} new failing test(s)")
        if cmp.newly_crashing_tests:
            reasons.append(f"{len(cmp.newly_crashing_tests)} failing test(s) with a new crash")
        if worse:
            reasons.append(f"{total(worse)} test(s) no longer passing")
        if fail_increase:
            reasons.append(f"failures +{curr_fail - base_fail}")
        if crash_increase:
            reasons.append(f"crashes/timeouts +{curr_crash - base_crash}")
        if child_increase:
            reasons.append(f"crashes/timeouts in probes +{curr_child - base_child}")
        if cmp.unknown_statuses:
            reasons.append(f"{len(cmp.unknown_statuses)} unknown status(es)")
        if lost_cases := sum(len(moved.lost or ()) for moved in cmp.moved_files):
            reasons.append(f"{lost_cases} lost case record(s) in moved files")
        if unknown := sum(moved.cases == "unknown" for moved in cmp.moved_files):
            reasons.append(f"{unknown} moved file(s) with unknown test cases")
        p(f"\nRESULT: REGRESSIONS DETECTED ({', '.join(reasons)})")
    else:
        up_to = "UP TO " if any(change.perhaps_twice for change in missing) else ""
        gone = [
            f"{up_to if what == 'test(s)' else ''}{number} {what}"
            for number, what in (
                (total(missing), "test(s)"),
                (len(vanished), "failing file(s)"),
            )
            if number
        ]
        verdict = (
            f"NO RESULT NOW FOR {' AND '.join(gone)} OF THE BASELINE, otherwise nothing got worse"
            if gone
            else "NO REGRESSIONS"
        )
        if unclear:
            verdict += f" (earlier result of {total(unclear)} test(s) not known)"
        p(f"\nRESULT: {verdict}" + (" (incomplete run)" if incomplete else ""))

    return buf.getvalue()


def render_json(
    cmp: ResultsComparison,
    *,
    base_map: dict[str, str],
    curr_map: dict[str, str],
    base_side: ResultsSideInfo,
    curr_side: ResultsSideInfo,
    evidence: Mapping[str, Any] | None = None,
) -> str:
    """Render the machine-readable comparison report as a JSON string.

    Field populations follow the issue text as locked by the 039 Task-0
    admission (see ``docs/integration-contract.md`` "Results comparison",
    which owns the schema): ``new_failures``/``fixed``/``lost``/``added``
    are the issue populations, NOT renames of the code buckets -- a
    ``regressions`` verdict CAN coexist with an empty ``new_failures``
    (skip->fail, unknown-only, count-only), so consumers MUST branch on
    ``verdict`` (+ exit code), never on list emptiness. ``transitions``
    extends the code transition keys with the added/lost sets: the
    current-only literal-``"absent"`` status is invisible to the code
    buckets (equality short-circuit) yet must surface here with a null
    baseline, structurally distinct from the status STRING ``"absent"``.
    ``moved_files`` and ``raw`` exist only when a file moved: the other fields
    use the new name of a file with known cases, and ``raw`` has the unmapped facts.
    ``evidence`` is the block of ``--require-complete``, absent without that option.
    """
    common = sorted(set(base_map) & set(curr_map))
    new_failures = [
        target
        for target in common
        if status_class(base_map[target]) == "pass" and status_class(curr_map[target]) == "failure"
    ]
    fixed = [
        target
        for target in common
        if status_class(base_map[target]) == "failure" and status_class(curr_map[target]) == "pass"
    ]
    lost = sorted(set(base_map) - set(curr_map))
    added = sorted(set(curr_map) - set(base_map))
    counts = {
        metric: {"baseline": base, "current": curr, "delta": curr - base}
        for metric, (base, curr) in cmp.summary.items()
    }
    transitions = {
        target: {"baseline": base_map.get(target), "current": curr_map.get(target)}
        for target in sorted(set(cmp.transitions) | set(added) | set(lost))
    }
    payload: dict[str, Any] = {
        "verdict": "regressions" if cmp.has_regressions else "no-regressions",
        "new_failures": new_failures,
        "fixed": fixed,
        "lost": lost,
        "added": added,
        "counts": counts,
        "incomplete": base_side.incomplete or curr_side.incomplete,
        "incomplete_by_side": {
            "baseline": base_side.incomplete,
            "current": curr_side.incomplete,
        },
        "tool_version": {
            "baseline": base_side.tool_version,
            "current": curr_side.tool_version,
        },
        "unknown_statuses": [
            {"target": target, "status": status} for target, status in cmp.unknown_statuses
        ],
        "transitions": transitions,
    }
    if cmp.new_failing_tests:
        payload["new_failing_tests"] = list(cmp.new_failing_tests)
    if cmp.newly_crashing_tests:
        payload["newly_crashing_tests"] = list(cmp.newly_crashing_tests)
    if worse := cmp.cases.no_longer_passing:
        payload["no_longer_passing"] = [
            {"target": c.name, "number": c.number, "baseline": c.before, "current": c.after}
            for c in worse
        ]
    if better := cmp.cases.no_longer_failing:
        payload["no_longer_failing"] = [
            {"target": c.name, "number": c.number, "baseline": c.before, "current": c.after}
            for c in better
        ]
    if first := cmp.cases.newly_xfailed:
        payload["newly_xfailed"] = [
            {"target": c.name, "number": c.number, "baseline": c.before or None} for c in first
        ]
    if missing := cmp.cases.missing:
        payload["missing_tests"] = [
            {
                "target": c.name,
                "number": c.number,
                "baseline": c.before or None,
                **({"perhaps_counted_twice": c.perhaps_twice} if c.perhaps_twice else {}),
            }
            for c in missing
        ]
    if unclear := cmp.cases.earlier_result_unknown:
        payload["earlier_result_unknown"] = [
            {"target": c.name, "current": c.after} for c in unclear
        ]
    if cmp.cases.names_unknown:
        payload["passed_names_unknown"] = dict(cmp.cases.names_unknown)
    if cmp.raw is not None:
        payload["moved_files"] = [
            {
                "old": moved.old,
                "new": moved.new,
                "cases": moved.cases,
                "lost": moved.lost,
                "added": moved.added,
                "changed": moved.changed,
                "problems": moved.problems,
            }
            for moved in cmp.moved_files
        ]
        payload["raw"] = {
            "verdict": "regressions" if cmp.raw.has_regressions else "no-regressions",
            "transitions": {
                target: {
                    "baseline": None if base == "absent" else base,
                    "current": None if curr == "absent" else curr,
                }
                for target, (base, curr) in cmp.raw.transitions.items()
            },
        }
    if evidence is not None:
        payload["evidence"] = dict(evidence)
    return json.dumps(payload, indent=2)
