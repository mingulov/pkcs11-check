"""Which tests stopped working between two results files, by name where one is known.

A ``results.json`` names every test that did not pass, but gives only the number
of the tests that passed. Their names are in the ``report.jsonl`` next to it. That
log is used for a file only when it agrees with the results. Otherwise the numbers
have to do, and the comparison says that the names are not known.
"""

from __future__ import annotations

import functools
from collections import Counter
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pkcs11_check.core._jsonl_extract import extract_run_ids_from_jsonl
from pkcs11_check.core.report_log import (
    has_outcome,
    iter_report_log_records,
    logical_test_vote,
    map_report_record_outcome,
    outcome_is_higher,
)
from pkcs11_check.core.run_metrics import unit_has_no_test
from pkcs11_check.provenance import known_run_ids, same_runs

_FAILING = ("failed", "error", "crashed", "timeout")
#: No failure, but the test did not do what a passed test does.
_WORSE_THAN_PASSED = ("xfailed", "skipped")
#: The runner gave these up; they have no result.
_NOT_RUN = "crash_limited"
#: ``after`` of tests that were only counted.
NOT_PASSED = "xfailed or skipped"


@dataclass(frozen=True)
class CaseChange:
    """One test, or ``number`` tests of one file whose names are not known."""

    name: str
    before: str
    after: str
    number: int = 1
    """Of a file: how many tests at least, if ``after`` is :data:`NOT_PASSED`."""
    perhaps_twice: int = 0
    """How many of a ``number`` can be one test that the runner counted twice."""

    @property
    def named(self) -> bool:
        return "::" in self.name


@dataclass(frozen=True)
class CaseChanges:
    """What the tests say that the status of their files does not."""

    no_longer_passing: tuple[CaseChange, ...] = ()
    """Passed before, xfailed or skipped now. A test that fails now is not listed.

    A test has a name here only if its earlier result is known.
    """
    missing: tuple[CaseChange, ...] = ()
    """In the baseline, without a result now, in a file that both runs have."""
    earlier_result_unknown: tuple[CaseChange, ...] = ()
    """Xfailed or skipped now; the baseline does not tell what they were before."""
    names_unknown: Mapping[str, str] = field(default_factory=dict)
    """Side to the reason why its passed tests have no names."""
    one_log: bool = False
    """Both results lie in one folder, so the later run replaced the report of the other one."""
    missing_files: tuple[str, ...] = ()
    """Files with a test in the baseline that the current run does not have."""
    unnamed_files: Mapping[str, tuple[str, ...]] = field(default_factory=dict)
    """Side to the files of both runs in which a test of that side has no name."""
    compared_by_number: tuple[str, ...] = ()
    """Files of both runs that one of them skipped before it started: no test has a name."""
    fewer_by_number: tuple[CaseChange, ...] = ()
    """Those of them with a lower number of tests now, unless ``missing`` has the file already."""
    other_run: Mapping[str, str] = field(default_factory=dict)
    """Side to its log, when that log is of another run than the results."""
    run_not_proven: Mapping[str, str] = field(default_factory=dict)
    """Side to the reason why nobody knows that the log it used is of the same run."""
    no_longer_failing: tuple[CaseChange, ...] = ()
    """Failed, crashed or xfailed before, and has a better result or is skipped now."""
    newly_xfailed: tuple[CaseChange, ...] = ()
    """Xfailed now, and skipped or not in the baseline before."""
    newly_failing: tuple[CaseChange, ...] = ()
    """Fails or crashes now, and did not before. ``before`` is empty for a test that was absent."""


@dataclass
class _File:
    counts: Counter[str] = field(default_factory=Counter)
    counted: bool = True
    named: dict[str, str] = field(default_factory=dict)
    """Tests with a name and an outcome; the passed ones only if ``passed_named``."""
    passed_named: bool = False

    def number(self, *outcomes: str) -> int:
        return sum(self.counts[outcome] for outcome in outcomes)

    @property
    def total(self) -> int:
        return self.counts.total() - self.counts[_NOT_RUN]

    def unnamed(self, *outcomes: str) -> int:
        named = sum(outcome in outcomes for outcome in self.named.values())
        return max(0, self.number(*outcomes) - named)

    @property
    def all_named(self) -> bool:
        return self.passed_named and len(self.named) >= self.total

    def before(self, case: str) -> str:
        """The result of a test in this file; empty if it has none, ``unknown`` if nobody knows."""
        if case in self.named or self.all_named:
            return self.named.get(case, "")
        others = [outcome for outcome in self.counts if outcome not in ("skipped", _NOT_RUN)]
        # A test that was skipped with its whole file has no name.
        return "skipped" if self.passed_named and not self.unnamed(*others) else "unknown"

    @property
    def only_a_number(self) -> bool:
        """Whether the file was skipped before it started: nothing ran, and no test is named."""
        return (
            self.counted
            and not self.named
            and self.total > 0
            and self.number("skipped") == self.total
        )


def log_is_of_this_run(data: Mapping[str, Any], log: Path) -> bool | None:
    """Whether a report log is of the same run as the results; None if they do not say it."""
    if not known_run_ids(data.get("run_ids")):
        return None
    try:
        return same_runs(data, extract_run_ids_from_jsonl(log))
    except OSError:
        return None  # The reader of the log says why.


def _skipped_without_a_test(unit: Mapping[str, Any]) -> bool:
    """Whether a file was skipped before it started and had no test: its vectors are not there."""
    reasons = unit.get("skip_reasons")
    return (
        unit.get("file_skip") is True
        and unit.get("status") == "passed"
        and isinstance(reasons, Mapping)
        and bool(reasons)
        and all(number == 0 for number in reasons.values())
    )


def with_known_files(
    normalize: Callable[[str], str], units: Iterable[Mapping[str, Any]]
) -> Callable[[str], str]:
    """Give a test the path that the results have for its file.

    Pytest names a test from its own root, which can be ``/`` or a folder in between, while a
    target has the path that the user gave. So one of the two paths is the end of the other.
    The files of pkcs11-check itself have one name in both.
    """
    targets = {normalize(str(unit.get("target", ""))).partition("::")[0] for unit in units}
    known = {f"/{name.replace('\\', '/').strip('/')}": name for name in targets if name}

    @functools.cache
    def file_of(name: str) -> str:
        path = f"/{name.replace('\\', '/').strip('/')}"
        if name in targets:
            return name
        if ends := [each for each in known if path.endswith(each)]:
            return known[max(ends, key=len)]
        longer = [each for each in known if each.endswith(path)]
        return known[longer[0]] if len(longer) == 1 else name

    def named(nodeid: str) -> str:
        file, sep, test = normalize(nodeid).partition("::")
        return file_of(file) + sep + test if file else nodeid

    return named


class CaseSide:
    """The tests of one results file, for each test file."""

    def __init__(self, data: Mapping[str, Any], results: Path, normalize: Callable[[str], str]):
        self.files: dict[str, _File] = {}
        self.problem = ""
        self._normalize = with_known_files(normalize, data.get("units", []))
        self.log = results.with_name("report.jsonl")
        self.same_run = log_is_of_this_run(data, self.log)
        self.log_used = False
        self._has_id = bool(known_run_ids(data.get("run_ids")))
        for unit in data.get("units", []):
            if unit_has_no_test(unit):
                continue
            name = self._normalize(str(unit.get("target", ""))).partition("::")[0]
            file = self.files.setdefault(name, _File())
            counts = unit.get("counts")
            if isinstance(counts, Mapping):
                file.counts.update({k: v for k, v in counts.items() if type(v) is int})
            elif unit.get("status") != "empty" and not _skipped_without_a_test(unit):
                file.counted = False
            for test in unit.get("tests") or ():
                self._name(file, test.get("nodeid"), str(test.get("outcome", "")))
            skipped = unit.get("_logical_skip_reasons")
            for nodeid in skipped if isinstance(skipped, Mapping) else ():
                self._name(file, nodeid, "skipped")

    @property
    def not_proven(self) -> str:
        """Why it is not known that the log is of this run, or an empty string."""
        if not self.log_used or self.same_run is not None:
            return ""
        return f"no run ID in {self.log if self._has_id else 'the results'}"

    def _name(self, file: _File, nodeid: object, outcome: str) -> None:
        name = self._normalize(str(nodeid or ""))
        if name and outcome_is_higher(outcome, file.named.get(name)):
            file.named[name] = outcome

    def read_names(self, files: Collection[str]) -> None:
        """Name the passed tests of ``files`` from the report log, if it fits the results.

        So are the skipped tests of a file in which none passed. The results of a run can
        have their names or only their number, so a log without them is no problem.
        """
        needed = {name for name in files if self.files[name].counts["passed"]}
        found: dict[str, dict[str, str]] = {}
        for name in files:
            self.files[name].passed_named = name not in needed
            if name in needed or self.files[name].unnamed("skipped"):
                found[name] = {}
        if not found:
            return
        if self.same_run is False:
            if needed:
                self.problem = f"{self.log} is of another run than the results"
            return
        problems: list[str] = []
        try:
            for record in iter_report_log_records(
                self.log,
                on_open_error=lambda exc: problems.append(
                    "not found" if isinstance(exc, FileNotFoundError) else f"cannot be read: {exc}"
                ),
                on_invalid=lambda: problems.append("has damaged lines"),
            ):
                if record.get("$report_type") != "TestReport":
                    continue
                nodeid = self._normalize(str(record.get("nodeid", "")))
                cases = found.get(nodeid.partition("::")[0])
                if cases is not None and not has_outcome(record):
                    problems.append("has a test without an outcome")
                vote = logical_test_vote(record.get("when"), map_report_record_outcome(record))
                if cases is None or vote is None:
                    continue
                if outcome_is_higher(vote, cases.get(nodeid)):
                    cases[nodeid] = vote
        except OSError as exc:
            problems.append(f"cannot be read: {exc}")
        if problems:
            if needed:
                self.problem = f"{self.log} {problems[0]}"
            return
        self.log_used = bool(needed)
        for name, cases in found.items():
            file = self.files[name]
            extra = {case: vote for case, vote in cases.items() if case not in file.named}
            passed = sum(vote == "passed" for vote in extra.values())
            # The runner itself adds crashes, hangs and errors to what the log has.
            same = all(
                cases.get(case) == outcome
                for case, outcome in file.named.items()
                if outcome in (*_WORSE_THAN_PASSED, "xpassed", "failed")
            )
            # A test that crashes in its teardown counts with its own result and as a crash.
            twice = Counter(
                vote
                for case, vote in cases.items()
                if file.named.get(case) in ("crashed", "timeout")
            )
            if (
                same
                and file.counts["passed"] in (passed, passed + twice["passed"])
                and all(vote in ("passed", "skipped") for vote in extra.values())
            ):
                file.named.update(extra)
                file.passed_named = True
                self.log_used = self.log_used or bool(extra)
                once = Counter(file.named.values())
                for vote, number in twice.items():
                    more = max(0, file.counts[vote] - once[vote])
                    file.counts[vote] -= min(number, more)
            elif name in needed:
                self.problem = self.problem or (
                    f"{self.log} does not agree with the results of {name}"
                )


def _compare_file(
    name: str, base: _File, curr: _File
) -> tuple[list[CaseChange], list[CaseChange], list[CaseChange]]:
    """The tests that no longer pass, are missing, or have no known earlier result."""
    gone = [case for case in base.named if case not in curr.named]
    # A file that is skipped before it starts has only a number of tests.
    skipped_unnamed = curr.unnamed("skipped")
    worse: list[CaseChange] = []
    unknown: list[CaseChange] = []
    for case, outcome in curr.named.items():
        if outcome not in _WORSE_THAN_PASSED:
            continue
        before = base.named.get(case, "" if base.passed_named else "unknown")
        if before == "passed":
            worse.append(CaseChange(case, "passed", outcome))
        elif before == "unknown":
            unknown.append(CaseChange(case, "unknown", outcome))
    if base.passed_named and curr.all_named:
        return worse, [CaseChange(case, base.named[case], "") for case in gone], unknown

    if base.all_named and curr.passed_named and len(gone) <= skipped_unnamed:
        worse += [
            CaseChange(case, "passed", "skipped") for case in gone if base.named[case] == "passed"
        ]
        return worse, [], unknown

    # Only numbers are left. A new test can be xfailed or skipped from the start, and
    # so can one that had another result without a name.
    fewer = max(0, base.total - curr.total)
    twice = 0 if base.passed_named else min(fewer, base.number("crashed", "timeout"))
    missing = [CaseChange(name, "", "", fewer, twice)] if fewer else []
    if base.passed_named and not curr.unnamed(*_WORSE_THAN_PASSED, *_FAILING):
        return worse, missing, unknown
    excused = max(0, curr.total - base.total) + base.unnamed(*_WORSE_THAN_PASSED, *_FAILING)
    lost = (
        base.counts["passed"]
        - curr.counts["passed"]
        - fewer
        - sum(
            max(0, curr.number(*group) - base.number(*group)) for group in (_FAILING, ("xpassed",))
        )
    )
    # At least so many of the unknown ones passed, but nobody can say which.
    candidates = len(unknown) + curr.unnamed(*_WORSE_THAN_PASSED)
    more = min(max(lost, len(unknown) - excused) - len(worse), candidates)
    if more > 0:
        worse.append(CaseChange(name, "passed", NOT_PASSED, more))
    return worse, missing, unknown


def _better(base: _File, curr: _File) -> Iterator[CaseChange]:
    """The tests that no longer fail. Those that passed have a name only with the report log."""
    for case, before in base.named.items():
        after = curr.named.get(case)
        if after in ("passed", *_WORSE_THAN_PASSED) and (
            before in _FAILING or (before == "xfailed" and after != before)
        ):
            yield CaseChange(case, before, after)


def _first_xfails(base: _File, curr: _File) -> Iterator[CaseChange]:
    """The xfailed tests that did not run before, for example of a new mechanism."""
    for case, outcome in curr.named.items():
        before = base.named.get(case, "" if base.all_named else "unknown")
        if outcome == "xfailed" and before in ("", "skipped"):
            yield CaseChange(case, before, "")


def _newly_failing(base: _File, curr: _File) -> Iterator[CaseChange]:
    """The tests that began to fail. One can be a failure that had no name before."""
    if base.unnamed(*_FAILING):
        return
    for case, outcome in curr.named.items():
        if outcome in _FAILING and (before := base.before(case)) not in _FAILING:
            yield CaseChange(case, before, outcome)


def _whole_run(data: Mapping[str, Any]) -> _File:
    """The totals of a run as if they were one file."""
    summary = data.get("summary", {})
    keys = (*_FAILING, *_WORSE_THAN_PASSED, "xpassed", "passed", _NOT_RUN)
    counts = Counter({key: int(summary.get(key, 0)) for key in keys})
    counts["other"] = max(0, int(summary.get("total", 0)) - counts.total())
    return _File(counts)


def compare_cases(
    base_data: Mapping[str, Any],
    curr_data: Mapping[str, Any],
    base: CaseSide,
    curr: CaseSide,
) -> CaseChanges:
    """Compare the tests in the files that both sides have."""
    common = sorted(base.files.keys() & curr.files.keys())
    counted = [name for name in common if base.files[name].counted and curr.files[name].counted]
    one_log = base.log == curr.log and base.log.is_file() and base_data != curr_data
    if one_log:
        base.problem = curr.problem = f"{base.log} cannot belong to both results"
    else:
        for side in (base, curr):
            side.read_names(counted)
    worse: list[CaseChange] = []
    missing: list[CaseChange] = []
    unknown: list[CaseChange] = []
    for name in counted:
        for found, more in zip(
            (worse, missing, unknown),
            _compare_file(name, base.files[name], curr.files[name]),
            strict=True,
        ):
            found.extend(more)
    pairs = [(base.files[name], curr.files[name]) for name in counted]
    # A file that the baseline does not have: each of its tests was absent.
    nothing = _File(passed_named=True)
    added = [(nothing, file) for name, file in curr.files.items() if name not in base.files]
    if len(counted) < len(common):
        for side in (base, curr):
            side.problem = side.problem or "the results have files without test counts"
        if not worse and base.files.keys() <= curr.files.keys():
            # Only the totals of the run are left to compare.
            more_worse, more_missing, _ = _compare_file(
                "all files", _whole_run(base_data), _whole_run(curr_data)
            )
            worse += more_worse
            missing = missing or more_missing
    by_number = tuple(
        name for name in common if base.files[name].only_a_number or curr.files[name].only_a_number
    )
    said = {change.name.partition("::")[0] for change in missing}
    return CaseChanges(
        tuple(worse),
        tuple(missing),
        tuple(unknown),
        {
            label: side.problem
            for label, side in (("baseline", base), ("current", curr))
            if side.problem
        },
        one_log,
        missing_files=tuple(
            name
            for name in sorted(base.files.keys() - curr.files.keys())
            if base.files[name].total or not base.files[name].counted
        ),
        unnamed_files={
            label: files
            for label, side in (("baseline", base), ("current", curr))
            if (
                files := tuple(
                    name
                    for name in common
                    if not (file := side.files[name]).all_named and not file.only_a_number
                )
            )
        },
        compared_by_number=by_number,
        other_run={
            label: str(side.log)
            for label, side in (("baseline", base), ("current", curr))
            if side.same_run is False
        },
        run_not_proven={
            label: side.not_proven
            for label, side in (("baseline", base), ("current", curr))
            if side.not_proven
        },
        no_longer_failing=tuple(change for pair in pairs for change in _better(*pair)),
        newly_xfailed=tuple(change for pair in (*pairs, *added) for change in _first_xfails(*pair)),
        newly_failing=tuple(
            change for pair in (*pairs, *added) for change in _newly_failing(*pair)
        ),
        fewer_by_number=tuple(
            CaseChange(name, "", "", fewer)
            for name in by_number
            if name not in said and (fewer := base.files[name].total - curr.files[name].total) > 0
        ),
    )


def total(changes: Iterable[CaseChange]) -> int:
    return sum(change.number for change in changes)
