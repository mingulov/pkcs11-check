"""Read the folder of one run: its results, what happened to each test, and its profile."""

from __future__ import annotations

import functools
import json
import re
import sys
from collections import Counter
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from pkcs11_check.core._compare_cases import log_is_of_this_run
from pkcs11_check.core.compare_results import normalize_target
from pkcs11_check.core.counters_schema import TEST_ENTRY_PROPERTY
from pkcs11_check.core.report_log import (
    has_outcome,
    iter_report_log_records,
    logical_test_vote,
    map_report_record_outcome,
    outcome_is_higher,
    user_property,
)
from pkcs11_check.core.run_metrics import RESULT_OUTCOME_KEYS
from pkcs11_check.report.page.measured import Ending, operation_of, read_profile
from pkcs11_check.report.page.text import count
from pkcs11_check.report.sanitize import finding_text

#: The outcomes that a report has to explain.
BAD = frozenset({"failed", "error", "crashed", "timeout"})
NO_LOG = "report.jsonl is missing, so the page has only the numbers"
_OTHER_LOG = "report.jsonl is from another run and was not used"
_NUMBER = re.compile(r"0x[0-9a-fA-F]{1,16}")
#: Mechanisms by number, each with the flag of an operation that the module did with it.
Used = frozenset[tuple[int, str]]
_flag_of = functools.lru_cache(maxsize=256)(operation_of)


class NoRunError(ValueError):
    """The folder has no run in it that a page can be made from."""


@dataclass(slots=True)
class Case:
    """One test: its outcome, and for one that did not pass also what was found."""

    name: str
    outcome: str
    findings: list[dict[str, Any]] = field(default_factory=list)
    text: str = ""
    #: What the module accepted in this test, as the call counters saw it.
    used: Used = frozenset()


@dataclass
class Run:
    """Everything that a page tells about one run."""

    folder: Path
    results: dict[str, Any]
    cases: dict[str, Case]
    profile: dict[str, Any] | None
    #: What is wrong with the results and their log. A number may be missing because of it.
    problems: list[str]
    #: How the profile ended, or None without one.
    ending: Ending | None = None

    @property
    def lost_workers(self) -> list[dict[str, Any]]:
        """Workers whose token went away while the tests ran."""
        return [as_dict(one) for one in as_list(self.results.get("lost_targets"))]

    @property
    def unconfirmed(self) -> frozenset[str]:
        """The test files of these workers that nobody can trust."""
        files = (one for lost in self.lost_workers for one in files_of(lost))
        return frozenset(files)

    @property
    def has_names(self) -> bool:
        """Whether each test has its name. Without a log only the failed ones have one."""
        return not {NO_LOG, _OTHER_LOG} & set(self.problems)

    @property
    def summary(self) -> dict[str, int]:
        given = as_dict(self.results.get("summary"))
        return {key: value for key, value in given.items() if type(value) is int}

    @property
    def provenance(self) -> dict[str, Any]:
        return _provenance(self.results)

    @property
    def version(self) -> str | None:
        found = as_dict(self.provenance.get("framework")).get("version")
        return found if isinstance(found, str) else None

    def number(self, *outcomes: str) -> int:
        return sum(self.summary.get(outcome, 0) for outcome in outcomes)


def as_dict(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def as_list(value: object) -> list[Any]:
    return value if isinstance(value, list) else []


def _provenance(results: Mapping[str, Any]) -> dict[str, Any]:
    given = as_dict(results.get("provenance"))
    return as_dict(given.get("known_provenance")) or given


def files_of(lost: Mapping[str, Any]) -> list[str]:
    units = as_list(lost.get("unconfirmed_units"))
    return list(dict.fromkeys(normalize_target(str(one)).partition("::")[0] for one in units))


def _results(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except FileNotFoundError:
        raise NoRunError(f"{path.parent} has no results.json") from None
    except (OSError, ValueError, RecursionError) as exc:
        raise NoRunError(f"{path} cannot be read ({type(exc).__name__})") from exc
    if not isinstance(data, dict) or data.get("tool") != "pkcs11-check":
        raise NoRunError(f"{path} is not from pkcs11-check")
    # A part of another form is a missing part, here and for each reader of the results.
    for part in ("summary", "provenance", "coverage", "run"):
        data[part] = as_dict(data.get(part))
    data["units"] = as_list(data.get("units"))
    return data


def reason_of(record: Mapping[str, Any]) -> str:
    """The reason of a skip or of a deviation, or the last words of a failure."""
    known = record.get("wasxfail")
    if isinstance(known, str) and known:
        return known.removeprefix("reason: ")
    long = record.get("longrepr")
    if isinstance(long, (list, tuple)) and len(long) == 3:
        return str(long[2]).removeprefix("Skipped: ")
    crash = as_dict(as_dict(long).get("reprcrash")).get("message")
    return str(crash if crash is not None else long or "")


def findings_of(record: dict[str, Any]) -> list[dict[str, Any]]:
    """The records of a test that say why it did not pass."""
    given = as_list(user_property(record, "pkcs11_classification"))
    return [one for one in given if as_dict(one).get("outcome") in ("fail", "xfail")]


def _used(record: dict[str, Any]) -> Iterator[tuple[int, str]]:
    """The mechanisms that the module accepted for an operation in the test itself."""
    counters = as_dict(user_property(record, TEST_ENTRY_PROPERTY))
    for module in as_dict(counters.get("by_module")).values():
        calls = as_dict(as_dict(as_dict(module).get("buckets")).get("test")).get("by_fn")
        for function, call in as_dict(calls).items():
            flag = _flag_of(function)
            for number, one in as_dict(as_dict(call).get("by_mechanism")).items():
                worked = "0" in as_dict(as_dict(one).get("by_rv"))
                if flag and worked and _NUMBER.fullmatch(number):
                    yield int(number, 16), flag


def _cases(log: Path, problems: list[str]) -> dict[str, Case]:
    """The outcome of each test. The worst try of a test counts, as in the results."""
    found: dict[str, Case] = {}
    # Many tests use the same mechanisms, and several runs have the same tests and reasons.
    known: dict[Used, Used] = {}
    damaged = 0

    def broken() -> None:
        nonlocal damaged
        damaged += 1

    try:
        for record in iter_report_log_records(log, on_invalid=broken):
            if record.get("$report_type") != "TestReport" or not has_outcome(record):
                continue
            name = sys.intern(normalize_target(str(record.get("nodeid", ""))))
            vote = logical_test_vote(record.get("when", "call"), map_report_record_outcome(record))
            case = found.get(name)
            if vote is None:
                if case is not None and (used := frozenset(_used(record))):
                    case.used = known.setdefault(used, used)
                continue
            if case is None:
                case = found[name] = Case(name, sys.intern(vote))
                case.text = "" if vote == "passed" else sys.intern(reason_of(record))
            elif outcome_is_higher(vote, case.outcome):
                case.outcome, case.text = vote, sys.intern(reason_of(record))
            if vote != "passed":
                case.findings += findings_of(record)
    except OSError as exc:
        problems.append(f"report.jsonl cannot be read ({type(exc).__name__})")
    if damaged:
        problems.append(f"report.jsonl has {damaged} damaged lines")
    return found


def _add_from_results(results: dict[str, Any], cases: dict[str, Case]) -> None:
    """Add the tests that left no record in the log: the process died, or the end went wrong."""
    for unit in as_list(results.get("units")):
        for test in map(as_dict, as_list(as_dict(unit).get("tests"))):
            outcome, name = test.get("outcome"), str(test.get("nodeid", ""))
            if outcome not in BAD:
                continue
            if test.get("lifecycle"):  # not a test: C_Finalize after the last one of a file
                name = f"{as_dict(unit).get('target', '')}::{name}"
            name = normalize_target(name)
            case = cases.get(name)
            if case is None or outcome_is_higher(outcome, case.outcome):
                cases[name] = Case(name, outcome, [], str(test.get("longrepr") or ""))


def _disagreement(results: dict[str, Any], log: dict[str, Case]) -> str:
    """Numbers that contradict each other: a file is damaged, or is of another run."""
    summary, files = (Counter[str]() for _ in range(2))
    for unit in (
        results["summary"],
        *(as_dict(as_dict(u).get("counts")) for u in results["units"]),
    ):
        numbers = {key: unit[key] for key in RESULT_OUTCOME_KEYS if type(unit.get(key)) is int}
        (summary if unit is results["summary"] else files).update(numbers)
    if summary.total() and not results["units"]:
        return "results.json has tests, but no test file"
    if files:  # An older version did not count the tests of each file.
        for key in RESULT_OUTCOME_KEYS:
            if summary[key] != files[key]:
                return (
                    f"results.json does not fit itself: {count(summary[key], 'test')} {key} "
                    f"in all, {files[key]} in its files"
                )
    seen = Counter(case.outcome for case in log.values())
    # A test can have two results: its own one and a crash after it, or a crash and a second try.
    twice = summary["crashed"] + summary["timeout"] + summary["error"]
    for key in ("passed", "failed", "xfailed", "xpassed"):
        if abs(summary[key] - seen[key]) > twice:
            one = count(seen[key], "test")
            return (
                f"report.jsonl does not fit results.json: {one} {key} in the one, "
                f"{summary[key]} in the other"
            )
    return ""


def _identity(results: Mapping[str, Any]) -> dict[str, str]:
    """What tells one module, or one build of it, from another. What is not known is left out."""
    module = as_dict(_provenance(results).get("module"))
    file = as_dict(module.get("file"))
    facts = {
        "file": file.get("basename"),
        "manufacturer": module.get("manufacturer_id"),
        "version": module.get("library_version"),
        "SHA-256": str(file.get("sha256") or "")[:12],
    }
    return {what: str(value) for what, value in facts.items() if value}


def _other_module(results: dict[str, Any], measured: Path) -> str:
    """Why the profile does not belong to the module of the tests, if both say what it was."""
    if not measured.is_file():
        return ""
    try:
        theirs = _identity(_results(measured))
    except NoRunError:
        return "the profile cannot be used, its results.json is damaged"
    for what, mine in _identity(results).items():
        if (other := theirs.get(what, mine)) != mine:
            return f"the profile is of another module: {what} {other}, and {mine} in the tests"
    return ""


def read_numbers(folder: Path) -> Run:
    """Only the numbers of a run, at once: its log can take many seconds."""
    return Run(folder, _results(folder / "results.json"), {}, None, [NO_LOG])


def read_run(folder: Path) -> Run:
    """Read a folder with ``results.json``, or raise :class:`NoRunError`.

    ``report.jsonl`` beside it tells about each test. A folder ``profile`` in it, or the folder
    itself, can have the measurement of the Provider Behavior Profile. Both can be missing.
    """
    if not (folder / "results.json").is_file() and (folder / "profile/results.json").is_file():
        folder = folder / "profile"
    results = _results(folder / "results.json")
    problems: list[str] = []
    cases: dict[str, Case] = {}
    log = folder / "report.jsonl"
    is_profile = (folder / "profile-selection.json").is_file()
    profile, ending = read_profile(folder if is_profile else folder / "profile")
    if not is_profile:
        if ending and (other := _other_module(results, folder / "profile" / "results.json")):
            profile, ending = None, Ending(problem=other)
        if not log.is_file():
            problems.append(NO_LOG)
        elif log_is_of_this_run(results, log) is False:
            problems.append(_OTHER_LOG)
        else:
            damage = len(problems)
            cases = _cases(log, problems)
            if len(problems) == damage and (why := _disagreement(results, cases)):
                problems.append(why)
        _add_from_results(results, cases)
    return Run(folder, results, cases, profile, problems, ending)


def with_skipped_files(run: Run, known: Iterable[str]) -> Run:
    """Name the tests of a file that was skipped before it started, from the tests of other runs.

    The run has only their number. Without names nobody sees that these passed elsewhere.
    """
    skipped = {
        normalize_target(str(unit.get("target"))): unit
        for unit in map(as_dict, run.results["units"])
        if unit.get("file_skip") is True
    }
    if not skipped:
        return run
    names: dict[str, list[str]] = {}
    for name in known:
        names.setdefault(name.partition("::")[0], []).append(name)
    cases = dict(run.cases)
    for file, unit in skipped.items():
        mine = names.get(file, [])
        if len(mine) <= as_dict(unit.get("counts")).get("skipped", 0):
            reason = next(iter(as_dict(unit.get("skip_reasons"))), "")
            cases |= {
                name: Case(name, "skipped", text=reason) for name in mine if name not in cases
            }
    return replace(run, cases=cases)


def text_of(case: Case) -> str:
    """One line that says what happened to a test."""
    for outcome in ("fail", "xfail"):
        for finding in case.findings:
            if finding.get("outcome") == outcome:
                return finding_text(finding)
    return case.text.strip().split("\n")[0]
