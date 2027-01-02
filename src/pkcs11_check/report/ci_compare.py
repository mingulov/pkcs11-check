"""A report beside an older one: whether they can be compared, and what is worse now.

What a change is decides ``core/compare_results.py``, for this page as for ``compare-results``.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, get_args

from pkcs11_check.core._compare_cases import total
from pkcs11_check.core.compare_results import (
    ResultsComparison,
    check_contract,
    compare_loaded,
    normalize_target,
    shape_problem,
)
from pkcs11_check.report.ci_files import saved_notes
from pkcs11_check.report.ci_request import Phase, PhaseStatus, Reference
from pkcs11_check.report.page.changes import gone_of
from pkcs11_check.report.page.compose import profile_gaps, tests_gaps
from pkcs11_check.report.page.facts import library_names, module_of, selection_of, selection_text
from pkcs11_check.report.page.run import BAD, NO_LOG, Run, as_dict, as_list, read_run

#: The version of a library behind its name: ``libsofthsm2.so.2.7.0``, ``libx.3.dylib``.
_FILE_VERSION = re.compile(r"(?<=\.so)(?:\.\d+)+$|(?:\.\d+)+(?=\.dylib$)")
#: The name that a build has if nobody gave it one. It says nothing about the build.
NO_NAME = "default"
_NAMELESS = "the older report"
_SHORTEST_SHA = 7
#: Conditions that each report has.
_KNOWN = ("module file", "pkcs11-check")
#: How much of a condition is in a reason. A list of test files can be long.
_LONGEST = 60


@dataclass(frozen=True)
class Report:
    """A run, and what ``pkcs11-check ci`` noted about it. An older report has no notes."""

    run: Run
    facts: Mapping[str, Any] = field(default_factory=dict)
    notes: Mapping[str, Any] = field(default_factory=dict)
    #: Why its ``ci.json`` cannot be used.
    damage: str = ""


@dataclass(frozen=True)
class Worse:
    """What got worse since the older report."""

    #: Each test that fails now, or that passed before and does not now -> what it was before.
    earlier: Mapping[str, str] = field(default_factory=dict)
    #: Tests that passed before and are skipped or xfailed now.
    lost: frozenset[str] = frozenset()
    #: Tests that are xfailed now and did not pass and were not xfailed before.
    deviates: frozenset[str] = frozenset()
    #: Passed tests less in files where no test has a name.
    unnamed: int = 0
    #: Tests and files of the older report that have no result now, and how many tests it are.
    vanished: tuple[str, ...] = ()
    vanished_tests: int = 0
    gone: tuple[str, ...] = ()


@dataclass(frozen=True)
class Older:
    """An older report that somebody asked for, compared or not."""

    name: str
    sha: str = ""
    report: Report | None = None
    #: Why it was not compared.
    reason: str = ""
    #: Why only a part was compared.
    limits: tuple[str, ...] = ()
    #: What can be different without a sign of it.
    unsure: tuple[str, ...] = ()
    worse: Worse = Worse()


def open_report(folder: Path) -> Report:
    """Read a saved report. ValueError says in one line why it cannot be used."""
    if folder.name == "results.json":
        folder = folder.parent
    path = folder / "results.json"
    try:
        if not path.is_file():  # A profile alone is no run of the tests.
            raise ValueError("there is no results.json")
        run = read_run(folder)
        if problem := shape_problem(run.results):
            raise ValueError(f"{path} is damaged: {problem}")
        check_contract([(path, run.results)])
    except ValueError as exc:
        # The folder is one of this machine, and the reader knows which report it is.
        words = str(exc).replace(str(path), "results.json").replace(str(folder), "the folder")
        raise ValueError(words) from exc
    notes, damage = saved_notes(folder, run.results)
    return Report(run, as_dict(notes.get("facts")), notes, damage)


def saved_phases(notes: Mapping[str, Any]) -> tuple[Phase, ...]:
    """The phases in a ``ci.json``."""
    found = []
    for one in map(as_dict, as_list(notes.get("phases"))):
        if one.get("status") in get_args(PhaseStatus):
            words = (str(one.get(key) or "") for key in ("message", "hint"))
            seconds = one.get("seconds")
            time = float(seconds) if isinstance(seconds, (int, float)) else 0.0
            found.append(Phase(str(one.get("name")), one["status"], time, *words))
    return tuple(found)


def unfinished(phases: Sequence[Phase]) -> list[str]:
    """The phases that did not get to their end, and why."""
    return [_words(one) for one in phases if one.status in ("failed", "interrupted")]


def _words(phase: Phase) -> str:
    return f"{phase.name}: {phase.message or phase.status}"


def gaps_of(report: Report, phases: Sequence[Phase], *, profile: bool = False) -> list[str]:
    """Each part of a run that has no result. ``profile``: whether it has to have one."""
    run = report.run
    found = unfinished(phases) + ([report.damage] if report.damage else []) + tests_gaps(run)
    if profile:
        found += [
            _words(one) for one in phases if one.name == "profile" and one.status == "skipped"
        ]
        found += profile_gaps(run)
        if run.ending is None and not any("profile: " in one for one in found):
            found.append("profile: it left no results")
    return found


def not_compared(wanted: Reference, why: str) -> Older:
    asked = wanted.sha or ""
    return Older(_called(wanted.name or _NAMELESS, asked), asked, reason=why)


def compare(now: Report, wanted: Reference, *, only_shown: bool = False) -> Older:
    """Compare with the older report. ``only_shown``: it decides nothing, so more is allowed."""
    if wanted.folder is None:
        return not_compared(wanted, wanted.missing or "there is no report")
    try:
        old = open_report(wanted.folder)
    except ValueError as exc:
        return not_compared(wanted, str(exc))
    name, asked = wanted.name or _NAMELESS, wanted.sha or ""
    sha = str(old.facts.get("sha") or "")
    name = _called(name, asked or sha)
    given, earlier = conditions(now), conditions(old)
    must_be_same = ["build", "module file"] if only_shown else list(given)
    family = now.facts.get("backend_family")
    if family and family == old.facts.get("backend_family") and not only_shown:
        must_be_same.remove("crypto library")
    reasons = _wrong_revision(sha, asked) + [
        f"{what} {_brief(earlier[what])} → {_brief(given[what])}"
        for what in must_be_same
        if given[what] and earlier[what] and given[what].casefold() != earlier[what].casefold()
    ]
    reasons += [one for one in old.run.problems if one != NO_LOG]
    if reasons:
        return Older(name, sha, old, reason=", ".join(reasons))
    unknown = [what for what in must_be_same if bool(given[what]) != bool(earlier[what])]
    # Each run knows these two, so one without them is not as `test` has made it.
    unknown += [what for what in _KNOWN if not given[what] and not earlier[what]]
    parts = [what for what in unknown if what in (*_KNOWN, "crypto library")]
    others = [what for what in unknown if what not in parts]
    worse = Worse() if only_shown else _worse(now.run, old.run)
    limits = _nobody_knows(parts) + _limits(now, old, name)
    if (number := worse.vanished_tests) > 0:
        limits.insert(0, f"{number} of its tests {'is' if number == 1 else 'are'} gone")
    return Older(name, sha, old, "", tuple(limits), tuple(_nobody_knows(others)), worse)


def _nobody_knows(unknown: list[str]) -> list[str]:
    return [f"nobody knows whether these are the same: {', '.join(unknown)}"] if unknown else []


def _limits(now: Report, old: Report, name: str) -> list[str]:
    """What one of both does not have, so that nobody can compare it."""
    found = [f"{name}: {gap}" for gap in gaps_of(old, saved_phases(old.notes)) if gap != NO_LOG]
    if NO_LOG in (*old.run.problems, *now.run.problems):
        found.append("a report.jsonl is missing, so most passed tests have no name")
    if not (module_of(now.run).mechanisms and module_of(old.run).mechanisms):
        found.append("nobody knows whether a mechanism is gone, because a list is missing")
    return found


def _brief(text: str) -> str:
    return text if len(text) <= _LONGEST else f"{text[: _LONGEST - 1]}…"


def _called(name: str, sha: str) -> str:
    short = sha[:_SHORTEST_SHA]
    return f"{name}@{short}" if short and short not in name else name


def _wrong_revision(sha: str, asked: str) -> list[str]:
    if not asked:
        return []
    if not sha:
        return ["the report does not say of which revision it is"]
    one, other = sha.lower(), asked.lower()
    fits = one.startswith(other) or other.startswith(one)
    if fits and min(len(one), len(other)) >= _SHORTEST_SHA:
        return []
    return [f"the report is of the revision {sha[:12]}"]


def conditions(report: Report) -> dict[str, str]:
    """What has to be the same in both, in words. What is not known is empty."""
    run, facts = report.run, report.facts
    chosen = as_dict(facts.get("selection"))
    module = as_dict(run.provenance.get("module"))
    file = as_dict(module.get("file")).get("basename") or facts.get("module") or ""
    told = re.split(r"[\s/@-]v?\d", str(facts.get("crypto_backend") or ""))[0]
    name = str(facts.get("variant_id") or "")
    return {
        "build": "" if name == NO_NAME else name,
        "module file": _FILE_VERSION.sub("", str(file)),
        "crypto library": " and ".join(sorted(library_names(run))) or told,
        "pkcs11-check": run.version or "",
        "tests": _tests(run),
        "tests that can spoil a token": _word(chosen.get("destructive"), "yes", "no"),
        "interface": str(facts.get("interface") or ""),
        "access": str(facts.get("access") or ""),
    }


def _word(value: object, yes: str, no: str) -> str:
    return yes if value is True else no if value is False else ""


def _tests(run: Run) -> str:
    if "selection" not in as_dict(run.results.get("run")):
        return ""
    files = sorted(normalize_target(str(one)) for one in as_list(selection_of(run).get("targets")))
    return selection_text(run) + (f": {' '.join(files)}" if files else "")


def _worse(now: Run, old: Run) -> Worse:
    path = "results.json"
    found, _, _ = compare_loaded((old.folder / path, old.results), (now.folder / path, now.results))
    cases = found.cases
    earlier = {case.name: "failed" for case in now.cases.values() if case.outcome in BAD}
    earlier |= {one.name: one.before for one in cases.newly_failing}
    # Passed tests of a file that has no names, or a file that failed as a whole.
    unnamed = total(one for one in cases.no_longer_passing if not one.named)
    lost = frozenset(one.name for one in cases.no_longer_passing if one.named)
    vanished, number = _vanished(found, old)
    # One that failed before is not repaired: the module still does not do what it should.
    still = (one for one in cases.no_longer_failing if one.after == "xfailed")
    deviates = {one.name: one.before for one in (*cases.newly_xfailed, *still)}
    return Worse(
        earlier=earlier | deviates | dict.fromkeys(lost, "passed"),
        lost=lost,
        deviates=frozenset(deviates),
        unnamed=unnamed + _failed_files(found, now),
        vanished=vanished,
        vanished_tests=number,
        gone=tuple(gone_of(module_of(now), module_of(old))),
    )


def _failed_files(found: ResultsComparison, now: Run) -> int:
    """Files that passed before and failed now, although none of their tests says so."""
    told = {name.partition("::")[0] for name, case in now.cases.items() if case.outcome in BAD}
    return sum(
        found.transitions[target][0] == "passed" and target.partition("::")[0] not in told
        for target in found.new_failures
    )


def _vanished(found: ResultsComparison, old: Run) -> tuple[tuple[str, ...], int]:
    """The tests of the older report that have no result now, as names of tests and files."""
    cases = found.cases
    parts = [*cases.missing, *cases.fewer_by_number]
    # These have the phase of the test behind the name.
    lost = (name.rpartition(" (")[0] for file in found.moved_files for name in file.lost or ())
    moved = list(dict.fromkeys(lost))
    tests = {
        normalize_target(str(unit.get("target"))): sum(as_dict(unit.get("counts")).values())
        for unit in old.results["units"]
    }
    number = total(parts) + len(moved) + sum(tests.get(file) or 1 for file in cases.missing_files)
    return (*(one.name for one in parts), *moved, *cases.missing_files), number
