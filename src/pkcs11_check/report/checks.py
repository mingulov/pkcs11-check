"""Show what the tests of a saved report checked, and compare it with an earlier report.

``pkcs11-check-report checks --report-log new.jsonl [--before old.jsonl]`` reads the property
of :mod:`pkcs11_check.check_evidence`. It loads no provider. A test that still passes but no
longer compares with a reference is reported as lost verification, although the run is green.
A report without the property is unknown, never "nothing was checked".
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pkcs11_check.check_evidence import PROPERTY, VERSION
from pkcs11_check.core.counted_tests import Counted, CounterReader
from pkcs11_check.core.moved_tests import shipped_moved_tests
from pkcs11_check.core.nodeids import name_across_runs
from pkcs11_check.core.report_log import (
    iter_report_log_records,
    logical_test_vote,
    map_report_record_outcome,
    marker_attempt_scope,
    outcome_is_higher,
    user_property_values,
)

#: The order in which checks are shown. It does not say that one replaces the next.
_STRENGTH = ("reference_bytes", "length", "same_output", "presence")
#: What else each check shows about the same input. Two outputs of the right length can differ,
#: and two equal outputs can have the wrong length, so neither of these replaces the other. A
#: comparison with a reference is taken for both: only one output is right then. It does not
#: observe a second call, so a fault that comes and goes can need the repeated call as well.
_ALSO_SHOWS = {
    "reference_bytes": ("length", "same_output", "presence"),
    "length": ("presence",),
    "same_output": ("presence",),
    "presence": (),
}
_STATUSES = ("match", "mismatch", "not_checked", "refused")
_SHOWN = 20

#: What was checked: operation, input and reference.
_Key = tuple[str, str, str]


_PHASES = ("setup", "call", "teardown")


@dataclass
class Attempt:
    """One occurrence of a test: its phases, and what its own call recorded."""

    #: The number that the runner gave to the process, if the log has one.
    number: int | None = None
    phases: list[str] = field(default_factory=list)
    outcome: str | None = None
    #: None when the call has no readable record of its checks.
    checks: list[Mapping[str, Any]] | None = None
    planned: int | None = None
    setup_passed: bool = False
    #: What the call counters say about this attempt.
    counted: Counted | None = field(default=None, repr=False)
    segment: int = field(default=0, repr=False)

    @property
    def finished(self) -> bool | None:
        """Whether the attempt reached its end; None when the log has not even its start."""
        return "teardown" in self.phases if "setup" in self.phases else None

    @property
    def inputs(self) -> int | None:
        """How many inputs have a result, or None when nothing says so."""
        if self.checks is None:
            stopped = self.phases == ["setup"] or self.phases == ["setup", "teardown"]
            # A setup that did not pass leaves no call. After one that passed, the process
            # may have died in the call, and its records with it.
            return 0 if stopped and not self.setup_passed else None
        return len({c["input"] for c in self.checks if c["status"] != "not_checked"})

    def covers(self, planned: int) -> bool | None:
        return None if self.inputs is None else self.inputs >= planned

    def complete(self, planned: int) -> bool | None:
        """Whether this attempt alone has a result for ``planned`` inputs and reached its end."""
        states = (self.covers(planned), self.finished)
        return False if False in states else None if None in states else True


@dataclass
class CaseChecks:
    """Everything one report log says about one test, over all its phases and attempts."""

    #: The outcome by the rule of the framework: a later pass does not erase a failure. None
    #: when the test started but no result was saved, for example after a crash.
    outcome: str | None = None
    #: None when no attempt has evidence, or when some evidence cannot be read.
    checks: list[Mapping[str, Any]] | None = None
    planned: int = 0
    unreadable: bool = field(default=False, repr=False)
    #: An attempt started and did not end, for example because the process died. A later
    #: attempt that passes does not change this.
    unfinished: bool = False
    attempts: list[Attempt] = field(default_factory=list)
    _started: bool = field(default=False, repr=False)

    def attempt(self, phase: str, segment: int, number: int | None) -> Attempt:
        """The attempt that this phase belongs to. No attempt has a phase twice."""
        last = self.attempts[-1] if self.attempts else None
        if last and last.segment == segment and phase == last.phases[-1] == "teardown":
            return last  # A repeated teardown: nothing ran again.
        if (
            last is None
            or last.segment != segment
            or _PHASES.index(phase) <= _PHASES.index(last.phases[-1])
        ):
            last = Attempt(number, segment=segment)
            self.attempts.append(last)
        last.phases.append(phase)
        return last

    @property
    def only_combined(self) -> bool | None:
        """Whether the planned inputs all have a result, but in no attempt alone."""
        if self.checks is None:
            return None
        covered = [attempt.covers(self.planned) for attempt in self.attempts]
        if self.partial or True in covered:
            return False
        return None if None in covered else True

    def saw(self, phase: str) -> None:
        if phase == "setup":
            self.unfinished |= self._started
        self._started = phase == "setup" or (self._started and phase != "teardown")

    @property
    def passed(self) -> bool:
        return self.outcome == "passed" and not self.unfinished

    def done(self, check: str) -> set[_Key]:
        """What passed this kind of check and never failed it."""
        found: dict[str, set[_Key]] = {"match": set(), "mismatch": set()}
        for entry in self.checks or ():
            if entry["check"] == check and entry["status"] in found:
                found[entry["status"]].add(_key(entry))
        wrong = {key[:2] for key in found["mismatch"]}
        return {key for key in found["match"] if key[:2] not in wrong}

    def failed(self, check: str, key: _Key) -> bool:
        """Whether this kind of check of this input was made and did not match."""
        return any(
            c["check"] == check and c["status"] == "mismatch" and _key(c)[:2] == key[:2]
            for c in self.checks or ()
        )

    def all_done(self) -> set[tuple[str, _Key]]:
        return {(check, key) for check in _STRENGTH for key in self.done(check)}

    @property
    def strongest(self) -> str:
        if self.checks is None:
            return "unknown"
        return next((check for check in _STRENGTH if self.done(check)), "nothing")

    @property
    def partial(self) -> bool:
        """Whether an input that was going to be checked has no result at all."""
        done = {c["input"] for c in self.checks or () if c["status"] != "not_checked"}
        return self.checks is not None and len(done) < self.planned

    def reasons(self, status: str) -> str:
        """The recorded reasons of all checks with this status, for a reader."""
        found = {
            f"{c['check']} {c.get('reason', '')}".strip()
            for c in self.checks or ()
            if c["status"] == status
        }
        return ", ".join(sorted(found))


def _key(entry: Mapping[str, Any]) -> _Key:
    return entry["operation"], entry["input"], entry.get("reference", "")


def _is_check(entry: Any) -> bool:
    """Whether a saved check follows the rules of ``record_check``."""
    if not isinstance(entry, dict):
        return False
    if not all(isinstance(entry.get(n), str) for n in ("operation", "input", "check", "status")):
        return False
    if not all(isinstance(entry.get(n, ""), str) for n in ("reference", "reason")):
        return False
    if entry["check"] not in _STRENGTH or entry["status"] not in _STATUSES:
        return False
    compared = entry["check"] == "reference_bytes" and entry["status"] in ("match", "mismatch")
    return bool(
        (entry.get("reference") or not compared)
        and (entry.get("reason") or entry["status"] != "not_checked")
    )


def _add_evidence(case: CaseChecks, attempt: Attempt, record: dict[str, Any]) -> None:
    values = user_property_values(record, PROPERTY)
    if not values:
        return
    found = _parsed(values[0]) if len(values) == 1 else None
    if found is not None:
        attempt.checks, attempt.planned = found
    if case.unreadable:
        return
    if found is None:
        case.unreadable, case.checks, case.planned = True, None, 0
        return
    checks, planned = found
    known = case.checks or []
    case.checks = known + [entry for entry in checks if entry not in known]
    case.planned = max(case.planned, planned)


def _parsed(value: Any) -> tuple[list[Mapping[str, Any]], int] | None:
    if not isinstance(value, dict):
        return None
    version, checks, planned = value.get("v"), value.get("checks"), value.get("planned")
    if type(version) is not int or version != VERSION or type(planned) is not int:
        return None
    if not isinstance(checks, list) or not all(_is_check(entry) for entry in checks):
        return None
    return (checks, planned) if planned >= len({entry["input"] for entry in checks}) else None


def read_checks(path: Path) -> dict[str, CaseChecks]:
    """Return the checks of every test in a report log.

    A test that ran again has several reports. Its outcome is the one that the framework
    counts, and a check that failed once stays failed. The same check is counted once.
    The names do not depend on the folder in which the package was installed.
    """
    cases: dict[str, CaseChecks] = {}
    segment, number = 0, None
    counters = CounterReader()
    for record in iter_report_log_records(path):
        if record.get("$report_type") in ("SessionStart", "IsolatedUnitReport"):
            # Another process: no attempt goes on behind it.
            segment += 1
            if record["$report_type"] == "IsolatedUnitReport":
                number = marker_attempt_scope(record)[1]
        counted = counters.read(record)
        nodeid, phase = record.get("nodeid"), record.get("when")
        if (
            record.get("$report_type") != "TestReport"
            or phase not in ("setup", "call", "teardown")
            or not isinstance(nodeid, str)
        ):
            continue
        case = cases.setdefault(name_across_runs(nodeid), CaseChecks())
        case.saw(phase)
        attempt = case.attempt(phase, segment, number)
        attempt.counted = attempt.counted or counted
        outcome = map_report_record_outcome(record)
        attempt.setup_passed |= phase == "setup" and outcome == "passed"
        vote = logical_test_vote(phase, outcome)
        if vote is not None and outcome_is_higher(vote, attempt.outcome):
            attempt.outcome = vote
        if vote is not None and outcome_is_higher(vote, case.outcome):
            case.outcome = vote
        if phase == "call":
            _add_evidence(case, attempt, record)
    counters.settle()
    for case in cases.values():
        case.saw("setup")  # The log ended: whatever is still open did not finish.
    return cases


#: The lists of `summarize_counters`, with their titles for a reader.
_COUNTER_LISTS = {
    "claims_without_result": "Passed, but no call that could give the claimed result succeeded",
    "refused_destroys": "Destroys that the module refused (a clean-up, or the subject of the test)",
    "pending": "Functions that were pending",
    "no_memory_after_refused_destroys": "No memory, after refused destroys in the same process",
}


def summarize_counters(cases: Mapping[str, CaseChecks]) -> dict[str, Any]:
    """What the saved call counters say, for each attempt. Nothing here is a verdict.

    A test that claims a successful operation has one of four states, see `counted_tests`. Only
    the state "no result" is proved to be a gap; without counters it is unknown.
    """
    claims = Counter({"result": 0, "result_or_length": 0, "no_result": 0, "unknown": 0})
    lists: dict[str, list[str]] = {name: [] for name in _COUNTER_LISTS}
    without = 0
    for nodeid, case in sorted(cases.items()):
        for place, attempt in enumerate(case.attempts, 1):
            found = attempt.counted
            if found is None:
                continue
            without += not found.has_counters
            name = nodeid
            if len(case.attempts) > 1:
                name += f" (attempt {place} of {len(case.attempts)})"
            if found.claim is not None:
                claims[found.claim_state] += 1
                if found.claim_state == "no_result":
                    lists["claims_without_result"].append(f"{name}: {found.claim}")
            if found.refused_destroys:
                text = f"{name}: {_numbers(found.refused_destroys)}"
                if found.refused_cleanups:
                    text += f"; recorded as refused clean-ups: {found.refused_cleanups}"
                lists["refused_destroys"].append(text)
            if found.pending:
                lists["pending"].append(f"{name}: {_numbers(found.pending)}")
            if found.refused_before:
                lists["no_memory_after_refused_destroys"].append(
                    f"{name}: {_numbers(found.no_memory)} returned CKR_DEVICE_MEMORY; "
                    f"{found.refused_before} refused destroys before it, first in "
                    f"{name_across_runs(found.first_refused or '')}"
                )
    return {"attempts_without_counters": without, "claims": dict(claims), **lists}


def _numbers(counts: Mapping[str, int]) -> str:
    return ", ".join(f"{name} {count}" for name, count in sorted(counts.items()))


def _print_counters(found: Mapping[str, Any]) -> None:
    claims = found["claims"]
    either, unknown = claims["result_or_length"], claims["unknown"]
    without = found["attempts_without_counters"]
    print(f"Attempts without call counters (no call at all, or unknown): {without}")
    print(f"Passed attempts that claim a successful operation: {sum(claims.values())}")
    print(f"  with a success that gives a result: {claims['result']}")
    print(f"  unknown, the success can also be a question for the length: {either}")
    print(f"  unknown for another reason, such as lost counters: {unknown}")
    for name, title in _COUNTER_LISTS.items():
        if found[name] or name == "claims_without_result":
            _print_list(title, found[name])
    if found["no_memory_after_refused_destroys"]:
        print("  A hint, not a cause: it is not known whether these objects were still there.")


def compare_checks(
    before: Mapping[str, CaseChecks], after: Mapping[str, CaseChecks]
) -> dict[str, Any]:
    """Compare every test that passed before: is it still there, and what does it check?"""
    moved = shipped_moved_tests()
    files = moved.between(before, after)

    def place(nodeid: str) -> str:
        in_moved_file = nodeid.partition("::")[0] in files
        return (moved.new_nodeid(nodeid) if in_moved_file else None) or nodeid

    after = {place(nodeid): case for nodeid, case in after.items()}
    lost: list[str] = []
    gained: list[str] = []
    unknown: list[str] = []
    no_pass: list[str] = []
    combined: list[str] = []
    attempts_unknown: list[str] = []
    compared = 0
    for nodeid, old in sorted(before.items()):
        if not old.passed:
            continue  # Its own outcome says enough.
        new = after.get(place(nodeid))
        if new is None or not new.passed:
            now = "not in the new report" if new is None else _state(new)
            no_pass.append(f"{nodeid}: {now}")
            continue
        if old.checks is None and new.checks is None:
            continue
        if old.checks is None or new.checks is None:
            known = "new" if old.checks is None else "earlier"
            unknown.append(f"{nodeid}: only the {known} report says what was checked")
            continue
        compared += 1
        was, now_done = old.all_done(), new.all_done()
        missing = _missing(was, new)
        text = f"{nodeid}: {_counts(old)} -> {_counts(new)}"
        if missing:
            lost.append(f"{text}; no longer: {_names(missing)}")
        elif now_done - was:
            gained.append(text)
        if not missing and _in_one_attempt(was, old):
            # Nothing is lost over all attempts. Did one of them do it alone, as before?
            alone = _in_one_attempt(was, new)
            if alone is None:
                attempts_unknown.append(f"{nodeid}: {_attempts(new)}")
            elif not alone:
                combined.append(f"{nodeid}: {_attempts(new)}")
    return {
        "compared": compared,
        "lost": lost,
        "gained": gained,
        "unknown": unknown,
        "passed_only_before": no_pass,
        "only_combined": combined,
        "attempts_unknown": attempts_unknown,
    }


def _missing(was: set[tuple[str, _Key]], new: CaseChecks) -> set[tuple[str, _Key]]:
    """The earlier checks that ``new`` does not make up for.

    A lost check is made up for only by one of the same input that shows the same, and never
    if it was made and failed. A check of another input, or with another reference, does not
    replace it.
    """
    now = new.all_done()
    return {
        (check, key)
        for check, key in was - now
        if new.failed(check, key)
        or not any(key[:2] == other[:2] and check in _ALSO_SHOWS[kind] for kind, other in now)
    }


def _in_one_attempt(checks: set[tuple[str, _Key]], case: CaseChecks) -> bool | None:
    """Whether one attempt made all these checks alone; None when that is not known."""
    known = [attempt for attempt in case.attempts if attempt.inputs is not None]
    if any(not _missing(checks, CaseChecks(checks=attempt.checks)) for attempt in known):
        return True
    return False if len(known) == len(case.attempts) else None


def _attempts(case: CaseChecks) -> str:
    """How many inputs each attempt has a result for."""
    inputs = ["unknown" if a.inputs is None else str(a.inputs) for a in case.attempts]
    return f"{len(inputs)} attempts with {', '.join(inputs)} of {case.planned} planned inputs"


def _state(case: CaseChecks) -> str:
    if case.unfinished:
        return "an attempt ended without a result"
    return case.outcome or "no result"


def _names(checks: Iterable[tuple[str, _Key]]) -> str:
    names = [
        f"{check} for {operation} {data}" + (f" ({reference})" if reference else "")
        for check, (operation, data, reference) in sorted(checks)
    ]
    return ", ".join(names[:3]) + (f" and {len(names) - 3} more" if len(names) > 3 else "")


def _counts(case: CaseChecks) -> str:
    done = [f"{check} {len(case.done(check))}" for check in _STRENGTH if case.done(check)]
    return (", ".join(done) or "nothing") + (f" of {case.planned} planned" if case.partial else "")


def summarize(cases: Mapping[str, CaseChecks]) -> dict[str, Any]:
    ran = {nodeid: case for nodeid, case in cases.items() if case.outcome != "skipped"}
    known = {nodeid: case for nodeid, case in ran.items() if case.checks is not None}

    def named(status: str, *, passed: bool) -> list[str]:
        return sorted(
            f"{nodeid}: {case.reasons(status)}"
            for nodeid, case in known.items()
            if case.reasons(status) and (case.passed or not passed)
        )

    return {
        "tests": len(ran),
        "skipped": len(cases) - len(ran),
        "without_evidence": len(ran) - len(known),
        "strongest_check": dict(sorted(Counter(case.strongest for case in known.values()).items())),
        "no_result": sorted(n for n, c in ran.items() if c.unfinished),
        "refused": named("refused", passed=False),
        "partial": sorted(f"{n}: {_counts(c)}" for n, c in known.items() if c.partial),
        "passed_without_a_planned_check": named("not_checked", passed=True),
        "only_combined": sorted(
            f"{n}: {_attempts(c)}" for n, c in known.items() if c.only_combined
        ),
        "attempts_unknown": sorted(
            f"{n}: {_attempts(c)}" for n, c in known.items() if c.only_combined is None
        ),
    }


def _print(text: str) -> None:
    """Print a name from the report although the terminal may not have its characters."""
    encoding = sys.stdout.encoding or "utf-8"
    print(text.encode(encoding, "backslashreplace").decode(encoding))


def _print_list(title: str, entries: list[str]) -> None:
    print(f"{title}: {len(entries)}")
    for entry in entries[:_SHOWN]:
        _print(f"  {entry}")
    if len(entries) > _SHOWN:
        print(f"  and {len(entries) - _SHOWN} more (--json shows all)")


def main(args: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="pkcs11-check-report checks",
        description="Show what the tests of a report checked. Loads no provider.",
        epilog=(
            "Exit code 1: with --before, a test that passed before checks less now, "
            "does not pass or is not in the new report."
        ),
        allow_abbrev=False,
    )
    parser.add_argument("--report-log", type=Path, required=True, help="report.jsonl to read")
    parser.add_argument("--before", type=Path, help="earlier report.jsonl to compare with")
    parser.add_argument("--json", action="store_true", help="print everything as JSON")
    parsed = parser.parse_args(args)
    from pkcs11_check.report.__main__ import _check_report_log

    for label, path in (("report", parsed.report_log), ("earlier report", parsed.before)):
        if path is None:
            continue
        unreadable, gap, error = _check_report_log(label, path)
        if error is not None:
            print(f"pkcs11-check-report: error: {error}", file=sys.stderr)
            return 2
        if unreadable or gap:
            what = gap or f"{unreadable} unreadable lines"
            print(f"pkcs11-check-report: warning: {label}: {what}", file=sys.stderr)
    now = read_checks(parsed.report_log)
    before = read_checks(parsed.before) if parsed.before else None
    summary = summarize(now)
    counters = summarize_counters(now)
    changes = None if before is None else compare_checks(before, now)
    if parsed.json:
        cases = {
            nodeid: {
                "outcome": case.outcome,
                "unfinished": case.unfinished,
                "planned": case.planned,
                "checks": case.checks,
                "only_combined": case.only_combined,
                "attempts": [
                    {
                        "number": attempt.number,
                        "phases": attempt.phases,
                        "finished": attempt.finished,
                        "outcome": attempt.outcome,
                        "planned": attempt.planned,
                        "inputs": attempt.inputs,
                        "complete": attempt.complete(case.planned),
                        "checks": attempt.checks,
                    }
                    for attempt in case.attempts
                ],
            }
            for nodeid, case in now.items()
            if case.checks is not None
        }
        data = {
            "schema": 1,
            "summary": summary,
            "counters": counters,
            "changes": changes,
            "cases": cases,
        }
        print(json.dumps(data, indent=2))
    else:
        print(f"Tests that ran: {summary['tests']} (and {summary['skipped']} skipped)")
        print(f"Without a record of their checks (unknown): {summary['without_evidence']}")
        for check, count in summary["strongest_check"].items():
            print(f"Strongest completed check {check}: {count}")
        _print_list("The module refused the operation", summary["refused"])
        _print_list("Ended before every input was checked", summary["partial"])
        _print_list(
            "Every planned input has a result, but only over several attempts",
            summary["only_combined"],
        )
        if summary["attempts_unknown"]:
            _print_list(
                "Not known whether one attempt had all planned inputs", summary["attempts_unknown"]
            )
        _print_list("Started without a saved result", summary["no_result"])
        _print_list(
            "Passed although a planned check was not made",
            summary["passed_without_a_planned_check"],
        )
        _print_counters(counters)
        if changes is not None:
            print(f"Compared with the earlier report: {changes['compared']}")
            _print_list("Passed before, but not now", changes["passed_only_before"])
            _print_list("Checked less than before", changes["lost"])
            _print_list("Checked more than before", changes["gained"])
            _print_list("Cannot be compared", changes["unknown"])
            _print_list(
                "Checked by one attempt before, now only by several together",
                changes["only_combined"],
            )
            if changes["attempts_unknown"]:
                _print_list(
                    "Checked by one attempt before, now not known", changes["attempts_unknown"]
                )
    return 1 if changes and (changes["lost"] or changes["passed_only_before"]) else 0
