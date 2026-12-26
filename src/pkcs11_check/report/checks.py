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
from pkcs11_check.core.moved_tests import shipped_moved_tests
from pkcs11_check.core.nodeids import name_across_runs
from pkcs11_check.core.report_log import (
    iter_report_log_records,
    logical_test_vote,
    map_report_record_outcome,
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
    _started: bool = field(default=False, repr=False)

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


def _add_evidence(case: CaseChecks, record: dict[str, Any]) -> None:
    values = user_property_values(record, PROPERTY)
    if not values or case.unreadable:
        return
    found = _parsed(values[0]) if len(values) == 1 else None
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
    for record in iter_report_log_records(path):
        nodeid, phase = record.get("nodeid"), record.get("when")
        if (
            record.get("$report_type") != "TestReport"
            or phase not in ("setup", "call", "teardown")
            or not isinstance(nodeid, str)
        ):
            continue
        case = cases.setdefault(name_across_runs(nodeid), CaseChecks())
        case.saw(phase)
        vote = logical_test_vote(phase, map_report_record_outcome(record))
        if vote is not None and outcome_is_higher(vote, case.outcome):
            case.outcome = vote
        if phase == "call":
            _add_evidence(case, record)
    for case in cases.values():
        case.saw("setup")  # The log ended: whatever is still open did not finish.
    return cases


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
        # A lost check is made up for only by one of the same input that shows the same, and
        # never if it was made and failed. A check of another input, or with another
        # reference, does not replace it.
        missing = {
            (check, key)
            for check, key in was - now_done
            if new.failed(check, key)
            or not any(
                key[:2] == other[:2] and check in _ALSO_SHOWS[kind] for kind, other in now_done
            )
        }
        text = f"{nodeid}: {_counts(old)} -> {_counts(new)}"
        if missing:
            lost.append(f"{text}; no longer: {_names(missing)}")
        elif now_done - was:
            gained.append(text)
    return {
        "compared": compared,
        "lost": lost,
        "gained": gained,
        "unknown": unknown,
        "passed_only_before": no_pass,
    }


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
    changes = None if before is None else compare_checks(before, now)
    if parsed.json:
        cases = {
            nodeid: {
                "outcome": case.outcome,
                "unfinished": case.unfinished,
                "planned": case.planned,
                "checks": case.checks,
            }
            for nodeid, case in now.items()
            if case.checks is not None
        }
        data = {"schema": 1, "summary": summary, "changes": changes, "cases": cases}
        print(json.dumps(data, indent=2))
    else:
        print(f"Tests that ran: {summary['tests']} (and {summary['skipped']} skipped)")
        print(f"Without a record of their checks (unknown): {summary['without_evidence']}")
        for check, count in summary["strongest_check"].items():
            print(f"Strongest completed check {check}: {count}")
        _print_list("The module refused the operation", summary["refused"])
        _print_list("Ended before every input was checked", summary["partial"])
        _print_list("Started without a saved result", summary["no_result"])
        _print_list(
            "Passed although a planned check was not made",
            summary["passed_without_a_planned_check"],
        )
        if changes is not None:
            print(f"Compared with the earlier report: {changes['compared']}")
            _print_list("Passed before, but not now", changes["passed_only_before"])
            _print_list("Checked less than before", changes["lost"])
            _print_list("Checked more than before", changes["gained"])
            _print_list("Cannot be compared", changes["unknown"])
    return 1 if changes and (changes["lost"] or changes["passed_only_before"]) else 0
