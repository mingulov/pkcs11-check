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
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pkcs11_check.check_evidence import PROPERTY, VERSION
from pkcs11_check.core.report_log import (
    iter_report_log_records,
    map_report_record_outcome,
    user_property_values,
)

#: From the strongest check to the weakest.
_STRENGTH = ("reference_bytes", "length", "same_output", "presence")
_STATUSES = frozenset({"match", "mismatch", "not_checked", "refused"})
_SHOWN = 20


@dataclass(frozen=True)
class CaseChecks:
    """The checks of one test, from its last report that has any."""

    outcome: str
    #: None when the report has no readable evidence for this test.
    checks: tuple[Mapping[str, Any], ...] | None
    planned: int = 0
    reports: int = 1

    def done(self, check: str) -> int:
        """How many inputs passed this kind of check."""
        found = self.checks or ()
        return len({c["input"] for c in found if (c["check"], c["status"]) == (check, "match")})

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


def _evidence(record: dict[str, Any]) -> tuple[tuple[Mapping[str, Any], ...], int] | None:
    values = user_property_values(record, PROPERTY)
    if len(values) != 1 or not isinstance(values[0], dict) or values[0].get("v") != VERSION:
        return None
    checks, planned = values[0].get("checks"), values[0].get("planned")
    if not isinstance(checks, list) or type(planned) is not int or planned < 0:
        return None
    for check in checks:
        if (
            not isinstance(check, dict)
            or not all(isinstance(check.get(name), str) for name in ("operation", "input"))
            or check.get("check") not in _STRENGTH
            or check.get("status") not in _STATUSES
        ):
            return None
    return tuple(checks), planned


def read_checks(path: Path) -> dict[str, CaseChecks]:
    """Return the checks of every test in a report log.

    A test that ran again has several reports. The last one counts, as for its outcome, and
    nothing is added up over attempts or over repeated lines.
    """
    cases: dict[str, CaseChecks] = {}
    for record in iter_report_log_records(path):
        nodeid = record.get("nodeid")
        if (
            record.get("$report_type") != "TestReport"
            or record.get("when") != "call"
            or not isinstance(nodeid, str)
        ):
            continue
        before = cases.get(nodeid)
        found = _evidence(record)
        cases[nodeid] = CaseChecks(
            outcome=map_report_record_outcome(record),
            checks=None if found is None else found[0],
            planned=0 if found is None else found[1],
            reports=1 if before is None else before.reports + 1,
        )
    return cases


def compare_checks(
    before: Mapping[str, CaseChecks], after: Mapping[str, CaseChecks]
) -> dict[str, list[str]]:
    """Compare tests that passed in both reports: what was checked less, more or unknown."""
    result: dict[str, list[str]] = {"lost": [], "gained": [], "unknown": []}
    for nodeid in sorted(before.keys() & after.keys()):
        old, new = before[nodeid], after[nodeid]
        if (old.outcome, new.outcome) != ("passed", "passed"):
            continue  # The outcome itself already tells the difference.
        if old.checks is None and new.checks is None:
            continue
        if old.checks is None or new.checks is None:
            known = "new" if old.checks is None else "old"
            result["unknown"].append(f"{nodeid}: only the {known} report says what was checked")
            continue
        lost = [c for c in _STRENGTH if new.done(c) < old.done(c)]
        gained = [c for c in _STRENGTH if new.done(c) > old.done(c)]
        text = f"{nodeid}: {_counts(old)} -> {_counts(new)}"
        # The strongest kind that changed decides: presence instead of a reference is a loss.
        if lost and (not gained or _STRENGTH.index(lost[0]) < _STRENGTH.index(gained[0])):
            result["lost"].append(text)
        elif gained:
            result["gained"].append(text)
    return result


def _counts(case: CaseChecks) -> str:
    done = [f"{check} {case.done(check)}" for check in _STRENGTH if case.done(check)]
    return (", ".join(done) or "nothing") + (f" of {case.planned} planned" if case.partial else "")


def summarize(cases: Mapping[str, CaseChecks]) -> dict[str, Any]:
    known = {nodeid: case for nodeid, case in cases.items() if case.checks is not None}
    return {
        "tests": len(cases),
        "without_evidence": len(cases) - len(known),
        "strongest_check": dict(sorted(Counter(case.strongest for case in known.values()).items())),
        "refused": sorted(
            n for n, c in known.items() if any(k["status"] == "refused" for k in c.checks or ())
        ),
        "partial": sorted(n for n, c in known.items() if c.partial),
        "passed_without_reference": sorted(
            n
            for n, c in known.items()
            if c.outcome == "passed"
            and any(k["check"] == "reference_bytes" for k in c.checks or ())
            and not c.done("reference_bytes")
        ),
    }


def _print_list(title: str, entries: list[str]) -> None:
    print(f"{title}: {len(entries)}")
    for entry in entries[:_SHOWN]:
        print(f"  {entry}")
    if len(entries) > _SHOWN:
        print(f"  and {len(entries) - _SHOWN} more (--json shows all)")


def main(args: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="pkcs11-check-report checks",
        description="Show what the tests of a report checked. Loads no provider.",
        epilog="Exit code 1: with --before, a test that passed in both reports checks less now.",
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
        print(json.dumps({"schema": 1, "summary": summary, "changes": changes}, indent=2))
    else:
        print(f"Tests that ran: {summary['tests']}")
        print(f"Without a record of their checks (unknown): {summary['without_evidence']}")
        for check, count in summary["strongest_check"].items():
            print(f"Strongest completed check {check}: {count}")
        _print_list("The module refused the operation", summary["refused"])
        _print_list("Ended before every input was checked", summary["partial"])
        _print_list("Passed without the reference", summary["passed_without_reference"])
        if changes is not None:
            _print_list("Checked less than before", changes["lost"])
            _print_list("Checked more than before", changes["gained"])
            _print_list("Cannot be compared", changes["unknown"])
    return 1 if changes is not None and changes["lost"] else 0
