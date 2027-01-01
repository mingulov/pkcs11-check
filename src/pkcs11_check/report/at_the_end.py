"""The line about the deviations at the end of a run: without it a green run looks clean."""

from __future__ import annotations

from collections import Counter
from pathlib import Path

from pkcs11_check.core.compare_results import normalize_target
from pkcs11_check.core.deviations import KINDS, deviations, kind_of
from pkcs11_check.core.report_log import (
    logical_test_vote,
    map_report_record_outcome,
    parse_report_log_line,
)
from pkcs11_check.report.page.causes import Cause, causes
from pkcs11_check.report.page.run import Case, findings_of, reason_of
from pkcs11_check.report.page.text import count


def _causes(log: Path) -> list[Cause]:
    """The causes of the deviations in a log. Only their lines are parsed: that is quick."""
    found: dict[str, Case] = {}
    with log.open("rb") as lines:
        for line in lines:
            if b'"wasxfail"' not in line:
                continue
            record = parse_report_log_line(line)
            if record is None or "nodeid" not in record:
                continue
            vote = logical_test_vote(record.get("when", "call"), map_report_record_outcome(record))
            if vote != "xfailed":
                continue
            name = normalize_target(str(record["nodeid"]))
            case = found.setdefault(name, Case(name, "xfailed", text=reason_of(record)))
            case.findings += findings_of(record)
    return causes(found.values(), {"xfailed"})


def deviation_lines(number: int, log: Path | None) -> list[str]:
    """What the end of a run says about its deviations.

    The causes come from ``report.jsonl``. If its number is another one, for example because a
    test crashed after its deviation, nobody knows all causes: then the line has only the number.
    """
    if number <= 0:
        return []
    try:
        found = _causes(log) if log else []
    except OSError:
        found = []
    text = f"Look at {deviations(number)} from the standard"
    if sum(len(cause.tests) for cause in found) == number:
        kinds: Counter[str] = Counter()
        for cause in found:
            kinds[kind_of(cause.reason)] += len(cause.tests)
        parts = "; ".join(f"{kinds[kind]} {kind}" for kind in KINDS.values() if kinds[kind])
        text += f" ({count(len(found), 'cause')}): {parts}"
    return [text]
