"""The report of a run: a JSON file with a version, and the text that is made from it alone."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any

from pkcs11_check.scenario.values import readable

KIND = "pkcs11-check-scenario-report"
VERSION = 1
_MAX_REPORT = 256 * 1024 * 1024

VERDICTS = ("passed", "failed", "crashed", "hung", "incomplete", "skipped", "error")
#: They say that the module did something else than the scenario expects.
FINDINGS = frozenset({"failed", "crashed", "hung"})

NOTE = (
    "A verdict is about the calls of one scenario on this token. It is no statement about the "
    "conformance to a profile."
)


class ReportError(ValueError):
    """The file is not a report that this version can show."""


def load(path: Path) -> dict[str, Any]:
    try:
        with path.open("rb") as stream:
            data = stream.read(_MAX_REPORT + 1)
    except OSError as exc:
        raise ReportError(f"cannot be read: {exc.strerror or type(exc).__name__}") from None
    if len(data) > _MAX_REPORT:
        raise ReportError("is too large")
    try:
        report = json.loads(data)
    except (ValueError, RecursionError):
        raise ReportError("is not a JSON file") from None
    if not isinstance(report, dict) or report.get("kind") != KIND:
        raise ReportError("is not a report of `pkcs11-check scenario`")
    if report.get("version") != VERSION:
        raise ReportError(f"has another version than {VERSION}, the one that this command knows")
    return report


def exit_code(report: dict[str, Any]) -> int:
    """0: all passed. 2: a file is wrong and nothing else was found. 1: everything else."""
    verdicts = {case["verdict"] for case in report["cases"]}
    if verdicts <= {"passed"}:
        return 0
    return 2 if "error" in verdicts and verdicts <= {"passed", "error"} else 1


def _case_lines(case: dict[str, Any]) -> list[str]:
    steps = case["steps"]
    done = sum(step["status"] == "passed" for step in steps)
    if case["verdict"] == "passed" and not 0 < done == len(steps):
        raise ReportError("is damaged: a passed case has a step that did not pass")
    lines = [f"{case['verdict'].upper():<10} {case['file']}  ({done} of {len(steps)} steps passed)"]
    if case["source"]:
        origin = case["source"]
        lines.append(f"  source: {origin['title']} {origin['version']}, {origin['member']}")
    lines.append(f"  sha256: {case['sha256']}")
    if case["reason"]:
        lines.append(f"  {case['reason']}")
    for step in steps:
        rows = [*step["differences"], *step["variations"]]
        if step["status"] in ("passed", "not_run") and not rows:
            continue
        lines.append(
            f"  step {step['step']} (line {step['line']}) {step['call']}: {step['status']}"
        )
        if step["reason"] and step["reason"] not in case["reason"]:
            lines.append(f"    {step['reason']}")
        for row in step["differences"]:
            lines.append(f"    {row['item']}: expected {row['expected']}, got {row['observed']}")
        for row in step["variations"]:
            text = f"{row['item']}: {row['observed']} instead of {row['expected']}"
            lines.append(f"    may vary: {text}")
    if left := sum(step["status"] == "not_run" for step in steps):
        lines.append(f"  not run: {left} step(s)")
    for each in case["objects_left"]:
        label = f", label {each['label']}" if each["label"] else ""
        origin = f"{each['item']} of step {each['step']} ({each['call']})"
        lines.append(f"  may be left on the token: {origin}{label}")
    return lines


def text_lines(report: dict[str, Any]) -> list[str]:
    """The report for a reader. Raises `ReportError` if the file is damaged."""
    try:
        target = report["target"]
        options = report["options"]
        lines = [
            f"module {target['module']}, interface {target['interface']}, slot {target['slot']}"
            + (", exact comparison" if options["exact"] else ""),
            f"module sha256: {target['module_sha256']}",
        ]
        if report["values_hidden"]:
            lines.append("no value is shown, because one of them contains a PIN")
        lines.append("")
        if not report["cases"]:
            raise ReportError("names no scenario, so it does not say that one passed")
        for case in report["cases"]:
            lines += [*_case_lines(case), ""]
        counts = Counter(case["verdict"] for case in report["cases"])
        if unknown := counts.keys() - set(VERDICTS):
            raise ReportError(f"has an unknown verdict ({len(unknown)})")
        lines.append(", ".join(f"{counts[each]} {each}" for each in VERDICTS if counts[each]))
        lines.append(NOTE)
    except (KeyError, TypeError, AttributeError, IndexError):
        raise ReportError("is damaged") from None
    return [_printable(line) for line in lines]


def _printable(line: str) -> str:
    """A saved file may come from anybody: no control characters reach the terminal."""
    return "".join(readable(line[at : at + 80]) for at in range(0, len(line), 80))
