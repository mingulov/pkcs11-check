"""Which tests a file, class or function unit has, and which of them have a result."""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pkcs11_check.core._report_records import _report_record_cache_path
from pkcs11_check.core._run_units import (
    FileRunState,
    _empty_counts,
    _unit_file_key,
)
from pkcs11_check.core._unit_details import (
    _DIAGNOSTIC_COUNTS,
    _LOGICAL_TEST_OUTCOMES,
    _is_found_inside,
    _merge_special_entries_into_detail,
    _merge_supplemental_special_details,
    supplemental_counts,
)
from pkcs11_check.core.child_progress import is_started_test
from pkcs11_check.core.crash_codes import is_crash_returncode
from pkcs11_check.core.report_log import iter_report_log_records

#: Stands for the tests of a unit that could not be collected at the crash limit.
UNCOLLECTED = "[pkcs11-check-crash-limited-uncollected]"


@dataclass(frozen=True)
class WithoutResult:
    """What a run has no final result for."""

    #: Units that never ran or were cut off.
    units: int = 0
    #: Tests without a final result, because their process crashed, hung or ended early.
    tests: tuple[str, ...] = ()
    #: Units with such tests that could not be collected.
    uncollected: int = 0

    @property
    def total(self) -> int:
        return self.units + len(self.tests) + self.uncollected


def name_in_file(nodeid: str) -> str:
    """The part of a node-id after its file; the file has more than one spelling."""
    return nodeid.partition("::")[2]


def is_inside(test: str, selector: str) -> bool:
    """Whether ``test`` belongs to the class or function ``selector`` of the same file."""
    return test.startswith((f"{selector}::", f"{selector}["))


def tests_in_unit(unit: str, tests_by_file: Mapping[str, Iterable[str]]) -> list[str]:
    """Return the collected tests of a unit, by their name in the file."""
    selector = name_in_file(unit)
    return [
        test
        for test in tests_by_file.get(_unit_file_key(unit), ())
        if not selector or test == selector or is_inside(test, selector)
    ]


def _records_of(state: FileRunState, state_file: Path, unit: str) -> Iterable[Mapping[str, Any]]:
    """Return the report records that the run has saved for a unit."""
    return state.report_records_by_unit.get(unit, ()) or iter_report_log_records(
        _report_record_cache_path(state_file, unit)
    )


def session_cut_off(state: FileRunState, state_file: Path, unit: str, returncode: int) -> bool:
    """Whether the unit's last pytest session started, but did not end with this exit code.

    The code is then not the one of pytest: something else ended the process.
    """
    started, exitstatus = False, None
    for record in _records_of(state, state_file, unit):
        if record.get("$report_type") == "SessionStart":
            started, exitstatus = True, None
        elif record.get("$report_type") == "SessionFinish":
            exitstatus = record.get("exitstatus")
    return started and exitstatus != returncode


def tests_with_a_result(state: FileRunState, state_file: Path, unit: str) -> set[str]:
    """Return the tests of the unit's file that started or have a result of their own.

    A test counts as soon as it has started, as in a shard receipt.
    """
    file_key = _unit_file_key(unit)
    found: set[str] = set()
    for result in state.results:
        if _unit_file_key(result.target) != file_key:
            continue
        found.add(name_in_file(result.target))
        found.update(
            name_in_file(str(record.get("nodeid", "")))
            for record in _records_of(state, state_file, result.target)
            if is_started_test(record)
        )
    return found


def _deaths(
    state: FileRunState,
) -> tuple[Mapping[str, Counter[str]], Mapping[str, Counter[str]]]:
    """Count the crashes and timeouts of each unit, and those from before its last start.

    A unit starts a second time when the runner was killed before it saved a result. After a
    daemon recovery the processes before the new start are no longer in the state.
    """
    deaths: defaultdict[str, Counter[str]] = defaultdict(Counter)
    earlier: defaultdict[str, Counter[str]] = defaultdict(Counter)
    for process in state.process_observations:
        target = str(process.get("target"))
        if process.get("role") == "unit" and target in deaths:
            earlier[target].update(deaths.pop(target))
        end = process.get("termination")
        if process.get("role") in {"unit", "retry"} and isinstance(end, Mapping):
            code = end.get("raw_code")
            if end.get("kind") == "timeout":
                deaths[target]["timeout"] += 1
            elif isinstance(code, int) and is_crash_returncode(code):
                deaths[target]["crashed"] += 1
    return deaths, earlier


def unit_deaths(state: FileRunState) -> Mapping[str, Counter[str]]:
    """Count the crashes and timeouts of each unit and its retries, also those before a resume.

    Only the last start of a unit and its retries belong to its result.
    """
    return _deaths(state)[0]


_DEATH = {"crashed": ("crashed", "crash"), "timeout": ("timed out", "timeout")}


def culprit_entries(
    nodeid: str,
    died: str,
    output: str,
    *,
    alone: str,
    detail: Mapping[str, Any] | None = None,
    verified: bool,
    returncode: int,
    stdout: str,
    stderr: str,
) -> list[dict[str, Any]]:
    """Return the report entries of a test that was active when its file crashed or hung.

    ``died`` and ``output`` are of the file's process, the rest is of the process that then ran
    the test alone; ``detail`` is its report. What the file did is always a finding, whatever the
    test does alone. A crash
    alone after a hang in the file is a second one.
    """
    outcomes = (detail or {}).get(_LOGICAL_TEST_OUTCOMES)
    if alone == "failed" and outcomes and set(outcomes.values()) == {"passed"}:
        alone = "passed"  # the process failed after the test, for example in C_Finalize
    entry: dict[str, Any] = {
        "nodeid": nodeid,
        "outcome": died,
        "evidence_type": "provider",
        "returncode": returncode,
        "completion_verified": verified,
    }
    captured = {k: v for k, v in (("stdout", stdout), ("stderr", stderr)) if v.strip()}
    own = stderr.strip() or stdout.strip() or f"confirmation exited with code {returncode}"
    if alone == died:
        verb, noun = _DEATH[died]
        again = f"The test {verb} again when it ran alone.\n"
        original = f"\nOriginal {noun} detail of the file-level run: {output}"
        return [{**entry, "longrepr": f"{again}{own}{original}", **captured}]
    if not verified:
        how, result = "incomplete", f"its confirmation ended early with exit code {returncode}"
    elif alone == "timeout":
        how, result = alone, "its confirmation timed out"
    else:
        how, result = alone, f"the test {alone} in isolation"
    verb, noun = _DEATH[died]
    in_file = {
        **entry,
        "isolation_outcome": f"{how}-in-isolation",
        "longrepr": (
            f"File-level pytest run {verb} while this test was active; {result}. "
            f"Original {noun} detail: {output}"
        ),
    }
    if alone == "crashed":
        return [{**entry, "outcome": alone, "longrepr": own, **captured}, in_file]
    return [{**in_file, **captured}]


#: How much of a text the state file keeps: it is written again after every unit.
_KEPT_HEAD, _KEPT_TAIL = 3000, 1000


def _shortened(entry: Mapping[str, Any]) -> dict[str, Any]:
    """The entry with one text of limited length instead of the full output."""
    kept = {key: value for key, value in entry.items() if key not in {"stdout", "stderr"}}
    text = kept.get("longrepr")
    if isinstance(text, str) and len(text) > _KEPT_HEAD + _KEPT_TAIL:
        cut = len(text) - _KEPT_HEAD - _KEPT_TAIL
        kept["longrepr"] = (
            f"{text[:_KEPT_HEAD]}\n[... {cut} characters left out ...]\n{text[-_KEPT_TAIL:]}"
        )
    return kept


def remember_dead_tests(
    state: FileRunState,
    unit: str,
    detail: Mapping[str, Any] | None,
    unconfirmed: tuple[str, str, int, str] | None = None,
) -> None:
    """Keep what only the runner knows about a unit's crashes and hangs for a resumed run.

    ``unconfirmed`` is a test that has not run alone yet: its name, what happened, the exit
    code and the output of the file's process.
    """
    if unconfirmed is not None:
        nodeid, died, returncode, output = unconfirmed
        verb, noun = _DEATH[died]
        entry = {
            "nodeid": nodeid,
            "outcome": died,
            "evidence_type": "provider",
            "returncode": returncode,
            "longrepr": (
                f"File-level pytest run {verb} while this test was active; the run was cut off "
                f"before the test had run alone. Original {noun} detail: {output}"
            ),
        }
        detail = _merge_special_entries_into_detail(detail, [entry])
    if detail is None:
        return
    kept: dict[str, Any] = {
        "tests": [
            _shortened(entry)
            for entry in detail.get("tests", ())
            if entry.get("outcome") in {"crashed", "timeout"}
        ],
        # Without what the report log has, which a resumed run reads again.
        "counts": {key: n for key, n in supplemental_counts(detail).items() if n},
    }
    kept.update({key: True for key in ("incomplete", "harness_error") if detail.get(key) is True})
    state.dead_tests[unit] = kept


def restore_deaths(
    state: FileRunState, details: dict[str, dict[str, Any]], executed: Collection[str] = ()
) -> None:
    """Add the crashes and hangs that the report logs do not have.

    ``executed`` are the units of this run; their details are complete unless they were cut off.
    """
    details.update(
        _merge_supplemental_special_details(
            details,
            {
                unit: {**saved, _DIAGNOSTIC_COUNTS: {**_empty_counts(), **saved["counts"]}}
                for unit, saved in state.dead_tests.items()
            },
        )
    )
    deaths_by_unit, earlier = _deaths(state)
    for result in state.results:
        target = result.target
        if (
            result.status in {"crashed", "timeout"}
            and target not in executed
            and (target not in state.dead_tests or result.cut_off)
        ):
            detail = details.setdefault(target, {"counts": _empty_counts(), "tests": []})
            counts = detail.setdefault("counts", _empty_counts())
            deaths = deaths_by_unit[target] if target in deaths_by_unit else Counter()
            entry = {"nodeid": target, "outcome": result.status}
            # Hangs also have test reports, so they count once, as in the first run.
            for status, number in (
                ("crashed", deaths["crashed"]),
                ("timeout", min(deaths["timeout"], 1)),
            ):
                if status == result.status:
                    # The report adds one entry for a ``path::node`` unit itself.
                    added = "::" in target and not _is_found_inside(entry, detail)
                    number = max(number, 1) - added
                counts[status] = max(counts.get(status, 0), number)
        for status, number in earlier.get(target, Counter()).items():
            counts = details.get(target, {}).get("counts", {})
            if not number or result.status in {status, "escalated"} or counts.get(status, 0):
                continue  # it happened again
            entry = {
                "nodeid": target,
                "outcome": status,
                "evidence_type": "provider",
                "longrepr": (
                    f"The test process {_DEATH[status][0]}, and the runner was killed before it "
                    "saved the result. It did not happen again when the resumed run repeated it."
                ),
            }
            details[target] = _merge_special_entries_into_detail(details.get(target), [entry])
