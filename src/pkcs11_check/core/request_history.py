"""What a test process could not know: what the earlier files of the run had accepted.

A module that accepted a request once and refuses the same one later contradicts itself. Each
test file runs in its own process, and with several workers on another token and at the same
time as others. So a process judges by what it saw itself, and notes in its report log what it
saw accepted and which of its verdicts rest on "nobody had this accepted" (`raw.rv`). This
module compares the notes when all files are done, in the order of the files, whichever process
came first in time. Runs with and without workers and merged shards therefore get the same
verdicts, without another call to the module.
"""

from __future__ import annotations

import json
from collections.abc import Collection, Iterable, Iterator, Mapping, Sequence
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path, PurePosixPath
from typing import Any

from pkcs11_check.classification import Classification, derive_verdict
from pkcs11_check.core._file_replace import replace_when_free
from pkcs11_check.core._jsonl_extract import _none_file_group_key
from pkcs11_check.core._report_records import (
    _build_per_unit_details_from_record_map,
    _report_record_cache_path,
)
from pkcs11_check.core._run_state import FileRunState
from pkcs11_check.core._run_units import _flatten_longrepr_detail
from pkcs11_check.core.nodeids import testcases_tail
from pkcs11_check.core.report_log import iter_report_log_records, parse_report_log_line
from pkcs11_check.raw.rv import (
    ACCEPTED,
    ASSUMED_NEW,
    OBJECT_REFUSED,
    OBJECT_TAKEN,
    REQUEST_REPORT,
)

_REQUEST = f'"$report_type": "{REQUEST_REPORT}"'.encode()
_START = b'"$report_type": "SessionStart"'
_UNIT = b'"$report_type": "IsolatedUnitReport"'
_TEST = b'"$report_type": "TestReport"'
_XFAILED = "_pytest.outcomes.XFailed: "


@dataclass
class _Process:
    """The notes of one test process."""

    log: Path
    number: int
    target: str = ""
    worker: str = ""
    #: Each kind with the first test that had it accepted.
    first: dict[tuple[str, str], str] = field(default_factory=dict)
    #: Each test with the kinds that its verdict assumes nobody had accepted.
    relied: list[tuple[str, str, str]] = field(default_factory=list)

    @property
    def file(self) -> tuple[str, ...]:
        """The test file, for the order in which one run would take the files."""
        nodeid = next(iter(self.first.values()), None) or (self.relied or [("", "", "")])[0][2]
        return PurePosixPath(nodeid.partition("::")[0] or self.target).parts


@dataclass(frozen=True)
class Change:
    """A result that is seen in another light because of an earlier test."""

    nodeid: str
    earlier: str
    #: The same request was accepted, so the refusal is a failure. Otherwise a similar object
    #: was accepted, which the result only mentions.
    fails: bool
    workers: tuple[str, str] = ("", "")
    #: The part of the test that the changed report is about.
    phase: str = "call"

    @property
    def text(self) -> str:
        what = "module accepted the same request" if self.fails else "token took a similar object"
        here, there = self.workers
        apart = f" (on the token of worker {there}, this test used that of {here})"
        return f"the {what} earlier in this run, in {self.earlier}{apart if here != there else ''}"


type _Changes = dict[tuple[int, str], Change]


def corrected_outcome(outcome: str | None, phases: Collection[str]) -> str | None:
    """The outcome of a test if ``phases`` of it are failures now.

    A crash or a timeout is worse, and a test without an outcome has not finished: they stay.
    """
    if outcome not in ("passed", "skipped", "xfailed", "xpassed", "failed"):
        return outcome
    return "failed" if set(phases) == {"call"} else "error"


def _processes(log: Path) -> Iterator[_Process]:
    """The notes in ``log``. Only the lines that matter are parsed: a log can be very large."""
    process = _Process(log, 0)
    with log.open("rb") as lines:
        for line in lines:
            if _START in line:
                yield process
                process = _Process(log, process.number + 1)
            elif _UNIT in line and not process.target:
                process.target = str((parse_report_log_line(line) or {}).get("target") or "")
            elif _REQUEST in line and (note := parse_report_log_line(line)) is not None:
                nodeid = str(note.get("nodeid") or "")
                process.worker = str(note.get("worker") or "")
                for name in (ACCEPTED, OBJECT_TAKEN):
                    if name in note:
                        process.first.setdefault((name, str(note[name])), nodeid)
                for name, of in ((ASSUMED_NEW, ACCEPTED), (OBJECT_REFUSED, OBJECT_TAKEN)):
                    if name in note:
                        process.relied.append((of, str(note[name]), nodeid))
    yield process


def _compare(processes: Iterable[_Process]) -> dict[Path, _Changes]:
    """The results to change, by log and by number of the process. ``processes`` is in order."""
    earlier: dict[tuple[str, str], tuple[str, str]] = {}
    changes: dict[Path, _Changes] = {}
    for process in processes:
        for name, kind, nodeid in process.relied:
            if (known := earlier.get((name, kind))) is None:
                continue
            found = changes.setdefault(process.log, {})
            place, fails = (process.number, nodeid), name == ACCEPTED
            if place not in found or (fails and not found[place].fails):
                found[place] = Change(nodeid, known[0], fails, (process.worker, known[1]))
        for key, nodeid in process.first.items():
            earlier.setdefault(key, (nodeid, process.worker))
    return changes


def _change_record(record: dict[str, Any], change: Change) -> bool:
    """Change the report of one phase of a test, if that phase decided its result.

    Returns whether it says so now. It may have said so before, if the run was resumed.
    """
    said = _flatten_longrepr_detail(record.get("longrepr"))[0].removeprefix(_XFAILED)
    if "wasxfail" not in record and isinstance(record.get("longrepr"), list):
        said = str(record["longrepr"][-1])
    first, _, rest = said.partition("\n")
    if change.text in first:
        return True
    if record.get("outcome") == "failed" or not (
        record.get("outcome") == "skipped" or (change.fails and record.get("when") == "call")
    ):
        return False
    expected = record.pop("wasxfail", None)
    text = f"{first}; {change.text}" if first else change.text
    records = _classifications(record)
    if not change.fails:
        if expected is not None:
            record["wasxfail"] = f"{expected}; {change.text}"
        if expected is None and isinstance(record.get("longrepr"), list):
            record["longrepr"][-1] = text
        else:
            record["longrepr"] = f"{_XFAILED}{text}" + (f"\n{rest}" if rest else "")
        for each in records[-1:]:
            each["summary"] = f"{each.get('summary') or first}; {change.text}"
        return True
    outcome, severity = derive_verdict("self_contradiction", "lifecycle")
    verdict: dict[str, Any] = {"reason": "self_contradiction", "kind": "lifecycle"}
    verdict |= {"outcome": outcome, "severity": severity, "summary": text}
    if records and records[-1].get("reason") == "not_operational":
        records[-1] |= verdict
    else:
        records.append(asdict(Classification(label="request accepted earlier", **verdict)))
    record["outcome"] = "failed"
    record["longrepr"] = f"Failed: {text}" + (f"\n{rest}" if rest else "")
    return True


def _classifications(record: dict[str, Any]) -> list[dict[str, Any]]:
    """The classification records of ``record``, which gets an empty list if it has none."""
    properties = record.setdefault("user_properties", [])
    for pair in properties:
        if pair[0] == "pkcs11_classification":
            found: list[dict[str, Any]] = pair[1]
            return found
    properties.append(["pkcs11_classification", []])
    return _classifications(record)


def _rewrite(log: Path, target: Path, changes: _Changes) -> list[tuple[str, Change]]:
    """Copy ``log`` to ``target`` with ``changes``. Returns those that apply, and their units."""
    number, unit = 0, ""
    done: list[tuple[str, Change]] = []
    temporary = target.with_name(target.name + ".settled")
    try:
        with log.open("rb") as lines, temporary.open("wb") as out:
            for line in lines:
                if _START in line:
                    number += 1
                elif _UNIT in line:
                    unit = str((parse_report_log_line(line) or {}).get("target") or "")
                elif _TEST in line and (record := parse_report_log_line(line)) is not None:
                    change = changes.get((number, str(record.get("nodeid"))))
                    if change is not None and _change_record(record, change):
                        done.append((unit, replace(change, phase=str(record.get("when")))))
                        line = json.dumps(record).encode() + b"\n"  # noqa: PLW2901
                out.write(line)
        if done or log != target:
            replace_when_free(temporary, target)
    finally:
        temporary.unlink(missing_ok=True)
    return list(dict.fromkeys(done))  # a test that was run again has more than one report


def settle_run(state_file: Path, state: FileRunState) -> list[Change]:
    """Correct the results of a finished run, before its reports are written from them."""
    units = {_report_record_cache_path(state_file, unit): unit for unit in state.units}
    found = _compare(p for log in units if log.is_file() for p in _processes(log))
    done: list[Change] = []
    for log, changes in found.items():
        of_unit = [change for _unit, change in _rewrite(log, log, changes)]
        done += of_unit
        if not (failed := sum(change.fails for change in of_unit)):
            continue
        for index, result in enumerate(state.results):
            if result.target != units[log]:
                continue
            if result.status in ("passed", "skipped"):
                result = replace(result, status="failed", returncode=1)  # noqa: PLW2901
            # The output of the process itself still counts them as something else.
            said = f"\n[after the run: {failed} more failed, see their results]\n"
            if said not in result.stdout:
                result = replace(result, stdout=result.stdout + said)  # noqa: PLW2901
            state.results[index] = result
    return done


def settle_shards(
    reports: Sequence[Path], payloads: Mapping[Path, dict[str, Any]], folder: Path
) -> tuple[list[Path], list[Change], list[str]]:
    """Correct merged results as if one run had taken all files, in the order of their paths.

    ``payloads`` has the contents of ``results.json`` for each report, which are corrected.
    A report that changes is written anew in ``folder``. Returns the reports to use, the
    changes, and a warning for everything that could not be corrected.
    """
    notes = [p for log in reports if log.is_file() for p in _processes(log)]
    found = _compare(sorted(notes, key=lambda process: process.file))
    done: list[Change] = []
    warnings: list[str] = []
    paths = list(reports)
    for index, log in enumerate(reports):
        if log not in found:
            continue
        payload, copy = payloads[log], folder / f"{index}.jsonl"
        try:
            changes = _rewrite(log, copy, found[log])
        except OSError as exc:
            warnings.append(
                f"{log.parent}: {len(found[log])} results that another shard sheds light on "
                f"stay as they are, their report cannot be copied: {exc}"
            )
            continue
        paths[index] = copy
        done += [change for _unit, change in changes]
        units = _Units(str(unit["target"]) for unit in payload["units"])
        changed: dict[str, bool] = {}
        for unit, change in changes:
            if (name := units.find(unit, change.nodeid)) is not None:
                changed[name] = changed.get(name, False) or change.fails
            else:
                warnings.append(
                    f"{log.parent}: results.json has no unit for {change.nodeid}, "
                    f"only the report says that {change.text}"
                )
        before, after = (
            _build_per_unit_details_from_record_map(_records_of(path, units, changed))
            for path in (log, copy)
        )
        for each in payload["units"]:
            if (name := str(each["target"])) in changed:
                _recount(payload["summary"], each, before[name], after[name], changed[name])
    return paths, done, warnings


class _Units:
    """The units of a ``results.json``, to be found by a name from the report of the same run.

    The report names what each process was given, and the tests relative to some folder. The
    units have absolute paths, and are whole files or single tests.
    """

    def __init__(self, names: Iterable[str]) -> None:
        self._names = set(names)
        self._by_file: dict[tuple[str, str], list[tuple[tuple[str, ...], str]]] = {}
        for name in self._names:
            parts, test = self._split(name)
            self._by_file.setdefault((parts[-1], test), []).append((parts, name))

    @staticmethod
    def _split(name: str) -> tuple[tuple[str, ...], str]:
        file, _, test = testcases_tail(name).partition("::")
        return PurePosixPath(file).parts or ("",), test

    def find(self, unit: str, nodeid: str) -> str | None:
        """The unit with ``nodeid``, which was run as ``unit``. None if there is not just one."""
        for name in (unit, _none_file_group_key(nodeid)):
            if name in self._names:
                return name
        for name in (nodeid, unit):
            parts, test = self._split(name)
            for wanted in dict.fromkeys((test, "")):
                found = [
                    each
                    for its, each in self._by_file.get((parts[-1], wanted), ())
                    if all(a == b for a, b in zip(reversed(its), reversed(parts), strict=False))
                ]
                if found:
                    return found[0] if len(found) == 1 else None
        return None


def _records_of(
    log: Path, units: _Units, wanted: Collection[str]
) -> dict[str, list[dict[str, Any]]]:
    found: dict[str, list[dict[str, Any]]] = {name: [] for name in wanted}
    unit = ""
    for record in iter_report_log_records(log) if found else ():
        if record.get("$report_type") == "IsolatedUnitReport":
            unit = str(record.get("target") or "")
        name = units.find(unit, str(record.get("nodeid") or ""))
        if name in found:
            found[name].append(record)
    return found


def _recount(
    summary: dict[str, Any],
    unit: dict[str, Any],
    before: Mapping[str, Any],
    after: Mapping[str, Any],
    fails: bool,
) -> None:
    """Give a unit of ``results.json`` and the ``summary`` of all units the new results."""
    for outcome, count in after["counts"].items():
        for counts in (summary, unit["counts"]):
            counts[outcome] = counts.get(outcome, 0) + count - before["counts"].get(outcome, 0)
    for part in ("tests", "skip_reasons"):
        unit.pop(part, None)
        if after.get(part):
            unit[part] = after[part]
    if fails and unit.get("status") in ("passed", "skipped"):
        unit |= {"status": "failed", "returncode": 1}


def describe_changes(changes: Sequence[Change], most: int = 20) -> Iterator[str]:
    """One line for each result that changed, for the end of the console output."""
    for fails, title in ((True, "FAILED"), (False, "NOTE")):
        these = [each for each in changes if each.fails is fails]
        yield from (f"{title} {each.nodeid}: {each.text}" for each in these[:most])
        if more := len(these) - most:
            if more > 0:
                yield f"{title} ... and {more} more, see results.json"
