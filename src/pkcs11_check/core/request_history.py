"""What a test process could not know: what the earlier files of the run had accepted.

A module that accepted a request once and refuses the same one later contradicts itself. Each
test file runs in its own process, and with several workers on another token and at the same
time as others. So a process judges by what it saw itself, and notes in its report log what it
saw accepted and which of its verdicts rest on "nobody had this accepted" (`raw.rv`). This
module compares the notes when all files are done, in the order of the files and of the tests in
them, whichever process came first in time. It makes no call to the module.

What a module refuses for want of a login is compared with all files, also with later ones:
without a PIN nobody logs in between them. The same goes for a function that it says it does not
have. If the function worked, but only for other requests, a skip becomes an expected failure.
So does a skip for a use without its flag, if an earlier test had that use.

An operation such as `C_Sign` is compared by the amount of its data: an error without a reason
contradicts an earlier test that did the same with as much data or more.
"""

from __future__ import annotations

import json
import stat
import tempfile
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
from pkcs11_check.core._run_units import _flatten_longrepr_detail, _unit_file_key
from pkcs11_check.core.missing_functions import missing_in, works_elsewhere
from pkcs11_check.core.nodeids import testcases_tail
from pkcs11_check.core.report_log import (
    TEST_REPORT_TYPE,
    iter_report_log_records,
    parse_report_log_line,
    records_of_types,
)
from pkcs11_check.raw.rv import (
    ACCEPTED,
    ASSUMED_LIMIT,
    ASSUMED_MISSING,
    ASSUMED_NEVER,
    ASSUMED_NEW,
    ASSUMED_UNUSED,
    MOST_DATA,
    OBJECT_REFUSED,
    OBJECT_TAKEN,
    REQUEST_REPORT,
    WORKS,
)

_START = "SessionStart"
_UNIT = "IsolatedUnitReport"
_XFAILED = "_pytest.outcomes.XFailed: "


type _Key = tuple[str, str]


@dataclass(frozen=True, slots=True)
class _Note:
    """One request that a test had accepted, or that its verdict assumes nobody had accepted."""

    nodeid: str
    #: Where the test is in its file: its index, after that of its class. None if not known.
    place: tuple[int, ...] | None
    process: _Process

    @property
    def file(self) -> tuple[Any, ...]:
        """The test file, for the order in which one run would take the files."""
        if self.process.file is not None:
            return (self.process.file,)
        return _file_parts(self.nodeid) or _file_parts(self.process.target)

    @property
    def order(self) -> tuple[Any, ...]:
        return (self.file, self.place is None, self.place or ())

    def is_before(self, other: _Note) -> bool:
        """Whether one run in the normal order has this one first, as far as that is known."""
        here, there = self.file, other.file
        if here != there:  # but it can be one file, seen from two folders
            return here < there and not _is_tail(here, there)
        if self.place is None or other.place is None:
            return False
        if self.place != other.place:
            return self.place < other.place
        # A test that was run again after its process died. Two shards say nothing about that.
        first, second = self.process, other.process
        return first.run == second.run and first.number < second.number


@dataclass
class _Process:
    """The notes of one test process."""

    log: Path
    number: int
    #: The number of the log. Only its own processes are in the order in which they ran.
    run: int = 0
    #: The place of the test file in the run, if one run had the file.
    file: int | None = None
    target: str = ""
    worker: str = ""
    #: The name of the shard, if several are merged.
    shard: str = ""
    #: Each kind with the first test that had it accepted.
    first: dict[_Key, _Note] = field(default_factory=dict)
    relied: list[tuple[_Key, _Note]] = field(default_factory=list)
    #: Those of `relied` that also a later test contradicts.
    never: list[tuple[_Key, _Note]] = field(default_factory=list)
    #: The most data that each kind of operation worked with, and the amounts that failed.
    most: list[tuple[str, int, _Note]] = field(default_factory=list)
    failed: list[tuple[str, int, _Note]] = field(default_factory=list)


def _file_parts(name: str) -> tuple[str, ...]:
    return PurePosixPath(testcases_tail(name).partition("::")[0]).parts


def _is_tail(one: Sequence[Any], other: Sequence[Any]) -> bool:
    """Whether the shorter one of two paths is the end of the longer one."""
    return all(a == b for a, b in zip(reversed(one), reversed(other), strict=False))


@dataclass(frozen=True)
class Change:
    """A result that is seen in another light because of another test."""

    nodeid: str
    other: str
    #: The same request was accepted, so the refusal is a failure. Otherwise see `offers`, or a
    #: similar object was accepted, which the result only mentions.
    fails: bool
    #: Worker and shard of this test and of the other one, empty if there is only one.
    workers: tuple[str, str] = ("", "")
    shards: tuple[str, str] = ("", "")
    #: Whether the other test comes later. See `ASSUMED_NEVER` for when that matters.
    later: bool = False
    #: The part of the test that the changed report is about.
    phase: str = "call"
    #: The function that worked, if the test was skipped as if the module did not have it.
    offers: str = ""
    #: The two tests did the same operation, with other data.
    operation: bool = False
    #: The test was skipped for a use without its flag, and the other one had that use.
    used: bool = False

    @property
    def finding(self) -> str:
        """The text without the worker and the shard: merged again, they are not known."""
        if self.offers:
            return works_elsewhere(self.offers, self.other)
        what = "module accepted the same request"
        if self.operation:
            what = "module did the same operation with as much data"
        if self.used:
            what = "module accepted this use"
        elif not self.fails:
            alike = "same class, key type, curve and names of attributes"
            what = f"token took a similar object ({alike})"
        when = "later" if self.later else "earlier"
        return f"the {what} {when} in this run, in {self.other}"

    @property
    def text(self) -> str:
        (here, there), (shard, other_shard) = self.workers, self.shards
        if shard != other_shard:
            other, this = (
                f" on the token of worker {each}" if each else "" for each in (there, here)
            )
            return (
                f"{self.finding} (in shard {other_shard}{other}, "
                f"this test was in shard {shard}{this})"
            )
        if here != there:
            return f"{self.finding} (on the token of worker {there}, this test used that of {here})"
        return self.finding


type _Changes = dict[tuple[int, str], Change]


def corrected_outcome(outcome: str | None, phases: Mapping[str, str]) -> str | None:
    """The outcome of a test if ``phases`` of it have another outcome now.

    That is ``failed``, or ``xfailed`` for what was a skip. A crash or a timeout is worse, and a
    test without an outcome has not finished: they stay.
    """
    if outcome not in ("passed", "skipped", "xfailed", "xpassed", "failed"):
        return outcome
    failed = {name for name, now in phases.items() if now == "failed"}
    if not failed:
        return "xfailed" if outcome == "skipped" else outcome
    return "failed" if failed == {"call"} else "error"


def _processes(
    log: Path, run: int = 0, file: int | None = None, shard: str = ""
) -> Iterator[_Process]:
    """The notes in ``log``. Only the lines that matter are parsed: a log can be very large."""
    process = _Process(log, 0, run, file, shard=shard)
    with log.open("rb") as lines:
        for _line, kind, note in records_of_types(lines, _START, _UNIT, REQUEST_REPORT):
            if note is None:
                continue
            if kind == _START:
                yield process
                process = _Process(log, process.number + 1, run, file, shard=shard)
            elif kind == _UNIT:
                process.target = process.target or str(note.get("target") or "")
            else:
                place = note.get("place")
                known = isinstance(place, list) and all(isinstance(each, int) for each in place)
                here = _Note(
                    str(note.get("nodeid") or ""),
                    tuple(place) if known and place else None,
                    process,
                )
                process.worker = str(note.get("worker") or "")
                for name in (ACCEPTED, OBJECT_TAKEN, WORKS):
                    if name in note:
                        process.first.setdefault((name, str(note[name])), here)
                for name, of in (
                    (ASSUMED_NEW, ACCEPTED),
                    (ASSUMED_UNUSED, ASSUMED_UNUSED),
                    (OBJECT_REFUSED, OBJECT_TAKEN),
                ):
                    if name in note:
                        process.relied.append(((of, str(note[name])), here))
                for name, of in ((ASSUMED_NEVER, ACCEPTED), (ASSUMED_MISSING, WORKS)):
                    if name in note:
                        process.never.append(((of, str(note[name])), here))
                for name, sizes in ((MOST_DATA, process.most), (ASSUMED_LIMIT, process.failed)):
                    if name in note and isinstance(size := note.get("size"), int):
                        sizes.append((str(note[name]), size, here))
    yield process


def _compare(processes: Iterable[_Process]) -> dict[Path, _Changes]:
    """The results to change, by log and by number of the process."""
    earliest: dict[_Key, _Note] = {}
    relied: list[tuple[_Key, _Note, bool]] = []
    most: dict[str, list[tuple[int, _Note]]] = {}
    failed: list[tuple[str, int, _Note]] = []
    for process in processes:
        for key, note in process.first.items():
            if key not in earliest or note.order < earliest[key].order:
                earliest[key] = note
        relied += [(*each, False) for each in process.relied]
        relied += [(*each, True) for each in process.never]
        for digest, size, note in process.most:
            most.setdefault(digest, []).append((size, note))
        failed += process.failed
        process.first, process.relied, process.never = {}, [], []
        process.most, process.failed = [], []
    for digest, size, note in failed:
        enough = [other for its, other in most.get(digest, ()) if its >= size]
        if before := [other for other in enough if other.is_before(note)]:
            key = (MOST_DATA, f"{digest} {size}")
            earliest[key] = min(before, key=lambda each: each.order)
            relied.append((key, note, False))
    changes: dict[Path, _Changes] = {}
    for key, note, also_later in relied:
        wanted = (ACCEPTED, key[1]) if key[0] == ASSUMED_UNUSED else key
        if (known := earliest.get(wanted)) is None:
            continue
        if not (is_before := known.is_before(note)) and not also_later:
            continue
        found = changes.setdefault(note.process.log, {})
        place, fails = (note.process.number, note.nodeid), key[0] in (ACCEPTED, MOST_DATA)
        offers = key[1] if key[0] == WORKS else ""
        have = found.get(place)
        if have is None or (fails, offers) > (have.fails, have.offers):
            workers = (note.process.worker, known.process.worker)
            shards = (note.process.shard, known.process.shard)
            later = not is_before
            found[place] = Change(
                note.nodeid,
                known.nodeid,
                fails,
                workers,
                shards,
                later,
                offers=offers,
                operation=key[0] == MOST_DATA,
                used=key[0] == ASSUMED_UNUSED,
            )
    return changes


def _change_record(record: dict[str, Any], change: Change) -> bool:
    """Change the report of one phase of a test, if that phase decided its result.

    Returns whether it says so now. It may have said so before, if the run was resumed.
    """
    said = _flatten_longrepr_detail(record.get("longrepr"))[0].removeprefix(_XFAILED)
    if "wasxfail" not in record and isinstance(record.get("longrepr"), list):
        said = str(record["longrepr"][-1])
    first, _, rest = said.partition("\n")
    if change.finding in first:
        return True
    if change.offers:
        return _expect_function_that_works(record, change, first)
    if change.used:
        return _expect_use_that_worked(record, change, first)
    if record.get("outcome") == "failed" or not (
        record.get("outcome") == "skipped" or (change.fails and record.get("when") == "call")
    ):
        return False
    if not change.fails and not _wanted_the_object(record):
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
        label = f"request accepted {'later' if change.later else 'earlier'}"
        records.append(asdict(Classification(label=label, **verdict)))
    record["outcome"] = "failed"
    record["longrepr"] = f"Failed: {text}" + (f"\n{rest}" if rest else "")
    return True


def _expect_function_that_works(record: dict[str, Any], change: Change, said: str) -> bool:
    """Make an expected failure of a skip that ``said`` that the module lacks the function."""
    found = missing_in(said)
    if record.get("outcome") != "skipped" or "wasxfail" in record or found is None:
        return False
    function, tag = found
    text = f"{change.text} {tag}"
    outcome, severity = derive_verdict("not_operational", None)
    verdict = Classification(
        reason="not_operational",
        outcome=outcome,
        severity=severity,
        label=f"{function} refused",
        operation=function,
        expected_ckr=["CKR_OK"],
        actual_ckr="CKR_FUNCTION_NOT_SUPPORTED",
        summary=text,
    )
    _classifications(record).append(asdict(verdict))
    record |= {"wasxfail": text, "longrepr": f"{_XFAILED}{text}"}
    return True


def _expect_use_that_worked(record: dict[str, Any], change: Change, said: str) -> bool:
    """Make an expected failure of a skip that ``said`` that a use has no flag."""
    if record.get("outcome") != "skipped" or "wasxfail" in record:
        return False
    text = f"{said.removeprefix('Skipped: ')}; {change.text}"
    outcome, severity = derive_verdict("not_operational", None)
    verdict = Classification(
        reason="not_operational",
        outcome=outcome,
        severity=severity,
        label="a use without its flag",
        operation=text.partition(":")[0],
        expected_ckr=["CKR_OK"],
        actual_ckr="CKR_MECHANISM_INVALID",
        summary=text,
    )
    _classifications(record).append(asdict(verdict))
    record |= {"wasxfail": text, "longrepr": f"{_XFAILED}{text}"}
    return True


def _wanted_the_object(record: Mapping[str, Any]) -> bool:
    """Whether an expected failure or a skip can be due to an object that was refused.

    A test of bad input wants a refusal. If it reports the code, or something else about the
    object, then it does not matter what the token took earlier.
    """
    for name, found in record.get("user_properties") or ():
        if name == "pkcs11_classification" and found and "wasxfail" in record:
            return bool(found[-1].get("reason") == "not_operational")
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
    # A name that nobody can know: the report may be in a folder where others can write.
    made, name = tempfile.mkstemp(dir=target.parent, prefix=target.name, suffix=".settled")
    temporary = Path(name)
    try:
        with open(made, "wb") as out, log.open("rb") as lines:
            for line, kind, record in records_of_types(lines, _START, _UNIT, TEST_REPORT_TYPE):
                if record is None:
                    pass
                elif kind == _START:
                    number += 1
                elif kind == _UNIT:
                    unit = str(record.get("target") or "")
                else:
                    change = changes.get((number, str(record.get("nodeid"))))
                    if change is not None and _change_record(record, change):
                        done.append((unit, replace(change, phase=str(record.get("when")))))
                        if record != parse_report_log_line(line):  # it may have said so before
                            line = json.dumps(record).encode() + b"\n"  # noqa: PLW2901
                out.write(line)
        if done or log != target:
            if target.exists():
                temporary.chmod(stat.S_IMODE(target.stat().st_mode))
            replace_when_free(temporary, target)
    finally:
        temporary.unlink(missing_ok=True)
    return list(dict.fromkeys(done))  # a test that was run again has more than one report


def settle_log(log: Path) -> list[Change]:
    """Correct the report log of a run that had one process for all files."""
    changes = _compare(_processes(log)).get(log)
    return [change for _unit, change in _rewrite(log, log, changes)] if changes else []


def settle_run(state_file: Path, state: FileRunState) -> list[Change]:
    """Correct the results of a finished run, before its reports are written from them."""
    units = {_report_record_cache_path(state_file, unit): unit for unit in state.units}
    files: dict[str, int] = {}
    for unit in state.units:
        files.setdefault(_unit_file_key(unit), len(files))
    found = _compare(
        process
        for run, (log, unit) in enumerate(units.items())
        if log.is_file()
        for process in _processes(log, run, files[_unit_file_key(unit)])
    )
    done: list[Change] = []
    for log, changes in found.items():
        of_unit = [change for _unit, change in _rewrite(log, log, changes)]
        done += of_unit
        if not (failed := sum(change.fails for change in of_unit)):
            continue
        for index, result in enumerate(state.results):
            if result.target != units[log]:
                continue
            if result.status == "passed":
                result = replace(result, status="failed", returncode=1)  # noqa: PLW2901
            # The output of the process itself still counts them as something else.
            said = f"\n[after the run: {failed} more failed, see their results]\n"
            if said not in result.stdout:
                result = replace(result, stdout=result.stdout + said)  # noqa: PLW2901
            state.results[index] = result
    return done


def settle_shards(
    reports: Sequence[Path],
    payloads: Mapping[Path, dict[str, Any]],
    folder: Path,
    names: Sequence[str],
) -> tuple[list[Path], list[Change], list[str]]:
    """Correct merged results as if one run had taken all files, in the order of their paths.

    ``names`` are those of the shards, for the texts: each may have used another token.
    ``payloads`` has the contents of ``results.json`` for each report, which are corrected.
    A report that changes is written anew in ``folder``. Returns the reports to use, the
    changes, and a warning for everything that could not be corrected.
    """
    found = _compare(
        process
        for run, (log, name) in enumerate(zip(reports, names, strict=True))
        if log.is_file()
        for process in _processes(log, run, shard=name)
    )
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
                    if _is_tail(its, parts)
                ]
                if found:
                    return found[0] if len(found) == 1 else None
        return None


def _records_of(
    log: Path, units: _Units, wanted: Collection[str]
) -> dict[str, list[dict[str, Any]]]:
    """The records of each ``wanted`` unit, for its totals: these never need the long traces."""
    found: dict[str, list[dict[str, Any]]] = {name: [] for name in wanted}
    unit = ""
    for record in iter_report_log_records(log) if found else ():
        if record.get("$report_type") == "IsolatedUnitReport":
            unit = str(record.get("target") or "")
        name = units.find(unit, str(record.get("nodeid") or ""))
        if name in found:
            if isinstance(properties := record.get("user_properties"), list):
                record["user_properties"] = [
                    pair for pair in properties if not pair or pair[0] != "pkcs11_rv_trace"
                ]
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
    if fails and unit.get("status") == "passed":
        unit |= {"status": "failed", "returncode": 1}


def describe_changes(changes: Sequence[Change], most: int = 20) -> Iterator[str]:
    """One line for each result that changed, for the end of the console output."""
    for fails, title in ((True, "FAILED"), (False, "NOTE")):
        these = [each for each in changes if each.fails is fails]
        yield from (f"{title} {each.nodeid}: {each.text}" for each in these[:most])
        if more := len(these) - most:
            if more > 0:
                yield f"{title} ... and {more} more, see results.json"
