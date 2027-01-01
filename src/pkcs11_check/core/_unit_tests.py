"""Which tests a file, class or function unit has, and which of them have a result."""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pkcs11_check.core._report_records import _report_record_cache_path
from pkcs11_check.core._run_units import (
    _TIMEOUT_RETURN_CODE,
    FileKeys,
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
from pkcs11_check.core.child_progress import is_started_test, running_test
from pkcs11_check.core.collection import CollectedPytestItem
from pkcs11_check.core.crash_codes import (
    death_text,
    external_kill_cause,
    external_kill_text,
    is_crash_returncode,
    is_external_kill,
)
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


@dataclass
class DeathCount:
    """The processes of a file that died, for the limit on crashes per file.

    A process that something else killed says nothing about the module, so it does not use up
    the allowance for crashes and hangs. Such kills have the same allowance of their own, so
    that a machine without memory does not go through a whole file one kill at a time.
    """

    own: int = 0
    killed: int = 0

    def add(self, *, killed: bool) -> None:
        if killed:
            self.killed += 1
        else:
            self.own += 1

    def reached(self, limit: int) -> bool:
        return max(self.own, self.killed) >= limit > 0

    def text(self, limit: int) -> str:
        """What reached the limit."""
        if self.own >= limit:
            return f"{self.own} confirmed crashes and timeouts"
        return f"{self.killed} processes killed from outside"

    def progress(self, limit: int) -> str:
        return f"{self.own}/{limit}" if self.own >= limit else f"{self.text(limit)}, limit {limit}"


#: The status and the exit code of a process that died.
Death = tuple[str, int]


def how_it_died(status: str, returncode: int) -> str:
    """``killed`` for a process that something else ended, else its status."""
    return "killed" if status == "crashed" and is_external_kill(returncode) else status


def name_in_file(nodeid: str) -> str:
    """The part of a node-id after its file; the file has more than one spelling."""
    return nodeid.partition("::")[2]


def names_by_file(items: Iterable[CollectedPytestItem]) -> dict[str, list[str]]:
    """The names of the tests in each file of a run."""
    keys = FileKeys()
    names: dict[str, list[str]] = {}
    for item in items:
        names.setdefault(keys[item.file_path], []).append(name_in_file(item.nodeid))
    return names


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

    A test counts as soon as it has started, as in a shard receipt, but not if the run was
    interrupted while it was running.
    """
    file_key = _unit_file_key(unit)
    found: set[str] = set()
    ended: set[str] = set()
    interrupted: set[str] = set()
    for result in state.results:
        if _unit_file_key(result.target) != file_key:
            continue
        found.add(name_in_file(result.target))
        running = ""
        for record in _records_of(state, state_file, result.target):
            if not is_started_test(record):
                continue
            name = name_in_file(str(record.get("nodeid", "")))
            found.add(name)
            if record.get("$report_type") != "TestReport":
                running = name  # when its process ended
            elif record.get("when") != "setup" or record.get("outcome") != "passed":
                ended.add(name)
        dead = state.dead_tests.get(result.target, {}).get("tests", ())
        if result.cut_off and running not in {
            *ended,
            *(name_in_file(str(entry.get("nodeid", ""))) for entry in dead),
        }:
            interrupted.add(running)
    return found - (interrupted - ended)


def _deaths(
    state: FileRunState,
) -> tuple[Mapping[str, list[Death]], Mapping[str, list[Death]]]:
    """List how the processes of each unit died, and those from before its last start.

    A unit starts a second time when the runner was killed before it saved a result. After a
    daemon recovery the processes before the new start are no longer in the state.
    """
    deaths: defaultdict[str, list[Death]] = defaultdict(list)
    earlier: defaultdict[str, list[Death]] = defaultdict(list)
    for process in state.process_observations:
        target = str(process.get("target"))
        if process.get("role") == "unit" and target in deaths:
            earlier[target] += deaths.pop(target)
        end = process.get("termination")
        if process.get("role") in {"unit", "retry"} and isinstance(end, Mapping):
            code = end.get("raw_code")
            if end.get("kind") == "timeout":
                deaths[target].append(("timeout", _TIMEOUT_RETURN_CODE))
            elif isinstance(code, int) and (
                is_crash_returncode(code) or end.get("kind") == "abrupt_exit"
            ):
                deaths[target].append(("crashed", code))
    return deaths, earlier


def unit_deaths(state: FileRunState) -> Mapping[str, list[Death]]:
    """List how each unit and its retries died, in order, also before a resume.

    Only the last start of a unit and its retries belong to its result.
    """
    return _deaths(state)[0]


def crash_returncode(*codes: int | None) -> int:
    """The first exit code of a crash; without one, the first code: a kill hides no crash."""
    known = [code for code in codes if code is not None]
    return next((code for code in known if not is_external_kill(code)), known[0])


def kill_note(returncode: int) -> str:
    """What a line on the terminal adds for a process that something else ended."""
    return f": the process {death_text(returncode)}" if is_external_kill(returncode) else ""


_DEATH = {"crashed": ("crashed", "crash"), "timeout": ("timed out", "timeout")}


def death_words(status: str, returncode: int) -> tuple[str, str, str]:
    """How to tell a crash, a hang or a kill: a verb, a noun and what may be the cause."""
    if how_it_died(status, returncode) == "killed":
        verb = f"was {external_kill_text(returncode)}"
        return verb, "kill", f" ({external_kill_cause(returncode)})"
    if status == "crashed" and not is_crash_returncode(returncode):
        return f"was ended by the module (exit code {returncode})", "exit", ""
    return *_DEATH[status], ""


def culprit_entries(
    nodeid: str,
    died: str,
    output: str,
    *,
    alone: str,
    closing: str | None = None,
    detail: Mapping[str, Any] | None = None,
    verified: bool,
    died_with: int,
    returncode: int,
    stdout: str,
    stderr: str,
) -> list[dict[str, Any]]:
    """Return the report entries of a test that was active when its file crashed or hung.

    ``died``, ``died_with`` (its exit code) and ``output`` are of the file's process, the rest is
    of the process that then ran the test alone; ``detail`` is its report, and ``closing`` says
    where it died if the test already had its result. What the file did is
    always a finding, whatever the test does alone. A crash alone after a hang in the file is a
    second one. If one of the two processes crashed and something else killed the other one, the
    crash is the finding.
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
    verb, noun, cause = death_words(died, died_with)
    killed, killed_alone = (
        how_it_died(status, code) == "killed"
        for status, code in ((died, died_with), (alone, returncode))
    )
    then = ""
    if closing and outcomes and alone == died and not (killed or killed_alone):
        (alone, *others), then = set(outcomes.values()), f", and then its process {verb} {closing}"
        alone = "failed" if others else alone
        verified = True  # the test ran to its end
    if killed_alone:
        verb_alone, _, cause_alone = death_words(alone, returncode)
        own = f"The test {verb_alone} when it ran alone{cause_alone}.\n{own}"
    if alone == died and killed == killed_alone:
        again = "" if killed else f"The test {verb} again when it ran alone.\n"
        original = f"\nOriginal {noun} detail of the file-level run: {output}"
        return [{**entry, "longrepr": f"{again}{own}{original}", **captured}]
    if not verified:
        how, result = "incomplete", f"its confirmation ended early with exit code {returncode}"
    elif killed_alone:
        how, result = "killed", f"its confirmation {verb_alone}"
    elif alone == "timeout":
        how, result = alone, "its confirmation timed out"
    else:
        how, result = alone, f"the test {alone} in isolation{then}"
    in_file = {
        **entry,
        "isolation_outcome": f"{how}-in-isolation",
        "longrepr": (
            f"File-level pytest run {verb} while this test was active{cause}; {result}. "
            f"Original {noun} detail: {output}"
        ),
    }
    if killed or killed_alone or then:
        in_file["returncode"] = died_with
    if alone == died == "crashed":
        if killed:
            return [{**entry, "longrepr": f"{own}\n{in_file['longrepr']}", **captured}]
        return [{**in_file, **captured}]
    if alone == "crashed" or (killed and alone == "timeout"):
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
        verb, noun, cause = death_words(died, returncode)
        entry = {
            "nodeid": nodeid,
            "outcome": died,
            "evidence_type": "provider",
            "returncode": returncode,
            "longrepr": (
                f"File-level pytest run {verb} while this test was active{cause}; the run was cut "
                f"off before the test had run alone. Original {noun} detail: {output}"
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


def death_without_test(
    unit: str, died: str, returncode: int, output: str, where: str | None = None
) -> dict[str, Any]:
    """The report entry of a file whose process died while no test was running.

    ``where`` is the step of its end, if that is known. Of a test that ran alone, ``unit`` is
    the test. The entry is about its file all the same, because the test keeps its own result.
    """
    verb, _, cause = death_words(died, returncode)
    file, alone, _ = unit.partition("::")
    step = f" ({where}, after {unit})" if alone and where else f" ({where})" if where else ""
    return {
        "nodeid": file,
        "outcome": died,
        "evidence_type": "provider",
        "returncode": returncode,
        "longrepr": (
            f"The test process {verb} while no test was running"
            f"{step or ', for example in the final C_Finalize'}{cause}. Detail: {output}"
        ),
    }


def name_dead_test(
    state: FileRunState,
    unit: str,
    log: Path | None,
    died: str,
    returncode: int,
    output: str,
    *,
    closing: str | None,
) -> None:
    """Name the test that was running when the process of a file died and does not run again.

    ``closing``: it died in this step after its last test, so the entry is about the file, and
    a single test that ran alone keeps its result.
    """
    nodeid = running_test(iter_report_log_records(log)) if log is not None else None
    alone = nodeid is not None and name_in_file(nodeid) == name_in_file(unit)
    if alone or (nodeid is None and not closing):
        return  # the report names the unit itself
    verb, _, cause = death_words(died, returncode)
    entry = {
        "nodeid": nodeid,
        "outcome": died,
        "evidence_type": "provider",
        "returncode": returncode,
        "longrepr": f"The process of the file {verb} while this test was active{cause}.\n{output}",
    }
    if nodeid is None:
        entry = death_without_test(unit, died, returncode, output, closing)
    remember_dead_tests(state, unit, _merge_special_entries_into_detail(None, [entry]))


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
            # A kill has the status of a crash.
            deaths = Counter(status for status, _ in deaths_by_unit.get(target, ()))
            entry: dict[str, Any] = {"nodeid": target, "outcome": result.status}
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
        # A kill comes last: it shares the count of a crash.
        for status, code in sorted(
            earlier.get(target, ()), key=lambda death: how_it_died(*death) == "killed"
        ):
            counts = details.get(target, {}).get("counts", {})
            if result.status in {status, "escalated"} or counts.get(status, 0):
                continue  # it happened again
            verb, _, cause = death_words(status, code)
            entry = {
                "nodeid": target,
                "outcome": status,
                "evidence_type": "provider",
                "longrepr": (
                    f"The test process {verb}{cause}, and the runner was killed before it "
                    "saved the result. It did not happen again when the resumed run repeated it."
                ),
            }
            if cause:
                entry["returncode"] = code
            details[target] = _merge_special_entries_into_detail(details.get(target), [entry])
