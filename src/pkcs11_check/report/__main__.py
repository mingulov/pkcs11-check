"""CLI: generate per-provider conformance reports from at-source classifications.

Single provider::

    pkcs11-check-report --report-log report.jsonl \\
        [--results-json results.json] --provider my-module --out out/

Multiple providers (repeat ``--report-log NAME=path``; ``--results-json`` too)::

    pkcs11-check-report \\
        --report-log module-a=a.jsonl --report-log module-b=b.jsonl \\
        --results-json module-a=a.results.json \\
        --out out/

Also callable as ``python -m pkcs11_check.report``.

For each provider this writes ``<out>/<provider>.md`` (render),
``<out>/<provider>.fail.md`` (every different failure and crash),
``<out>/<provider>.xfail.md`` (all expected failures) and
``<out>/<provider>.jsonl`` (one enriched group per line). With more than one
provider it also writes ``<out>/_index.md`` (counts table + top themes + links)
and ``<out>/_universal.md`` (cross-provider correlation).

Known-issue enrichment is driven by a module-issues file resolved in this order:

1. ``--module-issues PATH`` CLI flag
2. ``PKCS11_CHECK_MODULE_ISSUES`` environment variable
3. No enrichment (empty)
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
import unicodedata
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any
from urllib.parse import quote

from pkcs11_check.core._file_replace import UNENCODABLE, output_problem
from pkcs11_check.core._jsonl_extract import extract_run_ids_from_jsonl
from pkcs11_check.core.compare_results import counts_problem, missing_results, normalize_target
from pkcs11_check.core.process_log import said_not_returned
from pkcs11_check.core.report_log import (
    SessionCompletionTracker as _SessionCompletionTracker,
)
from pkcs11_check.core.report_log import (
    iter_classification_occurrences as _iter_classification_occurrences,
)
from pkcs11_check.core.report_log import (
    iter_report_log_records as _iter_report_records,
)
from pkcs11_check.core.report_log import (
    map_report_record_outcome,
)
from pkcs11_check.provenance import known_run_ids, same_runs, unknown_contract, versions_used
from pkcs11_check.report import health
from pkcs11_check.report.correlate import correlate, enrich
from pkcs11_check.report.extract import (
    _classification_from_teardown_finalize as _teardown_finalize_finding,
)
from pkcs11_check.report.extract import (
    extract_groups,
)
from pkcs11_check.report.render import (
    NotInLog,
    describe_not_in_log,
    fail_file_name,
    render_failures,
    render_provider,
    render_xfails,
    xfail_file_name,
)

#: Written beside the files of the providers when there is more than one.
_OVERVIEW_FILES = ("_index.md", "_universal.md")

_DISCLAIMER = (
    "> These are pkcs11-check's observations under a software-token threat model"
    " - behavioral evidence, not verdicts or CVE claims;"
    " a clean pass is not the only useful result."
)


def _is_direct_ctypes_crash_test(test: Mapping[str, Any]) -> bool:
    """Whether pytest itself caught this crash as an exception, so the report log has it."""
    from pkcs11_check.core.crash_codes import ctypes_access_violation_from_stderr

    longrepr = test.get("longrepr")
    return (
        "evidence_type" not in test  # set by the runner for a process that died
        and isinstance(longrepr, str)
        and ctypes_access_violation_from_stderr(longrepr) is not None
    )


def crashes_from_results(results_json: Path | None) -> list[dict[str, Any]]:
    """Build Classification-shaped crash findings from a ``results.json`` file.

    Each crashed or hung test gets one finding, and so does each crash or hang of a
    unit that no test has. They are made with
    :func:`pkcs11_check.core.file_runner.crash_classification`. The stored
    ``returncode`` of a unit is an absolute value, so it is re-negated for signal lookup.
    """
    if results_json is None:
        return []
    try:
        payload = json.loads(results_json.read_text(encoding="utf-8"))
    except (FileNotFoundError, OSError, json.JSONDecodeError):
        return []
    if not isinstance(payload, dict):
        return []
    return _crashes_from_payload(payload)


def _crashes_from_payload(payload: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Build crash findings from one already-parsed results payload."""
    units = payload.get("units")
    crashes: list[dict[str, Any]] = []
    for unit in units if isinstance(units, list) else ():
        if isinstance(unit, dict) and str(unit.get("target", "")).strip():
            for kind in ("crashed", "timeout"):
                crashes.extend(_unit_deaths(unit, kind))
    return crashes


def _unit_deaths(unit: Mapping[str, Any], kind: str) -> list[dict[str, Any]]:
    """Return one finding for each crash (or hang) of a unit: by its test, if it has one."""
    from pkcs11_check.core.crash_codes import is_crash_returncode, is_external_kill
    from pkcs11_check.core.file_runner import crash_classification

    target = str(unit["target"]).strip()
    status = str(unit.get("status", "")).strip()
    raw_tests, raw_counts = unit.get("tests"), unit.get("counts")
    listed = [
        test
        for test in (raw_tests if isinstance(raw_tests, list) else ())
        if isinstance(test, dict) and test.get("outcome") == kind
    ]
    in_log = [test for test in listed if _is_direct_ctypes_crash_test(test)]
    dead = [test for test in listed if not _is_direct_ctypes_crash_test(test)]
    counted = raw_counts.get(kind) if isinstance(raw_counts, dict) else 0
    # Crashes that no test has, as those in a results.json without per-test entries.
    unnamed = max((counted if type(counted) is int else 0) - len(listed), 0)

    # A process that something else killed must not hide a crash: only a test whose own code
    # says so was killed, unless the unit has nothing else.
    codes = [test.get("returncode") for test in dead]
    only_killed = bool(dead) and all(type(c) is int and is_external_kill(c) for c in codes)
    executions = unit.get("executions")
    if isinstance(executions, list) and any(test.get("isolation_outcome") for test in dead):
        # The run alone can die after its test, which is not what the entry of the test tells.
        executions = [each for each in executions if not _died_after_its_test_alone(each)]
    observation = _outer_execution(executions, status=kind, killed=only_killed and not unnamed)
    unit_code = unit.get("returncode")
    if status == kind and not dead and not unnamed:
        if not (in_log and unit_code == 1 and observation is None):
            unnamed = 1
    # With several deaths, nothing says which process belongs to which of them.
    own = observation if len(dead) + unnamed == 1 else None

    returncode: int | None = None
    if kind == "crashed":
        termination = observation.get("termination") if observation is not None else None
        raw_code = termination.get("raw_code") if isinstance(termination, dict) else None
        if type(raw_code) is int:
            returncode = raw_code
        elif status == kind and type(unit_code) is int and unit_code:
            returncode = -abs(unit_code)

    # But the entries about the file are those of the processes that died at their end.
    at_the_end = _died_at_the_end(executions, kind)
    of_the_file = [test for test in dead if "::" not in str(test.get("nodeid", ""))]
    process_of = (
        {id(test): process for test, process in zip(of_the_file, at_the_end, strict=True)}
        if len(of_the_file) == len(at_the_end)
        else {}
    )

    def finding(
        name: str, code: int | None, process: dict[str, Any] | None = None, calls: str = ""
    ) -> dict[str, Any]:
        # With --isolation test the process has the name of its test.
        seen = process or own or _outer_execution(_only_of(executions, name), status=kind)
        if (
            seen is None
            and kind == "crashed"
            and code is not None
            and not is_crash_returncode(code)
        ):
            # Only the module can have ended the process with an exit code and count as crashed.
            seen = {"termination": {"kind": "abrupt_exit", "raw_code": code}}
        return crash_classification(
            returncode=code,
            target=name,
            timed_out=kind == "timeout",
            observation=seen,
            calls=calls,
        )

    found = []
    for test in dead:
        # The code is of the test's run alone, which can have passed.
        code = test.get("returncode")
        crashed_alone = kind == "crashed" and type(code) is int and is_crash_returncode(code)
        name = str(test.get("nodeid", "")).strip() or target
        process = process_of.get(id(test))
        # Its own text names the call, also where several processes of this unit died.
        calls = "" if process else said_not_returned(test.get("longrepr"))
        one = finding(name, code if crashed_alone else returncode, process, calls)
        if test.get("isolation_outcome") == "passed-in-isolation":
            one["summary"] = f"{one['summary']}; the test passed when it ran alone"
        if process is not None and "::" in str(process.get("target")):
            # A test that ran alone keeps its result, and the entry is about its file.
            one["summary"] = f"{one['summary']} ({str(process['target']).partition('::')[2]})"
        found.append(one)
    return found + [finding(target, returncode) for _ in range(unnamed)]


def _only_of(executions: Any, name: str) -> list[Any]:
    """The processes that the run started for the test ``name`` and for no other one."""
    return [
        each
        for each in (executions if "::" in name and isinstance(executions, list) else ())
        if isinstance(each, dict) and each.get("role") == "unit" and each.get("target") == name
    ]


def _died_after_its_test_alone(execution: Any) -> bool:
    return (
        isinstance(execution, dict)
        and execution.get("role") == "confirmation"
        and bool(execution.get("closing"))
    )


def _died_at_the_end(value: Any, kind: str) -> list[dict[str, Any]]:
    """The processes that ended this way after their last test, in their order."""
    wanted = {"timeout"} if kind == "timeout" else {"signal", "exception", "abrupt_exit"}
    found = []
    for execution in value if isinstance(value, list) else ():
        if isinstance(execution, dict) and execution.get("closing"):
            termination = execution.get("termination")
            if isinstance(termination, dict) and termination.get("kind") in wanted:
                found.append(execution)
    return found


def _outer_execution(
    value: Any, *, status: str | None = None, killed: bool = False
) -> dict[str, Any] | None:
    """Return the last outer process that ended this way.

    Of the processes that died, a crash comes before one that something else ``killed``, or
    the other way round.
    """
    from pkcs11_check.core.crash_codes import is_external_kill

    if not isinstance(value, list):
        return None
    executions = [
        execution
        for execution in value
        if isinstance(execution, dict) and execution.get("parent_nodeid") is None
    ]
    if status is None:
        return executions[0] if executions else None
    if status == "crashed":
        desired_kinds = {"signal", "exception", "external-kill", "abrupt_exit"}
    elif status == "timeout":
        desired_kinds = {"timeout"}
    else:
        desired_kinds = set()
    found = []
    for execution in reversed(executions):
        termination = execution.get("termination")
        if isinstance(termination, dict) and termination.get("kind") in desired_kinds:
            code = termination.get("raw_code")
            was_killed = termination["kind"] == "external-kill" or (
                type(code) is int and is_external_kill(code)
            )
            if status != "crashed" or was_killed == killed:
                return execution
            found.append(execution)
    return found[0] if found else None


def _payload_from_results(results_json: Path | None) -> dict[str, Any]:
    """Read the full results.json payload (summary/coverage/units), or ``{}``.

    Tolerant legacy reader: anything unreadable or not a mapping is "no
    payload". The CLI itself preflights explicit companions strictly (see
    :func:`_read_results_payload`) and never reaches this on a bad input.
    """
    if results_json is None:
        return {}
    try:
        payload = json.loads(results_json.read_text(encoding="utf-8"))
    except (FileNotFoundError, OSError, json.JSONDecodeError):
        return {}
    return payload if isinstance(payload, dict) else {}


def _read_results_payload(provider: str, path: Path) -> tuple[dict[str, Any] | None, str | None]:
    """Parse one explicit results companion exactly once.

    Returns ``(payload, None)`` on success, else ``(None, diagnostic)``. The
    diagnostic is bounded and names the provider and input kind; raw file
    bytes are never echoed. Omission (no path passed) stays legal -- only a
    requested companion is required to be a readable mapping.
    """
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        return None, f"provider {provider!r}: results-json {str(path)!r} unreadable ({exc})"
    try:
        payload = json.loads(text)
    except (ValueError, RecursionError):
        return None, f"provider {provider!r}: results-json {str(path)!r} is not valid JSON"
    if not isinstance(payload, dict):
        return None, (f"provider {provider!r}: results-json {str(path)!r} must be a JSON object")
    if (problem := unknown_contract(payload)) is not None:
        return None, f"provider {provider!r}: results-json {str(path)!r}: {problem}"
    summary, units = payload.get("summary") or {}, payload.get("units") or []
    if not isinstance(summary, dict) or not isinstance(units, list):
        problem = "'summary' is not an object or 'units' is not a list"
    else:
        problem = counts_problem(summary, units)
    if problem is not None:
        return None, f"provider {provider!r}: results-json {str(path)!r} is damaged: {problem}"
    return payload, None


def _is_evidence_record(record: dict[str, Any]) -> bool:
    """Whether the report reader interprets this record as result evidence.

    Both arms reuse the reader's own gates rather than re-deriving them.
    A ``TeardownFinalize`` counts exactly when
    :func:`pkcs11_check.report.extract._classification_from_teardown_finalize`
    turns it into a grouped lifecycle finding (a green ``ok`` record is
    ignored downstream, so it proves nothing here either). A ``TestReport``
    counts when :func:`pkcs11_check.core.report_log.iter_classification_occurrences`
    reads at least one classification occurrence from it, or when the
    record is a well-formed execution -- setup/call/teardown phase,
    non-blank ``nodeid``, terminal ``outcome`` -- which proves a test ran
    with a result even with zero classifications. That shape is the
    ``TestReport`` validity gate of
    :class:`pkcs11_check.core.report_log.SessionCompletionTracker` minus
    its active-session requirement, which headerless old logs cannot meet,
    with the tracker's non-empty ``nodeid`` check tightened to non-blank:
    a blank ``nodeid`` names no test, so it proves no execution. The
    classification arm above is untouched -- the shared occurrence reader
    interprets a classified record whatever its ``nodeid`` holds.
    Anything else -- a bare ``{}``, a lone ``{"when": "call"}`` fragment,
    session bookends on their own, attribution markers, auxiliary reports
    (coverage, provenance, counters) -- is parsed but uninterpretable as
    a result, so it must not satisfy the preflight on its own.
    """
    report_type = record.get("$report_type", "TestReport")
    if report_type == "TeardownFinalize":
        return _teardown_finalize_finding(record) is not None
    if report_type != "TestReport":
        return False
    if any(True for _ in _iter_classification_occurrences([record])):
        return True
    nodeid = record.get("nodeid")
    return (
        record.get("when") in ("setup", "call", "teardown")
        and isinstance(nodeid, str)
        and bool(nodeid.strip())
        and record.get("outcome") in ("passed", "failed", "skipped")
    )


_HARNESS_ERROR_GAP = "the run recorded a harness error"
_BAD_FINISH_GAP = "a test session in the report log did not end normally"
_OPEN_SESSION_GAP = "a test session in the report log did not finish"


def _recovered_run(payload: dict[str, Any]) -> bool:
    """Whether the results say that an isolated run completed after a crash or timeout.

    Older releases do not record the isolation mode.
    """
    summary, run = payload.get("summary"), payload.get("run")
    shared = isinstance(run, dict) and run.get("isolation") == "none"
    return (
        isinstance(summary, dict)
        and summary.get("incomplete") is False
        and bool(summary.get("crashed") or summary.get("timeout"))
        and not shared
    )


def _check_report_log(
    provider: str, path: Path, *, has_crashes: bool = False
) -> tuple[int, str | None, str | None]:
    """Stream one explicit report log, counting skipped lines.

    Returns ``(invalid, gap, None)`` when the log holds at least one record
    the report reader can interpret as evidence, or bookends satisfying
    the :class:`pkcs11_check.core.report_log.SessionCompletionTracker`
    completion rule -- a lone bookend proves no session completed, and a
    finish without an integer ``exitstatus`` is rejected exactly as the
    tracker rejects it -- and no modern session header is mandated for
    old logs (their well-formed ``TestReport`` records count directly) --
    else ``(0, None, diagnostic)`` naming the provider and input kind.
    With ``has_crashes`` the results name a crash or hang, which is evidence
    too: a test that crashes in its setup leaves no record in the log.
    ``gap`` says why tests may be missing from the log, if they may be.
    Parsed-but-uninterpretable objects (a bare ``{}``, a ``when``-only
    fragment) satisfy nothing and are ignored beside real evidence. Only
    the bookend records reach the tracker, so headerless logs and stray
    objects keep the records-arm behavior above. The stream is read
    through the shared tolerant iterator, so open errors and malformed
    lines are distinguished without changing its behavior.
    """
    state: dict[str, Any] = {
        "records": 0,
        "invalid": 0,
        "harness_error": False,
        "bad_finish": False,
        "open_error": None,
    }
    completion = _SessionCompletionTracker()
    normal_exits: set[int] = set()

    def _on_open_error(exc: OSError) -> None:
        state["open_error"] = exc

    def _on_invalid() -> None:
        state["invalid"] += 1

    for record in _iter_report_records(path, on_invalid=_on_invalid, on_open_error=_on_open_error):
        if _is_evidence_record(record):
            state["records"] += 1
        if record.get("$report_type") in ("SessionStart", "SessionFinish"):
            completion.observe(record)
            if record["$report_type"] == "SessionStart":
                normal_exits = {0, 1, 5}
            else:
                # No later crash or recovery explains an extra or abnormal finish.
                exitstatus = record.get("exitstatus")
                if type(exitstatus) is not int or exitstatus not in normal_exits:
                    state["bad_finish"] = True
                normal_exits = set()
        elif record.get("$report_type") == "TestReport":
            normal_exits.discard(5)  # pytest uses 5 when it ran no tests
        elif record.get("$report_type") == "HarnessError":
            completion.invalidate()
            state["harness_error"] = True
    exc = state["open_error"]
    if exc is not None:
        return (
            0,
            None,
            f"provider {provider!r}: report-log {str(path)!r} unreadable ({exc})",
        )
    if state["records"] == 0 and not completion.complete and not has_crashes:
        return (
            0,
            None,
            f"provider {provider!r}: report-log {str(path)!r} "
            "holds no interpretable evidence records",
        )
    gap = None
    if state["harness_error"]:
        gap = _HARNESS_ERROR_GAP
    elif state["bad_finish"]:
        gap = _BAD_FINISH_GAP
    elif completion.starts + completion.finishes > 0 and not completion.complete:
        gap = _OPEN_SESSION_GAP
    return state["invalid"], gap, None


def _quality_for(results_json: Path | None) -> dict[str, Any]:
    """Read quality.json sitting next to results.json, or ``{}``."""
    if results_json is None:
        return {}
    path = results_json.parent / "quality.json"
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
        problem = "" if isinstance(payload, dict) else "it is no JSON object"
    except FileNotFoundError:
        return {}
    except (OSError, ValueError, RecursionError) as exc:
        payload, problem = {}, str(exc)
    if problem:
        print(
            f"warning: {path} cannot be read ({problem}); the report has nothing from it",
            file=sys.stderr,
        )
    return {} if problem else payload


def _wrong_option(message: str) -> SystemExit:
    print(f"pkcs11-check-report: error: {message}", file=sys.stderr)
    return SystemExit(2)


def _parse_named(
    values: list[str] | None, default_provider: str | None, *, kind: str
) -> dict[str, Path]:
    """Parse repeated ``NAME=path`` (or bare ``path`` for a single provider).

    ``kind`` names the flag (``report-log`` / ``results-json``) for
    diagnostics. A name repeated within this one list is rejected before any
    assignment -- the later file must not silently win over the earlier one.
    """
    out: dict[str, Path] = {}
    for value in values or []:
        if "=" in value:
            name, _, path = value.partition("=")
            name = name.strip()
        elif default_provider is not None:
            name, path = default_provider, value.strip()
        else:
            raise _wrong_option(
                f"--report-log/--results-json need NAME=path with multiple providers: {value!r}"
            )
        if name in out:
            raise _wrong_option(f"duplicate --{kind} provider name: {name!r}")
        out[name] = Path(path.strip())
    return out


def _resolve_module_issues_text(explicit: Path | None) -> str:
    """Resolve module-issues text from explicit path, env var, or empty.

    Resolution order:
    1. ``explicit`` arg (``--module-issues`` CLI flag)
    2. ``PKCS11_CHECK_MODULE_ISSUES`` environment variable
    3. ``""`` (no-op enrichment)

    A named file that cannot be read raises ``ValueError``: a report without
    the requested enrichment must not look like one with it.
    """
    source, path = "--module-issues", explicit
    if path is None:
        env_val = os.environ.get("PKCS11_CHECK_MODULE_ISSUES")
        if not env_val:
            return ""
        source, path = "PKCS11_CHECK_MODULE_ISSUES", Path(env_val)
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ValueError(f"{source} file {str(path)!r} unreadable ({exc})") from exc


def _pair_problems(
    log_runs: list[str], results: Mapping[str, Any] | None, quality: Mapping[str, Any]
) -> tuple[list[str], list[str]]:
    """Which files are from another run than the report log, and which do not say it."""
    not_in_log = {"run_ids_not_in_report": (results or {}).get("run_ids_not_in_report")}
    if not log_runs and results is not None:
        # The two files can still contradict each other.
        named = known_run_ids(results.get("run_ids"))
        absent = known_run_ids(not_in_log["run_ids_not_in_report"])
        log_runs = [each for each in named if each not in absent]
        unproven = ["results.json"]
    else:
        unproven = []
    other = []
    for name, payload in (("results.json", results), ("quality.json", quality or None)):
        if payload is None or name in unproven:
            continue
        same = same_runs({**payload, **not_in_log}, log_runs)
        if same is None:
            unproven.append(name)
        elif not same:
            other.append(name)
    return other, unproven


def _not_in_log(payload: Mapping[str, Any], report_log: Path) -> tuple[NotInLog, NotInLog]:
    """The failed and the xfailed tests of the results without such a record in the log.

    A log that was cut between two sessions looks complete. Crashes are not looked at: the
    runner adds them to the results, and the report takes them from there.
    """
    kinds = {"failed": "failed", "error": "failed", "xfailed": "xfailed"}
    in_log: dict[str, set[str]] = {"failed": set(), "xfailed": set()}
    in_results: dict[str, set[str]] = {"failed": set(), "xfailed": set()}
    for record in _iter_report_records(report_log):
        if record.get("$report_type", "TestReport") == "TestReport":
            outcome = map_report_record_outcome(record)
            if kind := "failed" if outcome == "crashed" else kinds.get(outcome):
                in_log[kind].add(normalize_target(str(record.get("nodeid", ""))))
    unnamed = {"failed": 0, "xfailed": 0}
    for outcome, kind in kinds.items():
        unnamed[kind] += (payload.get("summary") or {}).get(outcome) or 0
    for unit in payload.get("units") or ():
        for test in unit.get("tests") or ():
            if (kind := kinds.get(str(test.get("outcome")), "")) and test.get("nodeid"):
                unnamed[kind] -= 1
                # An entry of the runner itself, as for C_Finalize, is no test.
                if ".py::" in (nodeid := str(test["nodeid"])):
                    in_results[kind].add(normalize_target(nodeid))

    def lost(kind: str) -> NotInLog:
        tests = tuple(sorted(in_results[kind] - in_log[kind]))
        # Without names, only a log that has none at all is known to be too short.
        only_counted = 0 if in_log[kind] or in_results[kind] else max(0, unnamed[kind])
        return NotInLog(len(tests) + only_counted, tests)

    return lost("failed"), lost("xfailed")


def _attribution(payload: Mapping[str, Any], report_log: Path) -> dict[str, Any] | None:
    """Who made these results, from ``results.json`` or, for an older run, from its log.

    A merged log has the stamps of only those parts that had one. So the results of a merge
    speak for themselves: what they do not say is not recorded.
    """
    found = payload.get("provenance")
    provenance = dict(found) if isinstance(found, dict) else {}
    if provenance.get("status") == "mixed" or "framework" in provenance:
        return provenance
    if payload.get("shards"):
        return {**provenance, "framework": {"used_versions": [None]}}
    used: list[dict[str, Any] | None] = []
    for record in _iter_report_records(report_log):
        if record.get("$report_type") == "ProvenanceReport":
            used += [v for v in versions_used(record.get("framework")) if v not in used]
    if used:
        provenance["framework"] = {"used_versions": used}
    return provenance or None


def _provider_file_names(provider: str) -> tuple[str, str, str, str]:
    """Every file that :func:`_write_provider` writes for one provider."""
    return (
        f"{provider}.md",
        fail_file_name(provider),
        xfail_file_name(provider),
        f"{provider}.jsonl",
    )


def _one_file_for_both(out_dir: Path, first: str, second: str) -> bool:
    """Whether the file system of the output folder takes two spellings for one file.

    Upper and lower case, and the two forms of an accented letter, are the same name on some
    file systems and not on others, so this asks the file system and does not guess.
    """
    folder = out_dir.absolute()
    while not folder.is_dir() and folder != folder.parent:
        folder = folder.parent
    with tempfile.TemporaryDirectory(dir=folder, prefix=".pkcs11-check-names-") as trial:
        (Path(trial) / first).touch()
        return (Path(trial) / second).exists()


def _output_name_problem(
    providers: Iterable[str], out_dir: Path, inputs: Iterable[Path]
) -> str | None:
    """Return why the planned output files would overwrite each other or an input, or None."""
    planned = [
        (name, f"provider {provider!r}")
        for provider in providers
        for name in _provider_file_names(provider)
    ]
    if len(planned) > len(_provider_file_names("")):
        planned += [(name, "the overview of all providers") for name in _OVERVIEW_FILES]
    seen: dict[str, list[tuple[str, str]]] = {}
    for name, owner in planned:
        folded = unicodedata.normalize("NFD", name).upper().casefold()
        alike = seen.setdefault(unicodedata.normalize("NFD", folded), [])
        for other, other_owner in alike:
            if name == other or _one_file_for_both(out_dir, other, name):
                return f"{other_owner} and {owner} would both write {str(out_dir / name)!r}"
        alike.append((name, owner))
    return output_problem((out_dir / name for name, _ in planned), inputs)


def _write_provider(
    provider: str,
    groups: list[dict[str, Any]],
    out_dir: Path,
    *,
    summary: dict[str, Any] | None = None,
    coverage: dict[str, Any] | None = None,
    units: list[dict[str, Any]] | None = None,
    quality: dict[str, Any] | None = None,
    provenance: dict[str, Any] | None = None,
    pair_warning: str | None = None,
    not_in_log: tuple[NotInLog, NotInLog] = (NotInLog(), NotInLog()),
) -> None:
    md = render_provider(
        provider,
        groups,
        summary=summary,
        coverage=coverage,
        units=units,
        quality=quality,
        provenance=provenance,
        pair_warning=pair_warning,
        log_gap=describe_not_in_log(*not_in_log),
    )
    (out_dir / f"{provider}.md").write_text(
        _DISCLAIMER + "\n\n" + md, encoding="utf-8", errors=UNENCODABLE
    )
    for name, text in (
        (fail_file_name(provider), render_failures(provider, groups, not_in_log[0])),
        (xfail_file_name(provider), render_xfails(provider, groups, not_in_log[1])),
    ):
        (out_dir / name).write_text(
            _DISCLAIMER + "\n\n" + text, encoding="utf-8", errors=UNENCODABLE
        )
    with (out_dir / f"{provider}.jsonl").open("w", encoding="utf-8", errors=UNENCODABLE) as fh:
        for group in groups:
            fh.write(json.dumps(group, sort_keys=True, ensure_ascii=False) + "\n")


def _write_index(
    provider_groups: dict[str, list[dict[str, Any]]],
    correlation: dict[str, Any],
    out_dir: Path,
    *,
    summaries: Mapping[str, Mapping[str, Any]] | None = None,
) -> None:
    lines = [
        _DISCLAIMER,
        "",
        "# conformance index",
        "",
        "| provider | failed | xfailed | crashed | failed without a reason code |",
        "|---|---|---|---|---|",
    ]
    for provider in sorted(provider_groups):
        # Tests as results.json counts them. Without it there are only records, see the report.
        # `unclassified` records have their own column and are also among the fail records.
        c = health.outcome_counts(provider_groups[provider])
        summary = (summaries or {}).get(provider) or {}
        cells = [
            str(summary[key]) if key in summary else health.records(c[records])
            for key, records in (("failed", "fail"), ("xfailed", "xfail"), ("crashed", "crash"))
        ]
        lines.append(
            f"| [{provider}]({quote(os.fsencode(f'{provider}.md'))}) | {' | '.join(cells)} | "
            f"{health.records(c['unclassified'])} |"
        )
    lines.append("")
    lines.append("## found in the most modules")
    for theme in correlation["universal_themes"][:10]:
        mech = theme["mechanism"] or "-"
        lines.append(
            f"- {theme['providers']}x · {theme['reason']} · {theme['kind'] or '-'} · {mech}"
        )
    lines.append("")
    lines.append("See [_universal.md](_universal.md) for the complete list.")
    (out_dir / "_index.md").write_text(
        "\n".join(lines) + "\n", encoding="utf-8", errors=UNENCODABLE
    )


def _write_universal(correlation: dict[str, Any], out_dir: Path) -> None:
    lines = ["# found in two or more modules", ""]
    for theme in correlation["universal_themes"]:
        mech = theme["mechanism"] or "-"
        names = ", ".join(theme["provider_names"])
        lines.append(
            f"- [{theme['providers']}] {theme['reason']} · {theme['kind'] or '-'} · {mech} "
            f"- {names}"
        )
    lines.append("")
    lines.append("## found in one module only")
    for theme in correlation["outliers"]:
        mech = theme["mechanism"] or "-"
        names = ", ".join(theme["provider_names"])
        lines.append(f"- {theme['reason']} · {theme['kind'] or '-'} · {mech} - {names}")
    (out_dir / "_universal.md").write_text(
        "\n".join(lines) + "\n", encoding="utf-8", errors=UNENCODABLE
    )


#: As a shell says it for a program that a closed pipe (SIGPIPE) ended.
_READER_WENT_AWAY = 141


def main(argv: list[str] | None = None) -> int:
    """`_main`, with a quiet end if the reader of the output goes away, as ``| head`` does."""
    try:
        try:
            return _main(argv)
        finally:
            sys.stdout.flush()
    except BrokenPipeError:
        # Python writes what is left once more when it ends, so it needs an open place for it.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return _READER_WENT_AWAY


def _main(argv: list[str] | None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv and argv[0] == "profile":
        from pkcs11_check.report.profile import main as profile

        return profile(argv[1:])
    if argv and argv[0] == "checks":
        from pkcs11_check.report.checks import main as checks

        return checks(argv[1:])
    if argv and argv[0] == "compare":
        from pkcs11_check.report.ci_command import main as compare

        return compare(argv[1:])
    if argv and argv[0] == "page":
        from pkcs11_check.report.page.command import main as page

        return page(argv[1:])
    parser = argparse.ArgumentParser(
        prog="pkcs11-check-report",
        epilog=(
            "For the Provider Behavior Profile: pkcs11-check-report profile --help. "
            "For what the tests checked: pkcs11-check-report checks --help. "
            "For one page about a run: pkcs11-check-report page --help. "
            "To evaluate saved CI reports: pkcs11-check-report compare --help."
        ),
    )
    parser.add_argument(
        "--report-log",
        action="append",
        required=True,
        help="report.jsonl path (or NAME=path, repeatable for multiple providers)",
    )
    parser.add_argument(
        "--results-json",
        action="append",
        help="results.json path for the totals and all crashes (or NAME=path, repeatable)",
    )
    parser.add_argument(
        "--provider",
        help="provider name (required for single-provider bare-path form)",
    )
    parser.add_argument("--out", required=True, help="output directory")
    parser.add_argument(
        "--module-issues",
        metavar="PATH",
        help=(
            "path to a known-issue enrichment file (overrides PKCS11_CHECK_MODULE_ISSUES env var)"
        ),
    )
    args = parser.parse_args(argv)

    report_logs = _parse_named(args.report_log, args.provider, kind="report-log")
    results_jsons = _parse_named(args.results_json, args.provider, kind="results-json")

    # Every requested input is accounted for before any provider file is
    # published: unpaired companions are rejected (omission stays legal),
    # then each report log and each requested companion is validated.
    stray = sorted(set(results_jsons) - set(report_logs))
    if stray:
        names = ", ".join(repr(name) for name in stray)
        print(
            f"pkcs11-check-report: error: results-json without a report-log provider: {names}",
            file=sys.stderr,
        )
        return 2
    for name in report_logs:
        if not name or "\\" in name or Path(f"{name}.md").name != f"{name}.md" or name == "..":
            print(
                f"pkcs11-check-report: error: the provider name must be a plain file name,"
                f" not {name!r}",
                file=sys.stderr,
            )
            return 2
    out_dir = Path(args.out)
    explicit_mi = Path(args.module_issues) if args.module_issues else None
    inputs = [*report_logs.values(), *results_jsons.values()]
    inputs += [path.parent / "quality.json" for path in results_jsons.values()]
    if issues_file := explicit_mi or os.environ.get("PKCS11_CHECK_MODULE_ISSUES"):
        inputs.append(Path(issues_file))
    try:
        problem = _output_name_problem(report_logs, out_dir, inputs)
    except OSError as exc:
        problem = f"cannot write to {str(out_dir)!r}: {exc}"
    if problem is not None:
        print(f"pkcs11-check-report: error: {problem}", file=sys.stderr)
        return 2
    payloads: dict[str, dict[str, Any]] = {}
    crashes: dict[str, list[dict[str, Any]]] = {}
    skipped_lines: dict[str, int] = {}
    qualities: dict[str, dict[str, Any]] = {}
    unproven_pairs: dict[str, str] = {}
    not_in_log: dict[str, tuple[NotInLog, NotInLog]] = {}
    for provider, report_path in report_logs.items():
        results_json = results_jsons.get(provider)
        payload, results_error = (
            (None, None) if results_json is None else _read_results_payload(provider, results_json)
        )
        crashes[provider] = _crashes_from_payload(payload or {})
        invalid, gap, error = _check_report_log(
            provider, report_path, has_crashes=bool(crashes[provider])
        )
        error = error or results_error
        if error is not None:
            print(f"pkcs11-check-report: error: {error}", file=sys.stderr)
            return 2
        qualities[provider] = _quality_for(results_json)
        other, unproven = _pair_problems(
            extract_run_ids_from_jsonl(report_path), payload, qualities[provider]
        )
        if other:
            print(
                f"pkcs11-check-report: error: provider {provider!r}: {' and '.join(other)} of"
                f" {str(results_json)!r} and report-log {str(report_path)!r} are from different"
                " runs",
                file=sys.stderr,
            )
            return 2
        if unproven:
            unproven_pairs[provider] = (
                f"nothing proves that {' and '.join(unproven)} and the report log are from the"
                " same run"
            )
            print(
                f"pkcs11-check-report: warning: provider {provider!r}: {unproven_pairs[provider]}",
                file=sys.stderr,
            )
        not_in_log[provider] = _not_in_log(payload or {}, report_path)
        if log_gap := describe_not_in_log(*not_in_log[provider]):
            print(
                f"pkcs11-check-report: warning: provider {provider!r}: {log_gap}", file=sys.stderr
            )
        skipped_lines[provider] = invalid
        if payload is not None:
            payloads[provider] = payload
            if gap == _OPEN_SESSION_GAP and _recovered_run(payload):
                # The crash left its session open, and the run then recovered.
                gap = None
            if lost := payload.get("lost_targets"):
                payload["summary"] = {**(payload.get("summary") or {}), "lost_targets": lost}
            # The banner itself names the files at the crash limit.
            if missing := missing_results({**payload, "summary": {}}):
                payload["summary"] = {
                    "incomplete_cause": " and ".join(missing),
                    **(payload.get("summary") or {}),
                }
        summary = payloads.get(provider, {}).get("summary") or {}
        if gap is not None and not summary.get("incomplete"):
            payloads[provider] = {
                **payloads.get(provider, {}),
                "summary": {**summary, "incomplete": True, "incomplete_cause": gap},
            }
            print(
                f"pkcs11-check-report: warning: provider {provider!r}: {gap},"
                " so tests may be missing",
                file=sys.stderr,
            )

    try:
        module_issues = _resolve_module_issues_text(explicit=explicit_mi)
    except ValueError as exc:
        print(f"pkcs11-check-report: error: {exc}", file=sys.stderr)
        return 2

    try:
        out_dir.mkdir(parents=True, exist_ok=True)

        provider_groups: dict[str, list[dict[str, Any]]] = {}
        for provider, report_path in report_logs.items():
            payload = payloads.get(provider, {})
            groups = extract_groups(report_path, crashes=crashes[provider])
            enrich(groups, module_issues_text=module_issues, provider=provider)
            provider_groups[provider] = groups
            provenance = _attribution(payload, report_path)
            _write_provider(
                provider,
                groups,
                out_dir,
                summary=payload.get("summary") or {},
                coverage=payload.get("coverage"),
                units=payload.get("units") or [],
                quality=qualities[provider],
                pair_warning=unproven_pairs.get(provider),
                not_in_log=not_in_log[provider],
                provenance=provenance,
            )

        if len(provider_groups) > 1:
            correlation = correlate(provider_groups)
            summaries = {name: payload.get("summary") or {} for name, payload in payloads.items()}
            _write_index(provider_groups, correlation, out_dir, summaries=summaries)
            _write_universal(correlation, out_dir)
        elif (out_dir / "_index.md").exists() and "_index" not in provider_groups:
            print(
                "pkcs11-check-report: warning: _index.md and _universal.md show an older "
                "comparison; give the logs of all providers to write them again",
                file=sys.stderr,
            )
    except OSError as exc:
        print(
            f"pkcs11-check-report: error: cannot write to {str(out_dir)!r}: {exc}", file=sys.stderr
        )
        return 2

    # Partial recovery stays recoverable: readable findings above were
    # retained, and the skipped tail is made visible here instead of
    # changing any published byte. This stays a successful export.
    for provider, invalid in skipped_lines.items():
        if invalid:
            print(
                f"pkcs11-check-report: warning: provider {provider!r}: skipped"
                f" {invalid} unreadable report-log lines; findings retained"
                f" from readable records",
                file=sys.stderr,
            )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
