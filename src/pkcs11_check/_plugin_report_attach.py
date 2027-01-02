"""Per-report attach machinery for the pytest plugin: rv-trace, claimed-op,
compliance notes, at-source classification, and module-session health metrics.

Moved verbatim from plugin.py (god-module split, 2026-07-17); hooks stay in plugin.py
and call these helpers in unchanged order from pytest_runtest_makereport/teardown.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import Any, cast

import pytest
from _pytest._code import code as pytest_code
from _pytest.outcomes import OutcomeException

from pkcs11_check._plugin_state import (
    _CLASSIFICATION_CURSOR as _CLASSIFICATION_CURSOR,
)
from pkcs11_check._plugin_state import (
    _EARLY_TEARDOWN_NOTES as _EARLY_TEARDOWN_NOTES,
)
from pkcs11_check._plugin_state import (
    _LAST_RV_TRACE as _LAST_RV_TRACE,
)
from pkcs11_check._plugin_state import (
    _PENDING_CLASSIFICATIONS as _PENDING_CLASSIFICATIONS,
)
from pkcs11_check._plugin_state import (
    _PROCESS_OBS_ITEM_SEQ as _PROCESS_OBS_ITEM_SEQ,
)
from pkcs11_check._plugin_state import (
    _is_testcase_item as _is_testcase_item,
)
from pkcs11_check.core.crash_codes import (
    crash_detail_name as _crash_detail_name,
)
from pkcs11_check.core.crash_codes import (
    ctypes_access_violation_code as _ctypes_access_violation_code,
)
from pkcs11_check.core.nodeids import item_nodeid, testcases_tail
from pkcs11_check.core.process_observation import drain_process_observations
from pkcs11_check.core.subprocess_trace import (
    drain_subprocess_rv_trace,
    extract_subprocess_rv_trace,
)
from pkcs11_check.fixtures import MODULE_SESSION_CALL_FAILED_ATTR
from pkcs11_check.raw.bootstrap import TargetNotConfirmedError, set_target_error_type
from pkcs11_check.raw.rv import CkrAssertionError, general_errors

_RV_TRACE_RAW_SOURCES = (
    "p11_raw_session",
    "p11_public_raw_session",
    "p11_session",
    "p11_module_session",
    "p11_module",
)


def _rv_trace_properties(item: pytest.Item) -> list[tuple[str, Any]]:
    """Return CK_RV trace user properties for ``item`` when tracing is enabled."""
    subprocess_trace = drain_subprocess_rv_trace()
    if subprocess_trace:
        return [("pkcs11_rv_trace", subprocess_trace)]

    funcargs = getattr(item, "funcargs", None)
    if not isinstance(funcargs, dict):
        return []
    for name in _RV_TRACE_RAW_SOURCES:
        raw = getattr(funcargs.get(name), "raw", None)
        if raw is None:
            continue
        if not getattr(raw, "rv_trace_enabled", False):
            return []
        props: list[tuple[str, Any]] = [("pkcs11_rv_trace", raw.rv_trace)]
        if raw.rv_trace_dropped:
            props.append(("pkcs11_rv_trace_dropped", raw.rv_trace_dropped))
        return props
    return []


def _append_missing_rv_trace(
    user_properties: list[tuple[str, Any]], trace_props: list[tuple[str, Any]]
) -> None:
    for name, value in trace_props:
        replaced = False
        for index, (existing_name, existing_value) in enumerate(user_properties):
            if existing_name != name:
                continue
            if existing_value in (None, "", [], {}) and value not in (None, "", [], {}):
                user_properties[index] = (name, value)
            replaced = True
            break
        if not replaced:
            user_properties.append((name, value))


def _nonempty_rv_trace_from_props(user_properties: Any) -> list[dict[str, Any]]:
    if not isinstance(user_properties, list):
        return []
    for name, value in user_properties:
        if name in ("pkcs11_rv_trace", "pkcs11_rv_trace_compact") and isinstance(value, list):
            trace = [entry for entry in value if isinstance(entry, dict)]
            if trace:
                return trace
    return []


def _last_rv_trace(item: pytest.Item) -> list[dict[str, Any]]:
    config = getattr(item, "config", None)
    stash = getattr(config, "stash", None)
    if stash is None:
        return []
    return cast("list[dict[str, Any]]", stash.get(_LAST_RV_TRACE, []))


def _remember_rv_trace(item: pytest.Item, report: Any) -> None:
    trace = _nonempty_rv_trace_from_props(getattr(report, "user_properties", None))
    if not trace:
        return
    config = getattr(item, "config", None)
    stash = getattr(config, "stash", None)
    if stash is not None:
        stash[_LAST_RV_TRACE] = trace


def _statement_up_to_the_line(original: Callable[..., Any]) -> Callable[..., Any]:
    """Stand in for pytest's statement search, which parses the whole source file.

    It answers only the call pytest makes today, ``(lineno, source, astnode=...)``.
    Any other goes to pytest's own function, so a changed pytest costs time and
    not the report.
    """

    def stand_in(*args: Any, **kwargs: Any) -> Any:
        if len(args) == 2 and isinstance(args[0], int) and set(kwargs) <= {"astnode"}:
            return kwargs.get("astnode"), args[0], args[0] + 1
        return original(*args, **kwargs)

    return stand_in


@contextmanager
def _expected_failure_traceback_without_parsing(
    item: pytest.Item, call: pytest.CallInfo[Any]
) -> Iterator[None]:
    """Write the ``--tb=short`` traceback of an expected failure or refusal without parsing.

    For every frame pytest parses the whole source file to find where the
    statement ends, which costs far more than most tests that end in an expected
    failure.  The short form shows only the line itself, so the answer is never
    used and the traceback comes out the same.  Other traceback forms do use it
    and are left alone, as are other failures, errors and other projects.  A return
    code that a test did not expect is among them because most of these are clean
    refusals: `_judge_unjudged_refusal` makes them an expected failure or a skip
    afterwards, and a module may refuse thousands of vectors.
    """
    original = getattr(pytest_code, "getstatementrange_ast", None)
    excinfo = getattr(call, "excinfo", None)
    if not (
        original is not None
        and excinfo is not None
        and excinfo.errisinstance((pytest.xfail.Exception, CkrAssertionError))
        and item.config.getoption("tbstyle", "auto") == "short"
        and not item.config.getoption("fulltrace", False)
        and _is_testcase_item(item)
    ):
        yield
        return
    setattr(pytest_code, "getstatementrange_ast", _statement_up_to_the_line(original))  # noqa: B010
    try:
        yield
    finally:
        setattr(pytest_code, "getstatementrange_ast", original)  # noqa: B010


def _report_text(report: Any) -> str:
    longrepr = getattr(report, "longrepr", None)
    if isinstance(longrepr, dict):
        crash = longrepr.get("reprcrash")
        if isinstance(crash, dict):
            return str(crash.get("message", ""))
        return json.dumps(longrepr)
    return str(longrepr or "")


def _failure_text(report: Any, excinfo: Any) -> str:
    """The message of the exception first, then the text of the report with the traceback."""
    text = _report_text(report)
    if not isinstance(excinfo, pytest.ExceptionInfo):
        return text
    exc = excinfo.value
    if isinstance(exc, (AssertionError, OutcomeException)):
        message = str(exc) or type(exc).__name__
    else:
        message = excinfo.exconly()
    return message if text in message else f"{message}\n{text}"


def _is_previous_item_setup_failure(report: Any) -> bool:
    return getattr(
        report, "when", None
    ) == "setup" and "previous item was not torn down properly" in _report_text(report)


def _rv_trace_properties_from_report(report: Any) -> list[tuple[str, Any]]:
    trace = extract_subprocess_rv_trace(_report_text(report))
    if not trace:
        return []
    return [("pkcs11_rv_trace", trace)]


def _rv_trace_properties_from_previous_failure(
    item: pytest.Item, report: Any
) -> list[tuple[str, Any]]:
    if not _is_previous_item_setup_failure(report):
        return []
    trace = _last_rv_trace(item)
    if not trace:
        return []
    return [("pkcs11_rv_trace", trace)]


def _attach_claimed_op_to_report(item: pytest.Item, report: Any) -> None:
    """Attach the test's claimed productive operation (pkcs11_claimed_op) to its PASSED call report.

    The hollow-pass oracle (quality_audit) groups PASSED records with ``when == "call"`` by this
    property. Attaching in teardown would land it on the *teardown* TestReport record instead
    (report-log writes a separate record per phase), which the collector never reads -- so the
    denominator would always be empty. So attach here, on the passed call report, mirroring
    _attach_rv_trace_to_report. The value comes from classification.current_claimed_op(), which is
    gated on set_mechanism(expect_success=True): a negative/rejection vector passes without a
    productive CKR_OK and must not be counted. No-op unless a productive claim was declared.
    """
    if getattr(report, "when", None) != "call" or getattr(report, "outcome", None) != "passed":
        return
    if not _is_testcase_item(item):
        return
    from pkcs11_check.classification import current_claimed_op

    op = current_claimed_op()
    if not op:
        return
    user_properties = getattr(report, "user_properties", None)
    if not isinstance(user_properties, list):
        return
    if not any(name == "pkcs11_claimed_op" for name, _ in user_properties):
        user_properties.append(("pkcs11_claimed_op", op))


def _drain_rv_trace(item: pytest.Item) -> None:
    """Attach the per-test CK_RV trace to ``item.user_properties`` when enabled.

    Independent of coverage draining (not gated on the coverage stash). The
    trace lands on the teardown TestReport record for successful tests; failed
    and xfail/xpass call reports get the same trace in ``pytest_runtest_makereport``.
    ``report.jsonl`` is byte-identical when tracing is off. See docs/rv-trace-design.md.
    """
    user_properties = getattr(item, "user_properties", None)
    if not isinstance(user_properties, list):
        return
    _append_missing_rv_trace(user_properties, _rv_trace_properties(item))


def _report_needs_rv_trace(report: Any) -> bool:
    return (
        getattr(report, "outcome", None) == "failed"
        or getattr(report, "wasxfail", None) is not None
    )


def _attach_process_observations_to_report(item: pytest.Item, report: Any) -> None:
    """Attach nested probe observations to the report of the phase that owns them.

    IN7 phase ownership: drain on setup/call/teardown (not call-only, which
    mis-attributed setup/teardown observations to a later call report) and
    stamp each observation with its phase, a per-item monotonic sequence,
    and its owner nodeid. An observation recorded outside the draining
    item (active-item mismatch, or no active item at all) is an orphan:
    it keeps its recorded owner, consumes no item_seq, and is marked
    ``orphaned``/``orphaned_from`` instead of being silently reattributed.
    Fixture scope is NOT recorded (IN6a records the fixture NAME on
    cleanup rows, but a session-scoped fixture's observations are still
    stamped with the first requesting item; the scope/item distinction
    remains deferred and owned by IN6b/planned execution).
    """
    when = getattr(report, "when", None)
    if when not in {"setup", "call", "teardown"}:
        return
    user_properties = getattr(report, "user_properties", None)
    if not isinstance(user_properties, list):
        return
    observations = drain_process_observations()
    if not observations:
        return
    nodeid = getattr(report, "nodeid", None)
    stash = getattr(item, "stash", None)
    enriched = []
    for observation in observations:
        copied = dict(observation)
        original_owner = observation.get("parent_nodeid")
        active_item = observation.get("active_item")
        orphan_from: Any = None
        is_orphan = False
        if active_item is not None and active_item != nodeid:
            orphan_from, is_orphan = active_item, True
        elif active_item is None and "active_item" not in observation:
            # Recorded outside any item phase: never silently adopt.
            is_orphan = True
        elif original_owner is not None and original_owner != nodeid:
            orphan_from, is_orphan = original_owner, True
        copied["phase"] = when
        if is_orphan:
            copied["orphaned"] = True
            copied["orphaned_from"] = orphan_from
            copied["parent_nodeid"] = orphan_from if orphan_from is not None else original_owner
        else:
            copied["parent_nodeid"] = nodeid
            if stash is not None:
                try:
                    seq = stash.get(_PROCESS_OBS_ITEM_SEQ, 0) + 1
                    stash[_PROCESS_OBS_ITEM_SEQ] = seq
                    copied["item_seq"] = seq
                except (AttributeError, TypeError, KeyError):
                    pass  # fakes without a real stash degrade gracefully
        enriched.append(copied)
    user_properties.append(("pkcs11_process_observations", enriched))


def _attach_rv_trace_to_report(item: pytest.Item, report: Any) -> None:
    """Attach CK_RV trace directly to failed/xfail reports before report-log writes them."""
    _attach_process_observations_to_report(item, report)
    if not _is_testcase_item(item) or not _report_needs_rv_trace(report):
        return
    user_properties = getattr(report, "user_properties", None)
    if not isinstance(user_properties, list):
        return
    trace_props = (
        _rv_trace_properties(item)
        or _rv_trace_properties_from_report(report)
        or _rv_trace_properties_from_previous_failure(item, report)
    )
    _append_missing_rv_trace(user_properties, trace_props)
    _remember_rv_trace(item, report)


def _append_missing_compliance_notes(
    user_properties: list[tuple[str, Any]], notes: list[dict[str, str]]
) -> None:
    if not notes:
        return
    for index, (existing_name, existing_value) in enumerate(user_properties):
        if existing_name != "pkcs11_compliance_notes":
            continue
        if isinstance(existing_value, list):
            existing_value.extend(notes)
        else:
            user_properties[index] = ("pkcs11_compliance_notes", notes)
        return
    user_properties.append(("pkcs11_compliance_notes", notes))


def _take_compliance_notes(item: pytest.Item) -> list[dict[str, str]]:
    from pkcs11_check.compliance import clear_notes, get_notes, serialize_notes

    notes = get_notes()
    clear_notes()
    return serialize_notes(notes, nodeid=item_nodeid(item)) if notes else []


def _park_early_teardown_notes(item: pytest.Item) -> None:
    """Other teardown hooks can run either side of our pre-finalizer drain."""
    notes = _take_compliance_notes(item)
    stash = getattr(item, "stash", None)
    if notes and stash is not None:
        stash[_EARLY_TEARDOWN_NOTES] = notes


def _attach_compliance_notes_to_report(item: pytest.Item, report: Any) -> None:
    """Keep normal setup+call notes on call; drain every terminal phase."""
    when = getattr(report, "when", None)
    if when == "setup" and getattr(report, "outcome", None) == "passed":
        return
    if when not in ("setup", "call", "teardown") or not _is_testcase_item(item):
        return
    notes: list[dict[str, str]] = []
    if when == "teardown" and _EARLY_TEARDOWN_NOTES in item.stash:
        notes = item.stash[_EARLY_TEARDOWN_NOTES]
        del item.stash[_EARLY_TEARDOWN_NOTES]
    if general_errors:
        from pkcs11_check.testcases._poor_codes import judge_general_errors

        judge_general_errors(
            str(report.longrepr or "") if report.failed else "",
            is_green=when == "call" and report.passed,
        )
    notes.extend(_take_compliance_notes(item))
    user_properties = getattr(report, "user_properties", None)
    if isinstance(user_properties, list):
        _append_missing_compliance_notes(user_properties, notes)


def basic_types(value: Any) -> Any:
    """``value`` with numbers and text of the basic types only.

    Named constants such as ``CKR_OK`` are a subclass of int, which pytest-xdist cannot send:
    one of them in a report ends the whole run.
    """
    if isinstance(value, dict):
        return {basic_types(key): basic_types(each) for key, each in value.items()}
    if isinstance(value, list):
        return [basic_types(each) for each in value]
    if isinstance(value, tuple):
        return tuple(basic_types(each) for each in value)
    if isinstance(value, str):
        return str.__str__(value)
    if isinstance(value, int) and not isinstance(value, bool):
        return int(value)
    return value


def _attach_check_evidence_to_report(item: pytest.Item, report: Any) -> None:
    """Attach what the test recorded in this phase about its own checks."""
    from pkcs11_check.check_evidence import PROPERTY, take_evidence

    evidence = take_evidence()
    user_properties = getattr(report, "user_properties", None)
    if evidence is not None and _is_testcase_item(item) and isinstance(user_properties, list):
        user_properties.append((PROPERTY, evidence))


def _attach_refused_cleanups_to_report(item: pytest.Item, report: Any) -> None:
    """Attach the clean-ups that the module refused. A wrong refusal is a deviation."""
    from pkcs11_check.refused_cleanups import PROPERTY, record_wrong_ones, take_refused_cleanups

    refused = take_refused_cleanups()
    user_properties = getattr(report, "user_properties", None)
    if refused is not None and _is_testcase_item(item) and isinstance(user_properties, list):
        user_properties.append((PROPERTY, refused))
        record_wrong_ones(refused["refused"])


def _report_is_fail_or_xfail(report: Any) -> bool:
    """True when a phase report represents a hard fail or an imperative xfail.

    ``pytest.fail()`` yields ``outcome == "failed"``; ``pytest.xfail()`` yields a
    ``skipped`` report carrying a ``wasxfail`` attribute. Both are the un-migrated
    raw-site shapes the unclassified gate must cover. A recovered non-strict
    marker (``passed`` + ``wasxfail``, i.e. XPASS) carries no raw failure, so it
    must not gain a synthetic record; recorded findings still apply downstream.
    """
    raw = getattr(report, "outcome", None)
    return raw == "failed" or (raw == "skipped" and getattr(report, "wasxfail", None) is not None)


class TargetNotConfirmedOutcomeError(TargetNotConfirmedError, OutcomeException):
    """A refused target as pytest sees it.

    pytest caches a fixture's error only for ``Exception`` and ``OutcomeException``. Being
    the second and not the first, this is one error per affected test, and neither a
    test's ``except Exception`` nor its handlers for skip, xfail or fail can absorb it.
    """


set_target_error_type(TargetNotConfirmedOutcomeError)


def _synthetic_unclassified_record(
    item: pytest.Item,
    report: Any,
    call: pytest.CallInfo[Any] | None = None,
) -> Any:
    """Build the synthetic runtime record for a raw fail/xfail testcase.

    A testcase that ends as fail/xfail without emitting a :func:`classify` record
    is normally part of the un-migrated backlog; direct ctypes access violations
    are instead emitted as crash findings.
    """
    from pkcs11_check.classification import Classification, call_facts
    from pkcs11_check.raw.recipes import OutputLengthOverrunError

    excinfo = getattr(call, "excinfo", None)
    exc_type = getattr(excinfo, "type", None)
    exc = getattr(excinfo, "value", None)
    if isinstance(exc, TargetNotConfirmedError):
        # The measurement is missing and the cause is not attributed: it may be the module.
        return Classification(
            reason="probe_incomplete",
            outcome="fail",
            severity="HIGH",
            label=item_nodeid(item),
            summary=str(exc),
        )
    if isinstance(exc, OutputLengthOverrunError):
        # N-003: the module returned CKR_OK claiming more output bytes than
        # buffer capacity -- provider malformed output (wrong_result), never
        # an unexplained unclassified failure.
        return Classification(
            reason="wrong_result",
            outcome="fail",
            severity="MEDIUM",
            kind="metadata",
            label=item_nodeid(item),
            operation=exc.call,
            summary=str(exc),
            detail={"capacity": exc.capacity, "reported": exc.reported},
        )
    if isinstance(exc_type, type) and issubclass(exc_type, OSError):
        windows_status = _ctypes_access_violation_code(exc)
        if windows_status is not None:
            _detail: dict[str, Any] = {
                "windows_status": windows_status,
                "signal": _crash_detail_name(windows_status),
            }
            # IN12: exact recovery-observation identity when the
            # propagated exception was recorded by recovery reporting --
            # lets the extractor suppress precisely that row.
            from pkcs11_check.core.process_observation import recovery_obs_id

            _obs_id = recovery_obs_id(exc)  # type: ignore[arg-type]
            # Always emit both keys: presence marks current-producer
            # provenance (None = never recovery-recorded); absence in a
            # record means a pre-IN12 legacy producer.
            _detail["recovery_obs_seq"] = _obs_id[0] if _obs_id is not None else None
            _detail["recovery_pid"] = _obs_id[1] if _obs_id is not None else None
            return Classification(
                reason="crash",
                outcome="fail",
                severity="HIGH",
                label=item_nodeid(item),
                summary=_failure_text(report, excinfo) or "ctypes access violation",
                detail=_detail,
            )

    raw = Classification(
        reason="unclassified",
        outcome="fail",
        severity="HIGH",
        label=item_nodeid(item),
        summary=_failure_text(report, excinfo) or "raw pytest.fail/xfail with no classification",
        detail={"raw": True},
    )
    raw.call = call_facts(raw, exc)
    return raw


def _apply_recorded_outcome(report: Any, records: list[Any]) -> None:
    """Apply the strongest at-source outcome without attaching records again."""
    failure = next((record for record in records if record.outcome == "fail"), None)
    deviation = next((record for record in records if record.outcome == "xfail"), None)
    if failure is not None and getattr(report, "outcome", None) != "failed":
        report.outcome = "failed"
        report.longrepr = failure.summary or failure.label or "recorded pkcs11-check failure"
        report.__dict__.pop("wasxfail", None)
    elif deviation is not None and getattr(report, "outcome", None) == "passed":
        report.outcome = "skipped"
        report.wasxfail = deviation.summary or deviation.label or "recorded provider deviation"
    elif (
        deviation is not None
        and getattr(report, "outcome", None) == "skipped"
        and not hasattr(report, "wasxfail")
    ):
        report.wasxfail = deviation.summary or deviation.label or "recorded provider deviation"


def _terminating_classification_for_call(
    call: pytest.CallInfo[Any] | None,
    records: list[Any],
) -> Any | None:
    """Return the exact emitted record responsible for a pytest exception, if any."""
    if call is None:
        return None
    excinfo = getattr(call, "excinfo", None)
    exception = getattr(excinfo, "value", None)
    linked = getattr(exception, "_pkcs11_check_classification", None)
    if linked is None:
        return None
    return next((record for record in records if record is linked), None)


def _attach_classification_to_report(
    item: pytest.Item,
    report: Any,
    call: pytest.CallInfo[Any] | None = None,
) -> None:
    """Attach structured classifications before report-log serializes them.

    Real emitted records always take precedence. When a testcase item ends as a
    raw fail/xfail with no emitted record, one synthetic runtime record is injected
    so every testcase outcome stays covered (direct ctypes SEH is a crash; other
    raw failures remain the ``unclassified`` migration backlog).
    """
    when = getattr(report, "when", None)
    if when not in {"setup", "call", "teardown"}:
        return
    from pkcs11_check.classification import get_records, serialize

    cursor = item.stash.get(_CLASSIFICATION_CURSOR, 0)
    all_records = list(get_records())
    collected = all_records[cursor:]
    item.stash[_CLASSIFICATION_CURSOR] = len(all_records)

    if _is_testcase_item(item) and _report_is_fail_or_xfail(report):
        linked = _terminating_classification_for_call(call, collected)
        direct = _synthetic_unclassified_record(item, report, call=call)
        if direct.reason == "crash":
            if not any(
                record.reason == "crash" and record.detail == direct.detail for record in collected
            ):
                collected.append(direct)
        elif linked is None:
            collected.append(direct)

    pending = item.stash.get(_PENDING_CLASSIFICATIONS, [])
    if when == "setup":
        if getattr(report, "outcome", None) == "passed":
            pending.extend(collected)
            item.stash[_PENDING_CLASSIFICATIONS] = pending
        else:
            _apply_recorded_outcome(report, collected)
    elif when == "call":
        _apply_recorded_outcome(report, [*pending, *collected])
        item.stash[_PENDING_CLASSIFICATIONS] = []
    else:
        _apply_recorded_outcome(report, collected)

    records = serialize(collected)
    # IN12 provenance: every CURRENT crash record carries the recovery
    # identity keys (None unless bound at the synthetic site above), so
    # the extractor's legacy heuristic applies only to pre-IN12 records.
    for _record in records:
        if isinstance(_record, dict) and _record.get("reason") == "crash":
            _detail = _record.get("detail")
            if not isinstance(_detail, dict):
                _detail = {}
                _record["detail"] = _detail
            _detail.setdefault("recovery_obs_seq", None)
            _detail.setdefault("recovery_pid", None)
    if not records:
        return
    props = list(getattr(report, "user_properties", []) or [])
    props = [(k, v) for (k, v) in props if k != "pkcs11_classification"]
    props.append(("pkcs11_classification", records))
    report.user_properties = props


def _convert_missing_function_to_skip(report: Any, call: pytest.CallInfo[Any]) -> None:
    """A PKCS#11 function absent from the module's function list is a capability
    gap, not a test error.

    The function dispatcher (``raw/api.py``) raises
    ``AttributeError("<C_Fn> not available in this module")`` when a test calls a
    function the loaded module does not implement (common on minimal modules).
    Per the classification model a genuinely-absent capability is
    a ``skip``, so convert that specific uncaught error into a skip rather than
    letting it surface as a hard error. Full modules expose all standard
    functions, so this never fires for them.
    """
    if getattr(report, "when", None) not in ("setup", "call"):
        return
    if getattr(report, "outcome", None) != "failed":
        return
    excinfo = getattr(call, "excinfo", None)
    from pkcs11_check.raw.verdict_code import hides_a_finding, is_missing_function

    if excinfo is None or not is_missing_function(excinfo.value):
        return
    if hides_a_finding(excinfo.value):
        return  # only the cleanup needed the function
    message = str(excinfo.value)
    report.outcome = "skipped"
    lineno = item_location[1] if (item_location := getattr(report, "location", None)) else 0
    report.longrepr = (str(getattr(report, "fspath", "")), (lineno or 0) + 1, f"Skipped: {message}")


def _token_offers(item: pytest.Item, mechanism: int) -> bool | None:
    """Whether the token of ``item`` lists ``mechanism``; None if that is not known."""
    funcargs = getattr(item, "funcargs", None) or {}
    for name in _RV_TRACE_RAW_SOURCES:
        lookup = getattr(funcargs.get(name), "advertised_mechanism_id", None)
        if lookup is None:
            continue
        try:
            return lookup(mechanism) is not None
        except AssertionError:
            return None
    return None


def _token_has_flag(item: pytest.Item, mechanism: int, flag: int) -> bool | None:
    """Whether the token of ``item`` sets ``flag`` for ``mechanism``; None if that is not known.

    A test that only starts a probe process has no session, so it gets one for this question.
    """
    from pkcs11_check.testcases._mechanism_requirements import flag_is_set

    session = _session_of(item)
    return None if session is None else flag_is_set(session, mechanism, flag)


def _session_of(item: pytest.Item) -> Any:
    """A session that can tell about the mechanisms of the token, or None."""
    funcargs = getattr(item, "funcargs", None) or {}
    for name in _RV_TRACE_RAW_SOURCES:
        if hasattr(funcargs.get(name), "has_mechanism_flag"):
            return funcargs[name]
    request = getattr(item, "_request", None)
    if request is None:
        return None
    try:
        return request.getfixturevalue("p11_raw_session")
    except (Exception, pytest.skip.Exception, pytest.fail.Exception):
        return None  # the verdict of the test stays, and the tests of sessions judge this


def _size_never_offered(item: pytest.Item, asked: Any, named: str | None, rv: int) -> str | None:
    """Why the token of ``item``, which said ``rv``, never offered the key ``asked``, or None."""
    from pkcs11_check.testcases._announced_sizes import why_never_offered

    session = _session_of(item)
    return None if session is None else why_never_offered(session, rv, asked, named)


def _skip_refused_write(report: Any, call: pytest.CallInfo[Any]) -> None:
    """Skip a test that ended at a write which a write-protected token refused.

    It gets the common reason, whatever it made of the refusal itself.
    """
    from pkcs11_check.raw import write_protection

    if getattr(report, "when", None) not in ("setup", "call") or not write_protection.is_known():
        return
    exc = getattr(getattr(call, "excinfo", None), "value", None)
    if report.outcome != "passed" and (text := write_protection.excuse(exc)) is not None:
        _skip_instead(report, exc, text)


def _skip_without_a_pin(item: pytest.Item, report: Any, call: pytest.CallInfo[Any]) -> None:
    """Skip a test that ended for want of a login, if no user PIN is configured.

    A test about the login state itself keeps its verdict. So does a measurement for a
    profile: that a public session gets no answer is what it found out.
    """
    from pkcs11_check import classification
    from pkcs11_check.raw import without_login

    if not without_login.is_watching():
        return
    if getattr(report, "when", None) == "teardown":
        without_login.end_of_test()
    elif (
        report.outcome != "passed"
        and item.get_closest_marker("login_state") is None
        and not testcases_tail(item_nodeid(item)).startswith("testcases/characterization")
    ):
        exc = getattr(getattr(call, "excinfo", None), "value", None)
        if (text := without_login.excuse(exc)) is not None:
            classification.drop_records(
                [each for each in classification.get_records() if without_login.is_excused(each)]
            )
            _skip_instead(report, exc, text)


def _skip_instead(report: Any, exc: BaseException | None, text: str) -> None:
    from pkcs11_check import classification

    own = getattr(exc, "_pkcs11_check_classification", None)
    classification.drop_records([] if own is None else [own])
    report.outcome = "skipped"
    report.__dict__.pop("wasxfail", None)
    lineno = item_location[1] if (item_location := getattr(report, "location", None)) else 0
    report.longrepr = (str(getattr(report, "fspath", "")), (lineno or 0) + 1, f"Skipped: {text}")


def _record_accepted_writes(report: Any) -> None:
    """A write that a write-protected token accepted is a finding, however the test ended.

    Every other step may still turn a failure into a skip or an expected failure, so this
    one comes after them. The record then makes the outcome a failure.
    """
    from pkcs11_check import classification
    from pkcs11_check.raw import write_protection

    for function, contradicts in write_protection.take_accepted():
        what = (
            "opened a read/write session of a token that refused it as write-protected before"
            if contradicts
            else "changed a write-protected token in a read-only session"
        )
        classification.record_as(
            "self_contradiction" if contradicts else "accepted_invalid",
            kind="lifecycle",
            label=f"{function} on a write-protected token",
            operation=function,
            inherit_mechanism=False,
            actual="CKR_OK",
            summary=f"{function} {what}",
        )
    if getattr(report, "when", None) == "teardown":
        write_protection.end_of_test()


_OUTPUT_ONLY = "only the output of the call is written"
_NOT_LATER = "the memory of a call is not used after it"
#: Reason, kind, label, what was expected, and the section, for each kind of finding.
#: A write outside a buffer damages the application. A read can end it, or get data that is not for
#: the module. Of its own data the standard only says which locations receive something, and that
#: the same call may follow with the same data. Memory that is still in use after a call is named
#: only where the answer was CKR_PENDING.
_MEMORY_VERDICTS = {
    "wrote": ("self_contradiction", "policy", "{function}: {where}", _OUTPUT_ONLY, "5.2"),
    "wrote later": (
        "self_contradiction",
        "policy",
        "{function}: later use of {where}",
        _NOT_LATER,
        "5.6.2",
    ),
    "read": (
        "self_contradiction",
        "metadata",
        "{function}: read next to {where}",
        "only the declared bytes are read",
        "5.2",
    ),
    "read later": (
        "self_contradiction",
        "lifecycle",
        "{function}: later use of {where}",
        _NOT_LATER,
        "5.6.2",
    ),
    "changed": ("wrong_result", "metadata", "{function}: {where}", _OUTPUT_ONLY, "5.2"),
    "not written": (
        "self_contradiction",
        "metadata",
        "{function}:output-not-written",
        "all of the reported output is written",
        "5.2",
    ),
}


#: These are only looked for with a setting. Without it, the run shows what the module does alone.
_NEEDS_THE_SETTING = {
    "read": "P11TEST_WATCH_READS",
    "read later": "P11TEST_WATCH_READS",
    "wrote later": "P11TEST_WATCH_MEMORY",
    "not written": "P11TEST_WATCH_MEMORY",
}


def _record_red_zones(report: Any) -> None:
    """A module used memory that was not for it. That is a finding, however the test ended.

    The result of the test itself stays. This comes after every step that may turn a failure
    into a skip or an expected failure.
    """
    from pkcs11_check import classification
    from pkcs11_check.raw import red_zones
    from pkcs11_check.raw.rv import ckr_name

    for finding in red_zones.take_findings():
        if finding.how == "not written" and _has_said_it(finding):
            continue
        reason, kind, label, expected, section = _MEMORY_VERDICTS[finding.how]
        text = finding.text
        if setting := _NEEDS_THE_SETTING.get(finding.how):
            text += f" ({setting}=false runs without this check)"
        classification.record_as(
            reason,
            kind=kind,
            label=label.format(function=finding.function, where=finding.where),
            operation=finding.function,
            mechanism=finding.mechanism,
            inherit_mechanism=False,
            expected=expected,
            actual=None if "later" in finding.how else ckr_name(finding.rv),
            spec_ref=f"PKCS#11 v3.2 Sec.{section}",
            summary=text,
        )
    if getattr(report, "when", None) == "teardown":
        red_zones.end_of_test()


def _has_said_it(finding: Any) -> bool:
    """Whether the test itself failed because of this output. Then what is known goes there."""
    from pkcs11_check import classification

    for record in classification.get_records():
        if (
            record.outcome == "fail"
            and record.operation == finding.function
            and record.mechanism in (None, finding.mechanism)
        ):
            record.detail = {**(record.detail or {}), "output": finding.text}
            return True
    return False


def _judge_unjudged_refusal(item: pytest.Item, report: Any, call: pytest.CallInfo[Any]) -> None:
    """Give the common verdict to a clean refusal that no test judged.

    The test asked for something valid and the module said no. If the token never
    offered it, the test does not apply. If it did, that is an expected failure,
    recorded with the function, the mechanism and the code of the module. Every
    other error stays a failure: faults, undefined codes, and handles or sessions that
    stop working. A verdict that valid data is invalid is a failure with a reason of its own.
    """
    if getattr(report, "when", None) not in ("setup", "call"):
        return
    excinfo = getattr(call, "excinfo", None)
    if getattr(report, "outcome", None) != "failed" or excinfo is None:
        return
    from pkcs11_check.testcases._genuine_data import record_called_invalid
    from pkcs11_check.testcases._unjudged_refusal import judge

    verdict = judge(
        excinfo.value,
        lambda mechanism: _token_offers(item, mechanism),
        lambda mechanism, flag: _token_has_flag(item, mechanism, flag),
        lambda asked, named, rv: _size_never_offered(item, asked, named, rv),
    )
    if verdict is None:
        record_called_invalid(excinfo.value)
        return
    outcome, text = verdict
    report.outcome = "skipped"
    if outcome == "xfail":
        report.wasxfail = text
        return
    lineno = item_location[1] if (item_location := getattr(report, "location", None)) else 0
    report.longrepr = (str(getattr(report, "fspath", "")), (lineno or 0) + 1, f"Skipped: {text}")


def _skip_use_without_its_flag(item: pytest.Item, report: Any, call: pytest.CallInfo[Any]) -> None:
    """Skip a test that called the refusal of a mechanism an expected failure itself.

    "Advertised but not operational" is not true of a use for which the mechanism has no flag.
    Anything else that the test recorded still decides its outcome.
    """
    if getattr(report, "when", None) not in ("setup", "call") or not hasattr(report, "wasxfail"):
        return
    from pkcs11_check import classification
    from pkcs11_check.testcases._unjudged_refusal import refused_without_flag

    def has_flag(mechanism: int, flag: int) -> bool | None:
        return _token_has_flag(item, mechanism, flag)

    ended_by = getattr(getattr(call, "excinfo", None), "value", None)
    own = getattr(ended_by, "_pkcs11_check_classification", None)
    text = refused_without_flag(own, has_flag)
    if text is None:
        return
    # A probe that goes on after a refusal gives one record for each.
    others = [rec for rec in classification.get_records() if rec is not own]
    classification.drop_records([rec for rec in others if refused_without_flag(rec, has_flag)])
    _skip_instead(report, ended_by, text)


def _skip_size_never_offered(item: pytest.Item, report: Any, call: pytest.CallInfo[Any]) -> None:
    """Skip a test that called the refusal of a key size an expected failure itself.

    "Advertised but not operational" is not true of a size outside the range that the token
    announces. Anything else that the test recorded still decides its outcome.
    """
    if getattr(report, "when", None) not in ("setup", "call") or not hasattr(report, "wasxfail"):
        return
    from pkcs11_check import classification
    from pkcs11_check.testcases._unjudged_refusal import refused_size_never_offered

    def never_offered(asked: Any, named: str | None, rv: int) -> str | None:
        return _size_never_offered(item, asked, named, rv)

    ended_by = getattr(getattr(call, "excinfo", None), "value", None)
    own = getattr(ended_by, "_pkcs11_check_classification", None)
    text = refused_size_never_offered(own, never_offered)
    if text is None:
        return
    others = [rec for rec in classification.get_records() if rec is not own]
    classification.drop_records(
        [rec for rec in others if refused_size_never_offered(rec, never_offered)]
    )
    _skip_instead(report, ended_by, text)


def _name_missing_function(report: Any, call: pytest.CallInfo[Any]) -> None:
    """Name the function that a test needs, if the module says that it has none.

    That is a skip, also if the test itself calls it an expected failure: "advertised but not
    operational" is not true of a function that the module does not have.
    `describe_missing_functions` counts these. If the module accepted the same thing before,
    the record says so, and makes any other outcome a failure.
    """
    if getattr(report, "when", None) not in ("setup", "call") or report.outcome == "passed":
        return
    from pkcs11_check.core.missing_functions import tag
    from pkcs11_check.testcases._unjudged_refusal import missing_function, record_worked_before

    ended_by: Any = getattr(getattr(call, "excinfo", None), "value", None)
    refusal = missing_function(ended_by)
    if refusal is None or refusal.missing is None:
        return
    own = getattr(ended_by, "_pkcs11_check_classification", None)
    if report.outcome == "failed":
        if own is None and ended_by is refusal and refusal.seen_accepted:
            record = record_worked_before(refusal.missing)
            setattr(refusal, "_pkcs11_check_classification", record)
        return
    name = tag(refusal.missing)
    if hasattr(report, "wasxfail"):
        if own is None or own.reason != "not_operational":
            return
        _skip_instead(report, ended_by, f"{refusal.missing.function} is not supported {name}")
    if refusal.accepted_before:
        record_worked_before(refusal.missing)
        return
    path, line, reason = report.longrepr
    if name not in reason:
        report.longrepr = (path, line, f"{reason} {name}")


def _skip_for_want_of_a_function(report: Any, call: pytest.CallInfo[Any]) -> None:
    """The same for a test that reads the code itself, and calls it an expected failure.

    Also if it expected another refusal: a module without the function did not look at the
    request. Anything else that the test recorded still decides its outcome.
    """
    if getattr(report, "when", None) not in ("setup", "call") or not hasattr(report, "wasxfail"):
        return
    from pkcs11_check import classification
    from pkcs11_check.testcases._unjudged_refusal import refused_without_function

    ended_by = getattr(getattr(call, "excinfo", None), "value", None)
    own = getattr(ended_by, "_pkcs11_check_classification", None)
    text = refused_without_function(own)
    if text is None:
        return
    others = [rec for rec in classification.get_records() if rec is not own]
    classification.drop_records([rec for rec in others if refused_without_function(rec)])
    _skip_instead(report, ended_by, text)


def _expect_function_that_works(report: Any, call: pytest.CallInfo[Any]) -> None:
    """Make an expected failure of a skip for want of a function that works for other requests.

    This process knows only what it saw before. The skip is noted, so that the end of the run
    compares it with all tests.
    """
    from pkcs11_check import classification
    from pkcs11_check.core.missing_functions import missing_in, works_elsewhere
    from pkcs11_check.raw.rv import note_missing, worked_in

    if getattr(report, "when", None) not in ("setup", "call") or report.outcome != "skipped":
        return
    if hasattr(report, "wasxfail") or not isinstance(report.longrepr, tuple):
        return
    found = missing_in(report.longrepr[2])
    if found is None or any(each.outcome == "fail" for each in classification.get_records()):
        return
    function, tag = found
    if function not in worked_in:
        note_missing(function)
        return
    report.wasxfail = f"{works_elsewhere(function, worked_in[function])} {tag}"
    record = classification.record_as(
        "not_operational",
        label=f"{function} refused",
        operation=function,
        inherit_mechanism=False,
        expected="CKR_OK",
        actual="CKR_FUNCTION_NOT_SUPPORTED",
        summary=report.wasxfail,
    )
    setattr(call.excinfo.value, "_pkcs11_check_classification", record)  # type: ignore[union-attr]  # noqa: B010


def _remember_module_session_call_outcome(item: pytest.Item, report: Any) -> None:
    """Mark failed call phases so fast shared-session reuse checks before reuse."""
    if getattr(report, "when", None) != "call":
        return
    if getattr(report, "outcome", None) == "failed":
        setattr(item, MODULE_SESSION_CALL_FAILED_ATTR, True)


def _accumulate_module_session_health_metrics(
    total: dict[str, int | float],
    delta: Any,
) -> None:
    if not isinstance(delta, dict):
        return
    total["checks"] = int(total.get("checks", 0)) + int(delta.get("checks", 0) or 0)
    total["duration_s"] = float(total.get("duration_s", 0.0)) + float(
        delta.get("duration_s", 0.0) or 0.0
    )
