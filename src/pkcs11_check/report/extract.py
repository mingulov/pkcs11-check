"""Extract and group at-source classification findings from a pytest report log.

A finding occurrence is one serialized :class:`pkcs11_check.classification.Classification`
dict. Counts in this module are occurrence counts, not unique-testcase counts. Occurrences come
from two places:

* ``report.jsonl`` (pytest-reportlog): a setup/call/teardown ``TestReport`` can carry a
  phase-scoped ``pkcs11_classification`` list in ``user_properties``.
* the ``crashes`` list: crash findings produced runner-side via
  :func:`pkcs11_check.core.file_runner.crash_classification` (the process was
  dead, so they could not be emitted in-test).

Findings are grouped on a *readable* tuple key - no hashes anywhere - so the
output stays inspectable. The key is::

    (test_file, reason, kind, mechanism, operation, tuple(expected_ckr or []), actual_ckr,
     termination)

where ``test_file`` is the file part of the nodeid (``nodeid.split("::", 1)[0]``)
and ``termination`` is the normalized process-termination identity (``""`` when
the record carries no termination facts, so records without them group exactly
as before). Crash findings have no nodeid; their ``label`` is the crashing
target/file.
"""

from __future__ import annotations

import json
from collections import Counter, OrderedDict
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Any

from pkcs11_check.classification import normalize_param
from pkcs11_check.core.crash_codes import (
    CTYPES_ACCESS_VIOLATION,
    crash_detail_name,
    ctypes_access_violation_from_stderr,
    is_windows_crash_code,
)
from pkcs11_check.core.report_log import (
    iter_classification_occurrences as _iter_classification_occurrences,
)
from pkcs11_check.core.report_log import (
    iter_report_log_records as _iter_report_records,
)

# How many sample nodeids / vector ids to retain per group.
_MAX_NODEIDS = 5
_MAX_VECTOR_IDS = 8
_MAX_PARAMS = 20

GroupKey = tuple[str, str, str | None, str | None, str | None, tuple[str, ...], str | None, str]


def _structured_termination_identity(termination: Mapping[str, Any]) -> str:
    """Normalize a ``termination_from_returncode``-shaped mapping to one string.

    Signal and exception identities carry their discriminator (signal name /
    NTSTATUS name, via the same ``crash_detail_name`` vocabulary the legacy
    runner shapes use) so SIGSEGV never merges with SIGABRT; other kinds group
    by kind, with the raw exit code kept for ordinary exits.
    """
    kind = termination.get("kind")
    if not isinstance(kind, str) or not kind:
        return ""
    if kind == "signal":
        name = termination.get("signal_name")
        return f"signal:{name}" if isinstance(name, str) and name else "signal"
    if kind == "exception":
        status = termination.get("windows_status")
        if isinstance(status, int):
            return f"exception:{crash_detail_name(status)}"
        return "exception"
    if kind == "exit":
        raw_code = termination.get("raw_code")
        return f"exit:{raw_code}" if isinstance(raw_code, int) else "exit"
    return kind


def _termination_identity(rec: dict[str, Any]) -> str:
    """Derive the grouping termination identity from a finding record.

    P11C-0198-012: the structured termination stays in the grouping key, so a
    timeout is never merged with a crash (or one signal with another). Detail is
    a pinned wire shape, so this derives from -- never requires -- each shape:
    in-test ``detail.termination``, runner ``detail.observation.termination``,
    and the legacy runner ``mode``/``signal``+``returncode`` keys. Records with
    no termination facts return ``""`` and group exactly as before.
    """
    detail = rec.get("detail")
    if not isinstance(detail, dict):
        return ""
    termination: Any = detail.get("termination")
    if not isinstance(termination, Mapping):
        observation = detail.get("observation")
        if isinstance(observation, Mapping):
            termination = observation.get("termination")
    if isinstance(termination, Mapping):
        return _structured_termination_identity(termination)
    if detail.get("mode") == "timeout":
        return "timeout"
    if "signal" in detail and "returncode" in detail:
        code = detail.get("returncode")
        name = detail.get("signal")
        if isinstance(code, int) and code < 0:
            return f"signal:{name}"
        if isinstance(code, int) and is_windows_crash_code(code):
            return f"exception:{name}"
        if code is None:
            return "unknown"
        return f"exit:{code}"
    return ""


def _classification_from_teardown_finalize(report: dict[str, Any]) -> dict[str, Any] | None:
    """Represent a non-green C_Finalize record as a grouped lifecycle finding."""
    if report.get("$report_type") != "TeardownFinalize":
        return None
    outcome = str(report.get("outcome", "")).casefold()
    if outcome == "ok":
        return None
    crashed = outcome == "crashed" or (
        report.get("windows_status") == CTYPES_ACCESS_VIOLATION
        or ctypes_access_violation_from_stderr(str(report.get("error"))) is not None
    )
    rv_name = report.get("rv_name")
    summary = str(report.get("error") or "").strip()
    if not summary:
        summary = (
            f"C_Finalize returned {rv_name}"
            if rv_name
            else f"C_Finalize ended with {outcome or 'an invalid outcome'}"
        )
    return {
        "schema": 1,
        "reason": "crash" if crashed else "self_contradiction",
        "outcome": "fail",
        "severity": "HIGH",
        "kind": "lifecycle",
        "label": "C_Finalize",
        "summary": summary,
        "operation": "C_Finalize",
        "mechanism": None,
        "expected_ckr": ["CKR_OK"],
        "actual_ckr": rv_name,
        "spec_ref": "PKCS#11 C_Finalize",
        "source": None,
        "vector_id": None,
        "detail": dict(report),
    }


def _test_file_for(rec: dict[str, Any], nodeid: str | None) -> str:
    """Determine the grouping ``test_file`` for a finding.

    TestReport findings split it off the nodeid; crash findings (no nodeid) use
    their ``label``, which the runner sets to the crashing target/file.
    """
    if nodeid:
        return nodeid.split("::", 1)[0]
    label = rec.get("label")
    return str(label) if label else ""


def _group_key(rec: dict[str, Any], test_file: str) -> GroupKey:
    expected = rec.get("expected_ckr") or []
    expected_tuple = tuple(str(c) for c in expected)
    return (
        test_file,
        str(rec.get("reason", "")),
        rec.get("kind"),
        rec.get("mechanism"),
        rec.get("operation"),
        expected_tuple,
        rec.get("actual_ckr"),
        _termination_identity(rec),
    )


def _new_group(rec: dict[str, Any], test_file: str) -> dict[str, Any]:
    """Seed a group dict, carrying first-member metadata."""
    return {
        "test_file": test_file,
        "reason": rec.get("reason", ""),
        "outcome": rec.get("outcome", ""),
        "severity": rec.get("severity", ""),
        "kind": rec.get("kind"),
        "operation": rec.get("operation"),
        "mechanism": rec.get("mechanism"),
        "expected_ckr": rec.get("expected_ckr"),
        "actual_ckr": rec.get("actual_ckr"),
        "spec_ref": rec.get("spec_ref", ""),
        "summary": rec.get("summary", ""),
        "detail": rec.get("detail"),
        "count": 0,
        "nodeids": [],
        "vector_ids": [],
        "sources": [],
        "param_breakdown": {},
        # Additive F11 metadata: never fed back into the existing group keys/counts
        # above (those stay exactly as before -- see extract_groups), only surfaced
        # alongside them. phase_counts/target_counts/attempt_counts/
        # exact_duplicate_count are 0/empty for crash and C_Finalize findings (they
        # carry no IsolatedUnitReport marker provenance of their own), which also
        # counts them under unattributed_count -- consistent with "leave unmarked
        # records unattributed" rather than reconstructing a fake attribution.
        "phase_counts": {},
        "target_counts": {},
        "attempt_counts": {},
        "unattributed_count": 0,
        "exact_duplicate_count": 0,
        # internal accumulators (dropped on finalize)
        "_vector_id_set": set(),
        "_source_set": set(),
        "_reproducer_samples": [],
        "_param_counter": Counter(),
        "_ckr_mode_counter": Counter(),
        "_dedup_keys": set(),
    }


def _accumulate(
    group: dict[str, Any],
    rec: dict[str, Any],
    nodeid: str | None,
    *,
    phase: str | None = None,
    target: str | None = None,
    attempt: int | None = None,
) -> None:
    group["count"] += 1
    # Recognized CKR judging modes tally per occurrence (the sampled
    # first-member detail alone would flip with input order); anything
    # else stays unattributed at finalize time.
    detail = rec.get("detail")
    if isinstance(detail, dict):
        mode = detail.get("ckr_mode")
        if mode in ("compat", "strict"):
            group["_ckr_mode_counter"][mode] += 1
    # Tally the IN_RANGE-tagged subset before sample caps or first-member
    # projection, so the contradiction line counts tagged occurrences rather
    # than promoting the representative to the whole group.
    if rec.get("reason") == "not_operational":
        detail = rec.get("detail")
        if isinstance(detail, dict) and detail.get("capability_verdict") == "IN_RANGE":
            counts = group.get("in_range_counts")
            if counts is None:
                counts = group["in_range_counts"] = {"size_recorded": 0, "size_unrecorded": 0}
            size = detail.get("key_size")
            numeric = isinstance(size, int) and not isinstance(size, bool)
            counts["size_recorded" if numeric else "size_unrecorded"] += 1
    if nodeid and len(group["nodeids"]) < _MAX_NODEIDS and nodeid not in group["nodeids"]:
        group["nodeids"].append(nodeid)
    vid = rec.get("vector_id")
    if vid is not None:
        group["_vector_id_set"].add(str(vid))
    src = rec.get("source")
    if src is not None:
        group["_source_set"].add(str(src))
    # Co-recorded (source, vector_id) pairs from this single occurrence,
    # first-observed distinct, capped at three. The independent sorted
    # sources/vector_ids lists above are samples, never a join.
    if isinstance(src, str) and src and isinstance(vid, str) and vid:
        pair = (src, vid)
        samples = group["_reproducer_samples"]
        if pair not in samples and len(samples) < 3:
            samples.append(pair)
    params = rec.get("params")
    if isinstance(params, dict) and params:
        key = ",".join(f"{k}={normalize_param(k, str(params[k]))}" for k in sorted(params))
        group["_param_counter"][key] += 1

    if phase is not None:
        group["phase_counts"][phase] = group["phase_counts"].get(phase, 0) + 1
    if target is not None and attempt is not None:
        group["target_counts"][target] = group["target_counts"].get(target, 0) + 1
        group["attempt_counts"][attempt] = group["attempt_counts"].get(attempt, 0) + 1
        dedup_key = (
            target,
            attempt,
            nodeid or "",
            phase or "",
            json.dumps(rec, sort_keys=True, separators=(",", ":")),
        )
        if dedup_key in group["_dedup_keys"]:
            group["exact_duplicate_count"] += 1
        else:
            group["_dedup_keys"].add(dedup_key)
    else:
        group["unattributed_count"] += 1


def _finalize(group: dict[str, Any]) -> dict[str, Any]:
    """Turn accumulators into sorted, capped public fields."""
    vids = sorted(group.pop("_vector_id_set"))
    if len(vids) > _MAX_VECTOR_IDS:
        shown = vids[:_MAX_VECTOR_IDS]
        shown.append(f"+{len(vids) - _MAX_VECTOR_IDS}")
        group["vector_ids"] = shown
    else:
        group["vector_ids"] = vids
    group["sources"] = sorted(group.pop("_source_set"))
    samples = group.pop("_reproducer_samples")
    if samples:
        group["reproducer_samples"] = [
            {"source": source, "vector_id": vector_id} for source, vector_id in samples
        ]
    group["param_breakdown"] = dict(group.pop("_param_counter").most_common(_MAX_PARAMS))
    mode_counter = group.pop("_ckr_mode_counter")
    if mode_counter:
        mode_counts = dict(mode_counter)
        unattributed = group["count"] - sum(mode_counter.values())
        if unattributed:
            mode_counts["unattributed"] = unattributed
        group["ckr_mode_counts"] = mode_counts
    group.pop("_dedup_keys")
    return group


def extract_groups(
    report_jsonl_path: str | Path, crashes: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Group classification findings from a report log plus crash findings.

    Returns a list of group dicts, each with classification-occurrence ``count``, sample
    ``nodeids``, sorted unique ``vector_ids`` (capped, with a ``+N`` overflow marker),
    ``sources``, first-member metadata
    (severity/summary/spec_ref/reason/kind/operation/mechanism/expected_ckr/actual_ckr/detail),
    and additive F11 observability metadata (``phase_counts``, ``target_counts``,
    ``attempt_counts``, ``unattributed_count``, ``exact_duplicate_count``).

    Classification occurrences are read via
    :func:`pkcs11_check.core.report_log.iter_classification_occurrences` -- the single shared
    phase/attempt parser (do not re-derive this parsing here); this call carries every reason,
    not just ``unclassified``, so the existing group keys/counts (computed from
    ``occurrence.classification`` verbatim) are unchanged from the previous ad hoc parser -- only
    the additive metadata above is new.
    """
    path = Path(report_jsonl_path)
    groups: OrderedDict[GroupKey, dict[str, Any]] = OrderedDict()

    def ingest(
        rec: dict[str, Any],
        nodeid: str | None,
        *,
        phase: str | None = None,
        target: str | None = None,
        attempt: int | None = None,
    ) -> None:
        test_file = _test_file_for(rec, nodeid)
        key = _group_key(rec, test_file)
        group = groups.get(key)
        if group is None:
            group = _new_group(rec, test_file)
            groups[key] = group
        _accumulate(group, rec, nodeid, phase=phase, target=target, attempt=attempt)

    # Single pass over the log: teardown-finalize classifications are
    # deferred (encounter order) and ingested after every ordinary
    # occurrence, exactly as the previous second pass ordered them.
    deferred_finalizes: list[dict[str, Any]] = []

    def _records() -> Iterator[dict[str, Any]]:
        for record in _iter_report_records(path):
            finalize = _classification_from_teardown_finalize(record)
            if finalize is not None:
                deferred_finalizes.append(finalize)
            yield record

    for occurrence in _iter_classification_occurrences(_records()):
        ingest(
            dict(occurrence.classification),
            occurrence.nodeid,
            phase=occurrence.phase,
            target=occurrence.target,
            attempt=occurrence.attempt,
        )

    for finalize in deferred_finalizes:
        ingest(finalize, "C_Finalize::teardown")

    for crash in crashes:
        ingest(crash, _crash_nodeid(crash))

    return [_finalize(group) for group in groups.values()]


def _crash_nodeid(crash: dict[str, Any]) -> str | None:
    """Recover a known culprit nodeid from a synthesized crash finding.

    F-037: per-test unit targets already contain the nodeid
    (``file::test``) -- keep it. File-level targets name no culprit;
    return None to retain uncertainty rather than inventing precision.
    """
    label = crash.get("label")
    if isinstance(label, str) and "::" in label:
        return label
    return None
