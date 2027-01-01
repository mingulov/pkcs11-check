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
    EXTERNAL_KILL_SIGNALS,
    crash_detail_name,
    ctypes_access_violation_from_stderr,
    is_external_kill,
    is_windows_crash_code,
)
from pkcs11_check.core.report_log import (
    iter_classification_occurrences as _iter_classification_occurrences,
)
from pkcs11_check.core.report_log import (
    iter_report_log_records as _iter_report_records,
)
from pkcs11_check.report.sanitize import finding_text, text_pattern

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
    if kind in {"signal", "external-kill"}:
        name = termination.get("signal_name")
        return f"{kind}:{name}" if isinstance(name, str) and name else kind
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
        if isinstance(code, int) and is_external_kill(code):
            return f"external-kill:{EXTERNAL_KILL_SIGNALS[-code]}"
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


def _classifications_from_recovery_rows(
    report: dict[str, Any], dedup_state: dict[str, Any], record_index: int | None = None
) -> list[dict[str, Any]]:
    """IN12: independently classified crashes retained in recovery rows.

    A ctypes AV recovered by a later successful attempt must still reach
    the findings report as its own crash diagnostic. Dedup is scoped so
    distinct crashes survive: exact copies by (pid, obs_seq) (obs_seq
    restarts per process), and loader+fixture double-rows of ONE physical
    crash by adjacency signature (pid, windows_status, error,
    recovery_attempt) -- only immediately consecutive crashed rows with
    the same signature collapse; any intervening non-crashed recovery
    row (e.g. ``recovered``) breaks adjacency, so separate episodes with
    identical signatures stay distinct. Malformed field types are
    repr-normalized, never fatal.
    """
    if report.get("$report_type") == "SessionStart":
        # Producer scope boundary: a concatenated multi-session log
        # restarts exact-dedup scopes so pid/obs_seq reuse across
        # sessions cannot collapse distinct crashes.
        dedup_state["exact"] = set()
        dedup_state["last_signature"] = None
        dedup_state["signature_record"] = None
        return []
    rows: list[Any] = []
    if report.get("$report_type") == "OrphanedObservations":
        raw_rows = report.get("observations")
        if isinstance(raw_rows, list):
            rows.extend(raw_rows)
    props = report.get("user_properties")
    if isinstance(props, list):
        for entry in props:
            if (
                isinstance(entry, (list, tuple))
                and len(entry) == 2
                and entry[0] == "pkcs11_process_observations"
            ):
                if isinstance(entry[1], list):
                    rows.extend(entry[1])
    # Episode disposition per row position: first terminal recovery row
    # (recovered/exhausted/attempt_rejected) after this row in the same
    # record. Suppression may only drop rows whose episode propagated
    # (exhausted/attempt_rejected/open), never a recovered crash.
    _terminals: list[tuple[int, str, str]] = [
        (
            _i,
            str(_r.get("recovery_phase")),
            str(_r.get("error") or ""),
        )
        for _i, _r in enumerate(rows)
        if isinstance(_r, dict)
        and _r.get("kind") == "recovery"
        and _r.get("recovery_phase") in ("recovered", "exhausted", "attempt_rejected")
    ]
    _last_crashed_pos = max(
        (
            _i
            for _i, _r in enumerate(rows)
            if isinstance(_r, dict)
            and _r.get("kind") == "recovery"
            and _r.get("outcome") == "crashed"
        ),
        default=-1,
    )
    synthesized: list[dict[str, Any]] = []
    seen_exact: set[Any] = dedup_state.setdefault("exact", set())
    # Adjacency collapse is scoped to one record: loader+fixture double
    # rows of one crash drain together, while a later execution's
    # identical-signature crash (next record) is a distinct episode.
    if dedup_state.get("signature_record") != record_index:
        dedup_state["last_signature"] = None
        dedup_state["signature_record"] = record_index
    for _row_pos, row in enumerate(rows):
        if not isinstance(row, dict) or row.get("kind") != "recovery":
            continue
        if row.get("outcome") != "crashed":
            dedup_state["last_signature"] = None
            continue
        pid = row.get("pid")
        obs_seq = row.get("obs_seq")
        exact_key = (repr(pid), repr(obs_seq), repr(row.get("attempt_id")))
        if isinstance(obs_seq, int) and not isinstance(obs_seq, bool):
            if exact_key in seen_exact:
                continue
            seen_exact.add(exact_key)
        signature = (
            repr(pid),
            repr(row.get("windows_status")),
            str(row.get("error") or ""),
            repr(row.get("recovery_attempt")),
            repr(row.get("attempt_id")),
        )
        # Adjacency collapse only within a numbered attempt: unnumbered
        # rows (direct reinitialize calls) are distinct episodes.
        if (
            isinstance(row.get("recovery_attempt"), int)
            and not isinstance(row.get("recovery_attempt"), bool)
            and dedup_state.get("last_signature") == signature
            # login->following-row pairs are distinct physical crashes
            # (login AV, then close AV) even at identical text/attempt.
            and dedup_state.get("last_operation") != "login"
        ):
            continue
        dedup_state["last_signature"] = signature
        dedup_state["last_operation"] = str(row.get("operation") or "")
        operation = str(row.get("operation") or "recovery")
        _parent_raw = row.get("parent_nodeid")
        _parent = _parent_raw if isinstance(_parent_raw, str) and _parent_raw else None
        if row.get("orphaned"):
            # Orphans never fall back to the draining report, even when
            # the recorded owner is malformed (non-string truthy).
            hint = _parent
        elif _parent is not None:
            hint = _parent
        else:
            _report_nodeid = report.get("nodeid")
            hint = _report_nodeid if isinstance(_report_nodeid, str) else None
        synthesized.append(
            {
                "schema": 1,
                "reason": "crash",
                "outcome": "fail",
                "severity": "HIGH",
                "kind": "lifecycle",
                "label": operation,
                "summary": str(row.get("error") or f"{operation} crashed").strip(),
                "operation": operation,
                "mechanism": None,
                "expected_ckr": ["CKR_OK"],
                "actual_ckr": None,
                "spec_ref": "PKCS#11 recovery",
                "source": None,
                "vector_id": None,
                "detail": dict(row),
                "_nodeid_hint": hint,
                "_record_index": record_index,
                "_disposition": next(
                    (_phase for _pos, _phase, _err_t in _terminals if _pos > _row_pos), "open"
                ),
                "_terminal_error": next(
                    (_err_t for _pos, _phase, _err_t in _terminals if _pos > _row_pos), None
                ),
                "_last_crashed": _row_pos == _last_crashed_pos,
                "_phase_hint": row.get("phase") if isinstance(row.get("phase"), str) else None,
            }
        )
    if synthesized:
        for _synth in synthesized:
            _synth["_last_crashed"] = False
        synthesized[-1]["_last_crashed"] = True
    return synthesized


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
        "texts": {},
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
    text = finding_text(rec)
    entry = group["texts"].setdefault(
        text_pattern(text),
        {"text": text, "other_numbers": False, "count": 0, "tests": {}, "_nodeids": set()},
    )
    entry["count"] += 1
    entry["other_numbers"] |= text != entry["text"]
    if nodeid and nodeid not in entry["_nodeids"]:
        entry["_nodeids"].add(nodeid)
        function = entry["tests"].setdefault(
            nodeid.split("[", 1)[0], {"nodeid": nodeid, "cases": 0}
        )
        function["cases"] += 1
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


def _finalize(group: dict[str, Any], *, include_case_ids: bool = False) -> dict[str, Any]:
    """Turn accumulators into sorted, capped public fields."""
    if include_case_ids:
        group["case_ids"] = sorted(
            {nodeid for entry in group["texts"].values() for nodeid in entry["_nodeids"]}
        )
    group["texts"] = [
        {
            "text": entry["text"],
            "count": entry["count"],
            "tests": list(entry["tests"].values()),
            **({"other_numbers": True} if entry["other_numbers"] else {}),
        }
        for entry in sorted(group["texts"].values(), key=lambda entry: -entry["count"])
    ]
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
    report_jsonl_path: str | Path, crashes: list[dict[str, Any]], *, include_case_ids: bool = False
) -> list[dict[str, Any]]:
    """Group classification findings from a report log plus crash findings.

    Returns a list of group dicts, each with classification-occurrence ``count``, sample
    ``nodeids``, sorted unique ``vector_ids`` (capped, with a ``+N`` overflow marker),
    ``sources``, every different text of its findings (``texts``: the first text with the
    same :func:`~pkcs11_check.report.sanitize.text_pattern`, its count, and for each test
    function one test and the number of its cases), first-member metadata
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
    groups: OrderedDict[tuple[Any, ...], dict[str, Any]] = OrderedDict()

    def ingest(
        rec: dict[str, Any],
        nodeid: str | None,
        *,
        phase: str | None = None,
        target: str | None = None,
        attempt: int | None = None,
        name: str | None = None,
    ) -> None:
        test_file = _test_file_for(rec, nodeid)
        key = (*_group_key(rec, test_file), name)
        group = groups.get(key)
        if group is None:
            group = _new_group(rec, test_file)
            groups[key] = group
        _accumulate(group, rec, nodeid, phase=phase, target=target, attempt=attempt)

    # Single pass over the log: teardown-finalize classifications are
    # deferred (encounter order) and ingested after every ordinary
    # occurrence, exactly as the previous second pass ordered them.
    deferred_finalizes: list[dict[str, Any]] = []
    deferred_recovery: list[dict[str, Any]] = []
    _recovery_dedup_state: dict[str, Any] = {}

    def _records() -> Iterator[dict[str, Any]]:
        for _record_index, record in enumerate(_iter_report_records(path)):
            finalize = _classification_from_teardown_finalize(record)
            if finalize is not None:
                deferred_finalizes.append(finalize)
            deferred_recovery.extend(
                _classifications_from_recovery_rows(record, _recovery_dedup_state, _record_index)
            )
            yield record

    # Ordinary crash occurrences keyed by (nodeid, phase) with an error
    # blob for signature matching: a deferred recovery row suppresses
    # only when its error actually appears in that crash's evidence --
    # unrelated crashes in the same phase are never dropped.
    _ordinary_crashes: list[tuple[Any, Any, str, int, bool, Any, Any]] = []
    for occurrence in _iter_classification_occurrences(_records()):
        if occurrence.classification.get("reason") == "crash":
            _blob = (
                str(occurrence.classification.get("summary") or "")
                + "\0"
                + str(occurrence.classification.get("detail") or "")
            )
            _cls_detail = occurrence.classification.get("detail")
            _has_obs_key = isinstance(_cls_detail, dict) and (
                "recovery_obs_seq" in _cls_detail or "recovery_pid" in _cls_detail
            )
            _obs_seq = _cls_detail.get("recovery_obs_seq") if _has_obs_key and _cls_detail else None
            _obs_pid = _cls_detail.get("recovery_pid") if _has_obs_key and _cls_detail else None
            _ordinary_crashes.append(
                (
                    occurrence.nodeid,
                    occurrence.phase,
                    _blob,
                    occurrence.record_index,
                    _has_obs_key,
                    _obs_seq,
                    _obs_pid,
                )
            )
        ingest(
            dict(occurrence.classification),
            occurrence.nodeid,
            phase=occurrence.phase,
            target=occurrence.target,
            attempt=occurrence.attempt,
        )

    for finalize in deferred_finalizes:
        ingest(finalize, "C_Finalize::teardown")

    # Final-attempt AV exhaustion: the propagated exception is already
    # classified as a crash occurrence. Suppression is bound to the SAME
    # report record (record_index) and the FINAL recovery attempt of
    # that record: drop, per ordinary crash, the last deferred row in
    # that record with the max numbered recovery_attempt (or the last
    # unnumbered row when none are numbered) whose error signature
    # appears in the crash blob. Earlier attempts and later executions
    # of the same node always survive. Core-only matches require a
    # non-trivial core (>= 8 chars) so generic fragments cannot match.
    _drop_idx: set[int] = set()
    for _nodeid, _phase, _blob, _rec_idx, _has_obs_key, _obs_seq, _obs_pid in _ordinary_crashes:
        if _has_obs_key:
            # Current-producer provenance: suppress only on an exact
            # (pid, obs_seq) int-pair identity match. Unbound (None) or
            # malformed identity never suppresses.
            if (
                isinstance(_obs_seq, int)
                and not isinstance(_obs_seq, bool)
                and isinstance(_obs_pid, int)
                and not isinstance(_obs_pid, bool)
            ):
                for _idx, _rc in enumerate(deferred_recovery):
                    if _idx in _drop_idx or _rc.get("_record_index") != _rec_idx:
                        continue
                    if _rc.get("_nodeid_hint") != _nodeid or _rc.get("_phase_hint") != _phase:
                        continue
                    if _rc.get("_disposition") == "recovered":
                        continue
                    _det = _rc.get("detail") or {}
                    _row_seq = _det.get("obs_seq")
                    _row_pid = _det.get("pid")
                    if (
                        isinstance(_row_seq, int)
                        and not isinstance(_row_seq, bool)
                        and isinstance(_row_pid, int)
                        and not isinstance(_row_pid, bool)
                        and _row_seq == _obs_seq
                        and _row_pid == _obs_pid
                    ):
                        _drop_idx.add(_idx)
                        break
            continue
        _candidates: list[int] = []
        for _idx, _rc in enumerate(deferred_recovery):
            if _idx in _drop_idx or _rc.get("_record_index") != _rec_idx:
                continue
            if _rc.get("_nodeid_hint") != _nodeid or _rc.get("_phase_hint") != _phase:
                continue
            _err = str((_rc.get("detail") or {}).get("error") or "")
            _core = _err.split(": ", 1)[-1] if ": " in _err else _err
            if _err and (_err in _blob or (len(_core) >= 8 and _core in _blob)):
                _candidates.append(_idx)
        if not _candidates:
            continue

        def _attempt_of(_i: int) -> int | None:
            _a = (deferred_recovery[_i].get("detail") or {}).get("recovery_attempt")
            return _a if isinstance(_a, int) and not isinstance(_a, bool) else None

        # Eligibility binds to the PROPAGATED observation: exhausted or
        # rejected episodes suppress only when the terminal row's error
        # is THIS row's error (the exception that actually propagated);
        # recovered episodes never; open-ended records (truncated
        # drain) only for their last crashed row.
        def _is_propagated(_i: int) -> bool:
            _rc = deferred_recovery[_i]
            _disp = _rc.get("_disposition")
            if _disp == "recovered":
                return False
            if _disp == "open":
                return bool(_rc.get("_last_crashed"))
            _row_err = str((_rc.get("detail") or {}).get("error") or "")
            return bool(_row_err) and _rc.get("_terminal_error") == _row_err

        _candidates = [_i for _i in _candidates if _is_propagated(_i)]
        if not _candidates:
            continue
        _numbered = [_attempt_of(_i) for _i in _candidates]
        _final = max((a for a in _numbered if a is not None), default=None)
        _eligible = [_i for _i in _candidates if _attempt_of(_i) == _final]
        if _eligible:
            _drop_idx.add(_eligible[-1])
    for _idx, recovery_crash in enumerate(deferred_recovery):
        _hint = recovery_crash.pop("_nodeid_hint", None)
        recovery_crash.pop("_phase_hint", None)
        recovery_crash.pop("_record_index", None)
        recovery_crash.pop("_disposition", None)
        recovery_crash.pop("_terminal_error", None)
        recovery_crash.pop("_last_crashed", None)
        if _idx in _drop_idx:
            continue
        ingest(recovery_crash, _hint)

    # Not grouped by file: a report line shows one name, and each crash needs its own.
    for crash in crashes:
        ingest(crash, _crash_nodeid(crash), name=str(crash.get("label")))

    return [_finalize(group, include_case_ids=include_case_ids) for group in groups.values()]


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
