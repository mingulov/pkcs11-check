"""Durable cleanup evidence for session/module teardown (FW2/QW4b, CI4).

A hang or abort *inside* ``C_CloseSession``/``C_Finalize`` currently leaves
no evidence: the post-call report record simply never appears, and the
parent cannot distinguish "finalize hung in native code" from "finalize
returned cleanly" using exit codes alone. This module adds a monotonic,
append-only JSONL sidecar with a durable **intent-before-call** record
(fsynced before the native call starts) and an **outcome-after-return**
record carrying the exact RV (or the exception class). An intent without
its outcome means the process died or hung inside that cleanup call.

Producers write only when ``PKCS11_CHECK_CLEANUP_EVIDENCE`` names the
sidecar path (parents set it per attempt); unset means zero behavior
change. The parent reconciliation reader classifies a sidecar as
``complete`` / ``failed`` / ``dangling`` / ``absent`` per cleanup kind.
"""

from __future__ import annotations

import json
import os
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

CLEANUP_EVIDENCE_ENV = "PKCS11_CHECK_CLEANUP_EVIDENCE"

SCHEMA_VERSION = 1

KIND_SESSION_CLOSE = "session_close"
KIND_MODULE_FINALIZE = "module_finalize"
KIND_INDEPENDENT_USER_LOGOUT = "independent_user_logout"
KIND_INDEPENDENT_SESSION_DATA_DESTROY = "independent_session_data_destroy"

PHASE_INTENT = "intent"
PHASE_OUTCOME = "outcome"

_lock = threading.Lock()
_seq_by_path: dict[Path, int] = {}


def cleanup_sidecar_for(report_path: Path) -> Path:
    """Sidecar path derived from an attempt's report-log path."""
    return Path(f"{report_path}.cleanup.jsonl")


def _sidecar_path() -> Path | None:
    raw = os.environ.get(CLEANUP_EVIDENCE_ENV, "").strip()
    return Path(raw) if raw else None


def _append_record(record: dict[str, Any]) -> None:
    path = _sidecar_path()
    if path is None:
        return
    with _lock:
        # Per-path sequence: a fresh attempt sidecar starts at seq 1 even
        # in a long-lived parent test process writing several sidecars.
        seq = _seq_by_path.get(path, 0) + 1
        _seq_by_path[path] = seq
        record["seq"] = seq
        record["pid"] = os.getpid()
        line = json.dumps(record, separators=(",", ":"), sort_keys=True) + "\n"
        try:
            with path.open("a", encoding="utf-8") as handle:
                handle.write(line)
                handle.flush()
                os.fsync(handle.fileno())
        except OSError:
            # Evidence is best-effort in the child: a failed append must
            # never break teardown (the parent sees a missing/dangling
            # record and classifies accordingly).
            pass


def record_cleanup_intent(kind: str) -> None:
    """Durably announce that cleanup *kind* is about to be called."""
    _append_record({"schema": SCHEMA_VERSION, "kind": kind, "phase": PHASE_INTENT})


def record_cleanup_outcome(
    kind: str,
    *,
    rv: int | None = None,
    outcome: str = "ok",
    error: str | None = None,
) -> None:
    """Record the exact result of a cleanup call that returned/raised."""
    record: dict[str, Any] = {
        "schema": SCHEMA_VERSION,
        "kind": kind,
        "phase": PHASE_OUTCOME,
        "outcome": outcome,
    }
    if rv is not None:
        record["rv"] = rv
    if error is not None:
        record["error"] = error
    _append_record(record)


@dataclass(frozen=True)
class CleanupEvidenceState:
    """Parent-side reconciliation view of one attempt's sidecar."""

    present: bool
    dangling_kinds: tuple[str, ...] = ()
    failed_kinds: tuple[str, ...] = ()
    completed_kinds: tuple[str, ...] = ()
    outcomes: dict[str, str] = field(default_factory=dict)
    # Any non-monotonic/contradictory shape: unparseable line, outcome
    # without a preceding intent, seq regression, pid change mid-file,
    # or a malformed outcome record. Fail-closed (ruling row 5).
    contradictory: bool = False
    # Exact per-kind evidence of the last outcome record (outcome/rv/error
    # when present) so parents can carry it into durable observations.
    details: dict[str, dict[str, Any]] = field(default_factory=dict)

    def has_dangling(self, kind: str) -> bool:
        return kind in self.dangling_kinds


def read_cleanup_evidence(
    path: Path, *, owner_pid: int | None = None, required_once: tuple[str, ...] = ()
) -> CleanupEvidenceState:
    """Classify a sidecar strictly (fail-closed on any irregularity).

    ``present`` requires at least one valid record: a pre-created empty
    file (child died before any cleanup) reads as absent, never complete.
    Transitions must be monotonic per kind: intent(s) then matching
    outcome(s); an outcome without an unmatched intent, a seq regression,
    a pid change, mismatch to a supplied owner PID, or any unparseable line
    marks the file contradictory. Selected owned cleanup operations can also require
    exactly one affirmative outcome each.
    """
    if not path.exists():
        return CleanupEvidenceState(present=False)
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return CleanupEvidenceState(present=True, contradictory=True)
    intents: dict[str, int] = {}
    exact = dict.fromkeys(required_once, 0)
    outcomes: dict[str, str] = {}
    details: dict[str, dict[str, Any]] = {}
    contradictory = False
    valid_records = 0
    last_seq: int | None = None
    for line in lines:
        stripped = line.strip()
        if not stripped:
            continue
        try:
            record = json.loads(stripped)
        except ValueError:
            contradictory = True
            continue
        if not isinstance(record, dict):
            contradictory = True
            continue
        kind = record.get("kind")
        phase = record.get("phase")
        seq = record.get("seq")
        pid = record.get("pid")
        if not isinstance(kind, str) or phase not in (PHASE_INTENT, PHASE_OUTCOME):
            contradictory = True
            continue
        # The writer always emits schema/seq/pid; anything else is foreign
        # or corrupted evidence and must fail closed.
        if record.get("schema") != SCHEMA_VERSION or isinstance(record.get("schema"), bool):
            contradictory = True
            continue
        if not isinstance(seq, int) or isinstance(seq, bool) or seq < 1:
            contradictory = True
            continue
        if not isinstance(pid, int) or isinstance(pid, bool):
            contradictory = True
            continue
        expected_seq = 1 if last_seq is None else last_seq + 1
        if seq != expected_seq:
            contradictory = True
        last_seq = seq
        if owner_pid is None:
            owner_pid = pid
        elif pid != owner_pid:
            contradictory = True
        valid_records += 1
        if phase == PHASE_INTENT:
            intents[kind] = intents.get(kind, 0) + 1
        else:
            outcome = record.get("outcome")
            rv = record.get("rv")
            if rv is not None and (not isinstance(rv, int) or isinstance(rv, bool)):
                contradictory = True
                continue
            if outcome == "ok" and rv != 0:
                # Exact returned evidence: ok requires an explicit rv 0
                # (both writers always emit it).
                contradictory = True
                continue
            if not isinstance(outcome, str) or not outcome:
                contradictory = True
                continue
            if intents.get(kind, 0) <= 0:
                contradictory = True
                continue
            intents[kind] -= 1
            previous = outcomes.get(kind)
            if previous is not None and previous != outcome:
                contradictory = True
            outcomes[kind] = outcome
            if kind in exact:
                exact[kind] += 1
            detail: dict[str, Any] = {"outcome": outcome}
            if isinstance(rv, int) and not isinstance(rv, bool):
                detail["rv"] = rv
            error_text = record.get("error")
            if isinstance(error_text, str) and error_text:
                detail["error"] = error_text
            details[kind] = detail
    contradictory |= any(count != 1 or outcomes.get(kind) != "ok" for kind, count in exact.items())
    if valid_records == 0:
        return CleanupEvidenceState(present=False, contradictory=contradictory)
    dangling = tuple(sorted(k for k, count in intents.items() if count > 0))
    failed = tuple(sorted(k for k, v in outcomes.items() if v != "ok"))
    completed = tuple(sorted(k for k, v in outcomes.items() if v == "ok"))
    return CleanupEvidenceState(
        present=True,
        dangling_kinds=dangling,
        failed_kinds=failed,
        completed_kinds=completed,
        outcomes=dict(outcomes),
        contradictory=contradictory,
        details=details,
    )
