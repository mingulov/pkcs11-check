"""Reconcile per-vector effect evidence with native planned TestReports.

An accepted report witnesses a case only within its *own* plan/attempt.
A pytest skip is never by itself evidence that a mechanism was absent.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from collections.abc import Mapping
from typing import Any

from pkcs11_check.core.child_progress import CUT_OFF_TYPE
from pkcs11_check.core.nodeids import normalize_nodeid
from pkcs11_check.core.preflight import CapabilityIdentityV1
from pkcs11_check.core.report_log import (
    iter_user_properties,
    logical_test_vote,
    map_report_record_outcome,
    marker_attempt_scope,
)
from pkcs11_check.core.report_log import outcome_is_higher as _outcome_is_higher
from pkcs11_check.core.vector_partition import vector_id

EVIDENCE = "pkcs11_vector"
_PHASES = ("setup", "call", "teardown")
type _Effect = tuple[str, dict[str, Any] | None]
type _Step = tuple[str, int]


def _owner(raw: object, assigned: set[str]) -> tuple[str, str]:
    if not isinstance(raw, str) or not raw:
        raise ValueError("missing raw node identity")
    origin = normalize_nodeid(raw)
    head, sep, tail = origin.partition("::")
    found = None
    while head:
        nodeid = head + sep + tail
        if nodeid in assigned:
            if found is not None:
                raise ValueError("ambiguous vector file origin")
            found = nodeid
        head = head.partition("/")[2]
    if found is None:
        raise ValueError(f"unassigned TestReport {raw!r:.120}")
    return found, origin


def function_absence(reason: object) -> bool:
    """An exported prerequisite can itself explicitly refuse operation."""
    return (
        isinstance(reason, dict)
        and set(reason) == {"kind", "name", "rv"}
        and reason["kind"] == "function-returned-not-supported"
        and isinstance(reason["name"], str)
        and re.fullmatch(r"C_[A-Za-z0-9_]+", reason["name"]) is not None
        and reason["rv"] == "CKR_FUNCTION_NOT_SUPPORTED"
    )


def _flag_catalog(
    capability: CapabilityIdentityV1, observed: tuple[tuple[int, int], ...]
) -> dict[tuple[int, str], int]:
    """Require one unambiguous advertised ID, name and observed flags."""
    known = set(observed)
    entries = capability.effective_catalog
    names = {s.removeprefix("CKM_") for s in capability.advertised_mechanisms}
    ids = Counter(e.mechanism_id for e in entries)
    occurrences = Counter(e.mechanism_name.removeprefix("CKM_") for e in entries)
    result = {}
    for entry in entries:
        name = entry.mechanism_name.removeprefix("CKM_")
        number = entry.mechanism_id
        if (
            name in names
            and ids[number] == occurrences[name] == 1
            and not entry.has_error
            and type(entry.flags) is int
            and entry.flags >= 0
            and (number, entry.flags) in known
        ):
            result[number, name] = entry.flags
    return result


def _flag_absence(reason: object, observed: dict[tuple[int, str], int]) -> bool:
    if not isinstance(reason, dict) or set(reason) != {"kind", "name", "id", "flag"}:
        return False
    name, number, flag = reason["name"], reason["id"], reason["flag"]
    if (
        reason["kind"] != "operation-not-advertised"
        or not isinstance(name, str)
        or not re.fullmatch(r"[A-Z0-9_]+", name)
        or type(number) is not int
        or number < 0
        or type(flag) is not int
        or flag <= 0
        or flag.bit_count() != 1
    ):
        return False
    flags = observed.get((number, name.removeprefix("CKM_")))
    return flags is not None and flags & flag == 0


def _effect(
    nodeid: str,
    props: Any,
    verdict: str,
    advertised: set[str],
    codes: set[int],
    observed: dict[tuple[int, str], int],
) -> _Effect:
    if not isinstance(props, list):
        raise ValueError("missing vector properties")
    witnesses = []
    for pair in props:
        if not isinstance(pair, (tuple, list)) or len(pair) != 2:
            raise ValueError("invalid test property")
        if pair[0] == EVIDENCE:
            witnesses.append(pair[1])
    if len(witnesses) != 1:
        raise ValueError("expected exactly one vector effect witness")
    proof = witnesses[0]
    if (
        not isinstance(proof, dict)
        or set(proof) != {"schema", "id", "stage", "reason"}
        or type(proof["schema"]) is not int
        or proof["schema"] != 1
        or proof["id"] != vector_id(nodeid)
    ):
        raise ValueError("invalid vector effect identity or schema")
    stage = proof["stage"]
    reason = proof["reason"]
    if stage == "unsupported":
        if verdict == "skipped" and (function_absence(reason) or _flag_absence(reason, observed)):
            return stage, reason
        if (
            verdict != "skipped"
            or not isinstance(reason, dict)
            or set(reason) != {"kind", "name", "id"}
            or reason["kind"] != "mechanism-not-advertised"
            or not isinstance(reason["name"], str)
            or not re.fullmatch(r"[A-Z0-9_]+", reason["name"])
            or type(reason["id"]) is not int
            or reason["id"] < 0
            or reason["name"].removeprefix("CKM_") in advertised
            or reason["id"] in codes
        ):
            raise ValueError("capability evidence missing or contradicted by the plan")
    elif stage == "unavailable":
        if verdict != "skipped" or reason != {"kind": "missing-data"}:
            raise ValueError("invalid unavailable-data witness")
    else:
        if reason is not None or stage not in ("idle", "preparing", "attempted", "checked"):
            raise ValueError("invalid vector stage")
        if verdict in ("passed", "xpassed") and stage != "checked":
            raise ValueError("vector pass without a checked effect")
        if verdict == "skipped" and stage != "idle":
            raise ValueError("skip after vector execution began")
    return stage, reason


def without_evidence(nodeid: str, state: str, verdict: str | None = None) -> dict[str, Any]:
    """The row of a case that left no proof of how far it came."""
    return {
        "id": vector_id(nodeid),
        "state": state,
        "verdict": verdict,
        "attempted": None,
        "checked": None,
        "reason": None,
        "phase_outcomes": [None, None, None],
        "phase_us": [None, None, None],
    }


class VectorAudit:
    """One shard. Retain only the small typed proof, never the raw report payload."""

    def __init__(
        self,
        *,
        assigned: tuple[str, ...],
        vector_files: tuple[str, ...],
        capability: CapabilityIdentityV1,
        observed_flags: tuple[tuple[int, int], ...] = (),
    ) -> None:
        self.observed = _flag_catalog(capability, observed_flags)
        self.assigned = set(assigned)
        declared = set(vector_files)
        self.expected = {n for n in assigned if n.partition("::")[0] in declared}
        if len(assigned) != len(self.assigned):
            raise ValueError("assignment contains duplicate IDs")
        self.steps: dict[str, dict[str, _Step]] = {}
        self.effects: dict[str, _Effect] = {}
        self.advertised = {s.removeprefix("CKM_") for s in capability.advertised_mechanisms}
        self.advertised.update(
            c.mechanism_name.removeprefix("CKM_") for c in capability.effective_catalog
        )
        self.codes = {c.mechanism_id for c in capability.effective_catalog}

        self._died: set[str] = set()
        self._pending: dict[str, str] = {}
        self._in_session = False
        self._used_session = False
        self._launch = True

    def _boundary(self, kind: str, row: Mapping[str, Any]) -> None:
        # Every marker separates occurrences, even when an attempt number
        # repeats. A recovery supplement or a static skip ran no pytest case.
        if self._pending:
            raise ValueError(f"vector phases cross {kind}: {next(iter(self._pending))}")
        if kind == "IsolatedUnitReport":
            target, attempt = marker_attempt_scope(row)
            self._launch = (
                bool(target.strip())
                and attempt is not None
                and attempt >= 0
                and row.get("supplement", False) is False
                and "reason" not in row
                and "skipped" not in row
            )
            return
        if self._used_session:
            if kind != "SessionFinish":
                raise ValueError("unfinished vector session")
            # Older report fixtures may omit exitstatus. When present,
            # only regular pytest completion (including findings) counts.
            status = row.get("exitstatus")
            if "exitstatus" in row and (type(status) is not int or status not in (0, 1)):
                raise ValueError("invalid vector session exit status")
        self._in_session = kind == "SessionStart"
        self._used_session = False
        self._launch = True  # inline sessions need no isolation marker

    def _cut_off(self, row: Mapping[str, Any]) -> None:
        """The process died in a case. That ends its session, and the case can run again."""
        if row.get("nodeid") is not None:
            nodeid, _ = _owner(row["nodeid"], self.assigned)
            if nodeid in self.expected:
                self._died.add(nodeid)
                self._pending.pop(nodeid, None)
                self.steps.pop(nodeid, None)
                self.effects.pop(nodeid, None)
        if self._pending:
            raise ValueError(f"vector phases cross {CUT_OFF_TYPE}: {next(iter(self._pending))}")
        self._in_session = self._used_session = False

    def observe(self, row: Mapping[str, Any]) -> None:
        kind = row.get("$report_type")
        if kind == CUT_OFF_TYPE:
            self._cut_off(row)
            return
        if kind in ("SessionStart", "SessionFinish", "IsolatedUnitReport"):
            self._boundary(kind, row)
            return
        if kind != "TestReport":
            return
        nodeid, origin = _owner(row.get("nodeid"), self.assigned)
        if nodeid not in self.expected:
            return
        if not self._in_session or not self._launch:
            raise ValueError(f"vector phase outside a live session or launch: {nodeid}")
        self._used_session = True
        phase = row.get("when")
        if (
            phase not in _PHASES
            or row.get("outcome") not in ("passed", "failed", "skipped")
            or ("wasxfail" in row and not isinstance(row["wasxfail"], str))
        ):
            raise ValueError("invalid vector phase or outcome")
        if phase != "call" and any(
            isinstance(pair, (tuple, list)) and pair and pair[0] == EVIDENCE
            for pair in iter_user_properties(row)
        ):
            raise ValueError("vector effect witness outside call")
        steps = self.steps.setdefault(nodeid, {})
        if phase in steps:
            raise ValueError(f"repeated {phase} for vector {nodeid}")
        # A portable suffix identifies a planned case, not its raw owner.
        # Retain the normalized worker path only while the case is live.
        if phase == "setup":
            self._pending[nodeid] = origin
        elif self._pending.get(nodeid) != origin:
            raise ValueError(f"vector phase without a matching setup origin: {nodeid}")
        elif phase == "teardown":
            del self._pending[nodeid]
        seconds = row.get("duration")
        if (
            (type(seconds) is not float and type(seconds) is not int)
            or seconds < 0
            or seconds > 10**12
            or not math.isfinite(seconds)
        ):
            raise ValueError("invalid vector duration")
        verdict = map_report_record_outcome(row)
        if phase == "call":
            self.effects[nodeid] = _effect(
                nodeid,
                row.get("user_properties"),
                verdict,
                self.advertised,
                self.codes,
                self.observed,
            )
        steps[phase] = (verdict, round(seconds * 1_000_000))

    def finish(self, ledger: Mapping[str, str]) -> dict[str, dict[str, Any]]:
        if self._used_session:
            raise ValueError("unfinished vector session")
        result = {}
        for nodeid in sorted(self.expected):
            steps = self.steps.get(nodeid, {})
            noted = ledger.get(nodeid)
            if nodeid in self._died:
                if noted not in ("crashed", "timeout"):
                    raise ValueError(f"the process of a vector died, not in the ledger: {nodeid}")
                result[nodeid] = without_evidence(nodeid, noted, noted)
                continue
            call = "call" in steps
            if (
                tuple(steps) != (_PHASES if call else ("setup", "teardown"))
                or (steps["setup"][0] == "passed") != call
            ):
                raise ValueError(f"missing or out-of-order vector phases: {nodeid}")
            winner = None
            for phase, (outcome, _) in steps.items():
                vote = logical_test_vote(phase, outcome)
                if vote is not None and _outcome_is_higher(vote, winner):
                    winner = vote
            if winner is None or noted != winner:
                raise ValueError(f"vector phases disagree with outcome ledger: {nodeid}")
            stage, reason = self.effects.get(nodeid, ("idle", None))
            state = winner
            if winner == "skipped" and stage in ("unsupported", "unavailable"):
                state = stage
            elif winner == "passed":
                state = "checked"
            result[nodeid] = {
                "id": vector_id(nodeid),
                "state": state,
                "verdict": winner,
                "attempted": stage in ("attempted", "checked"),
                "checked": stage == "checked",
                "reason": reason,
                "phase_outcomes": [steps[p][0] if p in steps else None for p in _PHASES],
                "phase_us": [steps[p][1] if p in steps else None for p in _PHASES],
            }
        return result
