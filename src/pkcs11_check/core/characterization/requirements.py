"""Check saved Profile reports against the exact operations an application needs.

A requirement names one operation, mechanism, input, context and the check methods that the
application accepts. The answer is derived from recorded observations only. It changes neither
the report nor a verdict, and it never joins the evidence of two runs.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pkcs11_check.core.characterization.codec import (
    canonical,
    decode,
    keep,
    mapping,
    read_file,
    require,
)
from pkcs11_check.core.characterization.mechanisms import local_id, mechanism_id
from pkcs11_check.core.characterization.observation import (
    CHECK_METHODS,
    OBSERVED_CONTEXT_FIELDS,
    comparison_of,
    valid_observation,
)
from pkcs11_check.core.characterization.profile_selection import profile_node

REQUIREMENTS_SCHEMA = "pkcs11-check/profile-requirements/1"
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
_FIELDS = {"id", "operation", "mechanism", "parameters", "context", "oracle", "check_methods"}
_INDEPENDENT = ["independent_implementation", "known_answer"]
_FAILED = frozenset({"attempt-failed", "ended-early"})


@dataclass(frozen=True)
class _Recipe:
    """A public case with a fixed input, and the method with which it checks the answer."""

    node: str
    check_method: str
    requirement: dict[str, Any]


def _sha256_abc(case: str, shape: str, operation: str, chunks: list[int]) -> _Recipe:
    return _Recipe(
        f"testcases/characterization/probe_public_digest.py::{case}",
        "known_answer",
        {
            "id": f"sha256-abc-{shape}",
            "operation": operation,
            "mechanism": "CKM_SHA256",
            "parameters": {
                "message_length": 3,
                "chunk_lengths": chunks,
                "output_buffer": "query_then_allocate",
            },
            "context": {
                "profile": "common",
                "fixture": "public_serial_session",
                "call_shape": shape,
            },
            "oracle": "rfc6234-sha256-abc",
            "check_methods": _INDEPENDENT,
        },
    )


_RECIPES = (
    _sha256_abc("test_sha256_abc_single", "single", "C_Digest", [3]),
    _sha256_abc("test_sha256_abc_stream_1_2", "multipart", "C_DigestFinal", [1, 2]),
)
EXPORTABLE_NODES = tuple(recipe.node for recipe in _RECIPES)


def export_requirements(nodes: Iterable[str]) -> dict[str, Any]:
    """Return an editable example with the known recipes of a Profile selection."""
    selected = set(nodes)
    return {
        "schema": REQUIREMENTS_SCHEMA,
        "requirements": [r.requirement for r in _RECIPES if r.node in selected],
    }


def _scope(item: Mapping[str, Any]) -> dict[str, Any]:
    """The exact question of a requirement or of an observation, without its answer."""
    oracle = item["oracle"]
    return {
        "operation": item["operation"],
        "mechanism": mechanism_id(item["mechanism"]),
        "parameters": {k: v for k, v in item["parameters"].items() if k != "check_method"},
        "context": {k: v for k, v in item["context"].items() if k not in OBSERVED_CONTEXT_FIELDS},
        "oracle": oracle["id"] if isinstance(oracle, dict) else oracle,
    }


def _requirement(value: object, position: int) -> dict[str, Any]:
    where = f"Invalid requirements file, entry {position}"
    require(isinstance(value, dict) and set(value) == _FIELDS, f"{where}: expected its 7 fields.")
    item = mapping(value)
    require(keep(item["id"], _ID), f"{where}: invalid id.")
    methods = item["check_methods"]
    require(
        isinstance(methods, list)
        and methods
        and all(isinstance(method, str) and method in CHECK_METHODS for method in methods),
        f"{where}: check_methods takes one or more of {', '.join(sorted(CHECK_METHODS))}.",
    )
    name = item["mechanism"]
    number = mechanism_id(name) if isinstance(name, str) and name.startswith("CKM_") else None
    require(
        number is not None and not local_id(number),
        f"{where}: mechanism takes a standard CKM_ name.",
    )
    require(isinstance(item["oracle"], str), f"{where}: oracle takes the ID of a public check.")
    parameters, context = item["parameters"], item["context"]
    require(
        isinstance(parameters, dict)
        and isinstance(context, dict)
        and "check_method" not in parameters
        and OBSERVED_CONTEXT_FIELDS.isdisjoint(context)
        and valid_observation(
            {
                "operation": item["operation"],
                "mechanism": name,
                "parameters": {**parameters, "check_method": methods[0]},
                "context": context,
                "ckr": 0,
                "behavior": "returned",
                "oracle": {"id": item["oracle"], "comparison": "match"},
            }
        ),
        f"{where}: operation, parameters, context and oracle must describe an input as a "
        "Profile records it, without results.",
    )
    return item


def read_requirements(path: Path) -> list[dict[str, Any]]:
    return read_requirements_source(path)[0]


def read_requirements_source(path: Path) -> tuple[list[dict[str, Any]], str]:
    """Read a versioned local file; also return the SHA-256 of its exact bytes."""
    raw = read_file(path, 1024**2)
    document = decode(raw)
    require(
        document.get("schema") == REQUIREMENTS_SCHEMA,
        f"Expected a requirements file with schema {REQUIREMENTS_SCHEMA}.",
    )
    entries = document.get("requirements")
    require(
        set(document) == {"schema", "requirements"} and isinstance(entries, list) and entries,
        "Invalid requirements file: expected only schema and a non-empty requirements list.",
    )
    assert isinstance(entries, list)
    items = [_requirement(entry, position) for position, entry in enumerate(entries, 1)]
    require(
        len({item["id"] for item in items}) == len(items),
        "Invalid requirements file: repeated id.",
    )
    return items, hashlib.sha256(raw).hexdigest()


def _evidence(attempt: Mapping[str, Any], result: str, **facts: Any) -> dict[str, Any]:
    lines = attempt["phase_lines"]
    return {
        "node": profile_node(attempt["node"]),
        "line": lines.get("call", min(lines.values())),
        "collection": attempt["collection"],
        "phases": attempt["phases"],
        "result": result,
        "check_method": None,
        "ckr": None,
        "stage": None,
        **facts,
    }


def _observed(attempt: Mapping[str, Any], observation: Mapping[str, Any]) -> dict[str, Any]:
    comparison = comparison_of(observation)
    if observation["behavior"] != "returned" and comparison != "mismatch":
        result = "refused"
    else:
        result = "not-compared" if comparison in (None, "not_applicable") else str(comparison)
    return _evidence(
        attempt,
        result,
        check_method=observation["parameters"].get("check_method"),
        ckr=observation["ckr"],
        stage=observation["context"].get("returned_stage"),
    )


def _unobserved(attempt: Mapping[str, Any]) -> dict[str, Any]:
    """An attempt of the right case that recorded no result for the required input."""
    phases = attempt["phases"]
    if {"failed", "error", "crashed", "timeout"}.intersection(phases.values()):
        error = attempt.get("measurement_error")
        facts = {} if error is None else {"ckr": error["ckr"], "stage": error["stage"]}
        return _evidence(attempt, "attempt-failed", **facts)
    if phases.get("setup") == "skipped":
        return _evidence(attempt, "setup-skipped")
    if phases.get("call") == "skipped":
        admission = attempt["admission"]
        facts = {} if admission is None else {"not_attempted_reason": admission["reason"]}
        return _evidence(attempt, "skipped", **facts)
    if phases.get("call") == "passed":
        return _evidence(attempt, "no-observation")
    return _evidence(attempt, "attempt-incomplete")


def _differences(wanted: dict[str, Any], recorded: dict[str, Any]) -> dict[str, Any]:
    pairs = {"oracle": (wanted["oracle"], recorded["oracle"])}
    for group in ("parameters", "context"):
        for key in wanted[group].keys() | recorded[group].keys():
            pairs[f"{group}.{key}"] = (wanted[group].get(key), recorded[group].get(key))
    return {
        key: {"required": need, "recorded": got}
        for key, (need, got) in sorted(pairs.items())
        if canonical(need) != canonical(got)
    }


def _reasons(evidence: list[dict[str, Any]], accepted: list[str], *, unbound: bool) -> list[str]:
    """Say why the evidence does not settle the requirement."""
    found: set[str] = set()
    for item in evidence:
        result = item["result"]
        if result not in {"match", "mismatch", "refused", "not-compared"}:
            found.add(result)
            continue
        if result == "not-compared":
            found.add(result)
        elif result == "match" and item["check_method"] is None:
            found.add("check-method-unknown")
        elif result == "match" and item["check_method"] not in accepted:
            found.add("check-method-not-accepted")
        if unbound:
            found.add("unbound-merge")
        elif item["collection"] != "passed":
            found.add("partial-attempt")
    return sorted(found)


def _state(evidence: list[dict[str, Any]], accepted: list[str]) -> str:
    results: set[str] = {item["result"] for item in evidence}
    measured = results & {"match", "mismatch", "refused"}
    if len(measured) > 1 or ("match" in measured and results & _FAILED):
        return "conflicting"
    if measured and "match" not in measured:
        return measured.pop()
    proven = any(
        item["result"] == "match"
        and item["check_method"] in accepted
        and item["collection"] == "passed"
        for item in evidence
    )
    if proven and any(item["collection"] == "failed" for item in evidence):
        return "conflicting"  # The other attempt can have failed after its own match.
    return "satisfied" if proven else "insufficient"


def _judge(
    need: dict[str, Any],
    wanted: dict[str, Any],
    nodes: set[str],
    view: Mapping[str, Any],
    plan: frozenset[str] | None,
) -> dict[str, Any]:
    evidence: list[dict[str, Any]] = []
    near: dict[bytes, dict[str, Any]] = {}
    for attempt in view["attempts"]:
        exact = other = False
        for observation in attempt["observations"]:
            scope = _scope(observation)
            if scope == wanted:
                exact = True
                evidence.append(_observed(attempt, observation))
            elif all(scope[key] == wanted[key] for key in ("operation", "mechanism")):
                other = True
                differences = _differences(wanted, scope)
                source = _evidence(attempt, "different-input")
                near.setdefault(
                    canonical(differences),
                    {"node": source["node"], "line": source["line"], "differences": differences},
                )
        if not exact and profile_node(attempt["node"]) in nodes:
            missing = _unobserved(attempt)
            # A case can measure several inputs. One that passed did not fail at this one.
            if not other or missing["result"] != "no-observation":
                evidence.append(missing)
    for ended in view["source"]["ended_early"]:
        if ended["node"] is not None and profile_node(ended["node"]) in nodes:
            source = {"node": ended["node"], "phase_lines": {"end": None}, "phases": {}}
            evidence.append(_evidence({**source, "collection": "incomplete"}, "ended-early"))

    accepted = need["check_methods"]
    state = _state(evidence, accepted)
    reasons: list[str] = []
    different: list[dict[str, Any]] = []
    if state not in {"satisfied", "conflicting"}:
        unbound = view["source"]["phase_binding"] == "call-only"
        reasons = _reasons(evidence, accepted, unbound=unbound)
    if state == "insufficient":
        different = sorted(near.values(), key=lambda row: (len(row["differences"]), row["line"]))
        if not evidence and plan is not None and nodes and nodes.isdisjoint(plan):
            reasons.append("not-selected")
        elif not evidence and plan is not None and nodes and not different:
            reasons.append("selected-no-attempt")
        if different:
            reasons.append("different-input")
        elif not reasons:
            reasons.append("no-matching-attempt")
    return {
        "state": state,
        "reasons": reasons,
        "evidence": evidence,
        "different_input": different,
    }


def check_requirements(
    requirements: Iterable[dict[str, Any]],
    views: Mapping[str, dict[str, Any] | None],
    plans: Mapping[str, frozenset[str]],
) -> list[dict[str, Any]]:
    """Judge every requirement for every run on its own; keep rows without any evidence."""
    rows = []
    for need in requirements:
        wanted = _scope(need)
        recipes = [recipe for recipe in _RECIPES if _scope(recipe.requirement) == wanted]
        # A case that recorded this very input in one run explains a gap in another run.
        nodes = {recipe.node for recipe in recipes} | {
            profile_node(attempt["node"])
            for view in views.values()
            if view is not None
            for attempt in view["attempts"]
            if any(_scope(observation) == wanted for observation in attempt["observations"])
        }
        targets = [r.node for r in recipes if r.check_method in need["check_methods"]]
        runs = {}
        for label, view in views.items():
            if view is None:
                cell: dict[str, Any] = {
                    "state": "insufficient",
                    "reasons": ["report-unavailable"],
                    "evidence": [],
                    "different_input": [],
                }
            else:
                cell = _judge(need, wanted, nodes, view, plans.get(label))
            unmet = cell["state"] != "satisfied"
            cell["suggested_target"] = targets[0] if unmet and len(targets) == 1 else None
            runs[label] = cell
        rows.append({**need, "runs": runs})
    return rows
