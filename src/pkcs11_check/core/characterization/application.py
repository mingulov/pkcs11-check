"""Ask one reusable application question without manufacturing a cross-source match."""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass
from pathlib import Path

from pkcs11_check.core.characterization import explanation, occurrences, timeline
from pkcs11_check.core.characterization.codec import (
    Document,
    decode,
    digest,
    mapping,
    read_file,
    require,
)
from pkcs11_check.core.characterization.grouping import Grouping, solve
from pkcs11_check.core.characterization.profile import NAME
from pkcs11_check.core.characterization.question import MAX_NEEDS, missing_sets

SCHEMA = "pkcs11-check/requirements/1"
ALIAS = re.compile(r"[A-Za-z][A-Za-z0-9._-]{0,47}")
MAX_BYTES = 24 * 1024 * 1024


@dataclass(frozen=True)
class Request:
    basis: str
    members: dict[str, tuple[str, ...]]
    grouping: Grouping | None

    def signal_filter(self) -> frozenset[str]:
        """No mechanism comparison for a case-only question."""
        if self.basis == "case_triplets":
            return frozenset()
        return frozenset(member for group in self.members.values() for member in group)


def _grouping(raw: Document, names: set[str]) -> Grouping:
    require(set(raw) == {"first", "second", "may_move"}, "Expected first, second and may_move.")

    def side(key: str) -> tuple[str, ...]:
        values = raw[key]
        require(isinstance(values, list) and len(values) <= len(names))
        require(all(isinstance(v, str) and v in names for v in values))
        require(len(set(values)) == len(values))
        return tuple(sorted(values))

    first, second, allowed = side("first"), side("second"), side("may_move")
    require(
        first and second and len(first + second) == len(names) and set(first + second) == names,
        "Assign each requirement exactly once across two nonempty groups.",
    )
    return Grouping(first, second, allowed)


def read_request(path: Path) -> Request:
    raw = decode(read_file(path, MAX_BYTES))
    fields = {"schema", "basis", "require"}
    require(
        set(raw) in (fields, fields | {"grouping"}) and raw.get("schema") == SCHEMA,
        "Expected a pkcs11-check requirements v1 document.",
    )
    basis = raw["basis"]
    require(
        basis in ("accepted_names", "case_triplets"),
        "Choose exactly one basis: accepted_names or case_triplets.",
    )
    groups = mapping(raw["require"])
    require(1 <= len(groups) <= MAX_NEEDS, "Use 1 to 12 named requirements.")
    members: dict[str, tuple[str, ...]] = {}
    total = 0
    for alias in sorted(groups):
        values = groups[alias]
        require(ALIAS.fullmatch(alias), "Use short, simple requirement identifiers.")
        require(
            isinstance(values, list) and values and all(isinstance(v, str) for v in values),
            "Each requirement needs a nonempty list of exact identifiers.",
        )
        total += len(values)
        require(total <= occurrences.MAX_CASES, "Too many requirement references.")
        if basis == "case_triplets":
            values = [occurrences.case_id(v) for v in values]
        else:
            require(all(NAME.fullmatch(v) for v in values), "Expected uppercase CKM_ names.")
        require(len(values) == len(set(values)), "Duplicate identifier within a requirement.")
        members[alias] = tuple(sorted(values))
    grouping = _grouping(mapping(raw["grouping"]), set(groups)) if "grouping" in raw else None
    return Request(basis, members, grouping)


def _observe(item: Document, request: Request, lookup: dict[str, list[str]]) -> Document:
    # Iterate the smaller side. The same row can be relevant to several named
    # requirements, but it never becomes more than one observation.
    names = request.basis == "accepted_names"
    index = item["signals" if names else "cases"]
    recorded: Counter[str] = Counter()
    matched: Counter[str] = Counter()
    positive: dict[int, bool] = {}
    for key in index.keys() & lookup.keys():
        if names:
            ok = "accepted" in index[key]
        else:
            layout = index[key]
            if layout not in positive:
                positive[layout] = occurrences.one_triplet(item["layouts"][layout])
            ok = positive[layout]
        recorded.update(lookup[key])
        if ok:
            matched.update(lookup[key])
    return {
        k: {
            "matched": matched[k],
            "unrecorded": len(ids) - recorded[k],
            "other": recorded[k] - matched[k],
        }
        for k, ids in request.members.items()
    }


def _evaluate(
    profile: Document, summary: Document, request: Request, lookup: dict[str, list[str]]
) -> Document:
    names = tuple(request.members)
    cases = request.basis == "case_triplets"
    rows = summary["cases"]["sources"] if cases else summary["sources"]
    inputs = profile.get("ledgers", []) if cases else profile["sources"]
    eligible: dict[str, frozenset[str]] = {}
    held = []
    evidence: list[Document] = []
    for item, row in zip(inputs, rows, strict=True):
        key = item["sha256"]
        require(row["sha256"] == key)
        observed = _observe(item, request, lookup)
        met = frozenset(
            n for n, ids in request.members.items() if observed[n]["matched"] == len(ids)
        )
        if not row["holds"]:
            eligible[key] = met
        elif len(met) == len(names):
            held.append(key)
        evidence.append(
            {"sha256": key, "holds": row["holds"], "observed": observed, "met": sorted(met)}
        )
    result: Document = {
        "witnesses": [k for k, v in eligible.items() if len(v) == len(names)],
        "held_matches": held,
        "minimal_gaps": missing_sets(names, [set(v) for v in eligible.values()]),
        "evidence": evidence,
    }
    if request.grouping is not None:
        result["grouping"] = solve(eligible, request.grouping)
    return result


def _losses(before: Document, after: Document) -> list[list[str]]:
    # Co-observation is downward closed. Every minimal lost combination is
    # therefore an inclusion-minimal gap now that had a witness before.
    prior = [frozenset(row["met"]) for row in before["evidence"] if not row["holds"]]
    return [g for g in after["minimal_gaps"] if any(x.issuperset(g) for x in prior)]


def compare(
    request: Request,
    result: Document,
    current: Document,
    previous: Document | None,
    *,
    scope: timeline.Timeline | None = None,
    source: str | None = None,
) -> Document:
    groups = asdict(request.grouping) if request.grouping else None
    normalized = {"schema": SCHEMA, "basis": request.basis, "require": request.members}
    if groups is not None:
        normalized["grouping"] = groups
    lookup: dict[str, list[str]] = defaultdict(list)
    for name, ids in request.members.items():
        for key in ids:
            lookup[key].append(name)
    now = _evaluate(current, result["current"], request, lookup)
    response: Document = {
        "request_digest": digest(normalized),
        "basis": request.basis,
        "grouping": groups,
        "required": {k: len(v) for k, v in request.members.items()},
        "distinct_items": len(lookup),
        "references": sum(map(len, request.members.values())),
        "current": now,
        "verdict_issued": False,
        "meaning": "All listed items per requirement, in one source per group. "
        "No independence, workflow, interoperability or compatibility inferred.",
    }
    if source is not None:
        cases = request.basis == "case_triplets"
        response["source_explanation"] = explanation.explain(
            source,
            lookup,
            current.get("ledgers" if cases else "sources", []),
            now["evidence"],
            cases=cases,
        )
    if scope is not None:
        require(previous is None, "A timeline already declares its comparison steps.")
        other = "sources" if request.basis == "case_triplets" else "ledgers"
        require(
            not any(row["sha256"] in scope.assigned for row in current.get(other, [])),
            "A timeline input belongs to the wrong evidence basis.",
        )
        response.pop("current")
        response["evidence"] = now["evidence"]
        response["timeline"] = timeline.evaluate(
            scope,
            tuple(request.members),
            now["evidence"],
            request.grouping,
            contexts=(
                {row["sha256"]: row for row in current["sources"]}
                if request.basis == "accepted_names"
                else None
            ),
        )
    if previous:
        before = _evaluate(previous, result["previous"], request, lookup)
        response["previous"] = before
        response["change"] = {
            "minimal_lost": _losses(before, now),
            "minimal_gained": _losses(now, before),
        }
    return response
