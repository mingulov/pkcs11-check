"""Ask whether one summary, not a union of unrelated summaries, records every name."""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from itertools import combinations

from pkcs11_check.core.characterization import corpus, occurrences, transitions
from pkcs11_check.core.characterization.codec import Document, require
from pkcs11_check.core.characterization.profile import NAME
from pkcs11_check.core.run_metrics import RESULT_OUTCOME_KEYS

MAX_NEEDS = 12


def requirements(names: Sequence[str]) -> tuple[str, ...]:
    require(
        len(names) <= MAX_NEEDS
        and len(set(names)) == len(names)
        and all(NAME.fullmatch(n) for n in names),
        "Use at most 12 distinct uppercase CKM_ names.",
    )
    return tuple(sorted(names))


def missing_sets(names: tuple[str, ...], recorded: list[set[str]]) -> list[list[str]]:
    """Mark each observed subset and then every subset of an observed subset.

    An unwitnessed set is minimal iff all single deletions are witnessed.
    Empty is vacuously witnessed even when there are no eligible inputs.
    """
    k = len(names)
    require(k <= MAX_NEEDS)
    covered = bytearray(1 << k)
    covered[0] = 1
    for row in recorded:
        covered[sum(1 << j for j, n in enumerate(names) if n in row)] = 1
    for j in range(k):
        for v in range(1 << k):
            if v & (1 << j) and covered[v]:
                covered[v ^ (1 << j)] = 1
    answer = []
    for width in range(1, k + 1):
        for indexes in combinations(range(k), width):
            mask = sum(1 << j for j in indexes)
            if not covered[mask] and all(covered[mask ^ (1 << j)] for j in indexes):
                answer.append([names[j] for j in indexes])
    return answer


def holds(source: Document) -> list[str]:
    reasons = [key for key in ("mixed", "merged", "partial") if source[key]]
    summary = source["summary"]
    if summary.get("incomplete") is not False:
        reasons.append("incomplete" if summary.get("incomplete") else "completeness unknown")
    if not set((*RESULT_OUTCOME_KEYS, "total")) <= summary.keys():
        reasons.append("outcome counts unknown")
    elif summary["total"] != sum(summary[k] for k in RESULT_OUTCOME_KEYS):
        reasons.append("inconsistent outcome counts")
    if "accepted" not in source["measured"]:
        reasons.append("acceptance labels unknown")
    return reasons


def _cases(profile: Document, names: tuple[str, ...]) -> Document:
    sources = occurrences.observations(profile.get("ledgers", []), names)
    sets = []
    witnesses: list[str] = []
    held: list[str] = []
    for row in sources:
        covered = {key for key, v in row["requested"].items() if v["one_triplet"]}
        if not row["holds"]:
            sets.append(covered)
        if names and len(covered) == len(names):
            (held if row["holds"] else witnesses).append(row["sha256"])
    return {
        "sources": sources,
        "witnesses": witnesses,
        "held_matches": held,
        "eligible_sources": len(sets),
        "minimal_gaps": missing_sets(names, sets),
        "observed_cases": sorted(set().union(*sets)),
        "basis": "One recorded setup, call and teardown, all passed at attempt 1 "
        "with the same shard label or no labels, on the same ledger. "
        "No scope or oracle inferred.",
    }


def describe(profile: Document, names: tuple[str, ...], cases: tuple[str, ...] = ()) -> Document:
    recorded: list[set[str]] = []
    witnesses: list[str] = []
    held_matches: list[str] = []
    rows: list[Document] = []
    all_names: set[str] = set()
    for source in profile["sources"]:
        signals = source["signals"]
        seen = {n for n, marks in signals.items() if "accepted" in marks}
        reasons = holds(source)
        if not reasons:
            recorded.append(seen)
            all_names.update(seen)
        if names and set(names) <= seen:
            (held_matches if reasons else witnesses).append(source["sha256"])
        counts = Counter(mark for marks in signals.values() for mark in marks)
        rows.append(
            {
                **source,
                "holds": reasons,
                "counts": {k: counts[k] for k in source["measured"]},
                "signals": ({n: signals.get(n, []) for n in names} if names else signals),
            }
        )
    return {
        "digest": profile["digest"],
        "cases": _cases(profile, cases),
        "sources": rows,
        "eligible_sources": len(recorded),
        "observed_names": sorted(all_names.intersection(names) if names else all_names),
        "witnesses": witnesses,
        "held_matches": held_matches,
        "minimal_gaps": missing_sets(names, recorded),
    }


def answer(
    current: Document,
    names: tuple[str, ...],
    *,
    previous: Document | None = None,
    demo: bool = False,
    cases: tuple[str, ...] = (),
    signal_filter: frozenset[str] | None = None,
) -> Document:
    request = list(cases)
    cases = tuple(sorted(cases))
    now = describe(current, names, cases)
    result: Document = {
        "schema": "pkcs11-check/characterization-answer/1",
        "demo": demo,
        "required": list(names),
        "case_ids": list(cases),
        "case_request_order": request,
        "cross_source_binding": False,
        "current": now,
        "compatibility_verdict": None,
        "meaning": "Recorded acceptance of literal names in the same eligible summary. "
        "Not a single call, parameter combination, deployment identity or application result.",
    }
    if previous:
        before = describe(previous, names, cases)
        result["previous"] = before
        prior_cases = before["cases"]
        new_cases = now["cases"]
        result["change"] = {
            "lost_cases": sorted(
                set(prior_cases["observed_cases"]) - set(new_cases["observed_cases"])
            ),
            "gained_cases": sorted(
                set(new_cases["observed_cases"]) - set(prior_cases["observed_cases"])
            ),
            "lost_case_joint": bool(prior_cases["witnesses"] and not new_cases["witnesses"]),
            "gained_case_joint": bool(new_cases["witnesses"] and not prior_cases["witnesses"]),
            "lost_names": sorted(set(before["observed_names"]) - set(now["observed_names"])),
            "gained_names": sorted(set(now["observed_names"]) - set(before["observed_names"])),
            "lost_joint": bool(before["witnesses"] and not now["witnesses"]),
            "gained_joint": bool(now["witnesses"] and not before["witnesses"]),
        }
        if (
            not (names or cases)
            and signal_filter is None
            and (current.get("ledgers") or previous.get("ledgers"))
        ):
            result["change"]["case_corpus"] = corpus.compare(
                previous.get("ledgers", []),
                current.get("ledgers", []),
                prior_cases["sources"],
                new_cases["sources"],
            )
        if (before["sources"] or now["sources"]) and (signal_filter is None or signal_filter):
            signals = transitions.compare(before["sources"], now["sources"], focus=signal_filter)
            signals["scope"] = "application" if signal_filter else "requested" if names else "all"
            result["change"]["signals"] = signals
    return result
