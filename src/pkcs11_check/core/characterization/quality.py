"""Review the native quality v1 *negative list*, never its complement as a pass.

Independent quality reports and ledgers are not automatically paired by case
IDs, counters, filenames, or matching contents of a derived list.
"""

from __future__ import annotations

import hashlib
from collections import Counter, defaultdict
from pathlib import Path

from pkcs11_check.core.characterization import application, occurrences
from pkcs11_check.core.characterization.codec import (
    Document,
    ProfileError,
    count,
    decode,
    digest,
    mapping,
    read_file,
    require,
)
from pkcs11_check.core.characterization.profile import MAX_BYTES


def _extract(raw: bytes, identity: str, lookup: dict[str, list[str]], names: list[str]) -> Document:
    data = decode(raw)
    require(
        data.get("schema_version") == "1" and isinstance(data.get("never_passed_nodeids"), list)
    )
    entries = data["never_passed_nodeids"]
    require(len(entries) <= occurrences.MAX_CASES)
    require(all(isinstance(v, str) and v.strip() and len(v) <= 8192 for v in entries))
    # These are literal node IDs, including any string that starts with 'sha256:'.
    keys = {occurrences.native_case_id(v) for v in entries}
    declared = mapping(data.get("summary", {})).get("test_records")
    holds = []
    if not isinstance(declared, int) or not count(declared):
        declared = None
        holds.append("declared case count missing or invalid")
    elif declared < len(keys):
        holds.append("more listed IDs than declared case records")
    if len(keys) != len(entries):
        holds.append("duplicate normalized list entries")
    listed = sorted(keys & lookup.keys())
    hits: Counter[str] = Counter()
    for k in listed:
        hits.update(lookup[k])
    return {
        "sha256": identity,
        "reported_test_records": declared,
        "list_entries": len(entries),
        "distinct_listed_ids": len(keys),
        "holds": holds,
        "explicitly_listed": listed,
        "requested_not_listed": len(lookup) - len(listed),
        "listed_for_requirement": {k: hits[k] for k in names},
    }


def _overlap(ledgers: list[Document], listed: set[str]) -> Document:
    if not ledgers:
        return {
            "state": "not_supplied",
            "meaning": "No case ledger for comparison. An unlisted ID is not a pass.",
        }
    rows = occurrences.observations(ledgers, ())
    strict: set[str] = set()
    positive: set[str] = set()
    failed: set[str] = set()
    held_clean: set[str] = set()
    seen: set[str] = set()
    for item, row in zip(ledgers, rows, strict=True):
        assert item["sha256"] == row["sha256"]
        kinds: dict[int, tuple[bool, bool, bool]] = {}
        for key in item["cases"].keys() & listed:
            seen.add(key)
            kind = item["cases"][key]
            if kind not in kinds:
                layout = item["layouts"][kind]
                kinds[kind] = (
                    occurrences.one_triplet(layout),
                    any(v[0] == "call" and v[-1] in ("passed", "xpassed") for v in layout),
                    any(v[-1] == "failed" for v in layout),
                )
            clean, call, problem = kinds[kind]
            if row["holds"]:
                if clean:
                    held_clean.add(key)
            else:
                if clean:
                    strict.add(key)
                if call:
                    positive.add(key)
                if problem:
                    failed.add(key)
    return {
        "state": "independent_records",
        "ledger_count": len(ledgers),
        "eligible_clean_triplet": sorted(strict),
        "eligible_failed_phase": sorted(failed),
        "eligible_passing_call_without_clean_triplet": sorted(positive - strict),
        "held_clean_triplet": sorted(held_clean),
        "absent_from_all_ledgers": sorted(listed - seen),
        "meaning": "Only IDs explicitly listed by a supplied quality report are compared. "
        "Those references can come from different executions or providers.",
    }


def review(paths: list[Path], request: application.Request, profile: Document | None) -> Document:
    require(
        request.basis == "case_triplets" and request.grouping is None,
        "Quality review needs case-triplet requirements without a grouping.",
    )
    require(1 <= len(paths) <= 256, "Review at most 256 quality reports at once.")
    lookup: dict[str, list[str]] = defaultdict(list)
    for name, members in request.members.items():
        for key in members:
            lookup[key].append(name)
    records: dict[str, Document] = {}
    invalid = []
    duplicates = total = 0
    for i, path in enumerate(paths, 1):
        try:
            raw = read_file(path, MAX_BYTES)
        except ProfileError:
            invalid.append(i)
            continue
        total += len(raw)
        require(total <= 4 * MAX_BYTES, "Review at most 256 MiB of quality data at once.")
        identity = hashlib.sha256(raw).hexdigest()
        if identity in records:
            duplicates += 1
            continue
        try:
            records[identity] = _extract(raw, identity, lookup, list(request.members))
        except ProfileError:
            invalid.append(i)
    reports = [records[k] for k in sorted(records)]
    listed: set[str] = set()
    sound: set[str] = set()
    for item in reports:
        listed.update(item["explicitly_listed"])
        if not item["holds"]:
            sound.update(item["explicitly_listed"])
    return {
        "schema": "pkcs11-check/characterization-quality-review/1",
        "basis": "native_quality_never_passed_list",
        "shared_origin_verified": False,
        "request_digest": digest(
            {"schema": application.SCHEMA, "basis": request.basis, "require": request.members}
        ),
        "references": sum(map(len, request.members.values())),
        "distinct_requested": len(lookup),
        "quality_reports": reports,
        "distinct_quality_reports": len(reports),
        "duplicate_inputs": duplicates,
        "unreadable_inputs": invalid,
        "all_inputs_usable": bool(reports)
        and not invalid
        and all(not row["holds"] for row in reports),
        "listed_by_any": sorted(listed),
        "listed_only_on_held_reports": sorted(listed - sound),
        "not_listed_by_any": len(lookup) - len(listed) if reports else None,
        "ledger_comparison": _overlap(profile.get("ledgers", []) if profile else [], listed),
        "meaning": "Explicit membership of the native quality report's never-passed list. "
        "Not listed is not evidence of passing. Matching lists do not bind artifacts, "
        "and listed does not mean a failed call or provider non-support.",
    }


def summary(data: Document) -> list[str]:
    lines = [
        f"{len(data['listed_by_any'])} of {data['distinct_requested']} requested case IDs "
        f"explicitly listed across {data['distinct_quality_reports']} native quality report(s).",
        data["meaning"],
    ]
    if not data["quality_reports"]:
        lines[0] = "No readable quality report; no membership conclusion."
    if data["listed_only_on_held_reports"]:
        lines.append(
            f"{len(data['listed_only_on_held_reports'])} requested ID(s) appear "
            "only on reports with data-quality holds."
        )
    if data["unreadable_inputs"]:
        lines.append(f"{len(data['unreadable_inputs'])} input(s) unreadable; see JSON.")
    for row in data["quality_reports"][:8]:
        held = "; ".join(row["holds"]) or "no count inconsistency detected"
        lines.append(
            f"  {row['sha256'][:12]}: {len(row['explicitly_listed'])} requested ID(s); {held}."
        )
    other = data["ledger_comparison"]
    if other["state"] == "not_supplied":
        lines.append(other["meaning"])
    else:
        lines.append(
            f"{len(other['eligible_clean_triplet'])} listed ID(s) also have a clean "
            "triplet on an eligible ledger. Shared origin is not verified."
        )
    return lines
