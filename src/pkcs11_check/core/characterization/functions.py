"""Portable, bounded function telemetry: exact counters, lists and their scope, not support."""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Sequence
from typing import Any

from pkcs11_check.core.characterization.codec import Document, count, keep, mapping, require

SCHEMA = "pkcs11-check/characterization/2"
NAME = re.compile(r"C_[A-Z][A-Za-z0-9]{0,80}")
LISTS = ("called_names", "uncalled_names", "ok_counts_measured_names")
COUNTS = ("called_counts", "ok_counts", "bootstrap_counts")
FLAG = "ok_counts_measured"
FIELDS = (*LISTS, *COUNTS, FLAG)
LIMIT = 8192


def requested(names: Sequence[str]) -> tuple[str, ...]:
    require(
        1 <= len(names) <= 12
        and len(names) == len(set(names))
        and all(NAME.fullmatch(k) for k in names),
        "Use 1 to 12 distinct exact standard-style C_ function names.",
    )
    return tuple(sorted(names))


def extract(doc: Document) -> Document:
    cov = mapping(doc.get("coverage", {}))
    block = cov.get("function_coverage")
    state = (
        "absent"
        if "function_coverage" not in cov
        else "present"
        if isinstance(block, dict)
        else "malformed"
    )
    fields: Document = {}
    omitted: dict[str, int] = {}
    malformed = []
    if isinstance(block, dict):
        for key in FIELDS:
            if key not in block:
                continue
            value = block[key]
            if key == FLAG and type(value) is bool:
                fields[key] = value
            elif key in LISTS and isinstance(value, list) and len(value) <= LIMIT:
                valid = sorted({n for n in value if keep(n, NAME) is not None})
                fields[key] = valid
                omitted[key] = len(value) - len(valid)
            elif key in COUNTS and isinstance(value, dict) and len(value) <= LIMIT:
                items = {n: v for n, v in value.items() if keep(n, NAME) is not None and count(v)}
                fields[key] = items
                omitted[key] = len(value) - len(items)
            else:
                malformed.append(key)
    return {
        "block": state,
        "fields": fields,
        "omitted": omitted,
        "malformed_fields": sorted(malformed),
    }


def validate(row: Document) -> None:
    require(set(row) == {"block", "fields", "omitted", "malformed_fields"})
    state = row["block"]
    fields = mapping(row["fields"])
    omitted = mapping(row["omitted"])
    bad = row["malformed_fields"]
    require(state in ("absent", "present", "malformed"))
    require(
        isinstance(bad, list)
        and all(isinstance(k, str) and k in FIELDS for k in bad)
        and bad == sorted(set(bad))
    )
    require(set(fields) <= set(FIELDS) and set(fields).isdisjoint(bad))
    require(state == "present" or not (fields or omitted or bad))
    require(
        set(omitted) == set(fields) - {FLAG}
        and all(count(v) and v <= LIMIT for v in omitted.values())
    )
    for k, v in fields.items():
        if k == FLAG:
            require(type(v) is bool)
        elif k in LISTS:
            require(
                isinstance(v, list)
                and len(v) + omitted[k] <= LIMIT
                and all(keep(n, NAME) for n in v)
                and v == sorted(set(v))
            )
        else:
            require(
                isinstance(v, dict)
                and len(v) + omitted[k] <= LIMIT
                and all(keep(n, NAME) and count(x) for n, x in v.items())
            )


def view(profile: Document, names: tuple[str, ...]) -> Document:
    layers = profile.get("function_evidence", {})
    rows = []
    missing = []
    for src in profile["sources"]:
        token = src["sha256"]
        if token not in layers:
            missing.append(token)
            continue
        row = layers[token]
        fields = row["fields"]
        lists = {k: set(fields[k]) for k in LISTS if k in fields}
        items = {
            name: {
                "named_called": name in lists["called_names"] if "called_names" in lists else None,
                "named_uncalled": name in lists["uncalled_names"]
                if "uncalled_names" in lists
                else None,
                "in_ok_measured_names": name in lists["ok_counts_measured_names"]
                if "ok_counts_measured_names" in lists
                else None,
                "called_count": fields.get("called_counts", {}).get(name),
                "ok_count": fields.get("ok_counts", {}).get(name),
                "bootstrap_count": fields.get("bootstrap_counts", {}).get(name),
            }
            for name in names
        }
        rows.append(
            {
                "sha256": token,
                "block": row["block"],
                "reported_fields": sorted(fields),
                "malformed_fields": row["malformed_fields"],
                "omitted": row["omitted"],
                "ok_counts_measured": fields.get(FLAG),
                "functions": items,
                "summary": src["summary"],
                "partial": src["partial"],
                "merged": src["merged"],
                "mixed": src["mixed"],
            }
        )
    return {
        "profile_digest": profile["digest"],
        "sources": rows,
        "unretained_sources": missing,
        "ledger_count": len(profile.get("ledgers", [])),
    }


AXES = (
    "named_called",
    "named_uncalled",
    "in_ok_measured_names",
    "called_count",
    "ok_count",
    "bootstrap_count",
    "ok_counts_measured",
    "reported_fields",
)


def _groups(view_: Document, name: str) -> tuple[dict[tuple[Any, ...], list[str]], list[str]]:
    groups: dict[tuple[Any, ...], list[str]] = defaultdict(list)
    other = list(view_["unretained_sources"])
    for row in view_["sources"]:
        if (
            row["block"] != "present"
            or not row["reported_fields"]
            or row["malformed_fields"]
            or any(row["omitted"].values())
        ):
            other.append(row["sha256"])
            continue
        v = row["functions"][name]
        key = tuple(v[k] for k in AXES[:-2]) + (
            row["ok_counts_measured"],
            tuple(row["reported_fields"]),
        )
        groups[key].append(row["sha256"])
    return groups, sorted(other)


def _members(
    groups: dict[tuple[Any, ...], list[str]], keys: set[tuple[Any, ...]]
) -> list[Document]:
    # Source order is a stable canonical key even when some factual coordinates are null.
    return [
        {
            "facts": {
                k: list(v) if k == "reported_fields" else v for k, v in zip(AXES, key, strict=True)
            },
            "sources": groups[key],
        }
        for key in sorted(keys, key=lambda key: groups[key][0])
    ]


def compare(before: Document, now: Document, names: tuple[str, ...]) -> Document:
    changes: Document = {}
    for name in names:
        a, other_a = _groups(before, name)
        b, other_b = _groups(now, name)
        changed = [axis for j, axis in enumerate(AXES) if {v[j] for v in a} != {v[j] for v in b}]
        lost = a.keys() - b.keys()
        gained = b.keys() - a.keys()
        changes[name] = {
            "changed_axes": changed,
            "previous_compared_sources": sum(map(len, a.values())),
            "current_compared_sources": sum(map(len, b.values())),
            "both_sides_examined": bool(a and b),
            "only_the_combinations_changed": bool(a and b and (gained or lost)) and not changed,
            "previous_only_shapes": _members(a, lost),
            "current_only_shapes": _members(b, gained),
            "retained_shape_count": len(a.keys() & b.keys()),
            "previous_other_sources": other_a,
            "current_other_sources": other_b,
        }
    return {
        "functions": changes,
        "meaning": "Compared sets of exactly reported joint values, "
        "not totals, frequencies, or paired devices. Partial runs are visible as observations. "
        "Sources without a retained, interpretable block are listed separately in other_sources.",
    }


def answer(current: Document, names: tuple[str, ...], previous: Document | None) -> Document:
    result: Document = {
        "schema": "pkcs11-check/function-observations/1",
        "requested": list(names),
        **view(current, names),
        "compatibility_verdict": None,
        "meaning": "Native source-level function coverage. Null counters are not measured zeroes; "
        "a reported count or a list membership is not a mechanism, case-level call, "
        "oracle, or provider capability. Sources and bootstrap counters are not pooled.",
    }
    if previous is not None:
        result["previous"] = view(previous, names)
        result["comparison"] = compare(result["previous"], result, names)
    return result


def summary(data: Document) -> list[str]:
    lines = []
    for side, view_ in ([("Previous", data["previous"])] if "previous" in data else []) + [
        ("Current", data)
    ]:
        lines.append(
            f"{side}: {len(view_['sources'])} examined summary source(s), "
            f"{len(view_['unretained_sources'])} without retained function evidence."
        )
        for row in view_["sources"][:8]:
            measured = row["ok_counts_measured"]
            lines.append(
                f"  {row['sha256'][:12]}: {row['block']}; raw failed "
                f"{row['summary'].get('failed', 'unknown')}, incomplete "
                f"{row['summary'].get('incomplete', 'unknown')}; OK measurement flag "
                f"{measured if measured is not None else 'unknown'}."
            )
            for name, v in row["functions"].items():
                marks = [
                    s
                    for k, s in (
                        ("named_called", "listed as called"),
                        ("named_uncalled", "listed as uncalled"),
                        ("in_ok_measured_names", "in OK measurement list"),
                    )
                    if v[k] is True
                ]
                numbers = ", ".join(
                    f"{label} {v[k] if v[k] is not None else 'not reported'}"
                    for k, label in (
                        ("called_count", "call count"),
                        ("ok_count", "OK count"),
                        ("bootstrap_count", "bootstrap"),
                    )
                )
                lines.append(
                    f"    {name}: "
                    + (
                        "; ".join(filter(None, [", ".join(marks), numbers]))
                        or "no explicit name or count"
                    )
                    + "."
                )
            if row["malformed_fields"] or any(row["omitted"].values()):
                lines.append(
                    "    Some native fields or entries were not usable; see --output json."
                )
        if len(view_["sources"]) > 8:
            lines.append("  More sources in --output json.")
        if view_["unretained_sources"]:
            lines.append(
                "  Supply the original results.json alongside the profile; no test rerun needed."
            )
    if "comparison" in data:
        for name, c in data["comparison"]["functions"].items():
            if not c["both_sides_examined"]:
                lines.append(
                    f"{name}: no interpretable function rows on at least one side; "
                    "a disappearance is not established."
                )
                continue
            lines.append(
                f"{name}: {len(c['previous_only_shapes'])} earlier-only and "
                f"{len(c['current_only_shapes'])} current-only observed combinations."
            )
            if c["only_the_combinations_changed"]:
                lines.append("  Each field kept its values; only their combinations changed.")
        lines.append(data["comparison"]["meaning"])
    lines.append(data["meaning"])
    return lines
