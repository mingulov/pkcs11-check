"""Display views of a validated active receipt; never load or invoke a provider.

A name listed by the module, a non-null function pointer, a known-answer
workflow and a semantic variant are four different kinds of evidence.
"""

from __future__ import annotations

import re
from collections.abc import Sequence

from pkcs11_check.raw.metadata_std import FUNCTION_INDICES, MECHANISM_NAMES

from .catalog import CASES
from .schema import Document, Profile

STANDARD_IDS = {name: mid for mid, name in MECHANISM_NAMES.items()}
HEX_ID = re.compile(r"0[xX][0-9a-fA-F]{1,16}")


def mechanism_ids(names: Sequence[str]) -> list[int]:
    """Filter standard names or exact numeric IDs; no invented vendor aliases."""
    if len(names) > 12:
        raise ValueError("Use at most 12 mechanism filters.")
    ids = []
    for name in names:
        mid = int(name, 16) if HEX_ID.fullmatch(name) else STANDARD_IDS.get(name)
        if mid is None:
            raise ValueError("Unknown standard name. Use an exact CKM_ name or hexadecimal ID.")
        if mid in ids:
            raise ValueError("Mechanism filters must be distinct IDs.")
        ids.append(mid)
    return ids


def table_result(inspected: object, null: object) -> list[list[str]]:
    validated = []
    for values in (inspected, null):
        if not isinstance(values, (list, tuple, set)) or len(values) > len(FUNCTION_INDICES):
            raise ValueError("Invalid selected function table.")
        if any(type(x) is not str or x not in FUNCTION_INDICES for x in values):
            raise ValueError("Unknown selected table entry.")
        if len(set(values)) != len(values):
            raise ValueError("Repeated table entry.")
        validated.append(sorted(values, key=FUNCTION_INDICES.__getitem__))
    if not set(validated[1]) <= set(validated[0]):
        raise ValueError("Null entry not inspected.")
    return validated


def describe(d: Profile, wanted: Sequence[int] | None = None) -> Document:
    """Build a bounded view from one internally parsed receipt, never combine runs."""
    advertised = d["advertised"]
    listed = set(advertised or ())
    actual = {a["case_id"]: a for a in d["attempts"]}
    held = {r["case_id"]: r["reason"] for r in d["not_attempted"]}
    attempted = {a["effective"]["mechanism"] for a in actual.values()}
    demonstrated = {
        a["effective"]["mechanism"] for a in actual.values() if a["status"] == "demonstrated"
    }
    from .info import choose, observation
    from .questions import card, counts, range_note
    from .remaining import remaining

    info = {r["mechanism"]: r for r in d.get("mechanism_info", ())}
    targets = d["budget"].get("mechanism_info_ids")
    wanted_metadata = set(targets or ())
    planned = set(choose(advertised, d["budget"].get("mechanism_info_limit", 0), targets=targets))
    rows = []
    selected = (
        sorted(listed | attempted | wanted_metadata | {c.mechanism for c in CASES})
        if wanted is None
        else wanted
    )
    for mid in selected:
        row: Document = {
            "id": mid,
            "reader_recipe": card(mid),
            "hex_id": f"0x{mid:X}",
            "standard_name": MECHANISM_NAMES.get(mid),
            "advertisement": "unknown"
            if advertised is None
            else "listed"
            if mid in listed
            else "not-listed",
            "mechanism_info": observation(info.get(mid), mid in planned)
            if "mechanism_info" in d
            else {"status": "not-recorded"},
            "workflows": [],
            "semantics": [],
        }
        if mid in wanted_metadata and mid not in listed:
            row["mechanism_info"] = {
                "status": "inventory-unknown" if advertised is None else "not-submitted-unlisted"
            }
        info_row = row["mechanism_info"]
        if info_row["status"] == "reported":
            info_row["range_reference"] = range_note(
                mid, info_row["min_key_size_raw"], info_row["max_key_size_raw"]
            )
        for case in CASES:
            if case.mechanism != mid:
                continue
            attempt = actual.get(case.case_id)
            if attempt is None:
                row["workflows"].append(
                    {
                        "case_id": case.case_id,
                        "status": "not-attempted",
                        "reason": held.get(case.case_id, "not-recorded"),
                    }
                )
            else:
                row["workflows"].append(
                    {
                        "case_id": case.case_id,
                        "status": attempt["status"],
                        "ordinal": attempt["ordinal"],
                        "complete": attempt["complete"],
                        "oracle": attempt["oracle"],
                        "effective": attempt["effective"],
                    }
                )
        # Name recognition is not variant identification: no CTS oracle in this catalog.
        if mid == 0x1089:
            row["semantics"].append(
                {
                    "id": "aes-cbc-ciphertext-stealing/encrypt/variant",
                    "status": "not-measured",
                    "candidates": ["CBC-CS1", "CBC-CS2", "CBC-CS3"],
                    "basis": "no-variant-operation-in-active-catalog",
                }
            )
        rows.append(row)
    return {
        "schema": "pkcs11-check/active-capability-view/1",
        "run_id": d["run_id"],
        "evidence_origin": d["evidence_origin"],
        "catalog": d["catalog"],
        "reader_recipe_coverage": counts(advertised),
        "remaining_questions": remaining(d),
        "totals": {
            "inventory_entries": None if advertised is None else len(advertised),
            "advertised_distinct": None if advertised is None else len(listed),
            "advertised_without_attempt": None if advertised is None else len(listed - attempted),
            "mechanisms_attempted": len(attempted),
            "mechanisms_with_demonstrated_workflow": len(demonstrated),
        },
        "mechanisms": rows,
    }


def table_lines(d: Profile) -> list[str]:
    t = d.get("selected_table")
    if t is None:
        return ["Selected function-table entries: not recorded."]
    return [
        f"Selected function table: {len(t['inspected'])} entries inspected, "
        f"{len(t['null'])} null. A pointer is not operational proof."
    ]


def format_view(view: Document) -> list[str]:
    rows = []
    for item in view["mechanisms"]:
        label = item["standard_name"] or "unmapped mechanism"
        rows.append(
            f"{label} ({item['hex_id']}): {item['advertisement']} in this slot's inventory."
        )
        meta = item["mechanism_info"]
        if meta["status"] == "reported":
            names = ", ".join(meta["known_flag_names"]) or "none recognized"
            rows.append(
                f"  Reported flags: {meta['flags']:#x} ({names}); unmapped bits: "
                f"{meta['unmapped_flag_bits']:#x}. Key-size fields (raw, mechanism-specific): "
                f"{meta['min_key_size_raw']} / {meta['max_key_size_raw']}."
            )
        elif meta["status"] not in ("not-requested", "not-recorded"):
            rows.append(f"  Mechanism information: {meta['status']} (return: {meta.get('rv')}).")
        for w in item["workflows"]:
            detail = "attempt " + str(w["ordinal"]) if "ordinal" in w else w["reason"]
            rows.append(f"  {w['case_id']}: {w['status']} ({detail})")
        if not item["workflows"]:
            rows.append("  No operation for this mechanism in this active catalog.")
        shape = item["reader_recipe"]
        if shape is not None and (
            shape["parameter_style"] != "none" or shape["example_key_sizes_bits"]
        ):
            params = ", ".join(
                f"{key}={value}" for key, value in shape["example_parameters"].items()
            )
            bits = ", ".join(str(x) for x in shape["example_key_sizes_bits"])
            display = [shape["parameter_style"]]
            if params:
                display.append(params)
            if bits:
                display.append(f"example key sizes (bits): {bits}")
            rows.append(
                "  Checker recipe only, not a provider observation: " + "; ".join(display) + "."
            )
        ref = meta.get("range_reference")
        if ref:
            sizes = (
                ", ".join(str(i) for i in ref["standard_aes_sizes_within_reported_bounds"])
                or "none"
            )
            rows.append(
                f"  Spec unit: bytes. Standard AES sizes within those bounds: {sizes}. "
                "No tested key sizes follow from bounds."
            )
        for s in item["semantics"]:
            rows.append(f"  {s['id']}: {s['status']} ({', '.join(s['candidates'])}).")
    return rows
