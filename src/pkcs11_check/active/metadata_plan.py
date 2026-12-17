"""Estimate saved metadata reuse and prefix costs for explicitly named questions.

Pure projection of one validated capture: no scheduling, provider calls, implicit
recommendation, joining runs, or transfer of knowledge across mechanisms.
"""

from collections.abc import Sequence

from .highlights import name
from .info import observation
from .metadata_schedule import MAX_PREFIX as CAP
from .schema import Document, Profile


def plan(d: Profile, wanted: Sequence[int]) -> Document:
    if (
        not 1 <= len(wanted) <= 12
        or any(type(i) is not int or not 0 <= i < 2**64 for i in wanted)
        or len(set(wanted)) != len(wanted)
    ):
        raise ValueError("Choose 1 to 12 distinct unsigned mechanism IDs.")
    inventory = list(dict.fromkeys(d["advertised"] or ()))
    positions = {mid: i for i, mid in enumerate(inventory, start=1)}
    records = {r["mechanism"]: r for r in d.get("mechanism_info", ())}
    has_telemetry = "mechanism_info" in d
    held = d["status"] != "finished" or any(r["rv"] != 0 for r in records.values())
    questions = []
    missing = []
    for mid in wanted:
        row = records.get(mid)
        prior = None
        if row is not None:
            prior = observation(row, True)
            state = "metadata-recorded" if row["rv"] == 0 else prior["status"]
        elif d["advertised"] is None:
            state = "inventory-unknown"
        elif mid not in positions:
            state = "not-listed"
        elif not has_telemetry:
            state = "telemetry-not-recorded"
        else:
            state = "no-read-start-recorded"
            missing.append(mid)
        questions.append({"id": mid, "name": name(mid), "state": state, "observation": prior})
    source = d.get("recovery")
    out: Document = {
        "schema": "pkcs11-check/active-metadata-plan/1",
        "source": {
            "run_id": d["run_id"],
            "evidence_origin": d["evidence_origin"],
            "status": d["status"],
            "stop_reason": d["stop_reason"],
            "journal_sha256": source["journal_sha256"] if source else None,
            "verified_prefix_bytes": source["verified_prefix_bytes"] if source else None,
        },
        "requests": questions,
        "remaining_listed_ids": None,
        "prefix_cost": None,
        "state": "inventory-unknown"
        if d["advertised"] is None
        else "missing-telemetry"
        if not has_telemetry
        else "review-capture"
        if held
        else "projected-only",
    }
    if out["state"] != "projected-only":
        return out
    # In a prefix schedule, any requested position j forces exactly j distinct
    # reads to reach it if the captured order recurs and all earlier reads return OK.
    reachable = [i for i in missing if positions[i] <= CAP]
    cost = max((positions[i] for i in reachable), default=0)
    prefix = inventory[:cost]
    repeats = sum(i in records for i in prefix)
    out.update(
        remaining_listed_ids=missing,
        prefix_cost={
            "cap": CAP,
            "same_inventory_required_for_all": max((positions[i] for i in missing), default=0),
            "reads_for_reachable": cost,
            "already_recorded_repeated": repeats,
            "other_unasked": cost - repeats - len(reachable),
            "outside_cap": [i for i in missing if positions[i] > CAP],
        },
    )
    return out


def summary(p: Document) -> list[str]:
    rows = ["Metadata questions for one captured inventory. No new read or operation was observed."]
    if p["source"]["evidence_origin"] == "synthetic-example":
        rows.insert(0, "Synthetic example. No real provider was measured.")
    labels = {
        "metadata-recorded": "already reported in this capture",
        "return-not-observed": "read start recorded; no return observed",
        "non-ok-return": "read returned non-OK",
        "inventory-unknown": "inventory not captured",
        "not-listed": "not listed in this snapshot; not a claim of unsupported behavior",
        "telemetry-not-recorded": "this capture has no metadata telemetry",
        "no-read-start-recorded": "listed; no read start recorded",
    }
    for r in p["requests"]:
        desc = labels[r["state"]]
        if r["state"] == "non-ok-return":
            desc += f" ({r['observation']['rv']:#x})"
        rows.append(f"  {r['name']}: {desc}.")
    c = p["prefix_cost"]
    if c is None:
        rows.append(f"No fresh-read estimate: {p['state']}. Preserve and review this capture.")
        return rows
    if not p["remaining_listed_ids"]:
        rows.append(
            "All listed requests already have metadata. Unlisted requests remain unanswered."
        )
        return rows
    rows.append(
        f"Named selection would cover {len(p['remaining_listed_ids'])} unanswered listed "
        "targets in this snapshot without incidental reads; no submission was made."
    )
    rows.append("If this distinct inventory order recurs and earlier metadata reads succeed:")
    rows.append(
        f"  Existing prefix selector: {c['reads_for_reachable']} reads to reach the "
        f"reachable unanswered targets, including {c['already_recorded_repeated']} "
        f"previously reported and {c['other_unasked']} other unasked IDs."
    )
    if c["outside_cap"]:
        names = ", ".join(name(i) for i in c["outside_cap"])
        rows.append(
            f"  Beyond the {c['cap']}-read prefix cap: {names}. "
            f"All listed unanswered targets would require prefix "
            f"{c['same_inventory_required_for_all']}."
        )
    rows.append("This is not a request to rerun. A fresh token, order or response can differ.")
    return rows
