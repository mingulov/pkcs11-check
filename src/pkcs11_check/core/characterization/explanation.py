"""Trace a user-supplied application's unmet members on one chosen artifact."""

from __future__ import annotations

import re

from pkcs11_check.core.characterization import occurrences
from pkcs11_check.core.characterization.codec import Document, require

_CONTRAST = {
    "selection_rejected",
    "not_invoked",
    "rejected_cleanly",
    "skipped_by_capability",
    "crashed",
    "timeout",
}


def explain(
    prefix: str,
    lookup: dict[str, list[str]],
    sources: list[Document],
    evidence: list[Document],
    *,
    cases: bool,
) -> Document:
    require(
        re.fullmatch(r"[a-f0-9]{12,64}", prefix),
        "Use 12 to 64 lowercase hex characters of a source digest.",
    )
    choices = [
        (item, row)
        for item, row in zip(sources, evidence, strict=True)
        if item["sha256"].startswith(prefix)
    ]
    require(
        len(choices) == 1,
        "Use a unique source digest from the current profile on the requested basis.",
    )
    item, row = choices[0]
    assert item["sha256"] == row["sha256"]
    index = item["cases" if cases else "signals"]
    missing = other = positive = 0
    blockers = []
    contrasts = []
    layouts: list[occurrences.Layout] = []
    mapped: dict[int, int] = {}
    clean: dict[int, bool] = {}
    for key in sorted(lookup):
        detail: Document = {"item": key, "requirements": lookup[key]}
        if key not in index:
            missing += 1
            detail["state"] = "unrecorded"
            blockers.append(detail)
        elif cases:
            layout = index[key]
            if layout not in clean:
                clean[layout] = occurrences.one_triplet(item["layouts"][layout])
            if clean[layout]:
                positive += 1
            else:
                other += 1
                if layout not in mapped:
                    mapped[layout] = len(layouts)
                    layouts.append(item["layouts"][layout])
                detail.update(state="recorded_without_passed_triplet", layout=mapped[layout])
                blockers.append(detail)
        else:
            marks = index[key]
            detail["signals"] = marks
            if "accepted" in marks:
                positive += 1
                if _CONTRAST.intersection(marks):
                    contrasts.append(detail)
            else:
                other += 1
                detail["state"] = (
                    "recorded_without_acceptance"
                    if "accepted" in item["measured"]
                    else "acceptance_field_not_reported"
                )
                blockers.append(detail)
    return {
        "source": row["sha256"],
        "eligible": not row["holds"],
        "summary_fields_reported": None if cases else item["measured"],
        "summary_unrecognized_names": None if cases else item["omitted"],
        "holds": row["holds"],
        "distinct_requested": len(lookup),
        "matched": positive,
        "unrecorded": missing,
        "observed_without_match": other,
        "blockers": blockers,
        "layouts": layouts,
        "matching_with_other_outcomes": contrasts,
        "meaning": "Items are counted once across the named requirements, on this source only. "
        "Missing evidence is not failure. A matching item does not override source holds.",
    }
