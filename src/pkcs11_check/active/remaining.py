"""Explain remaining public catalog questions without scheduling or repeating provider work."""

from __future__ import annotations

from .catalog import CASES
from .schema import Document, Profile


def remaining(d: Profile) -> Document:
    present = d["advertised"]
    attempts = d["attempts"]
    prior = d.get("continuation")
    previous = prior["not_repeated"] if prior else {}
    seen = {a["case_id"] for a in attempts} | set(previous)
    out: Document = {
        "basis": "projected-from-this-captured-inventory",
        "not_repeated": len(seen),
        "candidates": [],
    }

    def finish(state: str) -> Document:
        return {**out, "state": state}

    if d["stop_reason"] in {
        "journal-invalid-event",
        "journal-truncated",
        "journal-interrupted",
        "invalid-worker-event",
        "worker-failed",
        "truncated-worker-event",
        "module-digest-mismatch",
        "finalization-not-confirmed",
        "metadata-query-refused",
        "output-limit",
    }:
        return finish("review-capture")
    if any(not a["complete"] or a["status"] != "demonstrated" for a in attempts):
        return finish("review-adverse-or-incomplete")
    if any(v == "previous-incomplete-not-retried" for v in previous.values()):
        return finish("review-adverse-or-incomplete")
    if present is None:
        return finish("inventory-unknown")
    allowed = set(present)
    catalog = [case for case in CASES if case.mechanism in allowed]
    if not catalog:
        return finish("no-listed-catalog-cases")
    witnessed = {a["case_id"] for a in attempts if a["status"] == "demonstrated"}
    for case in catalog:
        if case.case_id in seen:
            continue
        peers = [
            p.case_id for p in catalog if p.mechanism == case.mechanism and p.case_id in witnessed
        ]
        out["candidates"].append(
            {
                "case_id": case.case_id,
                "dimension": "other-call-shape" if peers else "first-local-workflow",
                "already_demonstrated": peers,
            }
        )
    return finish("questions-available" if out["candidates"] else "listed-catalog-exhausted")
