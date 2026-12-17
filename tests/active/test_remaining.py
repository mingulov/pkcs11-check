"""Plan only unevidenced ordinary catalog cases; never promise unobserved support."""

import copy
from pathlib import Path

from pkcs11_check.active.catalog import CASES
from pkcs11_check.active.recovery import recover
from pkcs11_check.active.remaining import remaining


def sample():
    return recover(Path(__file__).resolve().parents[2] / "examples/active/synthetic.journal.jsonl")


def test_one_missing_shape_is_reported_as_a_question_not_a_claim():
    p = sample()
    p0 = copy.deepcopy(p)
    r = remaining(p)
    assert r["state"] == "questions-available" and r["not_repeated"] == 1
    assert len(r["candidates"]) == 1
    assert r["candidates"][0] == {
        "case_id": "digest/sha256/abc/stream-1-2/v1",
        "dimension": "other-call-shape",
        "already_demonstrated": ["digest/sha256/abc/single/v1"],
    }
    assert p == p0


def test_missing_inventory_and_unlisted_are_separate():
    p = sample()
    p["advertised"] = None
    assert remaining(p)["state"] == "inventory-unknown"
    p["advertised"] = []
    assert remaining(p)["state"] == "no-listed-catalog-cases"


def test_adverse_or_damaged_original_does_not_suggest_an_automatic_probe():
    p = sample()
    p["attempts"][0]["status"] = "inconclusive"
    assert remaining(p)["state"] == "review-adverse-or-incomplete"
    p = sample()
    p["stop_reason"] = "journal-invalid-event"
    assert remaining(p)["state"] == "review-capture"


def test_inherited_dispositions_block_repetition_but_do_not_create_new_witness():
    p = sample()
    p["attempts"] = []
    p["continuation"] = {"not_repeated": {CASES[0].case_id: "previous-attempt-not-repeated"}}
    r = remaining(p)
    assert len(r["candidates"]) == 1 and r["not_repeated"] == 1
    assert r["candidates"][0]["already_demonstrated"] == []
    assert r["candidates"][0]["dimension"] == "first-local-workflow"


def test_no_repeat_when_observations_already_fill_catalog():
    p = sample()
    p["advertised"] = [c.mechanism for c in CASES]
    p["attempts"] = [
        {"case_id": c.case_id, "status": "demonstrated", "complete": True} for c in CASES
    ]
    assert remaining(p)["state"] == "listed-catalog-exhausted"
