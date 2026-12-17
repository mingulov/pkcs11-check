"""A user can trace an unmet grouped workload to exact archived evidence."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from tests.test_characterize import document
from tests.test_characterize_cases import ONE, TWO, key, run, view, write

THREE = "ordinary/file.py::test_other[variant-c]"


def question(path: Path, basis: str, groups: dict[str, list[str]]) -> Path:
    path.write_text(
        json.dumps({"schema": "pkcs11-check/requirements/1", "basis": basis, "require": groups})
    )
    return path


def test_unmet_workload_explains_unique_blockers_and_every_recorded_attempt(tmp_path: Path) -> None:
    p = write(tmp_path / "ledger", [(ONE, 0, "failed"), (ONE, 1, "passed"), (TWO, 0, "passed")])
    req = question(
        tmp_path / "question", "case_triplets", {"first": [ONE, TWO], "second": [ONE, THREE]}
    )
    source = hashlib.sha256(p.read_bytes()).hexdigest()
    opts = ("--ledger", p, "--requirements", req, "--explain-source", source[:12])
    doc = view(*opts)["application"]["source_explanation"]
    assert doc["source"] == source and doc["eligible"]
    assert (
        doc["distinct_requested"],
        doc["matched"],
        doc["observed_without_match"],
        doc["unrecorded"],
    ) == (3, 1, 1, 1)
    blockers = {r["item"]: r for r in doc["blockers"]}
    assert blockers[key(ONE)]["requirements"] == ["first", "second"]
    assert blockers[key(THREE)]["state"] == "unrecorded" and "layout" not in blockers[key(THREE)]
    layout = doc["layouts"][blockers[key(ONE)]["layout"]]
    assert [row[-1] for row in layout if row[0] == "call"] == ["failed", "passed"]
    assert ONE not in json.dumps(doc) and "private-owner" not in json.dumps(doc)
    assert "2 distinct blockers" in run(*opts, human=True)
    assert json.loads(run("--ledger", p, "--explain-source", source, ok=False))["status"] == "error"
    assert (
        json.loads(
            run("--ledger", p, "--requirements", req, "--explain-source", "f" * 64, ok=False)
        )["status"]
        == "error"
    )


def test_held_source_and_both_labels_are_not_a_clean_capability_verdict(tmp_path: Path) -> None:
    obj = document("CKM_AES_GCM", partial=True)
    marks = obj["coverage"]["mechanism_coverage"]
    marks["rejected_cleanly_names"] = ["CKM_AES_GCM", "CKM_ECDSA"]
    raw = tmp_path / "raw"
    raw.write_text(json.dumps(obj))
    source = hashlib.sha256(raw.read_bytes()).hexdigest()
    req = question(tmp_path / "question", "accepted_names", {"app": ["CKM_AES_GCM", "CKM_ECDSA"]})
    data = view(raw, "--requirements", req, "--explain-source", source)["application"][
        "source_explanation"
    ]
    assert not data["eligible"] and data["holds"]
    assert data["matched"] == 1 and data["observed_without_match"] == 1
    assert data["matching_with_other_outcomes"][0]["item"] == "CKM_AES_GCM"
    assert "rejected_cleanly" in data["matching_with_other_outcomes"][0]["signals"]
    assert data["blockers"][0]["item"] == "CKM_ECDSA"
    assert "rejected_cleanly" in data["blockers"][0]["signals"]


def test_missing_acceptance_field_is_not_a_known_negative(tmp_path: Path) -> None:
    obj = document("CKM_AES_GCM")
    labels = obj["coverage"]["mechanism_coverage"]
    del labels["accepted_names"]
    labels["invoked_names"] = ["CKM_AES_GCM"]
    raw = tmp_path / "raw"
    raw.write_text(json.dumps(obj))
    source = hashlib.sha256(raw.read_bytes()).hexdigest()
    req = question(tmp_path / "requirements", "accepted_names", {"app": ["CKM_AES_GCM"]})
    data = view(raw, "--requirements", req, "--explain-source", source)["application"][
        "source_explanation"
    ]
    assert not data["eligible"] and "acceptance labels unknown" in data["holds"]
    assert data["blockers"][0]["state"] == "acceptance_field_not_reported"
    assert "accepted" not in data["summary_fields_reported"]
