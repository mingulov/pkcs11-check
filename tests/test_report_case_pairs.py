"""S130: reproducer handles name co-recorded pairs, never invented joins."""

from __future__ import annotations

import json
from pathlib import Path

from pkcs11_check.report.extract import extract_groups
from pkcs11_check.report.render import _finding_lines


def _row(nodeid: str, source: str | None, vector_id: str | None) -> dict[str, object]:
    rec: dict[str, object] = {
        "reason": "not_operational",
        "outcome": "xfail",
        "severity": "LOW",
        "kind": None,
        "label": "RSA:sign",
        "summary": "synthetic",
        "operation": "C_Sign",
        "mechanism": "CKM_RSA_PKCS",
        "expected_ckr": None,
        "actual_ckr": "CKR_FUNCTION_FAILED",
        "spec_ref": "",
        "source": source,
        "vector_id": vector_id,
        "schema": 1,
    }
    return {
        "$report_type": "TestReport",
        "when": "call",
        "nodeid": nodeid,
        "outcome": "skipped",
        "user_properties": [["pkcs11_classification", [rec]]],
    }


def _write(path: Path, rows: list[dict[str, object]]) -> None:
    path.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")


def test_samples_keep_first_observed_pairs(tmp_path: Path) -> None:
    path = tmp_path / "r.jsonl"
    _write(
        path,
        [
            _row("t.py::a", "A", "tc80"),
            _row("t.py::b", "B", "tc90"),
            _row("t.py::c1", "C", "tc1"),
            _row("t.py::c2", "C", "tc2"),
            _row("t.py::c3", "C", "tc3"),
        ],
    )
    groups = extract_groups(path, crashes=[])
    assert len(groups) == 1
    assert groups[0]["reproducer_samples"] == [
        {"source": "A", "vector_id": "tc80"},
        {"source": "B", "vector_id": "tc90"},
        {"source": "C", "vector_id": "tc1"},
    ]
    text = "\n".join(_finding_lines(groups[0]))
    assert "repro A [tc80]" in text
    assert "repro A, B [tc1 tc2 tc3]" not in text


def test_split_labels_stay_unpaired(tmp_path: Path) -> None:
    path = tmp_path / "r.jsonl"
    _write(path, [_row("t.py::a", "A", None), _row("t.py::b", None, "tc7")])
    groups = extract_groups(path, crashes=[])
    assert "reproducer_samples" not in groups[0]
    text = "\n".join(_finding_lines(groups[0]))
    assert "unpaired" in text
    assert "repro A [tc7]" not in text


def test_legacy_group_without_samples_is_labeled_unpaired() -> None:
    group = {
        "count": 2,
        "operation": "C_Sign",
        "mechanism": "CKM_RSA_PKCS",
        "summary": "synthetic",
        "reason": "not_operational",
        "sources": ["A", "B"],
        "vector_ids": ["tc1"],
        "nodeids": ["t.py::a"],
    }
    text = "\n".join(_finding_lines(group))
    assert "unpaired" in text
    assert "repro A, B [tc1]" not in text


def test_single_pair_and_no_label_controls(tmp_path: Path) -> None:
    path = tmp_path / "r.jsonl"
    _write(path, [_row("t.py::a", "A", "tc1")])
    groups = extract_groups(path, crashes=[])
    assert "repro A [tc1]" in "\n".join(_finding_lines(groups[0]))

    _write(path, [_row("t.py::a", None, None)])
    groups = extract_groups(path, crashes=[])
    text = "\n".join(_finding_lines(groups[0]))
    assert "repro" not in text
    assert "unpaired" not in text
