"""S020 golden fixtures: known findings stay findings at the report boundary."""

from __future__ import annotations

import json
from pathlib import Path

from pkcs11_check.report.extract import extract_groups


def _classification(outcome: str, reason: str = "not_operational") -> dict[str, object]:
    return {
        "reason": reason,
        "outcome": outcome,
        "severity": "CRITICAL" if outcome == "fail" else "LOW",
        "kind": None,
        "label": "RSA:sign",
        "summary": "synthetic",
        "operation": "C_Sign",
        "mechanism": "CKM_RSA_PKCS",
        "expected_ckr": None,
        "actual_ckr": "CKR_FUNCTION_FAILED",
        "spec_ref": "",
        "source": None,
        "vector_id": None,
        "schema": 1,
    }


def _report(path: Path, rows: list[tuple[str, str, str]]) -> None:
    lines = []
    for nodeid, when, outcome in rows:
        lines.append(
            json.dumps(
                {
                    "$report_type": "TestReport",
                    "when": when,
                    "nodeid": nodeid,
                    "outcome": "skipped",
                    "user_properties": [["pkcs11_classification", [_classification(outcome)]]],
                }
            )
        )
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def test_known_fail_and_known_xfail_both_remain_findings(tmp_path: Path) -> None:
    path = tmp_path / "report.jsonl"
    _report(
        path,
        [
            ("t.py::test_known_fail", "call", "fail"),
            ("t.py::test_known_xfail", "call", "xfail"),
        ],
    )
    groups = extract_groups(path, crashes=[])
    # One theme group (key excludes outcome); both IDs stay named and the
    # occurrence count is 2 -- neither finding is subtracted at the boundary.
    assert len(groups) == 1
    assert groups[0]["count"] == 2
    assert "t.py::test_known_fail" in groups[0]["nodeids"]
    assert "t.py::test_known_xfail" in groups[0]["nodeids"]
    records = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    from pkcs11_check.core.report_log import iter_classification_occurrences

    outcomes = {occ.classification["outcome"] for occ in iter_classification_occurrences(records)}
    assert outcomes == {"fail", "xfail"}


def test_setup_xfail_without_call_is_counted(tmp_path: Path) -> None:
    path = tmp_path / "report.jsonl"
    _report(path, [("t.py::test_setup_only", "setup", "xfail")])
    groups = extract_groups(path, crashes=[])
    assert len(groups) == 1
    assert groups[0]["count"] == 1
    assert groups[0]["phase_counts"] == {"setup": 1}


def test_equal_count_swap_changes_named_id(tmp_path: Path) -> None:
    outcomes: dict[str, list[str]] = {}
    for name, nodeid in (("a", "t.py::test_a"), ("b", "t.py::test_b")):
        path = tmp_path / f"{name}.jsonl"
        _report(path, [(nodeid, "call", "xfail")])
        groups = extract_groups(path, crashes=[])
        assert sum(g["count"] for g in groups) == 1
        outcomes[name] = list(groups[0]["nodeids"])
    assert outcomes["a"] != outcomes["b"]
