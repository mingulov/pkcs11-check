"""A group representative is not a size bound or a per-case tally."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.report.__main__ import main
from pkcs11_check.report.capability import capability_audit


def _report(tmp_path: Path, labels: list[int | None | str]) -> tuple[int, str]:
    log = tmp_path / "report.jsonl"
    rows = []
    for i, label in enumerate(labels):
        detail = (
            None if label == "untagged" else {"capability_verdict": "IN_RANGE", "key_size": label}
        )
        rec = {
            "reason": "not_operational",
            "outcome": "xfail",
            "severity": "LOW",
            "kind": None,
            "mechanism": "CKM_ECDSA",
            "operation": "C_Sign",
            "actual_ckr": "CKR_FUNCTION_NOT_SUPPORTED",
            "detail": detail,
            "summary": "synthetic observation",
        }
        rows.append(
            {
                "$report_type": "TestReport",
                "nodeid": f"test_meta.py::test_meta[{i}]",
                "when": "call",
                "outcome": "skipped",
                "wasxfail": "synthetic",
                "user_properties": [["pkcs11_classification", [rec]]],
            }
        )
    log.write_text("".join(json.dumps(ev) + "\n" for ev in rows), encoding="utf-8")
    out = tmp_path / "out"
    assert main(["--provider", "sample", "--out", str(out), "--report-log", str(log)]) == 0
    groups: list[dict[str, Any]] = [
        json.loads(line) for line in (out / "sample.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    (group,) = groups
    assert group["count"] == len(rows)
    assert (
        group["outcome"] == "xfail"
        and group["detail"] == rows[0]["user_properties"][0][1][0]["detail"]
    )
    md = (out / "sample.md").read_text(encoding="utf-8")
    assert f"deviations {len(rows)}" in md
    audit = capability_audit(groups)
    assert audit["not_operational_total"] == len(rows)
    return audit["claimed_refused"], md


def test_operation_only_is_not_a_sized_claim(tmp_path: Path) -> None:
    count, md = _report(tmp_path, [None])
    assert count == 1
    assert "key size recorded 0, not recorded 1" in md, "operation-only evidence not identified"


@pytest.mark.parametrize("reverse", [False, True])
def test_mixed_scope_counts_occurrences_not_representatives(tmp_path: Path, reverse: bool) -> None:
    # Synthetic extension case: same group key, first five sampled node IDs
    # cannot describe all eight observations. Current built-ins omit size.
    labels: list[int | None | str] = ["untagged"] * 5 + [None, 384, None]
    count, md = _report(tmp_path, labels[::-1] if reverse else labels)
    assert count == 3, "one representative cannot label eight reports"
    assert "3 records (key size recorded 1, not recorded 2)" in md


def test_no_tag_no_in_range_claim(tmp_path: Path) -> None:
    count, md = _report(tmp_path, ["untagged"] * 2)
    assert count == 0
    assert "although the module lists the mechanism for the operation" not in md


def test_uniform_tagged_group_retains_all_occurrences(tmp_path: Path) -> None:
    count, md = _report(tmp_path, [256, 256, 256])
    assert count == 3
    assert "although the module lists the mechanism for the operation" in md and "CKM_ECDSA" in md
