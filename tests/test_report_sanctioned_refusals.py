"""An informational refusal cannot be routed as a provider bug or invent a return code."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.report.__main__ import main

_ATTR = "CKR_ATTRIBUTE_SENSITIVE"
_VALIDATION = "CKR_OPERATION_NOT_VALIDATED"


def _report(
    root: Path, codes: tuple[str | None, ...], *, known: bool = False
) -> tuple[str, list[dict[str, Any]]]:
    records: list[dict[str, Any]] = [{"$report_type": "SessionStart"}]
    for i, code in enumerate(codes):
        refusal = {
            "reason": "sanctioned_refusal",
            "severity": "INFO",
            "outcome": "pass",
            "operation": "C_GetAttributeValue" if code == _ATTR else None,
            "actual_ckr": code,
            "kind": "policy",
            "summary": "Policy refusal",
        }
        for phase in ("setup", "call", "teardown"):
            props = [["pkcs11_classification", [refusal]]] if phase == "call" else []
            records.append(
                {
                    "$report_type": "TestReport",
                    "nodeid": f"test_demo.py::test_case[{i}]",
                    "when": phase,
                    "outcome": "passed",
                    "user_properties": props,
                }
            )
    records.append({"$report_type": "SessionFinish", "exitstatus": 0})
    raw = root / "report.jsonl"
    raw.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")
    notes = root / "issues.md"
    notes.write_text("## demo\nC_GetAttributeValue policy\n" if known else "", encoding="utf-8")
    output = root / "summary"
    assert (
        main(
            [
                "--provider",
                "demo",
                "--report-log",
                str(raw),
                "--module-issues",
                str(notes),
                "--out",
                str(output),
            ]
        )
        == 0
    )
    groups = [
        json.loads(line)
        for line in (output / "demo.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    return (output / "demo.md").read_text(encoding="utf-8"), groups


@pytest.mark.parametrize("known", [False, True], ids=["plain", "with-notes"])
def test_a_passing_observation_is_not_an_issue(tmp_path: Path, known: bool) -> None:
    _, groups = _report(tmp_path, (_ATTR,), known=known)
    [row] = groups
    assert (row["outcome"], row["severity"], row["actual_ckr"]) == ("pass", "INFO", _ATTR)
    assert row.get("category") not in {"PROVIDER_BUG", "KNOWN_ISSUE"}
    assert row.get("routing") not in {"PROVIDER_REPORT", "DOCS_ONLY"}


@pytest.mark.parametrize("actual", [_ATTR, None], ids=["attribute", "not-recorded"])
def test_appendix_cannot_assert_an_unobserved_rv(tmp_path: Path, actual: str | None) -> None:
    markdown, groups = _report(tmp_path, (actual,))
    assert groups[0]["actual_ckr"] == actual
    assert _VALIDATION not in markdown.split("## appendix")[-1]


def test_mixed_passes_retain_each_code(tmp_path: Path) -> None:
    _, groups = _report(tmp_path, (_ATTR, _VALIDATION, _ATTR))
    assert {g["actual_ckr"]: g["count"] for g in groups} == {_ATTR: 2, _VALIDATION: 1}
    assert all(g["outcome"] == "pass" and g["reason"] == "sanctioned_refusal" for g in groups)


def test_validation_note_can_name_its_observed_code(tmp_path: Path) -> None:
    markdown, groups = _report(tmp_path, (_VALIDATION,))
    assert groups[0]["actual_ckr"] == _VALIDATION
    assert "sanctioned refusal" in markdown.lower()
    assert set(re.findall(r"\bCKR_[A-Z_]+\b", markdown.split("## appendix")[-1])) <= {_VALIDATION}
