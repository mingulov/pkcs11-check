"""Policy: named notes must not redirect an unrelated provider or symbol."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.report.__main__ import main

_DETAILS = "metadata: C_GetInfo\n"
_OTHER = "Device inventory\n"


def _report(
    root: Path, notes: str, *, operation: str | None = "C_GetInfo", mechanism: str | None = None
) -> dict[str, Any]:
    note_file = root / "notes.md"
    note_file.write_text(notes, encoding="utf-8")
    finding = {
        "outcome": "fail",
        "reason": "wrong_result",
        "severity": "MEDIUM",
        "kind": "metadata",
        "operation": operation,
        "mechanism": mechanism,
        "summary": "Description mismatch",
    }
    reports: list[dict[str, Any]] = [{"$report_type": "SessionStart"}]
    for phase in ("setup", "call", "teardown"):
        reports.append(
            {
                "$report_type": "TestReport",
                "nodeid": "test_demo.py::test_status",
                "when": phase,
                "outcome": "failed" if phase == "call" else "passed",
                "user_properties": [["pkcs11_classification", [finding]]]
                if phase == "call"
                else [],
            }
        )
    reports.append({"$report_type": "SessionFinish", "exitstatus": 1})
    raw = root / "raw.jsonl"
    raw.write_text("".join(json.dumps(r) + "\n" for r in reports), encoding="utf-8")
    out = root / "out"
    assert (
        main(
            [
                "--provider",
                "demo",
                "--report-log",
                str(raw),
                "--module-issues",
                str(note_file),
                "--out",
                str(out),
            ]
        )
        == 0
    )
    [group] = [
        json.loads(line) for line in (out / "demo.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    assert (group["outcome"], group["count"], group["severity"]) == ("fail", 1, "MEDIUM")
    return group


@pytest.mark.parametrize(
    "notes",
    [
        "## Other\n" + _DETAILS,
        "## Demo-dev\n" + _DETAILS + "## Demo\n" + _OTHER,
        "## Demo\n" + _OTHER + "## Demo-dev\n" + _DETAILS,
        "",
    ],
    ids=["different-provider", "prefix-first", "exact-first", "empty"],
)
def test_unrelated_section_cannot_mark_this_finding_known(tmp_path: Path, notes: str) -> None:
    group = _report(tmp_path, notes)
    assert (group["category"], group["routing"]) == ("PROVIDER_BUG", "PROVIDER_REPORT")


@pytest.mark.parametrize("heading", ["## DeMo 1.2.3\n", ""], ids=["versioned", "global"])
def test_scoped_or_global_matching_note(tmp_path: Path, heading: str) -> None:
    group = _report(tmp_path, heading + _DETAILS)
    assert (group["category"], group["routing"]) == ("KNOWN_ISSUE", "DOCS_ONLY")


@pytest.mark.parametrize(
    ("operation", "mechanism", "note", "match"),
    [
        ("C_Digest", None, "C_DigestInit", False),
        (None, "CKM_SHA256", "CKM_SHA256_HMAC", False),
        ("C_Digest", None, "`C_Digest`.", True),
        (None, "CKM_SHA256", "(CKM_SHA256)", True),
    ],
    ids=["operation-prefix", "mechanism-prefix", "operation", "mechanism"],
)
def test_notes_refer_to_whole_symbols(
    tmp_path: Path, operation: str | None, mechanism: str | None, note: str, match: bool
) -> None:
    group = _report(
        tmp_path, "## Demo\nmetadata: " + note + "\n", operation=operation, mechanism=mechanism
    )
    expected = ("KNOWN_ISSUE", "DOCS_ONLY") if match else ("PROVIDER_BUG", "PROVIDER_REPORT")
    assert (group["category"], group["routing"]) == expected
