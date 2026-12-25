"""The conformance report names the expected failures, not only how many there are."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from pkcs11_check.report.__main__ import _write_provider, main


def _group(operation: str | None, code: str | None, count: int, **over: Any) -> dict[str, Any]:
    return {
        "test_file": "tests/test_x.py",
        "reason": "nonspec_reject",
        "outcome": "xfail",
        "severity": "LOW",
        "kind": None,
        "operation": operation,
        "mechanism": None,
        "actual_ckr": code,
        "summary": "refused in another way",
        "count": count,
        "nodeids": [f"tests/test_x.py::test_{operation}_{code}"],
        **over,
    }


def _reports(tmp_path: Path, groups: list[dict[str, Any]]) -> tuple[list[str], list[str]]:
    _write_provider("demo", groups, tmp_path)
    return (
        (tmp_path / "demo.md").read_text(encoding="utf-8").splitlines(),
        (tmp_path / "demo.xfail.md").read_text(encoding="utf-8").splitlines(),
    )


def test_each_function_mechanism_and_code_has_a_line(tmp_path: Path) -> None:
    groups = [
        _group("C_Login", "CKR_FUNCTION_FAILED", 1),
        _group("C_Decrypt", "CKR_GENERAL_ERROR", 2, mechanism="CKM_AES_GCM"),
        # The same answer in another file is the same thing for the reader.
        _group("C_Decrypt", "CKR_GENERAL_ERROR", 3, mechanism="CKM_AES_GCM", nodeids=["b.py::t"]),
        _group("C_Decrypt", "CKR_DEVICE_ERROR", 4, mechanism="CKM_AES_GCM"),
    ]
    short, full = _reports(tmp_path, groups)
    wanted = [
        "- 5 x C_Decrypt CKM_AES_GCM: CKR_GENERAL_ERROR"
        " - tests/test_x.py::test_C_Decrypt_CKR_GENERAL_ERROR",
        "- 4 x C_Decrypt CKM_AES_GCM: CKR_DEVICE_ERROR"
        " - tests/test_x.py::test_C_Decrypt_CKR_DEVICE_ERROR",
        "- 1 x C_Login: CKR_FUNCTION_FAILED - tests/test_x.py::test_C_Login_CKR_FUNCTION_FAILED",
    ]
    for text in (short, full):
        assert [line for line in text if " x C_" in line] == wanted
        assert any(line.startswith("[10] nonspec_reject") for line in text)


def test_a_line_without_function_or_code_says_what_happened(tmp_path: Path) -> None:
    groups = [
        _group(None, "CKR_DEVICE_ERROR", 2, summary="wrong tag"),
        _group("C_Sign", None, 1, summary="signature is\ntoo long", nodeids=[]),
        _group(None, "CKR_HOST_MEMORY", 3, summary="got CKR_HOST_MEMORY", nodeids=[]),
    ]
    short, _full = _reports(tmp_path, groups)
    test = "tests/test_x.py::test_None_CKR_DEVICE_ERROR"
    assert f"- 2 x wrong tag: CKR_DEVICE_ERROR - {test}" in short
    assert "- 1 x C_Sign: signature is (+1 more line)" in short
    assert "- 3 x got CKR_HOST_MEMORY" in short


def test_long_list_is_shortened_and_the_other_file_has_all(tmp_path: Path) -> None:
    groups = [_group(f"C_F{n:02}", "CKR_DEVICE_ERROR", 100 - n) for n in range(40)]
    short, full = _reports(tmp_path, groups)
    shown = [line for line in short if " x C_F" in line]
    assert shown[0].startswith("- 100 x C_F00:")
    left_out = 40 - len(shown)
    assert 0 < left_out < 40
    records = sum(100 - n for n in range(len(shown), 40))
    assert f"- {left_out} more with {records} records: see demo.xfail.md" in short
    assert len([line for line in full if " x C_F" in line]) == 40
    assert not any("more with" in line for line in full)


def test_file_of_all_expected_failures_can_be_empty(tmp_path: Path) -> None:
    """A second report into the same folder leaves no list of the first one."""
    _reports(tmp_path, [_group("C_Login", "CKR_FUNCTION_FAILED", 1)])
    short, full = _reports(tmp_path, [])
    assert not any("C_Login" in line for line in (*short, *full))
    assert "no expected failures" in full


def test_command_writes_both_files(tmp_path: Path) -> None:
    record = {
        **{k: v for k, v in _group("C_Login", "CKR_FUNCTION_FAILED", 1).items() if k != "count"},
        "schema": 1,
        "label": "login",
    }
    rows = [
        {"$report_type": "SessionStart"},
        {
            "$report_type": "TestReport",
            "nodeid": "tests/test_x.py::test_login",
            "when": "call",
            "outcome": "skipped",
            "wasxfail": "x",
            "user_properties": [["pkcs11_classification", [record]]],
        },
        {"$report_type": "SessionFinish", "exitstatus": 0},
    ]
    log = tmp_path / "report.jsonl"
    log.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    out = tmp_path / "out"
    assert main(["--report-log", str(log), "--provider", "demo", "--out", str(out)]) == 0
    for name in ("demo.md", "demo.xfail.md"):
        text = (out / name).read_text(encoding="utf-8")
        assert "- 1 x C_Login: CKR_FUNCTION_FAILED - tests/test_x.py::test_login" in text
