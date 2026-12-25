"""Equivalent recorded file labels must yield the same report projection."""

from __future__ import annotations

import json
from pathlib import Path, PureWindowsPath
from typing import Any

import pytest

from pkcs11_check.compliance_report import generate_report


def _projection(
    folder: Path, label: str, kind: str, verdict: str, *, observed: bool = False
) -> dict[str, Any]:
    payload: dict[str, Any]
    if kind == "run":
        unit = {
            "target": label,
            "status": "failed" if verdict == "failed" else "passed",
            "counts": {verdict: 1},
        }
        payload = {
            "tool": "pkcs11-check",
            "kind": "test-run",
            "contract_version": "1",
            "summary": {verdict: 1, "total": 1, "incomplete": False},
            "units": [unit],
        }
    elif kind == "isolated":
        payload = {"results": [{"target": label, "status": verdict}]}
    else:
        suffix = r"::test_example[case\test_sign::alpha]"
        test = {"nodeid": label + suffix, "outcome": verdict}
        if verdict == "xfailed":
            test.update(outcome="skipped", wasxfail="known difference")
        payload = {"tests": [test]}
    if observed:
        payload["coverage"] = {"function_coverage": {"called_counts": {"C_GetInfo": 3}}}
    run = folder / "results.json"
    run.write_text(json.dumps(payload), encoding="utf-8")
    report = generate_report(
        module_path="stub.so",
        module_probe={"interface_version": "3.2", "mechanisms": {}},
        test_results_path=run,
    )
    return {k: report[k] for k in ("functions", "aggregate", "ckr_coverage")}


@pytest.mark.parametrize("kind", ["run", "isolated", "pytest"])
def test_ckr_spelling_does_not_change_report(tmp_path: Path, kind: str) -> None:
    label = PureWindowsPath("D:/repo/src/pkcs11_check/testcases/ckr/test_ckr_digest.py")
    slash = _projection(tmp_path, label.as_posix(), kind, "xfailed")
    native = _projection(tmp_path, str(label), kind, "xfailed")
    assert native == slash, "separator changed reported CKR family coverage"


@pytest.mark.parametrize("verdict", ["passed", "failed", "xfailed"])
def test_parent_directory_is_not_a_test_family(tmp_path: Path, verdict: str) -> None:
    label = PureWindowsPath("D:/test_sign/package/src/pkcs11_check/testcases/test_digest.py")
    slash = _projection(tmp_path, label.as_posix(), "run", verdict)
    native = _projection(tmp_path, str(label), "run", verdict)
    assert slash["functions"]["C_Sign"]["status"] == "NOT_TESTED"
    assert native == slash, "parent directory affected function attribution"


@pytest.mark.parametrize("kind", ["run", "isolated", "pytest"])
def test_plain_label_and_forward_path_agree(tmp_path: Path, kind: str) -> None:
    label = "test_ckr_digest.py"
    assert _projection(tmp_path, label, kind, "xfailed") == _projection(
        tmp_path, "src/pkcs11_check/testcases/ckr/" + label, kind, "xfailed"
    )


def test_observed_functions_do_not_follow_the_parent(tmp_path: Path) -> None:
    label = PureWindowsPath("D:/test_sign/package/src/pkcs11_check/testcases/test_digest.py")
    native = _projection(tmp_path, str(label), "run", "xfailed", observed=True)
    assert native["functions"]["C_Sign"]["status"] == "NOT_TESTED"
    assert native["functions"]["C_GetInfo"]["calls"] == 3
    assert native == _projection(tmp_path, label.as_posix(), "run", "xfailed", observed=True)


def test_skipped_only_does_not_raise_ckr_credit(tmp_path: Path) -> None:
    label = PureWindowsPath("D:/repo/src/pkcs11_check/testcases/ckr/test_ckr_digest.py")
    for spelling in (label.as_posix(), str(label)):
        assert _projection(tmp_path, spelling, "run", "skipped")["ckr_coverage"]["tested"] == 0
