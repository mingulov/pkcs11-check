"""compliance-report does not count mechanisms of a module that did not answer."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

import pkcs11_check.cli.compliance_cmd as compliance_cmd
import pkcs11_check.core.loader as loader
from pkcs11_check.cli.app import app
from tests._plain_cli_runner import PIPED


class _Slot:
    def __init__(self, refuse: bool = False, mechanisms: tuple[int, ...] = (0x250,)) -> None:
        self.refuse = refuse
        self.mechanisms = mechanisms

    def get_mechanisms(self) -> list[int]:
        if self.refuse:
            raise RuntimeError("C_GetMechanismList: CKR_DEVICE_ERROR")
        return list(self.mechanisms)


class _Module:
    interface_version = "3.0"

    def __init__(self, slots: list[_Slot] | None) -> None:
        self.slots = slots

    def get_slots(self, token_present: bool = False) -> list[_Slot]:
        if self.slots is None:
            raise RuntimeError("C_GetSlotList: CKR_GENERAL_ERROR")
        return self.slots


def _report(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, module: _Module, *options: str) -> Any:
    monkeypatch.setattr(loader, "load_module", lambda *a, **k: module)
    monkeypatch.setattr(compliance_cmd, "_run_isolated", lambda fn, *args, **more: fn(*args))
    path = tmp_path / "module [x].so"
    path.write_bytes(b"")
    return PIPED.invoke(app, ["compliance-report", "--module", str(path), *options])


@pytest.mark.parametrize(
    ("module", "options", "code", "reason"),
    [
        (_Module([_Slot()]), ("--slot", "9"), 2, "slot 9 not found"),
        (_Module([]), (), 2, "no present-token slot"),
        (_Module(None), (), 3, "C_GetSlotList: CKR_GENERAL_ERROR"),
        (_Module([_Slot(refuse=True)]), (), 3, "C_GetMechanismList: CKR_DEVICE_ERROR"),
    ],
    ids=["wrong-slot", "no-token", "slot-list-refused", "mechanism-list-refused"],
)
def test_the_reason_is_given_and_the_number_is_unknown(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    module: _Module,
    options: tuple[str, ...],
    code: int,
    reason: str,
) -> None:
    result = _report(tmp_path, monkeypatch, module, *options)
    assert result.exit_code == code, result.output
    assert reason in result.stderr
    report = json.loads(result.stdout)
    assert reason in report["mechanisms_error"]
    assert report["aggregate"]["mechanisms_supported"] is None
    assert report["other_mechanisms"] is None
    assert set(report["mechanisms"].values()) == {"ERROR"}

    result = _report(tmp_path, monkeypatch, module, *options, "--output", "summary")
    assert result.exit_code == code
    assert "Mechanisms: unknown" in result.stdout
    assert "supported" not in result.stdout
    assert "module[x].so" in "".join(result.stdout.split())  # a long path is wrapped


def test_a_module_that_answers_is_counted(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    result = _report(tmp_path, monkeypatch, _Module([_Slot()]))
    assert result.exit_code == 0, result.output
    report = json.loads(result.stdout)
    assert report["mechanisms_error"] is None
    assert report["aggregate"]["mechanisms_supported"] == 1


def test_mechanisms_that_the_report_does_not_list_are_named(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # SHA-256 and EC key generation are in the list; MD5 and a vendor mechanism are not.
    module = _Module([_Slot(mechanisms=(0x250, 0x1040, 0x210, 0x80000001))])
    report = json.loads(_report(tmp_path, monkeypatch, module).stdout)
    assert report["aggregate"]["mechanisms_supported"] == 2
    assert report["other_mechanisms"] == ["0x80000001", "MD5"]
    text = _report(tmp_path, monkeypatch, module, "--output", "summary").stdout
    assert "The token has 2 more that are not in this table: 0x80000001, MD5" in " ".join(
        text.split()
    )


def test_functions_of_a_run_that_lost_a_process_are_a_lower_bound(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    coverage = {
        "function_coverage": {"available": 2, "called_names": ["C_Digest"]},
        "incomplete": True,
        "lost_processes": [{"target": "/x/test_sign.py", "test": None, "processes": 1}],
    }
    data = {"tool": "pkcs11-check", "kind": "test-run", "summary": {}, "units": []}
    results = tmp_path / "results.json"
    results.write_text(json.dumps({**data, "coverage": coverage}), encoding="utf-8")
    options = ("--results", str(results))
    result = _report(tmp_path, monkeypatch, _Module([_Slot()]), *options)
    assert "test_sign.py" in json.loads(result.stdout)["coverage_gap"]
    result = _report(tmp_path, monkeypatch, _Module([_Slot()]), *options, "--output", "summary")
    assert "called or more: 1 test process(es)" in result.stdout.replace("\n", " ")
