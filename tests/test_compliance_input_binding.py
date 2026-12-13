"""Saved evidence, the current probe and unavailable input are not equivalent."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.cli import compliance_cmd
from pkcs11_check.cli.app import app
from tests._plain_cli_runner import PlainCliRunner


def _saved(path: Path, module: Path, slot: int = 0) -> None:
    data = module.read_bytes()
    target = "src/pkcs11_check/testcases/test_digest.py"
    payload = {
        "tool": "pkcs11-check",
        "kind": "test-run",
        "contract_version": "1",
        "provenance": {
            "module": {
                "file": {
                    "basename": module.name,
                    "size_bytes": len(data),
                    "sha256": hashlib.sha256(data).hexdigest(),
                }
            }
        },
        "run": {"mode": "fresh", "isolation": "file", "selection": {"slot_index": slot}},
        "summary": {"total": 2, "failed": 1, "xfailed": 1, "incomplete": False},
        "units": [
            {
                "target": target,
                "status": "failed",
                "returncode": 1,
                "duration_s": 1.0,
                "counts": {"failed": 1, "xfailed": 1},
            }
        ],
    }
    path.write_text(json.dumps(payload), encoding="utf-8")


@pytest.fixture
def module(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    path = tmp_path / "offline.so"
    path.write_bytes(b"fixture-A")
    monkeypatch.setattr(
        compliance_cmd,
        "_run_isolated",
        lambda *a, **k: {"interface_version": "3.2", "mechanisms": {"SHA256": "SUPPORTED"}},
    )
    return path


def _run(module: Path, results: Path | None, slot: int = 0) -> Any:
    args = ["compliance-report", "-m", str(module), "--slot", str(slot)]
    if results is not None:
        args.extend(["--results", str(results)])
    return PlainCliRunner().invoke(app, args)


def _visible(result: Any) -> tuple[int, dict[str, Any]]:
    # No exact schema required: a distinct JSON report or a clear rejection.
    if result.exit_code:
        assert result.exit_code in {2, 3} and result.output.strip()
        return result.exit_code, {}
    body = json.loads(result.stdout)
    body.pop("timestamp", None)
    return 0, body


def test_replaced_module_bytes_are_distinguishable(module: Path, tmp_path: Path) -> None:
    path = tmp_path / "results.json"
    _saved(path, module)
    current = _visible(_run(module, path))
    assert current[0] == 0
    module.write_bytes(b"fixture-B")
    changed = current != _visible(_run(module, path))
    assert changed


def test_different_probe_slot_is_distinguishable(module: Path, tmp_path: Path) -> None:
    path = tmp_path / "results.json"
    _saved(path, module)
    current = _visible(_run(module, path, 0))
    assert current[0] == 0
    changed = current != _visible(_run(module, path, 1))
    assert changed


def test_missing_explicit_results_differs_from_inventory_only(module: Path, tmp_path: Path) -> None:
    inventory = _visible(_run(module, None))
    assert inventory[0] == 0
    changed = inventory != _visible(_run(module, tmp_path / "missing.json"))
    assert changed


@pytest.mark.parametrize("data", ["{", "[]"], ids=["interrupted", "not-an-object"])
def test_unreadable_results_get_a_handled_diagnostic(
    module: Path, tmp_path: Path, data: str
) -> None:
    path = tmp_path / "broken.json"
    path.write_text(data, encoding="utf-8")
    result = _run(module, path)
    assert result.exit_code != 0
    handled = isinstance(result.exception, SystemExit) and bool(result.output.strip())
    assert handled


def test_legacy_pytest_input_keeps_both_findings(module: Path, tmp_path: Path) -> None:
    path = tmp_path / "legacy.json"
    tests = [
        {"nodeid": "test_digest.py::test_a", "outcome": "failed"},
        {
            "nodeid": "test_digest.py::test_b",
            "outcome": "skipped",
            "wasxfail": "expected deviation",
        },
    ]
    path.write_text(json.dumps({"tests": tests}), encoding="utf-8")
    code, body = _visible(_run(module, path))
    assert code == 0
    row = body["functions"]["C_Digest"]
    assert row["failed"] == row["xfailed"] == 1


def test_omitted_results_still_allows_inventory(module: Path) -> None:
    code, body = _visible(_run(module, None))
    assert code == 0
    assert body["mechanisms"]["SHA256"] == "SUPPORTED"
    assert body["aggregate"]["functions_tested"] == 0
