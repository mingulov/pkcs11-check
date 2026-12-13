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


def _versioned_run(*, slot: int, target: str, outcome: str) -> dict[str, Any]:
    return {
        "tool": "pkcs11-check",
        "kind": "test-run",
        "contract_version": "1",
        "run": {"mode": "fresh", "isolation": "file", "selection": {"slot_index": slot}},
        "summary": {outcome: 1, "total": 1, "incomplete": False},
        "units": [
            {
                "target": target,
                "status": outcome,
                "returncode": int(outcome == "failed"),
                "duration_s": 0.1,
                "counts": {outcome: 1},
            }
        ],
    }


_DIGEST_TARGET = "src/pkcs11_check/testcases/test_digest.py"
_SIGN_TARGET = "src/pkcs11_check/testcases/test_sign.py"


def _assert_validated_version(body: dict[str, Any]) -> None:
    # The whole report reflects the validated payload: digest failure,
    # saved totals, and the recorded slot -- nothing from the planted
    # replacement.
    assert body["functions"]["C_Digest"]["failed"] == 1
    assert body["functions"]["C_Digest"]["status"] == "FAIL"
    assert body["functions"]["C_Sign"]["tests"] == 0
    assert body["run_summary"]["failed"] == 1
    assert body["run_summary"]["total"] == 1
    assert "passed" not in body["run_summary"]
    assert body["sources"]["results"]["slot_index"] == 0


def test_replacement_between_validation_and_generation_is_not_used(
    module: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Codex S25/S34 round 1 (F5): the CLI validates the explicit
    # --results payload, then the file is atomically replaced before
    # report generation. The report must reflect the validated version
    # only, never the replacement.
    path = tmp_path / "results.json"
    path.write_text(
        json.dumps(_versioned_run(slot=0, target=_DIGEST_TARGET, outcome="failed")),
        encoding="utf-8",
    )
    replacement = json.dumps(_versioned_run(slot=2, target=_SIGN_TARGET, outcome="passed"))

    def _probe_and_swap(*args: Any, **kwargs: Any) -> dict[str, Any]:
        path.write_text(replacement, encoding="utf-8")
        return {"interface_version": "3.2", "mechanisms": {"SHA256": "SUPPORTED"}}

    monkeypatch.setattr(compliance_cmd, "_run_isolated", _probe_and_swap)
    code, body = _visible(_run(module, path))
    assert code == 0
    _assert_validated_version(body)


def test_replacement_mid_report_does_not_mix_versions(
    module: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Codex S25/S34 round 1 (F5): the exact mix shape -- the first reads
    # see version A (digest failure, slot 0) and later reads see version
    # B (signing pass, slot 2). Reading the selected summary once keeps
    # every section on the validated version.
    path = tmp_path / "results.json"
    path.write_text(
        json.dumps(_versioned_run(slot=0, target=_DIGEST_TARGET, outcome="failed")),
        encoding="utf-8",
    )
    text_b = json.dumps(_versioned_run(slot=2, target=_SIGN_TARGET, outcome="passed"))
    real_read_text = Path.read_text
    reads = 0

    def _flipping(self: Path, *args: Any, **kwargs: Any) -> str:
        nonlocal reads
        if self == path:
            reads += 1
            if reads > 2:
                return text_b
        return real_read_text(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", _flipping)
    code, body = _visible(_run(module, path))
    assert code == 0
    _assert_validated_version(body)


def test_deletion_between_validation_and_generation_keeps_validated_version(
    module: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Codex S77 round 2 (F5): the file is deleted after CLI validation
    # but before report generation. Every section must still use the
    # validated snapshot, not an erased inventory-only report.
    path = tmp_path / "results.json"
    path.write_text(
        json.dumps(_versioned_run(slot=0, target=_DIGEST_TARGET, outcome="failed")),
        encoding="utf-8",
    )

    def _probe_and_delete(*args: Any, **kwargs: Any) -> dict[str, Any]:
        path.unlink()
        return {"interface_version": "3.2", "mechanisms": {"SHA256": "SUPPORTED"}}

    monkeypatch.setattr(compliance_cmd, "_run_isolated", _probe_and_delete)
    code, body = _visible(_run(module, path))
    assert code == 0
    _assert_validated_version(body)


def test_coverage_json_named_summary_does_not_borrow_replacement(
    module: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Codex S77 round 2 (F5): the selected summary itself is named
    # coverage.json. A replacement planted before generation must not be
    # re-read as the sibling coverage sidecar (no count 77 borrowing),
    # and the selected path is read exactly once (validation only).
    path = tmp_path / "coverage.json"
    path.write_text(
        json.dumps(_versioned_run(slot=0, target=_DIGEST_TARGET, outcome="failed")),
        encoding="utf-8",
    )
    replacement = json.dumps(
        {
            "function_coverage": {
                "available": 1,
                "called": 1,
                "called_names": ["C_GetInfo"],
                "called_counts": {"C_GetInfo": 77},
                "uncalled_names": [],
            }
        }
    )
    real_read_text = Path.read_text
    reads = 0

    def _counting(self: Path, *args: Any, **kwargs: Any) -> str:
        nonlocal reads
        if self == path:
            reads += 1
        return real_read_text(self, *args, **kwargs)

    def _probe_and_swap(*args: Any, **kwargs: Any) -> dict[str, Any]:
        path.write_text(replacement, encoding="utf-8")
        return {"interface_version": "3.2", "mechanisms": {"SHA256": "SUPPORTED"}}

    monkeypatch.setattr(Path, "read_text", _counting)
    monkeypatch.setattr(compliance_cmd, "_run_isolated", _probe_and_swap)
    code, body = _visible(_run(module, path))
    assert code == 0
    assert reads == 1
    _assert_validated_version(body)
    assert body["functions"]["C_GetInfo"]["tests"] == 0
