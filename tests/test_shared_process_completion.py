"""A clean ``--isolation none`` run is complete although capability probes ran before it."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from pkcs11_check.cli import test_cmd
from pkcs11_check.cli.app import app
from pkcs11_check.core.preflight import CapabilityManifest

_START = {"$report_type": "SessionStart"}
_TEST = {
    "$report_type": "TestReport",
    "nodeid": "test_demo.py::test_ok",
    "when": "call",
    "outcome": "passed",
}
_FINISH = {"$report_type": "SessionFinish", "exitstatus": 0}


def _run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, output: str, records: list[dict[str, Any]]
) -> tuple[Any, Path]:
    """Run the shared-process path with two completed capability-probe sessions before it."""

    def fake_main(args: list[str]) -> int:
        log = Path(args[args.index("--report-log") + 1])
        log.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")
        return 0

    def fake_preflight(module: Path, **kwargs: Any) -> CapabilityManifest:
        probe_sessions = [_START, _FINISH, _START, _FINISH]
        kwargs["counters"].evidence_path.write_text(
            "".join(json.dumps(r) + "\n" for r in probe_sessions), encoding="utf-8"
        )
        kwargs["output_path"].write_text("{}", encoding="utf-8")
        return CapabilityManifest(
            status="ok",
            module_path=str(module),
            requested_interface=kwargs["interface"],
            interface_version="3.2",
            slot_index=kwargs["slot"],
            slot_count=1,
            mechanisms=[],
        )

    monkeypatch.setattr(test_cmd.pytest, "main", fake_main)
    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", fake_preflight)
    module = tmp_path / "dummy.so"
    module.write_text("", encoding="utf-8")
    results = tmp_path / "results.json"
    args = ["test", "--module", str(module), "--isolation", "none", "--output", output]
    args += ["--state-file", str(tmp_path / "state.json")]
    if output != "rich":
        args += ["--output-file", str(results)]
    return CliRunner().invoke(app, args), results


@pytest.mark.parametrize("output", ["json", "junit", "rich"])
def test_clean_run_is_complete(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, output: str
) -> None:
    result, results = _run(tmp_path, monkeypatch, output, [_START, _TEST, _FINISH])
    assert result.exit_code == 0, result.output
    assert "INCOMPLETE" not in result.output
    if output == "json":
        summary = json.loads(results.read_text(encoding="utf-8"))["summary"]
        assert (summary["passed"], summary["error"], summary.get("incomplete", False)) == (
            1,
            0,
            False,
        )
        report = (tmp_path / "report.jsonl").read_text(encoding="utf-8")
        assert report.count('"SessionStart"') == 3


@pytest.mark.parametrize("records", [[_START, _TEST], [_TEST, _FINISH], []])
@pytest.mark.parametrize("output", ["json", "junit", "rich"])
def test_completed_probes_do_not_complete_a_cut_off_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, output: str, records: list[dict[str, Any]]
) -> None:
    result, results = _run(tmp_path, monkeypatch, output, records)
    assert result.exit_code == 1, result.output
    if output == "json":
        summary = json.loads(results.read_text(encoding="utf-8"))["summary"]
        assert summary["incomplete"] is True
