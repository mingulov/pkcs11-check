"""Wide-verify lane X1: compliance binding, ownership, segmentation, numerics."""

from __future__ import annotations

import errno
import json
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.cli import compliance_cmd
from pkcs11_check.cli.app import app
from tests._plain_cli_runner import PlainCliRunner

_DIGEST_TARGET = "src/pkcs11_check/testcases/test_digest.py"
_SIGN_TARGET = "src/pkcs11_check/testcases/test_sign.py"


def _offline_module(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    module = tmp_path / "offline.so"
    module.write_bytes(b"fixture-X1")
    monkeypatch.setattr(
        compliance_cmd,
        "_run_isolated",
        lambda *a, **k: {"interface_version": "3.2", "mechanisms": {}},
    )
    return module


def _failed_run(target: str = _DIGEST_TARGET) -> dict[str, Any]:
    return {
        "tool": "pkcs11-check",
        "kind": "test-run",
        "contract_version": "1",
        "summary": {"total": 1, "failed": 1, "incomplete": False},
        "units": [
            {
                "target": target,
                "status": "failed",
                "returncode": 1,
                "duration_s": 0.1,
                "counts": {"failed": 1},
            }
        ],
    }


def _foreign_coverage(count: int = 77) -> str:
    return json.dumps(
        {
            "function_coverage": {
                "available": 1,
                "called": 1,
                "called_names": ["C_GetInfo"],
                "called_counts": {"C_GetInfo": count},
                "uncalled_names": [],
            }
        }
    )


def _run_cli(module: Path, results: Path) -> Any:
    return PlainCliRunner().invoke(
        app, ["compliance-report", "--module", str(module), "--results", str(results)]
    )


def _strip_timestamp(report: dict[str, Any]) -> dict[str, Any]:
    report = dict(report)
    report.pop("timestamp", None)
    return report


# X1-1: cross-directory borrowing.


def test_x1_1_explicit_foreign_path_does_not_borrow(tmp_path: Path) -> None:
    # A payload validated from directory A combined with directory B's
    # path must not borrow B's coverage sidecar.
    from pkcs11_check.compliance_report import generate_report, validate_results_input

    dir_a = tmp_path / "a"
    dir_b = tmp_path / "b"
    dir_a.mkdir()
    dir_b.mkdir()
    summary_a = dir_a / "results.json"
    summary_a.write_text(json.dumps(_failed_run()), encoding="utf-8")
    (dir_b / "coverage.json").write_text(_foreign_coverage(), encoding="utf-8")
    probe = {"interface_version": "3.2", "mechanisms": {}}
    validated = validate_results_input(summary_a)
    same_anchor = _strip_timestamp(
        generate_report(
            module_path="offline.so",
            module_probe=probe,
            test_results_path=summary_a,
            test_results_payload=validated,
        )
    )
    assert same_anchor["functions"]["C_GetInfo"]["tests"] == 0
    cross_anchor = _strip_timestamp(
        generate_report(
            module_path="offline.so",
            module_probe=probe,
            test_results_path=dir_b / "results.json",
            test_results_payload=validated,
        )
    )
    assert cross_anchor["functions"]["C_GetInfo"]["tests"] == 0
    assert cross_anchor == same_anchor


def test_x1_1_cwd_change_does_not_reanchor_sidecars(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Same relative path after a CWD change: sidecars stay bound to the
    # validation-time directory, never the new working directory.
    from pkcs11_check.compliance_report import generate_report, validate_results_input

    dir_a = tmp_path / "a"
    dir_b = tmp_path / "b"
    dir_a.mkdir()
    dir_b.mkdir()
    (dir_a / "results.json").write_text(json.dumps(_failed_run()), encoding="utf-8")
    (dir_b / "coverage.json").write_text(_foreign_coverage(), encoding="utf-8")
    probe = {"interface_version": "3.2", "mechanisms": {}}
    monkeypatch.chdir(dir_a)
    validated = validate_results_input(Path("results.json"))
    monkeypatch.chdir(dir_b)
    report = generate_report(
        module_path="offline.so",
        module_probe=probe,
        test_results_path=Path("results.json"),
        test_results_payload=validated,
    )
    assert report["functions"]["C_GetInfo"]["tests"] == 0


def test_x1_1_same_anchor_matches_direct_read(tmp_path: Path) -> None:
    # Pin: validated-payload and direct-read reports stay byte-identical
    # (timestamps aside) when the anchor does not change.
    from pkcs11_check.compliance_report import generate_report, validate_results_input

    summary = tmp_path / "results.json"
    summary.write_text(json.dumps(_failed_run()), encoding="utf-8")
    probe = {"interface_version": "3.2", "mechanisms": {}}
    via_payload = _strip_timestamp(
        generate_report(
            module_path="offline.so",
            module_probe=probe,
            test_results_path=summary,
            test_results_payload=validate_results_input(summary),
        )
    )
    via_read = _strip_timestamp(
        generate_report(
            module_path="offline.so",
            module_probe=probe,
            test_results_path=summary,
        )
    )
    assert via_payload == via_read


# X1-2: unit-level incomplete ownership.


def _unit_incomplete_collection_run() -> dict[str, Any]:
    return {
        "tool": "pkcs11-check",
        "kind": "test-run",
        "contract_version": "1",
        "summary": {"total": 0},
        "units": [{"target": "<collection>", "status": "failed", "incomplete": True}],
    }


def _assert_refused(report: dict[str, Any]) -> None:
    assert report["run_summary"] == {"total": 0, "incomplete": True}
    assert report["functions"]["C_GetInfo"]["tests"] == 0
    assert any(
        entry.get("kind") == "refused_summary_sidecar" for entry in report["artifact_mismatches"]
    )


def test_x1_2_unit_incomplete_collection_refuses_cli(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # summary {"total": 0} with the incompleteness carried only by the
    # <collection> unit reads incomplete exactly like the run summary
    # and must not borrow foreign coverage on the CLI path.
    module = _offline_module(tmp_path, monkeypatch)
    summary = tmp_path / "results.json"
    summary.write_text(json.dumps(_unit_incomplete_collection_run()), encoding="utf-8")
    (tmp_path / "coverage.json").write_text(_foreign_coverage(), encoding="utf-8")
    result = _run_cli(module, summary)
    assert result.exit_code == 0, result.output
    _assert_refused(json.loads(result.stdout))


def test_x1_2_unit_incomplete_collection_refuses_direct(tmp_path: Path) -> None:
    from pkcs11_check.compliance_report import generate_report

    summary = tmp_path / "results.json"
    summary.write_text(json.dumps(_unit_incomplete_collection_run()), encoding="utf-8")
    (tmp_path / "coverage.json").write_text(_foreign_coverage(), encoding="utf-8")
    _assert_refused(
        generate_report(
            module_path="offline.so",
            module_probe={"interface_version": "3.2", "mechanisms": {}},
            test_results_path=summary,
        )
    )


def test_x1_2_ordinary_incomplete_run_keeps_sidecar_attribution(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Pin: the ownership change is scoped to the collection-refusal
    # gate only. An ordinary incomplete run still attributes its own
    # same-node trace evidence.
    module = _offline_module(tmp_path, monkeypatch)
    node = _DIGEST_TARGET + "::test_digests"
    payload = {
        "tool": "pkcs11-check",
        "kind": "test-run",
        "contract_version": "1",
        "summary": {"total": 1, "failed": 1},
        "units": [
            {
                "target": _DIGEST_TARGET,
                "status": "failed",
                "incomplete": True,
                "counts": {"failed": 1},
            }
        ],
    }
    summary = tmp_path / "results.json"
    summary.write_text(json.dumps(payload), encoding="utf-8")
    (tmp_path / "report.jsonl").write_text(
        json.dumps(
            {
                "$report_type": "TestReport",
                "nodeid": node,
                "when": "call",
                "outcome": "failed",
                "user_properties": [
                    [
                        "pkcs11_rv_trace",
                        [{"fn": "C_Digest", "rv": 0}],
                    ]
                ],
            }
        )
        + "\n",
        encoding="utf-8",
    )
    result = _run_cli(module, summary)
    assert result.exit_code == 0, result.output
    report = json.loads(result.stdout)
    assert report["run_summary"]["incomplete"] is True
    assert report["functions"]["C_Digest"]["failed"] == 1


# X1-3: SessionFinish segmentation in the trace reader.


def _finish_stream(node: str, *, framed: bool) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = [
        {
            "$report_type": "TestReport",
            "nodeid": node,
            "when": "call",
            "outcome": "failed",
            "user_properties": [
                [
                    "pkcs11_rv_trace",
                    [{"fn": "C_Digest", "rv": 0}],
                ]
            ],
        },
        {"$report_type": "SessionFinish", "exitstatus": 0},
    ]
    if framed:
        rows.append({"$report_type": "SessionStart"})
    rows.append(
        {
            "$report_type": "TestReport",
            "nodeid": node,
            "when": "call",
            "outcome": "passed",
            "user_properties": [
                [
                    "pkcs11_rv_trace",
                    [{"fn": "C_Sign", "rv": 0}],
                ]
            ],
        }
    )
    return rows


def test_x1_3_session_finish_closes_trace_segment(tmp_path: Path) -> None:
    # Failed C_Digest call, intact SessionFinish, passing C_Sign call
    # for the same node: the failure must not carry past the Finish.
    from pkcs11_check.compliance_report import _counts_from_report_jsonl

    log = tmp_path / "report.jsonl"
    log.write_text(
        "".join(
            json.dumps(row) + "\n" for row in _finish_stream("test_x.py::test_a", framed=False)
        ),
        encoding="utf-8",
    )
    counts = _counts_from_report_jsonl(log)
    assert counts is not None
    assert counts["C_Digest"]["failed"] == 1
    assert counts["C_Sign"]["passed"] == 1
    assert counts["C_Sign"]["failed"] == 0


def test_x1_3_finish_start_and_no_finish_controls(tmp_path: Path) -> None:
    # Pins: Finish+Start keeps the already-correct split, and a stream
    # without any Finish keeps the historical merged verdict.
    from pkcs11_check.compliance_report import _counts_from_report_jsonl

    framed = tmp_path / "framed.jsonl"
    framed.write_text(
        "".join(json.dumps(row) + "\n" for row in _finish_stream("test_x.py::test_a", framed=True)),
        encoding="utf-8",
    )
    counts = _counts_from_report_jsonl(framed)
    assert counts is not None
    assert counts["C_Sign"]["passed"] == 1
    assert counts["C_Sign"]["failed"] == 0
    merged = tmp_path / "merged.jsonl"
    rows = _finish_stream("test_x.py::test_a", framed=False)
    rows = [row for row in rows if row.get("$report_type") != "SessionFinish"]
    merged.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    counts = _counts_from_report_jsonl(merged)
    assert counts is not None
    assert counts["C_Sign"]["failed"] == 1


# X1-4: numeric aborts.


def _digit_limit_coverage() -> str:
    return (
        '{"function_coverage": {"called_names": ["C_GetInfo"], '
        '"called_counts": {"C_GetInfo": 1}, "pad": ' + "9" * 5000 + "}}"
    )


def test_x1_4_digit_limit_coverage_degrades_to_absent_cli(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A coverage.json holding a 5000-digit integer degrades the sidecar
    # to absent like bad JSON instead of aborting the CLI.
    module = _offline_module(tmp_path, monkeypatch)
    summary = tmp_path / "results.json"
    summary.write_text(json.dumps(_failed_run()), encoding="utf-8")
    (tmp_path / "coverage.json").write_text(_digit_limit_coverage(), encoding="utf-8")
    result = _run_cli(module, summary)
    assert result.exit_code == 0, result.output
    report = json.loads(result.stdout)
    assert report["functions"]["C_GetInfo"]["tests"] == 0


def test_x1_4_digit_limit_coverage_degrades_to_absent_direct(tmp_path: Path) -> None:
    from pkcs11_check.compliance_report import generate_report

    summary = tmp_path / "results.json"
    summary.write_text(json.dumps(_failed_run()), encoding="utf-8")
    (tmp_path / "coverage.json").write_text(_digit_limit_coverage(), encoding="utf-8")
    report = generate_report(
        module_path="offline.so",
        module_probe={"interface_version": "3.2", "mechanisms": {}},
        test_results_path=summary,
    )
    assert report["functions"]["C_GetInfo"]["tests"] == 0


def _nonfinite_summary_text() -> str:
    payload = _failed_run()
    payload["summary"] = {
        "total": 1,
        "failed": 1,
        "timeout": 0,
        "incomplete": False,
    }
    return json.dumps(payload).replace('"timeout": 0', '"timeout": 1e400')


def test_x1_4_nonfinite_summary_timeout_is_handled_cli(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # summary.timeout decoded from 1e400 is a handled exit-2 diagnostic
    # on the CLI, never a raw OverflowError traceback.
    module = _offline_module(tmp_path, monkeypatch)
    summary = tmp_path / "results.json"
    summary.write_text(_nonfinite_summary_text(), encoding="utf-8")
    result = _run_cli(module, summary)
    assert result.exit_code == 2, result.output
    assert result.output.strip()


def test_x1_4_nonfinite_summary_timeout_is_handled_direct(tmp_path: Path) -> None:
    from pkcs11_check.compliance_report import generate_report

    summary = tmp_path / "results.json"
    summary.write_text(_nonfinite_summary_text(), encoding="utf-8")
    with pytest.raises(ValueError):
        generate_report(
            module_path="offline.so",
            module_probe={"interface_version": "3.2", "mechanisms": {}},
            test_results_path=summary,
        )


# X1-5: EACCES selected path.


def _deny_exists(monkeypatch: pytest.MonkeyPatch, denied: Path) -> None:
    real_exists = Path.exists
    target = denied.absolute()

    def _guarded(self: Path) -> bool:
        if self.absolute() == target:
            raise PermissionError(errno.EACCES, "Permission denied")
        return real_exists(self)

    monkeypatch.setattr(Path, "exists", _guarded)


def test_x1_5_eacces_selected_path_is_handled_cli(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # EACCES on the selected path is a handled exit-2 diagnostic like
    # the validator's own ValueError, never a PermissionError traceback.
    module = _offline_module(tmp_path, monkeypatch)
    summary = tmp_path / "results.json"
    summary.write_text(json.dumps(_failed_run()), encoding="utf-8")
    _deny_exists(monkeypatch, summary)
    result = _run_cli(module, summary)
    assert result.exit_code == 2, result.output
    assert "cannot read" in result.output


def test_x1_5_eacces_selected_path_is_handled_direct(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from pkcs11_check.compliance_report import generate_report

    summary = tmp_path / "results.json"
    summary.write_text(json.dumps(_failed_run()), encoding="utf-8")
    _deny_exists(monkeypatch, summary)
    with pytest.raises(ValueError, match="cannot read"):
        generate_report(
            module_path="offline.so",
            module_probe={"interface_version": "3.2", "mechanisms": {}},
            test_results_path=summary,
        )


# X1-17a: unhashable property names.


@pytest.mark.parametrize("name", [[], {}], ids=["list", "dict"])
def test_x1_17a_unhashable_property_name_skipped_direct(tmp_path: Path, name: Any) -> None:
    # A failed TestReport whose property name is a list or dict is
    # skipped at this reader instead of aborting with TypeError, and
    # neighboring valid trace evidence is still kept.
    from pkcs11_check.compliance_report import generate_report

    node = _SIGN_TARGET + "::test_signs"
    payload = {
        "tool": "pkcs11-check",
        "kind": "test-run",
        "contract_version": "1",
        "summary": {"total": 1, "failed": 1, "incomplete": False},
        "units": [
            {
                "target": _SIGN_TARGET,
                "status": "failed",
                "returncode": 1,
                "duration_s": 0.1,
                "counts": {"failed": 1},
            }
        ],
    }
    summary = tmp_path / "results.json"
    summary.write_text(json.dumps(payload), encoding="utf-8")
    rows = [
        {
            "$report_type": "TestReport",
            "nodeid": node,
            "when": "call",
            "outcome": "failed",
            "user_properties": [[name, 0]],
        },
        {
            "$report_type": "TestReport",
            "nodeid": node,
            "when": "teardown",
            "outcome": "passed",
            "user_properties": [
                [
                    "pkcs11_rv_trace",
                    [{"fn": "C_Sign", "rv": 0}],
                ]
            ],
        },
    ]
    (tmp_path / "report.jsonl").write_text(
        "".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8"
    )
    report = generate_report(
        module_path="offline.so",
        module_probe={"interface_version": "3.2", "mechanisms": {}},
        test_results_path=summary,
    )
    assert report["functions"]["C_Sign"]["failed"] == 1


# Y1-1: malformed framing segments the trace reader (wide2 finding 1).


def _trace_row(node: str, outcome: str, fn: str) -> dict[str, Any]:
    return {
        "$report_type": "TestReport",
        "nodeid": node,
        "when": "call",
        "outcome": outcome,
        "user_properties": [["pkcs11_rv_trace", [{"fn": fn, "rv": 0}]]],
    }


@pytest.mark.parametrize(
    "middle",
    [
        "{damaged json",
        "[1, 2, 3]",
        '"a string, not an object"',
        "42",
        json.dumps({"$report_type": 123}),
        json.dumps({"$report_type": None}),
        json.dumps({"$report_type": []}),
        json.dumps({"$report_type": {}}),
    ],
)
def test_y1_1_malformed_framing_segments_trace_reader(tmp_path: Path, middle: str) -> None:
    # A failed C_Digest call, a malformed framing line, then a passing
    # C_Sign call for the same node: the failure must not carry past
    # the malformed line into C_Sign.
    from pkcs11_check.compliance_report import _counts_from_report_jsonl

    node = "test_x.py::test_a"
    text = (
        json.dumps(_trace_row(node, "failed", "C_Digest"))
        + "\n"
        + middle
        + "\n"
        + json.dumps(_trace_row(node, "passed", "C_Sign"))
        + "\n"
    )
    log = tmp_path / "report.jsonl"
    log.write_text(text, encoding="utf-8")
    counts = _counts_from_report_jsonl(log)
    assert counts is not None
    assert counts["C_Digest"]["failed"] == 1
    assert counts["C_Sign"]["passed"] == 1
    assert counts["C_Sign"]["failed"] == 0


def test_y1_1_undecodable_line_segments_trace_reader(tmp_path: Path) -> None:
    from pkcs11_check.compliance_report import _counts_from_report_jsonl

    node = "test_x.py::test_a"
    lines = [
        (json.dumps(_trace_row(node, "failed", "C_Digest")) + "\n").encode("utf-8"),
        b"\xff\xfe damaged bytes\n",
        (json.dumps(_trace_row(node, "passed", "C_Sign")) + "\n").encode("utf-8"),
    ]
    log = tmp_path / "report.jsonl"
    log.write_bytes(b"".join(lines))
    counts = _counts_from_report_jsonl(log)
    assert counts is not None
    assert counts["C_Digest"]["failed"] == 1
    assert counts["C_Sign"]["passed"] == 1
    assert counts["C_Sign"]["failed"] == 0


def test_y1_1_no_marker_stream_keeps_merged_verdict(tmp_path: Path) -> None:
    # Control: with no framing boundary at all, the historical merged
    # verdict still applies (the failure carries within the segment).
    from pkcs11_check.compliance_report import _counts_from_report_jsonl

    node = "test_x.py::test_a"
    text = (
        json.dumps(_trace_row(node, "failed", "C_Digest"))
        + "\n"
        + json.dumps(_trace_row(node, "passed", "C_Sign"))
        + "\n"
    )
    log = tmp_path / "report.jsonl"
    log.write_text(text, encoding="utf-8")
    counts = _counts_from_report_jsonl(log)
    assert counts is not None
    assert counts["C_Sign"]["failed"] == 1


@pytest.mark.parametrize("name", [[], {}], ids=["list", "dict"])
def test_x1_17a_unhashable_property_name_skipped_cli(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: Any
) -> None:
    module = _offline_module(tmp_path, monkeypatch)
    node = _SIGN_TARGET + "::test_signs"
    payload = {
        "tool": "pkcs11-check",
        "kind": "test-run",
        "contract_version": "1",
        "summary": {"total": 1, "passed": 1, "incomplete": False},
        "units": [
            {
                "target": _SIGN_TARGET,
                "status": "passed",
                "returncode": 0,
                "duration_s": 0.1,
                "counts": {"passed": 1},
            }
        ],
    }
    summary = tmp_path / "results.json"
    summary.write_text(json.dumps(payload), encoding="utf-8")
    (tmp_path / "report.jsonl").write_text(
        json.dumps(
            {
                "$report_type": "TestReport",
                "nodeid": node,
                "when": "call",
                "outcome": "failed",
                "user_properties": [[name, 0]],
            }
        )
        + "\n",
        encoding="utf-8",
    )
    result = _run_cli(module, summary)
    assert result.exit_code == 0, result.output
