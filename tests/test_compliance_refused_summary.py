"""Public CLI handoff: a separately refused summary does not own the earlier run's files."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from unittest.mock import Mock

import pytest

from pkcs11_check.cli import _resume, compliance_cmd, test_cmd
from pkcs11_check.cli.app import app
from pkcs11_check.core import _unit_details, file_runner
from pkcs11_check.core.preflight import CapabilityManifest
from tests._plain_cli_runner import PIPED, PlainCliRunner

_UNIT = "src/pkcs11_check/testcases/test_example.py"
_NODE = _UNIT + "::test_clean"
_OWN_STATUS = "PASS"
_OWN_COUNT = 3
_OWN_NOTE = "only from A"


def _preflight(module: Path, **kw: Any) -> CapabilityManifest:
    kw["output_path"].write_text("{}", encoding="utf-8")
    return CapabilityManifest(
        status="ok",
        module_path=str(module),
        requested_interface=kw["interface"],
        interface_version="3.2",
        slot_index=kw["slot"],
        slot_count=1,
        mechanisms=[],
    )


def _worker(cmd: list[str], **_kw: Any) -> tuple[int, str, str]:
    # FW2: the parent sets PKCS11_CHECK_CLEANUP_EVIDENCE for isolated
    # children and unverifies completion without a valid sidecar; a
    # real child writes intent+outcome at teardown finalize.
    _env = _kw.get("env") or {}
    _cleanup = _env.get("PKCS11_CHECK_CLEANUP_EVIDENCE") if isinstance(_env, dict) else None
    if _cleanup:
        Path(_cleanup).write_text(
            '{"schema":1,"kind":"module_finalize","phase":"intent","seq":1,"pid":4242}\n'
            '{"schema":1,"kind":"module_finalize","phase":"outcome","outcome":"ok","rv":0,"seq":2,"pid":4242}\n',
            encoding="utf-8",
        )
    report = {"$report_type": "TestReport", "nodeid": _NODE, "duration": 0.001, "outcome": "passed"}
    rows = [
        {"$report_type": "SessionStart"},
        {"$report_type": "CollectReport", "nodeid": "", "outcome": "passed"},
        {"$report_type": "CollectReport", "nodeid": _UNIT, "outcome": "passed"},
        {**report, "when": "setup"},
        {**report, "when": "call"},
        {
            **report,
            "when": "teardown",
            "user_properties": [
                ["pkcs11_rv_trace", [{"fn": "C_Digest", "rv": 0}]],
                [
                    "pkcs11_compliance_notes",
                    [
                        {"level": "vendor", "description": "only from A", "nodeid": _NODE},
                    ],
                ],
            ],
        },
        {
            "$report_type": "CoverageReport",
            "function_coverage": {
                "available": 2,
                "called_names": ["C_Digest", "C_GetInfo"],
                "called_counts": {"C_Digest": 1, "C_GetInfo": 3},
                "uncalled_names": [],
                "bootstrap_counts": {},
            },
        },
        {"$report_type": "SessionFinish", "exitstatus": 0},
    ]
    log = Path(cmd[cmd.index("--report-log") + 1])
    log.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    return 0, "", ""


def _read(module: Path, summary: Path) -> tuple[str, int, tuple[str, ...]]:
    result = PIPED.invoke(
        app, ["compliance-report", "--module", str(module), "--results", str(summary)]
    )
    assert result.exit_code == 0, result.output
    report = json.loads(result.stdout)
    functions = report["functions"]
    return (
        functions["C_Digest"]["status"],
        functions["C_GetInfo"]["calls"],
        tuple(note["description"] for note in report["compliance_notes"]),
    )


def _test(module: Path, summary: Path, *, resume: bool) -> None:
    args = [
        "test",
        "--module",
        str(module),
        "--isolation",
        "file",
        "--output",
        "json",
        "--output-file",
        str(summary),
        "--state-file",
        str(module.parent / "state.json"),
        "--ignore-disabled-tests",
    ]
    if resume:
        args.append("--resume")
    result = PlainCliRunner().invoke(app, args)
    assert result.exit_code == (2 if resume else 0), result.output
    if resume:
        assert "different module" in result.output


def _check_owning(module: Path, summary: Path) -> tuple[str, ...]:
    # Registry-insensitive: status and count stay exact, while the artifact
    # note only needs to be present -- generate_report also merges the
    # process-global PROCESS notes, which earlier tests in the same session
    # may have populated. Returns the observed notes as the baseline.
    status, count, notes = _read(module, summary)
    assert status == _OWN_STATUS
    assert count == _OWN_COUNT
    assert _OWN_NOTE in notes
    return notes


def _start(
    tmp: Path, monkeypatch: pytest.MonkeyPatch, filename: str
) -> tuple[Path, Path, Mock, tuple[str, ...]]:
    monkeypatch.chdir(tmp)
    monkeypatch.setattr(test_cmd, "_collect_module_reported_info", lambda *a, **k: None)
    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _preflight)
    monkeypatch.setattr(test_cmd, "discover_pytest_units", lambda *a, **k: [_UNIT])
    # The invented test file is in no installation. These tests are about the module.
    monkeypatch.setattr(_resume, "_of_another_installation", lambda *a: None)
    monkeypatch.setattr(file_runner, "_load_available_mechanisms", lambda *a, **k: None)
    monkeypatch.setattr(_unit_details, "collect_pytest_nodeids", lambda *a, **k: [_NODE])
    monkeypatch.setattr(
        compliance_cmd,
        "_run_isolated",
        lambda *a, **k: {"interface_version": "3.2", "mechanisms": {}},
    )
    child = Mock(side_effect=_worker)
    monkeypatch.setattr(file_runner, "_run_subprocess_tee", child)
    a = tmp / "a.so"
    a.write_text("syntheticA", encoding="utf-8")
    first = tmp / filename
    _test(a, first, resume=False)
    assert child.call_count == 1
    baseline = _check_owning(a, first)
    return a, first, child, baseline


def test_literal_refused_suffix_is_a_valid_ordinary_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _start(tmp_path, monkeypatch, "ordinary.refused.json")


def test_refused_collection_cannot_borrow_previous_provider_results(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    a, first, child, baseline = _start(tmp_path, monkeypatch, "results.json")
    tracked = [
        first,
        tmp_path / "report.jsonl",
        tmp_path / "coverage.json",
        tmp_path / "state.json",
    ]
    saved = [p.read_bytes() for p in tracked]
    b = tmp_path / "b.so"
    b.write_text("syntheticB", encoding="utf-8")
    monkeypatch.setattr(
        test_cmd, "discover_pytest_units", Mock(side_effect=ValueError("collection unavailable"))
    )
    _test(b, first, resume=True)
    assert child.call_count == 1
    assert saved == [p.read_bytes() for p in tracked]
    refused = tmp_path / "results.refused.json"
    data = json.loads(refused.read_text(encoding="utf-8"))
    assert [u["target"] for u in data["units"]] == ["<collection>"]
    assert data["summary"]["incomplete"] is True
    assert data["summary"]["error"] == data["summary"]["total"] == 1
    _check_owning(a, first)

    alone = tmp_path / "separate" / refused.name
    alone.parent.mkdir()
    alone.write_bytes(refused.read_bytes())
    standalone = _read(b, alone)
    assert standalone[0] == "NOT_TESTED"
    assert standalone[1] is None
    assert _OWN_NOTE not in standalone[2]
    assert set(standalone[2]) <= set(baseline)
    assert _read(b, refused) == standalone


_FOREIGN_NODE = "src/pkcs11_check/testcases/test_sign.py::TestRSASignature::test_signs"
_FOREIGN_NOTE = "foreign note"


def _plant_foreign_sidecars(root: Path) -> None:
    (root / "coverage.json").write_text(
        json.dumps(
            {
                "function_coverage": {
                    "called_names": ["C_Sign", "C_GetInfo"],
                    "called_counts": {"C_Sign": 1, "C_GetInfo": 3},
                    "uncalled_names": [],
                }
            }
        ),
        encoding="utf-8",
    )
    record = {
        "$report_type": "TestReport",
        "nodeid": _FOREIGN_NODE,
        "when": "call",
        "outcome": "passed",
        "user_properties": [
            ["pkcs11_rv_trace", [{"fn": "C_Sign", "rv": 0}]],
            [
                "pkcs11_compliance_notes",
                [
                    {
                        "level": "vendor",
                        "description": _FOREIGN_NOTE,
                        "nodeid": _FOREIGN_NODE,
                    }
                ],
            ],
        ],
    }
    (root / "report.jsonl").write_text(json.dumps(record) + "\n", encoding="utf-8")


def _unitless_run(*, with_empty_units: bool) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "tool": "pkcs11-check",
        "kind": "test-run",
        "contract_version": "1",
        "summary": {"total": 0, "incomplete": False},
    }
    if with_empty_units:
        payload["units"] = []
    return payload


def _read_full(module: Path, summary: Path) -> dict[str, Any]:
    result = PIPED.invoke(
        app, ["compliance-report", "--module", str(module), "--results", str(summary)]
    )
    assert result.exit_code == 0, result.output
    loaded: dict[str, Any] = json.loads(result.stdout)
    return loaded


def _offline_module(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    module = tmp_path / "offline.so"
    module.touch()
    monkeypatch.setattr(
        compliance_cmd,
        "_run_isolated",
        lambda *a, **k: {"interface_version": "3.2", "mechanisms": {}},
    )
    return module


def _assert_no_borrowed_sidecars(report: dict[str, Any]) -> None:
    assert report["functions"]["C_Sign"]["status"] == "NOT_TESTED"
    assert report["functions"]["C_Sign"]["tests"] == 0
    assert report["functions"]["C_GetInfo"]["tests"] == 0
    descriptions = [note.get("description") for note in report["compliance_notes"]]
    assert _FOREIGN_NOTE not in descriptions
    assert any(
        entry.get("kind") == "refused_summary_sidecar" for entry in report["artifact_mismatches"]
    )


def test_empty_units_test_run_owns_no_sidecars(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Control: an explicit zero-unit test-run summary refuses a foreign
    # coverage sibling and a foreign trace outright.
    module = _offline_module(tmp_path, monkeypatch)
    summary = tmp_path / "results.json"
    summary.write_text(json.dumps(_unitless_run(with_empty_units=True)), encoding="utf-8")
    _plant_foreign_sidecars(tmp_path)
    _assert_no_borrowed_sidecars(_read_full(module, summary))


def test_omitted_units_test_run_owns_no_sidecars(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Codex S25/S26 round 1 (F4): a test-run summary with omitted units
    # records zero units of evidence, so it owns no fixed-name sidecars
    # exactly like the explicit empty list -- not a passing C_Sign, no
    # C_GetInfo call counts, and no foreign note.
    module = _offline_module(tmp_path, monkeypatch)
    summary = tmp_path / "results.json"
    summary.write_text(json.dumps(_unitless_run(with_empty_units=False)), encoding="utf-8")
    _plant_foreign_sidecars(tmp_path)
    _assert_no_borrowed_sidecars(_read_full(module, summary))


def test_legacy_pytest_shape_without_units_keeps_sidecar_attribution(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Control: legacy pytest results legitimately lack "units" and keep
    # the historical unenforced treatment -- a same-node trace beside
    # them is still attributed.
    module = _offline_module(tmp_path, monkeypatch)
    summary = tmp_path / "legacy.json"
    summary.write_text(
        json.dumps({"tests": [{"nodeid": _FOREIGN_NODE, "outcome": "passed"}]}),
        encoding="utf-8",
    )
    _plant_foreign_sidecars(tmp_path)
    report = _read_full(module, summary)
    assert report["functions"]["C_Sign"]["passed"] == 1
    assert report["functions"]["C_Sign"]["status"] == "PASS"


def test_null_units_direct_owns_no_sidecars(tmp_path: Path) -> None:
    # Codex S77 round 2 (F4): direct generate_report() on units:null must
    # not crash and must refuse foreign sidecars like omitted/empty.
    from pkcs11_check.compliance_report import generate_report

    summary = tmp_path / "results.json"
    payload: dict[str, Any] = {
        "tool": "pkcs11-check",
        "kind": "test-run",
        "contract_version": "1",
        "summary": {"total": 0, "incomplete": False},
        "units": None,
    }
    summary.write_text(json.dumps(payload), encoding="utf-8")
    _plant_foreign_sidecars(tmp_path)
    report = generate_report(
        module_path=str(tmp_path / "offline.so"),
        module_probe={"interface_version": "3.2", "mechanisms": {}},
        test_results_path=summary,
    )
    _assert_no_borrowed_sidecars(report)


def test_null_units_cli_stays_strict(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Pin: the CLI keeps rejecting units:null with a handled exit 2.
    module = _offline_module(tmp_path, monkeypatch)
    summary = tmp_path / "results.json"
    payload: dict[str, Any] = {
        "tool": "pkcs11-check",
        "kind": "test-run",
        "contract_version": "1",
        "summary": {"total": 0, "incomplete": False},
        "units": None,
    }
    summary.write_text(json.dumps(payload), encoding="utf-8")
    result = PlainCliRunner().invoke(
        app, ["compliance-report", "--module", str(module), "--results", str(summary)]
    )
    assert result.exit_code == 2


def _non_list_run(units: Any) -> dict[str, Any]:
    return {
        "tool": "pkcs11-check",
        "kind": "test-run",
        "contract_version": "1",
        "summary": {"total": 0, "incomplete": False},
        "units": units,
    }


@pytest.mark.parametrize("units", [5, "garbage"])
def test_non_list_units_direct_generate_report_raises_value_error(
    tmp_path: Path, units: Any
) -> None:
    # Tier-1 residual: direct generate_report() on a test-run summary whose
    # units is present but not null and not a list must fail loud with a
    # ValueError naming the field and file -- never TypeError/AttributeError
    # (units=5 raised TypeError, units="garbage" raised AttributeError) and
    # never a silent inventory-only report.
    from pkcs11_check.compliance_report import generate_report

    summary = tmp_path / "results.json"
    summary.write_text(json.dumps(_non_list_run(units)), encoding="utf-8")
    with pytest.raises(ValueError, match="units must be a list") as excinfo:
        generate_report(
            module_path=str(tmp_path / "offline.so"),
            module_probe={"interface_version": "3.2", "mechanisms": {}},
            test_results_path=summary,
        )
    assert "units" in str(excinfo.value)
    assert str(summary) in str(excinfo.value)


@pytest.mark.parametrize("units", [5, "garbage"])
def test_non_list_units_parse_raises_value_error(tmp_path: Path, units: Any) -> None:
    # Same choke point via the file-reading entry point: the message names
    # the field and the file.
    from pkcs11_check.compliance_report import _parse_test_results

    summary = tmp_path / "results.json"
    summary.write_text(json.dumps(_non_list_run(units)), encoding="utf-8")
    with pytest.raises(ValueError, match="units must be a list") as excinfo:
        _parse_test_results(summary)
    assert "units" in str(excinfo.value)
    assert str(summary) in str(excinfo.value)


@pytest.mark.parametrize("units", [5, "garbage"])
def test_non_list_units_counts_direct_raises_value_error(units: Any) -> None:
    # Same choke point via the payload entry point: no file is known, so the
    # message names the field only.
    from pkcs11_check.compliance_report import _counts_from_results_data

    with pytest.raises(ValueError, match="units must be a list") as excinfo:
        _counts_from_results_data(_non_list_run(units))
    assert "units" in str(excinfo.value)


def test_null_omitted_empty_units_counts_keep_current_behavior() -> None:
    # Controls: null/omitted/[] keep the lenient direct behavior exactly --
    # zero units of evidence, no raise.
    from pkcs11_check.compliance_report import _counts_from_results_data

    base: dict[str, Any] = {"tool": "pkcs11-check", "kind": "test-run"}
    assert _counts_from_results_data(dict(base)) == {}
    assert _counts_from_results_data({**base, "units": None}) == {}
    assert _counts_from_results_data({**base, "units": []}) == {}


def test_non_mapping_units_are_skipped_like_sibling_consumers() -> None:
    # A units list holding non-mapping rows must not crash: the count
    # projection skips them exactly like _resolve_artifact_association,
    # _unit_diagnostics, and the notes reader do, crediting only the
    # well-formed unit.
    from pkcs11_check.compliance_report import _counts_from_results_data

    counts = _counts_from_results_data(
        {
            "kind": "test-run",
            "units": [
                1,
                "x",
                None,
                {"target": "tests/test_a.py", "status": "passed"},
            ],
        }
    )
    assert counts["test_a"]["passed"] == 1


@pytest.mark.parametrize("units", [5, "garbage"])
def test_non_list_units_cli_stays_handled_exit_2(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, units: Any
) -> None:
    # Pin: the CLI keeps rejecting non-list units with a handled exit 2 via
    # the validator, before report generation ever sees the payload.
    module = _offline_module(tmp_path, monkeypatch)
    summary = tmp_path / "results.json"
    summary.write_text(json.dumps(_non_list_run(units)), encoding="utf-8")
    result = PlainCliRunner().invoke(
        app, ["compliance-report", "--module", str(module), "--results", str(summary)]
    )
    assert result.exit_code == 2


def _junk_only_run() -> dict[str, Any]:
    # Codex R3 (F4): a units list with no well-formed Mapping entry
    # records zero units of evidence -- counting already skips the junk
    # rows, and sidecar ownership must treat the list as empty.
    return {
        "tool": "pkcs11-check",
        "kind": "test-run",
        "contract_version": "1",
        "summary": {"total": 0, "incomplete": False},
        "units": [None, "wrong"],
    }


def test_junk_only_units_cli_owns_no_sidecars(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Codex R3 (F4): units=[null, "wrong"] on a zero-outcome summary must
    # refuse the foreign coverage sibling and trace exactly like
    # omitted/empty units -- no borrowed call counts, no foreign note.
    module = _offline_module(tmp_path, monkeypatch)
    summary = tmp_path / "results.json"
    summary.write_text(json.dumps(_junk_only_run()), encoding="utf-8")
    _plant_foreign_sidecars(tmp_path)
    _assert_no_borrowed_sidecars(_read_full(module, summary))


def test_junk_only_units_direct_owns_no_sidecars(tmp_path: Path) -> None:
    # Codex R3 (F4): same ownership refusal through direct
    # generate_report(), which shares the ownership predicate.
    from pkcs11_check.compliance_report import generate_report

    summary = tmp_path / "results.json"
    summary.write_text(json.dumps(_junk_only_run()), encoding="utf-8")
    _plant_foreign_sidecars(tmp_path)
    report = generate_report(
        module_path=str(tmp_path / "offline.so"),
        module_probe={"interface_version": "3.2", "mechanisms": {}},
        test_results_path=summary,
    )
    _assert_no_borrowed_sidecars(report)


def test_mixed_junk_and_valid_unit_keeps_sidecar_ownership(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Control: a list with at least one well-formed unit keeps current
    # behavior exactly -- the same-node trace beside it is attributed
    # (C_Sign PASS) and no refused-ownership mismatch is recorded.
    module = _offline_module(tmp_path, monkeypatch)
    summary = tmp_path / "results.json"
    payload = _junk_only_run()
    payload["units"] = [
        None,
        "wrong",
        {"target": "src/pkcs11_check/testcases/test_sign.py", "status": "passed"},
    ]
    payload["summary"] = {"total": 1, "passed": 1, "incomplete": False}
    summary.write_text(json.dumps(payload), encoding="utf-8")
    _plant_foreign_sidecars(tmp_path)
    report = _read_full(module, summary)
    assert report["functions"]["C_Sign"]["status"] == "PASS"
    assert report["functions"]["C_Sign"]["passed"] == 1
    assert not any(
        entry.get("kind") == "refused_summary_sidecar" for entry in report["artifact_mismatches"]
    )


def _contentless_run(units: list[Any]) -> dict[str, Any]:
    # Tier-1 residual: a units list whose Mapping entries carry no
    # remembered evidence -- no target file base, no tests nodeids, no
    # compliance_notes nodeids. Counting already skips these rows, and
    # sidecar ownership must treat the list as empty, exactly like junk.
    return {
        "tool": "pkcs11-check",
        "kind": "test-run",
        "contract_version": "1",
        "summary": {"total": 0, "incomplete": False},
        "units": units,
    }


_CONTENTLESS_UNITS: list[Any] = [
    [{}],
    [{"foo": 1}],
    [{"target": ""}],
    [{"status": "passed"}],
    [{}, None],
]

_CONTENTLESS_IDS = [
    "empty-mapping",
    "unknown-keys-only",
    "empty-target",
    "status-only",
    "contentless-plus-junk",
]


@pytest.mark.parametrize("units", _CONTENTLESS_UNITS, ids=_CONTENTLESS_IDS)
def test_contentless_mapping_units_cli_own_no_sidecars(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, units: list[Any]
) -> None:
    # Each contentless shape refuses the foreign coverage sibling and
    # trace exactly like omitted/empty/junk units -- no borrowed call
    # counts, no foreign note.
    module = _offline_module(tmp_path, monkeypatch)
    summary = tmp_path / "results.json"
    summary.write_text(json.dumps(_contentless_run(units)), encoding="utf-8")
    _plant_foreign_sidecars(tmp_path)
    _assert_no_borrowed_sidecars(_read_full(module, summary))


@pytest.mark.parametrize("units", _CONTENTLESS_UNITS, ids=_CONTENTLESS_IDS)
def test_contentless_mapping_units_direct_own_no_sidecars(tmp_path: Path, units: list[Any]) -> None:
    # Same ownership refusal through direct generate_report(), which
    # shares the ownership predicate.
    from pkcs11_check.compliance_report import generate_report

    summary = tmp_path / "results.json"
    summary.write_text(json.dumps(_contentless_run(units)), encoding="utf-8")
    _plant_foreign_sidecars(tmp_path)
    report = generate_report(
        module_path=str(tmp_path / "offline.so"),
        module_probe={"interface_version": "3.2", "mechanisms": {}},
        test_results_path=summary,
    )
    _assert_no_borrowed_sidecars(report)


@pytest.mark.parametrize("units", _CONTENTLESS_UNITS, ids=_CONTENTLESS_IDS)
def test_contentless_mapping_units_count_no_outcomes(units: list[Any]) -> None:
    # Premise pin: counting skips contentless mappings (no target file
    # base), so the ownership refusal below matches zero counted evidence.
    from pkcs11_check.compliance_report import _counts_from_results_data

    assert _counts_from_results_data(_contentless_run(units)) == {}


def test_contentless_plus_target_unit_keeps_sidecar_ownership(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Control: one target-bearing unit beside contentless rows keeps
    # current behavior exactly -- the same-file trace is attributed
    # (C_Sign PASS) and no refused-ownership mismatch is recorded.
    module = _offline_module(tmp_path, monkeypatch)
    summary = tmp_path / "results.json"
    payload = _contentless_run([{}, {"foo": 1}])
    payload["units"].append(
        {"target": "src/pkcs11_check/testcases/test_sign.py", "status": "passed"}
    )
    payload["summary"] = {"total": 1, "passed": 1, "incomplete": False}
    summary.write_text(json.dumps(payload), encoding="utf-8")
    _plant_foreign_sidecars(tmp_path)
    report = _read_full(module, summary)
    assert report["functions"]["C_Sign"]["status"] == "PASS"
    assert report["functions"]["C_Sign"]["passed"] == 1
    assert not any(
        entry.get("kind") == "refused_summary_sidecar" for entry in report["artifact_mismatches"]
    )


def test_tests_nodeid_only_unit_keeps_sidecar_ownership(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Control: a unit with no target but a remembered tests nodeid is
    # evidence-bearing -- the same-node trace stays attributed exactly
    # as today, with no refused-ownership mismatch.
    module = _offline_module(tmp_path, monkeypatch)
    summary = tmp_path / "results.json"
    payload = _contentless_run([{"tests": [{"nodeid": _FOREIGN_NODE, "outcome": "passed"}]}])
    payload["summary"] = {"total": 1, "passed": 1, "incomplete": False}
    summary.write_text(json.dumps(payload), encoding="utf-8")
    _plant_foreign_sidecars(tmp_path)
    report = _read_full(module, summary)
    assert report["functions"]["C_Sign"]["status"] == "PASS"
    assert report["functions"]["C_Sign"]["passed"] == 1
    assert not any(
        entry.get("kind") == "refused_summary_sidecar" for entry in report["artifact_mismatches"]
    )


def _refused_collection_run(units: list[Any]) -> dict[str, Any]:
    # Codex R4 (F4): a refused collection summary is one <collection>
    # unit marked incomplete. Appended junk entries that remember no
    # evidence must not defeat the ownership refusal.
    return {
        "tool": "pkcs11-check",
        "kind": "test-run",
        "contract_version": "1",
        "summary": {"total": 1, "error": 1, "incomplete": True},
        "units": units,
    }


_REFUSED_UNIT: dict[str, Any] = {
    "target": "<collection>",
    "status": "error",
    "counts": {"error": 1},
}

_REFUSED_JUNK_UNITS: list[list[Any]] = [
    [None],
    [{}],
    [{"status": "passed"}],
    [None, {}, {"status": "passed"}],
]

_REFUSED_JUNK_IDS = ["null-entry", "empty-mapping", "status-only", "mixed-junk"]


@pytest.mark.parametrize("junk", _REFUSED_JUNK_UNITS, ids=_REFUSED_JUNK_IDS)
def test_refused_collection_plus_junk_cli_owns_no_sidecars(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, junk: list[Any]
) -> None:
    # Codex R4 (F4): refused <collection> plus appended junk entries
    # (null, {}, status-only) still owns no sidecars on the CLI path --
    # the junk remembers nothing, so every evidence-bearing unit is
    # the refused marker.
    module = _offline_module(tmp_path, monkeypatch)
    summary = tmp_path / "results.json"
    summary.write_text(
        json.dumps(_refused_collection_run([_REFUSED_UNIT, *junk])), encoding="utf-8"
    )
    _plant_foreign_sidecars(tmp_path)
    _assert_no_borrowed_sidecars(_read_full(module, summary))


@pytest.mark.parametrize("junk", _REFUSED_JUNK_UNITS, ids=_REFUSED_JUNK_IDS)
def test_refused_collection_plus_junk_direct_owns_no_sidecars(
    tmp_path: Path, junk: list[Any]
) -> None:
    # Codex R4 (F4): same ownership refusal through direct
    # generate_report(), which shares the ownership predicate.
    from pkcs11_check.compliance_report import generate_report

    summary = tmp_path / "results.json"
    summary.write_text(
        json.dumps(_refused_collection_run([_REFUSED_UNIT, *junk])), encoding="utf-8"
    )
    _plant_foreign_sidecars(tmp_path)
    report = generate_report(
        module_path=str(tmp_path / "offline.so"),
        module_probe={"interface_version": "3.2", "mechanisms": {}},
        test_results_path=summary,
    )
    _assert_no_borrowed_sidecars(report)


def test_refused_collection_plus_real_unit_keeps_sidecar_ownership(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Control: an evidence-bearing real unit beside the refused marker
    # and junk keeps ownership exactly as today -- the same-file trace
    # is attributed (C_Sign PASS) and no refused-ownership mismatch
    # is recorded.
    module = _offline_module(tmp_path, monkeypatch)
    summary = tmp_path / "results.json"
    payload = _refused_collection_run(
        [
            _REFUSED_UNIT,
            None,
            {},
            {"target": "src/pkcs11_check/testcases/test_sign.py", "status": "passed"},
        ]
    )
    summary.write_text(json.dumps(payload), encoding="utf-8")
    _plant_foreign_sidecars(tmp_path)
    report = _read_full(module, summary)
    assert report["functions"]["C_Sign"]["status"] == "PASS"
    assert report["functions"]["C_Sign"]["passed"] == 1
    assert not any(
        entry.get("kind") == "refused_summary_sidecar" for entry in report["artifact_mismatches"]
    )


def test_notes_nodeid_only_unit_keeps_sidecar_ownership(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Control: a unit with no target but a remembered compliance_notes
    # nodeid is evidence-bearing -- ownership is kept exactly as today.
    module = _offline_module(tmp_path, monkeypatch)
    summary = tmp_path / "results.json"
    payload = _contentless_run(
        [
            {
                "compliance_notes": [
                    {
                        "level": "vendor",
                        "description": "own note",
                        "nodeid": _FOREIGN_NODE,
                    }
                ]
            }
        ]
    )
    summary.write_text(json.dumps(payload), encoding="utf-8")
    _plant_foreign_sidecars(tmp_path)
    report = _read_full(module, summary)
    assert report["functions"]["C_Sign"]["status"] == "PASS"
    assert report["functions"]["C_Sign"]["passed"] == 1
    assert not any(
        entry.get("kind") == "refused_summary_sidecar" for entry in report["artifact_mismatches"]
    )
