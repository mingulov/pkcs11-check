"""Tests for the evidence CLI: export / admit / compare (Task E3)."""

from __future__ import annotations

import hashlib
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import threading
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.cli import evidence_cmd
from pkcs11_check.cli.app import app
from pkcs11_check.core.evidence.admit import (
    PredeclaredRoster,
    ShardExpectation,
    admit_lane,
    shard_digest,
)
from pkcs11_check.core.evidence.compare import fingerprint
from pkcs11_check.core.evidence.export import export_ledger, load_ledger
from pkcs11_check.core.evidence.obligations import ObligationInventory
from pkcs11_check.core.evidence.schema import (
    LEDGER_SCHEMA_VERSION,
    LedgerHeader,
    LedgerRow,
    Outcome,
    zero_counters,
)
from tests._plain_cli_runner import PlainCliRunner

NODE_A = "tests/a.py::test_a"
NODE_B = "tests/b.py::test_b"

runner = PlainCliRunner()

IDENTITY = {
    "lane": "soft",
    "lane_os": "linux",
    "lane_arch": "x86_64",
    "framework_sha": "f" * 40,
    "p11lab_sha": "p" * 40,
    "image_digest": "img",
    "corpus_hash": "c",
    "disabled_hash": "d",
    "shard_id": "s0",
}


def _report(
    nodeid: str,
    when: str = "call",
    outcome: str = "passed",
    **extra: Any,
) -> dict[str, Any]:
    record: dict[str, Any] = {
        "$report_type": "TestReport",
        "nodeid": nodeid,
        "when": when,
        "outcome": outcome,
        "duration": 0.012,
        "user_properties": [],
    }
    record.update(extra)
    return record


def _classification_fields(**overrides: Any) -> dict[str, Any]:
    fields: dict[str, Any] = {
        "reason": "wrong_result",
        "outcome": "fail",
        "severity": "CRITICAL",
        "kind": "crypto",
        "label": "",
        "summary": "",
        "operation": None,
        "mechanism": "CKM_AES_CBC",
        "expected_ckr": ["CKR_OK"],
        "actual_ckr": "CKR_DATA_INVALID",
        "spec_ref": "",
        "source": None,
        "vector_id": None,
        "params": None,
        "detail": {"termination": "clean"},
        "schema": 1,
    }
    fields.update(overrides)
    return fields


def _classified(record: dict[str, Any], **fields: Any) -> dict[str, Any]:
    record["user_properties"] = [("pkcs11_classification", [_classification_fields(**fields)])]
    return record


def _framed(*records: Any) -> list[Any]:
    return [
        {"$report_type": "SessionStart"},
        *records,
        {"$report_type": "SessionFinish", "exitstatus": 0},
    ]


def _write_report(path: Path, records: list[Any], extra_lines: list[str] | None = None) -> Path:
    lines = [json.dumps(record) for record in records]
    lines.extend(extra_lines or [])
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def _write_ledger(path: Path, records: list[Any]) -> tuple[LedgerHeader, list[LedgerRow]]:
    sink = io.StringIO()
    export_ledger(records, IDENTITY, sink)
    path.write_text(sink.getvalue(), encoding="utf-8")
    return load_ledger(path)


def _roster_doc(header_rows: tuple[LedgerHeader, list[LedgerRow]]) -> dict[str, Any]:
    _, rows = header_rows
    groups: dict[str, list[LedgerRow]] = {}
    for row in rows:
        groups.setdefault(row.shard_id, []).append(row)
    return {
        "lane": "soft",
        "shards": {
            shard: {"records": len(members), "sha256": shard_digest(members)}
            for shard, members in groups.items()
        },
    }


def _obligations_doc(header_rows: tuple[LedgerHeader, list[LedgerRow]]) -> dict[str, Any]:
    cases = sorted({row.node_id for row in header_rows[1]})
    return {"catalog": {case: {} for case in cases}, "profile": {"cases": cases}}


# --- evidence-export -------------------------------------------------------


def test_export_happy_path_summary(tmp_path: Path) -> None:
    report = _write_report(
        tmp_path / "report.jsonl",
        _framed(_report(NODE_A), _classified(_report(NODE_B, outcome="failed"))),
    )
    ledger = tmp_path / "ledger.jsonl"
    result = runner.invoke(
        app,
        [
            "evidence-export",
            str(report),
            str(ledger),
            "--lane",
            "soft",
            "--lane-os",
            "linux",
            "--lane-arch",
            "x86_64",
            "--framework-sha",
            "f" * 40,
            "--p11lab-sha",
            "p" * 40,
            "--image-digest",
            "img",
            "--corpus-hash",
            "c",
            "--disabled-hash",
            "d",
        ],
    )
    assert result.exit_code == 0, result.output
    assert "soft" in result.output
    header, rows = load_ledger(ledger)
    assert len(rows) == 2
    assert header.malformed_lines == 0
    assert header.counters["incomplete"] == 0


def test_export_json_shape(tmp_path: Path) -> None:
    report = _write_report(tmp_path / "report.jsonl", _framed(_report(NODE_A)))
    ledger = tmp_path / "ledger.jsonl"
    result = runner.invoke(
        app,
        ["evidence-export", str(report), str(ledger), "--lane", "soft", "--output", "json"],
    )
    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert payload["header"]["record"] == "header"
    assert payload["header"]["lane"] == "soft"
    assert payload["rows"] == 1
    assert payload["header"]["counters"]["passed"] == 1


def test_export_measures_raw_stream_identity(tmp_path: Path) -> None:
    report = _write_report(tmp_path / "report.jsonl", _framed(_report(NODE_A)))
    ledger = tmp_path / "ledger.jsonl"
    result = runner.invoke(app, ["evidence-export", str(report), str(ledger), "--lane", "soft"])
    assert result.exit_code == 0, result.output
    raw = report.read_bytes()
    header, _ = load_ledger(ledger)
    assert header.raw_stream_bytes == len(raw)
    assert header.raw_stream_sha256 == hashlib.sha256(raw).hexdigest()
    assert header.planned_count == 0


def test_export_invalid_lines_counted_and_red(tmp_path: Path) -> None:
    """R16 wiring proof: reader-invalid lines land in malformed_lines via the CLI."""
    report = _write_report(
        tmp_path / "report.jsonl",
        _framed(_report(NODE_A)),
        extra_lines=["{not json", "[1, 2]"],
    )
    ledger = tmp_path / "ledger.jsonl"
    result = runner.invoke(
        app,
        ["evidence-export", str(report), str(ledger), "--lane", "soft", "--output", "json"],
    )
    assert result.exit_code == 1, result.output
    payload = json.loads(result.stdout)
    assert payload["header"]["malformed_lines"] == 2
    header, _ = load_ledger(ledger)
    assert header.malformed_lines == 2


def test_export_missing_report_exit_2(tmp_path: Path) -> None:
    result = runner.invoke(
        app,
        ["evidence-export", str(tmp_path / "absent.jsonl"), str(tmp_path / "out.jsonl")],
    )
    assert result.exit_code == 2


def test_export_unknown_output_exit_2(tmp_path: Path) -> None:
    report = _write_report(tmp_path / "report.jsonl", _framed(_report(NODE_A)))
    result = runner.invoke(
        app,
        [
            "evidence-export",
            str(report),
            str(tmp_path / "out.jsonl"),
            "--output",
            "yaml",
        ],
    )
    assert result.exit_code == 2


# --- evidence-admit --------------------------------------------------------


def _admit_files(tmp_path: Path) -> tuple[Path, Path, Path]:
    pair = _write_ledger(
        tmp_path / "ledger.jsonl",
        _framed(_report(NODE_A), _classified(_report(NODE_B, outcome="failed"))),
    )
    roster = tmp_path / "roster.json"
    roster.write_text(json.dumps(_roster_doc(pair)), encoding="utf-8")
    obligations = tmp_path / "obligations.json"
    obligations.write_text(json.dumps(_obligations_doc(pair)), encoding="utf-8")
    return tmp_path / "ledger.jsonl", roster, obligations


def test_admit_happy_path_summary(tmp_path: Path) -> None:
    ledger, roster, obligations = _admit_files(tmp_path)
    result = runner.invoke(
        app,
        [
            "evidence-admit",
            str(ledger),
            "--roster",
            str(roster),
            "--obligations",
            str(obligations),
        ],
    )
    assert result.exit_code == 0, result.output
    assert "admitted" in result.output.lower()


def test_admit_json_shape(tmp_path: Path) -> None:
    ledger, roster, obligations = _admit_files(tmp_path)
    result = runner.invoke(
        app,
        [
            "evidence-admit",
            str(ledger),
            "--roster",
            str(roster),
            "--obligations",
            str(obligations),
            "--output",
            "json",
        ],
    )
    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert payload == {"admitted": True, "failures": [], "warnings": []}


def test_admit_roster_mismatch_exit_1(tmp_path: Path) -> None:
    ledger, roster, obligations = _admit_files(tmp_path)
    doc = json.loads(roster.read_text(encoding="utf-8"))
    doc["shards"]["s0"]["sha256"] = "0" * 64
    roster.write_text(json.dumps(doc), encoding="utf-8")
    result = runner.invoke(
        app,
        [
            "evidence-admit",
            str(ledger),
            "--roster",
            str(roster),
            "--obligations",
            str(obligations),
        ],
    )
    assert result.exit_code == 1, result.output
    assert "roster_complete" in result.output


def test_admit_malformed_ledger_exit_1(tmp_path: Path) -> None:
    ledger, roster, obligations = _admit_files(tmp_path)
    with ledger.open("a", encoding="utf-8") as handle:
        handle.write("{not a ledger row}\n")
    result = runner.invoke(
        app,
        [
            "evidence-admit",
            str(ledger),
            "--roster",
            str(roster),
            "--obligations",
            str(obligations),
        ],
    )
    assert result.exit_code == 1, result.output


def test_admit_missing_ledger_exit_2(tmp_path: Path) -> None:
    _, roster, obligations = _admit_files(tmp_path)
    result = runner.invoke(
        app,
        [
            "evidence-admit",
            str(tmp_path / "absent.jsonl"),
            "--roster",
            str(roster),
            "--obligations",
            str(obligations),
        ],
    )
    assert result.exit_code == 2


def test_admit_bad_roster_json_exit_2(tmp_path: Path) -> None:
    ledger, roster, obligations = _admit_files(tmp_path)
    roster.write_text("{not json", encoding="utf-8")
    result = runner.invoke(
        app,
        [
            "evidence-admit",
            str(ledger),
            "--roster",
            str(roster),
            "--obligations",
            str(obligations),
        ],
    )
    assert result.exit_code == 2


def test_admit_unknown_obligation_case_exit_2(tmp_path: Path) -> None:
    ledger, roster, obligations = _admit_files(tmp_path)
    doc = json.loads(obligations.read_text(encoding="utf-8"))
    doc["profile"]["cases"].append("tests/ghost.py::test_missing")
    obligations.write_text(json.dumps(doc), encoding="utf-8")
    result = runner.invoke(
        app,
        [
            "evidence-admit",
            str(ledger),
            "--roster",
            str(roster),
            "--obligations",
            str(obligations),
        ],
    )
    assert result.exit_code == 2


# --- evidence-compare ------------------------------------------------------


def _compare_ledgers(tmp_path: Path) -> tuple[Path, Path]:
    base = tmp_path / "base.jsonl"
    _write_ledger(
        base,
        _framed(
            _classified(_report(NODE_A, outcome="failed")),
            _report(NODE_B, outcome="passed"),
        ),
    )
    cand = tmp_path / "cand.jsonl"
    _write_ledger(
        cand,
        _framed(
            _report(NODE_A, outcome="passed"),
            _classified(_report(NODE_B, outcome="failed")),
        ),
    )
    return base, cand


def test_compare_green_exit_0(tmp_path: Path) -> None:
    base, _ = _compare_ledgers(tmp_path)
    result = runner.invoke(app, ["evidence-compare", str(base), str(base)])
    assert result.exit_code == 0, result.output


def test_compare_regression_exit_1(tmp_path: Path) -> None:
    base, cand = _compare_ledgers(tmp_path)
    result = runner.invoke(app, ["evidence-compare", str(base), str(cand)])
    assert result.exit_code == 1, result.output
    assert NODE_B in result.output
    assert "failed" in result.output and "passed" in result.output
    assert f"soft/s0/{NODE_B}::call@1" in result.output
    assert "raw:" in result.output


def test_compare_json_shape(tmp_path: Path) -> None:
    base, cand = _compare_ledgers(tmp_path)
    result = runner.invoke(app, ["evidence-compare", str(base), str(cand), "--output", "json"])
    assert result.exit_code == 1, result.output
    payload = json.loads(result.stdout)
    assert payload["counts"] == {
        "compared": 2,
        "regressions": 1,
        "improvements": 1,
        "unstable": 0,
        "deltas_applied": 0,
        "deltas_stale": 0,
    }
    (regression,) = payload["regressions"]
    assert regression["node_id"] == NODE_B
    assert regression["axis"] == "outcome"
    assert regression["old"][0] == "passed"
    assert regression["new"][0] == "failed"
    assert isinstance(regression["old"], list)
    assert payload["unstable"] == []


def test_compare_invalid_deltas_exit_1(tmp_path: Path) -> None:
    base, _ = _compare_ledgers(tmp_path)
    deltas = tmp_path / "deltas.json"
    deltas.write_text(
        json.dumps(
            {
                "version": "ComparisonAdmissionV1",
                "entries": [
                    {
                        "lane": "soft",
                        "case_id": "tests/*",
                        "phase": "call",
                        "old_fp": ["passed", "", "", "", "", "", ""],
                        "new_fp": ["failed", "", "", "", "", "", ""],
                        "reason": "wildcard",
                        "ttl": 1,
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    result = runner.invoke(app, ["evidence-compare", str(base), str(base), "--deltas", str(deltas)])
    assert result.exit_code == 1, result.output


def test_compare_deltas_bad_json_exit_2(tmp_path: Path) -> None:
    base, _ = _compare_ledgers(tmp_path)
    deltas = tmp_path / "deltas.json"
    deltas.write_text("{not json", encoding="utf-8")
    result = runner.invoke(app, ["evidence-compare", str(base), str(base), "--deltas", str(deltas)])
    assert result.exit_code == 2


def test_compare_malformed_ledger_exit_1(tmp_path: Path) -> None:
    base, cand = _compare_ledgers(tmp_path)
    with cand.open("a", encoding="utf-8") as handle:
        handle.write("garbage\n")
    result = runner.invoke(app, ["evidence-compare", str(base), str(cand)])
    assert result.exit_code == 1, result.output


def test_compare_missing_file_exit_2(tmp_path: Path) -> None:
    base, _ = _compare_ledgers(tmp_path)
    result = runner.invoke(app, ["evidence-compare", str(base), str(tmp_path / "absent.jsonl")])
    assert result.exit_code == 2


def test_compare_summary_triage_contract(tmp_path: Path) -> None:
    """Red summaries name case/attempt/phase, dispositions, facets, locator."""
    base, cand = _compare_ledgers(tmp_path)
    result = runner.invoke(app, ["evidence-compare", str(base), str(cand)])
    assert result.exit_code == 1, result.output
    assert "phase=call" in result.output
    assert "passed -> failed" in result.output
    assert "wrong_result" in result.output
    assert "CKR_DATA_INVALID" in result.output
    assert "clean" in result.output  # termination facet
    assert "raw:" in result.output


def test_compare_quorum_min_repeats_flag_rejected(tmp_path: Path) -> None:
    """Deleted surface: the quorum repeats flag is an unknown option (exit 2)."""
    base, cand = _compare_ledgers(tmp_path)
    result = runner.invoke(
        app, ["evidence-compare", str(base), str(cand), "--quorum-min-repeats", "5"]
    )
    assert result.exit_code == 2, result.output
    assert "--quorum-min-repeats" in result.output


def test_compare_quorum_frac_flag_rejected(tmp_path: Path) -> None:
    """Deleted surface: the quorum fraction flag is an unknown option (exit 2)."""
    base, cand = _compare_ledgers(tmp_path)
    result = runner.invoke(app, ["evidence-compare", str(base), str(cand), "--quorum-frac", "0.9"])
    assert result.exit_code == 2, result.output
    assert "--quorum-frac" in result.output


def test_compare_disagreement_gates_red_without_flags(tmp_path: Path) -> None:
    """No-flag pin: attempt disagreement stays fail-closed (exit 1 + unstable)."""
    base_rows = [_hb_row(NODE_A, Outcome.PASSED, attempt=n, attempts_total=3) for n in (1, 2, 3)]
    cand_rows = [
        _hb_row(NODE_A, Outcome.PASSED, attempt=1, attempts_total=3),
        _hb_row(NODE_A, Outcome.PASSED, attempt=2, attempts_total=3),
        _hb_row(NODE_A, Outcome.FAILED, attempt=3, attempts_total=3, reason="wrong_result"),
    ]
    base = tmp_path / "base.jsonl"
    _write_hb_ledger(base, _hb_header(base_rows), base_rows)
    cand = tmp_path / "cand.jsonl"
    _write_hb_ledger(cand, _hb_header(cand_rows), cand_rows)
    result = runner.invoke(app, ["evidence-compare", str(base), str(cand), "--output", "json"])
    assert result.exit_code == 1, result.output
    payload = json.loads(result.stdout)
    assert payload["unstable"] == [f"{NODE_A}::call:attempts"]
    assert payload["counts"] == {
        "compared": 1,
        "regressions": 0,
        "improvements": 0,
        "unstable": 1,
        "deltas_applied": 0,
        "deltas_stale": 0,
    }
    assert payload["regressions"] == []


# --- fix round 1 helpers: hand-built ledgers ---------------------------------


def _hb_row(
    node_id: str,
    outcome: Outcome,
    attempt: int = 1,
    attempts_total: int = 1,
    phase: str = "call",
    shard_id: str = "s0",
    reason: str = "",
    ckr_expected: str = "",
    ckr_actual: str = "",
    termination: str = "",
) -> LedgerRow:
    return LedgerRow(
        node_id=node_id,
        phase=phase,
        attempt=attempt,
        attempts_total=attempts_total,
        shard_id=shard_id,
        outcome=outcome,
        duration_ms=1,
        reason=reason,
        class_reason="",
        category="",
        ckr_expected=ckr_expected,
        ckr_actual=ckr_actual,
        mechanism="",
        stimulus_rev="",
        oracle_rev="",
        reach="",
        effect="",
        cleanup="",
        termination=termination,
        flags=[],
    )


def _hb_header(
    rows: list[LedgerRow],
    lane: str = "soft",
    raw_sha: str = "0" * 64,
    incomplete: int = 0,
    malformed_lines: int = 0,
    framework_sha: str = "f" * 40,
) -> LedgerHeader:
    counters = zero_counters()
    for row in rows:
        counters[row.outcome.value] += 1
    counters["incomplete"] = incomplete
    return LedgerHeader(
        schema_v=LEDGER_SCHEMA_VERSION,
        lane=lane,
        lane_os="linux",
        lane_arch="x86_64",
        framework_sha=framework_sha,
        p11lab_sha="p" * 40,
        image_digest="img",
        corpus_hash="c",
        disabled_hash="d",
        planned_collection_hash="p",
        planned_count=len(rows),
        raw_stream_bytes=0,
        raw_stream_sha256=raw_sha,
        malformed_lines=malformed_lines,
        counters=counters,
        created_by="pkcs11-check",
    )


def _write_hb_ledger(path: Path, header: LedgerHeader, rows: list[LedgerRow]) -> None:
    lines = [json.dumps(header.to_record(), sort_keys=True)]
    lines.extend(json.dumps(row.to_record(), sort_keys=True) for row in rows)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _write_admit_files(
    tmp_path: Path, header: LedgerHeader, rows: list[LedgerRow]
) -> tuple[Path, Path, Path]:
    ledger = tmp_path / "ledger.jsonl"
    _write_hb_ledger(ledger, header, rows)
    roster = tmp_path / "roster.json"
    roster.write_text(json.dumps(_roster_doc((header, rows))), encoding="utf-8")
    obligations = tmp_path / "obligations.json"
    obligations.write_text(json.dumps(_obligations_doc((header, rows))), encoding="utf-8")
    return ledger, roster, obligations


def _invoke_admit(ledger: Path, roster: Path, obligations: Path) -> Any:
    return runner.invoke(
        app,
        [
            "evidence-admit",
            str(ledger),
            "--roster",
            str(roster),
            "--obligations",
            str(obligations),
        ],
    )


def _clean_hb_lane() -> tuple[LedgerHeader, list[LedgerRow]]:
    rows = [
        _hb_row(
            NODE_A,
            Outcome.FAILED,
            reason="wrong_result",
            ckr_expected="CKR_OK",
            ckr_actual="CKR_DATA_INVALID",
            termination="clean",
        ),
        _hb_row(NODE_B, Outcome.PASSED),
    ]
    return _hb_header(rows), rows


def _roster_for(rows: list[LedgerRow]) -> PredeclaredRoster:
    groups: dict[str, list[LedgerRow]] = {}
    for row in rows:
        groups.setdefault(row.shard_id, []).append(row)
    return PredeclaredRoster(
        lane="soft",
        shards={
            shard: ShardExpectation(records=len(members), sha256=shard_digest(members))
            for shard, members in groups.items()
        },
    )


def _inventory_for(rows: list[LedgerRow]) -> ObligationInventory:
    return ObligationInventory(members=frozenset(row.node_id for row in rows))


# --- fix round 1: F1 covered instability via CLI ------------------------------


def test_compare_delta_covered_instability_is_gate_red(tmp_path: Path) -> None:
    """F1 probe (a) via CLI: [fail x3] vs [pass,pass,fail] + delta -> exit 1."""
    base_rows = [
        _hb_row(NODE_A, Outcome.FAILED, attempt=n, attempts_total=3, reason="wrong_result")
        for n in (1, 2, 3)
    ]
    cand_rows = [
        _hb_row(NODE_A, Outcome.PASSED, attempt=1, attempts_total=3),
        _hb_row(NODE_A, Outcome.PASSED, attempt=2, attempts_total=3),
        _hb_row(NODE_A, Outcome.FAILED, attempt=3, attempts_total=3, reason="bad_signature"),
    ]
    base = tmp_path / "base.jsonl"
    _write_hb_ledger(base, _hb_header(base_rows), base_rows)
    cand = tmp_path / "cand.jsonl"
    _write_hb_ledger(cand, _hb_header(cand_rows), cand_rows)
    deltas = tmp_path / "deltas.json"
    deltas.write_text(
        json.dumps(
            {
                "version": "ComparisonAdmissionV1",
                "entries": [
                    {
                        "lane": "soft",
                        "case_id": NODE_A,
                        "phase": "call",
                        "old_fp": list(fingerprint(base_rows[0])),
                        "new_fp": list(fingerprint(cand_rows[2])),
                        "reason": "oracle fix rotates the failure reason",
                        "ttl": 1,
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    result = runner.invoke(app, ["evidence-compare", str(base), str(cand), "--deltas", str(deltas)])
    assert result.exit_code == 1, result.output
    assert "unstable" in result.output


# --- fix round 1: F2 exit classification --------------------------------------


def test_compare_malformed_file_named_unreadable_is_gate_red(tmp_path: Path) -> None:
    """F2: a filename containing 'unreadable' must not reclassify malformed evidence."""
    base, _ = _compare_ledgers(tmp_path)
    bad = tmp_path / "unreadable-ledger.jsonl"
    bad.write_text("{not valid json\n", encoding="utf-8")
    result = runner.invoke(app, ["evidence-compare", str(base), str(bad)])
    assert result.exit_code == 1, result.output


def test_compare_row_outcome_unreadable_is_gate_red(tmp_path: Path) -> None:
    """F2: a row outcome literally 'unreadable' is malformed evidence (1), not infra."""
    base, _ = _compare_ledgers(tmp_path)
    lines = base.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 3
    lines[1] = lines[1].replace('"outcome": "failed"', '"outcome": "unreadable"')
    cand = tmp_path / "cand.jsonl"
    cand.write_text("\n".join(lines) + "\n", encoding="utf-8")
    result = runner.invoke(app, ["evidence-compare", str(base), str(cand)])
    assert result.exit_code == 1, result.output


def test_compare_invalid_utf8_deltas_sidecar_exit_2(tmp_path: Path) -> None:
    """F2: undecodable JSON sidecar bytes are unparseable-JSON usage error (2)."""
    base, _ = _compare_ledgers(tmp_path)
    deltas = tmp_path / "deltas.json"
    deltas.write_bytes(b'{"version": "\xff\xfe broken"\n')
    result = runner.invoke(app, ["evidence-compare", str(base), str(base), "--deltas", str(deltas)])
    assert result.exit_code == 2, result.output
    assert "UTF-8" in result.output


def test_compare_unreadable_ledger_file_exit_2(tmp_path: Path) -> None:
    """F2: a genuinely unreadable ledger file is infra (2) via the open-probe."""
    base, _ = _compare_ledgers(tmp_path)
    locked = tmp_path / "locked.jsonl"
    locked.write_bytes(base.read_bytes())
    locked.chmod(0o000)
    try:
        try:
            with locked.open("rb"):
                pass
        except OSError:
            pass
        else:
            pytest.skip("file readable despite chmod 000 (running as root?)")
        result = runner.invoke(app, ["evidence-compare", str(base), str(locked)])
        assert result.exit_code == 2, result.output
    finally:
        locked.chmod(0o644)


# --- fix round 1: F3 side-aware locators --------------------------------------


def test_compare_removed_row_locator_uses_baseline_sha(tmp_path: Path) -> None:
    """F3 probe: a removed row exists only in the baseline artifact (aaaa)."""
    base_rows = [
        _hb_row(NODE_A, Outcome.FAILED, reason="wrong_result"),
        _hb_row(NODE_B, Outcome.PASSED),
    ]
    cand_rows = [_hb_row(NODE_B, Outcome.PASSED)]
    base = tmp_path / "base.jsonl"
    _write_hb_ledger(base, _hb_header(base_rows, raw_sha="a" * 64), base_rows)
    cand = tmp_path / "cand.jsonl"
    _write_hb_ledger(cand, _hb_header(cand_rows, raw_sha="b" * 64), cand_rows)
    result = runner.invoke(app, ["evidence-compare", str(base), str(cand)])
    assert result.exit_code == 1, result.output
    assert f"{NODE_A}::call@1 raw:{'a' * 12}" in result.output


def test_compare_added_row_locator_uses_candidate_sha(tmp_path: Path) -> None:
    """F3 mirror: an added row exists only in the candidate artifact (bbbb)."""
    base_rows = [_hb_row(NODE_B, Outcome.PASSED)]
    cand_rows = [
        _hb_row(NODE_A, Outcome.FAILED, reason="wrong_result"),
        _hb_row(NODE_B, Outcome.PASSED),
    ]
    base = tmp_path / "base.jsonl"
    _write_hb_ledger(base, _hb_header(base_rows, raw_sha="a" * 64), base_rows)
    cand = tmp_path / "cand.jsonl"
    _write_hb_ledger(cand, _hb_header(cand_rows, raw_sha="b" * 64), cand_rows)
    result = runner.invoke(app, ["evidence-compare", str(base), str(cand)])
    assert result.exit_code == 1, result.output
    assert f"{NODE_A}::call@1 raw:{'b' * 12}" in result.output


# --- fix round 1: F4 admit per-row triage (one test per predicate class) ------


def test_admit_roster_mismatch_renders_implicated_rows(tmp_path: Path) -> None:
    """F4/roster_complete: digest mismatch renders the shard's rows + locators."""
    header, rows = _clean_hb_lane()
    ledger, roster, obligations = _write_admit_files(tmp_path, header, rows)
    doc = json.loads(roster.read_text(encoding="utf-8"))
    doc["shards"]["s0"]["sha256"] = "0" * 64
    roster.write_text(json.dumps(doc), encoding="utf-8")
    result = _invoke_admit(ledger, roster, obligations)
    assert result.exit_code == 1, result.output
    assert "roster_complete" in result.output
    assert "wrong_result" in result.output
    assert "CKR_OK/CKR_DATA_INVALID" in result.output
    assert f"soft/s0/{NODE_A}::call@1 raw:" in result.output


def test_admit_roster_missing_shard_reports_zero_rows(tmp_path: Path) -> None:
    """F4/roster_complete: a shard missing from rows reports '0 rows present'."""
    header, rows = _clean_hb_lane()
    ledger, roster, obligations = _write_admit_files(tmp_path, header, rows)
    doc = json.loads(roster.read_text(encoding="utf-8"))
    doc["shards"]["sx"] = {"records": 1, "sha256": "0" * 64}
    roster.write_text(json.dumps(doc), encoding="utf-8")
    result = _invoke_admit(ledger, roster, obligations)
    assert result.exit_code == 1, result.output
    assert "missing from rows" in result.output
    assert "0 rows present" in result.output
    assert "raw:" in result.output


def test_admit_zero_malformed_renders_header_note_and_facts(tmp_path: Path) -> None:
    """F4/zero_malformed: header-level failure renders a no-rows note + facts."""
    _, rows = _clean_hb_lane()
    header = _hb_header(rows, malformed_lines=3)
    ledger, roster, obligations = _write_admit_files(tmp_path, header, rows)
    result = _invoke_admit(ledger, roster, obligations)
    assert result.exit_code == 1, result.output
    assert "zero_malformed" in result.output
    assert "no implicated rows" in result.output
    assert "malformed_lines=3" in result.output
    assert "raw:" in result.output


def test_admit_typed_fields_renders_indexed_rows() -> None:
    """F4/typed_fields: genuine E2 'row N' shapes resolve to rows + locators."""
    header, rows = _clean_hb_lane()
    bad = [replace(rows[0], attempt="1"), *rows[1:]]
    verdict = admit_lane(header, bad, _roster_for(rows), _inventory_for(rows))
    assert not verdict.admitted
    (failure,) = [item for item in verdict.failures if item.startswith("typed_fields")]
    lines = evidence_cmd._admit_failure_lines(failure, header, rows)
    joined = "\n".join(lines)
    assert NODE_A in joined
    assert f"soft/s0/{NODE_A}::call@1 raw:" in joined


def test_admit_typed_fields_out_of_range_index_falls_back() -> None:
    """F4/typed_fields: an unresolvable index renders the raw message only."""
    header, rows = _clean_hb_lane()
    failure = "typed_fields: 1 row(s) with missing/mistyped outcome/node_id/phase/attempt: row 99"
    lines = evidence_cmd._admit_failure_lines(failure, header, rows)
    joined = "\n".join(lines)
    assert failure in joined
    assert "out of range" in joined
    assert "raw:" not in joined


def test_admit_session_framing_renders_bucket_rows(tmp_path: Path) -> None:
    """F4/session_framing: a bucket mismatch renders rows with that outcome."""
    rows = [_hb_row(NODE_A, Outcome.PASSED)]
    header = replace(_hb_header(rows), counters={**_hb_header(rows).counters, "passed": 5})
    ledger, roster, obligations = _write_admit_files(tmp_path, header, rows)
    result = _invoke_admit(ledger, roster, obligations)
    assert result.exit_code == 1, result.output
    assert "session_framing" in result.output
    assert "bucket 'passed'" in result.output
    assert f"soft/s0/{NODE_A}::call@1 raw:" in result.output


def test_admit_occurrence_renders_group_rows(tmp_path: Path) -> None:
    """F4/occurrence_preserved: a broken group renders its member rows + locators."""
    rows = [
        _hb_row(NODE_A, Outcome.PASSED, attempt=1, attempts_total=3),
        _hb_row(NODE_A, Outcome.PASSED, attempt=2, attempts_total=3),
    ]
    header = _hb_header(rows)
    ledger, roster, obligations = _write_admit_files(tmp_path, header, rows)
    result = _invoke_admit(ledger, roster, obligations)
    assert result.exit_code == 1, result.output
    assert "occurrence_preserved" in result.output
    assert f"soft/s0/{NODE_A}::call@1 raw:" in result.output
    assert f"soft/s0/{NODE_A}::call@2 raw:" in result.output


def test_admit_observability_renders_header_note(tmp_path: Path) -> None:
    """F4/observability_complete: header-level failure renders a no-rows note."""
    _, rows = _clean_hb_lane()
    clean = _hb_header(rows)
    header = replace(clean, counters={**clean.counters, "incomplete": 1})
    ledger, roster, obligations = _write_admit_files(tmp_path, header, rows)
    result = _invoke_admit(ledger, roster, obligations)
    assert result.exit_code == 1, result.output
    assert "observability_complete" in result.output
    assert "no implicated rows" in result.output
    assert "incomplete=1" in result.output


def test_admit_provenance_renders_header_note(tmp_path: Path) -> None:
    """F4/provenance_present: header-level failure renders a no-rows note."""
    _, rows = _clean_hb_lane()
    header = replace(_hb_header(rows), framework_sha="")
    ledger, roster, obligations = _write_admit_files(tmp_path, header, rows)
    result = _invoke_admit(ledger, roster, obligations)
    assert result.exit_code == 1, result.output
    assert "provenance_present" in result.output
    assert "no implicated rows" in result.output
    assert "raw:" in result.output


# --- fix round 1: F5 Rich-markup escaping -------------------------------------


@pytest.mark.parametrize("node_id", ["t.py::test_A[red]", "t.py::test_A[bold]"])
def test_compare_summary_preserves_bracketed_case_id(tmp_path: Path, node_id: str) -> None:
    """F5: Rich markup must not eat brackets in evidence-derived IDs."""
    base = tmp_path / "base.jsonl"
    _write_ledger(base, _framed(_report(node_id, outcome="passed")))
    cand = tmp_path / "cand.jsonl"
    _write_ledger(cand, _framed(_classified(_report(node_id, outcome="failed"))))
    result = runner.invoke(app, ["evidence-compare", str(base), str(cand)])
    assert result.exit_code == 1, result.output
    assert node_id in result.output
    assert f"{node_id}::call@1 raw:" in result.output
    as_json = runner.invoke(app, ["evidence-compare", str(base), str(cand), "--output", "json"])
    assert as_json.exit_code == 1, as_json.output
    payload = json.loads(as_json.stdout)
    assert payload["regressions"][0]["node_id"] == node_id


# --- fix round 1: F6 JSON error envelope --------------------------------------


def test_compare_malformed_ledger_json_envelope(tmp_path: Path) -> None:
    """F6: malformed ledger + --output json -> parseable error envelope, exit 1."""
    base, _ = _compare_ledgers(tmp_path)
    bad = tmp_path / "bad.jsonl"
    bad.write_text("garbage\n", encoding="utf-8")
    result = runner.invoke(app, ["evidence-compare", str(base), str(bad), "--output", "json"])
    assert result.exit_code == 1, result.output
    payload = json.loads(result.stdout)
    assert payload["status"] == "error"
    assert isinstance(payload["errors"], list) and payload["errors"]


def test_compare_invalid_delta_version_json_envelope(tmp_path: Path) -> None:
    """F6: invalid delta version + --output json -> parseable envelope, exit 1."""
    base, _ = _compare_ledgers(tmp_path)
    deltas = tmp_path / "deltas.json"
    deltas.write_text(json.dumps({"version": "Bogus", "entries": []}), encoding="utf-8")
    result = runner.invoke(
        app, ["evidence-compare", str(base), str(base), "--deltas", str(deltas), "--output", "json"]
    )
    assert result.exit_code == 1, result.output
    payload = json.loads(result.stdout)
    assert payload["status"] == "error"
    assert isinstance(payload["errors"], list) and payload["errors"]


def test_compare_missing_delta_fields_json_envelope(tmp_path: Path) -> None:
    """F6: missing delta fields + --output json -> parseable envelope, exit 1."""
    base, _ = _compare_ledgers(tmp_path)
    deltas = tmp_path / "deltas.json"
    deltas.write_text(
        json.dumps({"version": "ComparisonAdmissionV1", "entries": [{"lane": "soft"}]}),
        encoding="utf-8",
    )
    result = runner.invoke(
        app, ["evidence-compare", str(base), str(base), "--deltas", str(deltas), "--output", "json"]
    )
    assert result.exit_code == 1, result.output
    payload = json.loads(result.stdout)
    assert payload["status"] == "error"
    assert isinstance(payload["errors"], list) and payload["errors"]


# --- fix round 1: strict TTL at the CLI build layer (nit) ---------------------


@pytest.mark.parametrize("ttl", [True, 1.0, 2])
def test_compare_non_unit_ttl_rejected_as_bad_paperwork(tmp_path: Path, ttl: Any) -> None:
    """Nit (build layer): ttl true/1.0/2 in delta JSON all gate-red (exit 1)."""
    base = tmp_path / "base.jsonl"
    _write_ledger(
        base, _framed(_classified(_report(NODE_A, outcome="failed"), reason="wrong_result"))
    )
    cand = tmp_path / "cand.jsonl"
    _write_ledger(
        cand, _framed(_classified(_report(NODE_A, outcome="failed"), reason="bad_signature"))
    )
    _, base_rows = load_ledger(base)
    _, cand_rows = load_ledger(cand)
    deltas = tmp_path / "deltas.json"
    deltas.write_text(
        json.dumps(
            {
                "version": "ComparisonAdmissionV1",
                "entries": [
                    {
                        "lane": "soft",
                        "case_id": NODE_A,
                        "phase": "call",
                        "old_fp": list(fingerprint(base_rows[0])),
                        "new_fp": list(fingerprint(cand_rows[0])),
                        "reason": "rotation",
                        "ttl": ttl,
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    result = runner.invoke(app, ["evidence-compare", str(base), str(cand), "--deltas", str(deltas)])
    assert result.exit_code == 1, result.output


# --- fix round 2: repr-quote shard/bucket parsing (F4r) -------------------------


def test_admit_double_quoted_shard_renders_implicated_rows(tmp_path: Path) -> None:
    """F4r: shard ID s'0 (E2 double-quoted repr) still renders rows + locators."""
    rows = [
        _hb_row(
            NODE_A,
            Outcome.FAILED,
            shard_id="s'0",
            reason="wrong_result",
            ckr_expected="CKR_OK",
            ckr_actual="CKR_DATA_INVALID",
            termination="clean",
        ),
        _hb_row(NODE_B, Outcome.PASSED, shard_id="s'0"),
    ]
    header = _hb_header(rows)
    ledger, roster, obligations = _write_admit_files(tmp_path, header, rows)
    doc = json.loads(roster.read_text(encoding="utf-8"))
    doc["shards"]["s'0"]["sha256"] = "0" * 64
    roster.write_text(json.dumps(doc), encoding="utf-8")
    result = _invoke_admit(ledger, roster, obligations)
    assert result.exit_code == 1, result.output
    assert 'shard "s\'0" digest mismatch' in result.output
    assert "unparseable" not in result.output
    assert "wrong_result" in result.output
    assert f"soft/s'0/{NODE_A}::call@1 raw:" in result.output


def test_admit_double_quoted_bucket_parses() -> None:
    """F4r audit: a double-quoted bucket repr parses (no 'unparseable' note).

    Pinned at the parser level: a quoted bucket cannot survive ledger load
    (``from_record`` drops unknown counter keys), so the genuine E2 message
    is produced in-memory and fed to ``_admit_failure_lines`` directly.
    """
    header, rows = _clean_hb_lane()
    quoted = replace(header, counters={**header.counters, "b'x": 1})
    verdict = admit_lane(quoted, rows, _roster_for(rows), _inventory_for(rows))
    assert not verdict.admitted
    (failure,) = [item for item in verdict.failures if item.startswith("session_framing: bucket")]
    assert failure == 'session_framing: bucket "b\'x" header says 1, rows have 0'
    lines = evidence_cmd._admit_failure_lines(failure, header, rows)
    joined = "\n".join(lines)
    assert "unparseable" not in joined
    assert "b'x" in joined


def test_admit_occurrence_group_with_quote_renders_rows(tmp_path: Path) -> None:
    """F4r audit control: occurrence already literal_evals, quoted IDs render."""
    node = "tests/q.py::test_q'n"
    rows = [
        _hb_row(node, Outcome.PASSED, attempt=1, attempts_total=3),
        _hb_row(node, Outcome.PASSED, attempt=2, attempts_total=3),
    ]
    header = _hb_header(rows)
    ledger, roster, obligations = _write_admit_files(tmp_path, header, rows)
    result = _invoke_admit(ledger, roster, obligations)
    assert result.exit_code == 1, result.output
    assert "occurrence_preserved" in result.output
    assert f"soft/s0/{node}::call@1 raw:" in result.output
    assert f"soft/s0/{node}::call@2 raw:" in result.output


# --- fix round 2: path failures reach the JSON-aware preflight (F6r) ------------


def _assert_error_envelope(result: Any) -> None:
    """Assert an R25 error envelope on stdout (parseable, non-empty errors)."""
    payload = json.loads(result.stdout)
    assert payload["status"] == "error"
    assert isinstance(payload["errors"], list) and payload["errors"]


def _chmod_locked(path: Path) -> bool:
    """chmod-000 `path`; True unless still readable (e.g. running as root)."""
    path.chmod(0o000)
    try:
        with path.open("rb"):
            pass
    except OSError:
        return True
    return False


def _normalized_text(result: Any) -> str:
    """Captured output with every whitespace run collapsed to one space.

    Rich word-wraps summary lines at the console width (80 under CliRunner):
    a multi-word phrase on an unbounded-length line -- e.g. the preflight
    ``{path} not found or unreadable ...`` line -- may be split across output
    lines depending on width and path length. Assertions on such lines must
    use this form so they hold at any width and any tmp-path length.
    """
    return " ".join(result.output.split())


def _compact_text(result: Any) -> str:
    """Captured output with every whitespace character removed.

    Rich folds spaceless long words (tmp paths) mid-word at the console
    width, so collapsing runs to single spaces cannot restore path
    contiguity -- removing every whitespace character does. Compare
    against the likewise-compacted path so the assertion holds at any
    width, any tmp-path length, and even paths containing spaces (fold
    points and real spaces alike vanish on both sides).
    """
    return "".join(result.output.split())


def test_compare_unreadable_candidate_json_envelope_exit_2(tmp_path: Path) -> None:
    """F6r: chmod-000 candidate + --output json -> R25 envelope, exit 2."""
    base, _ = _compare_ledgers(tmp_path)
    locked = tmp_path / "locked.jsonl"
    locked.write_bytes(base.read_bytes())
    try:
        if not _chmod_locked(locked):
            pytest.skip("file readable despite chmod 000 (running as root?)")
        result = runner.invoke(
            app, ["evidence-compare", str(base), str(locked), "--output", "json"]
        )
        assert result.exit_code == 2, result.output
        _assert_error_envelope(result)
    finally:
        locked.chmod(0o644)


def test_compare_missing_file_json_envelope_exit_2(tmp_path: Path) -> None:
    """F6r control: missing candidate + --output json -> R25 envelope, exit 2."""
    base, _ = _compare_ledgers(tmp_path)
    result = runner.invoke(
        app, ["evidence-compare", str(base), str(tmp_path / "absent.jsonl"), "--output", "json"]
    )
    assert result.exit_code == 2, result.output
    _assert_error_envelope(result)


def test_compare_directory_ledger_json_envelope_exit_2(tmp_path: Path) -> None:
    """F6r audit: a directory ledger also reaches the preflight envelope."""
    base, _ = _compare_ledgers(tmp_path)
    result = runner.invoke(app, ["evidence-compare", str(base), str(tmp_path), "--output", "json"])
    assert result.exit_code == 2, result.output
    _assert_error_envelope(result)


def test_compare_unreadable_candidate_summary_prose_exit_2(tmp_path: Path) -> None:
    """F6r: chmod-000 candidate in summary mode -> preflight prose, exit 2."""
    base, _ = _compare_ledgers(tmp_path)
    locked = tmp_path / "locked.jsonl"
    locked.write_bytes(base.read_bytes())
    try:
        if not _chmod_locked(locked):
            pytest.skip("file readable despite chmod 000 (running as root?)")
        result = runner.invoke(app, ["evidence-compare", str(base), str(locked)])
        assert result.exit_code == 2, result.output
        assert "not found or unreadable" in _normalized_text(result)
        assert "Usage:" not in result.output
    finally:
        locked.chmod(0o644)


def test_compare_missing_file_summary_prose_exit_2(tmp_path: Path) -> None:
    """F6r control: missing candidate in summary mode -> preflight prose, exit 2."""
    base, _ = _compare_ledgers(tmp_path)
    result = runner.invoke(app, ["evidence-compare", str(base), str(tmp_path / "absent.jsonl")])
    assert result.exit_code == 2, result.output
    assert "not found or unreadable" in _normalized_text(result)
    assert "Usage:" not in result.output


# Tuned total length of str(missing) in the wrap-forcing test below: raw
# contiguity of "not found or unreadable" fails at width 80 for totals
# 137..156 (swept 1..160); 146 sits mid-band. See the test docstring.
_WRAP_TARGET = 146


def test_compare_missing_file_long_path_wrap_independent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R28: the preflight phrase asserts green on a Rich-wrapped long-path line.

    The missing path is padded so ``str(missing)`` is exactly
    ``_WRAP_TARGET`` chars; at width 80 that puts the wrap split inside
    ``not found or unreadable`` (tuned: raw contiguity fails for total path
    lengths 137..156, target 146 sits mid-band with -9/+10 margin). Width is
    pinned via ``COLUMNS`` (Rich re-reads it per print even under CliRunner,
    verified empirically), and the padded total makes the wrap point identical
    on every machine -- CliRunner is never a tty, so nothing else moves it.
    The test asserts the NORMALIZED form: it passes at any width, and goes
    red if the assertion ever regresses to raw contiguity. (A tmp_path
    containing spaces or exotic OSError text only costs the wrap bite, never
    the pass: normalization holds regardless.)
    """
    monkeypatch.setenv("COLUMNS", "80")
    base, _ = _compare_ledgers(tmp_path)
    padding = _WRAP_TARGET - len(str(tmp_path)) - 2 - len("absent.jsonl")
    if padding < 1:
        pytest.skip("tmp_path too long to pad to the tuned wrap length")
    missing = tmp_path / ("d" * padding) / "absent.jsonl"
    assert len(str(missing)) == _WRAP_TARGET
    result = runner.invoke(app, ["evidence-compare", str(base), str(missing)])
    assert result.exit_code == 2, result.output
    assert "not found or unreadable" in _normalized_text(result)
    assert "Usage:" not in result.output


# --- final fix round F2: FF1 parser hardening + FF4 CLI export --------------------


def _invoke_admit_json(ledger: Path, roster: Path, obligations: Path) -> Any:
    return runner.invoke(
        app,
        [
            "evidence-admit",
            str(ledger),
            "--roster",
            str(roster),
            "--obligations",
            str(obligations),
            "--output",
            "json",
        ],
    )


def test_admit_roster_huge_int_json_envelope_exit_2(tmp_path: Path) -> None:
    """FF1: roster with a 5000-digit int -> exit 2 + R25 envelope, no traceback."""
    ledger, roster, obligations = _admit_files(tmp_path)
    roster.write_text(
        '{"lane": "soft", "shards": {"s0": {"records": ' + "9" * 5000 + ', "sha256": "x"}}}',
        encoding="utf-8",
    )
    result = _invoke_admit_json(ledger, roster, obligations)
    assert result.exit_code == 2, result.output
    _assert_error_envelope(result)
    assert "Traceback" not in result.output
    assert isinstance(result.exception, SystemExit), repr(result.exception)


def test_admit_roster_deep_nesting_json_envelope_exit_2(tmp_path: Path) -> None:
    """FF1: roster with 20000-nested arrays -> exit 2 + R25 envelope, no traceback."""
    ledger, roster, obligations = _admit_files(tmp_path)
    roster.write_text("[" * 20000 + "]" * 20000, encoding="utf-8")
    result = _invoke_admit_json(ledger, roster, obligations)
    assert result.exit_code == 2, result.output
    _assert_error_envelope(result)
    assert "Traceback" not in result.output
    assert isinstance(result.exception, SystemExit), repr(result.exception)


def test_admit_obligations_non_utf8_json_envelope_exit_2(tmp_path: Path) -> None:
    """FF1 pin: 0xff-bytes obligations sidecar -> exit 2 + R25 envelope."""
    ledger, roster, obligations = _admit_files(tmp_path)
    obligations.write_bytes(b'{"catalog": {}, "profile": {"cases": []}}\xff')
    result = _invoke_admit_json(ledger, roster, obligations)
    assert result.exit_code == 2, result.output
    _assert_error_envelope(result)
    assert "Traceback" not in result.output
    assert isinstance(result.exception, SystemExit), repr(result.exception)


def test_export_overflow_durations_cli_exit_0_rows_preserved(tmp_path: Path) -> None:
    """FF4/R34: reviewer probes through the full CLI path -- exit 0, rows kept."""
    report = _write_report(
        tmp_path / "report.jsonl",
        _framed(
            _report(NODE_A, duration=1e308),
            _report(NODE_B, duration=10**400),
        ),
    )
    ledger = tmp_path / "ledger.jsonl"
    result = runner.invoke(app, ["evidence-export", str(report), str(ledger), "--lane", "soft"])
    assert result.exit_code == 0, result.output
    _, rows = load_ledger(ledger)
    assert [row.duration_ms for row in rows] == [0, 0]


def test_compare_ledger_deep_nesting_json_envelope_exit_2(tmp_path: Path) -> None:
    """R36: deeply-nested ledger line -> exit 2 + R25 envelope, no traceback."""
    base, _ = _compare_ledgers(tmp_path)
    header_line = base.read_text(encoding="utf-8").splitlines()[0]
    nested = tmp_path / "nested.jsonl"
    nested.write_text(header_line + "\n" + "[" * 20000 + "]" * 20000 + "\n", encoding="utf-8")
    result = runner.invoke(app, ["evidence-compare", str(base), str(nested), "--output", "json"])
    assert result.exit_code == 2, result.output
    _assert_error_envelope(result)
    assert "Traceback" not in result.output
    assert isinstance(result.exception, SystemExit), repr(result.exception)


def test_compare_ledger_non_utf8_json_envelope_exit_2(tmp_path: Path) -> None:
    """R36: 0xff-bytes ledger file -> exit 2 + R25 envelope, no traceback."""
    base, _ = _compare_ledgers(tmp_path)
    bad = tmp_path / "bad.jsonl"
    bad.write_bytes(base.read_bytes() + b"\xff")
    result = runner.invoke(app, ["evidence-compare", str(base), str(bad), "--output", "json"])
    assert result.exit_code == 2, result.output
    _assert_error_envelope(result)
    assert "Traceback" not in result.output
    assert isinstance(result.exception, SystemExit), repr(result.exception)


def test_compare_ledger_malformed_content_json_envelope_exit_1(tmp_path: Path) -> None:
    """R36 control: bad-schema valid-JSON ledger stays exit 1 (content, not parse)."""
    base, _ = _compare_ledgers(tmp_path)
    lines = base.read_text(encoding="utf-8").splitlines()
    row = json.loads(lines[1])
    row["outcome"] = "bogus-outcome"
    bad = tmp_path / "bad-content.jsonl"
    bad.write_text(lines[0] + "\n" + json.dumps(row) + "\n", encoding="utf-8")
    result = runner.invoke(app, ["evidence-compare", str(base), str(bad), "--output", "json"])
    assert result.exit_code == 1, result.output
    _assert_error_envelope(result)


# --- streamed report digest: one pass, destination intact on failure ---------


def test_export_digest_matches_consumed_bytes_with_malformed_accounting(
    tmp_path: Path,
) -> None:
    """Digest + byte count cover the exact consumed bytes, defects included.

    The sha/count must hash the raw stream (not the parsed records), while
    malformed lines still count and fail the export red.
    """
    report = _write_report(
        tmp_path / "report.jsonl",
        _framed(_report(NODE_A), _report(NODE_B)),
        extra_lines=["{not json", "[1, 2]"],
    )
    with report.open("ab") as handle:
        handle.write(b"\xff\xfe bad\n")
    raw = report.read_bytes()
    ledger = tmp_path / "ledger.jsonl"
    result = runner.invoke(
        app,
        ["evidence-export", str(report), str(ledger), "--lane", "soft", "--output", "json"],
    )
    assert result.exit_code == 1, result.output
    payload = json.loads(result.stdout)
    assert payload["header"]["malformed_lines"] == 3
    assert payload["header"]["raw_stream_bytes"] == len(raw)
    assert payload["header"]["raw_stream_sha256"] == hashlib.sha256(raw).hexdigest()
    assert payload["rows"] == 2


def test_export_consumes_report_in_single_open(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The report is consumed once: no separate digest pre-read."""
    report = _write_report(tmp_path / "report.jsonl", _framed(_report(NODE_A)))
    ledger = tmp_path / "ledger.jsonl"
    opens = 0
    real_open = Path.open
    real_read_bytes = Path.read_bytes

    def _counting_open(self: Path, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
        nonlocal opens
        if self == report:
            opens += 1
        return real_open(self, mode, *args, **kwargs)

    def _counting_read_bytes(self: Path) -> bytes:
        nonlocal opens
        if self == report:
            opens += 1
        return real_read_bytes(self)

    monkeypatch.setattr(Path, "open", _counting_open)
    monkeypatch.setattr(Path, "read_bytes", _counting_read_bytes)
    result = runner.invoke(app, ["evidence-export", str(report), str(ledger), "--lane", "soft"])
    assert result.exit_code == 0, result.output
    assert opens == 1


def test_export_second_open_identity(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Digest and rows describe the same consumed bytes (no two-read skew).

    The input serves different content per open; a two-read path would
    digest the first serving and parse the second. Single-pass export
    serves exactly one open, so digest and rows stay consistent.
    """

    def _payload(node: str) -> bytes:
        records = _framed(_report(node))
        return ("\n".join(json.dumps(record) for record in records) + "\n").encode("utf-8")

    payloads = [_payload(NODE_A), _payload(NODE_B)]
    report = tmp_path / "report.jsonl"
    report.write_bytes(payloads[0])
    ledger = tmp_path / "ledger.jsonl"
    served: list[bytes] = []
    real_open = Path.open

    def _fake_open(self: Path, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
        if self == report:
            payload = payloads[min(len(served), len(payloads) - 1)]
            served.append(payload)
            return io.BytesIO(payload)
        return real_open(self, mode, *args, **kwargs)

    monkeypatch.setattr(Path, "open", _fake_open)
    result = runner.invoke(app, ["evidence-export", str(report), str(ledger), "--lane", "soft"])
    assert result.exit_code == 0, result.output
    assert len(served) == 1
    header, rows = load_ledger(ledger)
    assert header.raw_stream_sha256 == hashlib.sha256(served[0]).hexdigest()
    assert [row.node_id for row in rows] == [NODE_A]


class _FailingAfterLinesStream(io.BytesIO):
    """BytesIO whose iteration raises OSError after N lines; read() is intact."""

    def __init__(self, payload: bytes, good_lines: int) -> None:
        super().__init__(payload)
        self._remaining = good_lines

    def __next__(self) -> bytes:
        if self._remaining <= 0:
            raise OSError("boom")
        line = self.readline()
        if line == b"":
            raise StopIteration
        self._remaining -= 1
        return line


def test_export_mid_read_failure_keeps_destination_intact(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Input dying mid-stream: exit-2 JSON envelope, destination untouched."""
    records = _framed(_report(NODE_A), _report(NODE_B))
    payload = ("\n".join(json.dumps(record) for record in records) + "\n").encode("utf-8")
    report = tmp_path / "report.jsonl"
    report.write_bytes(payload)
    ledger = tmp_path / "ledger.jsonl"
    sentinel = b"ORIGINAL-LEDGER-CONTENTS\n"
    ledger.write_bytes(sentinel)
    real_open = Path.open

    def _fake_open(self: Path, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
        if self == report:
            return _FailingAfterLinesStream(payload, 2)
        return real_open(self, mode, *args, **kwargs)

    monkeypatch.setattr(Path, "open", _fake_open)
    result = runner.invoke(
        app,
        ["evidence-export", str(report), str(ledger), "--lane", "soft", "--output", "json"],
    )
    assert result.exit_code == 2, result.output
    _assert_error_envelope(result)
    assert "unreadable" in json.loads(result.stdout)["errors"][0]
    assert "Traceback" not in result.output
    assert isinstance(result.exception, SystemExit), repr(result.exception)
    assert ledger.read_bytes() == sentinel


def test_export_read_failure_before_first_record_is_exit_2(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Input dying before the first record: exit-2 JSON envelope, destination untouched.

    The eager prime must map a mid-stream failure the same way the export
    loop does -- an I/O fault is usage (exit 2), never an evidence failure
    (exit 1) or an uncaught traceback.
    """
    records = _framed(_report(NODE_A), _report(NODE_B))
    payload = ("\n".join(json.dumps(record) for record in records) + "\n").encode("utf-8")
    report = tmp_path / "report.jsonl"
    report.write_bytes(payload)
    ledger = tmp_path / "ledger.jsonl"
    sentinel = b"ORIGINAL-LEDGER-CONTENTS\n"
    ledger.write_bytes(sentinel)
    real_open = Path.open

    def _fake_open(self: Path, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
        if self == report:
            return _FailingAfterLinesStream(payload, 0)
        return real_open(self, mode, *args, **kwargs)

    monkeypatch.setattr(Path, "open", _fake_open)
    result = runner.invoke(
        app,
        ["evidence-export", str(report), str(ledger), "--lane", "soft", "--output", "json"],
    )
    assert result.exit_code == 2, result.output
    _assert_error_envelope(result)
    assert "unreadable" in json.loads(result.stdout)["errors"][0]
    assert "Traceback" not in result.output
    assert isinstance(result.exception, SystemExit), repr(result.exception)
    assert ledger.read_bytes() == sentinel


def test_export_unreadable_report_keeps_destination_intact(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Input failing at open: exit-2 JSON envelope, destination untouched."""
    report = _write_report(tmp_path / "report.jsonl", _framed(_report(NODE_A)))
    ledger = tmp_path / "ledger.jsonl"
    sentinel = b"ORIGINAL-LEDGER-CONTENTS\n"
    ledger.write_bytes(sentinel)
    real_open = Path.open

    def _fake_open(self: Path, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
        if self == report:
            raise OSError("boom")
        return real_open(self, mode, *args, **kwargs)

    monkeypatch.setattr(Path, "open", _fake_open)
    result = runner.invoke(
        app,
        ["evidence-export", str(report), str(ledger), "--lane", "soft", "--output", "json"],
    )
    assert result.exit_code == 2, result.output
    _assert_error_envelope(result)
    assert "not found or unreadable" in json.loads(result.stdout)["errors"][0]
    assert "Traceback" not in result.output
    assert isinstance(result.exception, SystemExit), repr(result.exception)
    assert ledger.read_bytes() == sentinel


def test_export_staging_write_failure_blames_destination(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Staging-write failure: exit-2 "not writable", destination untouched.

    Control for the mid-read pin: an OSError from the write side must not
    be misattributed to the report.
    """

    class _UnwritableTextStream(io.StringIO):
        def write(self, text: str) -> int:
            raise OSError("No space left on device")

    report = _write_report(tmp_path / "report.jsonl", _framed(_report(NODE_A)))
    ledger = tmp_path / "ledger.jsonl"
    sentinel = b"ORIGINAL-LEDGER-CONTENTS\n"
    ledger.write_bytes(sentinel)
    real_open = Path.open

    # Staging lives in the system temp dir (not beside the destination),
    # so the failing write is matched by its .tmp suffix alone.
    def _fake_open(self: Path, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
        if self.suffix == ".tmp":
            return _UnwritableTextStream()
        return real_open(self, mode, *args, **kwargs)

    monkeypatch.setattr(Path, "open", _fake_open)
    result = runner.invoke(
        app,
        ["evidence-export", str(report), str(ledger), "--lane", "soft", "--output", "json"],
    )
    assert result.exit_code == 2, result.output
    _assert_error_envelope(result)
    assert "not writable" in json.loads(result.stdout)["errors"][0]
    assert "Traceback" not in result.output
    assert isinstance(result.exception, SystemExit), repr(result.exception)
    assert ledger.read_bytes() == sentinel
    assert {path.name for path in tmp_path.iterdir()} == {"report.jsonl", "ledger.jsonl"}


@pytest.mark.parametrize("dest_exists", [True, False], ids=["pre-existing", "absent"])
def test_export_duplicate_keys_keep_destination_intact(tmp_path: Path, dest_exists: bool) -> None:
    """Content failure (duplicate occurrence keys): exit 1, destination intact."""
    marker = {"$report_type": "IsolatedUnitReport", "target": NODE_A, "attempt": 0}
    report = _write_report(
        tmp_path / "report.jsonl",
        [
            {"$report_type": "SessionStart"},
            marker,
            _report(NODE_A),
            _report(NODE_A),
            {"$report_type": "SessionFinish", "exitstatus": 0},
        ],
    )
    ledger = tmp_path / "ledger.jsonl"
    sentinel = b"ORIGINAL-LEDGER-CONTENTS\n"
    if dest_exists:
        ledger.write_bytes(sentinel)
    result = runner.invoke(app, ["evidence-export", str(report), str(ledger), "--lane", "soft"])
    assert result.exit_code == 1, result.output
    if dest_exists:
        assert ledger.read_bytes() == sentinel
    else:
        assert not ledger.exists()
    assert {path.name for path in tmp_path.iterdir()} <= {"report.jsonl", "ledger.jsonl"}


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX symlink semantics")
def test_export_destination_symlink_writes_through(tmp_path: Path) -> None:
    """Successful export through a symlinked destination updates the target."""
    report = _write_report(tmp_path / "report.jsonl", _framed(_report(NODE_A)))
    target = tmp_path / "target.jsonl"
    target.write_text("STALE\n", encoding="utf-8")
    ledger = tmp_path / "ledger.jsonl"
    ledger.symlink_to(target)
    result = runner.invoke(app, ["evidence-export", str(report), str(ledger), "--lane", "soft"])
    assert result.exit_code == 0, result.output
    assert ledger.is_symlink()
    _, rows = load_ledger(target)
    assert [row.node_id for row in rows] == [NODE_A]


def test_export_missing_report_beats_missing_destination_parent(tmp_path: Path) -> None:
    """Input-before-output ordering: a missing report is reported first."""
    report = tmp_path / "absent.jsonl"
    ledger = tmp_path / "absent-dir" / "ledger.jsonl"
    result = runner.invoke(app, ["evidence-export", str(report), str(ledger)])
    assert result.exit_code == 2, result.output
    assert "not found or unreadable" in _normalized_text(result)
    assert "".join(str(report).split()) in _compact_text(result)


@pytest.mark.skipif(sys.platform != "linux", reason="/proc/self/fd ledger needs Linux")
def test_export_to_uncreatable_parent_directory_succeeds(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Staging lives in the system temp dir, not beside the destination.

    ``/proc/self/fd/N`` names a writable file through a directory nothing
    can create in (the ``/dev/stdout`` shape, hermetically): staging beside
    the destination fails, staging in the system temp dir plus byte-copy
    publication succeeds. The recorded staging dirs pin the mechanism.
    """
    report = _write_report(tmp_path / "report.jsonl", _framed(_report(NODE_A)))
    target = tmp_path / "target.jsonl"
    staging_dirs: list[Any] = []
    real_staging = tempfile.NamedTemporaryFile

    def _spy(*args: Any, **kwargs: Any) -> Any:
        staging_dirs.append(kwargs.get("dir"))
        return real_staging(*args, **kwargs)

    monkeypatch.setattr(tempfile, "NamedTemporaryFile", _spy)
    with target.open("wb") as handle:
        ledger = Path(f"/proc/self/fd/{handle.fileno()}")
        result = runner.invoke(app, ["evidence-export", str(report), str(ledger), "--lane", "soft"])
    assert result.exit_code == 0, result.output
    assert staging_dirs != []
    assert all(directory is None for directory in staging_dirs)
    _, rows = load_ledger(target)
    assert [row.node_id for row in rows] == [NODE_A]


def test_export_opens_report_exactly_once(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Single-pass proof: the eager input open is the only report open."""
    report = _write_report(tmp_path / "report.jsonl", _framed(_report(NODE_A)))
    ledger = tmp_path / "ledger.jsonl"
    real_open = Path.open
    report_opens: list[str] = []

    def _counting_open(self: Path, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
        if self == report:
            report_opens.append(mode)
        return real_open(self, mode, *args, **kwargs)

    monkeypatch.setattr(Path, "open", _counting_open)
    result = runner.invoke(app, ["evidence-export", str(report), str(ledger), "--lane", "soft"])
    assert result.exit_code == 0, result.output
    assert report_opens == ["rb"]


def test_export_bad_destination_beats_content_error(tmp_path: Path) -> None:
    """Destination-first precedence: a bad destination beats a content failure (exit 2)."""
    marker = {"$report_type": "IsolatedUnitReport", "target": NODE_A, "attempt": 0}
    report = _write_report(
        tmp_path / "report.jsonl",
        [
            {"$report_type": "SessionStart"},
            marker,
            _report(NODE_A),
            _report(NODE_A),
            {"$report_type": "SessionFinish", "exitstatus": 0},
        ],
    )
    ledger = tmp_path / "absent-dir" / "ledger.jsonl"
    result = runner.invoke(app, ["evidence-export", str(report), str(ledger), "--lane", "soft"])
    assert result.exit_code == 2, result.output
    assert "not writable" in _normalized_text(result)
    assert "duplicate" not in result.output


def test_export_missing_destination_parent_is_exit_2(tmp_path: Path) -> None:
    """A missing destination parent fails exit 2 even with clean content."""
    report = _write_report(tmp_path / "report.jsonl", _framed(_report(NODE_A)))
    ledger = tmp_path / "absent-dir" / "ledger.jsonl"
    result = runner.invoke(app, ["evidence-export", str(report), str(ledger), "--lane", "soft"])
    assert result.exit_code == 2, result.output
    assert "not writable" in _normalized_text(result)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permission semantics")
@pytest.mark.skipif(
    not hasattr(os, "geteuid") or os.geteuid() == 0,
    reason="root writes through read-only dirs",
)
def test_export_preexisting_ledger_in_read_only_dir_succeeds(tmp_path: Path) -> None:
    """An existing writable ledger in a read-only dir exports in place (exit 0).

    The destination probe must not consult the parent directory when the
    ledger itself opens: publication truncates the existing file, which
    needs no directory write.
    """
    report = _write_report(tmp_path / "report.jsonl", _framed(_report(NODE_A)))
    rodir = tmp_path / "rodir"
    rodir.mkdir()
    ledger = rodir / "ledger.jsonl"
    ledger.write_text("STALE\n", encoding="utf-8")
    os.chmod(rodir, 0o555)
    try:
        result = runner.invoke(app, ["evidence-export", str(report), str(ledger), "--lane", "soft"])
    finally:
        os.chmod(rodir, 0o755)
    assert result.exit_code == 0, result.output
    _, rows = load_ledger(ledger)
    assert [row.node_id for row in rows] == [NODE_A]


@pytest.mark.skipif(sys.platform == "win32", reason="/dev/stdout needs POSIX")
def test_export_to_dev_stdout_succeeds(tmp_path: Path) -> None:
    """A writable node in a non-creatable directory exports (exit 0).

    ``/dev/stdout`` is the N1 shape live: fd 1 is redirected to a temp
    file, so the ledger bytes land there hermetically.
    """
    report = _write_report(tmp_path / "report.jsonl", _framed(_report(NODE_A)))
    target = tmp_path / "target.jsonl"
    saved = os.dup(1)
    try:
        with target.open("wb") as handle:
            os.dup2(handle.fileno(), 1)
            try:
                result = runner.invoke(
                    app,
                    [
                        "evidence-export",
                        str(report),
                        "/dev/stdout",
                        "--lane",
                        "soft",
                        "--output",
                        "json",
                    ],
                )
            finally:
                os.dup2(saved, 1)
    finally:
        os.close(saved)
    assert result.exit_code == 0, result.output
    _, rows = load_ledger(target)
    assert [row.node_id for row in rows] == [NODE_A]


def test_export_preflight_skips_parent_probe_for_existing_ledger(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The exists-branch never consults the parent directory (N1 shape guard)."""
    report = _write_report(tmp_path / "report.jsonl", _framed(_report(NODE_A)))
    ledger = tmp_path / "ledger.jsonl"
    ledger.write_text("STALE\n", encoding="utf-8")
    real_staging = tempfile.NamedTemporaryFile

    def _guarded(*args: Any, **kwargs: Any) -> Any:
        if kwargs.get("dir") is not None:
            raise AssertionError("parent probe consulted for an existing ledger")
        return real_staging(*args, **kwargs)

    monkeypatch.setattr(tempfile, "NamedTemporaryFile", _guarded)
    result = runner.invoke(app, ["evidence-export", str(report), str(ledger), "--lane", "soft"])
    assert result.exit_code == 0, result.output


def test_export_preflight_consults_parent_probe_for_missing_ledger(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The missing-branch diagnoses the destination before consuming content."""
    report = _write_report(tmp_path / "report.jsonl", _framed(_report(NODE_A)))
    ledger = tmp_path / "ledger.jsonl"
    real_staging = tempfile.NamedTemporaryFile

    def _guarded(*args: Any, **kwargs: Any) -> Any:
        if kwargs.get("dir") is not None:
            raise OSError("parent busy")
        return real_staging(*args, **kwargs)

    monkeypatch.setattr(tempfile, "NamedTemporaryFile", _guarded)
    result = runner.invoke(
        app,
        ["evidence-export", str(report), str(ledger), "--lane", "soft", "--output", "json"],
    )
    assert result.exit_code == 2, result.output
    _assert_error_envelope(result)
    assert "not writable" in json.loads(result.stdout)["errors"][0]


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX FIFO semantics")
def test_export_to_fifo_destination_completes(tmp_path: Path) -> None:
    """A FIFO destination exports without stalling (R3-2, held-handle design).

    The FIFO is opened once at preflight and the handle is held
    through publication: a probe open plus close would hand an
    EOF-exiting reader its EOF before publication re-opens, stalling
    forever. The bounded join keeps the pre-fix stall shape (worker
    stuck in the publication open) from hanging the suite. The
    40k-row report stretches the export between the preflight open
    and publication past any thread-scheduling jitter, so the
    pre-fix reader deterministically EOF-exits mid-run (a tiny
    report can slip through in one GIL quantum).
    """
    rows_in = [_report(f"tests/fifo.py::test_{i}") for i in range(40000)]
    report = _write_report(tmp_path / "report.jsonl", _framed(*rows_in))
    ledger = tmp_path / "ledger.jsonl"
    os.mkfifo(ledger)
    assert stat.S_ISFIFO(os.stat(ledger).st_mode)
    received: list[bytes] = []

    def _read_to_eof() -> None:
        with ledger.open("rb") as handle:
            received.append(handle.read())

    reader = threading.Thread(target=_read_to_eof, daemon=True)
    reader.start()
    result_box: list[Any] = []

    def _export() -> None:
        result_box.append(
            runner.invoke(app, ["evidence-export", str(report), str(ledger), "--lane", "soft"])
        )

    worker = threading.Thread(target=_export, daemon=True)
    worker.start()
    worker.join(timeout=30)
    assert not worker.is_alive(), "export stalled on a FIFO destination"
    reader.join(timeout=30)
    assert not reader.is_alive(), "FIFO reader never saw EOF"
    result = result_box[0]
    assert result.exit_code == 0, result.output
    got = tmp_path / "received.jsonl"
    got.write_bytes(b"".join(received))
    _, rows = load_ledger(got)
    assert sorted(row.node_id for row in rows) == sorted(
        f"tests/fifo.py::test_{i}" for i in range(40000)
    )


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX FIFO semantics")
def test_export_failed_content_to_fifo_still_releases_reader(tmp_path: Path) -> None:
    """A failed export to a FIFO still releases a reader blocked in open (F2).

    The FIFO is opened once at preflight and held: a content error
    dies before publication, but closing the held handle hands the
    reader its EOF (0.3.6 parity -- base opened the sink up front).
    Failed exports publish nothing, so the reader sees an empty
    stream, then EOF. The bounded joins keep the pre-fix stall shape
    (reader stuck in open, nobody ever opening the FIFO) from
    hanging the suite.
    """
    marker = {"$report_type": "IsolatedUnitReport", "target": NODE_A, "attempt": 0}
    report = _write_report(
        tmp_path / "report.jsonl",
        [
            {"$report_type": "SessionStart"},
            marker,
            _report(NODE_A),
            _report(NODE_A),
            {"$report_type": "SessionFinish", "exitstatus": 0},
        ],
    )
    ledger = tmp_path / "ledger.jsonl"
    os.mkfifo(ledger)
    assert stat.S_ISFIFO(os.stat(ledger).st_mode)
    received: list[bytes] = []

    def _read_to_eof() -> None:
        with ledger.open("rb") as handle:
            received.append(handle.read())

    reader = threading.Thread(target=_read_to_eof, daemon=True)
    reader.start()
    result_box: list[Any] = []

    def _export() -> None:
        result_box.append(
            runner.invoke(app, ["evidence-export", str(report), str(ledger), "--lane", "soft"])
        )

    worker = threading.Thread(target=_export, daemon=True)
    worker.start()
    worker.join(timeout=30)
    assert not worker.is_alive(), "export stalled on a FIFO destination"
    reader.join(timeout=30)
    assert not reader.is_alive(), "FIFO reader never saw EOF"
    result = result_box[0]
    assert result.exit_code == 1, result.output
    assert "duplicate" in result.output
    assert received == [b""]


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX FIFO semantics")
def test_export_to_fifo_with_vanished_reader_fails_not_writable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A reader that vanishes before publication fails the export (B1).

    The reader pairs with the export's blocking open, then closes
    without reading: publication's flush then raises EPIPE. The
    payload fits the fifo writer buffer (st_blksize, 4 KiB), so
    pre-fix the whole copy sits in the buffer, the success summary
    prints, and the finally close swallows the flush failure (exit 0
    false green). Closing inside the publication try surfaces it as
    exit 2 instead. A barrier, not sleep timing, makes this
    deterministic: the export path's export_ledger call is gated on
    the reader thread's death (bounded join + assert), so the
    reader's close strictly precedes anything `export_ledger` consumes
    and, downstream of it, the publication flush. The gate sits
    downstream of the blocking preflight open, preserving the
    open-pairing overlap -- the reader pairs first (or the export
    would block forever), then vanishes, then `export_ledger` consumes.
    """
    rows_in = [_report(f"tests/vanish.py::test_{i}") for i in range(2)]
    probe = io.StringIO()
    export_ledger(_framed(*rows_in), IDENTITY, probe)
    assert len(probe.getvalue().encode("utf-8")) < 4096, "payload must fit the fifo buffer"
    report = _write_report(tmp_path / "report.jsonl", _framed(*rows_in))
    ledger = tmp_path / "ledger.jsonl"
    os.mkfifo(ledger)
    assert stat.S_ISFIFO(os.stat(ledger).st_mode)

    def _open_then_vanish() -> None:
        fd = os.open(ledger, os.O_RDONLY)
        os.close(fd)

    reader = threading.Thread(target=_open_then_vanish, daemon=True)
    reader.start()
    real_export_ledger = evidence_cmd.export_ledger

    def _gated_export(*args: Any, **kwargs: Any) -> Any:
        # Barrier: the preflight open already paired (it returned, so
        # the open rendezvous is behind us) -- wait for the reader's
        # vanish before `export_ledger` consumes anything, so the flush
        # cannot precede the close. Joining anywhere upstream of the
        # preflight open would deadlock instead (reader waiting for a
        # writer that never starts).
        reader.join(timeout=30)
        assert not reader.is_alive(), "vanished reader thread never returned"
        return real_export_ledger(*args, **kwargs)

    monkeypatch.setattr(evidence_cmd, "export_ledger", _gated_export)
    result_box: list[Any] = []

    def _export() -> None:
        result_box.append(
            runner.invoke(app, ["evidence-export", str(report), str(ledger), "--lane", "soft"])
        )

    worker = threading.Thread(target=_export, daemon=True)
    worker.start()
    worker.join(timeout=30)
    assert not worker.is_alive(), "export stalled on a FIFO destination"
    reader.join(timeout=30)
    assert not reader.is_alive(), "vanished reader thread never returned"
    result = result_box[0]
    assert result.exit_code == 2, result.output
    assert "not writable" in _normalized_text(result)
    assert "exported clean ledger" not in result.output


#: Static child entry for the piped-stdout test (no interpolation: every
#: path travels as argv, never inside the script).
_CLI_MAIN = "from pkcs11_check.cli.app import main; main()"


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX FIFO semantics")
def test_export_piped_stdout_ledger_precedes_summary(tmp_path: Path) -> None:
    """Piped `--ledger /dev/stdout` keeps every ledger byte before the summary (B1).

    With stdout piped, /dev/stdout is a FIFO sharing the pipe with the
    human summary. Pre-fix the ledger sat in the writer buffer while
    the summary printed first (1-row reorder), and a larger export
    flushed mid-copy around the summary (180-row mid-row splice,
    corrupting the ledger). Closing inside the publication try puts
    all ledger bytes before the summary (order, proven here). EOF is
    not claimed: the /dev/stdout open yields another descriptor
    writing to fd 1's pipe (a fresh write-end open file description
    on Linux; a dup of fd 1 on macOS); fd 1 stays open, so no EOF
    lands; reader-visible EOF applies only
    to real-FIFO destinations whose held writer is the last writer (F2
    covers that shape). A real subprocess is required: in-process
    runners capture the summary separately, so the two streams can
    never share a channel there.
    """
    rows_in = [_report(f"tests/piped.py::test_{i}") for i in range(180)]
    report = _write_report(tmp_path / "report.jsonl", _framed(*rows_in))
    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            _CLI_MAIN,
            "evidence-export",
            str(report),
            "/dev/stdout",
            "--lane",
            "soft",
        ],
        capture_output=True,
        timeout=120,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr.decode("utf-8", "replace")
    lines = proc.stdout.decode("utf-8").splitlines()
    # Header + 180 rows, each intact JSON: a mid-row splice would
    # corrupt a line and fail the parse.
    assert len(lines) > 181
    for line in lines[:181]:
        json.loads(line)
    assert lines[181].startswith("evidence export:")
    ledger_text = "\n".join(lines[:181])
    for i in range(180):
        assert f"tests/piped.py::test_{i}" in ledger_text


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX FIFO semantics")
def test_export_fifo_swapped_for_regular_file_truncates_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A fifo->regular swap between stat and open truncates nothing (R5-3).

    Classification says FIFO but the open lands on a regular file:
    the pre-fix truncating open destroyed the replacement before any
    validation. The no-truncate open + fstat gate closes the fd and
    fails closed instead, so the sentinel survives and the export
    exits 2.
    """
    report = _write_report(tmp_path / "report.jsonl", _framed(_report(NODE_A)))
    ledger = tmp_path / "ledger.jsonl"
    ledger.write_bytes(b"SENTINEL-NOT-A-FIFO\n")
    real_stat = os.stat

    def _fifo_stat(path: Any, *args: Any, **kwargs: Any) -> Any:
        st = real_stat(path, *args, **kwargs)
        if str(path) == str(ledger):
            vals = list(st)
            vals[stat.ST_MODE] = (int(st.st_mode) & ~0o170000) | stat.S_IFIFO
            return os.stat_result(tuple(vals))
        return st

    monkeypatch.setattr(os, "stat", _fifo_stat)
    result = runner.invoke(app, ["evidence-export", str(report), str(ledger), "--lane", "soft"])
    assert result.exit_code == 2, result.output
    assert ledger.read_bytes() == b"SENTINEL-NOT-A-FIFO\n"


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX FIFO semantics")
def test_export_fifo_vanishing_before_open_probes_parent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A FIFO vanishing before the open takes the missing-parent probe (R5-3).

    Classification says FIFO but the path is truly absent, so the
    open raises a real ENOENT: like the stat-time miss (and the
    append-probe vanish arm), the export probes the parent and
    proceeds instead of exiting 2 -- the race collapses to identical
    diagnostics. The content-error report proves the choice (exit 1
    from content, meaning preflight passed) and that nothing is
    created early: pre-fix the truncating preflight open
    materialized the ledger before validation failed.
    """
    marker = {"$report_type": "IsolatedUnitReport", "target": NODE_A, "attempt": 0}
    report = _write_report(
        tmp_path / "report.jsonl",
        [
            {"$report_type": "SessionStart"},
            marker,
            _report(NODE_A),
            _report(NODE_A),
            {"$report_type": "SessionFinish", "exitstatus": 0},
        ],
    )
    ledger = tmp_path / "ledger.jsonl"
    assert not ledger.exists()
    real_stat = os.stat

    def _fifo_stat(path: Any, *args: Any, **kwargs: Any) -> Any:
        if str(path) == str(ledger):
            st = real_stat(tmp_path)
            vals = list(st)
            vals[stat.ST_MODE] = stat.S_IFIFO | 0o600
            return os.stat_result(tuple(vals))
        return real_stat(path, *args, **kwargs)

    monkeypatch.setattr(os, "stat", _fifo_stat)
    result = runner.invoke(app, ["evidence-export", str(report), str(ledger), "--lane", "soft"])
    assert result.exit_code == 1, result.output
    assert "duplicate" in result.output
    # The stub reports the ledger present; undo it so the absence
    # check below reads the real filesystem.
    monkeypatch.undo()
    assert not ledger.exists()


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX symlink semantics")
@pytest.mark.skipif(
    not hasattr(os, "geteuid") or os.geteuid() == 0,
    reason="root writes through read-only dirs",
)
def test_export_dangling_symlink_in_read_only_dir_writes_through(tmp_path: Path) -> None:
    """Shape A (B3-1): ro link-dir + dangling link to a writable target exports.

    The preflight must probe the write-through target's parent, not the
    link's own directory: creation happens in the target's parent.
    """
    report = _write_report(tmp_path / "report.jsonl", _framed(_report(NODE_A)))
    target_dir = tmp_path / "writable"
    target_dir.mkdir()
    target = target_dir / "target.jsonl"
    rodir = tmp_path / "rodir"
    rodir.mkdir()
    ledger = rodir / "ledger.jsonl"
    ledger.symlink_to(target)
    assert not target.exists()
    os.chmod(rodir, 0o555)
    try:
        result = runner.invoke(app, ["evidence-export", str(report), str(ledger), "--lane", "soft"])
    finally:
        os.chmod(rodir, 0o755)
    assert result.exit_code == 0, result.output
    assert ledger.is_symlink()
    _, rows = load_ledger(target)
    assert [row.node_id for row in rows] == [NODE_A]


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX symlink semantics")
def test_export_dangling_symlink_missing_target_parent_beats_content_error(
    tmp_path: Path,
) -> None:
    """Shape B (B3-1): dangling link to a missing target parent beats content errors.

    Destination-first precedence holds for symlinks too: the target's
    parent is probed, so a duplicate-row report still exits 2, like base.
    """
    marker = {"$report_type": "IsolatedUnitReport", "target": NODE_A, "attempt": 0}
    report = _write_report(
        tmp_path / "report.jsonl",
        [
            {"$report_type": "SessionStart"},
            marker,
            _report(NODE_A),
            _report(NODE_A),
            {"$report_type": "SessionFinish", "exitstatus": 0},
        ],
    )
    ledger = tmp_path / "ledger.jsonl"
    ledger.symlink_to(tmp_path / "absent-dir" / "target.jsonl")
    result = runner.invoke(app, ["evidence-export", str(report), str(ledger), "--lane", "soft"])
    assert result.exit_code == 2, result.output
    assert "not writable" in _normalized_text(result)
    assert "duplicate" not in result.output


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX symlink semantics")
@pytest.mark.skipif(
    not hasattr(os, "geteuid") or os.geteuid() == 0,
    reason="root writes through read-only dirs",
)
def test_export_dangling_symlink_proven_destination_yields_content_error(
    tmp_path: Path,
) -> None:
    """Valid dangling link + bad content: exit 1 after the destination is proven.

    The read-only link directory proves the target-parent probe (not the
    link-parent probe) ran: the destination diagnoses writable through
    the link, so the duplicate-row content error wins and nothing is
    created at the target.
    """
    marker = {"$report_type": "IsolatedUnitReport", "target": NODE_A, "attempt": 0}
    report = _write_report(
        tmp_path / "report.jsonl",
        [
            {"$report_type": "SessionStart"},
            marker,
            _report(NODE_A),
            _report(NODE_A),
            {"$report_type": "SessionFinish", "exitstatus": 0},
        ],
    )
    target_dir = tmp_path / "writable"
    target_dir.mkdir()
    target = target_dir / "target.jsonl"
    rodir = tmp_path / "rodir"
    rodir.mkdir()
    ledger = rodir / "ledger.jsonl"
    ledger.symlink_to(target)
    assert not target.exists()
    os.chmod(rodir, 0o555)
    try:
        result = runner.invoke(app, ["evidence-export", str(report), str(ledger), "--lane", "soft"])
    finally:
        os.chmod(rodir, 0o755)
    assert result.exit_code == 1, result.output
    assert "duplicate" in result.output
    assert not target.exists()
    assert ledger.is_symlink()


def test_compare_mixed_defect_ledger_stays_exit_2(tmp_path: Path) -> None:
    """Full-decode-wins at the CLI: malformed row + late non-UTF8 is exit 2."""
    base, _ = _compare_ledgers(tmp_path)
    header_line = base.read_text(encoding="utf-8").splitlines()[0]
    mixed = tmp_path / "mixed.jsonl"
    mixed.write_bytes((header_line + "\n{nope\n").encode("utf-8") + b"\xff tail\n")
    result = runner.invoke(app, ["evidence-compare", str(base), str(mixed), "--output", "json"])
    assert result.exit_code == 2, result.output
    _assert_error_envelope(result)
    assert "Traceback" not in result.output
    assert isinstance(result.exception, SystemExit), repr(result.exception)


def test_compare_nesting_between_defects_stays_exit_2(tmp_path: Path) -> None:
    """Full-decode-wins at the CLI: intervening nesting must not end the scan."""
    base, _ = _compare_ledgers(tmp_path)
    header_line = base.read_text(encoding="utf-8").splitlines()[0]
    mixed = tmp_path / "mixed.jsonl"
    mixed.write_bytes(
        (header_line + "\n{nope\n" + "[" * 20000 + "]" * 20000 + "\n").encode("utf-8")
        + b"\xff tail\n"
    )
    result = runner.invoke(app, ["evidence-compare", str(base), str(mixed), "--output", "json"])
    assert result.exit_code == 2, result.output
    _assert_error_envelope(result)
    assert "Traceback" not in result.output
    assert isinstance(result.exception, SystemExit), repr(result.exception)


# --- honest capped accounting in admit triage ---------------------------------


def test_admit_typed_fields_capped_total_accounts_all_rows(tmp_path: Path) -> None:
    """typed_fields: 11 bad rows account as 11 total = 5 shown + 5 capped + 1 omitted."""
    rows = [_hb_row(f"tests/g.py::test_g{i:02d}", Outcome.PASSED, attempt=0) for i in range(11)]
    header = _hb_header(rows)
    ledger, roster, obligations = _write_admit_files(tmp_path, header, rows)
    result = _invoke_admit(ledger, roster, obligations)
    assert result.exit_code == 1, result.output
    assert "typed_fields" in result.output
    assert "11 row(s) implicated" in result.output
    assert "10 row(s) implicated" not in result.output
    # The typed_fields triage block precedes the occurrence blocks (admit_lane
    # failure order), so the prefix holds exactly its 5 rendered locator lines.
    assert "occurrence_preserved" in result.output
    triage = result.output.split("occurrence_preserved")[0]
    assert "typed_fields" in triage
    assert triage.count("raw:") == 5
    assert "+5 more rows" in result.output
    assert "+1 more row(s) omitted by producer (not indexed)" in result.output


def test_admit_typed_fields_mixed_range_indexes_label_unresolvable() -> None:
    """typed_fields: a resolvable + unresolvable pair renders one row + a note."""
    header, rows = _clean_hb_lane()
    failure = (
        "typed_fields: 2 row(s) with missing/mistyped outcome/node_id/phase/attempt: row 0, row 99"
    )
    joined = "\n".join(evidence_cmd._admit_failure_lines(failure, header, rows))
    assert "2 row(s) implicated" in joined
    assert f"soft/s0/{NODE_A}::call@1 raw:" in joined
    assert "+1 more rows (index out of range)" not in joined
    assert "note: 1 index(es) out of range (not rendered)" in joined
