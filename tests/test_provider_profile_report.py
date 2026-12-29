"""Saved Provider Behavior Profile through the public report command, no provider."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.core._jsonl_extract import postprocess_jsonl_to_unified
from pkcs11_check.core.merge import merge_shard_dirs
from pkcs11_check.report.__main__ import main
from tests.test_characterization_native_profile import capture, phase, session, special

_PREFIX = "src/pkcs11_check/testcases/characterization/probe_public_digest.py"
_SINGLE = f"{_PREFIX}::test_sha256_abc_single"
_STREAM = f"{_PREFIX}::test_sha256_abc_stream_1_2"
_PENDING = (
    "src/pkcs11_check/testcases/characterization/probe_public_session.py::test_public_session_info"
)
_PRIVATE = "synthetic-private-diagnostic-marker"


def _cli(tmp_path: Path, command: str, *args: str | Path) -> subprocess.CompletedProcess[str]:
    checkout = Path(__file__).resolve().parents[1]
    return subprocess.run(
        [sys.executable, "-m", "pkcs11_check.report", command, *map(str, args)],
        cwd=tmp_path,
        env={
            **os.environ,
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONIOENCODING": "utf-8",
            "PYTHONPATH": str(checkout / "src"),
        },
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
    )


def _digest(
    form: str,
    comparison: str,
    *,
    refused: bool = False,
) -> dict[str, Any]:
    operation = "C_Digest" if form == "single" else "C_DigestFinal"
    return {
        "operation": operation,
        "mechanism": "CKM_SHA256",
        "parameters": {
            "check_method": "known_answer",
            "message_length": 3,
            "chunk_lengths": [3] if form == "single" else [1, 2],
            "output_buffer": "query_then_allocate",
        },
        "ckr": 0x54 if refused else 0,
        "behavior": "refused" if refused else "returned",
        "oracle": {"id": "rfc6234-sha256-abc", "comparison": comparison},
        "context": {
            "profile": "common",
            "fixture": "public_serial_session",
            "call_shape": form,
            "returned_stage": "C_DigestUpdate" if refused else operation,
            "advertised": True,
        },
    }


def _counter(pid: int, *, lost: int) -> dict[str, Any]:
    calls = 5 if lost == 0 else 2
    return special(
        "CallCountersReport",
        pid=pid,
        probes_lost=lost,
        total_calls=calls,
        by_module={
            _PRIVATE: {
                "calls": calls,
                "buckets": {
                    "test": {
                        "calls": calls,
                        "by_fn": {
                            "C_DigestInit": {
                                "calls": calls,
                                "by_rv": {
                                    "0": {"name": _PRIVATE, "count": calls - lost},
                                },
                            },
                        },
                    }
                },
            },
        },
    )


def _fixtures(tmp_path: Path) -> tuple[Path, Path, Path, Path]:
    a, b = tmp_path / "a", tmp_path / "b"
    a.mkdir()
    b.mkdir()
    mismatch = _digest("single", "mismatch")
    good = _digest("multipart", "match")
    refused = _digest("multipart", "not_applicable", refused=True)
    first = capture(
        a / "report.jsonl",
        session(
            special(
                "CoverageReport",
                mechanism_coverage={"advertised_names": ["CKM_SHA256", "CKM_SHA384"]},
            ),
            phase("setup", node=_SINGLE),
            phase("call", node=_SINGLE, facts=[mismatch]),
            phase("teardown", node=_SINGLE, facts=[mismatch]),
            phase("setup", node=_STREAM),
            phase("call", node=_STREAM, facts=[good]),
            phase("teardown", node=_STREAM, facts=[good]),
            _counter(7, lost=0),
        ),
    )
    second = capture(
        b / "report.jsonl",
        session(
            phase("setup", "skipped", node=_SINGLE, longrepr=_PRIVATE),
            phase("teardown", node=_SINGLE),
            phase("setup", node=_STREAM),
            phase("call", node=_STREAM, facts=[refused]),
            _counter(8, lost=1),
            phase("setup", node=_PENDING),
            special("TimeoutExpired"),
            closed=False,
        ),
    )
    first_results, second_results = a / "results.json", b / "results.json"
    assert postprocess_jsonl_to_unified(first, first_results)["call_counters"]["total_calls"] == 5
    assert (
        postprocess_jsonl_to_unified(second, second_results)["call_counters"]["complete"] is False
    )
    return first, first_results, second, second_results


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_profile_text_and_json_preserve_two_measurement_shapes(tmp_path: Path) -> None:
    first, first_results, second, second_results = paths = _fixtures(tmp_path)
    before = {path: _sha(path) for path in paths}
    args = [
        "--report",
        f"A={first}",
        "--results-json",
        f"A={first_results}",
        "--report",
        f"B={second}",
        "--results-json",
        f"B={second_results}",
    ]
    text = _cli(tmp_path, "profile", *args)
    assert text.returncode == 0, text.stderr
    assert text.stdout.startswith("Provider Behavior Profile\n")
    assert "2 profiling attempt(s)" in text.stdout
    assert "Collection: passed=2" in text.stdout
    assert "measured mismatch" in text.stdout and "measured match" in text.stdout
    assert "recorded refusal" in text.stdout and "CKR_FUNCTION_NOT_SUPPORTED" in text.stdout
    assert "stage=C_DigestUpdate" in text.stdout
    assert "Advertised mechanism inventory: 2 recorded names" in text.stdout
    assert "Advertised mechanism inventory: unknown" in text.stdout
    assert "not measured in supplied evidence (unknown)" in text.stdout
    assert "2 recorded attempt(s) without an observation" in text.stdout
    assert "held, excluded and unscheduled cases: unknown" in text.stdout
    assert "Native session framing incomplete" in text.stdout
    assert "5 recorded entries (reported complete)" in text.stdout
    assert "2 recorded entries (incomplete; retained counts only)" in text.stdout
    assert "Lost probes reported: 1." in text.stdout
    assert _PRIVATE not in text.stdout + text.stderr

    machine = _cli(tmp_path, "profile", *args, "--json")
    assert machine.returncode == 0, machine.stderr
    assert _PRIVATE not in machine.stdout + machine.stderr
    data = json.loads(machine.stdout)
    assert data["schema"] == "pkcs11-check/native-comparison/1" and data["input_errors"] == []
    a, b = (data["profiles"][label] for label in "AB")
    assert [a["source"]["sha256"], b["source"]["sha256"]] == [before[first], before[second]]
    assert a["diagnostic_summary"]["binding"] == b["diagnostic_summary"]["binding"] == "unverified"
    assert a["advertised_mechanisms"] == ["CKM_SHA256", "CKM_SHA384"]
    assert b["advertised_mechanisms"] is None
    assert b["source"]["session_complete"] is False
    assert b["source"]["lifecycle_records"]["TimeoutExpired"] == 1
    assert a["not_seen"] == b["not_seen"] == []  # No authoritative roster was supplied.
    assert sorted(x["collection"] for x in b["attempts"]) == ["incomplete", "incomplete", "skipped"]
    rows = {r["scope"]["operation"]: r for r in data["matrix"]}
    assert sorted(rows) == ["C_Digest", "C_DigestFinal"]
    assert rows["C_Digest"]["profiles"]["A"]["recorded"] == {"mismatch": 1}
    assert rows["C_Digest"]["profiles"]["B"] is None
    assert rows["C_DigestFinal"]["profiles"]["A"]["recorded"] == {"match": 1}
    assert rows["C_DigestFinal"]["profiles"]["B"]["recorded"] == {"refused": 1}
    assert rows["C_DigestFinal"]["profiles"]["B"]["partial"] == 1
    assert {path: _sha(path) for path in paths} == before

    planned = _selection_fixture(tmp_path / "plan-b", second, _STREAM)
    plan_result = _cli(tmp_path, "profile", *args, "--selection", f"B={planned}", "--json")
    assert plan_result.returncode == 0, plan_result.stderr
    (projected,) = json.loads(plan_result.stdout)["selection_coverage"]["rows"]
    assert projected["profiles"] == {
        "A": None,
        "B": {"state": "partial-observation", "collections": ["incomplete"]},
    }


def test_profile_explicit_missing_duplicate_and_unverified_merged_input(tmp_path: Path) -> None:
    first, first_results, second, _ = _fixtures(tmp_path)
    command = [
        "--report",
        f"A={first}",
        "--report",
        f"B={second}",
        # Deliberately show the same results companion under an unrelated label.
        "--results-json",
        f"B={first_results}",
        "--json",
    ]
    result = _cli(tmp_path, "profile", *command, "--report", f"C={tmp_path / 'missing.jsonl'}")
    assert result.returncode == 2
    out = json.loads(result.stdout)
    assert out["profiles"]["C"] is None
    assert out["input_errors"][0]["label"] == "C"
    diagnostic = out["profiles"]["B"]["diagnostic_summary"]
    assert diagnostic["binding"] == "unverified" and diagnostic["sha256"] == _sha(first_results)
    assert sum(len(a["observations"]) for a in out["profiles"]["B"]["attempts"]) == 1

    duplicate = _cli(tmp_path, "profile", *command, "--report", f"C={first}")
    assert duplicate.returncode == 2 and "same exact report bytes" in duplicate.stderr

    # Native merge can reject overlapping planned IDs, so show the same literal
    # workflow in a separate raw fixture instead of pretending overlap is bound.
    other = tmp_path / "other"
    other.mkdir()
    node = "src/pkcs11_check/testcases/characterization/probe_sha2.py::test_sha2_common_abc"
    raw = capture(
        other / "report.jsonl",
        session(
            phase("setup", node=node),
            phase("call", node=node, facts=[_digest("single", "match")]),
            phase("teardown", node=node),
            phase("setup", node=_PENDING),
            phase("call", node=_PENDING),
            phase("teardown", node=_PENDING),
        ),
    )
    postprocess_jsonl_to_unified(raw, other / "results.json")
    merged = tmp_path / "merged"
    merge_shard_dirs([first.parent, other], merged)
    text = _cli(tmp_path, "profile", "--merged", "--report", merged / "report.jsonl")
    assert text.returncode == 0, text.stderr
    assert "3 call receipt(s), attempts unbound" in text.stdout
    assert "4 recorded call row(s); attempt phases not joined" in text.stdout
    assert "1 recorded call row(s) without a receipt; behavior unknown" in text.stdout
    assert "profiling attempt(s)" not in text.stdout
    assert "Collection:" not in text.stdout
    assert "from incomplete/failed collection" not in text.stdout
    assert "from unbound call rows" in text.stdout
    assert "Shard boundaries unbound" in text.stdout
    result = _cli(tmp_path, "profile", "--merged", "--report", merged / "report.jsonl", "--json")
    assert result.returncode == 0, result.stderr
    prof = json.loads(result.stdout)["profiles"]["profile"]
    assert prof["source"]["phase_binding"] == "call-only"
    assert len(prof["attempts"]) == 4  # The existing JSON schema retains call-only rows here.
    assert all(r["phases"] == {"call": "passed"} for r in prof["attempts"])
    assert all(r["collection"] == "inconclusive" for r in prof["attempts"])
    assert sum(len(r["observations"]) for r in prof["attempts"]) == 3


def test_skipped_workflow_can_keep_only_its_bound_import_rejection(tmp_path: Path) -> None:
    node = (
        "testcases/characterization_disposable/probe_sign.py"
        "::test_mldsa65_sign_with_context_checked_by_host"
    )
    prerequisite = {
        "operation": "C_CreateObject",
        "mechanism": None,
        "parameters": {"key_usage": "sign", "key_encoding": "mldsa-seed"},
        "ckr": 0xD0,
        "behavior": "rejected",
        "oracle": None,
        "context": {
            "profile": "disposable",
            "fixture": "disposable_serial_session",
            "call_shape": "single",
            "returned_stage": "C_CreateObject",
        },
    }
    raw = capture(
        tmp_path / "report.jsonl",
        [
            *session(
                phase("setup", node=node),
                phase(
                    "call", "skipped", node=node, facts=[prerequisite, _digest("single", "match")]
                ),
                phase("teardown", node=node, facts=[prerequisite]),
            ),
            *session(
                phase("setup", node=node, facts=[prerequisite]),
                phase("call", "skipped", node=node, facts=[prerequisite]),
                phase("teardown", node=node),
            ),
            *session(
                phase("setup", node=node),
                phase("call", "skipped", node=node, facts=[prerequisite], wasxfail="synthetic"),
                phase("teardown", node=node),
            ),
        ],
    )
    bound = _cli(tmp_path, "profile", "--report", raw, "--json")
    assert bound.returncode == 0, bound.stderr
    data = json.loads(bound.stdout)
    attempts = data["profiles"]["profile"]["attempts"]
    assert attempts[0]["collection"] == "skipped"
    assert [a["observations"] for a in attempts] == [[prerequisite], [], []]
    (cell,) = data["matrix"]
    assert cell["scope"]["operation"] == "C_CreateObject"
    assert cell["profiles"]["profile"]["recorded"] == {"rejected": 1}

    planned = _selection_fixture(tmp_path / "plan", raw, node)
    with_plan = _cli(tmp_path, "profile", "--report", raw, "--selection", planned, "--json")
    assert with_plan.returncode == 0, with_plan.stderr
    (planned_case,) = json.loads(with_plan.stdout)["selection_coverage"]["rows"]
    assert planned_case["profiles"]["profile"] == {
        "state": "prerequisite-only",
        "collections": ["inconclusive", "skipped"],
    }

    merged = _cli(tmp_path, "profile", "--report", raw, "--merged", "--json")
    assert merged.returncode == 0, merged.stderr
    out = json.loads(merged.stdout)
    assert out["profiles"]["profile"]["source"]["phase_binding"] == "call-only"
    assert not out["matrix"], "With unbound setup, do not infer where a skipped receipt was written"


def _selection_fixture(path: Path, raw: Path, *nodes: str) -> Path:
    path.mkdir()
    nodes = tuple(node.removeprefix("src/pkcs11_check/") for node in nodes)
    object_count = sum(node.startswith("testcases/characterization_disposable/") for node in nodes)
    roster = "".join(node + "\n" for node in nodes).encode()
    (path / "case-nodeids.txt").write_bytes(roster)
    report = raw.read_bytes()
    path = path / "profile-selection.json"
    path.write_text(
        json.dumps(
            {
                "schema": "pkcs11-check/profile-selection/1",
                "status": "planned",
                "scope": "quick",
                "selected": len(nodes),
                "read_only_selected": len(nodes) - object_count,
                "session_object_selected": object_count,
                "credential_scope": "public",
                "roster_sha256": hashlib.sha256(roster).hexdigest(),
                "report": {"sha256": hashlib.sha256(report).hexdigest(), "bytes": len(report)},
            }
        ),
        encoding="utf-8",
    )
    return path


def test_bound_plans_compare_cases_unmeasured_by_both_without_changing_observation_matrix(
    tmp_path: Path,
) -> None:
    left = capture(
        tmp_path / "left.jsonl",
        session(
            phase("setup", node=_SINGLE),
            phase("call", node=_SINGLE, facts=[_digest("single", "match")]),
            phase("teardown", node=_SINGLE),
            phase("setup", node=_STREAM),
            phase("call", node=_STREAM, outcome="failed"),
            phase("teardown", node=_STREAM),
        ),
    )
    right = capture(
        tmp_path / "right.jsonl",
        session(
            phase("setup", node=_SINGLE),
            phase("call", node=_SINGLE, facts=[_digest("single", "mismatch")]),
            phase("teardown", node=_SINGLE),
        ),
    )
    originals = [left.read_bytes(), right.read_bytes()]
    left_plan = _selection_fixture(tmp_path / "left", left, _SINGLE, _STREAM, _PENDING)
    right_plan = _selection_fixture(tmp_path / "right", right, _SINGLE, _PENDING)
    sources = ("--report", f"left={left}", "--report", f"right={right}")
    previous = json.loads(_cli(tmp_path, "profile", *sources, "--json").stdout)
    run = _cli(
        tmp_path,
        "profile",
        *sources,
        "--selection",
        f"left={left_plan}",
        "--selection",
        f"right={right_plan}",
        "--json",
    )
    assert run.returncode == 0, run.stderr
    result = json.loads(run.stdout)
    coverage = result.pop("selection_coverage")
    assert result == previous
    assert coverage["bound_profiles"] == ["left", "right"]
    assert coverage["plan_summary"] == {
        "left": {
            "selected": 3,
            "case_states": {"measured": 1, "not-measured": 2},
            "case_evidence": {"retained": 2, "no_retained_attempt": 1, "ambiguous": 0},
        },
        "right": {
            "selected": 2,
            "case_states": {"measured": 1, "not-measured": 1},
            "case_evidence": {"retained": 1, "no_retained_attempt": 1, "ambiguous": 0},
        },
    }
    assert {row["node"]: row["profiles"] for row in coverage["rows"]} == {
        _PENDING.removeprefix("src/pkcs11_check/"): {
            "left": {"state": "not-measured", "collections": []},
            "right": {"state": "not-measured", "collections": []},
        },
        _SINGLE.removeprefix("src/pkcs11_check/"): {
            "left": {"state": "measured", "collections": ["passed"]},
            "right": {"state": "measured", "collections": ["passed"]},
        },
        _STREAM.removeprefix("src/pkcs11_check/"): {
            "left": {"state": "not-measured", "collections": ["failed"]},
            "right": {"state": "not-selected", "collections": []},
        },
    }
    by_label = _cli(tmp_path, "profile", *sources, "--selection", f"left={left_plan}", "--json")
    assert by_label.returncode == 0, by_label.stderr
    assert all(
        row["profiles"]["right"] is None
        for row in json.loads(by_label.stdout)["selection_coverage"]["rows"]
    )
    compact = _cli(
        tmp_path,
        "profile",
        *sources,
        "--selection",
        f"left={left_plan}",
        "--selection",
        f"right={right_plan}",
        "--summary",
    )
    assert compact.returncode == 0, compact.stderr
    assert "selected=3, measured=1, not-measured=2" in compact.stdout
    assert "selected=2, measured=1, not-measured=1" in compact.stdout
    assert "not-selected=" not in compact.stdout
    assert "retained=2, no-retained-attempt=1, ambiguous=0" in compact.stdout
    assert "retained=1, no-retained-attempt=1, ambiguous=0" in compact.stdout
    text = _cli(tmp_path, "profile", *sources, "--selection", f"left={left_plan}")
    assert "Planned case coverage" in text.stdout
    assert (
        "not measured" in text.stdout and _PENDING.removeprefix("src/pkcs11_check/") in text.stdout
    )
    assert "no retained matching attempt" in text.stdout
    assert [left.read_bytes(), right.read_bytes()] == originals


@pytest.mark.parametrize("difference", ["report", "roster", "duplicates", "merged", "old-plan"])
def test_unverified_selection_never_erases_native_measurement(tmp_path: Path, difference: str):
    raw = capture(
        tmp_path / "report.jsonl",
        session(
            phase("setup", node=_SINGLE),
            phase("call", node=_SINGLE, facts=[_digest("single", "match")]),
            phase("teardown", node=_SINGLE),
        ),
    )
    planned = _selection_fixture(
        tmp_path / "other-run",
        raw,
        *([_SINGLE, _SINGLE] if difference == "duplicates" else [_SINGLE, _PENDING]),
    )
    if difference == "report":
        raw.write_bytes(raw.read_bytes() + b"\n")
    elif difference == "roster":
        planned.with_name("case-nodeids.txt").write_text(_PENDING + "\n", encoding="utf-8")
    elif difference == "old-plan":
        data = json.loads(planned.read_bytes())
        del data["report"]
        planned.write_text(json.dumps(data), encoding="utf-8")
    extra = ("--merged",) if difference == "merged" else ()
    run = _cli(tmp_path, "profile", "--report", raw, "--selection", planned, "--json", *extra)
    assert run.returncode == 2
    result = json.loads(run.stdout)
    assert "selection_coverage" not in result
    assert len(result["matrix"]) == 1
    assert result["input_errors"][0]["artifact"] == "profile-selection.json"


def test_coverage_does_not_attribute_two_recorded_paths_with_the_same_case_tail(tmp_path: Path):
    alternate = "other-layout/" + _SINGLE.removeprefix("src/pkcs11_check/")
    raw = capture(
        tmp_path / "report.jsonl",
        session(
            phase("setup", node=_SINGLE),
            phase("call", node=_SINGLE, facts=[_digest("single", "match")]),
            phase("teardown", node=_SINGLE),
            phase("setup", node=alternate),
            phase("call", node=alternate, facts=[_digest("single", "mismatch")]),
            phase("teardown", node=alternate),
        ),
    )
    planned = _selection_fixture(tmp_path / "plan", raw, _SINGLE)
    run = _cli(tmp_path, "profile", "--report", raw, "--selection", planned, "--json")
    assert run.returncode == 0, run.stderr
    result = json.loads(run.stdout)
    assert result["matrix"][0]["profiles"]["profile"]["recorded"] == {"match": 1, "mismatch": 1}
    assert result["selection_coverage"]["rows"][0]["profiles"]["profile"] == {
        "state": "not-measured",
        "collections": [],
        "attribution": "ambiguous-native-node",
    }
    assert result["selection_coverage"]["plan_summary"]["profile"] == {
        "selected": 1,
        "case_states": {"not-measured": 1},
        "case_evidence": {"retained": 0, "no_retained_attempt": 0, "ambiguous": 1},
    }
    text = _cli(tmp_path, "profile", "--report", raw, "--selection", planned)
    assert "ambiguous recorded source paths" in text.stdout
    assert "no retained matching attempt" not in text.stdout


def _saved_absent(tmp_path: Path, case: str = "absent") -> Path:
    from tests.test_characterization_native_profile import run_absent_fixture

    log, counts = run_absent_fixture(tmp_path, case)
    assert counts["digest_calls"] == counts["create_object"] == 0
    return log


@pytest.mark.parametrize("case", ["absent", "empty"])
def test_saved_absent_mechanism_report_explains_the_non_attempt(tmp_path: Path, case: str) -> None:
    log = _saved_absent(tmp_path, case)
    before = _sha(log)
    text = _cli(tmp_path, "profile", "--report", f"fixture={log}")
    assert text.returncode == 0, text.stderr
    out = text.stdout
    for fact in (
        "CKM_SHA256",
        "Not advertised by the selected slot.",
        "Inventory check completed.",
        "Digest not attempted.",
        "Runtime support unknown.",
    ):
        assert fact in out, fact
    assert out.count("Runtime support unknown.") == 2
    assert "2 explained non-attempt(s)" in out
    assert "0 recorded digest result(s)" in out and "0 match(es)" in out
    assert "attempted digest" not in out
    assert "1 distinct mechanism inventory finding(s)" in out
    # The native skip count is unchanged and nothing was measured.
    assert "Collection: skipped=2" in out
    assert "Observed: none" in out
    assert "2 recorded attempt(s) without an observation; behavior unknown." in out
    assert "refused" not in out and "measured match" not in out

    machine = _cli(tmp_path, "profile", "--report", f"fixture={log}", "--json")
    assert machine.returncode == 0, machine.stderr
    data = json.loads(machine.stdout)
    attempts = data["profiles"]["fixture"]["attempts"]
    assert [a["admission"]["reason"] for a in attempts] == ["mechanism_not_advertised"] * 2
    assert all(a["observations"] == [] and a["collection"] == "skipped" for a in attempts)
    assert data["matrix"] == [] and data["input_errors"] == []
    assert "slot" not in json.dumps([a["admission"] for a in attempts])
    assert _sha(log) == before


def test_failed_inventory_report_stays_unknown(tmp_path: Path) -> None:
    log = _saved_absent(tmp_path, "list_failed")
    text = _cli(tmp_path, "profile", "--report", f"fixture={log}")
    assert text.returncode == 0, text.stderr
    assert "Not advertised" not in text.stdout and "non-attempt" not in text.stdout
    assert "Collection: failed=2" in text.stdout


def test_older_skip_report_without_the_record_stays_unknown(tmp_path: Path) -> None:
    log = capture(
        tmp_path / "report.jsonl",
        session(
            phase("setup", node=_SINGLE),
            phase(
                "call",
                "skipped",
                node=_SINGLE,
                longrepr="SHA256 not advertised for this slot; operation not attempted",
            ),
            phase("teardown", node=_SINGLE),
        ),
    )
    text = _cli(tmp_path, "profile", "--report", f"old={log}")
    assert text.returncode == 0, text.stderr
    assert "Collection: skipped=1" in text.stdout
    assert "Not advertised" not in text.stdout and "Runtime support unknown" not in text.stdout
    assert "1 recorded attempt(s) without an observation; behavior unknown." in text.stdout


def test_merged_unbound_text_labels_the_admission_as_call_only(tmp_path: Path) -> None:
    log = _saved_absent(tmp_path)
    text = _cli(tmp_path, "profile", "--merged", "--report", f"m={log}")
    assert text.returncode == 0, text.stderr
    assert "attempts unbound" in text.stdout
    assert "Not advertised by the selected slot." in text.stdout
    assert "2 explained non-attempt(s)" in text.stdout


def test_merged_shards_keep_each_scopes_admission_beside_a_foreign_inventory(
    tmp_path: Path,
) -> None:
    log = _saved_absent(tmp_path)
    first = tmp_path / "first"
    first.mkdir()
    (first / "report.jsonl").write_bytes(log.read_bytes())
    postprocess_jsonl_to_unified(first / "report.jsonl", first / "results.json")
    other = tmp_path / "other"
    other.mkdir()
    raw = capture(
        other / "report.jsonl",
        session(
            special("CoverageReport", mechanism_coverage={"advertised_names": ["CKM_SHA256"]}),
        ),
    )
    postprocess_jsonl_to_unified(raw, other / "results.json")
    merged = tmp_path / "merged"
    merge_shard_dirs([first, other], merged)
    text = _cli(tmp_path, "profile", "--merged", "--report", f"m={merged / 'report.jsonl'}")
    assert text.returncode == 0, text.stderr
    assert text.stdout.count("Not advertised by the selected slot.") == 2
    assert "invalid observation property" not in text.stdout
    assert "1 distinct mechanism(s) across 2 session scopes" not in text.stdout  # one scope
    assert "1 distinct mechanism inventory finding(s)" in text.stdout


@pytest.mark.parametrize("version", ["2", "", None, 1])
def test_results_of_an_unknown_contract_are_not_shown(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], version: object
) -> None:
    raw = tmp_path / "report.jsonl"
    raw.write_text('{"$report_type": "SessionStart"}\n', encoding="utf-8")
    results = tmp_path / "results.json"
    postprocess_jsonl_to_unified(raw, results)
    args = ["profile", "--json", "--report", str(raw), "--results-json", str(results)]
    main(args)
    assert "contract_version" not in capsys.readouterr().err
    payload = json.loads(results.read_text(encoding="utf-8"))
    results.write_text(json.dumps({**payload, "contract_version": version}), encoding="utf-8")
    assert main(args) == 2
    captured = capsys.readouterr()
    assert f"contract_version {version!r} is not known" in captured.err
    assert "diagnostic_summary" not in captured.out


@pytest.mark.parametrize(("other", "code"), [("a" * 32, 0), ("b" * 32, 2), (None, 0)])
def test_results_of_another_run_are_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], other: str | None, code: int
) -> None:
    """They also say how to read the report, so the numbers of the module would change."""
    raw = tmp_path / "report.jsonl"
    raw.write_text(
        '{"$report_type": "SessionStart"}\n'
        + json.dumps({"$report_type": "ProvenanceReport", "run_ids": ["a" * 32]})
        + "\n",
        encoding="utf-8",
    )
    results = tmp_path / "results.json"
    postprocess_jsonl_to_unified(raw, results)
    payload = json.loads(results.read_text(encoding="utf-8"))
    payload.pop("run_ids", None)
    if other is not None:
        payload["run_ids"] = [other]
    payload["shards"] = {"count": 2}
    results.write_text(json.dumps(payload), encoding="utf-8")
    args = ["profile", "--json", "--report", str(raw), "--results-json", str(results)]
    assert main(args) == code
    captured = capsys.readouterr()
    profile = json.loads(captured.out)["profiles"]["profile"]
    if code:
        assert "profile results.json: it is from another run than the report" in captured.err
        assert "diagnostic_summary" not in profile
        assert profile["source"]["phase_binding"] != "call-only"
    else:
        assert captured.err == ""
        assert profile["diagnostic_summary"]["reported_merged"] is True
