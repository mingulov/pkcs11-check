"""Saved Provider Behavior Profile through the public report command, no provider."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

from pkcs11_check.core._jsonl_extract import postprocess_jsonl_to_unified
from pkcs11_check.core.merge import merge_shard_dirs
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
            "PYTHONPATH": str(checkout / "src"),
        },
        capture_output=True,
        text=True,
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
    assert "recorded refusal" in text.stdout and "CKR=0x54" in text.stdout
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

    merged = _cli(tmp_path, "profile", "--report", raw, "--merged", "--json")
    assert merged.returncode == 0, merged.stderr
    out = json.loads(merged.stdout)
    assert out["profiles"]["profile"]["source"]["phase_binding"] == "call-only"
    assert not out["matrix"], "With unbound setup, do not infer where a skipped receipt was written"
