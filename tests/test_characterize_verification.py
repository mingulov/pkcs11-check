"""Original artifacts independently reproduce (or contradict) a saved projection."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from pkcs11_check.cli.app import app
from tests._plain_cli_runner import PlainCliRunner
from tests.test_characterize import document
from tests.test_characterize_cases import ONE, write


def cli(*args: object, code: int = 0) -> dict[str, Any]:
    r = PlainCliRunner().invoke(app, ["characterize", *map(str, args), "--output", "json"])
    assert r.exit_code == code, (r.exit_code, r.output, r.exception)
    result = json.loads(r.output)
    assert isinstance(result, dict)
    return result


def reseal(path: Path, obj: dict[str, Any]) -> None:
    # A checksum can be recomputed by anyone; auditing the original source is distinct.
    del obj["digest"]
    raw = json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode()
    obj["digest"] = hashlib.sha256(raw).hexdigest()
    path.write_text(json.dumps(obj))


def test_verified_bytes_are_separate_from_a_saved_profile_checksum(tmp_path: Path) -> None:
    raw = tmp_path / "raw"
    doc = document("CKM_AES_GCM")
    doc["provenance"]["framework"]["version"] = "0.3.17-4-g0123456"
    raw.write_text(json.dumps(doc))
    ledger = write(tmp_path / "ledger", [(ONE, 0, "failed")])
    saved = tmp_path / "saved"
    digest = cli(raw, "--ledger", ledger, "--save", saved)["current"]["digest"]
    subset = cli(saved, "--verify-report", raw, code=1)
    assert (
        not subset["all_verified"]
        and subset["exact_count"] == 1
        and len(subset["unmatched_expected"]) == 1
    )
    verified = cli(
        saved,
        "--verify-report",
        raw,
        "--verify-ledger",
        ledger,
        "--verify-ledger",
        ledger,
        "--expect",
        digest,
    )
    assert verified["all_verified"] and verified["exact_count"] == 2
    assert len(verified["inputs"]) == 3 and not verified["unmatched_expected"]
    assert {r["comparison"] for r in verified["inputs"]} == {"exact"}
    assert "private-owner" not in json.dumps(verified) and tmp_path.as_posix() not in json.dumps(
        verified
    )
    snapshot = json.loads(saved.read_bytes())
    original = saved.read_bytes()
    old = tmp_path / "older"
    snapshot["sources"][0]["framework_version"] = None
    reseal(old, snapshot)
    discrepancy = cli(old, "--verify-report", raw, "--verify-ledger", ledger, code=1)
    assert discrepancy["inputs"][0]["comparison"] == "consistent_with_earlier_version_projection"
    assert discrepancy["inputs"][0]["different_fields"] == ["framework_version"]
    assert discrepancy["exact_count"] == 1 and not discrepancy["unmatched_expected"]
    snapshot = json.loads(old.read_bytes())
    snapshot["sources"][0]["summary"]["failed"] = 0
    altered = tmp_path / "changed"
    reseal(altered, snapshot)
    assert cli(altered)["current"]["digest"] == json.loads(altered.read_bytes())["digest"]
    audit = cli(altered, "--verify-report", raw, "--verify-ledger", ledger, code=1)
    assert audit["inputs"][0]["comparison"] == "projection_mismatch"
    assert set(audit["inputs"][0]["different_fields"]) == {"framework_version", "summary"}
    assert saved.read_bytes() == original


def test_audit_does_not_import_extras_or_destroy_partial_results(tmp_path: Path) -> None:
    raw = tmp_path / "raw"
    raw.write_text(json.dumps(document("CKM_AES_GCM")))
    unrelated = tmp_path / "extra"
    unrelated.write_text(json.dumps(document("CKM_ECDSA")))
    bad = tmp_path / "bad"
    bad.write_text("private-must-not-leak")
    saved = tmp_path / "saved"
    cli(raw, "--save", saved)
    result = cli(
        saved, "--verify-report", raw, "--verify-report", unrelated, "--verify-report", bad, code=1
    )
    assert result["inputs"][0]["comparison"] == "exact"
    assert result["inputs"][1]["comparison"] == "not_in_profile"
    assert result["inputs"][2]["comparison"] == "unreadable"
    assert (
        result["exact_count"] == 1
        and not result["all_verified"]
        and not result["unmatched_expected"]
    )
    assert "private-must-not-leak" not in json.dumps(result)
    assert cli(raw, "--verify-report", raw, code=2)["status"] == "error"
    untouched = tmp_path / "not-created"
    assert cli(saved, "--verify-report", raw, "--save", untouched, code=2)["status"] == "error"
    assert not untouched.exists()


def test_exact_ledger_does_not_authenticate_its_earlier_event_stream(tmp_path: Path) -> None:
    raw_claim = "a" * 64
    ledger = write(tmp_path / "ledger", [(ONE, 0, "failed")], raw=raw_claim)
    saved = tmp_path / "saved"
    cli("--ledger", ledger, "--save", saved)
    assert cli(saved, "--verify-ledger", ledger)["all_verified"]
    altered = tmp_path / "altered"
    snapshot = json.loads(saved.read_bytes())
    snapshot["ledgers"][0]["raw_sha256"] = "b" * 64
    reseal(altered, snapshot)
    result = cli(altered, "--verify-ledger", ledger, code=1)
    assert result["inputs"][0]["different_fields"] == ["raw_sha256"]
    assert result["inputs"][0]["comparison"] == "projection_mismatch"
    assert not result["all_expected_matched"]
    assert cli(saved, "--verify-ledger", ledger, "--expect", "0" * 64, code=2)["status"] == "error"


def test_same_case_evidence_can_come_from_different_declared_checker_revisions(
    tmp_path: Path,
) -> None:
    def named(path: Path, sha: str, plan: str, count: int) -> Path:
        ledger = write(path, [(ONE, 0, "passed")])
        lines = [json.loads(v) for v in ledger.read_bytes().splitlines()]
        lines[0].update(
            framework_sha=sha,
            planned_collection_hash=plan,
            planned_count=count,
            corpus_hash="e" * 64,
            disabled_hash="private-project-label",
        )
        ledger.write_bytes(b"".join(json.dumps(v).encode() + b"\n" for v in lines))
        return ledger

    a = named(tmp_path / "a", "a" * 40, "c" * 64, 10)
    b = named(tmp_path / "b", "b" * 40, "c" * 64, 10)
    snapshot = tmp_path / "saved"
    before = tmp_path / "previous"
    cli("--ledger", a, "--save", before)
    comparison = cli("--ledger", b, "--against", before)
    assert comparison["change"]["case_corpus"]["retained"] == 1
    cli("--ledger", a, "--ledger", b, "--save", snapshot)
    value = cli(snapshot, "--verify-ledger", a, "--verify-ledger", b, "--verify-ledger", b)
    context = value["verified_ledger_context"]
    assert context["verified_ledgers"] == 2 and context["expected_ledgers"] == 2
    assert context["fields"]["framework_sha"]["state"] == "different"
    assert context["fields"]["planned_collection_hash"]["state"] == "same_reported_value"
    assert context["fields"]["corpus_hash"]["state"] == "same_reported_value"
    assert context["fields"]["disabled_hash"]["state"] == "unknown"
    assert context["planned_count"]["positive_values"] == [10]
    assert "private-project-label" not in json.dumps(value)
    assert "coverage" not in context["planned_count"]
    partial = cli(snapshot, "--verify-ledger", a, code=1)["verified_ledger_context"]
    assert partial["verified_ledgers"] == 1 and partial["expected_ledgers"] == 2
    assert partial["fields"]["framework_sha"]["state"] == "one_report"
    unknown = named(tmp_path / "c", "0" * 40, "", -1)
    extended = tmp_path / "extended"
    cli(snapshot, "--ledger", unknown, "--save", extended)
    wider = cli(extended, "--verify-ledger", a, "--verify-ledger", b, "--verify-ledger", unknown)
    fields = wider["verified_ledger_context"]["fields"]
    assert fields["framework_sha"]["state"] == "different"
    assert len(fields["framework_sha"]["unknown"]) == 1
    assert fields["planned_collection_hash"]["state"] == "partially_reported"
    assert wider["verified_ledger_context"]["planned_count"]["invalid_negative"] == 1
