"""Policy accounting is never substituted for raw failure observations."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from tests.test_characterize import document
from tests.test_characterize_streams import native
from tests.test_characterize_verification import cli


def receipt(raw: Path) -> dict[str, Any]:
    return {
        "schema": 1,
        "status": "reviewed",
        "policy_sha256": "a" * 64,
        "report_sha256": hashlib.sha256(raw.read_bytes()).hexdigest(),
        "cases": [
            {
                "nodeid": "private/operation.py::test_something",
                "note": "a private note",
                "reason": "wrong_result",
                "decision": "expected",
                "observed": "failed",
            }
        ],
        "remaining": {"failed": 0, "xfailed": 0},
    }


def save(tmp_path: Path, block: object, tag: str, *ledgers: Path) -> tuple[Path, Path]:
    original = tmp_path / (tag + ".summary")
    data = document("CKM_AES_GCM")
    data["expected_failures"] = block
    original.write_text(json.dumps(data))
    snapshot = tmp_path / (tag + ".profile")
    opts = [y for ledger in ledgers for y in ("--ledger", ledger)]
    cli(original, *opts, "--save", snapshot)
    return original, snapshot


def test_audit_keeps_policy_remaining_and_raw_failures_separate(tmp_path: Path) -> None:
    raw, ledger = native(tmp_path, "orange")
    source, snap = save(tmp_path, receipt(raw), "one", ledger)
    ordinary = cli(snap)
    assert ordinary["current"]["sources"][0]["summary"]["failed"] == 1
    assert b"private note" not in snap.read_bytes()
    options = [snap, "--verify-report", source, "--verify-ledger", ledger]
    without = cli(*options)["policy_reviews"][0]
    assert without["raw_counts"] == {"failed": 1, "xfailed": 0} and without[
        "reported_remaining"
    ] == {"failed": 0, "xfailed": 0}
    assert without["counts_reconcile"] is True and without["decision_counts"] == {"expected": 1}
    assert without["stream_link"]["state"] == "not_checked"
    result = cli(*options, "--verify-stream", raw)
    reviewed = result["policy_reviews"][0]
    assert reviewed["stream_link"] == {
        "state": "same_supplied_bytes",
        "ledger_claims": [hashlib.sha256(ledger.read_bytes()).hexdigest()],
    }
    assert reviewed["policy_replayed"] is False
    # The fixture purposely reviewed a failure where this synthetic raw ledger has a passing call.
    # Byte references are not evidence that the stored review was correct.
    assert "private note" not in json.dumps(result) and "private/operation" not in json.dumps(
        result
    )


def test_partial_or_inconsistent_policy_block_never_suppresses_original(tmp_path: Path) -> None:
    raw, _ = native(tmp_path, "apple")
    bad = receipt(raw)
    bad["remaining"]["failed"] = 1
    src, snap = save(tmp_path, bad, "bad")
    row = cli(snap, "--verify-report", src)["policy_reviews"][0]
    assert row["counts_reconcile"] is False and row["raw_counts"]["failed"] == 1
    assert row["reported_remaining"]["failed"] == 1
    partial = receipt(raw)
    partial.update(status="unverified", remaining=None)
    partial["cases"][0]["decision"] = "unverified"
    src, snap = save(tmp_path, partial, "partial")
    other = cli(snap, "--verify-report", src)["policy_reviews"][0]
    assert other["reported_status"] == "unverified" and other["counts_reconcile"] is None
    assert other["reported_remaining"] is None and other["decision_counts"] == {"unverified": 1}
    src, snap = save(tmp_path, {"schema": 999, "status": "secret-state"}, "future")
    val = cli(snap, "--verify-report", src)["policy_reviews"][0]
    assert val["reported_status"] == "unrecognized" and val["counts_reconcile"] is None
    assert "secret-state" not in json.dumps(val)
