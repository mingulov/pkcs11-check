"""Distinguish a raw stream's declared byte identity from verified event semantics."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from pkcs11_check.cli.app import app
from tests._plain_cli_runner import PlainCliRunner
from tests.test_characterize_cases import mutate
from tests.test_characterize_verification import cli


def native(root: Path, label: str) -> tuple[Path, Path]:
    raw = root / (label + ".raw")
    ledger = root / (label + ".ledger")
    rows = [
        {"$report_type": "SessionStart"},
        {
            "$report_type": "TestReport",
            "nodeid": "ordinary.py::blue",
            "when": "call",
            "outcome": "passed",
            "duration": 0.0,
            "private_irrelevant_note": label,
        },
        {"$report_type": "SessionFinish", "exitstatus": 0},
    ]
    raw.write_bytes(b"".join(json.dumps(r).encode() + b"\n" for r in rows))
    result = PlainCliRunner().invoke(
        app, ["evidence-export", str(raw), str(ledger), "--output", "json"]
    )
    assert result.exit_code == 0, (result.output, result.exception)
    return raw, ledger


def test_streams_distinguish_same_cases_and_return_partial_coverage(tmp_path: Path) -> None:
    a, one = native(tmp_path, "first-private")
    b, two = native(tmp_path, "other-private")
    p = tmp_path / "profile"
    cli("--ledger", one, "--ledger", two, "--save", p)
    opts = [p, "--verify-ledger", two, "--verify-ledger", one]
    half = cli(*opts, "--verify-stream", a, code=1)
    assert half["all_expected_matched"] and not half["all_verified"]
    h = half["raw_streams"]
    tags = {x: hashlib.sha256(x.read_bytes()).hexdigest() for x in (a, b, one, two)}
    assert h["unmatched_ledgers"] == [tags[two]]
    assert h["inputs"][0]["matching_ledgers"] == [tags[one]]
    both = cli(*opts, "--verify-stream", b, "--verify-stream", a, "--verify-stream", a)
    r = both["raw_streams"]
    assert both["all_verified"] and r["all_declared_bytes_matched"] and not r["events_replayed"]
    assert r["inputs"][0]["matching_ledgers"] == [tags[two]]
    assert r["distinct_matched_streams"] == 2
    assert "private" not in json.dumps(r) and tmp_path.as_posix() not in json.dumps(r)


def test_matching_bytes_do_not_verify_a_ledger_was_derived_from_them(tmp_path: Path) -> None:
    a, one = native(tmp_path, "source")
    b, two = native(tmp_path, "unrelated")
    fake = tmp_path / "claim"
    fake.write_bytes(one.read_bytes())
    # Header claims the unrelated bytes and the archived row is also changed independently.
    mutate(
        fake,
        0,
        raw_stream_sha256=hashlib.sha256(b.read_bytes()).hexdigest(),
        raw_stream_bytes=len(b.read_bytes()),
    )
    mutate(fake, 1, outcome="failed")
    p = tmp_path / "saved"
    cli("--ledger", fake, "--save", p)
    audit = cli(p, "--verify-ledger", fake, "--verify-stream", b)
    assert audit["raw_streams"]["all_declared_bytes_matched"]
    assert not audit["raw_streams"]["events_replayed"]
    assert "counter mismatch" in cli(p)["current"]["cases"]["sources"][0]["holds"]
    bad = cli(p, "--verify-ledger", fake, "--verify-stream", a, code=1)["raw_streams"]
    assert bad["inputs"][0]["comparison"] == "not_claimed"
    assert cli(p, "--verify-stream", b, code=2)["status"] == "error"


def test_invalid_stream_partial_and_declared_length_conflict(tmp_path: Path) -> None:
    raw, ledger = native(tmp_path, "input")
    mutate(ledger, 0, raw_stream_bytes=len(raw.read_bytes()) + 1)
    p = tmp_path / "saved"
    cli("--ledger", ledger, "--save", p)
    h = cli(
        p,
        "--verify-ledger",
        ledger,
        "--verify-stream",
        raw,
        "--verify-stream",
        tmp_path / "nonexistent",
        code=1,
    )["raw_streams"]
    assert [r["comparison"] for r in h["inputs"]] == ["declared_length_conflict", "unreadable"]
    assert not h["all_declared_bytes_matched"] and h["distinct_matched_streams"] == 0
