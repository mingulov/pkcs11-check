"""Native quality negative lists answer a different question from clean ledger triplets."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from pkcs11_check.cli.app import app
from tests._plain_cli_runner import PlainCliRunner
from tests.test_characterize_cases import ONE, TWO, key, write


def run(*opts: object, code: int = 0) -> dict[str, Any]:
    r = PlainCliRunner().invoke(app, ["characterize", *map(str, opts), "--output", "json"])
    assert r.exit_code == code, (r.output, r.exception)
    value = json.loads(r.output)
    assert isinstance(value, dict)
    return value


def file(path: Path, value: dict[str, Any]) -> Path:
    path.write_text(json.dumps(value))
    return path


def req(path: Path) -> Path:
    return file(
        path,
        {
            "schema": "pkcs11-check/requirements/1",
            "basis": "case_triplets",
            "require": {"app": [ONE, TWO], "other": [ONE]},
        },
    )


def quality(path: Path, nodes: list[str], count: int) -> Path:
    return file(
        path,
        {
            "schema_version": "1",
            "summary": {"test_records": count},
            "never_passed_nodeids": nodes,
            "data_quality_warnings": ["local-sensitive-text"],
        },
    )


def test_quality_only_preserves_negative_membership_without_inventing_positive_cases(
    tmp_path: Path,
) -> None:
    q = quality(tmp_path / "quality", [ONE], 2)
    r = run(
        "--quality-report", q, "--quality-report", q, "--requirements", req(tmp_path / "question")
    )
    assert r["basis"] == "native_quality_never_passed_list"
    assert r["references"] == 3 and r["distinct_requested"] == 2
    assert r["distinct_quality_reports"] == 1 and r["duplicate_inputs"] == 1
    assert r["listed_by_any"] == [key(ONE)] and r["not_listed_by_any"] == 1
    assert r["ledger_comparison"]["state"] == "not_supplied"
    row = r["quality_reports"][0]
    assert row["listed_for_requirement"] == {"app": 1, "other": 1} and row["explicitly_listed"] == [
        key(ONE)
    ]
    assert row["sha256"] == hashlib.sha256(q.read_bytes()).hexdigest()
    assert not row["holds"] and r["shared_origin_verified"] is False
    assert "local-sensitive-text" not in json.dumps(r) and ONE not in json.dumps(r)


def test_same_case_contrasting_records_do_not_verify_input_binding(tmp_path: Path) -> None:
    q = quality(tmp_path / "quality", [ONE, TWO], 2)
    p = write(tmp_path / "ledger", [(ONE, 0, "failed"), (ONE, 1, "passed"), (TWO, 0, "passed")])
    query = req(tmp_path / "question")
    r = run("--ledger", p, "--quality-report", q, "--requirements", query)
    contrast = r["ledger_comparison"]
    assert contrast["eligible_clean_triplet"] == [key(TWO)]
    assert contrast["eligible_passing_call_without_clean_triplet"] == [key(ONE)]
    assert contrast["eligible_failed_phase"] == [key(ONE)]
    assert r["shared_origin_verified"] is False and "compatibility_verdict" not in r
    bad = quality(tmp_path / "held", [ONE, TWO], 1)
    invalid = tmp_path / "invalid"
    invalid.write_text("hidden-example")
    partial = run(
        "--quality-report",
        q,
        "--quality-report",
        bad,
        "--quality-report",
        invalid,
        "--requirements",
        query,
        code=1,
    )
    assert len(partial["quality_reports"]) == 2 and partial["unreadable_inputs"] == [3]
    assert sum(bool(row["holds"]) for row in partial["quality_reports"]) == 1
    assert "hidden-example" not in json.dumps(partial)
    assert (
        run("--quality-report", q, "--requirements", query, "--save", tmp_path / "no", code=2)[
            "status"
        ]
        == "error"
    )
    assert not (tmp_path / "no").exists()


def test_invalid_or_unlisted_is_not_clearance_and_native_ids_are_literal(tmp_path: Path) -> None:
    raw_literal = "sha256:" + "a" * 64
    exact = hashlib.sha256(raw_literal.encode()).hexdigest()
    request = file(
        tmp_path / "req",
        {
            "schema": "pkcs11-check/requirements/1",
            "basis": "case_triplets",
            "require": {"app": ["sha256:" + exact, raw_literal]},
        },
    )
    q = quality(tmp_path / "quality", [raw_literal], 1)
    result = run("--quality-report", q, "--requirements", request)
    assert result["listed_by_any"] == [exact] and result["not_listed_by_any"] == 1
    bad = tmp_path / "invalid"
    bad.write_text("{}")
    absent = run("--quality-report", bad, "--requirements", request, code=1)
    assert absent["not_listed_by_any"] is None and not absent["all_inputs_usable"]
    held = quality(tmp_path / "hold", [raw_literal, raw_literal], 1)
    check = run("--quality-report", held, "--requirements", request, code=1)
    assert check["listed_only_on_held_reports"] == [exact]
    assert check["quality_reports"][0]["holds"] == ["duplicate normalized list entries"]
