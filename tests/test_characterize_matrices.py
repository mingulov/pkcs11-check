"""Legacy aggregate archives remain evidence of counts, never native case outcomes."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from pkcs11_check.cli.app import app
from tests._plain_cli_runner import PlainCliRunner


def run(*opts: object, code: int = 0) -> dict[str, Any]:
    r = PlainCliRunner().invoke(app, ["characterize", *map(str, opts), "--output", "json"])
    assert r.exit_code == code, (r.output, r.exception)
    return json.loads(r.output)


def archive(path: Path, rows: list[Any], day: str = "2026-03-01") -> Path:
    path.write_text(
        json.dumps({"generated_at": day, "records": rows, "private_note": "secret commentary"})
    )
    return path


def row(ref: str, failed: int, **extra: Any) -> dict[str, Any]:
    return {
        "target": "private-target",
        "artifact": ref,
        "summary": {"failed": failed, "passed": 5, "total": failed + 5},
        **extra,
    }


def test_same_reference_can_disagree_equal_counts_can_have_different_references(
    tmp_path: Path,
) -> None:
    a = archive(
        tmp_path / "a", [row("private-A", 2, estimated_post_fix_failed=0, carried_over=True)]
    )
    b = archive(tmp_path / "b", [row("private-A", 3), row("private-B", 2)])
    args = ["--matrix", a, "--matrix", b, "--matrix", a]
    v = run(*args)
    assert v["distinct_files"] == 2 and v["input_count"] == 3 and v["record_count"] == 3
    assert v["rows_with_reported_failures"] == 3 and v["rows_with_estimates"] == 1
    assert (
        len(v["same_reference_different_counts"]) == len(v["same_counts_different_references"]) == 1
    )
    groups = [v["same_reference_different_counts"][0], v["same_counts_different_references"][0]]
    assert [len(g["rows"]) for g in groups] == [2, 2]
    first = [
        r for r in v["rows"] if r["source_sha256"] == hashlib.sha256(a.read_bytes()).hexdigest()
    ][0]
    assert (
        first["ordinal"] == 1
        and first["summary"]["failed"] == 2
        and first["estimated_failed"] == 0
        and first["carried_over"] is True
    )
    assert all(r["reconciliation"] == "reported_outcomes_sum_to_total" for r in v["rows"])
    assert (
        "private-target" not in json.dumps(v)
        and "private-A" not in json.dumps(v)
        and "secret commentary" not in json.dumps(v)
    )
    assert run(*args, "--matrix-target", "private-target")["rows"] == v["rows"]
    assert run(*args, "--matrix-target", "not-here")["rows"] == []


def test_partial_archives_preserve_other_rows_and_files_without_silent_zeroes(
    tmp_path: Path,
) -> None:
    a = archive(
        tmp_path / "good-part",
        [
            row("ref", 1),
            {
                "target": "private-target",
                "summary": {"failed": True, "passed": 1, "total": 3, "unrecognized": 9},
            },
            17,
        ],
    )
    bad = tmp_path / "broken"
    bad.write_text("{")
    b = archive(
        tmp_path / "valid",
        [{"target": "private-target", "summary": {"passed": 5, "total": 4}, "carried_over": False}],
    )
    v = run(
        "--matrix", a, "--matrix", bad, "--matrix", b, "--matrix", tmp_path / "unavailable", code=1
    )
    assert not v["all_inputs_usable"] and v["record_count"] == 4 and len(v["rows"]) == 4
    simple = [r for r in v["rows"] if r["summary"] == {"passed": 1, "total": 3}][0]
    assert simple["unrecognized_count_fields"] == 1 and simple["reconciliation"] == "unassessed"
    assert any("invalid_outcome_count" in r["issues"] for r in v["rows"])
    assert any(
        r["reconciliation"] == "reported_outcomes_disagree_with_total"
        and r["carried_over"] is False
        for r in v["rows"]
    )
    assert sum(i["status"] == "invalid_document" for i in v["inputs"]) == 1
    assert sum(i["status"] == "unreadable" for i in v["inputs"]) == 1
    assert sum(i["status"] == "partial" for i in v["inputs"]) == 2


def test_child_diagnostics_not_added_to_outcomes_and_mode_does_not_create_profile(
    tmp_path: Path,
) -> None:
    p = archive(
        tmp_path / "m", [{"target": "x", "summary": {"failed": 1, "total": 1, "child_crash": 1}}]
    )
    v = run("--matrix", p)
    assert v["rows"][0]["reconciliation"] == "reported_outcomes_sum_to_total"
    assert v["rows"][0]["summary"] == {"failed": 1, "total": 1, "child_crash": 1}
    dest = tmp_path / "should-not-exist"
    run("--matrix", p, "--save", dest, code=2)
    run("--matrix", p, "--function", "C_Digest", code=2)
    run("--demo", "--matrix-target", "x", code=2)
    assert not dest.exists()


def test_generation_date_does_not_replace_sweep_or_authenticate_a_slot(tmp_path: Path) -> None:
    p = archive(
        tmp_path / "m",
        [
            row("a", 0, sweep_date="2026-02-01", slot=0, status="slot-0-scoped"),
            row("a", 0, slot=-1, status="private-environment-description", sweep_date="not-a-date"),
        ],
    )
    v = run("--matrix", p, code=1)
    first, second = v["rows"]
    assert v["inputs"][0]["generated_at"] == "2026-03-01"
    assert (first["reported_sweep_date"], first["reported_slot"], first["reported_scope"]) == (
        "2026-02-01",
        0,
        "slot-0-scoped",
    )
    assert (second["reported_sweep_date"], second["reported_slot"], second["reported_scope"]) == (
        None,
        None,
        None,
    )
    assert "private-environment-description" not in json.dumps(v)
    assert {"invalid_sweep_date", "invalid_slot", "unrecognized_scope"} <= set(second["issues"])


def test_missing_counter_vs_explicit_zero_is_not_a_numeric_disagreement(tmp_path: Path) -> None:
    a = row("same-ref", 1)
    b = row("same-ref", 1)
    b["summary"]["crash_limited"] = 0
    v = run("--matrix", archive(tmp_path / "m", [a, b]))
    group = v["same_reference_different_counts"][0]
    assert group["count_fields_with_different_values"] == []
    assert group["count_fields_missing_on_some_rows"] == ["crash_limited"]
    c = row("same-ref", 2)
    all_three = run("--matrix", archive(tmp_path / "m", [a, b, c]))[
        "same_reference_different_counts"
    ][0]
    assert all_three["count_fields_with_different_values"] == ["failed", "total"]
    assert all_three["count_fields_missing_on_some_rows"] == ["crash_limited"]


def test_file_skips_and_nested_failure_counts_never_replace_case_outcomes(tmp_path: Path) -> None:
    a = row("r", 2, shards=1, units=6, file_skipped_units=0, ckr_operation_active_failures=1)
    a["summary"].update(skipped=3, total=10)
    b = row("s", 1, file_skipped_units=4)
    c = row("u", 1, units=True, shards=-1)
    v = run("--matrix", archive(tmp_path / "m", [a, b, c]), code=1)
    r, s, t = v["rows"]
    assert r["summary"]["skipped"] == 3 and r["summary"]["failed"] == 2
    assert r["reported_work"] == {"shards": 1, "units": 6, "file_skipped_units": 0}
    assert r["reported_ckr_operation_active_failures"] == 1
    assert s["reported_work"] == {"shards": None, "units": None, "file_skipped_units": 4}
    assert s["reported_ckr_operation_active_failures"] is None
    assert t["reported_work"] == {"shards": None, "units": None, "file_skipped_units": None}
    assert {"invalid_units", "invalid_shards"} <= set(t["issues"])
    assert v["rows_with_reported_file_skips"] == 1
    assert v["rows_with_file_skip_count_but_no_unit_count"] == 1
