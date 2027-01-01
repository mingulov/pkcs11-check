import json
from pathlib import Path
from typing import Any

import pytest
from typer import Exit

from pkcs11_check.cli.app import app
from pkcs11_check.core._report_records import (
    _build_detail_from_report_records,
    _isolated_unit_report,
    proved_zero_detail,
    unprovable_count_detail,
)
from pkcs11_check.core.compare_results import (
    ResultsComparison,
    compare_results,
    load_results,
    normalize_target,
    status_class,
)
from pkcs11_check.core.file_runner import UNIT_STATUS_PRIORITY
from tests._plain_cli_runner import PIPED, PlainCliRunner


def test_status_class_known_unit_statuses() -> None:
    assert status_class("passed") == "pass"
    for s in ("failed", "crashed", "timeout"):
        assert status_class(s) == "failure"
    for s in ("empty", "crash_limited", "escalated"):
        assert status_class(s) == "skipped"


def test_status_class_unknown_is_not_silently_pass() -> None:
    # The latent bug being fixed: an unrecognized status must NOT map to "pass".
    assert status_class("totally-new-status") == "unknown"


def _cmp(
    base_map: dict[str, str],
    base_sum: dict[str, int],
    curr_map: dict[str, str],
    curr_sum: dict[str, int],
) -> ResultsComparison:
    return compare_results(base_map, base_sum, curr_map, curr_sum)


def test_failure_count_increase_inside_red_files_is_regression() -> None:
    base = {"summary": {"failed": 3}, "map": {"f.py": "failed"}}
    curr = {"summary": {"failed": 50}, "map": {"f.py": "failed"}}
    c = _cmp(base["map"], base["summary"], curr["map"], curr["summary"])  # type: ignore[arg-type]
    assert c.has_regressions is True


def test_failure_count_decrease_is_no_regression() -> None:
    c = _cmp({"f.py": "failed"}, {"failed": 50}, {"f.py": "failed"}, {"failed": 3})
    assert c.has_regressions is False


def test_a_failure_that_became_a_crash_is_a_regression() -> None:
    counts = {"failed": 2, "crashed": 0}, {"failed": 1, "crashed": 1}
    assert _cmp({"a.py": "failed"}, counts[0], {"a.py": "failed"}, counts[1]).has_regressions
    assert not _cmp({"a.py": "failed"}, counts[1], {"a.py": "failed"}, counts[0]).has_regressions


def test_lost_coverage_previously_passing_target_now_absent_is_regression() -> None:
    c = _cmp({"a.py": "passed"}, {"passed": 1}, {}, {})
    assert "a.py" in c.lost_coverage
    assert c.has_regressions is True


def test_new_failure_crossing_is_regression() -> None:
    c = _cmp({"a.py": "passed"}, {"passed": 1}, {"a.py": "crashed"}, {"crashed": 1})
    assert "a.py" in c.new_failures
    assert c.has_regressions is True


def test_unknown_status_in_current_is_flagged_not_hidden() -> None:
    c = _cmp({"a.py": "passed"}, {"passed": 1}, {"a.py": "weird"}, {})
    assert ("a.py", "weird") in c.unknown_statuses
    assert c.has_regressions is True  # conservative: never silently pass


def test_unknown_status_identical_in_both_files_is_still_flagged() -> None:
    # An unrecognized status present identically in baseline and current must not be silently
    # skipped by the equality short-circuit; compare-results must never let an unknown pass.
    c = _cmp({"a.py": "weird"}, {}, {"a.py": "weird"}, {})
    assert ("a.py", "weird") in c.unknown_statuses
    assert c.has_regressions is True


def test_status_class_covers_every_framework_unit_status() -> None:
    # Structural binding: every status the producer can emit must classify to a
    # real (non-"unknown") class. A new status added to the producer fails here.
    for status in UNIT_STATUS_PRIORITY:
        assert status_class(status) != "unknown", f"unhandled unit status: {status}"


# ---------------------------------------------------------------------------
# CLI smoke tests
# ---------------------------------------------------------------------------


def _write(p: Path, units: list[tuple[str, str]], summary: dict[str, int]) -> None:
    p.write_text(
        json.dumps({"units": [{"target": t, "status": s} for t, s in units], "summary": summary}),
        encoding="utf-8",
    )


def test_cli_exit_0_when_no_regression(tmp_path: Path) -> None:
    base = tmp_path / "b.json"
    curr = tmp_path / "c.json"
    _write(base, [("a.py", "passed")], {"passed": 1})
    _write(curr, [("a.py", "passed")], {"passed": 1})
    r = PlainCliRunner().invoke(app, ["compare-results", str(base), str(curr)])
    assert r.exit_code == 0


def test_cli_exit_1_on_regression(tmp_path: Path) -> None:
    base = tmp_path / "b.json"
    curr = tmp_path / "c.json"
    _write(base, [("a.py", "passed")], {"passed": 1})
    _write(curr, [("a.py", "crashed")], {"crashed": 1})
    r = PlainCliRunner().invoke(app, ["compare-results", str(base), str(curr)])
    assert r.exit_code == 1


def test_cli_no_fail_forces_exit_0_on_regression(tmp_path: Path) -> None:
    base = tmp_path / "b.json"
    curr = tmp_path / "c.json"
    _write(base, [("a.py", "passed")], {"passed": 1})
    _write(curr, [("a.py", "crashed")], {"crashed": 1})
    r = PlainCliRunner().invoke(app, ["compare-results", str(base), str(curr), "--no-fail"])
    assert r.exit_code == 0


def test_cli_exit_2_on_missing_file(tmp_path: Path) -> None:
    r = PlainCliRunner().invoke(
        app, ["compare-results", str(tmp_path / "nope.json"), str(tmp_path / "nope2.json")]
    )
    assert r.exit_code == 2


def test_load_results_reads_statuses_the_writer_produces(tmp_path: Path) -> None:
    from pkcs11_check.core.file_runner import (
        FileRunResult,
        FileRunState,
        write_isolated_json_report,
    )

    # One unit per real status, built and written by the framework's own writer.
    # An escalated unit with the return code of a crash is reported as crashed.
    results = [
        FileRunResult(f"{s}.py::t", s, 0 if s in {"passed", "escalated"} else -1, 0.1)
        for s in UNIT_STATUS_PRIORITY
    ]
    state = FileRunState(units=[r.target for r in results], fingerprint="x", results=results)
    out = tmp_path / "results.json"
    write_isolated_json_report(out, state)

    target_map, _summary = load_results(out)
    produced = set(target_map.values())
    assert produced == set(UNIT_STATUS_PRIORITY)
    # Every produced unit status classifies to a non-"unknown" bucket.
    for s in produced:
        assert status_class(s) != "unknown", f"writer produced unhandled status: {s}"


# ---------------------------------------------------------------------------
# F21: compare-results keys testcases-root-relative
# ---------------------------------------------------------------------------


def test_normalize_target_cases() -> None:
    assert normalize_target("/x/main/src/pkcs11_check/testcases/test_a.py") == "test_a.py"
    assert (
        normalize_target("C:\\w\\v020\\src\\pkcs11_check\\testcases\\sub\\test_b.py")
        == "sub/test_b.py"
    )
    assert (
        normalize_target("/x/main/src/pkcs11_check/testcases/test_a.py::daemon-recovery-0")
        == "test_a.py::daemon-recovery-0"
    )
    assert normalize_target("<collection>") == "<collection>"
    assert normalize_target("test_a.py") == "test_a.py"


def test_compare_across_checkouts_is_clean(tmp_path: Path) -> None:
    """Identical runs from different checkouts compare with no crossings.

    Regression: absolute-path targets keyed every target differently, so the
    audit's own two runs reported 15 "new failures" and 266 "lost coverage"
    with every node id identical.
    """
    base = {
        "summary": {"passed": 1},
        "units": [
            {
                "target": "/co/main/src/pkcs11_check/testcases/test_a.py",
                "status": "passed",
            },
            {"target": "<collection>", "status": "passed"},
        ],
    }
    curr = {
        "summary": {"passed": 1},
        "units": [
            {
                "target": "/co/v020/src/pkcs11_check/testcases/test_a.py",
                "status": "passed",
            },
            {"target": "<collection>", "status": "passed"},
        ],
    }
    base_path = tmp_path / "base.json"
    curr_path = tmp_path / "curr.json"
    base_path.write_text(json.dumps(base), encoding="utf-8")
    curr_path.write_text(json.dumps(curr), encoding="utf-8")
    base_map, base_summary = load_results(base_path)
    curr_map, curr_summary = load_results(curr_path)
    cmp = compare_results(base_map, base_summary, curr_map, curr_summary)
    assert cmp.new_failures == []
    assert cmp.lost_coverage == []
    assert cmp.has_regressions is False


def test_compare_still_detects_a_real_status_change(tmp_path: Path) -> None:
    """Normalisation must not hide a genuine pass→fail crossing."""
    base = {
        "summary": {"passed": 1},
        "units": [
            {
                "target": "/co/main/src/pkcs11_check/testcases/test_a.py",
                "status": "passed",
            }
        ],
    }
    curr = {
        "summary": {"failed": 1},
        "units": [
            {
                "target": "/co/v020/src/pkcs11_check/testcases/test_a.py",
                "status": "failed",
            }
        ],
    }
    base_path = tmp_path / "base.json"
    curr_path = tmp_path / "curr.json"
    base_path.write_text(json.dumps(base), encoding="utf-8")
    curr_path.write_text(json.dumps(curr), encoding="utf-8")
    base_map, base_summary = load_results(base_path)
    curr_map, curr_summary = load_results(curr_path)
    cmp = compare_results(base_map, base_summary, curr_map, curr_summary)
    assert cmp.new_failures == ["test_a.py"]
    assert cmp.has_regressions is True


# ---------------------------------------------------------------------------
# Task 4 (#139): compare-results --output json
# ---------------------------------------------------------------------------

_plain_runner = PlainCliRunner()


def _write_doc(
    path: Path,
    units: list[dict[str, Any]],
    summary: dict[str, Any],
    provenance: dict[str, Any] | None = None,
    extra_top: dict[str, Any] | None = None,
) -> None:
    doc: dict[str, Any] = {"units": units, "summary": summary}
    if provenance is not None:
        doc["provenance"] = provenance
    if extra_top is not None:
        doc.update(extra_top)
    path.write_text(json.dumps(doc), encoding="utf-8")


def _u(target: str, status: str, **extra: Any) -> dict[str, Any]:
    return {"target": target, "status": status, **extra}


def _render_pair(base_path: Path, curr_path: Path) -> tuple[dict[str, Any], ResultsComparison]:
    """Two files -> (parsed JSON payload, comparison), sans argument parsing.

    The schema REDs below route through here so each fails pre-fix on its
    absent FIELD, never on the missing CLI option.
    """
    from pkcs11_check.core.compare_results import load_results_extras, render_json

    base_map, base_summary = load_results(base_path)
    curr_map, curr_summary = load_results(curr_path)
    comparison = compare_results(base_map, base_summary, curr_map, curr_summary)
    payload = json.loads(
        render_json(
            comparison,
            base_map=base_map,
            curr_map=curr_map,
            base_side=load_results_extras(base_path),
            curr_side=load_results_extras(curr_path),
        )
    )
    assert isinstance(payload, dict)
    return payload, comparison


def _emit_producer_file(path: Path, detail: dict[str, Any]) -> dict[str, Any]:
    """Real producer chain (Task-0 P4 admission-bound form): detail -> writer -> file."""
    from pkcs11_check.core._report_writers import write_isolated_json_report
    from pkcs11_check.core.file_runner import FileRunResult, FileRunState

    unit = "test_demo.py"
    state = FileRunState(
        units=[unit], fingerprint="", results=[FileRunResult(unit, "empty", 0, 0.1)]
    )
    return write_isolated_json_report(path, state, per_unit_details={unit: detail})


def test_cli_output_json_option_is_recognized(tmp_path: Path) -> None:
    # CLI RED-first: pre-fix this fails with "No such option: --output" (exit 2).
    # It proves ONLY that the option exists; every schema field is pinned
    # independently of argument parsing below.
    base = tmp_path / "b.json"
    curr = tmp_path / "c.json"
    _write(base, [("a.py", "passed")], {"passed": 1})
    _write(curr, [("a.py", "passed")], {"passed": 1})
    result = PIPED.invoke(app, ["compare-results", str(base), str(curr), "--output", "json"])
    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert payload["verdict"] == "no-regressions"


def test_json_verdict_follows_full_comparator_policy(tmp_path: Path) -> None:
    reg_base = tmp_path / "rb.json"
    reg_curr = tmp_path / "rc.json"
    _write(reg_base, [("a.py", "passed")], {"passed": 1})
    _write(reg_curr, [("a.py", "failed")], {"failed": 1})
    payload, comparison = _render_pair(reg_base, reg_curr)
    assert comparison.has_regressions is True
    assert payload["verdict"] == "regressions"

    ok_base = tmp_path / "ob.json"
    ok_curr = tmp_path / "oc.json"
    _write(ok_base, [("a.py", "passed")], {"passed": 1})
    _write(ok_curr, [("a.py", "passed")], {"passed": 1})
    payload, comparison = _render_pair(ok_base, ok_curr)
    assert comparison.has_regressions is False
    assert payload["verdict"] == "no-regressions"


def test_json_new_failures_is_pass_to_failure_class_only(tmp_path: Path) -> None:
    base = tmp_path / "b.json"
    curr = tmp_path / "c.json"
    _write(
        base,
        [
            ("f.py", "passed"),
            ("g.py", "passed"),
            ("h.py", "passed"),
            ("s.py", "empty"),
            ("u.py", "passed"),
        ],
        {"passed": 4, "skipped": 1},
    )
    _write(
        curr,
        [
            ("f.py", "failed"),
            ("g.py", "crashed"),
            ("h.py", "timeout"),
            ("s.py", "failed"),
            ("n.py", "failed"),
            ("u.py", "passed"),
        ],
        {"passed": 1, "failed": 4},
    )
    payload, comparison = _render_pair(base, curr)
    assert payload["new_failures"] == ["f.py", "g.py", "h.py"]
    # skip->fail + newly-appearing failures are EXCLUDED from the JSON list ...
    assert "s.py" not in payload["new_failures"]
    assert "n.py" not in payload["new_failures"]
    # ... while still firing the verdict via the full comparator policy.
    assert set(comparison.new_failures) == {"f.py", "g.py", "h.py", "s.py", "n.py"}
    assert payload["verdict"] == "regressions"


def test_json_fixed_is_failure_class_to_pass(tmp_path: Path) -> None:
    base = tmp_path / "b.json"
    curr = tmp_path / "c.json"
    _write(
        base,
        [("a.py", "failed"), ("b.py", "crashed"), ("c.py", "timeout"), ("d.py", "empty")],
        {"failed": 1, "crashed": 1, "timeout": 1, "skipped": 1},
    )
    _write(
        curr,
        [("a.py", "passed"), ("b.py", "passed"), ("c.py", "passed"), ("d.py", "passed")],
        {"passed": 4},
    )
    payload, _comparison = _render_pair(base, curr)
    assert payload["fixed"] == ["a.py", "b.py", "c.py"]
    assert "d.py" not in payload["fixed"]  # skipped->pass is not a fix
    assert payload["verdict"] == "no-regressions"


def test_json_lost_covers_every_vanished_target(tmp_path: Path) -> None:
    base = tmp_path / "b.json"
    curr = tmp_path / "c.json"
    _write(
        base,
        [
            ("p.py", "passed"),
            ("q.py", "failed"),
            ("r.py", "empty"),
            ("s.py", "weird"),
            ("k.py", "passed"),
        ],
        {"passed": 2, "failed": 1, "skipped": 1, "total": 5},
    )
    _write(curr, [("k.py", "passed")], {"passed": 1, "total": 1})
    payload, _comparison = _render_pair(base, curr)
    assert payload["lost"] == ["p.py", "q.py", "r.py", "s.py"]
    # A vanished unknown lands in BOTH lists (presence fact vs status fact).
    assert {"target": "s.py", "status": "weird"} in payload["unknown_statuses"]
    assert payload["verdict"] == "regressions"


def test_json_added_covers_every_new_target(tmp_path: Path) -> None:
    base = tmp_path / "b.json"
    curr = tmp_path / "c.json"
    _write(base, [("k.py", "passed")], {"passed": 1, "total": 1})
    _write(
        curr,
        [
            ("k.py", "passed"),
            ("p.py", "passed"),
            ("q.py", "failed"),
            ("r.py", "empty"),
            ("s.py", "weird"),
            ("t.py", "absent"),
        ],
        {"passed": 2, "failed": 1, "skipped": 1, "total": 6},
    )
    payload, _comparison = _render_pair(base, curr)
    assert payload["added"] == ["p.py", "q.py", "r.py", "s.py", "t.py"]
    assert {"target": "s.py", "status": "weird"} in payload["unknown_statuses"]
    assert all(entry["target"] != "t.py" for entry in payload["unknown_statuses"])
    assert payload["verdict"] == "regressions"


def test_json_counts_carry_pairs_and_deltas(tmp_path: Path) -> None:
    base = tmp_path / "b.json"
    curr = tmp_path / "c.json"
    _write(
        base,
        [("a.py", "passed")],
        {
            "passed": 3,
            "failed": 1,
            "error": 2,
            "crashed": 1,
            "timeout": 1,
            "skipped": 4,
            "total": 10,
        },
    )
    _write(
        curr,
        [("a.py", "passed")],
        {
            "passed": 5,
            "failed": 0,
            "error": 0,
            "crashed": 2,
            "timeout": 0,
            "skipped": 1,
            "total": 9,
        },
    )
    payload, _comparison = _render_pair(base, curr)
    assert payload["counts"] == {
        "total": {"baseline": 10, "current": 9, "delta": -1},
        "passed": {"baseline": 3, "current": 5, "delta": 2},
        "failed": {"baseline": 5, "current": 2, "delta": -3},
        "crash": {"baseline": 2, "current": 2, "delta": 0},
        "skipped": {"baseline": 4, "current": 1, "delta": -3},
        "xfailed": {"baseline": 0, "current": 0, "delta": 0},
        "xpassed": {"baseline": 0, "current": 0, "delta": 0},
        "child_crash": {"baseline": 0, "current": 0, "delta": 0},
    }

    # Missing totals fall back to the target count (the code :198-199 rule).
    base2 = tmp_path / "b2.json"
    curr2 = tmp_path / "c2.json"
    _write(base2, [("a.py", "passed"), ("b.py", "passed")], {"passed": 2})
    _write(curr2, [("a.py", "passed")], {"passed": 1})
    payload2, _comparison2 = _render_pair(base2, curr2)
    assert payload2["counts"]["total"] == {"baseline": 2, "current": 1, "delta": -1}


def test_json_cli_reads_verdict_and_metadata_from_the_same_revision(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    base, curr = tmp_path / "base.json", tmp_path / "current.json"
    _write_doc(base, [_u("a.py", "passed")], {"passed": 1})
    _write_doc(
        curr,
        [_u("a.py", "failed", completion_verified=False)],
        {"failed": 1},
        provenance={"framework": {"version": "first"}},
    )
    original = Path.read_text
    reads = {base: 0, curr: 0}

    def refresh_after_read(path: Path, *args, **kwargs) -> str:
        data = original(path, *args, **kwargs)
        if path in reads:
            reads[path] += 1
            if path == curr and reads[path] == 1:
                _write_doc(
                    curr,
                    [_u("a.py", "passed")],
                    {"passed": 1},
                    provenance={"framework": {"version": "second"}},
                )
        return data

    monkeypatch.setattr(Path, "read_text", refresh_after_read)
    result = PIPED.invoke(app, ["compare-results", str(base), str(curr), "--output", "json"])
    assert result.exit_code == 1, result.output
    payload = json.loads(result.stdout)
    assert payload["new_failures"] == ["a.py"]
    assert payload["tool_version"]["current"] == "first"
    assert payload["incomplete_by_side"] == {"baseline": False, "current": True}
    assert reads == {base: 1, curr: 1}


def test_json_incomplete_ors_either_side_with_by_side_detail(tmp_path: Path) -> None:
    clean_units = [_u("a.py", "passed")]
    clean_summary: dict[str, Any] = {"passed": 1, "total": 1}
    clean = tmp_path / "clean.json"
    _write_doc(clean, clean_units, dict(clean_summary))

    flag = tmp_path / "flag.json"
    _write_doc(flag, clean_units, {**clean_summary, "incomplete": True})
    payload, _comparison = _render_pair(flag, clean)
    assert payload["incomplete"] is True
    assert payload["incomplete_by_side"] == {"baseline": True, "current": False}

    timeout_side = tmp_path / "timeout.json"
    _write_doc(timeout_side, [_u("a.py", "timeout")], {"timeout": 1, "total": 1})
    payload, _comparison = _render_pair(clean, timeout_side)
    assert payload["incomplete"] is True
    assert payload["incomplete_by_side"] == {"baseline": False, "current": True}

    unit_flag = tmp_path / "unitflag.json"
    _write_doc(unit_flag, [_u("a.py", "passed", incomplete=True)], dict(clean_summary))
    payload, _comparison = _render_pair(unit_flag, clean)
    assert payload["incomplete"] is True
    assert payload["incomplete_by_side"] == {"baseline": True, "current": False}

    clean2 = tmp_path / "clean2.json"
    _write_doc(clean2, clean_units, dict(clean_summary))
    payload, _comparison = _render_pair(clean, clean2)
    assert payload["incomplete"] is False
    assert payload["incomplete_by_side"] == {"baseline": False, "current": False}


def test_json_incomplete_static_skip_producer_is_not_incomplete(tmp_path: Path) -> None:
    # Admission-bound PRODUCER form (Task-0 P4 verbatim): a proved static skip
    # is CORRECTLY not incomplete -- the lock's "covers proved-zero" negative.
    reason = "CKM_FAKE_MECH not supported by module"
    recs = [_isolated_unit_report("test_demo.py", 0, reason=reason, skipped=3)]
    detail = _build_detail_from_report_records(recs)
    assert detail is not None
    skip_file = tmp_path / "skip.json"
    published = _emit_producer_file(skip_file, detail)
    assert published["units"][0]["status"] == "empty"
    assert "incomplete" not in published["units"][0]
    assert published["summary"].get("incomplete") is False

    skip_file2 = tmp_path / "skip2.json"
    published2 = _emit_producer_file(skip_file2, detail)
    payload, _comparison = _render_pair(skip_file, skip_file2)
    assert payload["incomplete"] is False
    assert payload["incomplete_by_side"] == {"baseline": False, "current": False}
    # The lock rule re-derives the published flag via the same helper.
    assert payload["incomplete_by_side"]["baseline"] == bool(published["summary"].get("incomplete"))
    assert payload["incomplete_by_side"]["current"] == bool(published2["summary"].get("incomplete"))


def test_json_incomplete_marker_refusal_producer_is_incomplete(tmp_path: Path) -> None:
    # Admission-bound PRODUCER form (Task-0 P4 verbatim): an unprovable static-skip
    # count refuses the marker and fails the unit as incomplete + harness-error.
    reason = "CKM_FAKE_MECH not supported by module"
    recs = [_isolated_unit_report("test_demo.py", 0, reason=reason, skipped=3)]
    skip_detail = _build_detail_from_report_records(recs)
    assert skip_detail is not None
    skip_file = tmp_path / "skip.json"
    skip_published = _emit_producer_file(skip_file, skip_detail)

    refuse_detail = unprovable_count_detail("test_demo.py", "unprovable-missing-count")
    refuse_file = tmp_path / "refuse.json"
    refuse_published = _emit_producer_file(refuse_file, refuse_detail)
    assert refuse_published["units"][0]["status"] == "failed"
    assert refuse_published["units"][0].get("incomplete") is True
    assert refuse_published["summary"].get("incomplete") is True

    payload, _comparison = _render_pair(skip_file, refuse_file)
    assert payload["incomplete"] is True
    assert payload["incomplete_by_side"] == {"baseline": False, "current": True}
    assert payload["incomplete_by_side"]["baseline"] == bool(
        skip_published["summary"].get("incomplete")
    )
    assert payload["incomplete_by_side"]["current"] == bool(
        refuse_published["summary"].get("incomplete")
    )


def test_json_incomplete_producer_zero_and_unverified_forms(tmp_path: Path) -> None:
    # The remaining Task-0 P4 producer forms, verbatim.
    zero_file = tmp_path / "zero.json"
    zero_published = _emit_producer_file(
        zero_file, proved_zero_detail("no runnable tests after filtering")
    )
    assert zero_published["units"][0]["status"] == "empty"
    assert zero_published["summary"].get("incomplete") is False

    unver_file = tmp_path / "unver.json"
    unver_published = _emit_producer_file(
        unver_file, {"counts": {"passed": 1}, "tests": [], "incomplete": True}
    )
    assert unver_published["summary"].get("incomplete") is True

    payload, _comparison = _render_pair(zero_file, unver_file)
    assert payload["incomplete"] is True
    assert payload["incomplete_by_side"] == {"baseline": False, "current": True}
    assert payload["incomplete_by_side"]["baseline"] == bool(
        zero_published["summary"].get("incomplete")
    )
    assert payload["incomplete_by_side"]["current"] == bool(
        unver_published["summary"].get("incomplete")
    )


def test_json_tool_version_per_side_nullable(tmp_path: Path) -> None:
    base = tmp_path / "b.json"
    curr = tmp_path / "c.json"
    _write_doc(
        base,
        [_u("a.py", "passed")],
        {"passed": 1},
        provenance={"framework": {"version": "v0.3.8-test", "dirty": False, "source": "test"}},
    )
    _write_doc(curr, [_u("a.py", "passed")], {"passed": 1})
    payload, _comparison = _render_pair(base, curr)
    assert payload["tool_version"] == {"baseline": "v0.3.8-test", "current": None}

    # Mixed-provenance payloads carry no single version BY DESIGN (the merge
    # refused attribution), so they read null like legacy payloads.
    mixed = tmp_path / "mixed.json"
    _write_doc(
        mixed,
        [_u("a.py", "passed")],
        {"passed": 1},
        extra_top={"known_provenance": {"shards": 2}},
    )
    legacy = tmp_path / "legacy.json"
    _write_doc(legacy, [_u("a.py", "passed")], {"passed": 1})
    payload, _comparison = _render_pair(mixed, legacy)
    assert payload["tool_version"] == {"baseline": None, "current": None}


def test_json_tool_version_malformed_provenance_reads_null(tmp_path: Path) -> None:
    # Tolerance pin: a malformed provenance blob must not fail the comparison
    # (text mode compares these files fine -- JSON must not diverge).
    from pkcs11_check.core.compare_results import load_results_extras

    cases: list[Any] = [
        "junk-string",
        42,
        {"framework": "not-a-mapping"},
        {"framework": {"version": 42}},
        {"framework": {}},
    ]
    for index, provenance in enumerate(cases):
        path = tmp_path / f"mal{index}.json"
        doc: dict[str, Any] = {
            "units": [_u("a.py", "passed")],
            "summary": {"passed": 1},
            "provenance": provenance,
        }
        path.write_text(json.dumps(doc), encoding="utf-8")
        # The text path's loader succeeds on these files -- JSON must not diverge.
        assert load_results(path)[0] == {"a.py": "passed"}
        extras = load_results_extras(path)
        assert extras.tool_version is None
        assert extras.incomplete is False


def test_json_sentinel_surfaces_in_added_and_transitions_only(tmp_path: Path) -> None:
    # Current-only literal "absent": the pre-existing equality short-circuit
    # hides it from the code buckets; JSON surfaces it ONLY via added +
    # transitions (no dedicated marker field), with a no-regressions verdict.
    base = tmp_path / "b.json"
    curr = tmp_path / "c.json"
    _write(base, [("a.py", "passed")], {"passed": 1, "total": 1})
    _write(curr, [("a.py", "passed"), ("t.py", "absent")], {"passed": 1, "total": 2})
    payload, comparison = _render_pair(base, curr)
    assert comparison.has_regressions is False
    assert payload["verdict"] == "no-regressions"
    assert payload["added"] == ["t.py"]
    assert payload["transitions"]["t.py"] == {"baseline": None, "current": "absent"}
    assert payload["unknown_statuses"] == []
    assert payload["new_failures"] == []

    # Baseline-only mirror: lost + transitions, same verdict.
    base2 = tmp_path / "b2.json"
    curr2 = tmp_path / "c2.json"
    _write(base2, [("a.py", "passed"), ("t.py", "absent")], {"passed": 1, "total": 2})
    _write(curr2, [("a.py", "passed")], {"passed": 1, "total": 1})
    payload2, comparison2 = _render_pair(base2, curr2)
    assert comparison2.has_regressions is False
    assert payload2["verdict"] == "no-regressions"
    assert payload2["lost"] == ["t.py"]
    assert payload2["transitions"]["t.py"] == {"baseline": "absent", "current": None}
    assert payload2["unknown_statuses"] == []


def test_json_identical_unknowns_listed_and_regress(tmp_path: Path) -> None:
    base = tmp_path / "b.json"
    curr = tmp_path / "c.json"
    _write(base, [("a.py", "weird")], {"total": 1})
    _write(curr, [("a.py", "weird")], {"total": 1})
    payload, _comparison = _render_pair(base, curr)
    assert payload["unknown_statuses"] == [{"target": "a.py", "status": "weird"}]
    assert payload["verdict"] == "regressions"
    # Unchanged on both sides: not a transition (surfaced via unknown_statuses).
    assert "a.py" not in payload["transitions"]


def test_json_repeated_target_last_row_wins(tmp_path: Path) -> None:
    base = tmp_path / "b.json"
    curr = tmp_path / "c.json"
    _write(base, [("a.py", "passed")], {"passed": 1})
    _write(curr, [("a.py", "passed"), ("a.py", "failed")], {"failed": 1})
    payload, _comparison = _render_pair(base, curr)
    assert payload["new_failures"] == ["a.py"]
    assert payload["verdict"] == "regressions"


def test_json_same_tail_targets_key_distinctly(tmp_path: Path) -> None:
    # Task-0 probe shape: normalization does not collide these two, so an
    # identical pair compares clean with no added/lost crossings.
    units = [("test_search.py", "passed"), ("x509/test_search.py", "passed")]
    base = tmp_path / "b.json"
    curr = tmp_path / "c.json"
    _write(base, units, {"passed": 2})
    _write(curr, units, {"passed": 2})
    payload, comparison = _render_pair(base, curr)
    assert comparison.has_regressions is False
    assert payload["verdict"] == "no-regressions"
    assert payload["added"] == []
    assert payload["lost"] == []
    assert payload["new_failures"] == []


def test_json_regressions_coexist_with_empty_new_failures(tmp_path: Path) -> None:
    # Concern-4 pin: a supported regression CAN coexist with an empty JSON
    # new_failures -- consumers MUST branch on verdict (+ exit code), never on
    # list emptiness.
    skip_base = tmp_path / "sb.json"
    skip_curr = tmp_path / "sc.json"
    _write(skip_base, [("a.py", "passed"), ("s.py", "empty")], {"passed": 1, "skipped": 1})
    _write(skip_curr, [("a.py", "passed"), ("s.py", "failed")], {"passed": 1, "failed": 1})
    payload, comparison = _render_pair(skip_base, skip_curr)
    assert comparison.new_failures == ["s.py"]  # the code bucket still fires
    assert payload["new_failures"] == []
    assert payload["verdict"] == "regressions"

    unk_base = tmp_path / "ub.json"
    unk_curr = tmp_path / "uc.json"
    _write(unk_base, [("a.py", "passed")], {"passed": 1, "total": 1})
    _write(unk_curr, [("a.py", "passed"), ("u.py", "odd")], {"passed": 1, "total": 2})
    payload, _comparison = _render_pair(unk_base, unk_curr)
    assert payload["new_failures"] == []
    assert payload["verdict"] == "regressions"

    count_base = tmp_path / "cb.json"
    count_curr = tmp_path / "cc.json"
    _write(count_base, [("a.py", "failed")], {"failed": 3, "total": 1})
    _write(count_curr, [("a.py", "failed")], {"failed": 50, "total": 1})
    payload, _comparison = _render_pair(count_base, count_curr)
    assert payload["new_failures"] == []
    assert payload["verdict"] == "regressions"


def test_json_transitions_null_marks_the_absent_side(tmp_path: Path) -> None:
    base = tmp_path / "b.json"
    curr = tmp_path / "c.json"
    _write(base, [("a.py", "passed"), ("b.py", "passed")], {"passed": 2})
    _write(curr, [("a.py", "failed"), ("c.py", "passed")], {"passed": 1, "failed": 1})
    payload, _comparison = _render_pair(base, curr)
    assert payload["transitions"] == {
        "a.py": {"baseline": "passed", "current": "failed"},
        "b.py": {"baseline": "passed", "current": None},
        "c.py": {"baseline": None, "current": "passed"},
    }


def test_json_unknown_statuses_keep_code_pair_order(tmp_path: Path) -> None:
    base = tmp_path / "b.json"
    curr = tmp_path / "c.json"
    _write(base, [("a.py", "one")], {"total": 1})
    _write(curr, [("a.py", "two")], {"total": 1})
    payload, _comparison = _render_pair(base, curr)
    assert payload["unknown_statuses"] == [
        {"target": "a.py", "status": "one"},
        {"target": "a.py", "status": "two"},
    ]
    assert payload["verdict"] == "regressions"


def test_cli_json_exit_0_clean(tmp_path: Path) -> None:
    base = tmp_path / "b.json"
    curr = tmp_path / "c.json"
    _write(base, [("a.py", "passed")], {"passed": 1})
    _write(curr, [("a.py", "passed")], {"passed": 1})
    result = PIPED.invoke(app, ["compare-results", str(base), str(curr), "--output", "json"])
    assert result.exit_code == 0, result.output
    assert result.stderr == ""
    assert json.loads(result.stdout)["verdict"] == "no-regressions"


def test_cli_json_exit_1_on_regression(tmp_path: Path) -> None:
    base = tmp_path / "b.json"
    curr = tmp_path / "c.json"
    _write(base, [("a.py", "passed")], {"passed": 1})
    _write(curr, [("a.py", "crashed")], {"crashed": 1})
    result = PIPED.invoke(app, ["compare-results", str(base), str(curr), "--output", "json"])
    assert result.exit_code == 1, result.output
    assert result.stderr == ""
    payload = json.loads(result.stdout)
    assert payload["verdict"] == "regressions"
    assert payload["new_failures"] == ["a.py"]


def test_cli_json_exit_1_on_ordinary_unknown(tmp_path: Path) -> None:
    base = tmp_path / "b.json"
    curr = tmp_path / "c.json"
    _write(base, [("a.py", "passed")], {"passed": 1})
    _write(curr, [("a.py", "weird")], {"passed": 1})
    result = PIPED.invoke(app, ["compare-results", str(base), str(curr), "--output", "json"])
    assert result.exit_code == 1, result.output
    assert result.stderr == ""
    assert json.loads(result.stdout)["verdict"] == "regressions"


def test_cli_json_no_fail_reports_regressions_with_exit_0(tmp_path: Path) -> None:
    base = tmp_path / "b.json"
    curr = tmp_path / "c.json"
    _write(base, [("a.py", "passed")], {"passed": 1})
    _write(curr, [("a.py", "crashed")], {"crashed": 1})
    result = PIPED.invoke(
        app, ["compare-results", str(base), str(curr), "--output", "json", "--no-fail"]
    )
    assert result.exit_code == 0, result.output
    assert result.stderr == ""
    assert json.loads(result.stdout)["verdict"] == "regressions"


def test_cli_json_missing_file_reports_envelope_on_stdout(tmp_path: Path) -> None:
    missing = tmp_path / "nope.json"
    curr = tmp_path / "c.json"
    _write(curr, [("a.py", "passed")], {"passed": 1})
    result = PIPED.invoke(app, ["compare-results", str(missing), str(curr), "--output", "json"])
    assert result.exit_code == 2, result.output
    assert result.stderr == ""
    expected = {"status": "error", "errors": [f"{missing} not found"]}
    assert json.loads(result.stdout) == expected
    # Byte-exact envelope (indent + trailing newline), not just parsed shape.
    assert result.stdout == json.dumps(expected, indent=2) + "\n"


def test_cli_json_malformed_reports_envelope_on_stdout(tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text("{nope", encoding="utf-8")
    curr = tmp_path / "c.json"
    _write(curr, [("a.py", "passed")], {"passed": 1})
    try:
        json.loads("{nope")
        raise AssertionError("fixture must be malformed")
    except json.JSONDecodeError as exc:
        detail = f"invalid results JSON: {bad}: {exc}"
    result = PIPED.invoke(app, ["compare-results", str(bad), str(curr), "--output", "json"])
    assert result.exit_code == 2, result.output
    assert result.stderr == ""
    assert json.loads(result.stdout) == {"status": "error", "errors": [detail]}


def test_cli_text_missing_and_malformed_stay_usage_errors(tmp_path: Path) -> None:
    # CONTROL (green pre-fix): usage errors stay exit 2 with human text on stdout.
    curr = tmp_path / "c.json"
    _write(curr, [("a.py", "passed")], {"passed": 1})
    missing = _plain_runner.invoke(app, ["compare-results", str(tmp_path / "nope.json"), str(curr)])
    assert missing.exit_code == 2, missing.output
    # Rich wraps the long tmp path anywhere, also inside a word.
    assert "Error:" in missing.stdout
    assert "nope.json" in missing.stdout.replace("\n", "")
    assert missing.stderr == ""

    bad = tmp_path / "bad.json"
    bad.write_text("{nope", encoding="utf-8")
    malformed = _plain_runner.invoke(app, ["compare-results", str(bad), str(curr)])
    assert malformed.exit_code == 2, malformed.output
    assert "invalidresultsJSON:" in "".join(malformed.stdout.split())
    assert malformed.stderr == ""


def test_cli_invalid_output_value_is_a_human_usage_error(tmp_path: Path) -> None:
    base = tmp_path / "b.json"
    curr = tmp_path / "c.json"
    _write(base, [("a.py", "passed")], {"passed": 1})
    _write(curr, [("a.py", "passed")], {"passed": 1})
    result = _plain_runner.invoke(
        app, ["compare-results", str(base), str(curr), "--output", "yaml"]
    )
    assert result.exit_code == 2, result.output
    # Mode unknown: human text (the mode cannot honor json), stdout channel.
    assert result.stdout == "Error: Unknown output format: 'yaml'\n"
    assert result.stderr == ""

    # The flag is validated before the operands: an invalid value wins over a
    # missing file (both are exit 2; the message names the order).
    missing_first = _plain_runner.invoke(
        app,
        ["compare-results", str(tmp_path / "nope.json"), str(curr), "--output", "yaml"],
    )
    assert missing_first.exit_code == 2, missing_first.output
    assert missing_first.stdout == "Error: Unknown output format: 'yaml'\n"


def test_cli_json_sentinel_is_no_regressions_with_exit_0(tmp_path: Path) -> None:
    base = tmp_path / "b.json"
    curr = tmp_path / "c.json"
    _write(base, [("a.py", "passed")], {"passed": 1, "total": 1})
    _write(curr, [("a.py", "passed"), ("t.py", "absent")], {"passed": 1, "total": 2})
    result = PIPED.invoke(app, ["compare-results", str(base), str(curr), "--output", "json"])
    assert result.exit_code == 0, result.output
    assert result.stderr == ""
    payload = json.loads(result.stdout)
    assert payload["verdict"] == "no-regressions"
    assert payload["added"] == ["t.py"]
    assert payload["transitions"]["t.py"] == {"baseline": None, "current": "absent"}


def test_cli_json_ignores_verbose_with_fixed_shape(tmp_path: Path) -> None:
    base = tmp_path / "b.json"
    curr = tmp_path / "c.json"
    _write(base, [("a.py", "passed"), ("b.py", "passed")], {"passed": 2})
    _write(curr, [("a.py", "failed"), ("c.py", "passed")], {"passed": 1, "failed": 1})
    plain = PIPED.invoke(app, ["compare-results", str(base), str(curr), "--output", "json"])
    verbose = PIPED.invoke(app, ["compare-results", str(base), str(curr), "--output", "json", "-v"])
    assert plain.exit_code == 1, plain.output
    assert verbose.exit_code == 1, verbose.output
    assert verbose.stdout == plain.stdout
    assert json.loads(verbose.stdout)["verdict"] == "regressions"


def test_json_envelope_is_byte_identical_to_die(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # The adopted envelope (evidence_cmd._die's json arm) is taken verbatim:
    # for the same detail the CLI emits byte-identical output. If either side
    # drifts, this fails loudly.
    from pkcs11_check.cli.evidence_cmd import _die

    missing = tmp_path / "nope.json"
    curr = tmp_path / "c.json"
    _write(curr, [("a.py", "passed")], {"passed": 1})
    result = PIPED.invoke(app, ["compare-results", str(missing), str(curr), "--output", "json"])
    assert result.exit_code == 2, result.output

    detail = f"{missing} not found"
    with pytest.raises(Exit) as excinfo:
        _die("json", 2, "Error", detail)
    assert excinfo.value.exit_code == 2
    assert result.stdout == capsys.readouterr().out


def test_text_counts_each_test_once_and_tells_equal_file_names_apart(tmp_path: Path) -> None:
    paths = []
    for name, summary in (
        ("before", {"passed": 9, "failed": 3, "crashed": 1}),
        ("now", {"passed": 6, "failed": 4, "error": 1, "crashed": 2, "timeout": 1}),
    ):
        (tmp_path / name).mkdir()
        paths.append(tmp_path / name / "results.json")
        _write(paths[-1], [("a.py", "crashed")], {"total": 14, **summary})
    result = PIPED.invoke(app, ["compare-results", *map(str, paths)])
    assert result.exit_code == 1
    assert f"Baseline: {paths[0]}\nCurrent:  {paths[1]}\n" in result.stdout
    assert "  Failed:      3 -> 5 (+2)\n" in result.stdout
    assert "  Crashed+TO:  1 -> 3 (+2)\n" in result.stdout
    assert "FAILURE COUNT INCREASED: 3 -> 5 (+2)" in result.stdout
    assert "failures +2, crashes/timeouts +2" in result.stdout


@pytest.mark.parametrize(
    ("now", "exit_code"), [({"failed": 0, "crashed": 2}, 1), ({"failed": 2, "crashed": 0}, 0)]
)
def test_text_of_a_failure_that_turns_into_a_crash(
    tmp_path: Path, now: dict[str, int], exit_code: int
) -> None:
    base, curr = tmp_path / "base.json", tmp_path / "curr.json"
    _write(base, [("a.py", "failed")], {"total": 2, "failed": 1, "crashed": 1})
    _write(curr, [("a.py", "failed")], {"total": 2, **now})
    result = PIPED.invoke(app, ["compare-results", str(base), str(curr)])
    assert result.exit_code == exit_code, result.stdout
    assert "FAILURE COUNT INCREASED" not in result.stdout
    assert ("CRASH/TIMEOUT COUNT INCREASED: 1 -> 2 (+1)" in result.stdout) == bool(exit_code)


# The complete text of four comparisons.
_G1_DEFAULT_GOLDEN = (
    "=== Result Comparison ===\n"
    "Baseline: g1-base.json\n"
    "Current:  g1-curr.json\n"
    "\n"
    "Summary:\n"
    "  Total tests: 4 -> 4 (+0)\n"
    "  Passed:      3 -> 2 (-1)\n"
    "  Failed:      1 -> 1 (+0)\n"
    "  Crashed+TO:  0 -> 0 (+0)\n"
    "  Skipped:     0 -> 1 (+1)\n"
    "  Deviations:  0 -> 0 (+0)\n"
    "\n"
    "NEW FAILURES (1):\n"
    "  REGRESSION: a.py: passed -> failed\n"
    "\n"
    "LOST COVERAGE (1 previously-exercised target(s) now absent):\n"
    "  REGRESSION: b.py: passed -> absent\n"
    "\n"
    "NO LONGER PASSING (1):\n"
    "  REGRESSION: e.py: passed -> empty\n"
    "\n"
    "NEW PASSES (1):\n"
    "  FIXED: d.py: failed -> passed\n"
    "\n"
    "NEW SKIPS (1):\n"
    "  e.py: passed -> empty\n"
    "\n"
    "NOTE: the names of the passed tests of the baseline run are not known: "
    "the results have files without test counts.\n"
    "NOTE: the names of the passed tests of the current run are not known: "
    "the results have files without test counts.\n"
    "      They come from the report.jsonl of that run, next to its results.json. Without\n"
    "      them only numbers are compared. A test that another one replaced is then not\n"
    "      noticed, or counts as no longer passing if the other one does not pass.\n"
    "\n"
    "RESULT: REGRESSIONS DETECTED (1 new failure(s), 1 lost-coverage target(s), "
    "1 test(s) no longer passing)\n"
    "\n"
)

_G1_VERBOSE_GOLDEN = (
    "=== Result Comparison ===\n"
    "Baseline: g1-base.json\n"
    "Current:  g1-curr.json\n"
    "\n"
    "Summary:\n"
    "  Total tests: 4 -> 4 (+0)\n"
    "  Passed:      3 -> 2 (-1)\n"
    "  Failed:      1 -> 1 (+0)\n"
    "  Crashed+TO:  0 -> 0 (+0)\n"
    "  Skipped:     0 -> 1 (+1)\n"
    "  Deviations:  0 -> 0 (+0)\n"
    "\n"
    "NEW FAILURES (1):\n"
    "  REGRESSION: a.py: passed -> failed\n"
    "\n"
    "LOST COVERAGE (1 previously-exercised target(s) now absent):\n"
    "  REGRESSION: b.py: passed -> absent\n"
    "\n"
    "NO LONGER PASSING (1):\n"
    "  REGRESSION: e.py: passed -> empty\n"
    "\n"
    "NEW PASSES (1):\n"
    "  FIXED: d.py: failed -> passed\n"
    "\n"
    "NEW SKIPS (1):\n"
    "  e.py: passed -> empty\n"
    "\n"
    "OTHER CHANGES (1):\n"
    "  c.py: absent -> passed\n"
    "\n"
    "NOTE: the names of the passed tests of the baseline run are not known: "
    "the results have files without test counts.\n"
    "NOTE: the names of the passed tests of the current run are not known: "
    "the results have files without test counts.\n"
    "      They come from the report.jsonl of that run, next to its results.json. Without\n"
    "      them only numbers are compared. A test that another one replaced is then not\n"
    "      noticed, or counts as no longer passing if the other one does not pass.\n"
    "\n"
    "RESULT: REGRESSIONS DETECTED (1 new failure(s), 1 lost-coverage target(s), "
    "1 test(s) no longer passing)\n"
    "\n"
)

_G2_UNKNOWN_GOLDEN = (
    "=== Result Comparison ===\n"
    "Baseline: g2-base.json\n"
    "Current:  g2-curr.json\n"
    "\n"
    "Summary:\n"
    "  Total tests: 2 -> 2 (+0)\n"
    "  Passed:      1 -> 1 (+0)\n"
    "  Failed:      0 -> 0 (+0)\n"
    "  Crashed+TO:  0 -> 0 (+0)\n"
    "  Skipped:     0 -> 0 (+0)\n"
    "  Deviations:  0 -> 0 (+0)\n"
    "\n"
    "UNKNOWN STATUSES (1):\n"
    "  h.py: weird\n"
    "\n"
    "NOTE: the names of the passed tests of the baseline run are not known: "
    "the results have files without test counts.\n"
    "NOTE: the names of the passed tests of the current run are not known: "
    "the results have files without test counts.\n"
    "      They come from the report.jsonl of that run, next to its results.json. Without\n"
    "      them only numbers are compared. A test that another one replaced is then not\n"
    "      noticed, or counts as no longer passing if the other one does not pass.\n"
    "\n"
    "RESULT: REGRESSIONS DETECTED (1 unknown status(es))\n"
    "\n"
)

_G3_SENTINEL_GOLDEN = (
    "=== Result Comparison ===\n"
    "Baseline: g3-base.json\n"
    "Current:  g3-curr.json\n"
    "\n"
    "Summary:\n"
    "  Total tests: 1 -> 2 (+1)\n"
    "  Passed:      1 -> 1 (+0)\n"
    "  Failed:      0 -> 0 (+0)\n"
    "  Crashed+TO:  0 -> 0 (+0)\n"
    "  Skipped:     0 -> 0 (+0)\n"
    "  Deviations:  0 -> 0 (+0)\n"
    "\n"
    "NOTE: the names of the passed tests of the baseline run are not known: "
    "the results have files without test counts.\n"
    "NOTE: the names of the passed tests of the current run are not known: "
    "the results have files without test counts.\n"
    "      They come from the report.jsonl of that run, next to its results.json. Without\n"
    "      them only numbers are compared. A test that another one replaced is then not\n"
    "      noticed, or counts as no longer passing if the other one does not pass.\n"
    "\n"
    "RESULT: NO REGRESSIONS\n"
    "\n"
)


def _write_g1_pair(tmp_path: Path) -> tuple[Path, Path]:
    base = tmp_path / "g1-base.json"
    curr = tmp_path / "g1-curr.json"
    _write(
        base,
        [("a.py", "passed"), ("b.py", "passed"), ("d.py", "failed"), ("e.py", "passed")],
        {"passed": 3, "failed": 1, "total": 4},
    )
    _write(
        curr,
        [("a.py", "failed"), ("c.py", "passed"), ("d.py", "passed"), ("e.py", "empty")],
        {"passed": 2, "failed": 1, "skipped": 1, "total": 4},
    )
    return base, curr


def test_cli_text_g1_default_byte_identical(tmp_path: Path) -> None:
    base, curr = _write_g1_pair(tmp_path)
    result = _plain_runner.invoke(app, ["compare-results", str(base), str(curr)])
    assert result.exit_code == 1, result.output
    assert result.stderr == ""
    assert result.stdout == _G1_DEFAULT_GOLDEN


def test_cli_text_g1_verbose_byte_identical(tmp_path: Path) -> None:
    base, curr = _write_g1_pair(tmp_path)
    result = _plain_runner.invoke(app, ["compare-results", str(base), str(curr), "-v"])
    assert result.exit_code == 1, result.output
    assert result.stderr == ""
    assert result.stdout == _G1_VERBOSE_GOLDEN


def test_cli_text_g2_unknown_byte_identical(tmp_path: Path) -> None:
    base = tmp_path / "g2-base.json"
    curr = tmp_path / "g2-curr.json"
    _write(base, [("a.py", "passed"), ("h.py", "weird")], {"passed": 1, "total": 2})
    _write(curr, [("a.py", "passed"), ("h.py", "weird")], {"passed": 1, "total": 2})
    result = _plain_runner.invoke(app, ["compare-results", str(base), str(curr)])
    assert result.exit_code == 1, result.output
    assert result.stderr == ""
    assert result.stdout == _G2_UNKNOWN_GOLDEN


def test_cli_text_g3_sentinel_byte_identical(tmp_path: Path) -> None:
    # An unknown status word 'absent' in the current run alone is no regression.
    base = tmp_path / "g3-base.json"
    curr = tmp_path / "g3-curr.json"
    _write(base, [("a.py", "passed")], {"passed": 1, "total": 1})
    _write(curr, [("a.py", "passed"), ("t.py", "absent")], {"passed": 1, "total": 2})
    result = _plain_runner.invoke(app, ["compare-results", str(base), str(curr)])
    assert result.exit_code == 0, result.output
    assert result.stderr == ""
    assert result.stdout == _G3_SENTINEL_GOLDEN


@pytest.mark.parametrize(
    ("extra", "limited", "line"),
    [
        ({"unfinished_units": 10, "unfinished_tests": ["a.py::t"] * 10}, 0, "10 test(s) without"),
        (
            {"unfinished_units": 3, "unfinished_tests": ["a.py::t"]},
            4,
            "1 test(s) without a final result, 2 test unit(s) without a final result, "
            "4 test(s) left out by the crash limit",
        ),
        (
            {
                "shards": {
                    "plan": {
                        "missing_nodeids": ["b.py::t", "b.py::u"],
                        "excluded_nodeids": ["c.py::t"],
                    }
                }
            },
            0,
            "2 test(s) in missing shards, 1 test(s) in shards that were not merged",
        ),
        ({}, 0, "the number of missing tests is not known"),
    ],
)
def test_text_says_that_a_run_is_incomplete_and_what_is_missing(
    tmp_path: Path, extra: dict[str, Any], limited: int, line: str
) -> None:
    complete, partial = tmp_path / "complete.json", tmp_path / "partial.json"
    units = [{"target": "a.py", "status": "failed"}]
    complete.write_text(
        json.dumps({"units": units, "summary": {"failed": 1, "passed": 11, "total": 12}}),
        encoding="utf-8",
    )
    summary = {"failed": 1, "passed": 1, "total": 2, "incomplete": True, "crash_limited": limited}
    partial.write_text(json.dumps({"units": units, "summary": summary, **extra}), encoding="utf-8")
    for args, side in (((complete, partial), "current"), ((partial, complete), "baseline")):
        result = _plain_runner.invoke(app, ["compare-results", *map(str, args)])
        assert result.exit_code == 0, result.output  # as documented
        text = " ".join(result.stdout.split())
        assert f"INCOMPLETE: {side} run: {line}" in text
        assert text.count("INCOMPLETE:") == 1
        # Tests that only the current run lacks are missing; new ones are not.
        verdict = "NO RESULT NOW FOR 10 test(s)" if side == "current" else "NO REGRESSIONS"
        assert f"RESULT: {verdict}" in text
        assert text.endswith("(incomplete run)")
    same = _plain_runner.invoke(app, ["compare-results", str(complete), str(complete)])
    assert "ncomplete" not in same.stdout and "INCOMPLETE" not in same.stdout


_ABSENT = object()


def _stamped(path: Path, stamp: object, status: str = "passed") -> str:
    data: dict[str, Any] = {
        "units": [{"target": "test_a.py", "status": status, "counts": {status: 1}}],
        "summary": {status: 1},
    }
    if stamp is not _ABSENT:
        data["contract_version"] = stamp
    path.write_text(json.dumps(data), encoding="utf-8")
    return str(path)


def _compare_stamps(tmp_path: Path, base: object, curr: object, *args: str, status: str = "passed"):
    return PlainCliRunner().invoke(
        app,
        [
            "compare-results",
            _stamped(tmp_path / "base.json", base),
            _stamped(tmp_path / "curr.json", curr, status),
            *args,
        ],
    )


@pytest.mark.parametrize("output", ["text", "json"])
@pytest.mark.parametrize(
    "base,curr",
    [("1", "2"), ("2", "1"), ("2", "2"), (_ABSENT, "2"), ("1", 1), (1, 1), ("1", ""), (None, "1")],
)
def test_an_unknown_contract_version_gets_no_verdict(
    tmp_path: Path, base: object, curr: object, output: str
) -> None:
    result = _compare_stamps(tmp_path, base, curr, "--output", output, "--no-fail")
    assert result.exit_code == 2, result.output
    assert "regressions" not in result.output
    if output == "json":
        (message,) = json.loads(result.output)["errors"]
    else:
        message = result.output
    for side, stamp in (("base.json", base), ("curr.json", curr)):
        shown = "no contract_version" if stamp is _ABSENT else f"contract_version {stamp!r}"
        assert f"{side} has {shown}" in message


@pytest.mark.parametrize("base,curr", [("1", "1"), (_ABSENT, "1"), ("1", _ABSENT), (_ABSENT,) * 2])
def test_a_known_or_absent_contract_version_is_compared(
    tmp_path: Path, base: object, curr: object
) -> None:
    clean = _compare_stamps(tmp_path, base, curr, "--output", "json")
    assert clean.exit_code == 0, clean.output
    assert json.loads(clean.output)["verdict"] == "no-regressions"
    broken = _compare_stamps(tmp_path, base, curr, "--output", "json", status="failed")
    assert broken.exit_code == 1, broken.output
    assert json.loads(broken.output)["verdict"] == "regressions"
