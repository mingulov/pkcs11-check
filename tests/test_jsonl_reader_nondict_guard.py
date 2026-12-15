"""Regression tests for non-dict JSONL line robustness (review finding R4).

The streaming readers ``extract_coverage_from_jsonl``,
``postprocess_jsonl_to_unified`` and ``_identify_crash_culprit`` catch
``JSONDecodeError`` but then call ``rec.get(...)``. A line that is valid JSON but
not an object (a bare scalar: ``5``, ``"x"``, ``true``, ``[]``) parses fine and
would ``AttributeError`` — on the crash/final-report paths that aborts report
writing and loses the whole run's findings. These readers must skip non-dict
records like their siblings do.
"""

from __future__ import annotations

import json
from pathlib import Path

from pkcs11_check.core.file_runner import (
    _identify_crash_culprit,
    extract_coverage_from_jsonl,
    postprocess_jsonl_to_unified,
)

# A scalar, an array, and an object line interleaved (e.g. a crash-truncated or
# concatenated shard JSONL).
_SCALAR_NOISE = ["5", '"stray"', "true", "[1, 2, 3]"]


def _write(path: Path, lines: list[str]) -> None:
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def test_extract_coverage_skips_non_dict_lines(tmp_path: Path) -> None:
    jsonl = tmp_path / "report.jsonl"
    coverage_rec = json.dumps(
        {
            "$report_type": "CoverageReport",
            "function_coverage": {"available": 10, "called_names": ["C_Initialize"]},
            "mechanism_coverage": {"available_names": ["CKM_AES_CBC"], "invoked_names": []},
        }
    )
    _write(jsonl, [*_SCALAR_NOISE, coverage_rec])

    coverage = extract_coverage_from_jsonl(jsonl)

    assert coverage is not None
    assert coverage["function_coverage"]["available"] == 10


def test_postprocess_unified_skips_non_dict_lines(tmp_path: Path) -> None:
    jsonl = tmp_path / "report.jsonl"
    call_rec = json.dumps(
        {
            "$report_type": "TestReport",
            "nodeid": "test_x.py::test_a",
            "when": "call",
            "outcome": "failed",
            "duration": 0.01,
        }
    )
    _write(jsonl, [*_SCALAR_NOISE, call_rec])

    payload = postprocess_jsonl_to_unified(jsonl, tmp_path / "results.json")

    assert payload is not None
    assert payload["summary"]["failed"] == 1


def test_identify_crash_culprit_skips_non_dict_lines(tmp_path: Path) -> None:
    jsonl = tmp_path / "report.jsonl"
    # setup started but no teardown -> this nodeid is the culprit.
    setup_rec = json.dumps(
        {
            "$report_type": "TestReport",
            "nodeid": "test_x.py::test_boom",
            "when": "setup",
            "outcome": "passed",
        }
    )
    _write(jsonl, [*_SCALAR_NOISE, setup_rec])

    culprit, _completed = _identify_crash_culprit(jsonl)

    assert culprit == "test_x.py::test_boom"


def _test_report(nodeid: object, when: object) -> str:
    return json.dumps(
        {
            "$report_type": "TestReport",
            "nodeid": nodeid,
            "when": when,
            "outcome": "passed",
        }
    )


def test_identify_crash_culprit_skips_malformed_nodeid(tmp_path: Path) -> None:
    """Unhashable/non-string nodeids must not abort culprit identification."""
    jsonl = tmp_path / "report.jsonl"
    _write(
        jsonl,
        [
            _test_report(["not", "a", "string"], "setup"),
            _test_report({"node": "id"}, "teardown"),
            _test_report(5, "setup"),
            _test_report("test_x.py::test_boom", "setup"),
        ],
    )

    culprit, _completed = _identify_crash_culprit(jsonl)

    assert culprit == "test_x.py::test_boom"


def test_identify_crash_culprit_keeps_log_position_for_unknown_phases(
    tmp_path: Path,
) -> None:
    """Unknown phases record no signal but keep the node's insertion order.

    Culprit selection scans in insertion order; a node first seen with an
    unknown phase must still win over a later node, exactly as before the
    hardening (both lack a valid teardown here).
    """
    jsonl = tmp_path / "report.jsonl"
    _write(
        jsonl,
        [
            _test_report("test_x.py::test_a", "bogus"),
            _test_report("test_x.py::test_b", "setup"),
            _test_report("test_x.py::test_b", "call"),
            _test_report("test_x.py::test_b", "corrupt-teardown"),
            _test_report("test_x.py::test_a", "setup"),
        ],
    )

    culprit, completed = _identify_crash_culprit(jsonl)

    assert culprit == "test_x.py::test_a"
    assert completed == []


def test_identify_crash_culprit_skips_falsey_when_without_inserting(
    tmp_path: Path,
) -> None:
    """Falsey phases (`[]`, `""`, `0`) record nothing, not even position.

    The base code returned before insertion for falsey `when`; inserting
    would move the node earlier in culprit-selection order. Here `B` wins
    because `A`'s empty phase leaves no trace.
    """
    jsonl = tmp_path / "report.jsonl"
    _write(
        jsonl,
        [
            _test_report("test_x.py::test_a", []),
            _test_report("test_x.py::test_b", "setup"),
            _test_report("test_x.py::test_b", "call"),
            _test_report("test_x.py::test_b", "corrupt-teardown"),
            _test_report("test_x.py::test_a", "setup"),
            _test_report("test_x.py::test_c", ""),
            _test_report("test_x.py::test_d", 0),
        ],
    )

    culprit, completed = _identify_crash_culprit(jsonl)

    assert culprit == "test_x.py::test_b"
    assert completed == []


def test_identify_crash_culprit_skips_malformed_when(tmp_path: Path) -> None:
    """Unhashable/unknown phases must not abort culprit identification."""
    jsonl = tmp_path / "report.jsonl"
    _write(
        jsonl,
        [
            _test_report("test_x.py::test_noise", ["setup"]),
            _test_report("test_x.py::test_noise", {"when": "teardown"}),
            _test_report("test_x.py::test_noise", "bogus"),
            _test_report("test_x.py::test_boom", "setup"),
        ],
    )

    culprit, _completed = _identify_crash_culprit(jsonl)

    assert culprit == "test_x.py::test_boom"


def _failed_report(nodeid: object, **extra: object) -> dict[str, object]:
    rec: dict[str, object] = {
        "$report_type": "TestReport",
        "nodeid": nodeid,
        "when": "call",
        "outcome": "failed",
    }
    rec.update(extra)
    return rec


def _detail(records: list[dict[str, object]]) -> dict[str, object]:
    from pkcs11_check.core._report_records import _build_detail_from_report_records

    detail = _build_detail_from_report_records(records)
    assert detail is not None
    return detail


def test_detail_survives_malformed_sections_and_keeps_verdict() -> None:
    """Malformed sections degrade to incomplete; the failure still counts."""
    for bad_sections in (5, "stdout", [[5, "out"]], [{"stdout": "x"}]):
        detail = _detail([_failed_report("test_x.py::test_a", sections=bad_sections)])
        assert detail["counts"]["failed"] == 1, bad_sections
        assert detail.get("incomplete") is True, bad_sections


def test_detail_wellformed_sections_unchanged() -> None:
    """No-over-fix control: well-formed sections flow through exactly."""
    detail = _detail(
        [
            _failed_report(
                "test_x.py::test_a",
                sections=[["stdout", "hello"], ["stderr", "oops"]],
            )
        ]
    )
    entry = detail["tests"][0]
    assert entry["stdout"] == "hello"
    assert entry["stderr"] == "oops"
    assert "incomplete" not in detail


def test_detail_survives_malformed_longrepr_shapes() -> None:
    """Malformed traceback shapes never abort; valid siblings survive."""
    shapes = [
        {"reprcrash": {"message": 7}, "reprtraceback": {"reprentries": [{"lines": ["real line"]}]}},
        {"reprtraceback": {"reprentries": 5}},
        {"reprtraceback": {"reprentries": [{"lines": 5}]}},
        {"reprtraceback": {"reprentries": [{"lines": [1, 2]}]}},
        {"reprtraceback": {"reprentries": [{"lines": ["a", 2, "b"]}]}},
    ]
    for shape in shapes:
        detail = _detail([_failed_report("test_x.py::test_a", longrepr=shape)])
        assert detail["counts"]["failed"] == 1, shape
        assert detail.get("incomplete") is True, shape
    detail = _detail([_failed_report("test_x.py::test_a", longrepr=shapes[0])])
    assert "real line" in detail["tests"][0]["longrepr"]
    detail = _detail([_failed_report("test_x.py::test_a", longrepr=shapes[4])])
    assert detail["tests"][0]["longrepr"] == "a\nb"


def test_detail_malformed_nodeids_counted_but_flagged_incomplete() -> None:
    """F5: malformed nodeids never drop a failure and never pass silently.

    A malformed failed record beside a valid passing record must not
    leave a green result: the failure counts and the detail is
    incomplete.
    """
    passed = {
        "$report_type": "TestReport",
        "nodeid": "test_x.py::test_ok",
        "when": "call",
        "outcome": "passed",
    }
    detail = _detail([passed, _failed_report(123)])
    assert detail["counts"]["failed"] == 1
    assert detail.get("incomplete") is True
    detail = _detail([_failed_report("")])
    assert detail["counts"]["failed"] == 1
    assert detail.get("incomplete") is True


def test_flatten_longrepr_never_raises_and_preserves_order() -> None:
    from pkcs11_check.core._run_units import _flatten_longrepr

    assert _flatten_longrepr({"reprcrash": {"message": 7}}) == ""
    assert _flatten_longrepr({"reprtraceback": {"reprentries": 5}}) == ""
    assert _flatten_longrepr({"reprtraceback": {"reprentries": [{"lines": "ab"}]}}) == "ab"
    assert (
        _flatten_longrepr(
            {"reprtraceback": {"reprentries": [{"lines": ["x", "x"]}, {"lines": ["y"]}]}}
        )
        == "x\nx\ny"
    )


def test_detail_flags_falsy_malformed_diagnostics() -> None:
    """F4: malformed values that are falsy (0/False) are still damage;
    a scalar longrepr and non-str section content likewise. Verdicts
    are always retained."""
    for bad in (
        {"reprcrash": {"message": 0}},
        {"reprcrash": {}},
        {"reprcrash": {"message": None}},
        {"reprcrash": {"path": "t.py"}},
        {"reprtraceback": {"reprentries": False}},
        7,
    ):
        detail = _detail([_failed_report("test_x.py::test_a", longrepr=bad)])
        assert detail["counts"]["failed"] == 1, bad
        assert detail.get("incomplete") is True, bad
        assert detail.get("diagnostic_damage") is True, bad
    detail = _detail([_failed_report("test_x.py::test_a", sections=0)])
    assert detail["counts"]["failed"] == 1
    assert detail.get("incomplete") is True
    # Explicit null sections is damage on failed AND successful records
    # (absent sections defaults to [] and stays clean).
    detail = _detail([_failed_report("test_x.py::test_a", sections=None)])
    assert detail["counts"]["failed"] == 1
    assert detail.get("incomplete") is True
    detail = _detail(
        [
            {
                "$report_type": "TestReport",
                "nodeid": "test_x.py::test_a",
                "when": "setup",
                "outcome": "passed",
                "sections": None,
            }
        ]
    )
    assert detail.get("incomplete") is True
    detail = _detail([_failed_report("test_x.py::test_a", sections=[["stdout", 7]])])
    assert detail["counts"]["failed"] == 1
    assert detail.get("incomplete") is True


def test_detail_passed_record_malformed_diagnostics_incomplete() -> None:
    """Damage validation is outcome-independent: a passed record with
    malformed sections/longrepr still makes the detail incomplete
    while the pass itself is retained."""
    passed = {
        "$report_type": "TestReport",
        "nodeid": "test_x.py::test_a",
        "when": "call",
        "outcome": "passed",
        "sections": [["stdout", 7]],
    }
    detail = _detail([passed])
    assert detail["counts"]["passed"] == 1
    assert detail.get("incomplete") is True
    assert detail.get("diagnostic_damage") is True


def test_detail_empty_skip_longrepr_keeps_skipped_bucket() -> None:
    """F11: an empty-string skip longrepr buckets as ``skipped``
    (base behavior), not as an empty-string reason."""
    skipped = {
        "$report_type": "TestReport",
        "nodeid": "test_x.py::test_a",
        "when": "call",
        "outcome": "skipped",
        "longrepr": "",
    }
    detail = _detail([skipped])
    assert detail["counts"]["skipped"] == 1
    assert detail.get("skip_reasons") == {"skipped": 1}
    assert detail.get("incomplete") is None


def test_detail_plain_skipped_prefix_longrepr_keeps_skipped_bucket() -> None:
    """Tier-2 Claude R2 Nit-5: a plain-string ``"Skipped: "`` longrepr
    (no reason after the prefix) buckets as ``skipped``, not ``""``."""
    skipped = {
        "$report_type": "TestReport",
        "nodeid": "test_x.py::test_a",
        "when": "call",
        "outcome": "skipped",
        "longrepr": "Skipped: ",
    }
    detail = _detail([skipped])
    assert detail["counts"]["skipped"] == 1
    assert detail.get("skip_reasons") == {"skipped": 1}
    assert detail.get("incomplete") is None


def test_copy_and_supplemental_merge_preserve_diagnostic_damage() -> None:
    """R2-F1: the marker survives _copy_detail and the supplemental
    merge -- the production path to the JUnit writer (file_runner
    merges supplemental details before writing)."""
    from pkcs11_check.core._report_records import _build_detail_from_report_records
    from pkcs11_check.core._unit_details import (
        _copy_detail,
        _merge_attempt_details,
        _merge_supplemental_special_details,
    )

    detail = _build_detail_from_report_records(
        [
            {
                "$report_type": "TestReport",
                "nodeid": "tests/test_x.py::test_a",
                "when": "setup",
                "outcome": "failed",
                "longrepr": {"reprcrash": {"message": 0}},
            }
        ]
    )
    assert detail is not None
    assert detail.get("diagnostic_damage") is True
    assert detail.get("diagnostic_damage_files") == ["tests/test_x.py"]

    copied = _copy_detail(detail)
    assert copied.get("diagnostic_damage") is True
    assert copied.get("diagnostic_damage_files") == ["tests/test_x.py"]

    merged = _merge_supplemental_special_details(
        {"tests/test_x.py": detail}, {"tests/test_x.py": copied}
    )
    assert merged["tests/test_x.py"].get("diagnostic_damage") is True

    attempt_merged = _merge_attempt_details(
        detail, _build_detail_from_report_records([]) or {}, unit="tests/test_x.py"
    )
    assert attempt_merged.get("diagnostic_damage") is True


def test_none_mode_damage_attributed_to_damaged_file_only() -> None:
    """R2-F7: in none mode, diagnostic damage marks only the damaged
    file's unit incomplete -- not every unit, and not none."""
    from pkcs11_check.core._jsonl_extract import _assemble_none_units
    from pkcs11_check.core._report_records import _build_detail_from_report_records
    from pkcs11_check.core.report_log import SessionCompletionTracker

    records = [
        {"$report_type": "SessionStart"},
        {
            "$report_type": "TestReport",
            "nodeid": "a.py::test_x",
            "when": "call",
            "outcome": "failed",
            "longrepr": {"reprcrash": {"message": 0}},
        },
        {
            "$report_type": "TestReport",
            "nodeid": "b.py::test_y",
            "when": "call",
            "outcome": "passed",
        },
        {"$report_type": "SessionFinish", "exitstatus": 1},
    ]
    detail = _build_detail_from_report_records(records)
    assert detail is not None
    assert detail.get("diagnostic_damage_files") == ["a.py"]
    tracker = SessionCompletionTracker()
    for rec in records:
        tracker.observe(rec)
    assert tracker.complete
    counts = {
        "passed": 1,
        "failed": 1,
        "skipped": 0,
        "xfailed": 0,
        "xpassed": 0,
        "error": 0,
        "crashed": 0,
        "timeout": 0,
    }
    units, _summary = _assemble_none_units(
        detail,
        file_counts={"a.py": dict(counts), "b.py": dict(counts)},
        markers_by_target={},
        completion=tracker,
    )
    by_target = {u["target"]: u for u in units}
    assert by_target["a.py"].get("incomplete") is True
    assert by_target["b.py"].get("incomplete") is None


def test_none_mode_harness_error_not_narrowed_by_damage_files() -> None:
    """Tier-2 Claude R2 Minor-3: with ``harness_error`` set, damage-file
    attribution must not narrow incompleteness -- a harness error is
    run-global, so every file unit is incomplete (contrast the sibling
    damage-only test above, where b.py stays clean)."""
    from pkcs11_check.core._jsonl_extract import _assemble_none_units
    from pkcs11_check.core._report_records import _build_detail_from_report_records
    from pkcs11_check.core.report_log import SessionCompletionTracker

    records = [
        {"$report_type": "SessionStart"},
        {
            "$report_type": "TestReport",
            "nodeid": "a.py::test_x",
            "when": "call",
            "outcome": "failed",
            "longrepr": {"reprcrash": {"message": 0}},
        },
        {
            "$report_type": "TestReport",
            "nodeid": "b.py::test_y",
            "when": "call",
            "outcome": "passed",
        },
        {"$report_type": "SessionFinish", "exitstatus": 1},
    ]
    detail = _build_detail_from_report_records(records)
    assert detail is not None
    assert detail.get("diagnostic_damage_files") == ["a.py"]
    detail["harness_error"] = True
    tracker = SessionCompletionTracker()
    for rec in records:
        tracker.observe(rec)
    assert tracker.complete
    counts = {
        "passed": 1,
        "failed": 1,
        "skipped": 0,
        "xfailed": 0,
        "xpassed": 0,
        "error": 0,
        "crashed": 0,
        "timeout": 0,
    }
    units, _summary = _assemble_none_units(
        detail,
        file_counts={"a.py": dict(counts), "b.py": dict(counts)},
        markers_by_target={},
        completion=tracker,
    )
    by_target = {u["target"]: u for u in units}
    assert by_target["a.py"].get("incomplete") is True
    assert by_target["b.py"].get("incomplete") is True


def test_losing_skipped_retry_damage_is_retained() -> None:
    """R3-F2: a losing skipped retry's malformed longrepr still
    degrades the detail -- priority folding must not silently drop
    diagnostic damage from non-winning records."""
    detail = _detail(
        [
            {
                "$report_type": "TestReport",
                "nodeid": "t.py::test_a",
                "when": "call",
                "outcome": "passed",
            },
            {
                "$report_type": "TestReport",
                "nodeid": "t.py::test_a",
                "when": "call",
                "outcome": "skipped",
                "longrepr": 42,
            },
        ]
    )
    assert detail["counts"]["passed"] == 1
    assert detail.get("incomplete") is True
    assert detail.get("diagnostic_damage") is True


def test_none_mode_unattributable_damage_keeps_summary_incomplete() -> None:
    """R3-F5b: damage owned by a file that emitted no unit (damaged
    successful setup, no call) retains aggregate incompleteness."""
    from pkcs11_check.core._jsonl_extract import _assemble_none_units
    from pkcs11_check.core._report_records import _build_detail_from_report_records
    from pkcs11_check.core.report_log import SessionCompletionTracker

    records = [
        {"$report_type": "SessionStart"},
        {
            "$report_type": "TestReport",
            "nodeid": "a.py::test_x",
            "when": "setup",
            "outcome": "passed",
            "sections": 0,
        },
        {
            "$report_type": "TestReport",
            "nodeid": "b.py::test_y",
            "when": "call",
            "outcome": "passed",
        },
        {"$report_type": "SessionFinish", "exitstatus": 0},
    ]
    detail = _build_detail_from_report_records(records)
    assert detail is not None
    assert detail.get("diagnostic_damage_files") == ["a.py"]
    tracker = SessionCompletionTracker()
    for rec in records:
        tracker.observe(rec)
    counts = {
        "passed": 1,
        "failed": 0,
        "skipped": 0,
        "xfailed": 0,
        "xpassed": 0,
        "error": 0,
        "crashed": 0,
        "timeout": 0,
    }
    units, summary = _assemble_none_units(
        detail,
        file_counts={"b.py": dict(counts)},
        markers_by_target={},
        completion=tracker,
    )
    assert [u["target"] for u in units] == ["b.py"]
    assert summary.get("incomplete") is True


def test_damaged_only_detail_is_not_none() -> None:
    """R4-F2: a stream whose only record is a successful setup with
    malformed diagnostics yields a zero-count DAMAGED detail, not
    None (which the scanner would replace with a clean zero)."""
    from pkcs11_check.core._report_records import _build_detail_from_report_records

    detail = _build_detail_from_report_records(
        [
            {
                "$report_type": "TestReport",
                "nodeid": "a.py::test_x",
                "when": "setup",
                "outcome": "passed",
                "sections": 0,
            }
        ]
    )
    assert detail is not None
    assert detail["counts"] == {
        "passed": 0,
        "failed": 0,
        "skipped": 0,
        "xfailed": 0,
        "xpassed": 0,
        "error": 0,
        "crashed": 0,
        "timeout": 0,
    }
    assert detail.get("incomplete") is True
    assert detail.get("diagnostic_damage") is True
    assert detail.get("diagnostic_damage_files") == ["a.py"]
    # Control: the same record undamaged still reduces to None.
    clean = _build_detail_from_report_records(
        [
            {
                "$report_type": "TestReport",
                "nodeid": "a.py::test_x",
                "when": "setup",
                "outcome": "passed",
            }
        ]
    )
    assert clean is None


def test_none_mode_marker_unit_inherits_damage_attribution() -> None:
    """R4-F3: a reconstructed marker unit for a damaged target is
    marked incomplete -- reconstruction must not conceal damage."""
    from pkcs11_check.core._jsonl_extract import _assemble_none_units
    from pkcs11_check.core._report_records import _build_detail_from_report_records
    from pkcs11_check.core.report_log import SessionCompletionTracker

    records = [
        {"$report_type": "SessionStart"},
        {
            "$report_type": "TestReport",
            "nodeid": "a.py::test_x",
            "when": "setup",
            "outcome": "passed",
            "sections": 0,
        },
        {"$report_type": "SessionFinish", "exitstatus": 0},
    ]
    detail = _build_detail_from_report_records(records)
    assert detail is not None
    assert detail.get("diagnostic_damage_files") == ["a.py"]
    tracker = SessionCompletionTracker()
    for rec in records:
        tracker.observe(rec)
    marker = {
        "$report_type": "IsolatedUnitReport",
        "target": "a.py",
        "attempt": 0,
        "reason": "no-capability",
        "skipped": 3,
    }
    units, summary = _assemble_none_units(
        detail,
        file_counts={},
        markers_by_target={"a.py": [marker]},
        completion=tracker,
    )
    by_target = {u["target"]: u for u in units}
    assert by_target["a.py"].get("incomplete") is True
    assert summary.get("incomplete") is True


def test_none_mode_marker_unit_inherits_global_harness_error() -> None:
    """Tier-2 Codex R11 F7: a run-global harness error reaches
    reconstructed marker units too, even when the marker target owns no
    damaged/incomplete files."""
    from pkcs11_check.core._jsonl_extract import _assemble_none_units
    from pkcs11_check.core._report_records import _build_detail_from_report_records
    from pkcs11_check.core.report_log import SessionCompletionTracker

    records = [
        {"$report_type": "SessionStart"},
        {
            "$report_type": "TestReport",
            "nodeid": "a.py::test_x",
            "when": "setup",
            "outcome": "passed",
            "sections": 0,
        },
        {"$report_type": "SessionFinish", "exitstatus": 0},
    ]
    detail = _build_detail_from_report_records(records)
    assert detail is not None
    assert detail.get("diagnostic_damage_files") == ["a.py"]
    detail["harness_error"] = True
    tracker = SessionCompletionTracker()
    for rec in records:
        tracker.observe(rec)
    marker = {
        "$report_type": "IsolatedUnitReport",
        "target": "b.py",
        "attempt": 0,
        "reason": "no-capability",
        "skipped": 3,
    }
    units, summary = _assemble_none_units(
        detail,
        file_counts={},
        markers_by_target={"b.py": [marker]},
        completion=tracker,
    )
    by_target = {u["target"]: u for u in units}
    assert by_target["b.py"].get("incomplete") is True
    assert summary.get("incomplete") is True


def test_flatten_longrepr_detail_flags_exotic_damage() -> None:
    # Tier-1 minor: non-dict repr fragments and short list longreprs
    # must report damage (incomplete), not silently flatten clean.
    from pkcs11_check.core._run_units import _flatten_longrepr_detail

    assert _flatten_longrepr_detail({"reprcrash": "boom"})[1] is True
    assert _flatten_longrepr_detail({"reprtraceback": ["x"]})[1] is True
    assert _flatten_longrepr_detail(["only-path"])[1] is True
    assert _flatten_longrepr_detail({"reprtraceback": {"reprentries": [{"lines": "ab"}]}}) == (
        "ab",
        True,
    )
    # pytest-reportlog serialized shape {"type","data":{"lines":[...]}}:
    # well-formed renders clean; malformed lines flag damage.
    for entry_type, ok_lines, ok_text in [
        ("ReprEntry", ["real line", "second"], "real line\nsecond"),
        ("ReprEntryNative", ["real line\n", "second\n"], "real line\nsecond\n"),
    ]:
        nested_ok = {
            "reprtraceback": {"reprentries": [{"type": entry_type, "data": {"lines": ok_lines}}]}
        }
        assert _flatten_longrepr_detail(nested_ok) == (ok_text, False)
        nested_bad = {
            "reprtraceback": {
                "reprentries": [{"type": entry_type, "data": {"lines": ["valid", 42]}}]
            }
        }
        assert _flatten_longrepr_detail(nested_bad) == ("valid", True)
    assert (
        _flatten_longrepr_detail(
            {"reprtraceback": {"reprentries": [{"type": "ReprEntry", "data": 5}]}}
        )[1]
        is True
    )
    # Serialized entries require lines: missing/null is damage.
    for entry_type in ("ReprEntry", "ReprEntryNative"):
        for data in ({}, {"lines": None}):
            shape = {"reprtraceback": {"reprentries": [{"type": entry_type, "data": data}]}}
            assert _flatten_longrepr_detail(shape) == ("", True), (entry_type, data)
    # A lone "" line is pytest's value-repr shape ([""]), not damage;
    # multi-line all-empty entries still are (tier-2 Claude R2 Nit-4).
    lone_empty = {"reprtraceback": {"reprentries": [{"lines": [""]}]}}
    assert _flatten_longrepr_detail(lone_empty) == ("", False)
    multi_empty = {"reprtraceback": {"reprentries": [{"lines": ["", ""]}]}}
    assert _flatten_longrepr_detail(multi_empty) == ("\n", True)
    # Serialized entry with declared type but no data container at
    # all is still serialized -- missing lines is damage.
    for entry_type in ("ReprEntry", "ReprEntryNative"):
        shape = {"reprtraceback": {"reprentries": [{"type": entry_type}]}}
        assert _flatten_longrepr_detail(shape) == ("", True), entry_type
    # ReprEntryNative lines carry their own separators: no extra joins.
    native = {
        "reprtraceback": {
            "reprentries": [
                {
                    "type": "ReprEntryNative",
                    "data": {"lines": ["first\n", "second\n"]},
                }
            ]
        }
    }
    assert _flatten_longrepr_detail(native) == ("first\nsecond\n", False)
    assert _flatten_longrepr_detail([])[1] is True
    # Valid traceback siblings still render beside a damaged crash.
    sibling = {
        "reprcrash": {"message": None},
        "reprtraceback": {"reprentries": [{"lines": ["tb line"]}]},
    }
    assert _flatten_longrepr_detail(sibling) == ("tb line", True)
    # Well-formed shapes stay undamaged (incl. null reprcrash object).
    assert _flatten_longrepr_detail({"reprcrash": {"message": "m"}}) == ("m", False)
    assert _flatten_longrepr_detail({"reprcrash": None}) == ("", False)
    assert _flatten_longrepr_detail(["p", 1, "Skipped: r"]) == ("Skipped: r", False)
    assert _flatten_longrepr_detail("plain") == ("plain", False)
