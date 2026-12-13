"""Review entries retain selected observations, not just the last call seen."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from pkcs11_check.core.test_selection import (
    collect_disabled_candidate_review_records,
    collect_disabled_candidates,
)

_NODE = "test_example.py::test_item[case_1]"
_WANTED = {"failed", "error", "skipped", "xfailed", "xpassed"}
_Phase = tuple[str, str, str | None]
_SETUP_X: _Phase = ("setup", "skipped", "expected")
_PASS: _Phase = ("call", "passed", None)
_FAIL: _Phase = ("call", "failed", None)
_XFAIL: _Phase = ("call", "skipped", "expected")
_CLEANUP: _Phase = ("teardown", "failed", None)


@pytest.mark.parametrize(
    ("events", "wanted"),
    [
        pytest.param([_SETUP_X], {"xfailed"}, id="setup-xfail"),
        pytest.param([("setup", "skipped", "")], {"xfailed"}, id="setup-empty-reason"),
        pytest.param([("setup", "skipped", None)], {"skipped"}, id="ordinary-skip"),
        pytest.param([("setup", "failed", None)], {"error"}, id="setup-error"),
        pytest.param([_PASS, _CLEANUP], {"error"}, id="cleanup-error"),
        pytest.param([_FAIL, _CLEANUP], {"failed", "error"}, id="two-observations"),
        pytest.param([_PASS, ("teardown", "skipped", "reason")], {"xfailed"}, id="cleanup-xfail"),
        pytest.param([_FAIL, _PASS], {"failed"}, id="fail-then-pass"),
        pytest.param([_PASS, _FAIL], {"failed"}, id="pass-then-fail"),
        pytest.param([_XFAIL, _PASS], {"xfailed"}, id="xfail-then-pass"),
        pytest.param([_FAIL, _FAIL], {"failed"}, id="repeat-one-pair"),
        pytest.param([("call", "failed", "strict")], {"failed"}, id="strict-failure"),
        pytest.param([_PASS], set(), id="ordinary-pass"),
    ],
)
def test_selected_review_evidence(tmp_path: Path, events: list[_Phase], wanted: set[str]) -> None:
    # Compact report excerpts. Omit collectors so their classification is orthogonal.
    rows = []
    for when, raw, expected in events:
        event: dict[str, object] = {
            "$report_type": "TestReport",
            "nodeid": _NODE,
            "when": when,
            "outcome": raw,
        }
        if expected is not None:
            event["wasxfail"] = expected
        rows.append(event)
    (tmp_path / "report.jsonl").write_text(
        "".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8"
    )
    records, notes = collect_disabled_candidate_review_records([tmp_path], outcomes=_WANTED)
    assert notes == []
    assert sorted((r.nodeid, r.outcome) for r in records) == sorted((_NODE, x) for x in wanted)
    assert all(r.sources == ("report.jsonl",) and r.discovery_mode == "explicit" for r in records)
    candidates, notes = collect_disabled_candidates([tmp_path], outcomes=_WANTED)
    assert notes == []
    assert candidates == ([_NODE] if wanted else [])


def test_same_setup_observation_from_both_sources_has_one_label(tmp_path: Path) -> None:
    row = {
        "$report_type": "TestReport",
        "when": "setup",
        "outcome": "skipped",
        "wasxfail": "known",
        "nodeid": _NODE,
    }
    (tmp_path / "report.jsonl").write_text(json.dumps(row) + "\n", encoding="utf-8")
    unit = {"target": "test_example.py", "tests": [{"nodeid": _NODE, "outcome": "xfailed"}]}
    (tmp_path / "results.json").write_text(json.dumps({"units": [unit]}), encoding="utf-8")
    records, notes = collect_disabled_candidate_review_records([tmp_path], outcomes=_WANTED)
    assert notes == []
    assert [(r.nodeid, r.outcome, r.sources) for r in records] == [
        (_NODE, "xfailed", ("report.jsonl", "results.tests"))
    ]
