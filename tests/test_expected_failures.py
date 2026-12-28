"""Reviewed gaps must never hide evidence or silently alter the raw verdict."""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.core import expected_failures as gaps

ID = r"testcases/test_sum.py::test_sum[a #1\b]"
RAW = r"C:\site-packages\pkcs11_check\testcases\test_sum.py::test_sum[a #1\b]"
CASE = f"""[[case]]
nodeid = '{ID}'
note = "see tracking issue #123"
reason = "not_operational"
operation = "Sum"
"""
TEXT = "version = 1\n" + CASE


def _policy(root: Path, text: str = TEXT) -> gaps.Policy:
    file = root / "gaps.toml"
    file.write_bytes(text.encode())
    return gaps.load_policy(file)


def _rows(
    outcome: str = "xfailed", nodeid: str = RAW, *, reason: str = "not_operational"
) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = [
        {"$report_type": "SessionStart"},
        *[
            {"$report_type": "TestReport", "when": phase, "nodeid": nodeid, "outcome": "passed"}
            for phase in ("setup", "call", "teardown")
        ],
        {"$report_type": "SessionFinish", "exitstatus": int(outcome == "failed")},
    ]
    call = rows[2]
    call["outcome"] = outcome
    if outcome in ("xfailed", "xpassed"):
        call.update(wasxfail="synthetic", outcome="skipped" if outcome == "xfailed" else "passed")
    if outcome in ("failed", "xfailed"):
        classification.clear()
        try:
            classification.record_as(reason, operation="Sum")
            call["user_properties"] = [
                ["pkcs11_classification", classification.serialize(classification.get_records())]
            ]
        finally:
            classification.clear()
    return rows


def _review(
    root: Path,
    rows: list[dict[str, Any]],
    *,
    text: str = TEXT,
    suffix: bytes = b"",
    **counts: Any,
) -> dict[str, Any]:
    policy = _policy(root, text)
    report = root / "report.jsonl"
    original = b"".join(json.dumps(r).encode() + b"\n" for r in rows) + suffix
    report.write_bytes(original)
    summary: dict[str, Any] = {"total": 1, "incomplete": False, **(counts or {"xfailed": 1})}
    before = copy.deepcopy(summary)
    review = gaps.review_report(policy, report, summary)
    assert summary == before and report.read_bytes() == original
    assert review["policy_sha256"] == hashlib.sha256(text.encode()).hexdigest()
    assert review["report_sha256"] == hashlib.sha256(original).hexdigest()
    assert review["schema"] == 1
    assert review["cases"][0]["nodeid"] == ID
    assert review["cases"][0]["note"] == "see tracking issue #123"
    return review


@pytest.mark.parametrize(
    ("outcome", "reason"),
    [("failed", "self_contradiction"), ("xfailed", "not_operational")],
)
def test_one_reviewed_signature_only_subtracts_its_own_case(
    tmp_path: Path, outcome: str, reason: str
) -> None:
    rows = _rows(outcome, reason=reason) + _rows(outcome, RAW + "other", reason=reason)
    result = _review(
        tmp_path, rows, text=TEXT.replace("not_operational", reason), total=2, **{outcome: 2}
    )
    assert result["status"] == "reviewed"
    assert result["cases"][0]["decision"] == "expected"
    assert result["cases"][0]["observed"] == outcome
    assert result["remaining"][outcome] == 1


@pytest.mark.parametrize(
    ("outcome", "decision"),
    [
        ("passed", "now_passing"),
        ("xpassed", "changed"),
        ("skipped", "skipped"),
        ("failed", "changed"),
    ],
)
def test_distinguish_pass_skip_changed_verdict_and_xpass(
    tmp_path: Path, outcome: str, decision: str
) -> None:
    result = _review(tmp_path, _rows(outcome, reason="self_contradiction"), **{outcome: 1})
    assert result["cases"][0]["decision"] == decision
    assert result["remaining"]["failed"] == int(outcome == "failed")


def test_missing_is_not_passing_and_parameter_separators_are_not_paths(tmp_path: Path) -> None:
    result = _review(tmp_path, _rows(nodeid=RAW.replace(r"\b]", "/b]")))
    assert result["cases"][0]["decision"] == "not_observed"
    assert result["remaining"]["xfailed"] == 1


@pytest.mark.parametrize(
    ("field", "changed"),
    [
        ("operation", "Other"),
        ("kind", "crypto"),
        ("reason", "honest_deviation"),
        ("actual_ckr", "OTHER"),
        ("expected_ckr", ["OK"]),
        ("mechanism", "Other"),
        ("source", "fixture:b"),
        ("vector_id", "tcId=3"),
        ("params", {"size": "256"}),
        ("outcome", "pass"),
        ("schema", True),
        ("severity", "CRITICAL"),
    ],
)
def test_other_finding_on_the_same_id_is_not_an_exception(
    tmp_path: Path, field: str, changed: object
) -> None:
    rows = _rows()
    rows[2]["user_properties"][0][1][0][field] = changed
    result = _review(tmp_path, rows)
    assert result["cases"][0]["decision"] != "expected"
    assert result["remaining"]["xfailed"] == 1


@pytest.mark.parametrize(
    "edit", ["fixture", "cleanup", "replay", "retry", "splice", "new_head", "gap"]
)
def test_never_stitch_phases_or_hide_fixture_failures(tmp_path: Path, edit: str) -> None:
    rows = _rows()
    if edit == "fixture":
        rows[1]["outcome"] = "failed"
    elif edit == "cleanup":
        rows[3]["outcome"] = "failed"
    elif edit == "replay":
        rows.insert(2, rows[2])
    elif edit == "retry":
        rows += _rows("passed")
    elif edit == "splice":
        rows[2:2] = [rows[-1], rows[0]]
    elif edit == "new_head":
        rows[2]["nodeid"] = "other/" + ID
    else:
        del rows[3]
    result = _review(tmp_path, rows)
    assert result["cases"][0]["decision"] not in ("expected", "now_passing")
    assert result["remaining"]["xfailed"] == 1


@pytest.mark.parametrize("outcome", ["passed", "xfailed"])
@pytest.mark.parametrize(
    "fields",
    [
        {"target": "   "},
        {"supplement": True},
        {"supplement": 0},
        {"reason": "not selected", "skipped": 1},
    ],
)
def test_nonlaunch_cannot_own_an_exception_or_a_fix(
    tmp_path: Path, outcome: str, fields: dict[str, Any]
) -> None:
    rows = _rows(outcome)
    marker = {"$report_type": "IsolatedUnitReport", "target": ID, "attempt": 0, **fields}
    rows.insert(1, marker)
    result = _review(tmp_path, rows, **{outcome: 1})
    assert result["status"] == "unverified"
    assert result["cases"][0]["decision"] == "unverified"
    assert result["remaining"] is None


@pytest.mark.parametrize("next_frame", ["marker", "session"])
def test_recovery_metadata_does_not_poison_a_new_launch(tmp_path: Path, next_frame: str) -> None:
    rows = _rows("xfailed")
    marker = {"$report_type": "IsolatedUnitReport", "target": ID, "attempt": 0}
    rows.insert(1, dict(marker, supplement=True))
    if next_frame == "marker":
        rows.insert(2, dict(marker, attempt=1))
    else:
        rows[2:2] = [rows[-1], rows[0]]
    result = _review(tmp_path, rows)
    assert result["cases"][0]["decision"] == "expected"
    assert result["remaining"]["xfailed"] == 0


@pytest.mark.parametrize("edit", ["missing", "pair", "second", "bad_shape", "teardown"])
def test_only_one_unambiguous_call_classification_matches(tmp_path: Path, edit: str) -> None:
    rows = _rows()
    props = rows[2]["user_properties"]
    if edit == "missing":
        props.clear()
    elif edit == "pair":
        props += props
    elif edit == "second":
        props[0][1] += props[0][1]
    elif edit == "bad_shape":
        props.append(["pkcs11_classification"])
    else:
        rows[3]["user_properties"] = props
    result = _review(tmp_path, rows)
    assert result["cases"][0]["decision"] != "expected"
    assert result["remaining"]["xfailed"] == 1


def test_typed_refusal_is_not_a_confirmed_fix(tmp_path: Path) -> None:
    rows = _rows("passed")
    rows[2]["user_properties"] = _rows("xfailed", reason="sanctioned_refusal")[2]["user_properties"]
    result = _review(tmp_path, rows, passed=1)
    assert result["cases"][0]["decision"] != "now_passing"


@pytest.mark.parametrize(
    "edit", ["incomplete", "truncated", "missing_bookend", "disagree", "lifecycle"]
)
def test_do_not_apply_an_exception_when_run_evidence_is_unverified(
    tmp_path: Path, edit: str
) -> None:
    rows = _rows()
    if edit == "missing_bookend":
        rows.pop()
    if edit == "lifecycle":
        rows.append({"$report_type": "TeardownFinalize", "outcome": "failed"})
    counts = {"passed": 1} if edit == "disagree" else {"xfailed": 1}
    result = _review(
        tmp_path,
        rows,
        suffix=b"truncated" if edit == "truncated" else b"",
        incomplete=edit == "incomplete",
        **counts,
    )
    assert result["status"] == "unverified"
    assert result["cases"][0]["decision"] == "unverified"
    assert result["remaining"] is None


@pytest.mark.parametrize(
    "text",
    [
        "",
        "version=1",
        TEXT.replace("= 1", "= true"),
        TEXT.replace("tracking issue #123", "").replace("see ", "  "),
        TEXT.replace('operation = "Sum"', 'unexpected = "typo"'),
        TEXT.replace(ID, "testcases/test_sum.py"),
        TEXT + CASE,
        TEXT + CASE.replace(ID, "src/pkcs11_check/" + ID),
        TEXT + 'reason = "wrong_result"',
        TEXT.replace("not_operational", "crash"),
        TEXT.replace("not_operational", "probe_incomplete"),
        TEXT.replace("not_operational", "unclassified"),
        TEXT.replace("not_operational", "harness_error"),
        TEXT.replace("not_operational", "sanctioned_refusal"),
    ],
)
def test_policy_is_explicit_versioned_and_fail_closed(tmp_path: Path, text: str) -> None:
    with pytest.raises(ValueError):
        _policy(tmp_path, text)


@pytest.mark.parametrize("marker", [False, 1, [], {}, " ", ""])
def test_a_damaged_xfail_marker_never_earns_credit(tmp_path: Path, marker: object) -> None:
    rows = _rows()
    rows[2]["wasxfail"] = marker
    review = _review(tmp_path, rows)
    assert review["cases"][0]["decision"] == "ambiguous"
    assert review["remaining"]["xfailed"] == 1


@pytest.mark.parametrize("target,attempt", [("case", False), ("case", -1), ("", 0), (None, 0)])
def test_a_damaged_attempt_marker_invalidates_the_review(
    tmp_path: Path, target: object, attempt: object
) -> None:
    rows = _rows()
    rows.insert(0, {"$report_type": "IsolatedUnitReport", "target": target, "attempt": attempt})
    review = _review(tmp_path, rows)
    assert review["status"] == "unverified"
    assert review["remaining"] is None


@pytest.mark.parametrize("stage", ["unsupported", "unavailable", "attempted", "idle"])
def test_conflicting_vector_effect_never_counts_as_passing(tmp_path: Path, stage: str) -> None:
    rows = _rows("passed")
    rows[2]["user_properties"] = [
        ["pkcs11_vector", {"schema": 1, "id": "v1", "stage": stage, "reason": None}]
    ]
    review = _review(tmp_path, rows, passed=1)
    assert review["cases"][0]["decision"] == "ambiguous"


def test_duplicate_json_property_is_not_a_successful_review(tmp_path: Path) -> None:
    review = _review(
        tmp_path,
        _rows("passed"),
        suffix=b'{"$report_type":"HarnessError","$report_type":"Note"}\n',
        passed=1,
    )
    assert review["status"] == "unverified"
    assert review["remaining"] is None


@pytest.mark.parametrize(
    ("recorded", "decision"),
    [("<redacted>", "expected"), ("<redacted>-bit", "changed"), ("4096", "changed")],
)
def test_a_parameter_that_is_hidden_as_a_pin_still_matches(
    tmp_path: Path, recorded: str, decision: str
) -> None:
    rows = _rows()
    rows[2]["user_properties"][0][1][0]["params"] = {"bits": recorded}
    review = _review(tmp_path, rows, text=TEXT + 'params = { bits = "2048" }\n')
    assert review["cases"][0]["decision"] == decision


@pytest.mark.parametrize(
    ("recorded", "expected", "same"),
    [
        ("<redacted>" * 30 + "x", "a" * 100_000, False),
        ("<redacted>a" * 30 + "x", "a" * 100_000, False),
        ("<redacted>" * 30 + "x", "a" * 100_000 + "x", True),
        ("a<redacted>b<redacted>c", "a1b2c", True),
        ("a<redacted>b<redacted>c", "abbbc", True),
        ("a<redacted>b<redacted>c", "a1b2cd", False),
        ("a<redacted>b<redacted>c", "a1bc", False),
        ("a<redacted>a", "aa", False),
        ("a<redacted>a", "a", False),
        ("a.c", "abc", False),
    ],
)
def test_a_text_with_hidden_parts_is_compared_without_trying_every_split(
    recorded: str, expected: str, same: bool
) -> None:
    """A pattern that goes back for each marker would not end with the first texts."""
    assert gaps._same(recorded, expected) is same


@pytest.mark.parametrize(
    "field", ["reason", "kind", "mechanism", "operation", "source", "vector_id"]
)
def test_a_field_that_never_has_a_pin_is_compared_exactly(tmp_path: Path, field: str) -> None:
    case = {"reason": "not_operational", "operation": "Sum", field: "not_operational"}
    row = _rows()[2]["user_properties"][0][1][0]
    row = {**row, **case}
    assert gaps._matches(row, case, "xfailed")
    assert not gaps._matches({**row, field: "<redacted>"}, case, "xfailed")


_OR = """[[case.or]]
reason = "self_contradiction"
kind = "lifecycle"
operation = "Sum"
"""


@pytest.mark.parametrize(
    ("outcome", "reason", "decision"),
    [
        ("xfailed", "not_operational", "expected"),
        ("failed", "self_contradiction", "changed"),  # not of the kind in the entry
        ("failed", "wrong_result", "changed"),
        ("passed", "", "now_passing"),
    ],
)
def test_an_entry_with_two_ways_to_fail_still_takes_no_other(
    tmp_path: Path, outcome: str, reason: str, decision: str
) -> None:
    result = _review(tmp_path, _rows(outcome, reason=reason), text=TEXT + _OR, **{outcome: 1})
    assert result["cases"][0]["decision"] == decision


def test_a_test_that_fails_in_one_of_two_ways_is_expected_in_both(tmp_path: Path) -> None:
    """Two processes at the same time: which call notices the fault changes from run to run."""
    rows = _rows("failed", reason="self_contradiction")
    ((_, (record,)),) = rows[2]["user_properties"]
    record["kind"] = "lifecycle"
    record["severity"] = classification.derive_verdict("self_contradiction", "lifecycle")[1]
    result = _review(tmp_path, rows, text=TEXT + _OR, failed=1)
    assert result["cases"][0]["decision"] == "expected"
    assert result["remaining"] == {"failed": 0, "xfailed": 0}
    assert _review(tmp_path, rows, failed=1)["cases"][0]["decision"] == "changed"


@pytest.mark.parametrize(
    "text",
    [
        _OR.replace("self_contradiction", "crash"),
        _OR.replace("[[case.or]]", "[case.or]"),
        _OR + f"nodeid = '{ID}'\n",
        _OR + 'note = "another"\n',
        _OR + _OR,
        '[[case.or]]\nreason = "not_operational"\noperation = "Sum"\n',
        "or = []\n",
        "[[case.or]]\n",
        _OR + '[[case.or.or]]\nreason = "wrong_result"\n',
    ],
)
def test_another_way_to_fail_is_checked_like_the_first(tmp_path: Path, text: str) -> None:
    with pytest.raises(ValueError, match="expected failures: case 1"):
        _policy(tmp_path, TEXT + text)
