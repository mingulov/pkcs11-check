"""What a digest test records about its checks, and how a report shows a weaker check."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import pytest

from pkcs11_check import _plugin_report_attach, check_evidence, classification
from pkcs11_check.core.moved_tests import shipped_moved_tests
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKM_SHA224,
    CKR_ARGUMENTS_BAD,
    CKR_OPERATION_NOT_VALIDATED,
)
from pkcs11_check.report.__main__ import main as report_main
from pkcs11_check.report.checks import compare_checks, read_checks, summarize
from pkcs11_check.testcases import mechanism_vectors, test_mech_digest
from pkcs11_check.testcases.mechanism_catalog import MechEntry
from pkcs11_check.testcases.mechanism_registry import MechConfig
from tests._hermetic_env import hermetic_subprocess_env

_SESSION = SimpleNamespace(raw=object(), sh=1)


@pytest.fixture(autouse=True)
def _empty_records() -> Any:
    check_evidence.take_evidence()
    yield
    check_evidence.take_evidence()


def _entry(mech_id: int = int(CKM_SHA224), vector_file: str | None = None) -> MechEntry:
    return MechEntry(
        mech_id=mech_id,
        mech_name="SHA224",
        flags=0,
        min_key_size=0,
        max_key_size=0,
        config=MechConfig(vector_file=vector_file, input_constraint="digest_only"),
    )


def _provider(monkeypatch: pytest.MonkeyPatch, *answers: Any) -> list[bytes]:
    """Answer each digest call in turn; without answers, correctly."""
    calls: list[bytes] = []

    def digest(_raw: Any, _sh: int, _mechanism: Any, data: bytes, **_parameter: Any) -> bytes:
        calls.append(data)
        answer = answers[len(calls) - 1] if answers else hashlib.sha224(data).digest()
        if isinstance(answer, int):
            raise CkrAssertionError("refused", answer)
        return bytes(answer)

    monkeypatch.setattr(test_mech_digest, "digest_single", digest)
    return calls


def _checks() -> tuple[int, list[dict[str, Any]]]:
    evidence = check_evidence.take_evidence()
    assert evidence is not None and evidence["v"] == 1
    return evidence["planned"], evidence["checks"]


def test_equal_bytes_name_the_reference(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = _provider(monkeypatch)
    test_mech_digest.TestMechDigest().test_known_empty(_SESSION, _entry())
    assert calls == [b""]
    assert _checks() == (
        1,
        [
            {
                "operation": "digest",
                "input": "empty",
                "check": "reference_bytes",
                "status": "match",
                "reference": "hashlib",
            }
        ],
    )


def test_wrong_bytes_stay_a_mismatch(monkeypatch: pytest.MonkeyPatch) -> None:
    _provider(monkeypatch, b"\x00" * 28)
    with pytest.raises(AssertionError, match="empty-input digest mismatch"):
        test_mech_digest.TestMechDigest().test_known_empty(_SESSION, _entry())
    _, (check,) = _checks()
    assert (check["check"], check["status"]) == ("reference_bytes", "mismatch")


@pytest.mark.parametrize("unknown_to", ["the table", "hashlib"])
def test_a_missing_reference_is_no_success_of_the_comparison(
    monkeypatch: pytest.MonkeyPatch, unknown_to: str
) -> None:
    _provider(monkeypatch, b"something")
    if unknown_to == "hashlib":
        monkeypatch.setitem(test_mech_digest._HASHLIB_BY_MECH, int(CKM_SHA224), "no-such-hash")
        entry = _entry()
    else:
        entry = _entry(mech_id=0x80000001)
    test_mech_digest.TestMechDigest().test_known_empty(_SESSION, entry)
    _, checks = _checks()
    assert [(c["check"], c["status"], c.get("reason")) for c in checks] == [
        ("reference_bytes", "not_checked", "reference_unavailable"),
        ("presence", "match", None),
    ]


def test_a_length_is_only_a_length(monkeypatch: pytest.MonkeyPatch) -> None:
    _provider(monkeypatch, b"x" * 28)  # The bytes are wrong, and this test cannot see it.
    test_mech_digest.TestMechDigest().test_length(_SESSION, _entry())
    _, (check,) = _checks()
    assert check["check"] == "length" and check["status"] == "match"
    assert check["actual_length"] == check["expected_length"] == 28


def test_an_unknown_length_is_not_a_checked_length(monkeypatch: pytest.MonkeyPatch) -> None:
    _provider(monkeypatch, b"x")
    test_mech_digest.TestMechDigest().test_length(_SESSION, _entry(mech_id=0x80000001))
    assert [(c["check"], c["status"], c.get("reason")) for c in _checks()[1]] == [
        ("length", "not_checked", "length_unknown"),
        ("presence", "match", None),
    ]


def test_a_wrong_length_and_a_changed_output_are_mismatches(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    test = test_mech_digest.TestMechDigest()
    _provider(monkeypatch, b"x" * 27)
    with pytest.raises(AssertionError, match="output length 27"):
        test.test_length(_SESSION, _entry())
    (check,) = _checks()[1]
    assert (check["status"], check["actual_length"], check["expected_length"]) == (
        "mismatch",
        27,
        28,
    )
    _provider(monkeypatch, b"one", b"two")
    with pytest.raises(AssertionError, match="two digests of same input differ"):
        test.test_deterministic(_SESSION, _entry())
    assert [(c["check"], c["status"]) for c in _checks()[1]] == [("same_output", "mismatch")]


def test_two_vectors_with_one_name_stay_two(monkeypatch: pytest.MonkeyPatch) -> None:
    entry = _vectors(monkeypatch, _vector("a", b"a"), _vector("a", b"b"), _vector("", b"c"))
    _provider(monkeypatch)
    test_mech_digest.TestMechDigestKAT().test_kat_vector(_SESSION, entry)
    planned, checks = _checks()
    assert planned == 3 and [c["input"] for c in checks] == ["a", "a #1", "#2"]


@pytest.mark.parametrize(
    "supplied,ids",
    [
        (["a #2", "a", "a"], ["a #2", "a", "a #2 #2"]),
        (["a", "a", "a #1"], ["a", "a #1", "a #1 #2"]),
        (["a #2 #2", "a #2", "a", "a"], ["a #2 #2", "a #2", "a", "a #3"]),
        (["#1", ""], ["#1", "#1 #1"]),
    ],
)
def test_a_name_that_looks_like_a_suffix_still_stays_its_own_input(
    monkeypatch: pytest.MonkeyPatch, supplied: list[str], ids: list[str]
) -> None:
    vectors = [_vector(name, bytes([number])) for number, name in enumerate(supplied)]
    entry = _vectors(monkeypatch, *vectors)
    runs = []
    for _run in range(2):
        classification.clear()
        _provider(monkeypatch)
        test_mech_digest.TestMechDigestKAT().test_kat_vector(_SESSION, entry)
        runs.append(_checks())
    planned, checks = runs[0]
    assert planned == len(supplied)
    assert [(c["input"], c["status"]) for c in checks] == [(name, "match") for name in ids]
    assert runs[1] == runs[0]  # The same IDs in every run.


def test_a_repeated_output_is_no_reference(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = _provider(monkeypatch, b"same", b"same")
    test_mech_digest.TestMechDigest().test_deterministic(_SESSION, _entry())
    assert len(calls) == 2
    assert [(c["check"], c["status"]) for c in _checks()[1]] == [("same_output", "match")]


@pytest.mark.parametrize("answer", [CKR_OPERATION_NOT_VALIDATED, CKR_ARGUMENTS_BAD])
def test_a_refusal_is_no_digest(monkeypatch: pytest.MonkeyPatch, answer: Any) -> None:
    from pkcs11_check.testcases import _capability_claims

    monkeypatch.setattr(_capability_claims, "_validation_objects_present", lambda _rs: "no")
    _provider(monkeypatch, int(answer))
    test = test_mech_digest.TestMechDigest().test_known_empty
    if answer == CKR_ARGUMENTS_BAD:
        with pytest.raises(pytest.xfail.Exception):
            test(_SESSION, _entry())
    else:
        test(_SESSION, _entry())  # Allowed by the standard: the test passes.
    _, (check,) = _checks()
    assert check["status"] == "refused" and str(check["reason"]).startswith("CKR_")


def _vectors(monkeypatch: pytest.MonkeyPatch, *vectors: dict[str, str]) -> MechEntry:
    monkeypatch.setattr(mechanism_vectors, "load_positive_vectors", lambda _path: list(vectors))
    return _entry(vector_file="digest.json")


def _vector(name: str, data: bytes) -> dict[str, str]:
    return {"id": name, "input_hex": data.hex(), "digest_hex": hashlib.sha224(data).hexdigest()}


def test_an_early_end_keeps_what_was_checked(monkeypatch: pytest.MonkeyPatch) -> None:
    entry = _vectors(monkeypatch, *(_vector(name, name.encode()) for name in ("a", "b", "c")))
    good = [hashlib.sha224(name).digest() for name in (b"a", b"b")]
    _provider(monkeypatch, *good, int(CKR_ARGUMENTS_BAD))
    with pytest.raises(pytest.xfail.Exception):
        test_mech_digest.TestMechDigestKAT().test_kat_vector(_SESSION, entry)
    planned, checks = _checks()
    assert planned == 3
    assert [(c["input"], c["status"]) for c in checks] == [
        ("a", "match"),
        ("b", "match"),
        ("c", "refused"),
    ]


def test_an_invalid_vector_is_not_the_fault_of_the_module(monkeypatch: pytest.MonkeyPatch) -> None:
    broken = {**_vector("b", b"b"), "digest_hex": "xyz"}
    entry = _vectors(monkeypatch, _vector("a", b"a"), broken, _vector("c", b"c"))
    calls = _provider(monkeypatch)
    with pytest.raises(pytest.fail.Exception):
        test_mech_digest.TestMechDigestKAT().test_kat_vector(_SESSION, entry)
    assert calls == [b"a"]
    planned, checks = _checks()
    assert planned == 3 and [(c["input"], c["status"], c.get("reason")) for c in checks] == [
        ("a", "match", None),
        ("b", "not_checked", "invalid_vector"),
    ]


def test_a_wrong_vector_is_not_repaired_by_a_good_one(monkeypatch: pytest.MonkeyPatch) -> None:
    entry = _vectors(monkeypatch, _vector("a", b"a"), _vector("b", b"b"))
    _provider(monkeypatch, hashlib.sha224(b"a").digest(), b"\x00" * 28)
    with pytest.raises(AssertionError, match="KAT digest mismatch for b"):
        test_mech_digest.TestMechDigestKAT().test_kat_vector(_SESSION, entry)
    assert [c["status"] for c in _checks()[1]] == ["match", "mismatch"]


def test_records_that_say_too_little_are_refused() -> None:
    with pytest.raises(ValueError, match="needs a reason"):
        check_evidence.record_check("digest", "empty", "reference_bytes", "not_checked")
    with pytest.raises(ValueError, match="name of its reference"):
        check_evidence.record_check("digest", "empty", "reference_bytes", "match")


@pytest.mark.parametrize("testcase", [True, False])
def test_the_plugin_moves_the_records_into_one_report(
    monkeypatch: pytest.MonkeyPatch, testcase: bool
) -> None:
    monkeypatch.setattr(_plugin_report_attach, "_is_testcase_item", lambda _item: testcase)
    check_evidence.record_check("digest", "empty", "presence", "match")
    reports = [SimpleNamespace(when=when, user_properties=[]) for when in ("call", "teardown")]
    for report in reports:
        _plugin_report_attach._attach_check_evidence_to_report(cast(Any, None), report)
    assert [len(report.user_properties) for report in reports] == [int(testcase), 0]
    assert check_evidence.take_evidence() is None  # Nothing leaks into the next test.


# -- the saved report ---------------------------------------------------------------


def _check(kind: str, status: str = "match", data: str = "empty") -> dict[str, str]:
    check = {"operation": "digest", "input": data, "check": kind, "status": status}
    if status in ("not_checked", "refused"):
        check["reason"] = "because"
    return check | ({"reference": "table"} if kind == "reference_bytes" else {})


def _row(
    name: str, *checks: dict[str, str], planned: int = 1, outcome: str = "passed", **more: Any
) -> dict[str, Any]:
    evidence = {"v": 1, "planned": planned, "checks": list(checks)}
    return {
        "$report_type": "TestReport",
        "nodeid": f"test_x.py::{name}",
        "when": "call",
        "outcome": outcome,
        "user_properties": [["pkcs11_check_evidence", evidence]] if checks else [],
        **more,
    }


def _log(path: Path, *rows: dict[str, Any]) -> Path:
    path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    return path


def test_a_weaker_check_is_shown_although_the_test_still_passes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    strong = _log(tmp_path / "old.jsonl", _row("t", _check("reference_bytes")))
    weak = _log(
        tmp_path / "new.jsonl",
        _row("t", _check("reference_bytes", "not_checked"), _check("presence")),
    )
    arguments = ["checks", "--report-log", str(weak), "--before", str(strong)]
    assert report_main(arguments) == 1
    shown = capsys.readouterr().out
    assert "Checked less than before: 1" in shown and "reference_bytes 1 -> presence 1" in shown
    assert "no longer: reference_bytes for digest empty (table)" in shown
    assert "Passed although a planned check was not made: 1" in shown
    assert "test_x.py::t: reference_bytes because" in shown

    assert report_main(["checks", "--report-log", str(strong), "--before", str(weak)]) == 0
    assert "Checked more than before: 1" in capsys.readouterr().out
    assert report_main(["checks", "--report-log", str(strong), "--json"]) == 0
    saved = json.loads(capsys.readouterr().out)
    assert saved["summary"]["strongest_check"] == {"reference_bytes": 1}
    assert saved["cases"]["test_x.py::t"]["checks"] == [_check("reference_bytes")]


def _case(folder: Path, name: str, *checks: dict[str, str], **more: Any) -> Any:
    return read_checks(_log(folder / name, _row("t", *checks, planned=len(checks), **more)))


_BYTES = "reference_bytes"


@pytest.mark.parametrize(
    ("before", "after"),
    [
        ([_check(_BYTES, data="a"), _check(_BYTES, data="b")], [_check(_BYTES, data="a")]),
        (
            [_check(_BYTES, data="a"), _check(_BYTES, data="b")],
            [_check(_BYTES, data="a"), _check(_BYTES, data="c")],
        ),
        ([_check(_BYTES)], [{**_check(_BYTES), "reference": "the module itself"}]),
        ([_check(_BYTES), {**_check(_BYTES), "operation": "sign"}], [_check(_BYTES)]),
        ([_check(_BYTES)], [_check(_BYTES), _check(_BYTES, "mismatch")]),
        ([_check("length")], [_check("same_output"), _check("presence")]),
        (
            [_check(_BYTES, data="a"), _check("length", data="b")],
            [_check(_BYTES, data="a"), _check(_BYTES, data="c")],
        ),
    ],
    ids=[
        "fewer",
        "another-input",
        "another-reference",
        "one-operation",
        "contradiction",
        "kind",
        "gain-elsewhere",
    ],
)
def test_every_lost_comparison_is_a_loss(tmp_path: Path, before: Any, after: Any) -> None:
    old, new = _case(tmp_path, "old", *before), _case(tmp_path, "new", *after)
    changes = compare_checks(old, new)
    assert len(changes["lost"]) == 1 and not changes["gained"] and changes["compared"] == 1
    same = compare_checks(old, old)
    assert same["compared"] == 1 and not same["lost"] and not same["gained"]


@pytest.mark.parametrize(
    ("after", "text"),
    [
        ([], "not in the new report"),
        ([_row("t", _check(_BYTES, "mismatch"), outcome="failed")], "failed"),
        ([_row("t", outcome="skipped")], "skipped"),
        ([_row("t", when="setup")], "an attempt ended without a result"),
        (
            [
                _row("t", when="setup"),
                _row("t", when="setup"),
                _row("t", _check(_BYTES)),
                _row("t", when="teardown"),
            ],
            "an attempt ended without a result",
        ),
        ([_row("t", _check(_BYTES)), _row("t", when="teardown", outcome="failed")], "error"),
    ],
    ids=["absent", "failed", "skipped", "died", "died-then-passed", "teardown"],
)
def test_a_test_that_no_longer_passes_is_never_silent(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], after: Any, text: str
) -> None:
    old = _log(tmp_path / "old", _row("t", _check(_BYTES)), _row("other"))
    new = _log(tmp_path / "new", *after, _row("other"))
    assert report_main(["checks", "--report-log", str(new), "--before", str(old)]) == 1
    shown = capsys.readouterr().out
    assert f"Passed before, but not now: 1\n  test_x.py::t: {text}\n" in shown
    assert "Compared with the earlier report: 0" in shown


def test_a_stronger_check_of_the_same_input_is_a_gain(tmp_path: Path) -> None:
    old = _case(tmp_path, "old", _check("length"), _check("presence"))
    new = _case(tmp_path, "new", _check(_BYTES))
    changes = compare_checks(old, new)
    assert len(changes["gained"]) == 1 and not changes["lost"]


@pytest.mark.parametrize(
    ("before", "after", "lost", "gained"),
    [
        (["same_output"], ["same_output"], 0, 0),
        (["same_output"], ["length"], 1, 0),
        (["same_output"], ["length", "same_output"], 0, 1),
        (["same_output"], ["presence"], 1, 0),
        (["same_output"], [_BYTES], 0, 1),
        (["length"], ["same_output"], 1, 0),
        (["length"], [_BYTES], 0, 1),
        (["length", "same_output"], [_BYTES], 0, 1),
        (["presence"], ["length"], 0, 1),
        (["presence"], ["same_output"], 0, 1),
    ],
)
def test_only_a_check_that_says_as_much_replaces_a_lost_one(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    before: list[str],
    after: list[str],
    lost: int,
    gained: int,
) -> None:
    old = _log(tmp_path / "old", _row("t", *map(_check, before)))
    new = _log(tmp_path / "new", _row("t", *map(_check, after)))
    arguments = ["checks", "--before", str(old), "--report-log", str(new), "--json"]
    assert report_main(arguments) == int(lost > 0)
    changes = json.loads(capsys.readouterr().out)["changes"]
    assert (len(changes["lost"]), len(changes["gained"])) == (lost, gained)


@pytest.mark.parametrize(
    "after",
    [
        [_check("length"), _check("same_output", "mismatch")],
        [_check(_BYTES), _check("same_output", "mismatch")],
        [_check(_BYTES, data="another")],
        [{**_check(_BYTES), "operation": "sign"}],
    ],
    ids=["equal-length", "contradiction", "another-input", "another-operation"],
)
def test_nothing_replaces_a_repeatability_check_that_failed_or_has_another_input(
    tmp_path: Path, after: Any
) -> None:
    old = _case(tmp_path, "old", _check("same_output"))
    changes = compare_checks(old, _case(tmp_path, "new", *after))
    assert len(changes["lost"]) == 1 and not changes["gained"]


def test_two_equal_outputs_of_the_wrong_length_lose_the_length_check(tmp_path: Path) -> None:
    old = _case(tmp_path, "old", _check("length"))
    new = _case(tmp_path, "new", _check("same_output"), _check("length", "mismatch"))
    assert "no longer: length for digest empty" in compare_checks(old, new)["lost"][0]


def test_only_a_test_that_passed_before_can_be_lost(tmp_path: Path) -> None:
    old = _case(tmp_path, "old", _check(_BYTES, "mismatch"), outcome="failed")
    changes = compare_checks(old, {})
    assert not changes["passed_only_before"] and not changes["compared"]


def test_only_the_call_phase_and_a_single_record_count(tmp_path: Path) -> None:
    (case,) = _case(tmp_path, "setup", _check(_BYTES), when="setup").values()
    assert case.checks is None
    row = _row("t", _check(_BYTES))
    row["user_properties"] *= 2
    (case,) = read_checks(_log(tmp_path / "two", row)).values()
    assert case.strongest == "unknown"


def test_attempts_keep_the_largest_plan_and_paths_are_normalized(tmp_path: Path) -> None:
    first, second = _row("t", _check(_BYTES), planned=3), _row("t", _check(_BYTES), planned=1)
    second["nodeid"] = r"sub\test_x.py::t"
    first["nodeid"] = "sub/test_x.py::t"
    (case,) = read_checks(_log(tmp_path / "log", first, second)).values()
    assert case.planned == 3 and case.partial


def test_a_test_without_a_result_is_named(tmp_path: Path) -> None:
    rows = [_row("died", when="setup"), _row("skipped", when="setup", outcome="skipped")]
    summary = summarize(read_checks(_log(tmp_path / "log", *rows)))
    assert summary["no_result"] == ["test_x.py::died"]
    assert (summary["tests"], summary["skipped"]) == (1, 1)


def test_an_older_report_is_unknown_and_not_unchecked(tmp_path: Path) -> None:
    old = read_checks(_log(tmp_path / "old", _row("t")))
    new = read_checks(_log(tmp_path / "new", _row("t", _check("presence"))))
    assert old["test_x.py::t"].strongest == "unknown"
    assert summarize(old)["without_evidence"] == 1 and summarize(old)["strongest_check"] == {}
    for changes in (compare_checks(old, new), compare_checks(new, old)):
        assert len(changes["unknown"]) == 1 and not changes["lost"] and not changes["gained"]


@pytest.mark.parametrize(
    "value",
    [
        1,
        [],
        {"v": 2, "planned": 1, "checks": []},
        {"v": 1, "planned": "1", "checks": []},
        {"v": 1, "planned": 1, "checks": [_check("magic")]},
        {"v": 1, "planned": 1, "checks": [_check("presence", "perhaps")]},
        {"v": 1, "planned": 1, "checks": [{**_check("presence"), "input": ["x"]}]},
        {"v": 1, "planned": 1, "checks": ["match"]},
        {"v": 1, "planned": 1, "checks": [{**_check("presence"), "status": ["match"]}]},
        {"v": 1, "planned": 1, "checks": [{**_check("presence"), "check": {}}]},
        {"v": True, "planned": 1, "checks": [_check("presence")]},
        {"v": 1, "planned": 0, "checks": [_check("presence")]},
        {"v": 1, "planned": 1, "checks": [{**_check("reference_bytes"), "reference": ""}]},
        {"v": 1, "planned": 1, "checks": [{**_check("length", "not_checked"), "reason": ""}]},
    ],
)
def test_unreadable_evidence_is_unknown(tmp_path: Path, value: Any) -> None:
    row = _row("t", user_properties=[["pkcs11_check_evidence", value]])
    (case,) = read_checks(_log(tmp_path / "log", row)).values()
    assert case.strongest == "unknown" and not case.partial
    # A second attempt does not hide it.
    (case,) = read_checks(_log(tmp_path / "log2", row, _row("t", _check("presence")))).values()
    assert case.strongest == "unknown"


def test_repeated_reports_follow_the_rule_of_the_framework(tmp_path: Path) -> None:
    row = _row("t", _check(_BYTES))
    failed = _row("t", _check(_BYTES, "mismatch"), outcome="failed")
    (case,) = read_checks(_log(tmp_path / "same", row, row)).values()
    assert len(case.done(_BYTES)) == 1 and case.outcome == "passed"
    for name, rows in (("again", (failed, row)), ("worse", (row, failed))):
        (case,) = read_checks(_log(tmp_path / name, *rows)).values()
        assert case.outcome == "failed" and not case.done(_BYTES)  # A pass repairs nothing.


def test_a_name_with_strange_characters_can_be_printed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    log = _log(tmp_path / "log", _row("t[\udcff]", _check(_BYTES, "refused")))
    assert report_main(["checks", "--report-log", str(log)]) == 0
    assert r"t[\udcff]" in capsys.readouterr().out


def test_partial_and_refused_tests_are_named(tmp_path: Path) -> None:
    summary = summarize(
        read_checks(
            _log(
                tmp_path / "log",
                _row("cut", _check("reference_bytes"), planned=3, outcome="failed"),
                _row("policy", _check("reference_bytes", "refused")),
                _row("whole", _check("reference_bytes")),
            )
        )
    )
    assert summary["partial"] == ["test_x.py::cut: reference_bytes 1 of 3 planned"]
    assert summary["refused"] == ["test_x.py::policy: reference_bytes because"]
    assert summary["passed_without_a_planned_check"] == []


def test_a_missing_report_is_an_error(tmp_path: Path) -> None:
    assert report_main(["checks", "--report-log", str(tmp_path / "absent.jsonl")]) == 2


_CASES = """import os
from pkcs11_check.check_evidence import plan_checks, record_check

def test_checked():
    plan_checks(2)
    record_check("digest", "a", "reference_bytes", "match", reference="table")
    record_check("digest", "b", "length", "match")

def test_other():
    pass

def test_dies():
    record_check("digest", "a", "presence", "match")
    os._exit(9)
"""


def test_a_real_run_saves_the_records_of_each_test(tmp_path: Path) -> None:
    """The whole way: the testcase, the plugin, the saved report and its reader."""
    suite = tmp_path / "testcases"
    suite.mkdir()
    (suite / "test_sample.py").write_text(_CASES, encoding="ascii")
    (tmp_path / "pytest.ini").write_text("[pytest]\n", encoding="ascii")
    module = tmp_path / "empty.file"  # No test asks for the module.
    module.touch()
    plugins = ["no:cacheprovider", "pytest_timeout", "pytest_reportlog.plugin"]
    subprocess.run(
        [sys.executable, "-B", "-m", "pytest", "-q"]
        + [part for name in [*plugins, "pkcs11_check.plugin"] for part in ("-p", name)]
        + ["--p11-module", str(module), "--report-log", "report.jsonl", "testcases"],
        cwd=tmp_path,
        env=hermetic_subprocess_env(
            tmp_path,
            {
                "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src"),
                "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1",
            },
        ),
        timeout=45,
        capture_output=True,
    )
    cases = {
        nodeid.rpartition("::")[2]: case
        for nodeid, case in read_checks(tmp_path / "report.jsonl").items()
    }
    assert set(cases) == {"test_checked", "test_other", "test_dies"}
    assert cases["test_checked"].strongest == "reference_bytes"
    assert cases["test_checked"].planned == 2 and not cases["test_checked"].partial
    assert cases["test_other"].checks is None and cases["test_other"].outcome == "passed"
    # Its records are lost with the process; the reader still names the test.
    assert cases["test_dies"].checks is None and cases["test_dies"].unfinished
    assert not cases["test_checked"].unfinished and not cases["test_other"].unfinished


_SHIPPED = "pkcs11_check/testcases/test_mech_digest.py::t"
_PLACES = [
    "src/",
    "opt/venv/lib/python3.12/site-packages/",
    "D:/a/testcases/venv/Lib/site-packages/",
]


@pytest.mark.parametrize("old_place", _PLACES)
@pytest.mark.parametrize("new_place", _PLACES)
def test_the_place_of_the_installation_does_not_matter(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], old_place: str, new_place: str
) -> None:
    def log(name: str, place: str, *checks: dict[str, str]) -> Path:
        row = {**_row("t", *checks, planned=1), "nodeid": place + _SHIPPED}
        return _log(tmp_path / name, row)

    old, new = log("old", old_place, _check(_BYTES)), log("new", new_place, _check(_BYTES))
    assert report_main(["checks", "--report-log", str(new), "--before", str(old)]) == 0
    assert "Compared with the earlier report: 1" in capsys.readouterr().out
    weak = log("weak", new_place, _check("presence"))
    assert report_main(["checks", "--report-log", str(weak), "--before", str(old)]) == 1
    assert "Checked less than before: 1" in capsys.readouterr().out


def test_tests_of_other_folders_keep_their_whole_name(tmp_path: Path) -> None:
    names = [
        "src/pkcs11_check/testcases/test_a.py::t",
        "mine/testcases/test_a.py::t",
        "other/testcases/test_a.py::t",
        "test_a.py::t",
    ]
    rows = [{**_row("t"), "nodeid": name} for name in names]
    assert sorted(read_checks(_log(tmp_path / "log", *rows))) == sorted(
        ["testcases/test_a.py::t", *names[1:]]
    )


def test_a_test_file_that_moved_is_found_again(tmp_path: Path) -> None:
    (old, new) = next(iter(shipped_moved_tests().files.items()))
    logs = [
        read_checks(
            _log(
                tmp_path / str(number),
                {**_row("t", _check(_BYTES), planned=1), "nodeid": f"src/pkcs11_check/{file}::t"},
            )
        )
        for number, file in enumerate((old, new))
    ]
    for before, after in (logs, logs[::-1]):
        changes = compare_checks(before, after)
        assert changes["compared"] == 1 and not changes["passed_only_before"]
