"""What a digest test records about its checks, and how a report shows a weaker check."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import pytest

from pkcs11_check import _plugin_report_attach, check_evidence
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

    def digest(_raw: Any, _sh: int, _mechanism: Any, data: bytes) -> bytes:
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
    return {"operation": "digest", "input": data, "check": kind, "status": status}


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
    assert "Passed without the reference: 1" in shown

    assert report_main(["checks", "--report-log", str(strong), "--before", str(weak)]) == 0
    assert "Checked more than before: 1" in capsys.readouterr().out
    assert report_main(["checks", "--report-log", str(strong), "--json"]) == 0
    saved = json.loads(capsys.readouterr().out)
    assert saved["summary"]["strongest_check"] == {"reference_bytes": 1}


def test_fewer_vectors_in_a_passing_test_are_a_loss(tmp_path: Path) -> None:
    def cases(name: str, *vectors: str) -> Any:
        checks = [_check("reference_bytes", data=vector) for vector in vectors]
        return read_checks(_log(tmp_path / name, _row("t", *checks, planned=len(vectors))))

    changes = compare_checks(cases("old", "a", "b"), cases("new", "a"))
    assert len(changes["lost"]) == 1 and not changes["gained"]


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
    ],
)
def test_unreadable_evidence_is_unknown(tmp_path: Path, value: Any) -> None:
    row = _row("t", user_properties=[["pkcs11_check_evidence", value]])
    (case,) = read_checks(_log(tmp_path / "log", row)).values()
    assert case.strongest == "unknown" and not case.partial


def test_repeated_reports_are_not_added_up(tmp_path: Path) -> None:
    row = _row("t", _check("reference_bytes"))
    failed = _row("t", _check("reference_bytes", "mismatch"), outcome="failed")
    (case,) = read_checks(_log(tmp_path / "same", row, row)).values()
    assert case.done("reference_bytes") == 1 and case.reports == 2
    (case,) = read_checks(_log(tmp_path / "again", failed, row)).values()
    assert case.outcome == "passed" and case.done("reference_bytes") == 1
    (case,) = read_checks(_log(tmp_path / "worse", row, failed)).values()
    assert case.outcome == "failed" and case.done("reference_bytes") == 0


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
    assert summary["partial"] == ["test_x.py::cut"]
    assert summary["refused"] == ["test_x.py::policy"]
    assert summary["passed_without_reference"] == ["test_x.py::policy"]


def test_a_missing_report_is_an_error(tmp_path: Path) -> None:
    assert report_main(["checks", "--report-log", str(tmp_path / "absent.jsonl")]) == 2
