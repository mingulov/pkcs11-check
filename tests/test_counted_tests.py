"""What the call counters of a saved report prove about single tests, and what they do not."""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.core._report_records import extract_quality_report_records_from_jsonl
from pkcs11_check.core.quality_audit import build_quality_audit
from pkcs11_check.raw.rv import ckr_name
from pkcs11_check.raw.types_std import (
    CKR_ACTION_PROHIBITED,
    CKR_BUFFER_TOO_SMALL,
    CKR_DEVICE_MEMORY,
    CKR_MECHANISM_INVALID,
    CKR_OBJECT_HANDLE_INVALID,
    CKR_OK,
    CKR_PENDING,
)
from pkcs11_check.report.__main__ import main as report_main
from pkcs11_check.report.checks import read_checks, summarize_counters

_WORKER, _OTHER = "0" * 31 + "a", "0" * 31 + "b"
#: Function to the number of calls for each code; None is a call that did not return.
_Calls = Mapping[str, Mapping[int | None, int]]
_ONE_OK = {CKR_OK: 1}


def _block(calls: _Calls, bucket: str = "test") -> dict[str, Any]:
    functions = {
        name: {
            "calls": sum(codes.values()),
            "by_rv": {
                str(int(code)): {"name": ckr_name(code), "count": count}
                for code, count in codes.items()
                if code is not None
            },
        }
        for name, codes in calls.items()
    }
    total = sum(function["calls"] for function in functions.values())
    buckets = {bucket: {"calls": total, "by_fn": functions}}
    return {"total_calls": total, "by_module": {"m": {"calls": total, "buckets": buckets}}}


def _test(
    name: str,
    calls: _Calls | None,
    *,
    claim: str | None = None,
    outcome: str = "passed",
    worker: str = _WORKER,
    bucket: str = "test",
    ended: bool = True,
) -> list[dict[str, Any]]:
    node = {"$report_type": "TestReport", "nodeid": f"testcases/test_x.py::{name}"}
    claims = [["pkcs11_claimed_op", claim]] if claim else []
    entry = {"pid": 1, "worker_uuid": worker, **_block(calls, bucket)} if calls else None
    counters = [["pkcs11_call_counters", entry]] if entry else []
    phases = [
        {**node, "when": "setup", "outcome": "passed", "user_properties": []},
        {**node, "when": "call", "outcome": outcome, "user_properties": claims},
        {**node, "when": "teardown", "outcome": "passed", "user_properties": counters},
    ]
    return phases if ended else phases[:2]


def _session(calls: _Calls, worker: str = _WORKER, **more: Any) -> dict[str, Any]:
    record = {"$report_type": "CallCountersReport", "pid": 1, "probes_lost": 0}
    return {**record, "worker_uuid": worker, **_block(calls), **more}


_START = {"$report_type": "SessionStart"}


def _log(tmp_path: Path, *parts: Any) -> Path:
    path = tmp_path / "report.jsonl"
    records = [_START]
    for part in parts:
        records += part if isinstance(part, list) else [part]
    path.write_text("".join(json.dumps(each) + "\n" for each in records), encoding="utf-8")
    return path


def _found(path: Path) -> dict[str, Any]:
    return summarize_counters(read_checks(path))


def _audit(path: Path) -> dict[str, Any]:
    records = extract_quality_report_records_from_jsonl(path)
    return build_quality_audit(results={}, report_log_records=records)


def _states(path: Path) -> dict[str, int]:
    """The states that at least one claim has; both reports have to agree."""
    claims: dict[str, int] = _found(path)["claims"]
    audit = _audit(path)
    in_quality = audit["claim_results"]
    without = in_quality["without_result"]
    assert claims == {
        **{state: number for state, number in in_quality.items() if state != "without_result"},
        "no_result": len(without),
    }
    warned = [line for line in audit["data_quality_warnings"] if "CLAIM WITHOUT" in line]
    assert len(warned) == bool(without)
    return {state: number for state, number in claims.items() if number}


_INIT = {"C_SignInit": _ONE_OK, "C_EncryptInit": _ONE_OK, "C_VerifyInit": _ONE_OK}


@pytest.mark.parametrize(
    ("claim", "calls", "state"),
    [
        ("C_Verify", {"C_Verify": _ONE_OK}, "result"),
        ("C_Verify", {"C_VerifyFinal": _ONE_OK}, "result"),
        ("C_DeriveKey", {"C_DeriveKey": _ONE_OK}, "result"),
        # The counters do not tell the question for a length from the result, however many.
        ("C_Encrypt", {"C_Encrypt": _ONE_OK}, "result_or_length"),
        ("C_Encrypt", {"C_Encrypt": {CKR_OK: 2}}, "result_or_length"),
        ("C_Sign", {"C_SignFinal": _ONE_OK}, "result_or_length"),
        ("C_Sign", {}, "no_result"),
        ("C_Sign", {"C_Sign": {CKR_MECHANISM_INVALID: 3}}, "no_result"),
        ("C_Sign", {"C_Sign": {CKR_BUFFER_TOO_SMALL: 1}}, "no_result"),
        ("C_Sign", {"C_SignUpdate": _ONE_OK}, "no_result"),
        ("C_Digest", {"C_DigestUpdate": _ONE_OK}, "no_result"),
        # Other ways to a result: not proved, and no gap.
        ("C_Encrypt", {"C_EncryptUpdate": _ONE_OK}, "unknown"),
        ("C_Encrypt", {"C_DigestEncryptUpdate": _ONE_OK}, "unknown"),
        ("C_Sign", {"C_SignMessage": _ONE_OK}, "unknown"),
        ("C_Digest", {"C_Digest": {CKR_PENDING: 1}, "C_AsyncComplete": _ONE_OK}, "unknown"),
        ("C_Sign", {"C_Sign": {None: 1}}, "unknown"),
        ("something else", {"C_Sign": _ONE_OK}, "unknown"),
    ],
)
def test_the_state_of_a_claim(tmp_path: Path, claim: str, calls: _Calls, state: str) -> None:
    calls = {**_INIT, **calls}
    path = _log(tmp_path, _test("test_a", calls, claim=claim), _session(calls))
    assert _states(path) == {state: 1}


def test_a_success_in_a_fixture_is_not_the_one_of_the_test(tmp_path: Path) -> None:
    calls = {"C_Verify": _ONE_OK}
    fixture = _test("test_a", calls, claim="C_Verify", bucket="setup_teardown")
    assert _states(_log(tmp_path, fixture, _session(calls))) == {"unknown": 1}


@pytest.mark.parametrize(
    "session",
    [
        [],
        [_session(_INIT, probes_lost=1)],
        [_session(_INIT, persistence_pending="x")],
        [_session(_INIT, _OTHER)],
        [_session(_INIT), _session(_INIT)],
        [_session(_INIT, total_calls=99)],
    ],
    ids=["none", "lost a probe", "not written", "another process", "twice", "damaged"],
)
@pytest.mark.parametrize("calls", [_INIT, None])
def test_lost_counters_are_no_zero(tmp_path: Path, session: list[Any], calls: Any) -> None:
    path = _log(tmp_path, _test("test_b", _INIT), _test("test_a", calls, claim="C_Sign"), session)
    assert _states(path) == {"unknown": 1}


def test_a_test_without_any_call_is_found_by_the_totals(tmp_path: Path) -> None:
    signs = {**_INIT, "C_Sign": _ONE_OK}
    empty = _test("test_empty", None, claim="C_Sign")
    good = _test("test_good", signs, claim="C_Sign")
    path = _log(tmp_path, good, empty, _session(signs))
    assert _states(path) == {"result_or_length": 1, "no_result": 1}
    assert _found(path)["claims_without_result"] == ["testcases/test_x.py::test_empty: C_Sign"]
    (named,) = _audit(path)["claim_results"]["without_result"]
    assert named == {"nodeid": "testcases/test_x.py::test_empty", "operation": "C_Sign"}
    # One more success than the tests have: it can be the missing one.
    path = _log(tmp_path, good, empty, _session({**_INIT, "C_Sign": {CKR_OK: 2}}))
    assert _states(path) == {"result_or_length": 1, "unknown": 1}


def test_a_log_without_counters_says_unknown(tmp_path: Path) -> None:
    path = _log(tmp_path, _test("test_a", None, claim="C_Sign"), _test("test_b", None))
    assert _states(path) == {"unknown": 1}
    assert _found(path)["attempts_without_counters"] == 2
    assert report_main(["checks", "--report-log", str(path)]) == 0


@pytest.mark.parametrize("damage", ["?", None, [], {"pid": 1}, {"pid": 1, "total_calls": 0}])
def test_damaged_counters_are_unknown(tmp_path: Path, damage: Any) -> None:
    test = _test("test_a", _INIT, claim="C_Sign")
    test[-1]["user_properties"] = [["pkcs11_call_counters", damage]]
    assert _states(_log(tmp_path, test, _session(_INIT))) == {"unknown": 1}


def test_only_a_passed_test_has_a_claim_and_a_died_one_is_unknown(tmp_path: Path) -> None:
    failed = _test("test_a", _INIT, claim="C_Sign", outcome="failed")
    died = _test("test_b", None, claim="C_Sign", ended=False)
    assert _states(_log(tmp_path, failed, died, _session(_INIT))) == {"unknown": 1}


def test_each_attempt_is_read_alone(tmp_path: Path) -> None:
    """A good second attempt does not give the first one a result."""
    signs = {**_INIT, "C_Sign": _ONE_OK}
    first = [*_test("test_a", _INIT, claim="C_Sign"), _session(_INIT)]
    again = _test("test_a", signs, claim="C_Sign", worker=_OTHER)
    path = _log(tmp_path, first, _START, again, _session(signs, _OTHER))
    assert _states(path) == {"no_result": 1, "result_or_length": 1}
    (told,) = _found(path)["claims_without_result"]
    assert told == "testcases/test_x.py::test_a (attempt 1 of 2): C_Sign"


def test_refused_destroys_and_pending_functions_are_named(tmp_path: Path) -> None:
    destroys = {CKR_OK: 3, CKR_OBJECT_HANDLE_INVALID: 2, CKR_ACTION_PROHIBITED: 2}
    test = _test("test_a", {"C_DestroyObject": destroys, "C_DigestInit": {CKR_PENDING: 1}})
    entry = {"operation": "C_DestroyObject", "rv": 27, "name": "x", "known": True, "count": 1}
    test[1]["user_properties"] = [["pkcs11_cleanup", {"v": 1, "refused": [entry]}]]
    gone = _test("test_b", {"C_DestroyObject": {CKR_OBJECT_HANDLE_INVALID: 1}})
    found = _found(_log(tmp_path, test, gone))
    assert found["refused_destroys"] == [
        "testcases/test_x.py::test_a: CKR_ACTION_PROHIBITED 2; recorded as refused clean-ups: 1"
    ]
    assert found["pending"] == ["testcases/test_x.py::test_a: C_DigestInit 1"]


def test_no_memory_names_the_earlier_test_of_the_same_process(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    refused = {"C_DestroyObject": {CKR_ACTION_PROHIBITED: 2}}
    full = {"C_GenerateKey": {CKR_DEVICE_MEMORY: 1}}
    first, second = _test("test_a", refused), _test("test_b", refused)
    path = _log(tmp_path, first, second, _test("test_c", full))
    (hint,) = _found(path)["no_memory_after_refused_destroys"]
    assert "test_c: C_GenerateKey 1 returned CKR_DEVICE_MEMORY" in hint
    assert hint.endswith("4 refused destroys before it, first in testcases/test_x.py::test_a")
    assert report_main(["checks", "--report-log", str(path)]) == 0
    assert "A hint, not a cause" in capsys.readouterr().out
    # In another process, or before the refusal, it has nothing to do with it.
    for parts in ([first, _START, _test("test_c", full)], [_test("test_c", full), first]):
        assert not _found(_log(tmp_path, *parts))["no_memory_after_refused_destroys"]


def test_the_json_has_the_same_and_the_exit_code_stays(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = _log(tmp_path, _test("test_a", _INIT, claim="C_Sign"), _session(_INIT))
    assert report_main(["checks", "--json", "--report-log", str(path)]) == 0
    saved = json.loads(capsys.readouterr().out)
    assert saved["schema"] == 1 and saved["counters"] == _found(path)
    assert report_main(["checks", "--report-log", str(path), "--before", str(path)]) == 0
    text = capsys.readouterr().out
    assert "no call that could give the claimed result succeeded: 1" in text


def test_the_contract_names_the_new_field() -> None:
    contract = Path(__file__).resolve().parents[1] / "docs" / "integration-contract.md"
    assert "`claim_results`" in contract.read_text(encoding="utf-8")
