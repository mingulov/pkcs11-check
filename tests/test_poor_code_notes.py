# ruff: noqa: N802 - the functions of a module
"""A refusal with CKR_GENERAL_ERROR is a deviation, also if the test would pass."""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812 - existing classification convention
from pkcs11_check import compliance
from pkcs11_check._plugin_report_attach import (
    _apply_recorded_outcome,
    _attach_compliance_notes_to_report,
)
from pkcs11_check.raw import operations
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.pack import mech_simple
from pkcs11_check.raw.recipes import create_object
from pkcs11_check.raw.rv import general_errors
from pkcs11_check.testcases._poor_codes import judge_general_errors
from pkcs11_check.testcases._unjudged_refusal import note_uses_in_probe
from tests._scripted_objects import ObjectStore, through_the_call_layer

ERROR, LENGTH = int(ck.CKR_GENERAL_ERROR), int(ck.CKR_DATA_LEN_RANGE)


@pytest.fixture(autouse=True)
def _fresh() -> Iterator[None]:
    C.clear()
    compliance.clear_notes()
    operations.forget_operations()
    yield
    C.clear()
    compliance.clear_notes()
    operations.forget_operations()


class _Module(ObjectStore):
    def __init__(self, answer: int) -> None:
        super().__init__()
        self.answer = answer

    def C_Initialize(self, _args: Any) -> int:
        return self.answer

    def C_SignInit(self, *_args: Any) -> int:
        return 0

    def C_Sign(self, *_args: Any) -> int:
        return self.answer


def _sign(answer: int, mechanism: int = int(ck.CKM_HOTP)) -> None:
    raw = through_the_call_layer(_Module(answer))
    # The call layer names the mechanism of an operation only if it has seen the key.
    template = {ck.CKA_CLASS: ck.CKO_SECRET_KEY, ck.CKA_KEY_TYPE: ck.CKK_HOTP, ck.CKA_VALUE: b"k"}
    key = create_object(raw, 1, template)
    assert raw.C_SignInit(1, mech_simple(mechanism).byref(), key) == 0
    assert raw.C_Sign(1, b"x", 1, None, None) == answer


def _notes() -> list[str]:
    return [str(each) for each in compliance.get_notes()]


@pytest.mark.parametrize(("answer", "told"), [(ERROR, True), (LENGTH, False)])
def test_a_passing_test_gets_a_note(answer: int, told: bool) -> None:
    _sign(answer)
    judge_general_errors()
    notes = _notes()
    assert len(notes) == told
    if told:
        assert "C_Sign (CKM_HOTP) answered CKR_GENERAL_ERROR" in notes[0]
    assert not general_errors


def test_one_note_names_all_mechanisms() -> None:
    for mechanism in range(1, 7):
        _sign(ERROR, mechanism)
    judge_general_errors()
    (told,) = _notes()
    assert "and 2 more" in told


@pytest.mark.parametrize("by", ["record", "text"])
def test_what_the_result_says_is_not_said_again(by: str) -> None:
    _sign(ERROR)
    failure = ""
    if by == "text":
        failure = "C_Sign: Unexpected CK_RV CKR_GENERAL_ERROR"
    else:
        C.record_as("nonspec_reject", label="data", operation="C_Sign", actual=ERROR)
    judge_general_errors(failure)
    assert not _notes()


def test_a_record_about_another_function_does_not_count() -> None:
    _sign(ERROR)
    C.record_as("nonspec_reject", label="data", operation="C_Encrypt", actual=ERROR)
    judge_general_errors()
    assert len(_notes()) == 1


def test_an_error_that_is_not_about_the_request_gets_no_note() -> None:
    """C_Initialize has to fail if a mutex function of the caller does."""
    raw = through_the_call_layer(_Module(ERROR))
    assert raw.C_Initialize(None) == ERROR
    judge_general_errors()
    assert not _notes()


def test_a_call_in_a_probe_process_counts(tmp_path: Path) -> None:
    rows = [["lib.so", "C_Encrypt", ERROR, 1, int(ck.CKM_AES_CCM)], ["lib.so", "C_Sign", 0, 1]]
    path = tmp_path / "calls.json"
    path.write_text(json.dumps({"call_counters": rows}), encoding="utf-8")
    note_uses_in_probe(str(path))
    judge_general_errors()
    (told,) = _notes()
    assert "C_Encrypt (CKM_AES_CCM)" in told


@pytest.mark.parametrize(
    ("ended", "outcome", "noted"),
    [("passed", "xfail", False), ("skipped", "skipped", True), ("failed", "failed", False)],
)
def test_the_outcome_in_the_report(ended: str, outcome: str, noted: bool) -> None:
    """A green test becomes a deviation. Another result stays, and gets a note."""
    path = Path("src/pkcs11_check/testcases/test_otp.py")
    item: Any = SimpleNamespace(nodeid=f"{path}::test_x", path=path, fspath=path, stash={})
    _sign(ERROR)
    seen = {}
    for when in ("setup", "call", "teardown"):
        report = SimpleNamespace(
            when=when, outcome=ended if when == "call" else "passed", user_properties=[]
        )
        report.passed, report.failed = report.outcome == "passed", report.outcome == "failed"
        report.longrepr = "got CKR_GENERAL_ERROR" if report.failed else None
        _attach_compliance_notes_to_report(item, report)
        _apply_recorded_outcome(report, C.get_records() if when == "call" else [])
        seen[when] = "xfail" if hasattr(report, "wasxfail") else report.outcome
        assert bool(report.user_properties) == (noted and when == "call")
    assert seen == {"setup": "passed", "call": outcome, "teardown": "passed"}
    assert [each.reason for each in C.get_records()] == ["nonspec_reject"] * (ended == "passed")


def test_the_call_of_a_probe_leaves_the_test_green(tmp_path: Path) -> None:
    path = tmp_path / "calls.json"
    path.write_text(
        json.dumps({"call_counters": [["lib.so", "C_Sign", ERROR, 1]]}), encoding="utf-8"
    )
    note_uses_in_probe(str(path))
    judge_general_errors(is_green=True)
    assert len(_notes()) == 1 and not C.get_records()
