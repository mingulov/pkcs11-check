"""Each finding says which call it is about, beside what the test says."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check._plugin_report_attach import _synthetic_unclassified_record
from pkcs11_check.raw import rv
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKM_AES_CBC,
    CKM_AES_KEY_GEN,
    CKM_ECDSA,
    CKR_ARGUMENTS_BAD,
    CKR_GENERAL_ERROR,
    CKR_OK,
)

AES, KEY, ECDSA = int(CKM_AES_CBC), int(CKM_AES_KEY_GEN), int(CKM_ECDSA)


@pytest.fixture(autouse=True)
def _no_records() -> Any:
    classification.clear()
    yield
    classification.clear()


def _refused(function: str = "C_Sign", mechanism: int | None = ECDSA) -> CkrAssertionError:
    error = CkrAssertionError("C_Sign: Unexpected CK_RV CKR_GENERAL_ERROR", CKR_GENERAL_ERROR, None)
    error.called, error.mechanism = function, mechanism
    return error


def _only() -> classification.Classification:
    (record,) = classification.get_records()
    return record


def test_a_refusal_names_its_call() -> None:
    with pytest.raises(pytest.xfail.Exception):
        try:
            raise _refused()
        except CkrAssertionError:
            classification.classify("not_operational", label="x")
    assert _only().call == {
        "function": "C_Sign",
        "answer": "CKR_GENERAL_ERROR",
        "mechanism": "CKM_ECDSA",
    }


def test_the_fields_of_the_test_stay_as_they_are() -> None:
    """Lists of known failures compare them, so a new text there would break these lists."""
    with pytest.raises(pytest.xfail.Exception):
        try:
            raise _refused()
        except CkrAssertionError:
            classification.classify("not_operational", label="x")
    assert (_only().operation, _only().mechanism) == (None, None)


def test_a_refusal_without_a_name_is_that_of_the_only_function_with_this_code() -> None:
    rv.note_call_of_test("C_GenerateKey", KEY, CKR_OK)
    rv.note_call_of_test("C_UnwrapKey", AES, CKR_OK, in_probe=True)
    rv.note_call_of_test("C_UnwrapKey", AES, CKR_GENERAL_ERROR, in_probe=True)
    with pytest.raises(pytest.xfail.Exception):
        classification.classify("nonspec_reject", label="x", actual=CKR_GENERAL_ERROR)
    assert _only().operation is None
    call = _only().call
    assert call is not None
    assert (call["function"], call["answer"]) == ("C_UnwrapKey", "CKR_GENERAL_ERROR")
    assert call["mechanism"] == "CKM_AES_CBC"


def test_two_functions_with_this_code_give_no_name() -> None:
    rv.note_call_of_test("C_SignInit", ECDSA, CKR_GENERAL_ERROR)
    rv.note_call_of_test("C_Sign", ECDSA, CKR_GENERAL_ERROR)
    with pytest.raises(pytest.xfail.Exception):
        classification.classify("nonspec_reject", label="x", actual=CKR_GENERAL_ERROR)
    assert "function" not in (_only().call or {})


def test_an_accepted_request_without_a_name_gives_no_function() -> None:
    rv.note_call_of_test("C_UnwrapKey", AES, CKR_OK)
    with pytest.raises(pytest.fail.Exception):
        classification.classify("accepted_invalid", label="x", actual=CKR_OK)
    assert "function" not in (_only().call or {})


def test_a_finding_about_another_answer_does_not_take_the_refusal() -> None:
    with pytest.raises(pytest.fail.Exception):
        try:
            raise _refused()
        except CkrAssertionError:
            classification.classify("accepted_invalid", label="x", actual=CKR_OK)
    assert _only().call is None


def test_the_named_function_gives_its_last_call() -> None:
    rv.note_call_of_test("C_EncryptInit", KEY, CKR_ARGUMENTS_BAD)
    rv.note_call_of_test("C_EncryptInit", AES, CKR_OK)
    with pytest.raises(pytest.fail.Exception):
        classification.classify("accepted_invalid", label="x", operation="C_EncryptInit")
    assert _only().call == {
        "function": "C_EncryptInit",
        "answer": "CKR_OK",
        "mechanism": "CKM_AES_CBC",
    }


def test_a_call_without_a_mechanism_names_those_of_the_test() -> None:
    rv.note_call_of_test("C_GenerateKey", KEY, CKR_OK)
    rv.note_call_of_test("C_GetAttributeValue", None, CKR_OK)
    with pytest.raises(pytest.fail.Exception):
        classification.classify("wrong_result", label="x", operation="C_GetAttributeValue")
    assert _only().call == {
        "function": "C_GetAttributeValue",
        "answer": "CKR_OK",
        "mechanisms": ["CKM_AES_KEY_GEN"],
    }


def test_a_probe_with_different_answers_leaves_them_out() -> None:
    """Its report has numbers of calls and not their order."""
    rv.note_call_of_test("C_Sign", ECDSA, CKR_OK, in_probe=True)
    rv.note_call_of_test("C_Sign", ECDSA, CKR_GENERAL_ERROR, in_probe=True)
    with pytest.raises(pytest.fail.Exception):
        classification.classify("wrong_result", label="x", operation="C_Sign")
    assert _only().call == {"function": "C_Sign", "mechanism": "CKM_ECDSA"}


def test_a_probe_and_the_named_answer() -> None:
    rv.note_call_of_test("C_Sign", ECDSA, CKR_OK, in_probe=True)
    rv.note_call_of_test("C_Sign", AES, CKR_GENERAL_ERROR, in_probe=True)
    with pytest.raises(pytest.fail.Exception):
        classification.classify("wrong_result", label="x", operation="C_Sign", actual=CKR_OK)
    assert _only().call == {"function": "C_Sign", "answer": "CKR_OK", "mechanism": "CKM_ECDSA"}


def test_a_plain_failure_names_its_call() -> None:
    excinfo = SimpleNamespace(type=CkrAssertionError, value=_refused(), tb=None, traceback=[])
    item: Any = SimpleNamespace(nodeid="tests/test_x.py::test_y", stash={})
    report = SimpleNamespace(longrepr="", outcome="failed", when="call")
    record = _synthetic_unclassified_record(item, report, SimpleNamespace(excinfo=excinfo))
    assert record.reason == "unclassified" and record.operation is None
    assert record.call["function"] == "C_Sign" and record.call["mechanism"] == "CKM_ECDSA"


def test_only_the_last_mechanisms_are_named() -> None:
    for number in range(20):
        rv.note_call_of_test("C_DigestInit", 0x80000000 + number, CKR_OK)
    with pytest.raises(pytest.fail.Exception):
        classification.classify("wrong_result", label="x")
    assert _only().call == {"mechanisms": [f"0x{0x80000000 + n:08x}" for n in range(12, 20)]}


def test_the_calls_of_the_last_test_are_forgotten() -> None:
    rv.note_call_of_test("C_Sign", ECDSA, CKR_OK)
    classification.clear()
    assert not rv.calls_of_test and not rv.mechanisms_of_test
