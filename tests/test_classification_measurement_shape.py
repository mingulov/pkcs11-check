"""Only diagnostic formatting: Python data and no PKCS#11 module."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.fixtures import RawSession
from pkcs11_check.raw import recipes
from pkcs11_check.raw.types_std import CKR_NO_EVENT, CKR_OK
from pkcs11_check.testcases.test_misc_kdf import _assert_misc_bytes_length


@pytest.fixture(autouse=True)
def reset_classification() -> Iterator[None]:
    classification.clear()
    yield
    classification.clear()


def single() -> dict[str, Any]:
    (row,) = classification.serialize(classification.get_records())
    return row


def test_bare_symbolic_return_code_is_one_code() -> None:
    classification.record_as(
        "honest_deviation", kind="metadata", expected="CKR_OK", actual="CKR_NO_EVENT"
    )
    row = single()
    assert row["expected_ckr"] == ["CKR_OK"], "symbolic return code was split into characters"
    assert row["actual_ckr"] == "CKR_NO_EVENT"


@pytest.mark.parametrize("received", [0, 3, 7, 8])
def test_byte_count_is_not_a_return_code(monkeypatch: pytest.MonkeyPatch, received: int) -> None:
    # Drive a diagnostic branch directly. The ordinary recipe returns length bytes.
    monkeypatch.setattr(recipes, "generate_random", lambda *_: bytes(received))
    with pytest.raises(pytest.fail.Exception):
        RawSession(object(), 0, 0).generate_random(128)
    row = single()
    assert (row["outcome"], row["reason"], row["kind"]) == ("fail", "wrong_result", "metadata")
    assert row["actual_ckr"] is None and row["expected_ckr"] is None, (
        "byte count presented as a return code"
    )
    assert str(received) in row["summary"] and "16-byte" in row["summary"]
    assert row["detail"]["expected_bytes"] == 16 and row["detail"]["actual_bytes"] == received


def test_type_names_are_not_a_return_code_list() -> None:
    with pytest.raises(pytest.fail.Exception):
        _assert_misc_bytes_length(42, expected_len=16, label="type-only", mechanism="example")
    row = single()
    assert row["outcome"] == "fail" and row["reason"] == "wrong_result"
    assert row["actual_ckr"] is None and row["expected_ckr"] is None, (
        "type comparison presented as return codes"
    )
    assert row["detail"]["expected_type"] == "bytes" and row["detail"]["actual_type"] == "int"


def test_same_numbers_as_real_return_codes_still_map() -> None:
    classification.record_as(
        "honest_deviation", kind="metadata", expected=int(CKR_OK), actual=int(CKR_NO_EVENT)
    )
    row = single()
    assert row["expected_ckr"] == ["CKR_OK"]
    assert row["actual_ckr"] == "CKR_NO_EVENT"


def test_iterable_codes_keep_order() -> None:
    classification.record_as(
        "honest_deviation", kind="metadata", expected=("CKR_OK", int(CKR_NO_EVENT)), actual=0
    )
    row = single()
    assert row["expected_ckr"] == ["CKR_OK", "CKR_NO_EVENT"] and row["actual_ckr"] == "CKR_OK"


def test_correct_count_records_no_finding(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(recipes, "generate_random", lambda *_: bytes(16))
    assert len(RawSession(object(), 0, 0).generate_random(128)) == 16
    assert not classification.get_records()
