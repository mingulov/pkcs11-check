"""A vendor-defined code is a refusal whose meaning nobody but the vendor knows.

It costs the module no failure that a standard refusal would not cost, and it never
disappears: the test takes the same other route or becomes an expected failure, and the
report counts the codes for each function.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812 - existing classification convention
from pkcs11_check import compliance
from pkcs11_check.raw import known_state, recipes
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.rv import (
    Asked,
    CkrAssertionError,
    ever_accepted,
    expect_rv,
    is_refusal,
    last_call,
    note_accepted,
)
from pkcs11_check.report.render import _appendix
from pkcs11_check.testcases import _generated_key as gk
from pkcs11_check.testcases import _import_negotiation as negotiation
from pkcs11_check.testcases._unjudged_refusal import judge

VENDOR = 0x80000010
TEXT = "vendor code 0x80000010, meaning unknown to this framework"


@pytest.fixture(autouse=True)
def _fresh() -> Any:
    resets = (C.clear, ever_accepted.clear, known_state.forget_everything, compliance.clear_notes)
    for reset in resets:
        reset()
    last_call.seen = None
    yield
    for reset in resets:
        reset()
    last_call.seen = None


def _error(rv: int, function: str = "C_EncryptInit", mechanism: Any = ck.CKM_AES_ECB) -> Any:
    last_call.seen = (Asked(function, None if mechanism is None else int(mechanism)), rv)
    with pytest.raises(CkrAssertionError) as caught:
        expect_rv(rv, ck.CKR_OK, operation=function)
    return caught.value


def test_what_counts_as_a_refusal() -> None:
    assert is_refusal(VENDOR) and is_refusal(ck.CKR_MECHANISM_INVALID)
    assert not any(is_refusal(rv) for rv in (0, ck.CKR_DEVICE_ERROR, 0x1234))


@pytest.mark.parametrize(
    ("function", "mechanism"),
    [("C_EncryptInit", ck.CKM_AES_ECB), ("C_GenerateKey", ck.CKM_AES_KEY_GEN)]
    + [("C_CreateObject", None), ("C_CopyObject", None)],
)
@pytest.mark.parametrize("offered", [True, False, None])
def test_an_unjudged_vendor_code_is_an_expected_failure(
    function: str, mechanism: Any, offered: bool | None
) -> None:
    """Never a skip: not even if the token does not list the mechanism."""
    verdict = judge(_error(VENDOR, function, mechanism), lambda _mechanism: offered)

    assert verdict is not None and verdict[0] == "xfail"
    (record,) = C.get_records()
    assert (record.outcome, record.operation) == ("xfail", function)
    assert record.actual_ckr == "0x80000010" and TEXT in record.summary


def test_a_vendor_code_for_what_worked_before_stays_a_failure() -> None:
    asked = Asked("C_EncryptInit", int(ck.CKM_AES_ECB), ("a key",))
    note_accepted(asked)
    last_call.seen = (asked, VENDOR)
    with pytest.raises(CkrAssertionError) as caught:
        expect_rv(VENDOR, ck.CKR_OK, operation="C_EncryptInit")

    assert judge(caught.value, lambda _mechanism: True) is None


@pytest.mark.parametrize("function", ["C_Encrypt", "C_Login", "C_GetAttributeValue"])
def test_a_vendor_code_excuses_no_more_than_a_standard_one(function: str) -> None:
    assert judge(_error(VENDOR, function, None), lambda _mechanism: True) is None


@pytest.mark.parametrize("reason", ["not_operational", "nonspec_reject", "honest_deviation"])
def test_every_expected_failure_says_that_the_code_is_a_vendor_code(reason: str) -> None:
    given = C.record_as(reason, label="AES", actual=VENDOR, summary="refused")
    said = C.record_as(reason, label="AES", actual=VENDOR, summary=f"refused with {TEXT}")
    other = C.record_as(reason, label="AES", actual=int(ck.CKR_DEVICE_ERROR), summary="refused")

    assert given.summary == f"refused; {TEXT}"
    assert said.summary == f"refused with {TEXT}"
    assert other.summary == "refused"


class _Raw:
    def __init__(self) -> None:
        self.generated = 0

    def C_GenerateKey(self, *_args: Any) -> int:  # noqa: N802
        self.generated += 1
        _args[-1]._obj.value = 77
        return int(ck.CKR_OK)


@pytest.fixture
def refusing(monkeypatch: pytest.MonkeyPatch) -> Any:
    """A token that answers every import, or every one without a label, with a vendor code."""
    state = SimpleNamespace(takes_label=False, sent=0)

    def create(_raw: Any, _sh: int, attrs: dict[Any, Any]) -> int:
        state.sent += 1
        if state.takes_label and ck.CKA_LABEL in attrs:
            return 5
        raise _error(VENDOR, "C_CreateObject", None)

    monkeypatch.setattr(recipes, "create_object", create)
    monkeypatch.setattr(recipes, "destroy_quietly", lambda *_a: 0)
    monkeypatch.setattr(gk, "told_attribute", lambda *_a: None)
    for cache in ("_IMPORT_SHAPE_WINNERS", "_TAKEN_TYPES", "_ACCEPTED", "_ACCEPTED_SIZES"):
        monkeypatch.setattr(negotiation, cache, type(getattr(negotiation, cache))())
    return state


def _import(raw: Any) -> int:
    rs = SimpleNamespace(raw=raw, sh=1, refused_imports={}, slot_id=0)
    attrs = {ck.CKA_CLASS: ck.CKO_SECRET_KEY, ck.CKA_KEY_TYPE: ck.CKK_AES, ck.CKA_VALUE: b"k" * 32}
    return gk.secret_key_or_generate(
        rs,
        lambda: negotiation.create_object_negotiated(rs, attrs),
        key_type=ck.CKK_AES,
        size=32,
    )


def test_no_list_of_refused_imports_loses_the_vendor_codes() -> None:
    from pkcs11_check.testcases import test_mech_message, test_mech_negative
    from pkcs11_check.testcases.wycheproof import test_wycheproof_rsa_pss

    for codes, one in (
        (negotiation.IMPORT_STORAGE_SHAPE_REJECTS, ck.CKR_ARGUMENTS_BAD),
        (test_mech_negative._WRONG_KEY_SETUP_REJECTS, ck.CKR_KEY_SIZE_RANGE),
        (test_mech_message._WRONG_MESSAGE_KEY_SETUP_REJECTS, ck.CKR_KEY_SIZE_RANGE),
        (test_wycheproof_rsa_pss._PSS_IMPORT_REJECTIONS, ck.CKR_FUNCTION_NOT_SUPPORTED),
    ):
        assert VENDOR in codes and one in codes and ck.CKR_ARGUMENTS_BAD in codes
        assert ck.CKR_DEVICE_ERROR not in codes and 0x1234 not in codes


def test_an_import_refused_with_a_vendor_code_uses_a_generated_key(refusing: Any) -> None:
    raw = _Raw()

    assert _import(raw) == 77
    assert raw.generated == 1 and refusing.sent > 1  # the other forms were tried first
    assert [n.description for n in compliance.get_notes() if TEXT in n.description]


def test_another_form_of_the_import_is_tried_and_noted(refusing: Any) -> None:
    refusing.takes_label = True

    assert _import(_Raw()) == 5
    assert [n.description for n in compliance.get_notes() if TEXT in n.description]


def test_a_probe_process_generates_a_key_too(
    refusing: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    assert gk.probe_generated_instead(VENDOR, _Raw(), 1, key_type=ck.CKK_AES, size=32) == 77
    assert gk.take_generated_key_of_probe(capsys.readouterr().out) == ""
    assert [n.description for n in compliance.get_notes() if TEXT in n.description]


def test_the_report_counts_the_codes_for_each_function() -> None:
    def group(operation: str | None, code: str | None, count: int) -> dict[str, Any]:
        return {"outcome": "xfail", "operation": operation, "actual_ckr": code, "count": count}

    lines = _appendix(
        [
            group("C_CreateObject", "0x80000010", 3),
            group("C_CreateObject", "0x80000010", 2),
            group("C_CreateObject", "0x80000011", 1),
            group(None, "0xffffffff", 1),
            group("C_Sign", "0x00001234", 1),
            group("C_Sign", "CKR_DEVICE_ERROR", 1),
            group("C_Sign", None, 1),
        ]
    )

    (line,) = [line for line in lines if "vendor" in line]
    assert line == (
        "- vendor codes, meaning unknown to this framework: C_CreateObject 0x80000010 x5, "
        "C_CreateObject 0x80000011 x1, unrecorded function 0xffffffff x1"
    )


def test_a_report_without_vendor_codes_says_nothing_about_them() -> None:
    assert not [line for line in _appendix([]) if "vendor" in line]
