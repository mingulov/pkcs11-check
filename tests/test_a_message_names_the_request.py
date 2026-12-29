"""The text of a finding says which function was asked for what, so that it can be repeated."""

from __future__ import annotations

from collections.abc import Callable
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases import _search_match, _wrong_refusal, mechanism_helpers
from pkcs11_check.testcases.acvp import test_acvp_hmac


def _raise(exc: BaseException) -> Any:
    raise exc


def _only_summary(kind: type[BaseException], call: Callable[[], Any]) -> C.Classification:
    with pytest.raises(kind):
        call()
    (record,) = C.get_records()
    return record


def test_a_refused_hmac_names_the_function_the_key_and_the_length() -> None:
    vec = {"mech_display": "SHA256_HMAC", "key": b"k" * 14, "msg": b"m" * 16}
    refusal = CkrAssertionError("x", int(ck.CKR_KEY_SIZE_RANGE), "C_SignInit")
    record = _only_summary(
        pytest.xfail.Exception,
        lambda: test_acvp_hmac._hmac_setup_or_sign_refused(
            vec, refusal, int(ck.CKK_SHA256_HMAC), operation="C_SignInit", setup=False
        ),
    )
    assert record.summary == (
        "C_SignInit for SHA256_HMAC returned CKR_KEY_SIZE_RANGE: "
        "a CKK_SHA256_HMAC key of 14 bytes, a message of 16 bytes"
    )


def test_a_refused_key_pair_names_its_generator() -> None:
    rs = SimpleNamespace(has_mechanism=lambda _name: True)
    entry: Any = SimpleNamespace(mech_name="SHA256_RSA_PKCS")
    refusal = CkrAssertionError("x", int(ck.CKR_FUNCTION_FAILED), "C_GenerateKeyPair")
    record = _only_summary(
        pytest.xfail.Exception,
        lambda: mechanism_helpers._generate_keypair_or_xfail(
            rs, entry, int(ck.CKM_RSA_PKCS_KEY_PAIR_GEN), lambda _attrs: _raise(refusal)
        ),
    )
    assert record.summary == (
        "C_GenerateKeyPair with CKM_RSA_PKCS_KEY_PAIR_GEN returned CKR_FUNCTION_FAILED: "
        "no key pair for SHA256_RSA_PKCS"
    )
    assert record.mechanism == "CKM_RSA_PKCS_KEY_PAIR_GEN"


def test_an_object_that_a_refused_call_made_is_named_with_its_defect(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(_wrong_refusal, "made_with_label", lambda *_args: "an object with it")
    record = _only_summary(
        pytest.fail.Exception,
        lambda: _wrong_refusal.fail_if_left_over(
            SimpleNamespace(),
            int(ck.CKR_TEMPLATE_INCOMPLETE),
            b"label",
            asked="C_CreateObject without CKA_CLASS",
        ),
    )
    assert record.label == "C_CreateObject without CKA_CLASS"
    assert str(record.summary).startswith("C_CreateObject without CKA_CLASS: C_CreateObject ret")


def test_a_refused_search_names_its_attributes(monkeypatch: pytest.MonkeyPatch) -> None:
    refusal = CkrAssertionError(
        "C_FindObjectsInit returned CKR_ATTRIBUTE_TYPE_INVALID", 0x12, "C_FindObjectsInit"
    )
    monkeypatch.setattr(_search_match, "find_objects", lambda *_a, **_k: _raise(refusal))
    rs = SimpleNamespace(raw=None, sh=1)
    with pytest.raises(CkrAssertionError, match=r"INVALID \(search by CKA_CLASS and CKA_ID\)"):
        _search_match.check_search(
            rs, ck.CKA_ID, b"1", finds=[1], within={ck.CKA_CLASS: ck.CKO_DATA}
        )
