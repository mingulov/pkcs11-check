"""A key of the size zero has a wrong size or none: two codes say so."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_GENERAL_ERROR,
    CKR_TEMPLATE_INCOMPLETE,
)
from pkcs11_check.testcases import test_dh_key_agreement
from pkcs11_check.testcases.ckr import test_ckr_keygen, test_ckr_spec_compliance

_ZERO = {
    "AES": lambda rs: test_ckr_keygen.TestGenerateKeyErrors().test_bad_key_size_zero(rs, False),
    "RSA": lambda rs: test_ckr_keygen.TestGenerateKeyPairErrors().test_bad_rsa_size_zero(rs, False),
    "RSA by the standard": lambda rs: (
        test_ckr_spec_compliance.TestCKRTemplateCompliance()
    ).test_rsa_zero_size_returns_attribute_value_invalid(rs),
    "secret of DH": lambda rs: (
        test_dh_key_agreement.TestDHKeyAgreement()
    ).test_dh_pkcs_derive_rfc3526_group14_rejects_zero_value_len(rs),
}


def _run(monkeypatch: pytest.MonkeyPatch, test: Any, code: int) -> list[str]:
    """The reasons of the records of ``test`` if the module answers with ``code``."""
    classification.clear()

    def refuse(*_args: Any, **_more: Any) -> int:
        raise CkrAssertionError("", int(code), "C_DeriveKey")

    monkeypatch.setattr(test_dh_key_agreement, "_import_dh_private_key", lambda *_a: 1)
    monkeypatch.setattr(test_dh_key_agreement, "derive_key", refuse)
    monkeypatch.setattr(test_dh_key_agreement, "destroy_quietly", lambda *_a: None)
    raw = SimpleNamespace(
        C_GenerateKey=lambda *_a: int(code), C_GenerateKeyPair=lambda *_a: int(code)
    )
    rs = SimpleNamespace(raw=raw, sh=1, slot_id=0, has_mechanism=lambda _name: True)
    try:
        test(rs)
    except pytest.xfail.Exception:
        pass
    return [record.reason for record in classification.get_records()]


@pytest.mark.parametrize("name", _ZERO)
def test_no_size_and_a_wrong_size_are_both_right_for_zero(
    monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    assert _run(monkeypatch, _ZERO[name], CKR_ATTRIBUTE_VALUE_INVALID) == []
    assert _run(monkeypatch, _ZERO[name], CKR_TEMPLATE_INCOMPLETE) == []
    assert _run(monkeypatch, _ZERO[name], CKR_GENERAL_ERROR) == ["nonspec_reject"]


def test_another_wrong_size_is_a_size(monkeypatch: pytest.MonkeyPatch) -> None:
    def odd(rs: Any) -> None:
        test_ckr_keygen.TestGenerateKeyErrors().test_bad_key_size_non_standard(rs, False)

    assert _run(monkeypatch, odd, CKR_TEMPLATE_INCOMPLETE) == ["nonspec_reject"]
