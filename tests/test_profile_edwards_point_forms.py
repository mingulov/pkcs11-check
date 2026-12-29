"""A correct EdDSA signature is checked with the form of the public key that the module takes."""

from __future__ import annotations

import ctypes
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.core.characterization.choices import module_choices
from pkcs11_check.core.characterization.observation import valid_observation
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases.characterization_disposable import (
    probe_message_eddsa,
    probe_verify,
    probe_verify_signature,
)
from pkcs11_check.testcases.characterization_disposable._crypto import OwnedObjects


class _Module:
    """Says ``to_raw`` for a signature with a raw public key and ``to_der`` for a DER encoded one.

    A key in the form ``refuses`` cannot be imported.
    """

    def __init__(self, to_raw: int, to_der: int, refuses: str = "") -> None:
        self.answers = {"raw": to_raw, "der": to_der}
        self.refuses = refuses
        self.forms: list[str] = []
        self.keys: dict[int, str] = {}

    def available_function_names(self) -> set[str]:
        return {name for name in dir(self) if name.startswith("C_")}

    def C_GetMechanismInfo(self, _slot: int, _mechanism: int, out: Any) -> int:  # noqa: N802
        out._obj.flags = ck.CKF_VERIFY
        return ck.CKR_OK

    def C_CreateObject(self, _sh: int, ptr: Any, n: int, out: Any) -> int:  # noqa: N802
        fields = {a.type: ctypes.string_at(a.pValue, a.ulValueLen) for a in ptr[:n]}
        point = fields[ck.CKA_EC_POINT]
        form = "der" if point[:2] == bytes([0x04, len(point) - 2]) else "raw"
        self.forms.append(form)
        if form == self.refuses:
            return ck.CKR_ATTRIBUTE_VALUE_INVALID
        out._obj.value = 18 + len(self.forms)
        self.keys[out._obj.value] = form
        return ck.CKR_OK

    def C_VerifyInit(self, _sh: int, _mechanism: Any, key: int, *_signature: Any) -> int:  # noqa: N802
        self.form = self.keys[key]
        return ck.CKR_OK

    C_VerifySignatureInit = C_VerifyInit

    def C_Verify(self, *_args: Any) -> int:  # noqa: N802
        return self.answers[self.form]

    C_VerifySignature = C_Verify

    def C_DestroyObject(self, _sh: int, key: int) -> int:  # noqa: N802
        del self.keys[key]
        return ck.CKR_OK


_CASES = {
    "RFC 8032": lambda objects, record: probe_verify.test_eddsa_verify_rfc8032_public_signature(
        objects, record, "ed448-rfc8032-one-byte"
    ),
    "call form": lambda objects, record: probe_message_eddsa.test_eddsa_call_forms(
        objects, record, "ed25519-null", "single", "verify"
    ),
    "signature first": lambda objects, record: (
        probe_verify_signature.test_public_verify_signature_forms(
            objects, record, "ed25519", "single"
        )
    ),
}


def _measure(module: _Module, case: str, records: list[dict[str, Any]] | None = None) -> Any:
    records = [] if records is None else records
    session = SimpleNamespace(raw=module, sh=3, slot_id=7, has_mechanism=lambda _: True)
    objects = OwnedObjects(session)  # type: ignore[arg-type]
    try:
        _CASES[case](objects, lambda _name, value: records.append(value))
    finally:
        objects.close()
    assert not module.keys
    assert all(map(valid_observation, records))
    return records


@pytest.mark.parametrize("case", _CASES)
def test_the_der_form_is_tried_after_the_signature_was_called_invalid(case: str) -> None:
    module = _Module(ck.CKR_SIGNATURE_INVALID, ck.CKR_OK)
    [seen] = _measure(module, case)
    assert module.forms == ["raw", "der"]
    assert seen["oracle"]["comparison"] == "match"
    assert seen["parameters"]["point_encoding"] == "der"
    choices = module_choices({"attempts": [{"observations": [seen]}]})
    assert choices["Edwards public keys"] == "DER"


@pytest.mark.parametrize("case", _CASES)
def test_a_module_that_takes_the_raw_form_gets_no_other(case: str) -> None:
    module = _Module(ck.CKR_OK, ck.CKR_SIGNATURE_INVALID)
    [seen] = _measure(module, case)
    assert module.forms == ["raw"]
    assert seen["oracle"]["comparison"] == "match"
    assert seen["parameters"]["point_encoding"] == "raw"


@pytest.mark.parametrize("refuses", ["", "der"])
def test_the_first_answer_stays_if_the_other_form_does_not_work(refuses: str) -> None:
    module = _Module(ck.CKR_SIGNATURE_INVALID, ck.CKR_SIGNATURE_INVALID, refuses)
    [seen] = _measure(module, "RFC 8032")
    assert module.forms == ["raw", "der"]
    assert seen["operation"] == "C_Verify" and seen["ckr"] == ck.CKR_SIGNATURE_INVALID
    assert seen["parameters"]["point_encoding"] == "raw"


def test_another_answer_than_an_invalid_signature_is_not_about_the_form() -> None:
    module = _Module(ck.CKR_SIGNATURE_LEN_RANGE, ck.CKR_OK)
    [seen] = _measure(module, "RFC 8032")
    assert module.forms == ["raw"] and seen["ckr"] == ck.CKR_SIGNATURE_LEN_RANGE


def test_an_unexpected_answer_to_the_other_form_is_not_lost() -> None:
    records: list[dict[str, Any]] = []
    module = _Module(ck.CKR_SIGNATURE_INVALID, ck.CKR_DEVICE_ERROR)
    with pytest.raises(CkrAssertionError):
        _measure(module, "RFC 8032", records)
    assert [each["ckr"] for each in records] == [ck.CKR_SIGNATURE_INVALID, ck.CKR_DEVICE_ERROR]
