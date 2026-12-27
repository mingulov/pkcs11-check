"""Verdicts of the multi-part AEAD tests on empty messages, with a scripted module."""

from __future__ import annotations

import ctypes
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.raw.types_std import (
    CK_AES_CCM_PARAMS,
    CKR_AEAD_DECRYPT_FAILED,
    CKR_DATA_LEN_RANGE,
    CKR_ENCRYPTED_DATA_LEN_RANGE,
    CKR_FUNCTION_FAILED,
    CKR_GENERAL_ERROR,
    CKR_OK,
    CKR_OPERATION_ACTIVE,
    CKR_TEMPLATE_INCOMPLETE,
)
from pkcs11_check.testcases import test_mech_state as state_tests

NO_SKIP_OR_XFAIL = True

_CASES = state_tests.TestAeadWithoutData()


class _Module:
    """A correct AEAD module with at most one fault."""

    def __init__(self, name: str, fault: str = "") -> None:
        self.reference = state_tests._AEADS[name].reference
        self.fault = fault
        self.ccm = name == "AES_CCM"
        self.announced = 0
        self.nonces = 0
        self.keys = 0
        self.received: bytes | None = None

    def C_CreateObject(self, *args: Any) -> int:  # noqa: N802
        if not args[2]:
            return int(CKR_TEMPLATE_INCOMPLETE)
        self.keys += 1
        args[-1]._obj.value = 7
        return int(CKR_OK)

    def C_DestroyObject(self, *args: Any) -> int:  # noqa: N802
        self.keys -= 1
        return int(CKR_OK)

    def _init(self, mechanism: Any) -> int:
        if self.received is not None:
            return int(CKR_OPERATION_ACTIVE)
        if self.ccm:
            param = ctypes.cast(mechanism._obj.pParameter, ctypes.POINTER(CK_AES_CCM_PARAMS))
            self.announced = int(param.contents.ulDataLen)
        self.received = b""
        return int(CKR_OK)

    def C_EncryptInit(self, session: int, mechanism: Any, key: int) -> int:  # noqa: N802
        self.nonce = bytes(11) + bytes([self.nonces])
        self.nonces += 1
        return self._init(mechanism)

    def C_DecryptInit(self, session: int, mechanism: Any, key: int) -> int:  # noqa: N802
        self.nonce = bytes(12)
        return self._init(mechanism)

    def _update(self, session: int, data: Any, size: int, out: Any, length: Any) -> int:
        assert self.received is not None
        self.received += bytes(data[:size])
        length._obj.value = 0
        if self.fault == "multipart_refused":
            return int(CKR_FUNCTION_FAILED)
        return int(CKR_OK)

    C_EncryptUpdate = C_DecryptUpdate = _update

    def _deliver(self, output: bytes, out: Any, length: Any) -> int:
        out[: len(output)] = output
        length._obj.value = len(output)
        return int(CKR_OK)

    def C_EncryptFinal(self, session: int, out: Any, length: Any) -> int:  # noqa: N802
        data, self.received = self.received, None
        assert data is not None
        if self.ccm and len(data) != self.announced:
            return int(CKR_DATA_LEN_RANGE)
        output = self.reference.encrypt(self.nonce, data, state_tests._AEAD_AAD)
        if self.fault == "wrong_control":
            output = output[:-1]
        if not data:
            if self.fault == "empty_refused":
                return int(CKR_FUNCTION_FAILED)
            if self.fault == "no_tag":
                output = b""
            if self.fault == "aad_ignored":
                output = self.reference.encrypt(self.nonce, b"", b"")
        return self._deliver(output, out, length)

    def C_DecryptFinal(self, session: int, out: Any, length: Any) -> int:  # noqa: N802
        data = self.received
        assert data is not None
        if self.fault != "stays_active":
            self.received = None
        if self.ccm and data and len(data) != self.announced + 16:
            return int(CKR_ENCRYPTED_DATA_LEN_RANGE)
        if len(data) == 16 and self.fault == "empty_refused":
            return int(CKR_FUNCTION_FAILED)
        if len(data) == 16 and self.fault == "wrong_plaintext":
            return self._deliver(b"?", out, length)
        try:
            output = self.reference.decrypt(self.nonce, data, state_tests._AEAD_AAD)
        except Exception:
            if self.fault == ("bad_tag_accepted" if data else "missing_tag_accepted"):
                return self._deliver(b"", out, length)
            if self.fault == "other_code":
                return int(CKR_FUNCTION_FAILED)
            if self.fault == "general_error":
                return int(CKR_GENERAL_ERROR)
            return int(CKR_AEAD_DECRYPT_FAILED)
        if self.fault == "wrong_control":
            output = output[:-1]
        return self._deliver(output, out, length)


def _session(module: _Module) -> Any:
    return SimpleNamespace(
        raw=module,
        sh=1,
        slot_id=0,
        has_mechanism=lambda *_: True,
        has_mechanism_flag=lambda *_: True,
    )


def _run(name: str, fault: str, leg: str) -> None:
    C.clear()
    module = _Module(name, fault)
    try:
        if leg == "encrypt":
            _CASES.test_encrypt_final_without_update(_session(module), name)
        else:
            _CASES.test_decrypt_of_empty_message(_session(module), name, leg)
    finally:
        assert module.keys == 0
    assert not C.get_records()


@pytest.mark.parametrize("name", list(state_tests._AEADS))
@pytest.mark.parametrize("leg", ["encrypt", "tag", "nothing"])
def test_correct_module_passes(name: str, leg: str) -> None:
    _run(name, "", leg)


def test_ccm_is_among_the_mechanisms() -> None:
    """The one that has to know the length of the message before it comes."""
    assert "AES_CCM" in state_tests._AEADS


@pytest.mark.parametrize("name", list(state_tests._AEADS))
@pytest.mark.parametrize(
    ("leg", "fault", "reason", "label"),
    [
        ("encrypt", "no_tag", "wrong_result", "Encrypt of no data"),
        ("encrypt", "aad_ignored", "wrong_result", "Encrypt of no data"),
        ("encrypt", "wrong_control", "wrong_result", "Encrypt of a message with data"),
        ("encrypt", "empty_refused", "not_operational", "Encrypt of no data"),
        ("encrypt", "multipart_refused", "not_operational", "Encrypt of a message with data"),
        ("tag", "wrong_plaintext", "wrong_result", "Decrypt of the tag of no data"),
        ("tag", "bad_tag_accepted", "accepted_invalid", "Decrypt of a changed tag"),
        ("tag", "empty_refused", "not_operational", "Decrypt of the tag of no data"),
        ("tag", "other_code", "nonspec_reject", "Decrypt of a changed tag"),
        ("tag", "general_error", "nonspec_reject", "Decrypt of a changed tag"),
        ("nothing", "general_error", "nonspec_reject", "Decrypt of nothing"),
        ("tag", "wrong_control", "wrong_result", "Decrypt of a message with data"),
        ("nothing", "missing_tag_accepted", "accepted_invalid", "Decrypt of nothing"),
        ("nothing", "other_code", "nonspec_reject", "Decrypt of nothing"),
        ("nothing", "multipart_refused", "not_operational", "Decrypt of a message with data"),
        # The refusal of C_DecryptInit says nothing about the missing tag.
        ("nothing", "stays_active", "not_operational", "Decrypt of nothing"),
    ],
)
def test_one_fault(name: str, leg: str, fault: str, reason: str, label: str) -> None:
    with pytest.raises((pytest.fail.Exception, pytest.xfail.Exception)):
        _run(name, fault, leg)
    (record,) = C.get_records()
    assert record.reason == reason
    assert record.label is not None and label in record.label
