"""C_DecryptMessage must refuse a message whose ciphertext, tag or AAD was changed."""

from __future__ import annotations

import ctypes
from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from pkcs11_check import classification
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases import test_mech_message as tmm

CHANGES = ["ciphertext", "tag", "aad"]


@pytest.fixture(autouse=True)
def _clean() -> None:
    classification.clear()


class _Module:
    """A message-decrypt module. ``checks`` names the inputs that it authenticates."""

    def __init__(self, key: bytes, refusal: int = ck.CKR_AEAD_DECRYPT_FAILED) -> None:
        self.key, self.refusal = key, refusal
        self.accepts_anything = False
        self.refuses_everything = False
        self.decrypted = 0

    def C_MessageDecryptInit(self, *_args: Any) -> int:  # noqa: N802
        return ck.CKR_OK

    def C_MessageDecryptFinal(self, *_args: Any) -> int:  # noqa: N802
        return ck.CKR_OK

    def C_DecryptMessage(  # noqa: N802
        self,
        _session: int,
        params_ref: Any,
        _params_len: int,
        aad: Any,
        aad_len: int,
        ciphertext: Any,
        ciphertext_len: int,
        out: Any,
        out_len_ref: Any,
    ) -> int:
        self.decrypted += 1
        if self.refuses_everything:
            return self.refusal
        params = params_ref._obj
        iv = ctypes.string_at(params.pIv, params.ulIvLen)
        tag = ctypes.string_at(params.pTag, 16)
        data = bytes(ciphertext[:ciphertext_len])
        try:
            plain = AESGCM(self.key).decrypt(iv, data + tag, bytes(aad[:aad_len]))
        except InvalidTag:
            if not self.accepts_anything:
                return self.refusal
            plain = bytes(ciphertext_len)
        ctypes.memmove(out, plain, len(plain))
        out_len_ref._obj.value = len(plain)
        return ck.CKR_OK


def _run(monkeypatch: pytest.MonkeyPatch, change: str, module: _Module) -> None:
    monkeypatch.setattr(
        tmm, "get_mechanism_info", lambda *_a: {"flags": int(ck.CKF_MESSAGE_DECRYPT)}
    )
    monkeypatch.setattr(tmm, "secret_key_with_known_value", lambda *_a, **k: (7, k["value"]))
    monkeypatch.setattr(tmm, "destroy_quietly", lambda *_a: None)
    rs = SimpleNamespace(raw=module, sh=1, slot_id=0, has_mechanism=lambda _name: True)
    tmm.TestMessageEncrypt().test_message_decrypt_aes_gcm_rejects_changed_input(rs, change)


@pytest.mark.parametrize("change", CHANGES)
def test_a_module_that_authenticates_passes(monkeypatch: pytest.MonkeyPatch, change: str) -> None:
    module = _Module(tmm._CHANGED_INPUT_KEY)
    _run(monkeypatch, change, module)
    assert module.decrypted == 1
    assert not classification.get_records()


@pytest.mark.parametrize("change", CHANGES)
def test_an_accepted_changed_message_fails(monkeypatch: pytest.MonkeyPatch, change: str) -> None:
    module = _Module(tmm._CHANGED_INPUT_KEY)
    module.accepts_anything = True
    with pytest.raises(pytest.fail.Exception):
        _run(monkeypatch, change, module)
    (record,) = classification.get_records()
    assert (record.reason, record.operation) == ("accepted_invalid", "C_DecryptMessage")


def test_a_module_that_refuses_everything_proves_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    module = _Module(tmm._CHANGED_INPUT_KEY, refusal=ck.CKR_FUNCTION_FAILED)
    module.refuses_everything = True
    with pytest.raises(pytest.xfail.Exception):
        _run(monkeypatch, "tag", module)
    assert module.decrypted == 2
