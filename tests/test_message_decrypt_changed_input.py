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
        self.ignores_aad = False
        self.compares = 16  # bytes of the tag
        self.refuses_everything = False
        self.wants_room = 0  # more bytes than the plaintext has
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
        if out_len_ref._obj.value < ciphertext_len + self.wants_room:
            out_len_ref._obj.value = ciphertext_len + self.wants_room
            return ck.CKR_BUFFER_TOO_SMALL
        params = params_ref._obj
        iv = ctypes.string_at(params.pIv, params.ulIvLen)
        tag = ctypes.string_at(params.pTag, 16)
        data = bytes(ciphertext[:ciphertext_len])
        authenticated = b"additional-data" if self.ignores_aad else bytes(aad[:aad_len])
        try:
            plain = AESGCM(self.key).decrypt(iv, data + tag, authenticated)
        except InvalidTag:
            # GCM is a stream cipher, so this is the plaintext for any tag.
            plain = AESGCM(self.key).encrypt(iv, data, authenticated)[:-16]
            right = AESGCM(self.key).encrypt(iv, plain, authenticated)[-16:]
            if not self.accepts_anything and tag[: self.compares] != right[: self.compares]:
                return self.refusal
        ctypes.memmove(out, plain, len(plain))
        out_len_ref._obj.value = len(plain)
        return ck.CKR_OK


def _run(
    monkeypatch: pytest.MonkeyPatch, change: str, module: _Module, value: bytes | None = None
) -> None:
    """``value``: the value of the key that the helper route hands out instead of the asked one."""
    monkeypatch.setattr(
        tmm, "get_mechanism_info", lambda *_a: {"flags": int(ck.CKF_MESSAGE_DECRYPT)}
    )
    monkeypatch.setattr(
        tmm, "secret_key_with_known_value", lambda *_a, **k: (7, value or k["value"])
    )
    monkeypatch.setattr(tmm, "destroy_quietly", lambda *_a: None)
    rs = SimpleNamespace(raw=module, sh=1, slot_id=0, has_mechanism=lambda _name: True)
    tmm.TestMessageEncrypt().test_message_decrypt_aes_gcm_rejects_changed_input(rs, change)


@pytest.mark.parametrize("change", CHANGES)
def test_a_module_that_authenticates_passes(monkeypatch: pytest.MonkeyPatch, change: str) -> None:
    module = _Module(tmm._CHANGED_INPUT_KEY)
    _run(monkeypatch, change, module)
    assert module.decrypted == 2  # the changed message, and the unchanged one as control
    assert not classification.get_records()


@pytest.mark.parametrize("change", CHANGES)
def test_a_module_that_knows_the_length_only_at_the_end_passes(
    monkeypatch: pytest.MonkeyPatch, change: str
) -> None:
    """PKCS#11 v3.2 section 5.2: it may ask for more room than the plaintext needs."""
    module = _Module(tmm._CHANGED_INPUT_KEY)
    module.wants_room = 16
    _run(monkeypatch, change, module)
    assert not classification.get_records()
    module.accepts_anything = True
    with pytest.raises(pytest.fail.Exception):
        _run(monkeypatch, change, module)


@pytest.mark.parametrize("change", CHANGES)
def test_an_accepted_changed_message_fails(monkeypatch: pytest.MonkeyPatch, change: str) -> None:
    module = _Module(tmm._CHANGED_INPUT_KEY)
    module.accepts_anything = True
    with pytest.raises(pytest.fail.Exception):
        _run(monkeypatch, change, module)
    (record,) = classification.get_records()
    assert (record.reason, record.operation) == ("accepted_invalid", "C_DecryptMessage")


def test_a_module_that_compares_only_the_start_of_the_tag_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = _Module(tmm._CHANGED_INPUT_KEY)
    module.compares = 12
    with pytest.raises(pytest.fail.Exception):
        _run(monkeypatch, "tag", module)
    (record,) = classification.get_records()
    assert record.reason == "accepted_invalid"


@pytest.mark.parametrize("refusal", [ck.CKR_FUNCTION_FAILED, ck.CKR_ENCRYPTED_DATA_INVALID])
def test_a_module_that_refuses_everything_proves_nothing(
    monkeypatch: pytest.MonkeyPatch, refusal: int
) -> None:
    """A code about the data is right until the control, where it is a wrong result."""
    module = _Module(tmm._CHANGED_INPUT_KEY, refusal=refusal)
    module.refuses_everything = True
    about_the_data = refusal == ck.CKR_ENCRYPTED_DATA_INVALID
    with pytest.raises(pytest.fail.Exception if about_the_data else pytest.xfail.Exception):
        _run(monkeypatch, "tag", module)
    assert module.decrypted == (2 if about_the_data else 1)
    if about_the_data:
        assert classification.get_records()[-1].reason == "wrong_result"


@pytest.mark.parametrize("change", CHANGES)
def test_a_generated_key_of_another_value_is_tested_with_its_own_value(
    monkeypatch: pytest.MonkeyPatch, change: str
) -> None:
    """A token that refuses the import: the message is sealed with the value of its key."""
    generated = bytes(range(100, 132))
    _run(monkeypatch, change, _Module(generated), value=generated)
    assert not classification.get_records()

    module = _Module(generated)
    module.accepts_anything = True
    with pytest.raises(pytest.fail.Exception):
        _run(monkeypatch, change, module, value=generated)


def test_an_ignored_aad_is_found_on_a_generated_key(monkeypatch: pytest.MonkeyPatch) -> None:
    """This module refuses a wrong tag, so only a message sealed with its own key finds it."""
    generated = bytes(range(100, 132))
    module = _Module(generated)
    module.ignores_aad = True
    with pytest.raises(pytest.fail.Exception):
        _run(monkeypatch, "aad", module, value=generated)
