"""Provider-free regression controls for the caller-IV message GCM report."""

from __future__ import annotations

import ctypes
from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from pkcs11_check import classification
from pkcs11_check.raw import recipes
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.api import RawPKCS11
from pkcs11_check.testcases import test_mech_message as gcm


class _FunctionTableDouble(RawPKCS11):
    """Keep the real C_* wrappers/inventory; route calls only to the benign model."""

    def __init__(self, available: dict[str, Any]) -> None:
        self._funcs = available

    def _call(self, name: str, *args: Any) -> ck.CKR:
        callback = self._funcs.get(name)
        if callback is None:
            raise AttributeError(f"{name} not available in this module")
        return ck.CKR(callback(*args))


class _PositiveMessageModel:
    def __init__(self, bad_plaintext: bool, bad_shape: bool) -> None:
        self.events: list[str] = []
        self.cipher = AESGCM(bytes(range(32)))
        self.bad_plaintext = bad_plaintext
        self.bad_shape = bad_shape

    def ret(self, event: str, rv: int = int(ck.CKR_OK)) -> int:
        self.events.append(event)
        return rv

    def exchange(
        self,
        direction: str,
        session: int,
        param: Any,
        param_size: int,
        aad: Any,
        aad_len: int,
        data: Any,
        length: int,
        output: Any,
        output_len: Any,
    ) -> int:
        assert session == 1 and param_size == ctypes.sizeof(ck.CK_GCM_MESSAGE_PARAMS)
        fields = ctypes.cast(param, ctypes.POINTER(ck.CK_GCM_MESSAGE_PARAMS)).contents
        iv = ctypes.string_at(fields.pIv, fields.ulIvLen)
        associated = ctypes.string_at(aad, aad_len)
        payload = ctypes.string_at(data, length)
        if direction == "encrypt":
            combined = self.cipher.encrypt(iv, payload, associated)
            answer = b"" if self.bad_shape else combined[:-16]
            ctypes.memmove(fields.pTag, combined[-16:], 16)
        else:
            answer = self.cipher.decrypt(
                iv, payload + ctypes.string_at(fields.pTag, 16), associated
            )
            if self.bad_plaintext:
                answer = bytes([answer[0] ^ 1]) + answer[1:]
        output_len._obj.value = len(answer)
        if output is not None:
            ctypes.memmove(output, answer, len(answer))
        return self.ret(f"{direction}-{'size' if output is None else 'data'}")


@pytest.mark.parametrize(
    ("scenario", "outcome", "decrypt", "agreement"),
    [
        ("encrypt-only", "skip", "not run", "not run"),
        ("encrypt-shape-failure", "fail", "not run", "not run"),
        ("missing-decrypt-function", "xfail", "not run", "not run"),
        ("missing-decrypt-message", "xfail", "not run", "not run"),
        ("missing-decrypt-final", "xfail", "not run", "not run"),
        ("healthy-pair", "pass", "performed", "matched"),
        ("mismatch", "fail", "performed", "different"),
        ("init-refusal", "fail", "attempted", "not run"),
    ],
)
def test_caller_iv_message_gcm_keeps_independent_role_evidence(
    monkeypatch: pytest.MonkeyPatch,
    scenario: str,
    outcome: str,
    decrypt: str,
    agreement: str,
) -> None:
    bad_shape = scenario == "encrypt-shape-failure"
    model = _PositiveMessageModel(scenario == "mismatch", bad_shape)
    has_decrypt = scenario not in {"encrypt-only", "encrypt-shape-failure"}
    missing_func = {
        "missing-decrypt-function": "C_MessageDecryptInit",
        "missing-decrypt-message": "C_DecryptMessage",
        "missing-decrypt-final": "C_MessageDecryptFinal",
    }.get(scenario)
    ready_pair = has_decrypt and missing_func is None
    cap = int(ck.CKF_MESSAGE_ENCRYPT) | (int(ck.CKF_MESSAGE_DECRYPT) if has_decrypt else 0)
    bindings = {
        "C_MessageEncryptInit": lambda *_a: model.ret("encrypt-init"),
        "C_EncryptMessage": lambda *args: model.exchange("encrypt", *args),
        "C_MessageEncryptFinal": lambda *_a: model.ret("encrypt-final"),
    }
    if has_decrypt:
        init_rv = ck.CKR_DEVICE_ERROR if scenario == "init-refusal" else ck.CKR_OK
        bindings["C_MessageDecryptInit"] = lambda *_a: model.ret("decrypt-init", int(init_rv))
        bindings["C_DecryptMessage"] = lambda *args: model.exchange("decrypt", *args)
        bindings["C_MessageDecryptFinal"] = lambda *_a: model.ret("decrypt-final")
        if missing_func is not None:
            del bindings[missing_func]
    raw = _FunctionTableDouble(bindings)
    if missing_func is not None:
        assert hasattr(raw, missing_func)  # The Python wrapper exists.
        assert missing_func not in raw.available_function_names()  # It cannot dispatch.
    rs = SimpleNamespace(raw=raw, sh=1, slot_id=7, has_mechanism=lambda name: name == "AES_GCM")
    req = SimpleNamespace(node=SimpleNamespace(user_properties=[]))
    generated: list[dict[int, Any]] = []
    released: list[int] = []

    def gen(session: int, mechanism: Any, attrs: Any, count: int, handle: Any) -> int:
        assert session == 1
        packed_mech = ctypes.cast(mechanism, ctypes.POINTER(ck.CK_MECHANISM)).contents
        assert packed_mech.mechanism == ck.CKM_AES_KEY_GEN
        effective: dict[int, Any] = {}
        for i in range(count):
            item = attrs[i]
            attr_id = int(item.type)
            assert attr_id not in effective
            if attr_id in {ck.CKA_TOKEN, ck.CKA_ENCRYPT, ck.CKA_DECRYPT}:
                assert item.ulValueLen == ctypes.sizeof(ck.CK_BBOOL)
                flag = int(ctypes.cast(item.pValue, ctypes.POINTER(ck.CK_BBOOL)).contents.value)
                assert flag in (0, 1)
                effective[attr_id] = bool(flag)
            else:
                assert attr_id in {ck.CKA_VALUE_LEN, ck.CKA_KEY_TYPE}
                assert item.ulValueLen == ctypes.sizeof(ck.CK_ULONG)
                effective[attr_id] = int(
                    ctypes.cast(item.pValue, ctypes.POINTER(ck.CK_ULONG)).contents.value
                )
        generated.append(effective)
        if not ready_pair and effective[ck.CKA_DECRYPT]:
            return int(ck.CKR_TEMPLATE_INCONSISTENT)
        ctypes.cast(handle, ctypes.POINTER(ck.CK_OBJECT_HANDLE)).contents.value = 8
        return int(ck.CKR_OK)

    bindings["C_GenerateKey"] = gen
    monkeypatch.setattr(recipes, "get_mechanism_info", lambda *_a: {"flags": cap})
    monkeypatch.setattr(recipes, "destroy_quietly", lambda *_a: released.append(_a[-1]))
    classification.clear()
    call = gcm.TestMessageEncrypt().test_message_encrypt_decrypt_aes_gcm
    result = "pass"
    try:
        call(rs, req)
    except pytest.skip.Exception:
        result = "skip"
    except pytest.xfail.Exception:
        result = "xfail"
    except (AssertionError, pytest.fail.Exception):
        result = "fail"

    assert generated == [
        {
            ck.CKA_VALUE_LEN: 32,
            ck.CKA_KEY_TYPE: int(ck.CKK_AES),
            ck.CKA_TOKEN: False,
            ck.CKA_ENCRYPT: True,
            ck.CKA_DECRYPT: ready_pair,
        }
    ]
    assert model.events[:4] == ["encrypt-init", "encrypt-size", "encrypt-data", "encrypt-final"]
    assert released == [8]
    assert result == outcome
    assert model.events[4:] == (
        ["decrypt-init"]
        if scenario == "init-refusal"
        else ["decrypt-init", "decrypt-size", "decrypt-data", "decrypt-final"]
        if ready_pair
        else []
    )
    ((name, evidence),) = req.node.user_properties
    assert name == "pkcs11_message_aes_gcm_roundtrip_v1"
    assert evidence["encryption"] == "performed"
    assert evidence["encryption_shape"] == ("wrong_result" if bad_shape else "checked")
    assert (evidence["decryption"], evidence["agreement"]) == (decrypt, agreement)
    if missing_func is not None:
        (rec,) = classification.get_records()
        assert (rec.reason, rec.operation, rec.actual_ckr) == (
            "not_operational",
            missing_func,
            None,
        )
