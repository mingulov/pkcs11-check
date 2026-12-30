"""What an operation gives after C_DestroyObject on its key.

The operation may refuse, or finish with the right result because the module kept a copy of
the key. A wrong output, or an accepted wrong signature or tag, comes from memory that is
already free.
"""

from __future__ import annotations

import contextlib
import ctypes
import hashlib
import hmac
import io
from functools import lru_cache
from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from pkcs11_check import classification as C  # noqa: N812 - classification alias convention
from pkcs11_check.raw.types_std import (
    CKA_EC_POINT,
    CKA_MODULUS,
    CKR_ACTION_PROHIBITED,
    CKR_AEAD_DECRYPT_FAILED,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_DEVICE_ERROR,
    CKR_ENCRYPTED_DATA_INVALID,
    CKR_FUNCTION_FAILED,
    CKR_KEY_HANDLE_INVALID,
    CKR_OK,
    CKR_SIGNATURE_INVALID,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases._probes import operation_state_uaf as probe
from pkcs11_check.testcases.security import test_operation_state_uaf as uaf

_HMAC, _AES, _EC, _EC_PUBLIC, _RSA, _RSA_PUBLIC = range(1, 7)


@lru_cache
def _ec_key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


@lru_cache
def _rsa_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(65537, 2048)


class _Module:
    """A module that keeps a copy of the key, or not (``fault``)."""

    def __init__(self, probe_name: str, fault: str | int | None) -> None:
        self.probe_name = probe_name
        self.fault = fault
        self.key = 0
        self.destroyed = self.no_import = False
        self.keeps_the_key: int | None = None
        self.calls: list[str] = []

    def _init(self, _sh: int, _mech: Any, key: int) -> int:
        self.key = key
        return int(CKR_OK)

    C_SignInit = C_EncryptInit = C_DecryptInit = C_VerifyInit = _init

    def C_CreateObject(self, _sh: int, _tmpl: Any, _count: int, out: Any) -> int:  # noqa: N802
        if self.no_import:
            return int(CKR_TEMPLATE_INCONSISTENT)
        out._obj.value = _HMAC
        return int(CKR_OK)

    def C_DestroyObject(self, _sh: int, key: int) -> int:  # noqa: N802
        if key == self.key and self.keeps_the_key is not None:
            return self.keeps_the_key
        self.destroyed |= key == self.key
        return int(CKR_OK)

    def C_CloseSession(self, _sh: int) -> int:  # noqa: N802
        return int(CKR_OK)

    def C_GetAttributeValue(self, _sh: int, key: int, tmpl: Any, count: int) -> int:  # noqa: N802
        if self.fault == "public_key_hidden":
            return int(CKR_ATTRIBUTE_TYPE_INVALID)
        numbers = _rsa_key().public_key().public_numbers()
        point = (
            _ec_key()
            .public_key()
            .public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
        )
        for entry in tmpl[:count]:
            value = {
                int(CKA_EC_POINT): b"\x04\x41" + point,
                int(CKA_MODULUS): numbers.n.to_bytes(256),
            }.get(int(entry.type), b"\x01\x00\x01")
            ctypes.memmove(entry.pValue, value, len(value))
            entry.ulValueLen = len(value)
        assert key in (_EC_PUBLIC, _RSA_PUBLIC)
        return int(CKR_OK)

    def _right(self, data: bytes, operation: str) -> bytes | int:
        if self.key == _HMAC:
            return hmac.new(bytes(range(32)), data, hashlib.sha256).digest()
        if self.key == _EC:
            der = _ec_key().sign(data, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
            return b"".join(n.to_bytes(32) for n in utils.decode_dss_signature(der))
        if self.key == _RSA:
            try:
                return _rsa_key().decrypt(data, padding.PKCS1v15())
            except ValueError:
                return int(CKR_ENCRYPTED_DATA_INVALID)
        if self.probe_name.endswith("GCM") and operation == "Decrypt":
            return int(CKR_AEAD_DECRYPT_FAILED)
        cipher = Cipher(algorithms.AES(bytes(16)), modes.ECB())  # nosec B305
        context = cipher.encryptor() if operation == "Encrypt" else cipher.decryptor()
        return context.update(data)

    def _finish(self, operation: str, data: Any, length: int, out: Any, out_len: Any) -> int:
        self.calls.append(operation)
        result = self._right(bytes(data)[:length], operation)
        if self.destroyed:
            if isinstance(self.fault, int):
                return self.fault
            if self.fault == "garbage":
                result = b"\xa5" * 16
        if out is None and isinstance(result, int):
            out_len._obj.value = 0  # no plaintext next to the tag
            return int(CKR_OK)
        if isinstance(result, int):
            return result
        if out is not None:
            ctypes.memmove(out, result, len(result))
        out_len._obj.value = len(result)
        return int(CKR_OK)

    def C_Sign(self, _sh: int, *args: Any) -> int:  # noqa: N802
        return self._finish("Sign", *args)

    def C_Encrypt(self, _sh: int, *args: Any) -> int:  # noqa: N802
        return self._finish("Encrypt", *args)

    def C_Decrypt(self, _sh: int, *args: Any) -> int:  # noqa: N802
        return self._finish("Decrypt", *args)

    def C_Verify(self, _sh: int, data: Any, size: int, signature: Any, _length: int) -> int:  # noqa: N802
        if isinstance(self.fault, int):
            return self.fault
        if self.fault == "accepts":
            return int(CKR_OK)
        key = bytes(32) if self.fault == "garbage" or self.no_import else bytes(range(32))
        right = hmac.new(key, bytes(data)[:size], hashlib.sha256).digest() == bytes(signature)
        return int(CKR_OK if right else CKR_SIGNATURE_INVALID)


_ECB, _GCM = (("AES-ECB", "AES_ECB", "CKM_AES_ECB"), ("AES-GCM", "AES_GCM", "CKM_AES_GCM"))
_ECDSA, _RSA_DECRYPT = uaf.TestSignEcdsaOperationStateUAF(), uaf.TestDecryptRsaOperationStateUAF()
_TESTS: dict[str, tuple[Any, tuple[str, ...]]] = {
    "sign": (uaf.TestSignOperationStateUAF().test_sign_after_destroy_does_not_crash, ()),
    "cross_session": (
        uaf.TestCrossSessionOperationStateUAF().test_cross_session_sign_after_destroy_does_not_crash,
        (),
    ),
    "encrypt_ECB": (
        uaf.TestAesEncryptDestroyUAF().test_encrypt_after_destroy_does_not_crash,
        _ECB,
    ),
    "decrypt_ECB": (
        uaf.TestAesDecryptDestroyUAF().test_decrypt_after_destroy_does_not_crash,
        _ECB,
    ),
    "decrypt_GCM": (
        uaf.TestAesDecryptDestroyUAF().test_decrypt_after_destroy_does_not_crash,
        _GCM,
    ),
    "verify": (uaf.TestVerifyOperationStateUAF().test_verify_after_destroy_does_not_crash, ()),
    "ecdsa": (
        uaf.TestSignEcdsaOperationStateUAF().test_ecdsa_sign_after_destroy_does_not_crash,
        (),
    ),
    "rsa": (
        uaf.TestDecryptRsaOperationStateUAF().test_rsa_decrypt_after_destroy_does_not_crash,
        (),
    ),
}
_ACCEPTED_WRONG_INPUT = ("decrypt_GCM",)


def _outcome(
    monkeypatch: pytest.MonkeyPatch,
    name: str,
    fault: str | int | None,
    no_import: bool = False,
    keeps_the_key: int | None = None,
) -> tuple[str, str | None]:
    module = _Module(name, fault)
    module.keeps_the_key = keeps_the_key
    module.no_import = no_import
    monkeypatch.setattr(probe, "probe_generated_instead", lambda *_a, **_kw: _HMAC)
    monkeypatch.setattr(probe, "gen_aes_key", lambda *_a, **_kw: _AES)
    monkeypatch.setattr(probe, "gen_nist_keypair", lambda *_a, **_kw: (_EC_PUBLIC, _EC))
    monkeypatch.setattr(probe, "gen_rsa_keypair", lambda *_a, **_kw: (_RSA_PUBLIC, _RSA))
    monkeypatch.setattr(probe, "open_in_probe", lambda *_a: (2, True))
    ctx: Any = SimpleNamespace(raw=module, sh=1, slot_id=0, cleanup=lambda: None)

    def run_probe(_name: str, extra: dict[str, Any], **_kw: Any) -> Any:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            probe._main(ctx, extra)
        return SimpleNamespace(returncode=0, stdout=out.getvalue(), stderr="")

    monkeypatch.setattr(uaf, "run_probe", run_probe)
    monkeypatch.setattr(uaf, "skip_if_token_write_protected", lambda *_args: None)
    rs = SimpleNamespace(raw=module, slot_id=0, has_mechanism=lambda _name: True)
    config = SimpleNamespace(module="/module.so", slot=0)
    test, extra = _TESTS[name]
    C.clear()
    ended = "pass"
    try:
        test(rs, config, *extra)
    except pytest.xfail.Exception:  # before Failed, its base class
        ended = "xfail"
    except pytest.fail.Exception:
        ended = "fail"
    records = C.get_records()
    return ended, records[-1].reason if records else None


@pytest.mark.parametrize("name", _TESTS)
def test_a_module_that_keeps_a_copy_of_the_key_passes(
    monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    assert _outcome(monkeypatch, name, None)[0] == "pass"


@pytest.mark.parametrize("name", _TESTS)
@pytest.mark.parametrize(
    ("code", "ended"), [(CKR_KEY_HANDLE_INVALID, "pass"), (CKR_FUNCTION_FAILED, "pass")]
)
def test_a_module_that_refuses_passes(
    monkeypatch: pytest.MonkeyPatch, name: str, code: int, ended: str
) -> None:
    assert _outcome(monkeypatch, name, int(code))[0] == ended


@pytest.mark.parametrize("name", _TESTS)
def test_another_code_stays_an_expected_failure(monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    assert _outcome(monkeypatch, name, int(CKR_DEVICE_ERROR))[0] == "xfail"


@pytest.mark.parametrize("name", _TESTS)
def test_a_wrong_result_with_ckr_ok_fails(monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    reason = "accepted_invalid" if name in _ACCEPTED_WRONG_INPUT else "self_contradiction"
    assert _outcome(monkeypatch, name, "garbage") == ("fail", reason)
    record = C.get_records()[-1]
    assert (record.kind, record.severity) == ("crypto", "CRITICAL")
    assert "corrupted" not in f"{record.label} {record.summary}"  # nobody knows the cause
    if name not in _ACCEPTED_WRONG_INPUT:
        live = name in ("encrypt_ECB", "decrypt_ECB")
        assert ("differs from that of the live key" in record.label) == live
        assert ("not asked" in record.label) == (not live and name != "verify")


def test_a_genuine_rsa_ciphertext_called_invalid_is_no_pass(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert _outcome(monkeypatch, "rsa", int(CKR_ENCRYPTED_DATA_INVALID))[0] == "xfail"


def test_a_hidden_public_key(monkeypatch: pytest.MonkeyPatch) -> None:
    """Then the ECDSA signature is not checked, which is reported, and RSA gets zero bytes."""
    assert _outcome(monkeypatch, "ecdsa", "public_key_hidden") == ("xfail", "not_operational")
    assert _outcome(monkeypatch, "rsa", "public_key_hidden")[0] == "pass"


@pytest.mark.parametrize(
    ("fault", "ended"),
    [
        (None, ("pass", None)),
        ("accepts", ("fail", "accepted_invalid")),
        (int(CKR_KEY_HANDLE_INVALID), ("pass", None)),
    ],
)
def test_a_verification_with_a_generated_key(
    monkeypatch: pytest.MonkeyPatch, fault: str | int | None, ended: tuple[str, str | None]
) -> None:
    """Nobody knows its value, so the signature is wrong, and only CKR_OK shows a fault."""
    assert _outcome(monkeypatch, "verify", fault, no_import=True) == ended


@pytest.mark.parametrize("name", _TESTS)
@pytest.mark.parametrize(
    ("answer", "ended"),
    [(int(CKR_ACTION_PROHIBITED), "pass"), (int(CKR_DEVICE_ERROR), "xfail"), (0x00123456, "fail")],
)
def test_a_module_may_keep_a_key_in_use_with_a_defined_code(
    monkeypatch: pytest.MonkeyPatch, name: str, answer: int, ended: str
) -> None:
    assert _outcome(monkeypatch, name, None, keeps_the_key=answer)[0] == ended
    if ended != "pass":
        assert C.get_records()[-1].operation == "C_DestroyObject"
