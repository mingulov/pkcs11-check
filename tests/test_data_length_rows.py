# ruff: noqa: N802 - the functions of a module
"""Data of a wrong length for CCM, HOTP and raw RSA: what is noticed, and who is not blamed."""

from __future__ import annotations

import ctypes
from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESCCM

from pkcs11_check import classification as C  # noqa: N812 - existing classification convention
from pkcs11_check import compliance
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases import test_aead, test_otp, test_sign_recover
from tests._scripted_objects import session
from tests.test_otp_values import _Module as OtpModule
from tests.test_unnamed_refusals import outcome

OK, ERROR, LENGTH = int(ck.CKR_OK), int(ck.CKR_GENERAL_ERROR), int(ck.CKR_DATA_LEN_RANGE)
KEY = bytes(range(32))


@pytest.fixture(autouse=True)
def _fresh() -> Iterator[None]:
    C.clear()
    compliance.clear_notes()
    yield
    C.clear()
    compliance.clear_notes()


# --- CCM ------------------------------------------------------------------------------------


class Ccm:
    """CKM_AES_CCM. ``wrong`` is its answer to another length than ulDataLen, or what it does."""

    def __init__(self, wrong: int | str) -> None:
        self.wrong = wrong
        self.told, self.nonce, self.aad, self.data = 0, b"", b"", b""

    def _init(self, _session: int, mechanism: Any, _key: int) -> int:
        given = ck.CK_AES_CCM_PARAMS.from_address(mechanism._obj.pParameter)
        self.told, self.data = given.ulDataLen, b""
        self.nonce = ctypes.string_at(given.pNonce, given.ulNonceLen)
        self.aad = ctypes.string_at(given.pAAD, given.ulAADLen)
        return OK

    C_EncryptInit = C_DecryptInit = _init

    def _finish(self, data: bytes, out: Any, length: Any, *, seals: bool) -> int:
        size = len(data) if seals else len(data) - 16
        if size != self.told and isinstance(self.wrong, int):
            return self.wrong
        cipher = AESCCM(KEY)
        if seals:
            made = cipher.encrypt(self.nonce, data, self.aad)
        else:
            made = cipher.decrypt(self.nonce, data, self.aad)
        if size != self.told and self.wrong == "changes":
            made = made[:-1] + bytes([made[-1] ^ 1])
        if out is not None:
            ctypes.memmove(out, made, len(made))
        length._obj.value = len(made)
        return OK

    def C_Encrypt(self, _s: int, data: Any, size: int, out: Any, length: Any) -> int:
        return self._finish(bytes(data[:size]), out, length, seals=True)

    def C_Decrypt(self, _s: int, data: Any, size: int, out: Any, length: Any) -> int:
        return self._finish(bytes(data[:size]), out, length, seals=False)

    def _update(self, _s: int, data: Any, size: int, _out: Any, length: Any) -> int:
        if self.wrong == "no parts":
            return int(ck.CKR_FUNCTION_NOT_SUPPORTED)
        if _out is not None:
            self.data += bytes(data[:size])
        length._obj.value = 0 if _out is not None else 64
        return OK

    C_EncryptUpdate = C_DecryptUpdate = _update

    def C_EncryptFinal(self, _s: int, out: Any, length: Any) -> int:
        return self._finish(self.data, out, length, seals=True)

    def C_DecryptFinal(self, _s: int, out: Any, length: Any) -> int:
        return self._finish(self.data, out, length, seals=False)

    def C_SessionCancel(self, _session: int, _flags: int) -> int:
        return OK


@pytest.mark.parametrize("parts", [False, True])
@pytest.mark.parametrize("encrypt", [True, False])
@pytest.mark.parametrize(
    ("wrong", "expected"),
    [
        (LENGTH, "pass"),
        (int(ck.CKR_ARGUMENTS_BAD), "pass"),
        (ERROR, "xfail"),
        ("ignores", "xfail"),
        ("changes", "fail"),
    ],
)
def test_ccm(
    monkeypatch: pytest.MonkeyPatch, wrong: int | str, expected: str, encrypt: bool, parts: bool
) -> None:
    monkeypatch.setattr(test_aead, "secret_key_with_known_value", lambda *_a, **_k: (7, KEY))
    monkeypatch.setattr(test_aead, "destroy_quietly", lambda *_args: None)
    rs = session(Ccm(wrong))
    monkeypatch.setattr(test_aead, "skip_unless_mechanism_flag", lambda *_args: None)
    check = test_aead.test_ccm_data_of_another_length
    assert outcome(lambda: check(rs, encrypt, parts)) == expected


def test_ccm_without_parts(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(test_aead, "secret_key_with_known_value", lambda *_a, **_k: (7, KEY))
    monkeypatch.setattr(test_aead, "destroy_quietly", lambda *_args: None)
    monkeypatch.setattr(test_aead, "skip_unless_mechanism_flag", lambda *_args: None)
    check = test_aead.test_ccm_data_of_another_length
    assert outcome(lambda: check(session(Ccm("no parts")), True, True)) == "skip"


# --- HOTP -----------------------------------------------------------------------------------


class Otp(OtpModule):
    def __init__(self, with_data: int | str, fault: str = "") -> None:
        super().__init__(fault)
        self.with_data = with_data

    def C_Sign(self, session: int, data: Any, size: int, out: Any, length: Any) -> int:
        if not size:
            return super().C_Sign(session, data, size, out, length)
        if isinstance(self.with_data, int):
            return self.with_data
        self.counter += self.with_data == "changes"
        return super().C_Sign(session, None, 0, out, length)


@pytest.mark.parametrize(
    ("with_data", "fault", "expected"),
    [
        (LENGTH, "", "pass"),
        (int(ck.CKR_ARGUMENTS_BAD), "", "pass"),
        ("ignores", "", "pass"),
        (ERROR, "", "xfail"),
        ("changes", "", "fail"),
        # The form of the output is the question of another test.
        (LENGTH, "bare digits", "pass"),
        ("ignores", "own counter", "skip"),
    ],
)
def test_hotp(with_data: int | str, fault: str, expected: str) -> None:
    module = Otp(with_data, fault)
    check = test_otp.TestHOTP().test_hotp_sign_with_data
    assert outcome(lambda: check(session(module))) == expected
    assert not module.objects
    assert bool(compliance.get_notes()) == (with_data == "ignores" and expected == "pass")


# --- Raw RSA ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("answer", "signature", "expected"),
    [
        (OK, bytes(256), "pass"),
        (LENGTH, b"", "pass"),
        (ERROR, b"", "xfail"),
        (OK, b"\1" * 256, "fail"),
        (OK, b"", "fail"),
    ],
)
def test_raw_rsa_without_data(
    monkeypatch: pytest.MonkeyPatch, answer: int, signature: bytes, expected: str
) -> None:
    def sign(_s: int, _data: Any, size: int, out: Any, length: Any) -> int:
        made = bytes([size & 1]) * 256 if size else signature
        if not size and answer != OK:
            return answer
        if out is not None:
            ctypes.memmove(out, made, len(made))
        length._obj.value = len(made)
        return OK

    raw = SimpleNamespace(C_SignRecoverInit=lambda *_args: OK, C_SignRecover=sign)
    recipes = test_sign_recover.TestSignRecoverRecipes
    monkeypatch.setattr(recipes, "_gen_recover_key", lambda _self, _rs: (1, 2))
    monkeypatch.setattr(test_sign_recover, "rsa_len", lambda _key: 256)
    monkeypatch.setattr(test_sign_recover, "destroy_quietly", lambda *_args: None)
    check = recipes().test_sign_recover_without_data
    assert outcome(lambda: check(session(raw))) == expected
