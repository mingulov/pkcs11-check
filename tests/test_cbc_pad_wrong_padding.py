# ruff: noqa: N802 - the functions of a module
"""C_Decrypt with CKM_AES_CBC_PAD and a padding that no module can take for right."""

from __future__ import annotations

import ctypes
from ctypes import memmove
from typing import Any

import pytest
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from pkcs11_check import classification
from pkcs11_check.compliance import clear_notes, get_notes
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases.ckr import test_ckr_decrypt as subject
from tests._scripted_objects import ObjectStore, session
from tests.test_unnamed_refusals import outcome

_OK = int(ck.CKR_OK)
_KEY = bytes(range(32))


class _Module(ObjectStore):
    """A real AES-CBC; the fault says what it does with the padding."""

    iv = b""
    last = -1

    def _start(self, _sh: int, mechanism: Any, _key: int) -> int:
        parameter = mechanism._obj
        self.iv = ctypes.string_at(parameter.pParameter, parameter.ulParameterLen)
        return _OK

    def C_EncryptInit(self, sh: int, mechanism: Any, key: int) -> int:
        if self.fault == "encrypts nothing":
            return int(ck.CKR_FUNCTION_NOT_SUPPORTED)
        return self._start(sh, mechanism, key)

    C_DecryptInit = _start

    def _give(self, data: bytes, out: Any, length: Any) -> int:
        if out:
            memmove(out, data, len(data))
        length._obj.value = len(data)
        return _OK

    def C_Encrypt(self, _sh: int, data: Any, size: int, out: Any, length: Any) -> int:
        text = bytes(data[:size])
        padding = 16 - size % 16
        cipher = Cipher(algorithms.AES(_KEY), modes.CBC(self.iv)).encryptor()
        return self._give(cipher.update(text + bytes([padding]) * padding), out, length)

    def C_Decrypt(self, _sh: int, data: Any, size: int, out: Any, length: Any) -> int:
        cipher = Cipher(algorithms.AES(_KEY), modes.CBC(self.iv)).decryptor()
        text = cipher.update(bytes(data[:size]))
        self.last = text[-1]
        if self.fault == "a device error":
            return int(ck.CKR_DEVICE_ERROR)
        right = 0 < self.last <= 16 and text.endswith(bytes([self.last]) * self.last)
        if right or self.fault == "looks at nothing":
            return self._give(text[: len(text) - self.last % 17], out, length)
        return int(ck.CKR_ENCRYPTED_DATA_INVALID)


def _run(fault: str) -> tuple[str, _Module]:
    clear_notes()
    module = _Module(fault)
    rs = session(module)
    test = subject.TestDecryptDataErrors().test_cbc_pad_bad_padding
    ends = outcome(lambda: test(rs, False))
    assert not module.objects
    return ends, module


@pytest.mark.parametrize(
    ("fault", "ends"), [("", "pass"), ("looks at nothing", "fail"), ("a device error", "xfail")]
)
def test_the_padding_is_certainly_wrong(fault: str, ends: str) -> None:
    result, module = _run(fault)
    assert (result, module.last) == (ends, 0)
    if ends == "fail":
        assert classification.get_records()[-1].reason == "accepted_invalid"


def test_without_a_ciphertext_an_accepted_block_shows_nothing() -> None:
    """One random block in 256 ends with a valid padding of one byte."""
    result, module = _run("encrypts nothing")
    assert result in {"pass", "xfail"} and module.last >= 0
    assert "refused" in " ".join(str(note.description) for note in get_notes())
