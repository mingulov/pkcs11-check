"""The tests of input and output in the same place, against a small module in Python."""

from __future__ import annotations

import ctypes
import hashlib
from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw.types_std import (
    CKR_BUFFER_TOO_SMALL,
    CKR_DATA_LEN_RANGE,
    CKR_ENCRYPTED_DATA_INVALID,
    CKR_OK,
)
from pkcs11_check.testcases import test_in_place as in_place
from tests.test_unnamed_refusals import outcome


class Module:
    """Adds the number of its block to each byte, 16 bytes at a time.

    ``fault`` is "" for a right one, "early" if it clears the output before it reads the input,
    "late" if it then also refuses the last call, and "refuses" if it wants two places.
    ``held`` bytes stay inside until the next call.
    """

    def __init__(self, fault: str, held: int = 0) -> None:
        self.fault, self.held, self.rest, self.done, self.sign = fault, held, b"", 0, 1
        self.shared = 0

    def init(self, sign: int) -> int:
        self.rest, self.done, self.sign = b"", 0, sign
        return int(CKR_OK)

    def crypt(self, _session: int, data: Any, size: int, out: Any, length: Any) -> int:
        return self._run(data, size, out, length, held=0)

    def update(self, _session: int, data: Any, size: int, out: Any, length: Any) -> int:
        return self._run(data, size, out, length, held=self.held)

    def final(self, _session: int, out: Any, length: Any) -> int:
        return self._run(None, 0, out, length, held=0)

    def digest(self, _session: int, data: Any, size: int, out: Any, length: Any) -> int:
        def result(value: bytes) -> bytes:
            return hashlib.sha256(value).digest()

        return self._answer(data, size, out, length, result, 32)

    def _run(self, data: Any, size: int, out: Any, length: Any, *, held: int) -> int:
        held = min(held, len(self.rest) + size)
        room = len(self.rest) + size - held
        if length._obj.value < room:
            length._obj.value = room
            return int(CKR_BUFFER_TOO_SMALL)

        def result(value: bytes) -> bytes:
            text = self.rest + value
            made, self.rest = text[: len(text) - held], text[len(text) - held :]
            start, self.done = self.done, self.done + len(made)
            return bytes(
                (each + self.sign * ((start + at) // 16 + 1)) % 256 for at, each in enumerate(made)
            )

        return self._answer(data, size, out, length, result, room)

    def _answer(self, data: Any, size: int, out: Any, length: Any, result: Any, room: int) -> int:
        same = data is not None and ctypes.addressof(data) == ctypes.addressof(out)
        self.shared += same
        if same and self.fault == "refuses":
            return int(CKR_DATA_LEN_RANGE)
        if self.fault == "late" and data is None and self.shared:
            return int(CKR_ENCRYPTED_DATA_INVALID)
        if self.fault in ("early", "late"):
            ctypes.memset(out, 0, room)
        made = result(bytes(data[:size]) if data is not None else b"")
        ctypes.memmove(out, made, len(made))
        length._obj.value = len(made)
        return int(CKR_OK)


def session(module: Module) -> Any:
    raw = SimpleNamespace(
        C_EncryptInit=lambda *_a: module.init(1),
        C_DecryptInit=lambda *_a: module.init(-1),
        C_DigestInit=lambda *_a: module.init(1),
        C_SignInit=lambda *_a: module.init(1),
        C_Encrypt=module.crypt,
        C_Decrypt=module.crypt,
        C_Sign=module.crypt,
        C_Digest=module.digest,
        C_EncryptUpdate=module.update,
        C_DecryptUpdate=module.update,
        C_EncryptFinal=module.final,
        C_DecryptFinal=module.final,
        C_DestroyObject=lambda *_a: int(CKR_OK),
    )
    return SimpleNamespace(
        raw=raw, sh=1, has_mechanism=lambda _n: True, has_mechanism_flag=lambda _m, _f: True
    )


@pytest.fixture(autouse=True)
def _keys(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setattr(in_place, "gen_aes_key_or_xfail", lambda *_a, **_k: 5)
    monkeypatch.setattr(in_place, "gen_rsa_keypair_or_xfail", lambda *_a, **_k: (6, 7))
    monkeypatch.setattr(in_place, "rsa_len", lambda _key: 256)
    classification.clear()
    yield
    classification.clear()


CALLS = {
    "encrypt": lambda rs: in_place.test_encrypt_in_place(rs, "AES_CBC"),
    "decrypt": lambda rs: in_place.test_decrypt_in_place(rs, "AES_CBC"),
    "encrypt in parts": lambda rs: in_place.test_encrypt_in_place_in_parts(rs, "AES_CBC"),
    "decrypt in parts": lambda rs: in_place.test_decrypt_in_place_in_parts(rs, "AES_CBC"),
    "digest": lambda rs: in_place.test_digest_in_place(rs, "SHA256"),
    "sign": in_place.test_rsa_sign_in_place,
}


@pytest.mark.parametrize("held", [0, 16, 5000])  # the last: all of it comes at the end
@pytest.mark.parametrize("call", CALLS)
def test_a_module_that_reads_before_it_writes_passes(call: str, held: int) -> None:
    module = Module("", held)
    assert outcome(lambda: CALLS[call](session(module))) == "pass"
    assert module.shared == (3 if "parts" in call else 1)  # and each such call was made


@pytest.mark.parametrize("call", CALLS)
def test_a_module_that_writes_too_early_fails(call: str) -> None:
    assert outcome(lambda: CALLS[call](session(Module("early")))) == "fail"
    (record,) = classification.get_records()
    assert (record.reason, record.kind) == ("wrong_result", "crypto")
    assert "in the same place" in str(record.summary)


@pytest.mark.parametrize("call", ["encrypt in parts", "decrypt in parts"])
def test_wrong_bytes_and_then_a_refusal_are_wrong_bytes(call: str) -> None:
    assert outcome(lambda: CALLS[call](session(Module("late")))) == "fail"
    (record,) = classification.get_records()
    assert (record.reason, record.kind) == ("wrong_result", "crypto")
    assert "CKR_ENCRYPTED_DATA_INVALID" in str(record.summary)


@pytest.mark.parametrize("call", CALLS)
def test_a_module_that_wants_two_places_is_an_expected_failure(call: str) -> None:
    assert outcome(lambda: CALLS[call](session(Module("refuses")))) == "xfail"
    (record,) = classification.get_records()
    assert (record.reason, record.actual_ckr) == ("honest_deviation", "CKR_DATA_LEN_RANGE")
    assert "in the same place" in str(record.summary)
