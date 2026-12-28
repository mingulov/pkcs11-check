"""`cryptography` agrees with the published values that the tests for modules use."""

from __future__ import annotations

import ctypes
from collections.abc import Callable
from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.cmac import CMAC
from cryptography.hazmat.primitives.keywrap import aes_key_unwrap
from cryptography.hazmat.primitives.padding import PKCS7

from pkcs11_check import classification
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKR_DATA_LEN_RANGE,
    CKR_ENCRYPTED_DATA_INVALID,
    CKR_GENERAL_ERROR,
)
from pkcs11_check.testcases import test_cipher_known_answers as known
from pkcs11_check.testcases.test_cipher_known_answers import (
    AEAD,
    CHACHA20,
    CMAC_OF_40_BYTES,
    IN_PARTS,
    OTHERS,
    PUBLISHED,
    CipherCase,
    ctr_reference,
)
from tests.test_unnamed_refusals import outcome


def _cases(names: str) -> dict[str, CipherCase]:
    return {case.name: case for case in PUBLISHED if case.name.startswith(names)}


def test_aes_examples_of_sp800_38a() -> None:
    iv = bytes(range(16))
    for name, mode in {
        "AES-ECB": modes.ECB(),  # nosec B305
        "AES-CBC": modes.CBC(iv),
        "AES-CTR": modes.CTR(bytes(range(0xF0, 0x100))),
    }.items():
        case = _cases("AES")[name]
        cipher = Cipher(algorithms.AES(case.key), mode).encryptor()
        assert cipher.update(case.plaintext) == case.ciphertext, name
    # The feedback modes from single blocks.
    ecb = Cipher(algorithms.AES(_cases("AES")["AES-OFB"].key), modes.ECB()).encryptor()  # nosec B305
    for name, size in (("AES-CFB8", 1), ("AES-CFB128", 16), ("AES-OFB", 16)):
        case, register, result = _cases("AES")[name], iv, b""
        for at in range(0, len(case.plaintext), size):
            stream = ecb.update(register)[:size]
            block = bytes(
                a ^ b for a, b in zip(case.plaintext[at : at + size], stream, strict=True)
            )
            result += block
            register = (register + (stream if name == "AES-OFB" else block))[-16:]
        assert result == case.ciphertext, name


def test_des_examples() -> None:
    des, triple = _cases("DES"), _cases("TDES")["TDES-ECB"]
    for case, mode in (
        (des["DES-ECB"], modes.ECB()),  # nosec B305
        (des["DES-CBC"], modes.CBC(bytes.fromhex("1234567890abcdef"))),
        (triple, modes.ECB()),  # nosec B305
    ):
        key = case.key * (24 // len(case.key))
        assert Cipher(TripleDES(key), mode).encryptor().update(case.plaintext) == case.ciphertext


def _chacha20_block(state: list[int], *, for_a_key: bool = False) -> bytes:
    """RFC 8439 section 2.3; ``for_a_key`` is HChaCha20 of draft-irtf-cfrg-xchacha."""
    words = list(state)

    def quarter(a: int, b: int, c: int, d: int) -> None:
        for one, two, three, turn in ((a, b, d, 16), (c, d, b, 12), (a, b, d, 8), (c, d, b, 7)):
            words[one] = (words[one] + words[two]) % 2**32
            mixed = words[three] ^ words[one]
            words[three] = (mixed << turn | mixed >> (32 - turn)) % 2**32

    for _ in range(10):
        for at in range(4):
            quarter(at, 4 + at, 8 + at, 12 + at)
        for at in range(4):
            quarter(at, 4 + (at + 1) % 4, 8 + (at + 2) % 4, 12 + (at + 3) % 4)
    if for_a_key:
        words = words[:4] + words[12:]
    else:
        words = [(a + b) % 2**32 for a, b in zip(words, state, strict=True)]
    return b"".join(word.to_bytes(4, "little") for word in words)


def _words(data: bytes) -> list[int]:
    return [int.from_bytes(data[at : at + 4], "little") for at in range(0, len(data), 4)]


@pytest.mark.parametrize("case", CHACHA20, ids=lambda case: case.name)
def test_chacha20_at_the_end_of_the_counter(case: CipherCase) -> None:
    constants = _words(b"expand 32-byte k")
    parameter = case.parameter().params
    bits = parameter.blockCounterBits
    nonce = ctypes.string_at(parameter.pNonce, parameter.ulNonceBits // 8)
    size = bits // 8
    start = int.from_bytes(ctypes.string_at(parameter.pBlockCounter, size), "little")
    stream = b"".join(
        _chacha20_block(
            constants + _words(case.key + (start + number).to_bytes(size, "little") + nonce)
        )
        for number in range(len(case.plaintext) // 64)
    )
    text = bytes(a ^ b for a, b in zip(stream, case.plaintext, strict=True))
    assert text == case.ciphertext


def test_a_counter_of_few_bits_leaves_the_nonce_alone() -> None:
    key, block = bytes(16), bytes(12) + b"\0\0\0\2"
    whole = ctr_reference(key, block, 128, bytes(32))
    assert ctr_reference(key, block, 2, bytes(32)) == whole
    with pytest.raises(AssertionError, match="start again"):
        ctr_reference(key, block, 2, bytes(48))


def test_authenticated_examples() -> None:
    gcm, chacha = AEAD
    nonce, aad = bytes.fromhex("cafebabefacedbaddecaf888"), "feedfacedeadbeef" * 2 + "abaddad2"
    sealed = AESGCM(gcm.key).encrypt(nonce, gcm.plaintext, bytes.fromhex(aad))
    assert sealed == gcm.ciphertext
    nonce, aad = bytes.fromhex("070000004041424344454647"), "50515253c0c1c2c3c4c5c6c7"
    sealed = ChaCha20Poly1305(chacha.key).encrypt(nonce, chacha.plaintext, bytes.fromhex(aad))
    assert sealed == chacha.ciphertext


def test_long_nonce_wrap_padding_and_cmac() -> None:
    whole_blocks, long_nonce = OTHERS[1], OTHERS[2]
    # A whole block of padding, for a text of whole blocks.
    padded = aes_key_unwrap(whole_blocks.key, whole_blocks.ciphertext)
    assert padded == whole_blocks.plaintext + b"\x08" * 8
    assert aes_key_unwrap(OTHERS[0].key, OTHERS[0].ciphertext) == OTHERS[0].plaintext + b"\4" * 4

    # HChaCha20 makes the key from the first 16 bytes of the nonce.
    nonce, aad = bytes(range(0x40, 0x58)), bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
    state = _words(b"expand 32-byte k" + long_nonce.key + nonce[:16])
    key = _chacha20_block(state, for_a_key=True)
    sealed = ChaCha20Poly1305(key).encrypt(bytes(4) + nonce[16:], long_nonce.plaintext, aad)
    assert sealed == long_nonce.ciphertext

    mac = CMAC(algorithms.AES(_cases("AES")["AES-ECB"].key))
    mac.update(_cases("AES")["AES-ECB"].plaintext[:40])
    assert mac.finalize() == CMAC_OF_40_BYTES


def test_the_padded_example() -> None:
    (case,) = [case for case in IN_PARTS if case.name == "AES-CBC-PAD"]
    cipher = Cipher(algorithms.AES(case.key), modes.CBC(bytes(range(16)))).encryptor()
    padder = PKCS7(128).padder()
    text = padder.update(case.plaintext) + padder.finalize()
    assert len(case.plaintext) % 16
    assert cipher.update(text) == case.ciphertext


def _sealed(case: CipherCase, wrong: Callable[[list[bytes]], bool]) -> Callable[..., bytes]:
    """A module that is right, except that the parts in ``wrong`` change one bit."""

    def call(*args: Any, final_size_hint: int, **_kwargs: Any) -> bytes:
        # Without a buffer the last call asks for a size, and some modules then end the operation.
        # A module may keep all of the text until then, and a block of padding or a tag more.
        parts = args[4]
        data = b"".join(parts)
        assert final_size_hint >= len(data) + 16
        assert data in (case.plaintext, case.ciphertext)
        right = case.ciphertext if data == case.plaintext else case.plaintext
        return bytes([right[0] ^ wrong(parts)]) + right[1:]

    return call


@pytest.mark.parametrize("function", ["encrypt_multipart", "decrypt_multipart"])
@pytest.mark.parametrize("case", IN_PARTS, ids=lambda case: case.name)
def test_a_wrong_part_is_found(
    monkeypatch: pytest.MonkeyPatch, case: CipherCase, function: str
) -> None:
    """Many modules are right for two parts of whole blocks, and wrong for others."""
    monkeypatch.setattr(known, "import_secret_key_negotiated", lambda *_args, **_kwargs: 1)
    monkeypatch.setattr(known, "destroy_quietly", lambda *_args: None)
    rs = SimpleNamespace(raw=None, sh=1, has_mechanism=lambda _name: True)

    def results(wrong: Callable[[list[bytes]], bool]) -> set[str]:
        for name in ("encrypt_multipart", "decrypt_multipart"):
            fault = wrong if name == function else lambda _parts: False
            monkeypatch.setattr(known, name, _sealed(case, fault))
        return {
            outcome(lambda size=size: known.test_cipher_in_parts(rs, case, size))
            for size in known.PART_SIZES
        }

    assert results(lambda _parts: False) == {"pass"}
    assert "fail" in results(lambda parts: any(len(part) % 16 for part in parts[:-1]))
    assert "fail" in results(lambda parts: len(parts) > 2)


def test_a_module_may_want_whole_blocks(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_args: Any, **_kwargs: Any) -> bytes:
        raise CkrAssertionError("refused", int(CKR_DATA_LEN_RANGE), "C_EncryptUpdate")

    monkeypatch.setattr(known, "import_secret_key_negotiated", lambda *_args, **_kwargs: 1)
    monkeypatch.setattr(known, "destroy_quietly", lambda *_args: None)
    monkeypatch.setattr(known, "encrypt_multipart", refuse)
    rs = SimpleNamespace(raw=None, sh=1, has_mechanism=lambda _name: True)
    assert outcome(lambda: known.test_cipher_in_parts(rs, IN_PARTS[0], 15)) == "xfail"
    assert classification.get_records()


def test_the_changed_messages_are_wrong() -> None:
    changed = {(case.name, what): message for case, what, message in known.CHANGED}
    assert len(changed) == 2 * len(AEAD) + 1
    for case in AEAD:
        for what, at in (("a changed tag", -1), ("changed text", 0)):
            message = changed[case.name, what]
            other = [a != b for a, b in zip(message, case.ciphertext, strict=True)]
            assert other.count(True) == 1 and other[at]
    (padded,) = [case for case in IN_PARTS if case.name == "AES-CBC-PAD"]
    cipher = Cipher(algorithms.AES(padded.key), modes.CBC(bytes(range(16)))).decryptor()
    # PKCS #7 has no padding of zero bytes, so no module can take this one for right.
    assert cipher.update(changed["AES-CBC-PAD", "padding of 0 bytes"])[-1] == 0


@pytest.mark.parametrize("answer", ["refuses", "accepts", "gives no reason"])
@pytest.mark.parametrize(("case", "what", "message"), known.CHANGED)
def test_an_accepted_change_is_found(
    monkeypatch: pytest.MonkeyPatch, case: CipherCase, what: str, message: bytes, answer: str
) -> None:
    def decrypt(*args: Any, final_size_hint: int, **_kwargs: Any) -> bytes:
        parts = args[4]
        assert len(parts) > 2
        # A module may hold all of the text back until it has checked the tag.
        assert final_size_hint >= len(message)
        if b"".join(parts) == case.ciphertext:
            return case.plaintext
        assert b"".join(parts) == message
        if answer == "accepts":
            return case.plaintext
        code = CKR_ENCRYPTED_DATA_INVALID if answer == "refuses" else CKR_GENERAL_ERROR
        raise CkrAssertionError("refused", int(code), "C_DecryptFinal")

    monkeypatch.setattr(known, "import_secret_key_negotiated", lambda *_args, **_kwargs: 1)
    monkeypatch.setattr(known, "destroy_quietly", lambda *_args: None)
    monkeypatch.setattr(known, "decrypt_multipart", decrypt)
    rs = SimpleNamespace(raw=None, sh=1, has_mechanism=lambda _name: True)
    ends = outcome(lambda: known.test_changed_message_in_parts_is_refused(rs, case, what, message))
    assert ends == {"refuses": "pass", "accepts": "fail", "gives no reason": "xfail"}[answer]
    if ends == "fail":
        (record,) = classification.get_records()
        assert (record.reason, record.operation) == ("accepted_invalid", "C_DecryptFinal")
        assert what in str(record.summary)
