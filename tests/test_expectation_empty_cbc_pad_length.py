"""AES-CBC-PAD with empty data, and with a short IV: a correct and a wrong fake module."""

from __future__ import annotations

import ctypes
from collections.abc import Callable
from types import SimpleNamespace
from typing import Any

import pytest
from _pytest.outcomes import Failed, XFailed
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from pkcs11_check import classification
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CK_ULONG,
    CKR_ARGUMENTS_BAD,
    CKR_DATA_INVALID,
    CKR_DATA_LEN_RANGE,
    CKR_DEVICE_ERROR,
    CKR_ENCRYPTED_DATA_INVALID,
    CKR_GENERAL_ERROR,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OK,
)
from pkcs11_check.testcases import (
    test_errors,
)
from pkcs11_check.testcases._named_length import MAX_QUERY_EXCESS
from tests._note_assert import notes_of
from tests._skip_assert import assert_runs

KEY, IV = bytes(range(16)), bytes(16)
PADDING_BLOCK = (lambda one: one.update(bytes([16]) * 16) + one.finalize())(
    Cipher(algorithms.AES(KEY), modes.CBC(IV)).encryptor()
)


def _decrypt(block: bytes) -> bytes:
    """What a right module gives; a wrong block has a wrong padding for it."""
    one = Cipher(algorithms.AES(KEY), modes.CBC(IV)).decryptor()
    text = one.update(block) + one.finalize()
    if text != bytes([16]) * 16:
        raise CkrAssertionError("refused", int(CKR_ENCRYPTED_DATA_INVALID), "C_Decrypt")
    return b""


def _empty_encrypt(
    monkeypatch: pytest.MonkeyPatch,
    lengths: list[int],
    *,
    block: bytes = PADDING_BLOCK,
    decrypt: Callable[[bytes], bytes] = _decrypt,
) -> None:
    monkeypatch.setattr(test_errors, "gen_aes_key", lambda *_a, **_k: 7)
    monkeypatch.setattr(test_errors, "input_random_bytes", lambda *_a, **_k: (IV, False))
    monkeypatch.setattr(test_errors, "destroy_quietly", lambda *_a: None)
    monkeypatch.setattr(
        test_errors, "decrypt_single", lambda _raw, _sh, _key, _mech, text, **_k: decrypt(text)
    )
    left = list(lengths)

    def encrypt(*args: Any) -> int:
        length = ctypes.cast(args[-1], ctypes.POINTER(CK_ULONG)).contents
        if args[3] is not None:
            assert length.value == len(args[3])
            args[3][:16] = block
        length.value = left.pop(0)
        return int(CKR_OK)

    raw = SimpleNamespace(C_EncryptInit=lambda *_a: int(CKR_OK), C_Encrypt=encrypt)
    rs = SimpleNamespace(
        raw=raw, sh=1, has_mechanism=lambda _n: True, has_mechanism_flag=lambda *_a: True
    )
    classification.clear()
    test_errors.TestEmptyInputs().test_encrypt_empty_data(rs)


@pytest.mark.parametrize("query", [16, 32, 33, 80, 16 + MAX_QUERY_EXCESS])
def test_cbc_pad_small_over_estimate_passes(monkeypatch: pytest.MonkeyPatch, query: int) -> None:
    assert_runs(_empty_encrypt, monkeypatch, [query, 16])


@pytest.mark.parametrize("query", [17 + MAX_QUERY_EXCESS, 2**30])
def test_cbc_pad_large_over_estimate_is_noted(monkeypatch: pytest.MonkeyPatch, query: int) -> None:
    """Without a buffer of that size."""
    with pytest.raises(XFailed):
        _empty_encrypt(monkeypatch, [query, 16])
    assert [each.reason for each in classification.get_records()] == ["honest_deviation"]


@pytest.mark.parametrize("lengths", [[0], [15], [32, 32], [32, 0], [2**30, 32]])
def test_cbc_pad_wrong_lengths_still_fail(
    monkeypatch: pytest.MonkeyPatch, lengths: list[int]
) -> None:
    with pytest.raises(Failed) as caught:
        _empty_encrypt(monkeypatch, lengths)
    assert not isinstance(caught.value, XFailed)


@pytest.mark.parametrize("decrypt", [_decrypt, lambda _block: b"not empty"])
def test_a_wrong_ciphertext_of_empty_data_fails(
    monkeypatch: pytest.MonkeyPatch, decrypt: Callable[[bytes], bytes]
) -> None:
    with pytest.raises(Failed) as caught:
        _empty_encrypt(monkeypatch, [16, 16], block=bytes(16), decrypt=decrypt)
    assert not isinstance(caught.value, XFailed)


def test_a_decryption_that_does_not_work_is_noted(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(_block: bytes) -> bytes:
        raise CkrAssertionError("refused", int(CKR_DEVICE_ERROR), "C_Decrypt")

    with pytest.raises(XFailed):
        _empty_encrypt(monkeypatch, [16, 16], decrypt=refuse)


@pytest.mark.parametrize(
    ("answers", "wanted"),
    [
        ([CKR_MECHANISM_PARAM_INVALID], None),
        ([CKR_OK, CKR_MECHANISM_PARAM_INVALID], None),
        ([CKR_OK, CKR_OK, CKR_MECHANISM_PARAM_INVALID], None),
        ([CKR_OK, CKR_OK, CKR_DATA_INVALID], XFailed),
        ([CKR_OK, CKR_OK, CKR_OK], Failed),
    ],
)
def test_a_short_iv_has_to_be_refused(
    monkeypatch: pytest.MonkeyPatch, answers: list[int], wanted: type[BaseException] | None
) -> None:
    monkeypatch.setattr(test_errors, "gen_aes_key", lambda *_a, **_k: 7)
    monkeypatch.setattr(test_errors, "destroy_quietly", lambda *_a: None)
    left = [int(answer) for answer in answers]

    def answer(*args: Any) -> int:
        if len(args) == 5:
            ctypes.cast(args[-1], ctypes.POINTER(CK_ULONG)).contents.value = 32
        return left.pop(0)

    raw = SimpleNamespace(C_EncryptInit=answer, C_Encrypt=answer)
    rs = SimpleNamespace(raw=raw, sh=1, has_mechanism=lambda _n: True)
    test = test_errors.TestInvalidOperations().test_invalid_mechanism_param
    if wanted is None:
        assert_runs(test, rs)
        return
    with pytest.raises(wanted) as caught:
        test(rs)
    assert type(caught.value) is wanted


@pytest.mark.parametrize("code", [CKR_ARGUMENTS_BAD, CKR_DATA_LEN_RANGE, CKR_GENERAL_ERROR])
def test_no_data_at_a_null_pointer_may_be_a_bad_argument(
    monkeypatch: pytest.MonkeyPatch, code: int
) -> None:
    """ "pData points to the data" (section 5.8.2) says nothing about a pointer to no data."""
    given: list[Any] = []

    def encrypt(_session: int, data: Any, length: int, *_output: Any) -> int:
        assert length == 0
        given.append(data)
        return int(code)

    monkeypatch.setattr(test_errors, "gen_aes_key", lambda *_a, **_k: 7)
    monkeypatch.setattr(test_errors, "input_random_bytes", lambda *_a, **_k: (IV, False))
    monkeypatch.setattr(test_errors, "destroy_quietly", lambda *_a: None)
    raw = SimpleNamespace(C_EncryptInit=lambda *_a: int(CKR_OK), C_Encrypt=encrypt)
    rs = SimpleNamespace(
        raw=raw, sh=1, has_mechanism=lambda _n: True, has_mechanism_flag=lambda *_a: True
    )
    tests = test_errors.TestEmptyInputs()
    if code == CKR_ARGUMENTS_BAD:
        (said,) = notes_of(tests.test_encrypt_empty_data_at_null, rs)
        assert "NULL_PTR" in said
    else:
        with pytest.raises(XFailed):
            tests.test_encrypt_empty_data_at_null(rs)
    assert given == [None]
    with pytest.raises(XFailed):  # the pointer is a good one here
        tests.test_encrypt_empty_data(rs)
    assert given[1] is not None
