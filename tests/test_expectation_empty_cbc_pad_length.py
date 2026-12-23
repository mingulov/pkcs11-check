"""Empty cbc pad length: a correct and a wrong fake module."""

from __future__ import annotations

import ctypes
from types import SimpleNamespace
from typing import Any

import pytest
from _pytest.outcomes import Failed, XFailed

from pkcs11_check.raw.types_std import (
    CK_ULONG,
    CKR_OK,
)
from pkcs11_check.testcases import (
    test_errors,
)
from tests._skip_assert import assert_runs

# --- CBC_PAD length query of empty input may over-estimate a little ---


def _empty_encrypt(monkeypatch: pytest.MonkeyPatch, lengths: list[int]) -> None:
    monkeypatch.setattr(test_errors, "gen_aes_key", lambda *_a, **_k: 7)
    monkeypatch.setattr(test_errors, "input_random_bytes", lambda *_a, **_k: (bytes(16), False))
    monkeypatch.setattr(test_errors, "destroy_quietly", lambda *_a: None)
    left = list(lengths)

    def encrypt(*args: Any) -> int:
        ctypes.cast(args[-1], ctypes.POINTER(CK_ULONG)).contents.value = left.pop(0)
        return int(CKR_OK)

    raw = SimpleNamespace(C_EncryptInit=lambda *_a: int(CKR_OK), C_Encrypt=encrypt)
    rs = SimpleNamespace(raw=raw, sh=1, has_mechanism=lambda _n: True)
    test_errors.TestEmptyInputs().test_encrypt_empty_data(rs)


@pytest.mark.parametrize("query", [16, 32])
def test_cbc_pad_small_over_estimate_passes(monkeypatch: pytest.MonkeyPatch, query: int) -> None:
    assert_runs(_empty_encrypt, monkeypatch, [query, 16])


@pytest.mark.parametrize("lengths", [[0], [15], [33], [4096], [32, 32], [32, 0]])
def test_cbc_pad_wrong_lengths_still_fail(
    monkeypatch: pytest.MonkeyPatch, lengths: list[int]
) -> None:
    with pytest.raises(Failed) as caught:
        _empty_encrypt(monkeypatch, lengths)
    assert not isinstance(caught.value, XFailed)
