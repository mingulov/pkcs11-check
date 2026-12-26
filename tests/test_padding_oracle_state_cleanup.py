"""Regression tests for padding-oracle probe state cleanup."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import CKR_ENCRYPTED_DATA_INVALID, CKR_OPERATION_ACTIVE
from pkcs11_check.testcases.security import test_padding_oracle


class _DecryptStateRaw:
    def __init__(self) -> None:
        self.active = False
        self.abort_count = 0

    def C_DecryptFinal(self, *_args: Any) -> int:  # noqa: N802 - raw PKCS#11 API shape
        self.active = False
        self.abort_count += 1
        return 0


def test_rsa_padding_oracle_aborts_after_expected_decrypt_reject(
    monkeypatch: Any,
) -> None:
    raw = _DecryptStateRaw()

    def _decrypt_single(
        _raw: Any,
        _sh: int,
        _key: int,
        _mech: int,
        _ciphertext: bytes,
        **_kwargs: Any,
    ) -> bytes:
        if raw.active:
            raise CkrAssertionError("Unexpected CK_RV CKR_OPERATION_ACTIVE", CKR_OPERATION_ACTIVE)
        raw.active = True
        raise CkrAssertionError(
            "Unexpected CK_RV CKR_ENCRYPTED_DATA_INVALID", CKR_ENCRYPTED_DATA_INVALID
        )

    monkeypatch.setattr(
        test_padding_oracle,
        "gen_rsa_keypair_or_xfail",
        lambda *_args, **_kw: (1, 2),
    )
    monkeypatch.setattr(
        test_padding_oracle, "input_random_bytes", lambda *_args, **_k: (b"\x11" * 256, False)
    )
    monkeypatch.setattr(test_padding_oracle, "decrypt_single", _decrypt_single)
    monkeypatch.setattr(test_padding_oracle, "destroy_quietly", lambda *_args: None)

    test_padding_oracle.TestRSAPaddingOracle().test_pkcs1v15_error_uniformity(
        SimpleNamespace(raw=raw, sh=1, has_mechanism_flag=lambda *_a: True)
    )

    assert raw.abort_count == 10


def test_decrypt_helper_propagates_plain_assertion(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        test_padding_oracle,
        "decrypt_single",
        lambda *_a, **_k: (_ for _ in ()).throw(
            AssertionError("harness bug mentions CKR_ENCRYPTED_DATA_INVALID")
        ),
    )
    with pytest.raises(AssertionError, match="harness bug"):
        test_padding_oracle._decrypt_result_or_error(object(), 1, 2, 3, b"ciphertext")


def test_the_cbc_pad_sweep_holds_one_key_at_a_time(monkeypatch: pytest.MonkeyPatch) -> None:
    held: set[int] = set()
    most = 0

    def generate(*_args: Any, **_kwargs: Any) -> int:
        nonlocal most
        key = len(held) + 1
        held.add(key)
        most = max(most, len(held))
        return key

    module = test_padding_oracle
    monkeypatch.setattr(module, "require_operational_aes_keygen", lambda _rs: None)
    monkeypatch.setattr(module, "gen_aes_key_or_xfail", generate)
    monkeypatch.setattr(module, "input_random_bytes", lambda *_a, **_k: (bytes(16), False))
    monkeypatch.setattr(module, "encrypt_single", lambda *_a, **_k: bytes(48))
    monkeypatch.setattr(
        module, "_decrypt_result_or_error", lambda *_a, **_k: (None, "CKR_ENCRYPTED_DATA_INVALID")
    )
    monkeypatch.setattr(module, "destroy_quietly", lambda _raw, _sh, key: held.discard(key))
    session = SimpleNamespace(
        raw=None, sh=1, has_mechanism=lambda _name: True, has_mechanism_flag=lambda *_a: True
    )
    module.TestAESPaddingOracle().test_cbc_pad_all_last_block_positions(session)
    assert (most, held) == (1, set())
