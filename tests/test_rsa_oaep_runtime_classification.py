"""Regression tests for RSA-OAEP runtime-result classification."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import CKR_ARGUMENTS_BAD, CKR_ENCRYPTED_DATA_INVALID, CKR_OK
from pkcs11_check.testcases import _oaep, test_rsa_oaep


def test_oaep_hash_combo_runtime_reject_is_xfail(monkeypatch: pytest.MonkeyPatch) -> None:
    """Advertised RSA-OAEP hash/MGF parameter rejects are visible xfail findings."""

    def _reject_oaep_params(*_args: Any, **_kwargs: Any) -> bytes:
        raise CkrAssertionError("Unexpected CK_RV CKR_ARGUMENTS_BAD", int(CKR_ARGUMENTS_BAD))

    monkeypatch.setattr(test_rsa_oaep, "gen_rsa_keypair_or_xfail", lambda *_args, **_kwargs: (1, 2))
    monkeypatch.setattr(test_rsa_oaep, "encrypt_single", _reject_oaep_params)
    monkeypatch.setattr(test_rsa_oaep, "destroy_quietly", lambda *_args: None)

    rs = SimpleNamespace(raw=object(), sh=1, has_mechanism_flag=lambda *_a: True)

    with pytest.raises(pytest.xfail.Exception, match="advertised RSA-OAEP parameters"):
        test_rsa_oaep.TestRSAOAEPHashCombos().test_oaep_sha384_roundtrip(rs)


@pytest.mark.parametrize("output", [b"wrong key test", b"other data", b""])
def test_a_decryption_with_the_wrong_key_that_succeeds_is_a_failure(
    monkeypatch: pytest.MonkeyPatch, output: bytes
) -> None:
    with pytest.raises(pytest.fail.Exception, match="wrong key returned CKR_OK"):
        _decrypt_with_wrong_key(monkeypatch, int(CKR_OK), output)
    (record,) = classification.get_records()
    assert (record.reason, record.kind) == ("accepted_invalid", "crypto")
    assert ("the plaintext" in str(record.summary)) == (output == b"wrong key test")
    classification.clear()


def test_a_decryption_with_the_wrong_key_that_is_refused_passes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _decrypt_with_wrong_key(monkeypatch, int(CKR_ENCRYPTED_DATA_INVALID), b"")
    assert classification.get_records() == []


def _decrypt_with_wrong_key(monkeypatch: pytest.MonkeyPatch, rv: int, output: bytes) -> None:
    classification.clear()
    keys = iter([(1, 2), (3, 4)])
    monkeypatch.setattr(test_rsa_oaep, "gen_rsa_keypair_or_xfail", lambda *_a, **_k: next(keys))
    monkeypatch.setattr(_oaep, "encrypt_single", lambda *_a, **_k: b"\x01" * 256)
    monkeypatch.setattr(test_rsa_oaep, "destroy_quietly", lambda *_a: None)

    def decrypt(_session: int, _data: Any, _size: int, out: Any, length: Any) -> int:
        out[: len(output)] = output
        length._obj.value = len(output)
        return rv

    raw = SimpleNamespace(C_DecryptInit=lambda *_a: int(CKR_OK), C_Decrypt=decrypt)
    rs = SimpleNamespace(raw=raw, sh=1, has_mechanism_flag=lambda *_a: True)
    test_rsa_oaep.TestRSAOAEPCrossVerify().test_wrong_key_decrypt_fails(rs)
