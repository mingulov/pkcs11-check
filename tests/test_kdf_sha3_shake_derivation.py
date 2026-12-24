"""Regression tests for SHA3/SHAKE key-derivation parameter templates."""

from __future__ import annotations

import hashlib
import hmac
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_SIGN,
    CKA_VALUE,
    CKA_VALUE_LEN,
    CKM_SHA3_224_KEY_DERIVE,
    CKM_SHAKE_128_KEY_DERIVE,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases import test_kdf

_BASE = b"SHA3/SHAKE derive base key material!"


def _session() -> SimpleNamespace:
    return SimpleNamespace(raw=object(), sh=1, has_mechanism=lambda _name: True)


def test_a_derived_key_that_is_not_the_hash_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(test_kdf, "_import_generic_secret", lambda *_a, **_k: 1)
    monkeypatch.setattr(test_kdf, "derive_key", lambda *_a, **_k: 2)
    monkeypatch.setattr(test_kdf, "destroy_quietly", lambda *_a: None)
    run = test_kdf.TestSHA3ShakeKeyDerive().test_derive_produces_key
    for name, right in (
        ("SHA3_224_KEY_DERIVE", hashlib.sha3_224(_BASE).digest()),
        ("SHA3_512_KEY_DERIVE", hashlib.sha3_512(_BASE).digest()),
        ("SHAKE_128_KEY_DERIVE", hashlib.shake_128(_BASE).digest(32)),
        ("SHAKE_256_KEY_DERIVE", hashlib.shake_256(_BASE).digest(32)),
    ):
        mechanism = dict(test_kdf._SHA3_SHAKE_DERIVE_MECHS)[name]
        monkeypatch.setattr(test_kdf, "read_attributes", lambda *_a, v=right: {CKA_VALUE: v})
        run(_session(), name, mechanism)
        wrong = right[:-1] + bytes([right[-1] ^ 1])
        monkeypatch.setattr(test_kdf, "read_attributes", lambda *_a, v=wrong: {CKA_VALUE: v})
        with pytest.raises(pytest.fail.Exception, match="does not match known answer"):
            run(_session(), name, mechanism)


@pytest.mark.parametrize(
    "name", ["SHA3_224_KEY_DERIVE", "SHA3_256_KEY_DERIVE", "SHAKE_256_KEY_DERIVE"]
)
def test_a_wrong_key_that_cannot_be_read_fails_by_its_mac(
    monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    hash_name = "sha224" if name.startswith("SHA3_224") else "sha256"  # not longer than the key
    right = {
        "SHA3_224_KEY_DERIVE": hashlib.sha3_224(_BASE).digest(),
        "SHA3_256_KEY_DERIVE": hashlib.sha3_256(_BASE).digest(),
        "SHAKE_256_KEY_DERIVE": hashlib.shake_256(_BASE).digest(32),
    }[name]
    derived: list[dict[Any, Any]] = []
    destroyed: list[int] = []

    def derive(*_a: Any, attrs: dict[Any, Any], **_k: Any) -> int:
        derived.append(attrs)
        return len(derived) + 1

    monkeypatch.setattr(test_kdf, "_import_generic_secret", lambda *_a, **_k: 1)
    monkeypatch.setattr(test_kdf, "derive_key", derive)
    monkeypatch.setattr(test_kdf, "destroy_quietly", lambda _r, _s, key: destroyed.append(key))
    monkeypatch.setattr(test_kdf, "read_attributes", lambda *_a: {})
    run = test_kdf.TestSHA3ShakeKeyDerive().test_derive_produces_key
    mechanism = dict(test_kdf._SHA3_SHAKE_DERIVE_MECHS)[name]
    for key, fails in ((right, False), (right[:-1] + b"?", True)):
        derived.clear()
        destroyed.clear()
        monkeypatch.setattr(
            test_kdf, "sign_single", lambda *a, k=key: hmac.digest(k, a[4], hash_name)
        )
        if fails:
            with pytest.raises(pytest.fail.Exception, match="does not match known answer"):
                run(_session(), name, mechanism)
        else:
            run(_session(), name, mechanism)
        assert [bool(attrs.get(CKA_SIGN)) for attrs in derived] == [False, True]
        assert sorted(destroyed) == [1, 2, 3]


def test_sha3_224_key_derive_uses_no_params_and_digest_output_length(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[dict[str, Any]] = []
    value = hashlib.sha3_224(_BASE).digest()

    def _derive_key(*_args: Any, **kwargs: Any) -> int:
        calls.append(kwargs)
        assert kwargs["mech_param"] is None
        assert kwargs["attrs"][int(CKA_VALUE_LEN)] == 28
        return 2

    monkeypatch.setattr(test_kdf, "_import_generic_secret", lambda *_args, **_kwargs: 1)
    monkeypatch.setattr(test_kdf, "derive_key", _derive_key)
    monkeypatch.setattr(test_kdf, "read_attributes", lambda *_args: {CKA_VALUE: value})
    monkeypatch.setattr(test_kdf, "destroy_quietly", lambda *_args: None)

    test_kdf.TestSHA3ShakeKeyDerive().test_derive_produces_key(
        _session(),
        "SHA3_224_KEY_DERIVE",
        int(CKM_SHA3_224_KEY_DERIVE),
    )

    assert len(calls) == 1


def test_shake_key_derive_uses_no_string_data_params(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    params: list[Any] = []

    def _derive_key(*_args: Any, **kwargs: Any) -> int:
        params.append(kwargs["mech_param"])
        return len(params) + 1

    monkeypatch.setattr(test_kdf, "_import_generic_secret", lambda *_args, **_kwargs: 1)
    monkeypatch.setattr(test_kdf, "derive_key", _derive_key)
    monkeypatch.setattr(test_kdf, "read_attributes", lambda *_args: {CKA_VALUE: b"x" * 16})
    monkeypatch.setattr(test_kdf, "destroy_quietly", lambda *_args: None)

    test_kdf.TestSHA3ShakeKeyDerive().test_derive_deterministic(
        _session(),
        "SHAKE_128_KEY_DERIVE",
        int(CKM_SHAKE_128_KEY_DERIVE),
    )

    assert params == [None, None]


def test_sha3_key_derive_runtime_reject_is_xfail(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _derive_key(*_args: Any, **_kwargs: Any) -> int:
        raise CkrAssertionError(
            "Unexpected CK_RV CKR_TEMPLATE_INCONSISTENT",
            int(CKR_TEMPLATE_INCONSISTENT),
        )

    monkeypatch.setattr(test_kdf, "_import_generic_secret", lambda *_args, **_kwargs: 1)
    monkeypatch.setattr(test_kdf, "derive_key", _derive_key)
    monkeypatch.setattr(test_kdf, "destroy_quietly", lambda *_args: None)

    with pytest.raises(pytest.xfail.Exception, match="SHA3_224_KEY_DERIVE derivation"):
        test_kdf.TestSHA3ShakeKeyDerive().test_derive_produces_key(
            _session(),
            "SHA3_224_KEY_DERIVE",
            int(CKM_SHA3_224_KEY_DERIVE),
        )
