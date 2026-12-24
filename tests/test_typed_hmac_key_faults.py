"""An error of the module at the import of a typed HMAC key is reported once."""

from __future__ import annotations

from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKK_GENERIC_SECRET,
    CKK_SHA256_HMAC,
    CKM_SHA256_HMAC,
    CKR_DEVICE_ERROR,
    CKR_KEY_SIZE_RANGE,
)
from pkcs11_check.testcases import _typed_key, test_multipart_streaming
from pkcs11_check.testcases.ckr import test_ckr_verify
from pkcs11_check.testcases.wycheproof import test_wycheproof, test_wycheproof_hmac

_VEC = {
    "tcId": 1,
    "key": "00" * 32,
    "msg": "00",
    "tag": "ff" * 32,
    "result": "invalid",
    "flags": [],
    "_group": {"tagSize": 256},
    "_key_type": CKK_SHA256_HMAC,
    "_fallback_type": CKK_GENERIC_SECRET,
}


@pytest.fixture(autouse=True)
def _fresh() -> Iterator[None]:
    _typed_key.reset_typed_key_faults()
    classification.clear()
    yield
    _typed_key.reset_typed_key_faults()
    classification.clear()


def _use(monkeypatch: pytest.MonkeyPatch, code: int) -> tuple[Any, list[int]]:
    verified: list[int] = []

    def create(key_type: int) -> int:
        if key_type == CKK_SHA256_HMAC:
            raise CkrAssertionError("refused", code, "C_CreateObject")
        return 7

    def verify(*_a: Any, **_k: Any) -> bool:
        verified.append(1)
        return False

    monkeypatch.setattr(test_wycheproof, "provision_secret_key", lambda *a, **_k: create(a[2]))
    for module in (test_wycheproof_hmac, test_ckr_verify):
        monkeypatch.setattr(module, "import_secret_key", lambda *a, **_k: create(a[2]))
    monkeypatch.setattr(
        test_multipart_streaming, "create_object", lambda _r, _s, t: create(list(t.values())[1])
    )
    for module in (test_wycheproof, test_wycheproof_hmac):
        monkeypatch.setattr(module, "verify_single", verify)
        monkeypatch.setattr(module, "destroy_quietly", lambda *_a: None)
    session = SimpleNamespace(raw=object(), sh=1, has_mechanism=lambda _name: True)
    return session, verified


def _generic(rs: Any) -> None:
    test_wycheproof.TestHMACSHA256Wycheproof().test_hmac_sha256(rs, None, dict(_VEC))


def _all_hashes(rs: Any) -> None:
    vec = next((v for _n, v in test_wycheproof_hmac._ALL_HMAC_VECTORS if v["_mechanism"]), None)
    if vec is None:
        pytest.skip("the vectors are not there")
    test_wycheproof_hmac.test_hmac_wycheproof(rs, "x", {**vec, **_VEC})


@pytest.mark.parametrize("vector", [_generic, _all_hashes])
def test_vectors(monkeypatch: pytest.MonkeyPatch, vector: Any) -> None:
    rs, verified = _use(monkeypatch, int(CKR_DEVICE_ERROR))
    with pytest.raises(pytest.xfail.Exception, match="CKR_DEVICE_ERROR"):
        vector(rs)
    assert len(verified) == 1, "the vector ran with the other key type"
    vector(rs)
    assert len(verified) == 2
    assert len(classification.get_records()) == 1


@pytest.mark.parametrize("vector", [_generic, _all_hashes])
def test_a_refusal_of_the_type_is_no_finding(monkeypatch: pytest.MonkeyPatch, vector: Any) -> None:
    rs, verified = _use(monkeypatch, int(CKR_KEY_SIZE_RANGE))
    vector(rs)
    assert verified
    assert not classification.get_records()


def test_an_undefined_code_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    rs, _ = _use(monkeypatch, 0x1234)
    with pytest.raises(pytest.fail.Exception):
        _generic(rs)
    _generic(rs)


def test_helpers_of_other_tests(monkeypatch: pytest.MonkeyPatch) -> None:
    rs, _ = _use(monkeypatch, int(CKR_DEVICE_ERROR))
    mac = next(m for m in test_ckr_verify._MACS if m.mechanism == CKM_SHA256_HMAC)
    for load in (
        lambda: test_multipart_streaming._import_hmac_key(rs, bytes(32)),
        lambda: test_ckr_verify._import_mac_key(rs, mac),
    ):
        _typed_key.reset_typed_key_faults()
        with pytest.raises(pytest.xfail.Exception, match="CKR_DEVICE_ERROR"):
            load()
        assert load()[0] == 7
