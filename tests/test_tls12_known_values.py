"""The TLS MAC and TLS KDF tests compare the bytes, not only that there are some."""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.testcases import test_tls12 as tls
from tests.test_unnamed_refusals import outcome

SESSION = SimpleNamespace(raw=object(), sh=1, has_mechanism=lambda _name: True)
MAC = tls.TestTLS12Mac()
KDF = tls.TestTLS12KDF()


@pytest.fixture(autouse=True)
def _module(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    for name in ("_create_generic_secret", "_create_tls_pms", "derive_key"):
        monkeypatch.setattr(tls, name, lambda *_a, **_k: 5)
    monkeypatch.setattr(tls, "destroy_quietly", lambda *_a: None)
    classification.clear()
    yield
    classification.clear()


def prf(secret: bytes, seed: bytes, size: int) -> bytes:
    """P_SHA256 of RFC 5246 section 5, written once more."""
    out, step = b"", seed
    while len(out) < size:
        step = hmac.digest(secret, step, hashlib.sha256)
        out += hmac.digest(secret, step + seed, hashlib.sha256)
    return out[:size]


@pytest.mark.parametrize("test", [MAC.test_tls12_mac, MAC.test_tls_mac])
def test_the_mac_has_the_right_bytes_and_the_length_asked_for(
    monkeypatch: pytest.MonkeyPatch, test: Any
) -> None:
    right = prf(bytes(range(32)), b"server finished" + b"TLS record data", 32)

    def judged(mac: bytes) -> str:
        monkeypatch.setattr(tls, "sign_single", lambda *_a, **_k: mac)
        return outcome(lambda: test(SESSION))

    assert judged(right) == "pass"
    assert judged(right[:12]) == "fail"
    assert judged(bytes(32)) == "fail"


def test_the_key_of_the_tls_kdf_has_the_right_bytes(monkeypatch: pytest.MonkeyPatch) -> None:
    seed = b"key expansion" + tls._CLIENT_RANDOM + tls._SERVER_RANDOM
    right = prf(tls._PRE_MASTER_SECRET, seed, 32)

    def judged(value: bytes) -> str:
        monkeypatch.setattr(tls, "_read_provider_attribute", lambda *_a, **_k: value)
        return outcome(lambda: KDF.test_tls_kdf(SESSION))

    assert judged(right) == "pass"
    assert judged(right[:31] + b"\x00") == "fail"
    assert judged(right[:12]) == "fail"
