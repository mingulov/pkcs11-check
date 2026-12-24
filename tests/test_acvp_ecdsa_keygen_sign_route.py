"""ECDSA key generation is tested with CKM_ECDSA when CKM_ECDSA_SHA256 is missing."""

from __future__ import annotations

import hashlib
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.raw import types_std as ck
from tests._skip_assert import assert_skips

acvp = pytest.importorskip("pkcs11_check.testcases.acvp.test_acvp_ecdsa")

VECTOR = {"curve": "P-256", "ec_params": b"oid", "ec_curve_name": "secp256r1"}


def _run(monkeypatch: pytest.MonkeyPatch, *mechanisms: str) -> list[tuple[int, bytes]]:
    signed: list[tuple[int, bytes]] = []

    def sign(_raw: Any, _sh: int, _key: int, mechanism: int, data: bytes) -> bytes:
        signed.append((int(mechanism), data))
        return b"\x01" * 64

    def verify(_rs: Any, *, mechanism: int, data: bytes, **_kwargs: Any) -> None:
        assert signed == [(int(mechanism), data)]

    monkeypatch.setattr(acvp, "require_keygen_key_size", lambda *_a, **_k: None)
    monkeypatch.setattr(acvp, "skip_duplicate_pkcs11_input", lambda *_a: None)
    monkeypatch.setattr(acvp, "gen_ec_keypair", lambda *_a, **_k: (1, 2))
    monkeypatch.setattr(acvp, "sign_single", sign)
    monkeypatch.setattr(acvp, "verify_roundtrip", verify)
    monkeypatch.setattr(acvp, "destroy_quietly", lambda *_a: None)
    rs = SimpleNamespace(raw=None, sh=1, has_mechanism=lambda name: name in mechanisms)
    acvp.TestEcdsaKeyGen().test_ecdsa_keygen(rs, "vector", VECTOR)
    return signed


def test_the_hashing_mechanism_signs_the_message(monkeypatch: pytest.MonkeyPatch) -> None:
    signed = _run(monkeypatch, "EC_KEY_PAIR_GEN", "ECDSA_SHA256", "ECDSA")
    assert signed == [(int(ck.CKM_ECDSA_SHA256), b"ACVP keygen test")]


def test_plain_ecdsa_signs_the_digest_instead(monkeypatch: pytest.MonkeyPatch) -> None:
    signed = _run(monkeypatch, "EC_KEY_PAIR_GEN", "ECDSA")
    assert signed == [(int(ck.CKM_ECDSA), hashlib.sha256(b"ACVP keygen test").digest())]


def test_no_signing_mechanism_is_named(monkeypatch: pytest.MonkeyPatch) -> None:
    assert_skips(_run, monkeypatch, "EC_KEY_PAIR_GEN", match="CKM_ECDSA")
