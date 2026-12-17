"""S046: hash/SHAKE/SHA3/HMAC projected dicts keep _source/_vector_id."""

from __future__ import annotations

from typing import Any

import pytest

import pkcs11_check.testcases.acvp.test_acvp_hash as hash_mod
import pkcs11_check.testcases.acvp.test_acvp_hmac as hmac_mod
import pkcs11_check.testcases.acvp.test_acvp_sha3 as sha3_mod


def _vec(alg: str, inp: dict[str, Any], exp: dict[str, Any]) -> dict[str, Any]:
    return {
        "input": inp,
        "expected": exp,
        "algorithm": alg,
        "_source": f"acvp:{alg}",
        "_vector_id": f"tcId={inp.get('tcId')}",
    }


def test_hash_vectors_carry_labels(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake(alg: str) -> list[dict[str, Any]]:
        return [
            _vec(
                alg,
                {"tcId": 7, "msg": "6162", "len": 16},
                {"md": "00" * hash_mod._ALG_MAP[alg][2]},
            )
        ]

    monkeypatch.setattr(hash_mod, "load_acvp_vectors", fake)
    out = hash_mod._load_hash_vectors()
    assert out
    assert out[0][1]["_source"] == f"acvp:{next(iter(hash_mod._ALG_MAP))}"
    assert out[0][1]["_vector_id"] == "tcId=7"


def test_shake_vectors_carry_labels(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake(alg: str) -> list[dict[str, Any]]:
        return [
            _vec(
                alg,
                {"tcId": 9, "msg": "6162", "len": 16, "outLen": 32},
                {"md": "00" * 4},
            )
        ]

    monkeypatch.setattr(hash_mod, "load_acvp_vectors", fake)
    out = hash_mod._load_shake_vectors()
    assert out
    assert out[0][1]["_source"] == f"acvp:{next(iter(hash_mod._SHAKE_ALG_MAP))}"
    assert out[0][1]["_vector_id"] == "tcId=9"


def test_sha3_vectors_carry_labels(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake(alg: str) -> list[dict[str, Any]]:
        return [
            _vec(
                alg,
                {"tcId": 3, "msg": "6162", "len": 16},
                {"md": "00" * sha3_mod._ALG_TO_MECH[alg][2]},
            )
        ]

    monkeypatch.setattr(sha3_mod, "load_acvp_vectors", fake)
    out = sha3_mod._load_sha3_vectors()
    assert out
    assert out[0][1]["_source"] == f"acvp:{next(iter(sha3_mod._ALG_TO_MECH))}"
    assert out[0][1]["_vector_id"] == "tcId=3"


def test_hmac_vectors_carry_labels(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake(alg: str) -> list[dict[str, Any]]:
        return [
            _vec(
                alg,
                {
                    "tcId": 5,
                    "msg": "6162",
                    "msgLen": 16,
                    "key": "6b6579",
                    "keyLen": 24,
                    "macLen": 32,
                },
                {"mac": "00000000"},
            )
        ]

    monkeypatch.setattr(hmac_mod, "load_acvp_vectors", fake)
    out = hmac_mod._load_hmac_vectors()
    assert out
    assert out[0][1]["_vector_id"] == "tcId=5"
    assert out[0][1]["_source"].startswith("acvp:")
