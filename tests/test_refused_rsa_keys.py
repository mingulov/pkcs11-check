"""One refused RSA key says nothing about the other keys of its size.

A module may take only public exponents from 65537 on (FIPS 186-5, A.1.1), and a few vectors have
the exponent 3. The tests remember a refused key, so that they do not ask for each vector.
"""

from __future__ import annotations

from collections import Counter
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import CKR_ATTRIBUTE_VALUE_INVALID
from pkcs11_check.testcases.wycheproof import test_wycheproof_rsa as rsa
from pkcs11_check.testcases.wycheproof import test_wycheproof_rsa_oaep as rsa_oaep

_NO_VECTORS = "Wycheproof vectors not available (run `pkcs11-check fetch-data wycheproof`)"


def _session() -> SimpleNamespace:
    return SimpleNamespace(raw=object(), sh=1, has_mechanism=lambda _name: True)


class _Module:
    """Takes the keys that ``takes`` likes, and remembers how many were asked for."""

    def __init__(self, takes: Any) -> None:
        self.takes = takes
        self.asked: Counter[tuple[int, int]] = Counter()

    def __call__(self, *_args: Any, n: bytes, e: bytes, **key: Any) -> int:
        exponent = int.from_bytes(e, "big")
        self.asked[len(n) * 8, exponent] += 1
        if self.takes(exponent, key):
            return 7
        raise CkrAssertionError(
            "C_CreateObject: Unexpected CK_RV CKR_ATTRIBUTE_VALUE_INVALID",
            int(CKR_ATTRIBUTE_VALUE_INVALID),
            operation="C_CreateObject",
        )


def _verdicts(test: Any, rows: list[tuple[str, dict[str, Any]]], *between: Any) -> Counter[str]:
    verdicts: Counter[str] = Counter()
    for vec_id, vec in rows:
        try:
            test(_session(), *between, vec_id, vec)
        except pytest.skip.Exception:
            verdicts["skipped"] += 1
        except pytest.xfail.Exception as exc:
            verdicts[str(exc)] += 1
        else:
            verdicts["passed"] += 1
    return verdicts


def test_a_refused_exponent_does_not_switch_off_the_size(monkeypatch: pytest.MonkeyPatch) -> None:
    rows = [row for row in rsa._ALL_RSA_VECTORS if not row[1].get("_pkcs11_duplicate_of")]
    if not rows:
        pytest.skip(_NO_VECTORS)
    module = _Module(lambda exponent, _key: exponent >= 65537)
    monkeypatch.setattr(rsa, "_REFUSED_RSA_KEYS", {})
    monkeypatch.setattr(rsa, "import_rsa_public_key_negotiated", module)
    monkeypatch.setattr(rsa, "verify_single", lambda *_a, **_k: False)
    monkeypatch.setattr(rsa, "destroy_quietly", lambda *_a: None)
    monkeypatch.setattr(rsa, "get_session_info", lambda *_a: None)
    rows = [row for row in rows if row[1]["result"] == "invalid" or _exponent(row[1]) == 3]
    small = sum(_exponent(vec) == 3 for _id, vec in rows)
    assert small

    verdicts = _verdicts(rsa.test_rsa_wycheproof, rows)

    assert verdicts["passed"] == len(rows) - small
    refused = {text: count for text, count in verdicts.items() if text != "passed"}
    assert sum(refused.values()) == small
    assert all("exponent 3" in text for text in refused)
    # Each refused kind of key was asked for once, and the others for each vector.
    assert all(count == 1 for (_bits, exponent), count in module.asked.items() if exponent == 3)


def _exponent(vec: dict[str, Any]) -> int:
    group = vec["_group"]
    return int(group.get("publicKey", group.get("privateKey"))["publicExponent"], 16)


def test_a_refused_key_with_three_primes_does_not_switch_off_the_size(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    if not rsa_oaep._ALL_OAEP_VECTORS:
        pytest.skip(_NO_VECTORS)
    module = _Module(lambda _exponent, key: "pkcs8" not in key)
    remembered: dict[Any, Any] = {}
    monkeypatch.setattr(rsa_oaep, "_REFUSED_RSA_KEYS", remembered)
    monkeypatch.setattr(rsa_oaep, "provision_rsa_private_key", module)
    monkeypatch.setattr(rsa_oaep, "decrypt_single", _not_judged)
    monkeypatch.setattr(rsa_oaep, "destroy_quietly", lambda *_a: None)
    rows = [row for row in rsa_oaep._ALL_OAEP_VECTORS if not row[1].get("_pkcs11_duplicate_of")]
    three = [row for row in rows if row[1]["_file"].startswith("rsa_three_primes_oaep_2048")][:2]
    two = [row for row in rows if row[1]["_file"].startswith("rsa_oaep_2048")][:3]
    assert three and two

    first = _verdicts(rsa_oaep.test_rsa_oaep, three, None)
    assert len(first) == len(three) and len(remembered) == 1
    asked = sum(module.asked.values())
    _verdicts(rsa_oaep.test_rsa_oaep, two, None)
    assert sum(module.asked.values()) == asked + len(two)


def _not_judged(*_args: Any, **_kwargs: Any) -> bytes:
    pytest.skip("not judged here")
