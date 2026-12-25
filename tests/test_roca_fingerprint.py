"""The search for RSA keys of the ROCA generator (CVE-2017-15361) knows their real structure.

A prime of that generator is ``k * M + (65537 ** a mod M)`` with M the product of the first
primes, so the modulus is a power of 65537 modulo each of them.
"""

from __future__ import annotations

import random
from math import prod
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812 - existing classification convention
from pkcs11_check.raw.types_std import CKA_MODULUS
from pkcs11_check.testcases.security import test_cve_regression as cve

NO_SKIP_OR_XFAIL = True

_SMALL = [p for p in range(2, 800) if all(p % q for q in range(2, int(p**0.5) + 1))]


def _is_prime(n: int, rng: random.Random) -> bool:
    if any(n % p == 0 for p in _SMALL):
        return False
    odd, twos = n - 1, 0
    while odd % 2 == 0:
        odd, twos = odd // 2, twos + 1
    for _ in range(12):
        x = pow(rng.randrange(2, n - 1), odd, n)
        if x in (1, n - 1):
            continue
        for _ in range(twos - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def _roca_modulus(bits: int, primes_in_m: int, seed: int) -> int:
    """A modulus of two primes with the structure of the flawed generator."""
    rng = random.Random(seed)
    m = prod(_SMALL[:primes_in_m])
    half = bits // 2
    found: list[int] = []
    while len(found) < 2:
        k = rng.randrange((3 << (half - 2)) // m, (1 << half) // m)
        candidate = k * m + pow(65537, rng.randrange(1, 1 << 60), m)
        if candidate.bit_length() == half and _is_prime(candidate, rng):
            found.append(candidate)
    return found[0] * found[1]


def _ordinary_modulus(bits: int, seed: int) -> int:
    rng = random.Random(seed)
    found: list[int] = []
    while len(found) < 2:
        candidate = rng.getrandbits(bits // 2) | (3 << (bits // 2 - 2)) | 1
        if _is_prime(candidate, rng):
            found.append(candidate)
    return found[0] * found[1]


#: Size of the key and how many primes the generator multiplies for it.
_SIZES = ((512, 39), (1024, 71), (2048, 126))


@pytest.mark.parametrize(("bits", "primes_in_m"), _SIZES)
def test_every_key_of_the_flawed_generator_is_found(bits: int, primes_in_m: int) -> None:
    for seed in range(3):
        n = _roca_modulus(bits, primes_in_m, seed)
        assert n.bit_length() == bits
        assert cve.has_roca_fingerprint(n)


@pytest.mark.parametrize("bits", [512, 1024, 2048])
def test_an_ordinary_key_is_not_found(bits: int) -> None:
    assert not any(cve.has_roca_fingerprint(_ordinary_modulus(bits, seed)) for seed in range(3))


def test_one_prime_that_does_not_fit_clears_the_key() -> None:
    """All primes count: a good key fits many of them by chance, but not all."""
    n = _roca_modulus(512, 39, 1)
    others = prod(p for p in _SMALL if p <= 167 and p != 157)
    powers = {pow(65537, i, 157) for i in range(157)}
    no_power = next(r for r in range(1, 157) if r not in powers)
    # Changes the remainder modulo 157 and of no other prime.
    changed = next(n + i * others for i in range(157) if (n + i * others) % 157 == no_power)
    assert cve.has_roca_fingerprint(n)
    assert not cve.has_roca_fingerprint(changed)


def _run(monkeypatch: pytest.MonkeyPatch, modulus: int) -> None:
    value = modulus.to_bytes((modulus.bit_length() + 7) // 8, "big")
    monkeypatch.setattr(cve, "_gen_cve_rsa_keypair_or_xfail", lambda *_a, **_k: (601, 602))
    monkeypatch.setattr(cve, "read_attributes", lambda *_a, **_k: {CKA_MODULUS: value})
    monkeypatch.setattr(cve, "destroy_quietly", lambda *_a: None)
    rs: Any = SimpleNamespace(raw=None, sh=1)
    cve.TestROCAFingerprint().test_rsa_modulus_not_roca(rs)


def test_the_test_fails_for_a_flawed_key_and_passes_for_an_ordinary_one(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    C.clear()
    _run(monkeypatch, _ordinary_modulus(2048, 7))
    assert C.get_records() == []
    with pytest.raises(pytest.fail.Exception, match="ROCA"):
        _run(monkeypatch, _roca_modulus(2048, 126, 7))
    record = C.get_records()[-1]
    assert (record.reason, record.kind) == ("wrong_result", "crypto")
    C.clear()
