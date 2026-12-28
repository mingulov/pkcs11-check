"""Whether generated domain parameters are prime, and whether the generator belongs to them."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE
from pkcs11_check.testcases._domain_parameters import check_generated_parameters, is_prime
from pkcs11_check.testcases.test_x942_dh import X942_GEN, X942_PRIME_2048, X942_SUBPRIME

#: The group of RFC 5114 with 2048 and 256 bits.
_P, _Q, _G = (int.from_bytes(value, "big") for value in (X942_PRIME_2048, X942_SUBPRIME, X942_GEN))


@pytest.fixture(autouse=True)
def _nothing_left() -> Iterator[None]:
    classification.clear()
    yield
    classification.clear()


def _bytes(number: int) -> bytes:
    return number.to_bytes((number.bit_length() + 7) // 8 or 1, "big")


def test_is_prime() -> None:
    small = [number for number in range(400) if is_prime(number)]
    assert small[:10] == [2, 3, 5, 7, 11, 13, 17, 19, 23, 29] and len(small) == 78
    assert is_prime(_P) and is_prime(_Q) and is_prime(2**521 - 1)
    # Carmichael numbers, a strong pseudoprime to the bases 2 to 37, and products of two primes.
    for composite in (561, 41041, 825265, 318665857834031151167461, _P * _Q, _Q * _Q):
        assert not is_prime(composite)


@pytest.mark.parametrize(
    ("changed", "text"),
    [
        ({}, None),
        ({"prime": _P ^ 2}, "CKA_PRIME is not prime"),
        ({"subprime": _Q ^ 2}, "CKA_SUBPRIME is not prime"),
        ({"subprime": 2**521 - 1}, "CKA_SUBPRIME does not divide CKA_PRIME - 1"),
        ({"base": 1}, "CKA_BASE is not between 2 and CKA_PRIME - 2"),
        ({"base": _P - 1}, "CKA_BASE is not between 2 and CKA_PRIME - 2"),
        ({"base": _G ^ 2}, "CKA_BASE has another order than CKA_SUBPRIME"),
        ({"prime": MISSING_ATTRIBUTE, "base": 1}, None),
        ({"subprime": MISSING_ATTRIBUTE, "base": _G ^ 2}, None),
    ],
)
def test_parameters_of_dsa(changed: dict[str, Any], text: str | None) -> None:
    given = {"prime": _P, "base": _G, "subprime": _Q, **changed}
    packed = {key: _bytes(value) if type(value) is int else value for key, value in given.items()}

    def check() -> None:
        check_generated_parameters("CKM_DSA_PARAMETER_GEN", **packed)

    if text is None:
        check()
        assert classification.get_records() == []
        return
    with pytest.raises(pytest.fail.Exception, match=text):
        check()
    (record,) = classification.get_records()
    assert (record.reason, record.kind) == ("wrong_result", "crypto")
    assert (record.operation, record.mechanism) == ("C_GenerateKey", "CKM_DSA_PARAMETER_GEN")


def test_parameters_of_dh_have_no_subprime() -> None:
    name = "CKM_DH_PKCS_PARAMETER_GEN"
    check_generated_parameters(name, _bytes(_P), _bytes(2))
    with pytest.raises(pytest.fail.Exception, match="not prime"):
        check_generated_parameters(name, _bytes(_P ^ 2), _bytes(2))
