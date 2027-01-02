"""Generated domain parameters of DH and DSA: are they what the mathematics needs?

Key pairs of a composite "prime" still agree with each other, so no other test sees it.
"""

from __future__ import annotations

from typing import Any

import pytest

from pkcs11_check.classification import fail_as
from pkcs11_check.core.time_factor import stretched
from pkcs11_check.raw.types_std import (
    CKM_DH_PKCS_PARAMETER_GEN,
    CKM_DSA_PARAMETER_GEN,
    CKM_DSA_PROBABILISTIC_PARAMETER_GEN,
    CKM_DSA_SHAWE_TAYLOR_PARAMETER_GEN,
    CKM_X9_42_DH_PARAMETER_GEN,
)

_SEARCH_A_PRIME = (
    CKM_DSA_PARAMETER_GEN,
    CKM_DSA_PROBABILISTIC_PARAMETER_GEN,
    CKM_DSA_SHAWE_TAYLOR_PARAMETER_GEN,
    CKM_DH_PKCS_PARAMETER_GEN,
    CKM_X9_42_DH_PARAMETER_GEN,
)

_SMALL_PRIMES = tuple(n for n in range(2, 150) if all(n % d for d in range(2, n)))


def prime_search_limit() -> int:
    """Seconds for a test that lets the module search a safe prime.

    The time is random: 1 to 50 seconds for 2048 bits in software on one machine, and more than 180
    when that machine was busy. This is no constant, because the plugin imports this file, and it
    does that once for all copies of a prepared process.
    """
    return stretched(900)


def with_time_to_search(entries: list[Any]) -> list[Any]:
    """``entries`` for a test that generates: one that searches a prime gets the time for it."""
    limit = pytest.mark.timeout(prime_search_limit())
    return [
        pytest.param(each, marks=limit) if each.mech_id in _SEARCH_A_PRIME else each
        for each in entries
    ]


def is_prime(number: int) -> bool:
    """Whether ``number`` passes the test of Miller and Rabin for the primes below 150.

    The number comes from a generator and not from somebody who builds one against these bases.
    """
    if number < 2:
        return False
    for small in _SMALL_PRIMES:
        if number % small == 0:
            return number == small
    odd, twos = number - 1, 0
    while odd % 2 == 0:
        odd, twos = odd // 2, twos + 1
    for base in _SMALL_PRIMES:
        power = pow(base, odd, number)
        if power in (1, number - 1):
            continue
        for _again in range(twos - 1):
            power = power * power % number
            if power == number - 1:
                break
        else:
            return False
    return True


def _what_is_wrong(prime: int, base: int | None, subprime: int | None) -> str | None:
    if not is_prime(prime):
        return "CKA_PRIME is not prime"
    if subprime is not None:
        if not is_prime(subprime):
            return "CKA_SUBPRIME is not prime"
        if (prime - 1) % subprime:
            return "CKA_SUBPRIME does not divide CKA_PRIME - 1"
    if base is not None:
        if not 2 <= base <= prime - 2:
            return "CKA_BASE is not between 2 and CKA_PRIME - 2"
        if subprime is not None and pow(base, subprime, prime) != 1:
            return "CKA_BASE has another order than CKA_SUBPRIME"
    return None


def check_generated_parameters(
    mechanism: str, prime: Any, base: Any = None, subprime: Any = None
) -> None:
    """Fail if the parameters that C_GenerateKey made with ``mechanism`` cannot be used.

    What the module does not give, or not as bytes, is judged where it is read.
    """
    p, g, q = (
        int.from_bytes(value, "big") if isinstance(value, bytes) else None
        for value in (prime, base, subprime)
    )
    if p is None or (wrong := _what_is_wrong(p, g, q)) is None:
        return
    fail_as(
        "wrong_result",
        kind="crypto",
        label=f"{mechanism}: generated parameters",
        operation="C_GenerateKey",
        mechanism=mechanism,
        summary=f"{mechanism} made parameters that cannot be used: {wrong}",
    )
