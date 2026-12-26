"""RSA input that is on a known side of the modulus, whatever random key the module made.

A module looks at the size of the number first and at the padding afterwards, and the two may
have different error codes. Data that are below one modulus and above the next would give a
result by chance. The highest bit of a modulus is set, so a number without that bit is below
every modulus of its length, and a number of only one-bits is above every one.
"""

from __future__ import annotations

from collections.abc import Callable

#: Half of the results fit, so a module that gives none in so many is not a matter of chance.
_ATTEMPTS = 40


def is_below_every_modulus(data: bytes) -> bool:
    """Whether ``data``, as long as the modulus, are a smaller number for any key."""
    return data[:1] < b"\x80"


def lower_below_every_modulus(data: bytes) -> bytes:
    """``data`` without the highest bit."""
    return bytes([data[0] & 0x7F]) + data[1:]


def above_every_modulus(length: int) -> bytes:
    """A number of ``length`` bytes that no modulus of that length exceeds."""
    return b"\xff" * length


def make_below_every_modulus(make: Callable[[int], bytes]) -> bytes:
    """The first result of ``make(0)``, ``make(1)``, ... that another key of the size can take."""
    result = b""
    for attempt in range(_ATTEMPTS):
        result = make(attempt)
        if is_below_every_modulus(result):
            break
    return result
