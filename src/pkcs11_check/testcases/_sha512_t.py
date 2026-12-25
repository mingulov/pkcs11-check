"""SHA-512/t of FIPS 180-4 for any t. hashlib has it only for t = 224 and 256."""

from __future__ import annotations

from itertools import count, islice
from math import isqrt

_WORDS = 1 << 64  # the sums are taken modulo this number
_BLOCK = 128


def _primes(amount: int) -> list[int]:
    return list(islice((n for n in count(2) if all(n % d for d in range(2, isqrt(n) + 1))), amount))


def _cube_root(number: int) -> int:
    """The largest integer whose cube is not above ``number``."""
    low, high = 0, 1 << (number.bit_length() // 3 + 1)
    while low < high:
        middle = (low + high + 1) // 2
        low, high = (middle, high) if middle**3 <= number else (low, middle - 1)
    return low


# FIPS 180-4, 4.2.3 and 5.3.5: the first 64 bits of the fractions of cube and square roots.
_K = [_cube_root(prime << 192) % _WORDS for prime in _primes(80)]
_SHA512_START = [isqrt(prime << 128) % _WORDS for prime in _primes(8)]


def _rotate(word: int, by: int) -> int:
    return (word >> by | word << (64 - by)) % _WORDS


def _digest(start: list[int], message: bytes) -> bytes:
    """FIPS 180-4, 6.4: SHA-512 from the given initial hash value."""
    padded = message + b"\x80" + bytes(-(len(message) + 17) % _BLOCK)
    padded += (8 * len(message)).to_bytes(16, "big")
    state = list(start)
    for at in range(0, len(padded), _BLOCK):
        w = [int.from_bytes(padded[at + i : at + i + 8], "big") for i in range(0, _BLOCK, 8)]
        for i in range(16, 80):
            s0 = _rotate(w[i - 15], 1) ^ _rotate(w[i - 15], 8) ^ w[i - 15] >> 7
            s1 = _rotate(w[i - 2], 19) ^ _rotate(w[i - 2], 61) ^ w[i - 2] >> 6
            w.append((w[i - 16] + s0 + w[i - 7] + s1) % _WORDS)
        a, b, c, d, e, f, g, h = state
        for word, constant in zip(w, _K, strict=True):
            s1 = _rotate(e, 14) ^ _rotate(e, 18) ^ _rotate(e, 41)
            first = h + s1 + (e & f ^ ~e & g) + constant + word
            s0 = _rotate(a, 28) ^ _rotate(a, 34) ^ _rotate(a, 39)
            second = s0 + (a & b ^ a & c ^ b & c)
            a, b, c, d, e, f, g, h = (
                (first + second) % _WORDS,
                a,
                b,
                c,
                (d + first) % _WORDS,
                e,
                f,
                g,
            )
        state = [(old + new) % _WORDS for old, new in zip(state, (a, b, c, d, e, f, g, h))]
    return b"".join(word.to_bytes(8, "big") for word in state)


def sha512_t(t: int, message: bytes) -> bytes:
    """SHA-512/t of ``message``, for a t of whole bytes."""
    if t % 8 or not 0 < t < 512 or t == 384:
        raise ValueError(f"no SHA-512/{t} in whole bytes")
    # Section 5.3.6: the initial value is itself a digest, of the name of the function.
    own = _digest([word ^ 0xA5A5A5A5A5A5A5A5 for word in _SHA512_START], b"SHA-512/%d" % t)
    start = [int.from_bytes(own[i : i + 8], "big") for i in range(0, 64, 8)]
    return _digest(start, message)[: t // 8]


def hmac_sha512_t(t: int, key: bytes, message: bytes) -> bytes:
    """RFC 2104 with SHA-512/t, for a key that is not longer than a block."""
    if len(key) > _BLOCK:
        raise ValueError("the key is longer than a block")
    padded = key.ljust(_BLOCK, b"\0")
    inner, outer = (bytes(byte ^ pad for byte in padded) for pad in (0x36, 0x5C))
    return sha512_t(t, outer + sha512_t(t, inner + message))
