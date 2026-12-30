"""KMAC in software (NIST SP 800-185), because neither Python nor ``cryptography`` has it.

Only for expected values. It is slow and not made for secrets.
"""

from __future__ import annotations

_MASK = (1 << 64) - 1
_ROTATIONS = (
    (0, 36, 3, 41, 18),
    (1, 44, 10, 45, 2),
    (62, 6, 43, 15, 61),
    (28, 55, 25, 21, 56),
    (27, 20, 39, 8, 14),
)


def _round_constants() -> tuple[int, ...]:
    """The constants of the 24 rounds (FIPS 202, section 3.2.5)."""
    constants, register = [], 1
    for _ in range(24):
        value = 0
        for j in range(7):
            if register & 1:
                value |= 1 << ((1 << j) - 1)
            register = (register << 1) ^ (0x171 if register & 0x80 else 0)
        constants.append(value)
    return tuple(constants)


_ROUND_CONSTANTS = _round_constants()


def _rotate(value: int, by: int) -> int:
    return ((value << by) | (value >> (64 - by))) & _MASK if by else value


def _permute(a: list[list[int]]) -> list[list[int]]:
    """Keccak-f[1600] on five times five lanes, ``a[x][y]``."""
    for constant in _ROUND_CONSTANTS:
        c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
        d = [c[x - 1] ^ _rotate(c[(x + 1) % 5], 1) for x in range(5)]
        b = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                b[y][(2 * x + 3 * y) % 5] = _rotate(a[x][y] ^ d[x], _ROTATIONS[x][y])
        a = [
            [b[x][y] ^ (~b[(x + 1) % 5][y] & _MASK & b[(x + 2) % 5][y]) for y in range(5)]
            for x in range(5)
        ]
        a[0][0] ^= constant
    return a


def sponge(rate: int, data: bytes, suffix: int, length: int) -> bytes:
    """*length* bytes of the Keccak sponge with *rate* bytes for each block.

    *suffix* holds the bits after the data with the first bit of the padding: 0x06 for SHA-3,
    0x1F for SHAKE and 0x04 for cSHAKE.
    """
    padded = bytearray(data)
    padded.append(suffix)
    padded.extend(bytes(-len(padded) % rate))
    padded[-1] |= 0x80
    state = [[0] * 5 for _ in range(5)]
    for start in range(0, len(padded), rate):
        for i in range(rate // 8):
            at = start + 8 * i
            state[i % 5][i // 5] ^= int.from_bytes(padded[at : at + 8], "little")
        state = _permute(state)
    out = bytearray()
    while True:
        for i in range(rate // 8):
            out += state[i % 5][i // 5].to_bytes(8, "little")
        if len(out) >= length:
            return bytes(out[:length])
        state = _permute(state)


def _number(value: int) -> bytes:
    return value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")


def _left_encode(value: int) -> bytes:
    return bytes([len(_number(value))]) + _number(value)


def _right_encode(value: int) -> bytes:
    return _number(value) + bytes([len(_number(value))])


def _string(value: bytes) -> bytes:
    return _left_encode(8 * len(value)) + value


def _filled(value: bytes, rate: int) -> bytes:
    """The *bytepad* of the standard."""
    padded = _left_encode(rate) + value
    return padded + bytes(-len(padded) % rate)


def kmac(
    strength: int, key: bytes, data: bytes, length: int, custom: bytes = b"", *, xof: bool = False
) -> bytes:
    """KMAC128 or KMAC256 of *data*, *length* bytes. With *xof* the length is not part of it."""
    rate = {128: 168, 256: 136}[strength]
    header = _filled(_string(b"KMAC") + _string(custom), rate)
    message = _filled(_string(key), rate) + data + _right_encode(0 if xof else 8 * length)
    return sponge(rate, header + message, 0x04, length)
