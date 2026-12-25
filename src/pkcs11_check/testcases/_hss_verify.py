"""Verify an HSS or LMS signature on the host (RFC 8554, with the sets of NIST SP 800-208).

A pure software check that never touches a module: ``cryptography`` has no LMS.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from dataclasses import dataclass


def _sha256(size: int) -> Callable[[bytes], bytes]:
    return lambda data: hashlib.sha256(data).digest()[:size]


def _shake256(size: int) -> Callable[[bytes], bytes]:
    return lambda data: hashlib.shake_256(data).digest(size)


#: The four families, in the order in which the registry numbers them.
_FAMILIES = ((_sha256, 32), (_sha256, 24), (_shake256, 32), (_shake256, 24))
#: Winternitz width -> number of chains, and the left shift of the checksum, by hash size.
_CHAINS = {
    32: {1: (265, 7), 2: (133, 6), 4: (67, 4), 8: (34, 0)},
    24: {1: (200, 8), 2: (101, 6), 4: (51, 4), 8: (26, 0)},
}


@dataclass(frozen=True)
class _Ots:
    digest: Callable[[bytes], bytes]
    size: int
    width: int
    chains: int
    shift: int


@dataclass(frozen=True)
class _Tree:
    digest: Callable[[bytes], bytes]
    size: int
    height: int


_OTS: dict[int, _Ots] = {
    1 + 4 * family + at: _Ots(make(size), size, width, *_CHAINS[size][width])
    for family, (make, size) in enumerate(_FAMILIES)
    for at, width in enumerate((1, 2, 4, 8))
}
_TREES: dict[int, _Tree] = {
    5 + 5 * family + at: _Tree(make(size), size, height)
    for family, (make, size) in enumerate(_FAMILIES)
    for at, height in enumerate((5, 10, 15, 20, 25))
}


class _Reader:
    """Take the fields of a public key or signature one after the other."""

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.at = 0

    def take(self, size: int) -> bytes:
        part = self.data[self.at : self.at + size]
        if len(part) != size:
            raise ValueError("too short")
        self.at += size
        return part

    def number(self) -> int:
        return int.from_bytes(self.take(4), "big")


def _digits(data: bytes, width: int) -> list[int]:
    mask = (1 << width) - 1
    return [byte >> shift & mask for byte in data for shift in range(8 - width, -1, -width)]


def _ots_public_key(
    ots: _Ots,
    identifier: bytes,
    leaf: bytes,
    message: bytes,
    random: bytes,
    chain_ends: list[bytes],
) -> bytes:
    """RFC 8554, algorithm 4b."""
    prefix = identifier + leaf
    hashed = ots.digest(prefix + b"\x81\x81" + random + message)
    top = (1 << ots.width) - 1
    checksum = sum(top - digit for digit in _digits(hashed, ots.width)) << ots.shift
    digits = _digits(hashed + checksum.to_bytes(2, "big"), ots.width)
    ends = []
    for chain, value in enumerate(chain_ends):
        for step in range(digits[chain], top):
            value = ots.digest(prefix + chain.to_bytes(2, "big") + bytes([step]) + value)
        ends.append(value)
    return ots.digest(prefix + b"\x80\x80" + b"".join(ends))


def _take_lms_signature(key: bytes, signature: _Reader, message: bytes) -> bool:
    """RFC 8554, algorithms 6 and 6a. The signature is read to its end, right or wrong."""
    fields = _Reader(key)
    tree_type, ots_type = fields.number(), fields.number()
    if tree_type not in _TREES or ots_type not in _OTS:
        raise ValueError("unknown parameter set")
    tree, ots = _TREES[tree_type], _OTS[ots_type]
    identifier, root = fields.take(16), fields.take(tree.size)
    if fields.at != len(key):
        raise ValueError("public key too long")

    leaf = signature.take(4)
    if signature.number() != ots_type:
        raise ValueError("another one-time signature type than the key has")
    random = signature.take(ots.size)
    chain_ends = [signature.take(ots.size) for _ in range(ots.chains)]
    if signature.number() != tree_type:
        raise ValueError("another tree type than the key has")
    path = [signature.take(tree.size) for _ in range(tree.height)]

    node = int.from_bytes(leaf, "big") + (1 << tree.height)
    if node >= 2 << tree.height:
        raise ValueError("no such leaf")
    ots_key = _ots_public_key(ots, identifier, leaf, message, random, chain_ends)
    value = tree.digest(identifier + node.to_bytes(4, "big") + b"\x82\x82" + ots_key)
    for other in path:
        pair = other + value if node & 1 else value + other
        node >>= 1
        value = tree.digest(identifier + node.to_bytes(4, "big") + b"\x83\x83" + pair)
    return value == root


def _lms_key_length(rest: bytes) -> int:
    tree = _TREES.get(int.from_bytes(rest[:4], "big"))
    if tree is None:
        raise ValueError("unknown parameter set")
    return 4 + 4 + 16 + tree.size


def hss_signature_is_valid(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Whether ``signature`` is one of ``message`` by ``public_key`` (RFC 8554, section 6.3)."""
    levels, key = int.from_bytes(public_key[:4], "big"), public_key[4:]
    fields = _Reader(signature)
    try:
        if not 1 <= levels <= 8 or fields.number() + 1 != levels:
            return False
        for _ in range(levels - 1):
            # The signed public key follows its signature, and signs the next level.
            ahead = _Reader(signature)
            ahead.at = fields.at
            _skip_lms_signature(key, ahead)
            start = ahead.at
            next_key = ahead.take(_lms_key_length(signature[start:]))
            if not _take_lms_signature(key, fields, next_key):
                return False
            fields.at, key = ahead.at, next_key
        return _take_lms_signature(key, fields, message) and fields.at == len(signature)
    except ValueError:
        return False


def _skip_lms_signature(key: bytes, signature: _Reader) -> None:
    tree = _TREES.get(int.from_bytes(key[:4], "big"))
    ots = _OTS.get(int.from_bytes(key[4:8], "big"))
    if tree is None or ots is None:
        raise ValueError("unknown parameter set")
    signature.take(4 + 4 + ots.size * (1 + ots.chains) + 4 + tree.size * tree.height)
