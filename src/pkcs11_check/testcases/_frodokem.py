"""FrodoKEM and eFrodoKEM in software, as in ISO/IEC 18033-2 amendment 2.

The cryptography package does not have it. This is a second implementation for tests, with no
care for time or secrets. `tests/test_frodokem_software.py` compares it with the answers that
the authors of the algorithm have published.
"""

from __future__ import annotations

import hashlib
import sys
from array import array
from collections.abc import Sequence
from dataclasses import dataclass
from math import sumprod

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

_COLUMNS = 8
_SEED_A = 16
Matrix = Sequence[Sequence[int]]

#: How likely an error is, for each n: a number below T[0] is 0, below T[1] is 1, and so on.
_ERRORS = {
    640: (
        *(4643, 13363, 20579, 25843, 29227, 31145, 32103, 32525, 32689, 32745, 32762, 32766),
        32767,
    ),
    976: (5638, 15915, 23689, 28571, 31116, 32217, 32613, 32731, 32760, 32766, 32767),
    1344: (9142, 23462, 30338, 32361, 32725, 32765, 32767),
}


def _transposed(matrix: Matrix) -> Matrix:
    return list(zip(*matrix, strict=True))


@dataclass(frozen=True)
class FrodoKem:
    """One parameter set. The salted form is FrodoKEM, the other one eFrodoKEM."""

    n: int
    is_aes: bool
    is_salted: bool

    @property
    def bits(self) -> int:
        """The size of a number in a matrix: q is 2 to this power."""
        return 15 if self.n == 640 else 16

    @property
    def _mask(self) -> int:
        return (1 << self.bits) - 1

    @property
    def _bits_of_a_message(self) -> int:
        """How many bits of the message are in one number."""
        return {640: 2, 976: 3, 1344: 4}[self.n]

    @property
    def secret_size(self) -> int:
        """Of the shared secret, and of each hash and message."""
        return self._bits_of_a_message * _COLUMNS

    @property
    def _seed_size(self) -> int:
        return self.secret_size * (2 if self.is_salted else 1)

    @property
    def salt_size(self) -> int:
        return self.secret_size * 2 if self.is_salted else 0

    @property
    def key_seed_size(self) -> int:
        """s, seedSE and z, which is CKA_SEED."""
        return self.secret_size + self._seed_size + _SEED_A

    @property
    def random_size(self) -> int:
        """What an encapsulation needs: a message and the salt."""
        return self.secret_size + self.salt_size

    @property
    def public_size(self) -> int:
        return _SEED_A + self.n * _COLUMNS * self.bits // 8

    @property
    def private_size(self) -> int:
        return 2 * self.secret_size + self.public_size + 2 * self.n * _COLUMNS

    @property
    def ciphertext_size(self) -> int:
        return (self.n + _COLUMNS) * _COLUMNS * self.bits // 8 + self.salt_size

    def _hash(self, data: bytes, size: int) -> bytes:
        return (hashlib.shake_128 if self.n == 640 else hashlib.shake_256)(data).digest(size)

    def _numbers(self, data: bytes) -> array[int]:
        numbers = array("H", data)
        if sys.byteorder == "big":
            numbers.byteswap()
        return numbers

    def _public_matrix(self, seed: bytes) -> Matrix:
        n = self.n
        if self.is_aes:
            blocks = b"".join(
                i.to_bytes(2, "little") + j.to_bytes(2, "little") + bytes(12)
                for i in range(n)
                for j in range(0, n, 8)
            )
            # One block for eight numbers, each of its own: this is not an encryption.
            data = Cipher(algorithms.AES(seed), modes.ECB()).encryptor().update(blocks)  # nosec B305
        else:
            data = b"".join(
                hashlib.shake_128(i.to_bytes(2, "little") + seed).digest(2 * n) for i in range(n)
            )
        # A number may be larger than q. All results are taken modulo q, which divides 65536.
        numbers = self._numbers(data)
        return [numbers[start : start + n] for start in range(0, n * n, n)]

    def _errors(self, seed: bytes, *shapes: tuple[int, int]) -> list[Matrix]:
        """Matrices (rows, columns) with small numbers."""
        table = _ERRORS[self.n]
        numbers = self._numbers(self._hash(seed, 2 * sum(rows * width for rows, width in shapes)))
        small = [
            (-1 if number & 1 else 1) * sum(limit < number >> 1 for limit in table)
            for number in numbers
        ]
        found: list[Matrix] = []
        start = 0
        for rows, width in shapes:
            end = start + rows * width
            found.append([small[at : at + width] for at in range(start, end, width)])
            start = end
        return found

    def _product_plus(self, left: Matrix, right_columns: Matrix, error: Matrix) -> Matrix:
        mask = self._mask
        return [
            [
                (int(sumprod(row, column)) + e) & mask
                for column, e in zip(right_columns, more, strict=True)
            ]
            for row, more in zip(left, error, strict=True)
        ]

    def _pack(self, matrix: Matrix) -> bytes:
        whole = 0
        for row in matrix:
            line = 0
            for number in row:
                line = line << self.bits | number
            whole = whole << self.bits * len(row) | line
        return whole.to_bytes(sum(map(len, matrix)) * self.bits // 8, "big")

    def _unpack(self, data: bytes, rows: int, width: int) -> Matrix:
        size, mask = width * self.bits // 8, self._mask
        found = []
        for start in range(0, rows * size, size):
            line = int.from_bytes(data[start : start + size], "big")
            shifts = range((width - 1) * self.bits, -1, -self.bits)
            found.append([line >> shift & mask for shift in shifts])
        return found

    def key_pair(self, seed: bytes) -> tuple[bytes, bytes]:
        """The public and the private key from s, seedSE and z."""
        if len(seed) != self.key_seed_size:
            raise ValueError(f"the seed has {len(seed)} bytes and not {self.key_seed_size}")
        s, seed_se, z = (
            seed[: self.secret_size],
            seed[self.secret_size : -_SEED_A],
            seed[-_SEED_A:],
        )
        seed_a = self._hash(z, _SEED_A)
        secret, error = self._errors(b"\x5f" + seed_se, (_COLUMNS, self.n), (self.n, _COLUMNS))
        public = seed_a + self._pack(self._product_plus(self._public_matrix(seed_a), secret, error))
        numbers = b"".join(
            number.to_bytes(2, "little", signed=True) for row in secret for number in row
        )
        return public, s + public + numbers + self._hash(public, self.secret_size)

    def _sealed(self, public: bytes, message: bytes, salt: bytes) -> tuple[bytes, bytes]:
        """The two parts of the ciphertext with the salt, and k."""
        width, n = self._bits_of_a_message, self.n
        seeds = self._hash(
            self._hash(public, self.secret_size) + message + salt,
            self._seed_size + self.secret_size,
        )
        seed_se, k = seeds[: self._seed_size], seeds[self._seed_size :]
        secret, error, more = self._errors(
            b"\x96" + seed_se, (_COLUMNS, n), (_COLUMNS, n), (_COLUMNS, _COLUMNS)
        )
        columns = _transposed(self._public_matrix(public[:_SEED_A]))
        first = self._pack(self._product_plus(secret, columns, error))
        their_columns = _transposed(self._unpack(public[_SEED_A:], n, _COLUMNS))
        number = int.from_bytes(message, "little")
        parts = [
            (number >> at * width & (1 << width) - 1) << self.bits - width
            for at in range(_COLUMNS * _COLUMNS)
        ]
        hidden = [
            [e + parts[row * _COLUMNS + at] for at, e in enumerate(line)]
            for row, line in enumerate(more)
        ]
        return first + self._pack(self._product_plus(secret, their_columns, hidden)) + salt, k

    def encapsulate(self, public: bytes, random: bytes) -> tuple[bytes, bytes]:
        """The ciphertext and the shared secret, from a message and a salt."""
        if len(public) != self.public_size or len(random) != self.random_size:
            raise ValueError("wrong size of the public key or of the random bytes")
        ciphertext, k = self._sealed(public, random[: self.secret_size], random[self.secret_size :])
        return ciphertext, self._hash(ciphertext + k, self.secret_size)

    def decapsulate(self, private: bytes, ciphertext: bytes) -> bytes:
        """The shared secret. For a changed ciphertext it is another one, as the standard says."""
        if len(private) != self.private_size or len(ciphertext) != self.ciphertext_size:
            raise ValueError("wrong size of the private key or of the ciphertext")
        size, n, width = self.secret_size, self.n, self._bits_of_a_message
        s, public = private[:size], private[size : size + self.public_size]
        numbers = private[size + self.public_size : -size]
        secret = [
            [
                int.from_bytes(numbers[at : at + 2], "little", signed=True)
                for at in range(start, start + 2 * n, 2)
            ]
            for start in range(0, len(numbers), 2 * n)
        ]
        split = n * _COLUMNS * self.bits // 8
        end = len(ciphertext) - self.salt_size
        first = self._unpack(ciphertext[:split], _COLUMNS, n)
        second = self._unpack(ciphertext[split:end], _COLUMNS, _COLUMNS)
        message = 0
        for row in range(_COLUMNS):
            for column in range(_COLUMNS):
                product = int(sumprod(first[row], secret[column]))
                value = second[row][column] - product & self._mask
                part = (value + (1 << self.bits - width - 1)) >> self.bits - width
                message |= (part & (1 << width) - 1) << (row * _COLUMNS + column) * width
        again, k = self._sealed(public, message.to_bytes(size, "little"), ciphertext[end:])
        return self._hash(ciphertext + (k if again == ciphertext else s), size)


#: The parameter sets of the draft of PKCS #11 3.3, by the number of CKA_PARAMETER_SET.
PARAMETER_SETS: dict[int, tuple[str, FrodoKem]] = {
    number + 1: (
        f"CKP_{'' if is_salted else 'E'}FRODOKEM_{n}_{'AES' if is_aes else 'SHAKE'}",
        FrodoKem(n, is_aes, is_salted),
    )
    for number, (is_salted, n, is_aes) in enumerate(
        (is_salted, n, is_aes)
        for is_salted in (True, False)
        for n in (640, 976, 1344)
        for is_aes in (True, False)
    )
}
