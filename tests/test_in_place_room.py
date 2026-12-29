"""A module may keep whole parts of the input back and return them with a later part."""

from __future__ import annotations

import ctypes
from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from pkcs11_check.raw.types_std import CKR_BUFFER_TOO_SMALL, CKR_OK
from pkcs11_check.testcases import test_in_place as in_place


class _InBatches:
    """AES-ECB that works only on whole batches of ``size`` bytes until the end."""

    def __init__(self, size: int) -> None:
        self.size = size

    def C_EncryptInit(self, *_: Any) -> int:  # noqa: N802
        self.kept = b""
        self.cipher = Cipher(algorithms.AES(bytes(16)), modes.ECB()).encryptor()  # nosec B305
        return int(CKR_OK)

    def C_EncryptUpdate(self, _: int, source: Any, count: int, target: Any, size: Any) -> int:  # noqa: N802
        data = self.kept + bytes(source[:count])
        ready = len(data) // self.size * self.size
        room, size._obj.value = size._obj.value, ready
        if room < ready:
            return int(CKR_BUFFER_TOO_SMALL)
        self.kept = data[ready:]
        ctypes.memmove(target, self.cipher.update(data[:ready]), ready)
        return int(CKR_OK)

    def C_EncryptFinal(self, _: int, target: Any, size: Any) -> int:  # noqa: N802
        rest = self.cipher.update(self.kept) + self.cipher.finalize()
        size._obj.value = len(rest)
        ctypes.memmove(target, rest, len(rest))
        return int(CKR_OK)


@pytest.mark.parametrize("size", [16, 64, 512, 1024, 4096])
def test_the_size_of_the_batches_does_not_matter(size: int) -> None:
    session = SimpleNamespace(raw=_InBatches(size), sh=2)
    in_place._in_parts(session, "C_Encrypt", "AES_ECB", 1, in_place._DATA)
