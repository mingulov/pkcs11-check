"""A refused C_Decrypt that left the plaintext of a changed message is noted."""

from __future__ import annotations

import ctypes
from collections.abc import Iterator
from typing import Any

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from pkcs11_check import compliance
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases._unverified_plaintext import has_plaintext
from pkcs11_check.testcases.security.test_parameter_validation import (
    TestGcmFullTagEnforcedOnVerify as FullTag,
)
from pkcs11_check.testcases.test_aead import TestAESGCMCrossVerify as CrossVerify
from tests._scripted_objects import ObjectStore, through_the_call_layer

_KEY = bytes(range(32))


@pytest.fixture(autouse=True)
def _no_notes() -> Iterator[None]:
    compliance.clear_notes()
    yield
    compliance.clear_notes()


class _Gcm(ObjectStore):
    """AES-GCM with one key. ``leaves`` is what a refused decryption does to the plaintext."""

    def __init__(self, leaves: str) -> None:
        super().__init__()
        self.leaves = leaves
        self.parameters: tuple[bytes, bytes] = (b"", b"")

    def _init(self, _session: int, mechanism: Any, _key: int) -> int:
        given = ctypes.cast(mechanism._obj.pParameter, ctypes.POINTER(ck.CK_GCM_PARAMS)).contents
        aad = ctypes.string_at(given.pAAD, given.ulAADLen) if given.ulAADLen else b""
        self.parameters = ctypes.string_at(given.pIv, given.ulIvLen), aad
        return int(ck.CKR_OK)

    C_EncryptInit = C_DecryptInit = _init

    def _give(self, value: bytes, out: Any, out_len: Any) -> int:
        out_len._obj.value = len(value)
        if out is not None:
            ctypes.memmove(out, value, len(value))
        return int(ck.CKR_OK)

    def C_Encrypt(self, _s: int, data: Any, size: int, out: Any, out_len: Any) -> int:  # noqa: N802
        iv, aad = self.parameters
        return self._give(AESGCM(_KEY).encrypt(iv, bytes(data[:size]), aad), out, out_len)

    def C_Decrypt(self, _s: int, data: Any, size: int, out: Any, out_len: Any) -> int:  # noqa: N802
        if out is None:
            return self._give(bytes(size - 16), None, out_len)
        iv, aad = self.parameters
        plain = AESGCM(_KEY).encrypt(iv, bytes(data[: size - 16]), aad)[:-16]
        if AESGCM(_KEY).encrypt(iv, plain, aad) == bytes(data[:size]):
            return self._give(plain, out, out_len)
        if self.leaves == "plaintext":
            self._give(plain, out, out_len)
        elif self.leaves == "other bytes":
            self._give(b"\xa5" * len(plain), out, out_len)
        return int(ck.CKR_ENCRYPTED_DATA_INVALID)


class _Session:
    sh, slot_id = 1, 0

    def __init__(self, module: object) -> None:
        self.raw = through_the_call_layer(module)

    def has_mechanism(self, _name: str) -> bool:
        return True


@pytest.mark.parametrize("leaves", ["plaintext", "nothing", "other bytes"])
@pytest.mark.parametrize(
    "check",
    [
        FullTag().test_gcm_full_tag_enforced_on_verify,
        CrossVerify().test_gcm_tampered_tag_rejected,
    ],
    ids=["tag suffix", "tag"],
)
def test_plaintext_of_a_refused_message(check: Any, leaves: str) -> None:
    check(_Session(_Gcm(leaves)))
    notes = compliance.get_notes()
    assert len(notes) == (leaves == "plaintext")
    if notes:
        assert notes[0].level is compliance.ComplianceLevel.NOT_RECOMMENDED
        assert "C_Decrypt refused a changed message but left its plaintext" in notes[0].description


@pytest.mark.parametrize(
    ("buffer", "plaintext", "found"),
    [
        (b"secret message" + bytes(4), b"secret message", True),
        (bytes(5) + b"et message" + bytes(4), b"secret message", False),  # at another place
        (b"xxxxx" + b"t message", b"secret message", True),
        (b"secret " + bytes(7), b"secret message", False),  # seven bytes
        (bytes(32), bytes(32), False),  # the buffer was zero before
        (b"", b"secret message", False),
        (b"short", b"short", False),
    ],
)
def test_what_counts_as_plaintext(buffer: bytes, plaintext: bytes, found: bool) -> None:
    assert has_plaintext(buffer, plaintext) is found
