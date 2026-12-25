"""C_Decrypt with OAEP: a module may ask for more room than the plaintext takes (section 5.2)."""

from __future__ import annotations

from ctypes import memmove, string_at
from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases import test_oaep_parameter_fidelity as oaep
from tests._scripted_objects import session


class _Module:
    """Decrypts; with ``fault`` the result is a wrong one, with ``wants_all`` it needs 256 bytes."""

    def __init__(self, key: rsa.RSAPrivateKey, *, wants_all: bool, fault: bool) -> None:
        self.key, self.wants_all, self.fault = key, wants_all, fault

    def C_DecryptInit(self, *_: Any) -> int:  # noqa: N802
        return int(ck.CKR_OK)

    def C_Decrypt(self, session: int, data: Any, size: int, out: Any, length: Any) -> int:  # noqa: N802
        scheme = padding.OAEP(padding.MGF1(hashes.SHA256()), hashes.SHA256(), None)
        made = self.key.decrypt(string_at(data, size), scheme)
        needed = 256 if self.wants_all else len(made)
        if out and length._obj.value < needed:
            length._obj.value = needed
            return int(ck.CKR_BUFFER_TOO_SMALL)
        if out:
            memmove(out, bytes(len(made)) if self.fault else made, len(made))
        length._obj.value = len(made) if out else needed
        return int(ck.CKR_OK)

    def C_DestroyObject(self, *_: Any) -> int:  # noqa: N802
        return int(ck.CKR_OK)


def _decrypt(monkeypatch: pytest.MonkeyPatch, **how: bool) -> None:
    key = rsa.generate_private_key(65537, 2048)
    monkeypatch.setattr(oaep, "_import_known_keypair", lambda *_: (key, 1, 2))
    oaep.TestOaepParameterFidelity().test_oaep_decrypt_correctness(
        session(_Module(key, **how)), SimpleNamespace()
    )


@pytest.mark.parametrize("wants_all", [False, True])
def test_a_correct_module_passes_whatever_room_it_asks_for(
    monkeypatch: pytest.MonkeyPatch, wants_all: bool
) -> None:
    _decrypt(monkeypatch, wants_all=wants_all, fault=False)


def test_a_wrong_plaintext_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(pytest.fail.Exception):
        _decrypt(monkeypatch, wants_all=True, fault=True)
