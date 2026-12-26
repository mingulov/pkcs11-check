"""CKA_ALLOWED_MECHANISMS on the key of C_EncryptInit and C_SignInit.

A key that names the mechanisms it allows and then works with another one contradicts itself.
A key that does not show such a list promised nothing.
"""

from __future__ import annotations

import hashlib
import hmac
from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from pkcs11_check import classification as C  # noqa: N812 - matches project convention
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_ALLOWED_MECHANISMS,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_DEVICE_ERROR,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_MECHANISM_INVALID,
)
from pkcs11_check.testcases import _block_cipher, _copy_mutability
from pkcs11_check.testcases.ckr import _object_policy as policy


class _Token:
    """Keys with a list of mechanisms; ``bugs`` says what the token does wrong."""

    def __init__(self, *bugs: str, code: int = int(CKR_KEY_FUNCTION_NOT_PERMITTED)) -> None:
        self.bugs = bugs
        self.code = code
        self.keys: dict[int, tuple[bytes, list[int]]] = {}
        self.destroyed: list[int] = []

    def create(self, _raw: Any, _sh: int, _type: int, value: bytes, *, attrs: Any) -> int:
        if "attribute_unknown" in self.bugs:
            raise CkrAssertionError("C_CreateObject", int(CKR_ATTRIBUTE_TYPE_INVALID))
        handle = len(self.keys) + 1
        self.keys[handle] = (value, list(attrs[CKA_ALLOWED_MECHANISMS]))
        return handle

    def read(self, _raw: Any, _sh: int, key: int, _attrs: Any) -> dict[int, Any]:
        listed = self.keys[key][1]
        return {int(CKA_ALLOWED_MECHANISMS): [] if "list_dropped" in self.bugs else listed}

    def _use(self, key: int, mechanism: int) -> bytes:
        value, listed = self.keys[key]
        if "never_works" in self.bugs:
            raise CkrAssertionError("C_EncryptInit", int(CKR_DEVICE_ERROR))
        if int(mechanism) not in listed and "not_enforced" not in self.bugs:
            raise CkrAssertionError("C_EncryptInit", self.code)
        return value

    def encrypt(
        self, _raw: Any, _sh: int, key: int, mechanism: int, data: bytes, mech_param: Any = None
    ) -> bytes:
        cipher = Cipher(algorithms.AES(self._use(key, mechanism)), modes.ECB()).encryptor()  # nosec B305
        return self._output(cipher.update(data) + cipher.finalize())

    def sign(self, _raw: Any, _sh: int, key: int, mechanism: int, data: bytes) -> bytes:
        return self._output(hmac.new(self._use(key, mechanism), data, hashlib.sha256).digest())

    def _output(self, output: bytes) -> bytes:
        return bytes(len(output)) if "wrong_output" in self.bugs else output


_ALL = ("AES_ECB", "AES_CBC", "SHA256_HMAC", "SHA384_HMAC")


def _outcome(
    monkeypatch: pytest.MonkeyPatch,
    token: _Token,
    operation: str,
    leg: str,
    mechanisms: tuple[str, ...] = _ALL,
) -> tuple[str, str | None]:
    monkeypatch.setattr(policy, "import_secret_key", token.create)
    monkeypatch.setattr(policy, "sign_single", token.sign)
    monkeypatch.setattr(_block_cipher, "encrypt_single", token.encrypt)
    monkeypatch.setattr(_copy_mutability, "read_attributes", token.read)
    monkeypatch.setattr(policy, "_cleanup_owned", lambda _rs, keys: token.destroyed.extend(keys))
    rs = SimpleNamespace(raw=None, sh=1, has_mechanism=lambda name: name in mechanisms)
    C.clear()
    ended = "pass"
    try:
        policy._run_direct_use_policy_leg(rs, operation, leg)
    except pytest.xfail.Exception:  # before Failed, its base class
        ended = "xfail"
    except pytest.fail.Exception:
        ended = "fail"
    assert token.destroyed == list(token.keys)
    records = C.get_records()
    return ended, records[-1].reason if records else None


_OPERATIONS = pytest.mark.parametrize("operation", ["encrypt", "sign"])


@_OPERATIONS
@pytest.mark.parametrize(
    ("leg", "bugs", "expected"),
    [
        ("included", (), ("pass", "sanctioned_refusal")),
        ("excluded", (), ("pass", "sanctioned_refusal")),
        ("excluded", ("not_enforced",), ("fail", "self_contradiction")),
        # Such a token made no promise that it could break.
        ("excluded", ("not_enforced", "list_dropped"), ("xfail", "not_operational")),
        ("excluded", ("attribute_unknown",), ("xfail", "not_operational")),
        # The refusal says nothing about the list if the key never works.
        ("excluded", ("never_works",), ("xfail", "not_operational")),
        ("included", ("never_works",), ("xfail", "honest_deviation")),
        ("included", ("wrong_output",), ("fail", "wrong_result")),
        ("excluded", ("not_enforced", "wrong_output"), ("fail", "wrong_result")),
    ],
)
def test_verdicts(
    monkeypatch: pytest.MonkeyPatch,
    operation: str,
    leg: str,
    bugs: tuple[str, ...],
    expected: tuple[str, str],
) -> None:
    assert _outcome(monkeypatch, _Token(*bugs), operation, leg) == expected


@_OPERATIONS
@pytest.mark.parametrize(
    ("code", "expected"),
    [(CKR_MECHANISM_INVALID, "pass"), (CKR_DEVICE_ERROR, "xfail")],
)
def test_codes_of_the_refusal(
    monkeypatch: pytest.MonkeyPatch, operation: str, code: int, expected: str
) -> None:
    token = _Token(code=int(code))
    assert _outcome(monkeypatch, token, operation, "excluded")[0] == expected


@pytest.mark.parametrize("mechanisms", [("AES_ECB",), ("AES_CBC",), ("AES_ECB", "AES_CBC")])
def test_one_aes_mode_is_enough(
    monkeypatch: pytest.MonkeyPatch, mechanisms: tuple[str, ...]
) -> None:
    for bugs, expected in (((), "pass"), (("not_enforced",), "fail")):
        ended, _ = _outcome(monkeypatch, _Token(*bugs), "encrypt", "excluded", mechanisms)
        assert ended == expected
