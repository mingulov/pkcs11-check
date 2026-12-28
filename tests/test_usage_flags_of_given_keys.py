"""Usage flags count for an imported and an unwrapped key as well."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases import _unwrapped_key
from pkcs11_check.testcases import test_key_usage_policy as usage
from pkcs11_check.testcases._block_cipher import reset_block_cipher_choice
from pkcs11_check.testcases._import_negotiation import reset_import_negotiation_cache
from tests._scripted_objects import Attributes, ObjectStore, parse, session


@pytest.fixture(autouse=True)
def _clean() -> Iterator[None]:
    C.clear()
    reset_import_negotiation_cache()
    reset_block_cipher_choice()
    yield
    C.clear()
    reset_import_negotiation_cache()
    reset_block_cipher_choice()


class _Cipher(ObjectStore):
    """Copies the data; a fault ignores the usage flags of one kind of key.

    It makes the key with other flags, or, with ``keeps_flags``, does not look at them later.
    """

    keeps_flags = False

    def __init__(self, fault: str = "") -> None:
        super().__init__(fault)
        self.unrestricted: set[int] = set()

    def add(self, attributes: Attributes, out: Any, operation: str) -> int:
        if operation == self.fault and not self.keeps_flags:
            attributes |= dict.fromkeys((int(ck.CKA_ENCRYPT), int(ck.CKA_DECRYPT)), b"\1")
        rv = super().add(attributes, out, operation)
        if operation == self.fault:
            self.unrestricted.add(out._obj.value)
        return rv

    def _init(self, key: int, use: int) -> int:
        allowed = self.objects[key].get(int(use)) == b"\1" or key in self.unrestricted
        return int(ck.CKR_OK if allowed else ck.CKR_KEY_FUNCTION_NOT_PERMITTED)

    def C_EncryptInit(self, _sh: int, _mechanism: Any, key: int) -> int:  # noqa: N802
        return self._init(key, ck.CKA_ENCRYPT)

    def C_DecryptInit(self, _sh: int, _mechanism: Any, key: int) -> int:  # noqa: N802
        return self._init(key, ck.CKA_DECRYPT)

    def C_Encrypt(self, _sh: int, data: Any, size: int, out: Any, length: Any) -> int:  # noqa: N802
        length._obj.value = size
        if out is not None:
            out[:size] = data[:size]
        return int(ck.CKR_OK)

    C_Decrypt = C_Encrypt

    def C_WrapKey(  # noqa: N802
        self, _sh: int, _mechanism: Any, _kek: int, key: int, out: Any, length: Any
    ) -> int:
        assert self.objects[key][int(ck.CKA_EXTRACTABLE)] == b"\1"
        return self.C_Encrypt(0, bytes(40), 40, out, length)

    def C_UnwrapKey(  # noqa: N802
        self, _sh: int, _m: Any, _kek: int, _blob: Any, _n: int, template: Any, count: int, out: Any
    ) -> int:
        return self.add(parse(template, count), out, "C_UnwrapKey")


_WRAPPING = (int(ck.CKF_WRAP), int(ck.CKF_UNWRAP))


def _usage(module: _Cipher, way: str, allowed: str, *, wraps: bool = True) -> None:
    rs = session(module)
    rs.has_mechanism_flag = lambda _name, flag: wraps or flag not in _WRAPPING
    try:
        usage.TestGivenKeyUsagePolicy().test_key_only_does_what_its_template_allows(
            rs, way, allowed
        )
    finally:
        assert not module.objects


@pytest.mark.parametrize("keeps_flags", [True, False], ids=["ignored-later", "other-flags"])
@pytest.mark.parametrize("allowed", ["encrypt", "decrypt"])
@pytest.mark.parametrize(
    ("way", "maker"), [("imported", "C_CreateObject"), ("unwrapped", "C_UnwrapKey")]
)
def test_a_given_key_with_ignored_usage_flags_fails(
    monkeypatch: pytest.MonkeyPatch, way: str, maker: str, allowed: str, keeps_flags: bool
) -> None:
    """The function that ignores the flags is to blame, whichever it is."""
    monkeypatch.setattr(_Cipher, "keeps_flags", keeps_flags)
    monkeypatch.setattr(_unwrapped_key, "require_operational_aes_keygen", lambda _rs: None)
    _usage(_Cipher(), way, allowed)
    assert not C.get_records()
    refused = {"encrypt": "DECRYPT", "decrypt": "ENCRYPT"}[allowed]
    text = f"{maker} returned CKR_OK and made an object with CKA_{refused}=TRUE"
    if keeps_flags:
        text = f"{way} AES key with CKA_{refused}=FALSE"
    with pytest.raises(pytest.fail.Exception, match=text):
        _usage(_Cipher(maker), way, allowed)
    (record,) = C.get_records()
    assert record.operation == (f"C_{refused.capitalize()}Init" if keeps_flags else maker)
    assert record.severity == "CRITICAL"
    other = {"imported": "unwrapped", "unwrapped": "imported"}[way]
    C.clear()
    _usage(_Cipher(maker), other, allowed)


def test_a_token_that_cannot_wrap_skips_only_the_unwrapped_key() -> None:
    _usage(_Cipher(), "imported", "encrypt", wraps=False)
    with pytest.raises(pytest.skip.Exception):
        _usage(_Cipher(), "unwrapped", "encrypt", wraps=False)
