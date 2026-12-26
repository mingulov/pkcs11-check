"""Some tests whose names promise more than a stored attribute: they use the key or session."""

from __future__ import annotations

import ctypes
import hashlib
from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases import _block_cipher, test_kdf, test_v30_session
from pkcs11_check.testcases.security import test_api_security as api_security
from tests._scripted_objects import ObjectStore, through_the_call_layer
from tests.test_unnamed_refusals import outcome

OK = int(ck.CKR_OK)
SECRET = b"key derivation input material!!"


@pytest.fixture(autouse=True)
def _forget() -> Iterator[None]:
    C.clear()
    _block_cipher.reset_block_cipher_choice()
    yield
    C.clear()
    _block_cipher.reset_block_cipher_choice()


class Module(ObjectStore):
    """``derived`` is made from the value; the starts and the cancel give the scripted answers."""

    def __init__(self, **answers: Any) -> None:
        super().__init__()
        self.encrypt = int(ck.CKR_KEY_FUNCTION_NOT_PERMITTED)
        self.decrypt = self.cancel = OK
        self.derived: Any = lambda value: hashlib.sha256(value).digest()
        self.data: bytes | None = None
        #: What a digest still has from the one that was cancelled.
        self.keeps = b""
        self.stays_active = False
        self.__dict__.update(answers)

    def C_DeriveKey(  # noqa: N802
        self, session: int, _mechanism: Any, base: int, template: Any, count: int, out: Any
    ) -> int:
        code = super().C_CreateObject(session, template, count, out)
        value = self.derived(self.objects[base][int(ck.CKA_VALUE)])
        self.objects[out._obj.value][int(ck.CKA_VALUE)] = value
        return code

    def C_EncryptInit(self, *_arguments: Any) -> int:  # noqa: N802
        return self.encrypt

    def C_DecryptInit(self, *_arguments: Any) -> int:  # noqa: N802
        return self.decrypt

    def C_Decrypt(  # noqa: N802
        self, _session: int, _data: Any, _size: int, _out: Any, length: Any
    ) -> int:
        length._obj.value = 16
        return OK

    def C_DigestInit(self, *_arguments: Any) -> int:  # noqa: N802
        if self.data is not None:
            return int(ck.CKR_OPERATION_ACTIVE)
        self.data = self.keeps
        return OK

    def C_DigestUpdate(self, _session: int, data: Any, size: int) -> int:  # noqa: N802
        assert self.data is not None
        self.data += ctypes.string_at(data, size)
        return OK

    def C_DigestFinal(self, _session: int, out: Any, length: Any) -> int:  # noqa: N802
        ctypes.memmove(out, hashlib.sha256(self.data or b"").digest(), 32)
        length._obj.value, self.data = 32, None
        return OK

    def C_Digest(  # noqa: N802
        self, session: int, data: Any, size: int, out: Any, length: Any
    ) -> int:
        if not out:
            length._obj.value = 32
            return OK
        self.C_DigestUpdate(session, data, size)
        return self.C_DigestFinal(session, out, length)

    def C_SessionCancel(self, _session: int, _flags: int) -> int:  # noqa: N802
        if self.cancel == OK and not self.stays_active:
            self.data = None
        return self.cancel


def _session(module: Module, monkeypatch: pytest.MonkeyPatch, *absent: str) -> Any:
    raw = through_the_call_layer(module)
    monkeypatch.setattr(raw, "available_function_names", lambda: {"C_SessionCancel"}, raising=False)

    def generate(_rs: Any, *_sizes: Any, attrs: dict[Any, Any], **_options: Any) -> int:
        given = {int(kind): bytes([value]) for kind, value in attrs.items()}
        out = SimpleNamespace(_obj=SimpleNamespace(value=0))
        module.add({int(ck.CKA_VALUE): bytes(16), **given}, out, "C_GenerateKey")
        return int(out._obj.value)

    monkeypatch.setattr(api_security, "_gen_api_security_aes_key", generate)

    def offers(name: Any, *_flags: Any) -> bool:
        return not any(each in str(name) for each in absent)

    return SimpleNamespace(
        raw=raw, sh=1, slot_id=0, has_mechanism=offers, has_mechanism_flag=offers
    )


@pytest.mark.parametrize(
    ("derived", "wanted"),
    [(lambda value: hashlib.sha256(value).digest(), "pass"), (lambda value: value[:32], "fail")],
)
def test_the_key_is_derived_from_the_digest(
    monkeypatch: pytest.MonkeyPatch, derived: Any, wanted: str
) -> None:
    rs = _session(Module(derived=derived), monkeypatch)
    test = test_kdf.TestKeyDeriveSoftware().test_derive_from_digest
    assert outcome(lambda: test(rs)) == wanted
    without = _session(Module(), monkeypatch, "KEY_DERIVATION")
    assert outcome(lambda: test(without)) == "skip"


_USAGE = api_security.TestKeyUsageRestrictions()


@pytest.mark.parametrize(
    ("answers", "wanted"),
    [
        ({}, "pass"),
        ({"encrypt": OK}, "fail"),
        ({"encrypt": int(ck.CKR_KEY_TYPE_INCONSISTENT)}, "xfail"),
    ],
)
@pytest.mark.parametrize(
    "test", [_USAGE.test_encrypt_disabled_removes_capability, _USAGE.test_decrypt_only_key]
)
def test_a_key_that_must_not_encrypt_is_tried(
    monkeypatch: pytest.MonkeyPatch, test: Any, answers: dict[str, int], wanted: str
) -> None:
    assert outcome(lambda: test(_session(Module(**answers), monkeypatch))) == wanted
    # Without a block cipher the attributes are still looked at.
    assert outcome(lambda: test(_session(Module(**answers), monkeypatch, "AES"))) == "pass"


def test_a_decrypt_only_key_has_to_decrypt(monkeypatch: pytest.MonkeyPatch) -> None:
    rs = _session(Module(decrypt=int(ck.CKR_KEY_FUNCTION_NOT_PERMITTED)), monkeypatch)
    with pytest.raises(AssertionError, match="CKR_KEY_FUNCTION_NOT_PERMITTED"):
        _USAGE.test_decrypt_only_key(rs)


@pytest.mark.parametrize(
    ("answers", "wanted"),
    [
        ({}, "pass"),
        ({"keeps": b"dropped"}, "fail"),
        ({"stays_active": True}, "fail"),
        ({"cancel": int(ck.CKR_OPERATION_CANCEL_FAILED)}, "skip"),
        ({"cancel": int(ck.CKR_FUNCTION_FAILED)}, "xfail"),
    ],
)
def test_the_session_is_used_after_a_real_cancel(
    monkeypatch: pytest.MonkeyPatch, answers: dict[str, Any], wanted: str
) -> None:
    module = Module(**answers)
    rs = _session(module, monkeypatch)
    test = test_v30_session.TestSessionCancel().test_cancel_leaves_session_usable
    assert outcome(lambda: test(rs)) == wanted
    assert module.data is None, "the next test would find an active digest"
