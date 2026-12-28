"""Verdicts of the AES-KW padding tests against a module that is simulated here."""

from __future__ import annotations

from typing import Any

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.keywrap import aes_key_wrap

from pkcs11_check.compliance import clear_notes, get_notes
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_KEY_TYPE,
    CKA_MODULUS,
    CKA_VALUE,
    CKA_VALUE_LEN,
    CKK_AES,
    CKK_GENERIC_SECRET,
    CKR_ACTION_PROHIBITED,
    CKR_DEVICE_ERROR,
    CKR_GENERAL_ERROR,
    CKR_KEY_SIZE_RANGE,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases import _known_keys as known
from pkcs11_check.testcases import _wrap_keys
from pkcs11_check.testcases import test_aes_kw_padding as kw
from tests._scripted_objects import Attributes, ObjectStore, session, ulong
from tests.test_unnamed_refusals import outcome


class _Session:
    raw = object()
    sh = 1

    @staticmethod
    def has_mechanism(_name: str) -> bool:
        return False

    @staticmethod
    def has_mechanism_flag(_name: Any, _flag: int) -> bool:
        return True


def _pad(data: bytes) -> bytes:
    return data + bytes(-len(data) % 8)


@pytest.fixture(autouse=True)
def _module(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(known, "provision_secret_key", lambda *_a, **_k: 7)
    monkeypatch.setattr(kw, "provision_rsa_private_key", lambda *_a, **_k: 8)
    monkeypatch.setattr(kw, "destroy_quietly", lambda *_a: None)


def _wraps(monkeypatch: pytest.MonkeyPatch, result: bytes | int) -> None:
    def _wrap(*_a: Any, **_k: Any) -> bytes:
        if isinstance(result, int):
            raise CkrAssertionError("C_WrapKey failed", result)
        return result

    monkeypatch.setattr(kw, "wrap_key", _wrap)


_SECRET_BLOB = aes_key_wrap(known.KEK_VALUE, _pad(kw.SECRET_VALUE))


def _secret() -> None:
    kw.TestAesKeyWrapPadding().test_wrap_secret_key_of_unaligned_length(_Session(), None)


def _private() -> None:
    kw.TestAesKeyWrapPadding().test_wrap_private_key_of_unaligned_length(_Session(), None)


def test_the_fixed_key_needs_padding() -> None:
    assert len(kw.RSA_PKCS8) % 8 != 0
    assert len(kw.SECRET_VALUE) == 20


def test_correct_wraps_pass(monkeypatch: pytest.MonkeyPatch) -> None:
    _wraps(monkeypatch, _SECRET_BLOB)
    _secret()
    _wraps(monkeypatch, aes_key_wrap(known.KEK_VALUE, _pad(kw.RSA_PKCS8)))
    _private()


@pytest.mark.parametrize("run", [_secret, _private])
def test_clean_refusal_is_an_expected_failure(monkeypatch: pytest.MonkeyPatch, run: Any) -> None:
    _wraps(monkeypatch, int(CKR_KEY_SIZE_RANGE))
    with pytest.raises(pytest.xfail.Exception):
        run()


@pytest.mark.parametrize("code", [0x1234, int(CKR_DEVICE_ERROR), int(CKR_GENERAL_ERROR)])
@pytest.mark.parametrize("run", [_secret, _private])
def test_an_answer_that_is_no_refusal_fails(
    monkeypatch: pytest.MonkeyPatch, run: Any, code: int
) -> None:
    _wraps(monkeypatch, code)
    with pytest.raises(pytest.fail.Exception):
        run()


@pytest.mark.parametrize(
    "blob",
    [
        aes_key_wrap(known.KEK_VALUE, kw.SECRET_VALUE + b"\x04" * 4),  # other padding
        aes_key_wrap(known.KEK_VALUE, kw.SECRET_VALUE[:16]),  # cut short
        bytes(32),
    ],
)
def test_wrong_secret_blob_fails(monkeypatch: pytest.MonkeyPatch, blob: bytes) -> None:
    _wraps(monkeypatch, blob)
    with pytest.raises(pytest.fail.Exception):
        _secret()


@pytest.mark.parametrize(
    "blob",
    [
        aes_key_wrap(known.KEK_VALUE, kw.RSA_PKCS8[: len(kw.RSA_PKCS8) // 8 * 8]),  # cut short
        aes_key_wrap(known.KEK_VALUE, kw.RSA_PKCS8 + b"\x01" * (-len(kw.RSA_PKCS8) % 8)),
        aes_key_wrap(known.KEK_VALUE, _pad(kw.RSA_PKCS8) + bytes(8)),  # one block too many
        aes_key_wrap(bytes(32), _pad(kw.RSA_PKCS8)),  # not under our key
    ],
)
def test_wrong_private_blob_fails(monkeypatch: pytest.MonkeyPatch, blob: bytes) -> None:
    _wraps(monkeypatch, blob)
    with pytest.raises(pytest.fail.Exception):
        _private()


def test_generated_secret_runs_without_an_import_path(monkeypatch: pytest.MonkeyPatch) -> None:
    def _no_path(*_a: Any, **_k: Any) -> int:
        pytest.skip("no import path")

    value = bytes(range(100, 120))
    monkeypatch.setattr(known, "provision_secret_key", _no_path)
    monkeypatch.setattr(known, "gen_aes_key_or_xfail", lambda *_a, **_k: 3)
    monkeypatch.setattr(kw, "gen_secret_or_xfail", lambda *_a, **_k: 4)
    monkeypatch.setattr(
        known,
        "read_attributes",
        lambda _r, _s, handle, _a: {CKA_VALUE: known.KEK_VALUE if handle == 3 else value},
    )
    _wraps(monkeypatch, aes_key_wrap(known.KEK_VALUE, _pad(value)))
    _secret()
    _wraps(monkeypatch, bytes(40))  # wrong length for 20 bytes
    with pytest.raises(pytest.fail.Exception):
        _secret()


class _Generates(ObjectStore):
    """Makes the value of a generated key, or refuses to generate with ``code``."""

    def __init__(self, code: int = 0) -> None:
        super().__init__()
        self.code = code
        self.generated = 0

    def add(self, attributes: Attributes, out: Any, operation: str) -> int:
        if self.code:
            return self.code
        self.generated += 1
        size = int.from_bytes(attributes[int(CKA_VALUE_LEN)][:4], "little")
        attributes[int(CKA_VALUE)] = bytes((self.generated * 50 + i) % 256 for i in range(size))
        return super().add(attributes, out, operation)


def _refuses(monkeypatch: pytest.MonkeyPatch, code: int, *key_types: int) -> None:
    """C_CreateObject refuses keys of ``key_types`` with ``code``."""

    def provide(_rs: Any, _cfg: Any, key_type: int, *_a: Any, **_k: Any) -> int:
        if key_type not in key_types:
            return 7
        exc = CkrAssertionError("refused", int(code), "C_CreateObject")
        exc.wanted_ok = True
        raise exc

    monkeypatch.setattr(known, "provision_secret_key", provide)


def _wraps_like_a_correct_module(monkeypatch: pytest.MonkeyPatch, module: ObjectStore) -> None:
    fixed = {CKK_AES: known.KEK_VALUE, CKK_GENERIC_SECRET: kw.SECRET_VALUE}

    def value(handle: int, key_type: int) -> bytes:
        if handle == 7:
            return fixed[key_type]
        assert module.objects[handle][int(CKA_KEY_TYPE)] == ulong(int(key_type))
        return module.objects[handle][int(CKA_VALUE)]

    def wrap(_raw: Any, _sh: int, kek: int, key: int, _mech: Any) -> bytes:
        return aes_key_wrap(value(kek, CKK_AES), _pad(value(key, CKK_GENERIC_SECRET)))

    monkeypatch.setattr(kw, "wrap_key", wrap)


@pytest.mark.parametrize(
    "code", [CKR_TEMPLATE_INCONSISTENT, CKR_ACTION_PROHIBITED, CKR_KEY_TYPE_INCONSISTENT]
)
@pytest.mark.parametrize(
    "refused", [(CKK_AES,), (CKK_GENERIC_SECRET,), (CKK_AES, CKK_GENERIC_SECRET)]
)
def test_a_generated_key_replaces_a_refused_import(
    monkeypatch: pytest.MonkeyPatch, refused: tuple[int, ...], code: int
) -> None:
    """Also a token that refuses only one type of key gets its wrapping tested."""
    module = _Generates()
    _refuses(monkeypatch, code, *refused)
    _wraps_like_a_correct_module(monkeypatch, module)
    test = kw.TestAesKeyWrapPadding().test_wrap_secret_key_of_unaligned_length
    clear_notes()
    test(session(module), None)
    assert module.generated == len(refused)
    assert any("used a generated key instead" in str(each) for each in get_notes())
    clear_notes()
    _wraps(monkeypatch, bytes(32))
    with pytest.raises(pytest.fail.Exception):
        test(session(module), None)


@pytest.mark.parametrize(
    ("code", "keygen"),
    [
        (CKR_DEVICE_ERROR, 0),
        (0x1234, 0),
        (CKR_ACTION_PROHIBITED, int(CKR_MECHANISM_INVALID)),
        (CKR_ACTION_PROHIBITED, int(CKR_KEY_SIZE_RANGE)),
    ],
)
def test_the_error_of_the_import_stays_if_nothing_replaces_it(
    monkeypatch: pytest.MonkeyPatch, code: int, keygen: int
) -> None:
    module = _Generates(keygen)
    _refuses(monkeypatch, code, CKK_AES)
    with pytest.raises(CkrAssertionError) as caught:
        kw.TestAesKeyWrapPadding().test_wrap_secret_key_of_unaligned_length(session(module), None)
    assert (caught.value.rv, caught.value.operation) == (code, "C_CreateObject")
    assert not module.generated


@pytest.mark.parametrize("signs", [True, False], ids=["signature", "modulus"])
@pytest.mark.parametrize("other_key", [False, True])
def test_unwrap_of_a_padded_private_key(
    monkeypatch: pytest.MonkeyPatch, signs: bool, other_key: bool
) -> None:
    """The unwrapped key signs like the one that was wrapped, or has at least its modulus."""
    seen: list[bytes] = []

    def _unwrap(*_a: Any, **kwargs: Any) -> int:
        seen.append(kwargs["wrapped_key"])
        return 9

    key = kw._load_rsa(kw.RSA_PKCS8)
    right = {
        "sign_single": key.sign(b"unwrapped private key", padding.PKCS1v15(), hashes.SHA256()),
        "read_attributes": key.public_key().public_numbers().n.to_bytes(256, "big"),
    }
    answer = {name: bytes(256) if other_key else value for name, value in right.items()}
    monkeypatch.setattr(kw, "unwrap_key_for_mechanism_roundtrip", _unwrap)
    monkeypatch.setattr(_wrap_keys, "sign_single", lambda *_a, **_k: answer["sign_single"])
    monkeypatch.setattr(
        _wrap_keys, "read_attributes", lambda *_a: {CKA_MODULUS: answer["read_attributes"]}
    )
    monkeypatch.setattr(
        _Session, "has_mechanism", staticmethod(lambda name: signs or name != "SHA256_RSA_PKCS")
    )
    test = kw.TestAesKeyWrapPadding().test_unwrap_padded_private_key
    assert outcome(lambda: test(_Session(), None)) == ("fail" if other_key else "pass")
    assert seen == [aes_key_wrap(known.KEK_VALUE, _pad(kw.RSA_PKCS8))]
