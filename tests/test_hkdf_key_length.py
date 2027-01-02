"""HKDF with a base key of another length than the hash: a refusal is right, a wrong answer not.

PKCS#11 v3.0, v3.1 and v3.2, HKDF derive: "the length must be the size of the underlying hash
function". RFC 5869 takes keys of every length, and so do most modules.
"""

from __future__ import annotations

from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any

import pytest
from _pytest.outcomes import Failed, Skipped, XFailed
from cryptography.hazmat.primitives.hashes import SHA256

from pkcs11_check import classification
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_DERIVE,
    CKA_KEY_TYPE,
    CKA_VALUE,
    CKA_VALUE_LEN,
    CKK_GENERIC_SECRET,
    CKM_GENERIC_SECRET_KEY_GEN,
    CKM_SHA256,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_CRYPTOKI_NOT_INITIALIZED,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_KEY_HANDLE_INVALID,
    CKR_KEY_SIZE_RANGE,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
    CKR_SESSION_HANDLE_INVALID,
    CKR_TEMPLATE_INCONSISTENT,
    CKR_VENDOR_DEFINED,
)
from pkcs11_check.testcases import _hkdf_base, _known_answers
from pkcs11_check.testcases import test_kdf_known_answers as kdf
from pkcs11_check.testcases.security import test_kdf_output_cap as output_cap
from pkcs11_check.testcases.security import test_public_session_private_creation as creation
from pkcs11_check.testcases.security import test_scalar_attr_length_extended as lengths
from pkcs11_check.testcases.wycheproof import test_wycheproof_hkdf as hkdf

_SHORT, _RIGHT, _LONG = 22, 32, 33


@pytest.fixture(autouse=True)
def _fresh() -> Iterator[None]:
    classification.clear()
    yield
    classification.clear()


def _answer(rv: int | None) -> Any:
    def derive(*_args: Any, **_kwargs: Any) -> int:
        if rv is not None:
            raise CkrAssertionError("C_DeriveKey", int(rv), operation="C_DeriveKey")
        return 2

    return derive


def _wycheproof(
    monkeypatch: pytest.MonkeyPatch, length: int, rv: int | None, value: bytes = b"\x02"
) -> None:
    monkeypatch.setattr(hkdf, "import_secret_key_negotiated", lambda *_a, **_k: 1)
    monkeypatch.setattr(hkdf, "derive_key", _answer(rv))
    monkeypatch.setattr(hkdf, "read_attributes", lambda *_a, **_k: {CKA_VALUE: value})
    monkeypatch.setattr(hkdf, "destroy_quietly", lambda *_args: None)
    vector = {
        "ikm": "01" * length,
        "salt": "",
        "info": "",
        "okm": "02",
        "size": 1,
        "result": "valid",
        "_sha": "SHA-256",
    }
    rs = SimpleNamespace(raw=object(), sh=1, has_mechanism=lambda _name: True)
    hkdf.test_hkdf(rs, "tc", vector)


def _one_step(
    monkeypatch: pytest.MonkeyPatch, length: int, rv: int | None, value: bytes | None = None
) -> None:
    step = {_SHORT: "extract", _RIGHT: "extract-hash-length"}[length]
    expected = kdf.HKDF_STEPS[step][1]
    monkeypatch.setattr(_known_answers, "import_secret_key_negotiated", lambda *_a, **_k: 1)
    monkeypatch.setattr(kdf, "derive_key", _answer(rv))
    monkeypatch.setattr(kdf, "skip_unless_mechanism", lambda *_args: None)
    told = {CKA_VALUE: expected if value is None else value}
    monkeypatch.setattr(_known_answers, "read_attributes", lambda *_a, **_k: told)
    for module in (kdf, _known_answers):
        monkeypatch.setattr(module, "destroy_quietly", lambda *_args: None, raising=False)
    kdf.test_one_step_of_hkdf(SimpleNamespace(raw=object(), sh=1), step)


_TESTS = [
    pytest.param(_wycheproof, _SHORT, id="wycheproof-short"),
    pytest.param(_wycheproof, _LONG, id="wycheproof-long"),
    pytest.param(_one_step, _SHORT, id="one-step-short"),
]
_RIGHT_TESTS = [
    pytest.param(_wycheproof, id="wycheproof"),
    pytest.param(_one_step, id="one-step"),
]


@pytest.mark.parametrize(("test", "length"), _TESTS)
@pytest.mark.parametrize("rv", [CKR_KEY_SIZE_RANGE, CKR_KEY_TYPE_INCONSISTENT], ids=str)
def test_another_key_length_may_be_refused(
    monkeypatch: pytest.MonkeyPatch, test: Any, length: int, rv: int
) -> None:
    with pytest.raises(Skipped, match=f"{length} bytes.*32 bytes"):
        test(monkeypatch, length, rv)
    assert classification.get_records() == []


@pytest.mark.parametrize("test", _RIGHT_TESTS)
@pytest.mark.parametrize("rv", [CKR_KEY_SIZE_RANGE, CKR_KEY_TYPE_INCONSISTENT], ids=str)
def test_the_right_key_length_must_work(
    monkeypatch: pytest.MonkeyPatch, test: Any, rv: int
) -> None:
    with pytest.raises(XFailed):
        test(monkeypatch, _RIGHT, rv)


@pytest.mark.parametrize(("test", "length"), _TESTS)
@pytest.mark.parametrize(
    "rv",
    [CKR_FUNCTION_FAILED, CKR_DEVICE_ERROR, CKR_MECHANISM_INVALID, CKR_VENDOR_DEFINED + 1],
    ids=["failed", "device", "mechanism", "vendor"],
)
def test_a_code_that_says_nothing_about_the_key_is_still_reported(
    monkeypatch: pytest.MonkeyPatch, test: Any, length: int, rv: int
) -> None:
    with pytest.raises((XFailed, CkrAssertionError)):
        test(monkeypatch, length, rv)


@pytest.mark.parametrize("length", [_SHORT, _RIGHT, _LONG])
@pytest.mark.parametrize(
    "rv",
    [CKR_KEY_HANDLE_INVALID, CKR_SESSION_HANDLE_INVALID, CKR_CRYPTOKI_NOT_INITIALIZED],
    ids=str,
)
def test_a_lost_key_or_session_is_no_refusal(
    monkeypatch: pytest.MonkeyPatch, length: int, rv: int
) -> None:
    with pytest.raises(CkrAssertionError):
        _wycheproof(monkeypatch, length, rv)


@pytest.mark.parametrize(("test", "length"), _TESTS)
def test_a_wrong_answer_for_another_key_length_fails(
    monkeypatch: pytest.MonkeyPatch, test: Any, length: int
) -> None:
    with pytest.raises(Failed):
        test(monkeypatch, length, None, b"\x03" * 32)
    assert [record.reason for record in classification.get_records()] == ["wrong_result"]


@pytest.mark.parametrize(("test", "length"), _TESTS)
def test_another_key_length_may_work(
    monkeypatch: pytest.MonkeyPatch, test: Any, length: int
) -> None:
    test(monkeypatch, length, None)
    assert classification.get_records() == []


@pytest.mark.parametrize(
    "rv",
    [CKR_ATTRIBUTE_VALUE_INVALID, CKR_KEY_SIZE_RANGE, CKR_TEMPLATE_INCONSISTENT],
    ids=["value", "size", "template"],
)
def test_each_test_of_too_many_bytes_takes_the_same_refusals(
    monkeypatch: pytest.MonkeyPatch, rv: int
) -> None:
    rs = SimpleNamespace(raw=object(), sh=1, has_mechanism=lambda _name: True)
    for module in (hkdf, kdf, output_cap):
        monkeypatch.setattr(module, "derive_key", _answer(rv))
        monkeypatch.setattr(module, "destroy_quietly", lambda *_args: None)
    for module in (hkdf, _known_answers, output_cap):
        monkeypatch.setattr(module, "import_secret_key_negotiated", lambda *_a, **_k: 1)
    monkeypatch.setattr(kdf, "skip_unless_mechanism", lambda *_args: None)

    vector = {"ikm": "01" * 32, "salt": "", "info": "", "okm": "", "size": 8161}
    hkdf.test_hkdf(rs, "tc", {**vector, "result": "invalid", "_sha": "SHA-256"})
    kdf.test_hkdf_does_not_expand_beyond_its_limit(rs)
    output_cap.TestHKDFOutputCap().test_hkdf_over_cap_rejected(
        rs, CKM_SHA256, "HKDF_DERIVE", "sha256", 32
    )
    assert classification.get_records() == []


# --- The base keys of the tests about private objects ---------------------------------------


@pytest.mark.parametrize("generates", [True, False])
def test_the_base_key_is_a_secret_as_long_as_the_hash(
    monkeypatch: pytest.MonkeyPatch, generates: bool
) -> None:
    sent: list[tuple[str, dict[Any, Any]]] = []

    def generate(_raw: Any, _sh: int, mechanism: int, attrs: dict[Any, Any]) -> int:
        assert mechanism == CKM_GENERIC_SECRET_KEY_GEN
        sent.append(("C_GenerateKey", {**attrs, "size": attrs[CKA_VALUE_LEN]}))
        return 7

    def create(_raw: Any, _sh: int, key_type: int, value: bytes, attrs: dict[Any, Any]) -> int:
        sent.append(("C_CreateObject", {**attrs, CKA_KEY_TYPE: key_type, "size": len(value)}))
        return 7

    monkeypatch.setattr(_hkdf_base, "gen_secret_key", generate)
    monkeypatch.setattr(_hkdf_base, "import_secret_key", create)
    rs = SimpleNamespace(raw=object(), sh=1, has_mechanism=lambda _name: generates)

    assert _hkdf_base.make_hkdf_base(rs, {CKA_DERIVE: True}) == 7

    ((function, attrs),) = sent
    assert function == _hkdf_base.hkdf_base_function(rs)
    assert function == ("C_GenerateKey" if generates else "C_CreateObject")
    assert (attrs[CKA_KEY_TYPE], attrs["size"]) == (CKK_GENERIC_SECRET, SHA256.digest_size)
    assert attrs[CKA_DERIVE] is True


@pytest.mark.parametrize(
    "test",
    [
        creation.TestPublicSessionPrivateCreation.test_public_cannot_derive_private_hkdf_key,
        creation.TestSOPrivateCreation.test_so_cannot_derive_private_key,
        creation.TestUserPrivateCreationControls.test_user_can_derive_private_key,
    ],
    ids=["public", "so", "user"],
)
def test_no_test_derives_with_hkdf_from_an_aes_key(test: Any) -> None:
    names = set(test.__code__.co_names)
    assert "make_hkdf_base" in names
    assert not names & {"gen_aes_key", "gen_aes_key_or_xfail", "CKK_AES"}


def test_the_length_test_derives_an_aes_key_from_a_generic_secret() -> None:
    test = lengths.TestDeriveKeyAttrLengthMismatch.test_derive_value_len_malformed_length
    names = set(test.__code__.co_names)
    assert "make_hkdf_base" in names
    assert not names & {"gen_aes_key", "gen_aes_key_or_xfail"}
