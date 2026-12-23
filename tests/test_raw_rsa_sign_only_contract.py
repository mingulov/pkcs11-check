"""Verdict contracts of the raw RSA sign-only test (C_Sign with CKM_RSA_X_509).

The production test runs against a scripted token with real RSA arithmetic. Refusing raw
signing and performing it are both conformant and must pass (the latter with a note);
decrypting through C_DecryptInit or returning a wrong signature must fail.
"""

from __future__ import annotations

import ctypes
from collections.abc import Iterator
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check import compliance
from pkcs11_check.raw import types_std
from pkcs11_check.raw.types_std import (
    CKA_DECRYPT,
    CKA_MODULUS,
    CKA_PUBLIC_EXPONENT,
    CKA_SIGN,
    CKA_UNWRAP,
    CKR_ATTRIBUTE_SENSITIVE,
    CKR_FUNCTION_FAILED,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
    CKR_OK,
)
from pkcs11_check.testcases import test_key_usage_policy as subject
from tests._skip_assert import assert_skips

_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048).private_numbers()
_N, _E, _D = _KEY.public_numbers.n, _KEY.public_numbers.e, _KEY.d
_PUBLIC, _PRIVATE = 11, 12


class _Token:
    """The raw module and the session wrapper (``rs``) in one object."""

    def __init__(
        self, *bugs: str, refusal: int = CKR_KEY_FUNCTION_NOT_PERMITTED, absent: str = ""
    ) -> None:
        self.bugs, self.refusal, self.absent = set(bugs), int(refusal), absent
        self.raw, self.sh = self, 1
        self.destroyed: list[int] = []
        self.signed = False
        self.private_template: dict[int, bytes] = {}

    def has_mechanism(self, name: str) -> bool:
        return name != self.absent

    def C_GenerateKeyPair(self, *args: Any) -> int:  # noqa: N802
        template, count = args[-4], args[-3]
        self.private_template = {
            int(template[i].type): ctypes.string_at(template[i].pValue, template[i].ulValueLen)
            for i in range(count)
        }
        args[-2]._obj.value, args[-1]._obj.value = _PUBLIC, _PRIVATE
        return int(CKR_OK)

    def C_GetAttributeValue(  # noqa: N802
        self, _sh: int, _handle: int, tmpl: Any, count: int
    ) -> int:
        values = {
            int(CKA_DECRYPT): b"\x01" if "decrypt_flag_ignored" in self.bugs else b"\x00",
            int(CKA_MODULUS): _N.to_bytes(256, "big"),
            int(CKA_PUBLIC_EXPONENT): _E.to_bytes(3, "big"),
        }
        if "decrypt_flag_sealed" in self.bugs:
            del values[int(CKA_DECRYPT)]
        if "modulus_sealed" in self.bugs:
            del values[int(CKA_MODULUS)]
        attrs = tmpl._obj if hasattr(tmpl, "_obj") else tmpl
        rv = int(CKR_OK)
        for index in range(count):
            attr = attrs[index]
            value = values.get(int(attr.type))
            if value is None:
                attr.ulValueLen = types_std.CK_UNAVAILABLE_INFORMATION
                rv = int(CKR_ATTRIBUTE_SENSITIVE)
                continue
            if attr.pValue:
                ctypes.memmove(attr.pValue, value, len(value))
            attr.ulValueLen = len(value)
        return rv

    def C_DecryptInit(self, _sh: int, _mech: Any, _key: int) -> int:  # noqa: N802
        return int(CKR_OK) if "decrypt_allowed" in self.bugs else self.refusal

    def C_SignInit(self, _sh: int, _mech: Any, _key: int) -> int:  # noqa: N802
        return self.refusal if "sign_init_refused" in self.bugs else int(CKR_OK)

    def C_Sign(  # noqa: N802
        self, _sh: int, data: Any, length: int, out: Any, size: Any
    ) -> int:
        if "sign_refused" in self.bugs:
            return int(CKR_FUNCTION_FAILED)
        value = pow(int.from_bytes(bytes(data)[:length], "big"), _D, _N)
        result = value.to_bytes(256, "big")
        if "wrong_signature" in self.bugs:
            result = result[::-1]
        if "short_signature" in self.bugs:
            result = result[:-1]
        ctypes.memmove(out, result, len(result))
        size._obj.value = len(result)
        self.signed = True
        return int(CKR_OK)

    def C_DestroyObject(self, _sh: int, handle: int) -> int:  # noqa: N802
        self.destroyed.append(handle)
        return int(CKR_OK)


@pytest.fixture(autouse=True)
def _clean_records() -> Iterator[None]:
    C.clear()
    compliance.clear_notes()
    yield
    C.clear()
    compliance.clear_notes()


def _run(token: _Token) -> str:
    method = subject.TestRSAKeyUsagePolicy().test_sign_only_rsa_raw_sign_does_not_decrypt
    try:
        method(token)
    except pytest.skip.Exception:
        return "skip"
    except pytest.fail.Exception as exc:
        outcome = "xfail" if isinstance(exc, pytest.xfail.Exception) else "fail"
    else:
        outcome = "pass"
    assert token.destroyed == [_PUBLIC, _PRIVATE]
    return outcome


def test_a_module_that_signs_passes_with_a_note() -> None:
    token = _Token()
    assert _run(token) == "pass"
    assert token.signed
    # The key really is sign-only.
    wanted = {CKA_DECRYPT: b"\x00", CKA_SIGN: b"\x01", CKA_UNWRAP: b"\x00"}
    assert {name: token.private_template.get(int(name)) for name in wanted} == wanted
    assert "decrypts through C_Sign" in compliance.get_notes()[-1].description


@pytest.mark.parametrize("bug", ["sign_init_refused", "sign_refused"])
@pytest.mark.parametrize("refusal", [CKR_KEY_FUNCTION_NOT_PERMITTED, CKR_MECHANISM_INVALID])
def test_a_module_that_refuses_raw_signing_passes(bug: str, refusal: int) -> None:
    assert _run(_Token(bug, refusal=refusal)) == "pass"
    notes = [entry.description for entry in compliance.get_notes()]
    if bug == "sign_refused":
        assert len(notes) == 1 and "C_Sign then refused with CKR_FUNCTION_FAILED" in notes[0]
    else:
        assert not notes


@pytest.mark.parametrize("bug", ["wrong_signature", "short_signature"])
def test_a_wrong_signature_fails(bug: str) -> None:
    assert _run(_Token(bug)) == "fail"
    assert C.get_records()[-1].reason == "wrong_result"
    assert not compliance.get_notes()


def test_allowed_decrypt_init_fails() -> None:
    token = _Token("decrypt_allowed")
    assert _run(token) == "fail"
    assert C.get_records()[-1].operation == "C_DecryptInit"
    assert not token.signed


def test_an_ignored_decrypt_flag_fails_and_is_not_probed() -> None:
    token = _Token("decrypt_flag_ignored")
    assert _run(token) == "fail"
    assert not token.signed


def test_another_decrypt_refusal_xfails_after_the_sign_check() -> None:
    token = _Token(refusal=CKR_KEY_TYPE_INCONSISTENT)
    assert _run(token) == "xfail"
    assert token.signed


def test_a_wrong_signature_outranks_the_refusal_code() -> None:
    assert _run(_Token("wrong_signature", refusal=CKR_KEY_TYPE_INCONSISTENT)) == "fail"


@pytest.mark.parametrize("bug", ["decrypt_flag_sealed", "modulus_sealed"])
def test_an_unreadable_attribute_xfails(bug: str) -> None:
    token = _Token(bug)
    assert _run(token) == "xfail"
    assert not token.signed


def test_skips_without_raw_rsa() -> None:
    assert_skips(
        subject.TestRSAKeyUsagePolicy().test_sign_only_rsa_raw_sign_does_not_decrypt,
        _Token(absent="RSA_X_509"),
        match="CKM_RSA_X_509 not supported",
    )
