"""A digest mechanism for another function is wrong on every token, also on one without it."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases.ckr import (
    test_ckr_codes,
    test_ckr_decrypt,
    test_ckr_derive,
    test_ckr_encrypt,
    test_ckr_keygen,
    test_ckr_wrap,
)

_TESTS = {
    "codes": (test_ckr_codes, "TestCKRMechanismErrors", "test_ckr_mechanism_invalid"),
    "decrypt": (test_ckr_decrypt, "TestDecryptInitErrors", "test_mechanism_invalid"),
    "derive": (test_ckr_derive, "TestDeriveKeyErrors", "test_mechanism_invalid"),
    "encrypt": (test_ckr_encrypt, "TestEncryptInitErrors", "test_mechanism_invalid"),
    "keygen": (test_ckr_keygen, "TestGenerateKeyErrors", "test_mechanism_invalid"),
    "wrap": (test_ckr_wrap, "TestWrapKeyErrors", "test_mechanism_invalid"),
}


@pytest.mark.parametrize("answer", [ck.CKR_MECHANISM_INVALID, ck.CKR_OK])
@pytest.mark.parametrize("name", _TESTS)
def test_a_token_without_sha256_is_asked_too(
    monkeypatch: pytest.MonkeyPatch, name: str, answer: int
) -> None:
    module, group, test = _TESTS[name]
    asked: list[int] = []

    def function(_session: int, mechanism: Any, *_rest: Any) -> int:
        asked.append(mechanism._obj.mechanism)
        return int(answer)

    for helper in ("gen_aes_key_or_xfail", "destroy_quietly"):
        if hasattr(module, helper):
            monkeypatch.setattr(module, helper, lambda *_, **__: 7)
    functions = ("C_EncryptInit", "C_DecryptInit", "C_DeriveKey", "C_GenerateKey", "C_WrapKey")
    rs = SimpleNamespace(
        sh=1,
        raw=SimpleNamespace(**dict.fromkeys(functions, function)),
        has_mechanism=lambda mechanism: mechanism != "SHA256",
    )
    run = getattr(getattr(module, group)(), test)
    arguments = (rs,) if name == "codes" else (rs, False)
    if answer == ck.CKR_OK:
        with pytest.raises(pytest.fail.Exception):
            run(*arguments)
    else:
        run(*arguments)
    assert asked == [ck.CKM_SHA256]
