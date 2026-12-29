"""The HMAC round trip of a module checks the MAC, not only its length."""

from __future__ import annotations

import hmac
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import CKR_KEY_FUNCTION_NOT_PERMITTED
from pkcs11_check.testcases import test_sign
from tests.test_unnamed_refusals import outcome


@pytest.mark.parametrize(
    ("fault", "expected"),
    [
        ("", "pass"),
        ("says no", "fail"),
        ("takes everything", "fail"),
        ("short", "fail"),
        ("no verify", "xfail"),
        ("not offered", "skip"),
    ],
)
def test_the_mac_is_verified(monkeypatch: pytest.MonkeyPatch, fault: str, expected: str) -> None:
    def sign(_raw: Any, _sh: int, _key: int, _mech: Any, data: bytes, **_kwargs: Any) -> bytes:
        mac = hmac.digest(b"key", data, "sha256")
        return mac[:20] if fault == "short" else mac

    def verify(
        _raw: Any, _sh: int, _key: int, _mech: Any, data: bytes, mac: bytes, **_kwargs: Any
    ) -> bool:
        if fault == "no verify":
            raise CkrAssertionError("C_VerifyInit", CKR_KEY_FUNCTION_NOT_PERMITTED)
        if fault == "takes everything":
            return True
        return fault != "says no" and mac == hmac.digest(b"key", data, "sha256")

    monkeypatch.setattr(test_sign, "gen_aes_key", lambda *_args, **_kwargs: 5)
    monkeypatch.setattr(test_sign, "sign_single", sign)
    monkeypatch.setattr(test_sign, "verify_single", verify)
    monkeypatch.setattr(test_sign, "destroy_quietly", lambda *_args: None)
    rs: Any = SimpleNamespace(
        raw=object(),
        sh=1,
        has_mechanism=lambda _name: True,
        has_mechanism_flag=lambda _mechanism, _flag: fault != "not offered",
    )
    assert outcome(lambda: test_sign.TestHMACSign().test_hmac_sha256_sign_verify(rs)) == expected
    assert bool(classification.get_records()) == (expected in ("fail", "xfail"))
