"""The GOST tests ask for what PKCS#11 v3.2 defines, and compare with known values."""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw.types_std import (
    CK_ATTRIBUTE,
    CKA_GOST28147_PARAMS,
    CKA_GOSTR3410_PARAMS,
    CKA_GOSTR3411_PARAMS,
    CKA_VALUE_LEN,
    CKK_AES,
    CKK_GENERIC_SECRET,
    CKM_GOSTR3411_HMAC,
)
from pkcs11_check.testcases import test_gost as gost
from pkcs11_check.testcases._key_type_contracts import wrong_secret_key_type
from pkcs11_check.testcases.mechanism_registry import MECHANISM_REGISTRY

_ANSWERS = {**gost.GOSTR3411_DIGESTS}


def _session(**raw: Any) -> Any:
    return SimpleNamespace(raw=SimpleNamespace(**raw), sh=1, has_mechanism=lambda _name: True)


def _right(data: bytes) -> bytes:
    return _ANSWERS[data]


def _sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def _short(data: bytes) -> bytes:
    return _ANSWERS[data][:20]


@pytest.mark.parametrize(("digest", "passes"), [(_right, True), (_sha256, False), (_short, False)])
def test_another_hash_is_no_gost_digest(
    monkeypatch: pytest.MonkeyPatch, digest: Callable[[bytes], bytes], passes: bool
) -> None:
    monkeypatch.setattr(gost, "digest_single", lambda _raw, _sh, _mech, data: digest(data))
    classification.clear()
    test = gost.TestGOSTR3411Digest().test_digest
    if passes:
        test(_session())
        assert not classification.get_records()
        return
    with pytest.raises(pytest.fail.Exception, match="GOST R 34.11-94"):
        test(_session())
    assert classification.get_records()[0].reason == "wrong_result"


@pytest.mark.parametrize("right", [True, False])
def test_the_hmac_is_compared_and_its_key_is_generic(
    monkeypatch: pytest.MonkeyPatch, right: bool
) -> None:
    kinds: list[int] = []

    def take(_raw: Any, _sh: int, kind: int, _value: bytes, **_kwargs: Any) -> int:
        kinds.append(int(kind))
        return 5

    mac = gost.GOSTR3411_HMAC_VALUE if right else bytes(32)
    monkeypatch.setattr(gost, "import_secret_key", take)
    monkeypatch.setattr(gost, "sign_single", lambda *_args, **_kwargs: mac)
    monkeypatch.setattr(gost, "verify_single", lambda *_args, **_kwargs: True)
    monkeypatch.setattr(gost, "destroy_quietly", lambda *_args: None)
    test = gost.TestGOSTR3411Digest().test_hmac_sign_verify
    if right:
        test(_session())
    else:
        with pytest.raises(pytest.fail.Exception, match="CKM_GOSTR3411_HMAC"):
            test(_session())
    assert kinds == [int(CKK_GENERIC_SECRET)]


def test_keys_are_generated_with_their_parameters() -> None:
    """Tables 237 and 248: they MUST be there, and no table has CKA_VALUE_LEN."""
    seen: list[set[int]] = []

    def note(template: Any, count: int) -> None:
        array = (CK_ATTRIBUTE * int(count)).from_address(
            template if isinstance(template, int) else _address(template)
        )
        seen.append({int(each.type) for each in array})

    def one(_sh: Any, _mech: Any, template: Any, count: Any, key: Any) -> int:
        note(template, count)
        key._obj.value = 7
        return 0

    def pair(_sh: Any, _mech: Any, pub: Any, n: Any, _priv: Any, _m: Any, a: Any, b: Any) -> int:
        note(pub, n)
        a._obj.value, b._obj.value = 8, 9
        return 0

    raw: Any = SimpleNamespace(C_GenerateKey=one, C_GenerateKeyPair=pair)
    assert gost._gost_key(raw, 1, {}) == 7
    assert gost._gost_keypair(raw, 1) == (8, 9)
    assert int(CKA_GOST28147_PARAMS) in seen[0]
    assert int(CKA_VALUE_LEN) not in seen[0]
    assert {int(CKA_GOSTR3410_PARAMS), int(CKA_GOSTR3411_PARAMS)} <= seen[1]


def _address(pointer: Any) -> int:
    from ctypes import c_void_p, cast

    return int(cast(pointer, c_void_p).value or 0)


def test_the_wrong_key_for_the_hmac_is_not_an_allowed_one() -> None:
    """Table 246: CKK_GENERIC_SECRET or CKK_GOST28147."""
    entry: Any = SimpleNamespace(config=MECHANISM_REGISTRY[CKM_GOSTR3411_HMAC])
    assert wrong_secret_key_type(entry) == int(CKK_AES)
