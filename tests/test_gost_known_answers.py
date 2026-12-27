"""The GOST tests ask for what PKCS#11 v3.2 defines, and compare with known values."""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from ctypes import c_void_p, cast, string_at
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification, compliance
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CK_ATTRIBUTE,
    CKA_GOST28147_PARAMS,
    CKA_GOSTR3410_PARAMS,
    CKA_GOSTR3411_PARAMS,
    CKA_VALUE_LEN,
    CKK_AES,
    CKK_GENERIC_SECRET,
    CKK_GOST28147,
    CKM_GOST28147_KEY_GEN,
    CKM_GOST28147_KEY_WRAP,
    CKM_GOSTR3411_HMAC,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_DEVICE_ERROR,
    CKR_DOMAIN_PARAMS_INVALID,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases import mechanism_helpers, test_mech_wrap
from pkcs11_check.testcases import test_gost as gost
from pkcs11_check.testcases._gost_keys import GOST28147_TC26_Z, gost_key, gost_keypair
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
    """Tables 237 and 248: they MUST be there, and no table has CKA_VALUE_LEN. So ask that first."""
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
    assert gost_key(raw, 1, {}) == 7
    assert gost_keypair(raw, 1) == (8, 9)
    assert int(CKA_GOST28147_PARAMS) in seen[0]
    assert int(CKA_VALUE_LEN) not in seen[0]
    assert {int(CKA_GOSTR3410_PARAMS), int(CKA_GOSTR3411_PARAMS)} <= seen[1]


def _address(pointer: Any) -> int:
    return int(cast(pointer, c_void_p).value or 0)


def test_the_wrong_key_for_the_hmac_is_not_an_allowed_one() -> None:
    """Table 246: CKK_GENERIC_SECRET or CKK_GOST28147."""
    entry: Any = SimpleNamespace(config=MECHANISM_REGISTRY[CKM_GOSTR3411_HMAC])
    assert wrong_secret_key_type(entry) == int(CKK_AES)


class _Picky:
    """A module that makes a key only from a template that it likes."""

    def __init__(self, likes: Callable[[dict[int, bytes]], bool], refusal: int) -> None:
        self.likes, self.refusal = likes, refusal
        self.asked: list[dict[int, bytes]] = []

    def _judge(self, template: Any, count: Any) -> int:
        array = (CK_ATTRIBUTE * int(count)).from_address(_address(template))
        given = {int(a.type): string_at(a.pValue, a.ulValueLen) for a in array}
        self.asked.append(given)
        return 0 if self.likes(given) else self.refusal

    def C_GenerateKey(  # noqa: N802
        self, _sh: Any, _mech: Any, template: Any, count: Any, key: Any
    ) -> int:
        key._obj.value = 7
        return self._judge(template, count)

    def C_GenerateKeyPair(  # noqa: N802
        self, _sh: Any, _mech: Any, pub: Any, n: Any, _priv: Any, _m: Any, a: Any, b: Any
    ) -> int:
        a._obj.value, b._obj.value = 8, 9
        return self._judge(pub, n)


_SET = int(CKA_GOST28147_PARAMS)
_LENGTH = int(CKA_VALUE_LEN)
_TC26_Z = GOST28147_TC26_Z


@pytest.mark.parametrize(
    ("likes", "refusal", "said"),
    [
        (lambda t: _SET in t and _LENGTH not in t, CKR_TEMPLATE_INCONSISTENT, False),
        (
            lambda t: t.get(_SET) == GOST28147_TC26_Z,
            CKR_DOMAIN_PARAMS_INVALID,
            False,
        ),
        (lambda t: _SET in t and _LENGTH in t, CKR_TEMPLATE_INCOMPLETE, True),
        (lambda t: _SET not in t and _LENGTH in t, CKR_ATTRIBUTE_TYPE_INVALID, True),
        (lambda t: _SET not in t and _LENGTH not in t, CKR_ATTRIBUTE_TYPE_INVALID, True),
    ],
    ids=["standard", "another set", "length too", "length only", "neither"],
)
def test_a_module_may_want_another_template_for_a_key(
    likes: Callable[[dict[int, bytes]], bool], refusal: int, said: bool
) -> None:
    compliance.clear_notes()
    raw: Any = _Picky(likes, int(refusal))
    assert gost_key(raw, 1, {}) == 7
    assert _SET in raw.asked[0] and _LENGTH not in raw.asked[0], "the standard form comes first"
    assert bool(compliance.get_notes()) is said


@pytest.mark.parametrize("wants", [True, False], ids=["with sets", "without sets"])
def test_a_module_may_want_another_template_for_a_pair(wants: bool) -> None:
    compliance.clear_notes()
    raw: Any = _Picky(
        lambda t: (int(CKA_GOSTR3410_PARAMS) in t) is wants, int(CKR_ATTRIBUTE_TYPE_INVALID)
    )
    assert gost_keypair(raw, 1) == (8, 9)
    assert int(CKA_GOSTR3410_PARAMS) in raw.asked[0]
    assert bool(compliance.get_notes()) is not wants


@pytest.mark.parametrize(
    "make", [lambda raw: gost_key(raw, 1, {}), lambda raw: gost_keypair(raw, 1)]
)
def test_only_a_refusal_of_the_template_asks_again(make: Callable[[Any], Any]) -> None:
    """An error of the device is no wish for another template, and a final no is the first one."""
    broken = _Picky(lambda _t: False, int(CKR_DEVICE_ERROR))
    with pytest.raises(CkrAssertionError) as caught:
        make(broken)
    assert (caught.value.rv, len(broken.asked)) == (CKR_DEVICE_ERROR, 1)
    answers = iter([int(CKR_TEMPLATE_INCONSISTENT)] + [int(CKR_TEMPLATE_INCOMPLETE)] * 9)
    never = _Picky(lambda _t: False, 0)
    never._judge = lambda *_args: next(answers)  # type: ignore[method-assign]
    with pytest.raises(CkrAssertionError) as caught:
        make(never)
    assert caught.value.rv == CKR_TEMPLATE_INCONSISTENT


@pytest.mark.parametrize("where", ["import", "sign"])
def test_the_hmac_key_may_be_a_gost_key(monkeypatch: pytest.MonkeyPatch, where: str) -> None:
    """Table 246 allows both types, so a module that takes only the other one is right."""
    alive: set[int] = set()

    def take(_raw: Any, _sh: int, kind: int, _value: bytes, **_kwargs: Any) -> int:
        if where == "import" and kind != CKK_GOST28147:
            raise CkrAssertionError("refused", int(CKR_ATTRIBUTE_VALUE_INVALID))
        alive.add(int(kind))
        return int(kind)

    def sign(_raw: Any, _sh: int, key: int, *_args: Any, **_kwargs: Any) -> bytes:
        if key != CKK_GOST28147:
            raise CkrAssertionError("refused", int(CKR_KEY_TYPE_INCONSISTENT))
        return gost.GOSTR3411_HMAC_VALUE

    monkeypatch.setattr(gost, "import_secret_key", take)
    monkeypatch.setattr(gost, "sign_single", sign)
    monkeypatch.setattr(gost, "verify_single", lambda *_args, **_kwargs: True)
    monkeypatch.setattr(gost, "destroy_quietly", lambda _raw, _sh, key: alive.discard(key))
    gost.TestGOSTR3411Digest().test_hmac_sign_verify(_session())
    assert not alive


@pytest.mark.parametrize("wants", ["set", "length", "never"])
def test_the_general_mechanism_tests_offer_the_same_templates(wants: str) -> None:
    likes = {
        "set": lambda t: _SET in t and _LENGTH not in t,
        "length": lambda t: _SET not in t and _LENGTH in t,
        "never": lambda _t: False,
    }[wants]
    raw: Any = _Picky(likes, int(CKR_TEMPLATE_INCOMPLETE))
    session = SimpleNamespace(raw=raw, sh=1, has_mechanism=lambda _name: True)
    config = MECHANISM_REGISTRY[CKM_GOST28147_KEY_GEN]
    entry: Any = SimpleNamespace(mech_id=CKM_GOST28147_KEY_GEN, mech_name="K", config=config)
    rv, _key = mechanism_helpers.ask_for_symmetric_key(session, entry, config)
    assert rv == (CKR_TEMPLATE_INCOMPLETE if wants == "never" else 0)
    assert len(raw.asked) == {"set": 1, "length": 5, "never": 6}[wants]


def test_a_wrapping_key_may_need_another_template() -> None:
    raw: Any = _Picky(lambda t: _SET in t, int(CKR_TEMPLATE_INCOMPLETE))
    session: Any = SimpleNamespace(raw=raw, sh=1, has_mechanism=lambda _name: True)
    config = MECHANISM_REGISTRY[CKM_GOST28147_KEY_WRAP]
    entry: Any = SimpleNamespace(mech_id=CKM_GOST28147_KEY_WRAP, mech_name="W", config=config)
    assert test_mech_wrap._build_generic_cipher_wrap_key(session, entry, config) == 7
    assert _LENGTH not in raw.asked[0], "the standard form comes first"
