# ruff: noqa: N802 - the functions of a module
"""A signature with each size of key: each fault is found, and a right module is not blamed."""

from __future__ import annotations

import hashlib
from collections.abc import Iterator
from ctypes import memmove, string_at
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.api import ckm_name
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases import test_signature_key_sizes as sizes
from pkcs11_check.testcases._key_strength import _LENGTHS
from pkcs11_check.testcases._known_domains import dsa_domain
from pkcs11_check.testcases.mechanism_registry import MECHANISM_REGISTRY
from tests._scripted_objects import Attributes, KeyMakingStore, parse, session, ulong

OK = int(ck.CKR_OK)
PRIME, SUBPRIME, BASE, VALUE, SET = (
    int(each)
    for each in (ck.CKA_PRIME, ck.CKA_SUBPRIME, ck.CKA_BASE, ck.CKA_VALUE, ck.CKA_PARAMETER_SET)
)
_SECRET, _NONCE = 0x1234567, 0x7654321
CASES = [(case.values[0], case.values[1]) for case in sizes._CASES]
DSA = [(mechanism, key) for mechanism, key in CASES if key.generator == ck.CKM_DSA_KEY_PAIR_GEN]
_EACH = pytest.mark.parametrize(
    ("mechanism", "key"), CASES, ids=[str(case.id) for case in sizes._CASES]
)
_ML_DSA_65 = (int(ck.CKM_HASH_ML_DSA), sizes._ML_DSA_KEYS[1])
_SLH_192F = (int(ck.CKM_HASH_SLH_DSA_SHA256), sizes._FAST[2])


def _number(value: bytes) -> int:
    return int.from_bytes(value, "big")


class _Module(KeyMakingStore):
    """It signs with each key. ``bad`` names the sizes with a ``fault``."""

    def __init__(self, fault: str = "", bad: object = None, code: int = 0) -> None:
        super().__init__(fault)
        self.bad, self.code = bad, code
        self.low, self.high = 1024, 3072
        self.made: list[int] = []

    def C_GetMechanismInfo(self, _slot: int, _mechanism: int, out: Any) -> int:
        out._obj.ulMinKeySize, out._obj.ulMaxKeySize = self.low, self.high
        return OK

    def _size(self, key: Attributes) -> int:
        if prime := key.get(PRIME):
            return 8 * len(prime)
        return int.from_bytes(key[SET], "little")

    def _has(self, fault: str, key: Attributes) -> bool:
        return self.fault == fault and self._size(key) == self.bad

    def C_GenerateKeyPair(self, _session: int, mechanism: Any, *rest: Any) -> int:
        given = parse(rest[0], rest[1])
        self.made.append(self._size(given))
        if self._has("no key", given):
            return self.code
        if PRIME in given:
            base, prime = _number(given[BASE]), _number(given[PRIME])
            given[VALUE] = pow(base, _SECRET, prime).to_bytes(len(given[PRIME]), "big")
        else:
            given[VALUE] = bytes(self._lengths(mechanism._obj.mechanism, given)[0])
        for out in rest[4:]:
            self.add(dict(given), out, "C_GenerateKeyPair")
        return OK

    def _lengths(self, generator: int, key: Attributes) -> tuple[int, int | None]:
        return _LENGTHS[int(generator), self._size(key)]

    def C_SignInit(self, _session: int, mechanism: Any, key: int) -> int:
        self.mechanism, self.key = mechanism._obj.mechanism, self.objects[key]
        needs_one = self.mechanism in (ck.CKM_HASH_ML_DSA, ck.CKM_HASH_SLH_DSA)
        assert bool(mechanism._obj.pParameter) is needs_one
        return self.code if self._has("no signature", self.key) else OK

    def _signature(self, data: bytes) -> bytes:
        if PRIME not in self.key:
            generator = (
                ck.CKM_ML_DSA_KEY_PAIR_GEN
                if self.mechanism == ck.CKM_HASH_ML_DSA
                else ck.CKM_SLH_DSA_KEY_PAIR_GEN
            )
            size = self._lengths(generator, self.key)[1] or 0
            return hashlib.shake_128(ulong(self.mechanism) + data).digest(size)
        if self.mechanism == ck.CKM_DSA:
            digest = data
        else:
            digest = hashlib.new(ckm_name(self.mechanism)[8:].lower(), data).digest()
        prime, order, base = (_number(self.key[each]) for each in (PRIME, SUBPRIME, BASE))
        half = len(self.key[SUBPRIME])
        r = pow(base, _NONCE, prime) % order
        s = pow(_NONCE, -1, order) * (_number(digest[:half]) + _SECRET * r) % order
        return r.to_bytes(half, "big") + s.to_bytes(half, "big")

    def C_Sign(self, _session: int, data: Any, size: int, out: Any, length: Any) -> int:
        made = self._signature(string_at(data, size))
        if self._has("wrong signature", self.key):
            made = bytes([made[0] ^ 1]) + made[1:]
        if out:
            memmove(out, made, len(made))
        length._obj.value = len(made)
        return OK

    C_VerifyInit = C_SignInit

    def C_Verify(self, _session: int, data: Any, size: int, given: Any, length: int) -> int:
        genuine = string_at(given, length) == self._signature(string_at(data, size))
        # A module that makes a wrong signature accepts it too.
        genuine = genuine or self.fault == "wrong signature"
        if self._has("own signature", self.key) or not genuine:
            return int(ck.CKR_SIGNATURE_INVALID)
        return OK


@pytest.fixture(autouse=True)
def _fresh(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """The host accepts the signatures of ML-DSA that the module makes up."""
    monkeypatch.setattr(sizes, "ml_dsa_local", lambda *_args, **_more: True)
    classification.clear()
    yield
    classification.clear()


def _pairs(module: _Module) -> Any:
    return sizes._Pairs().use(session(module), lambda: 1)


@_EACH
def test_a_right_module_passes(mechanism: int, key: Any) -> None:
    module = _Module()
    sizes.test_sign_and_verify(_pairs(module), mechanism, key)
    assert module.made == [key.size]
    assert not classification.get_records()


def test_each_mechanism_signs_with_each_offered_key() -> None:
    """That no mechanism and no set is missing here, compared with the registry."""
    used: dict[int, set[int]] = {}
    for mechanism, key in CASES:
        used.setdefault(mechanism, set()).add(key.size)
    names = {
        mechanism: ckm_name(mechanism)
        for mechanism, config in MECHANISM_REGISTRY.items()
        if config.expected_flags & ck.CKF_SIGN
    }
    dsa = {each for each, name in names.items() if name.startswith("CKM_DSA")}
    slh_dsa = {each for each, name in names.items() if name.startswith("CKM_HASH_SLH_DSA")}
    assert set(used) == dsa | slh_dsa | {ck.CKM_HASH_ML_DSA}
    sets = {
        maker: {size for made_by, size in _LENGTHS if made_by == maker}
        for maker in (ck.CKM_ML_DSA_KEY_PAIR_GEN, ck.CKM_SLH_DSA_KEY_PAIR_GEN)
    }
    assert all(used[each] == {1024, 2048, 3072} for each in dsa)
    assert used[ck.CKM_HASH_ML_DSA] == sets[ck.CKM_ML_DSA_KEY_PAIR_GEN]
    assert used[ck.CKM_HASH_SLH_DSA] == sets[ck.CKM_SLH_DSA_KEY_PAIR_GEN]
    assert all(len(used[each]) >= 6 for each in slh_dsa)


@pytest.mark.parametrize(("mechanism", "key"), DSA)
def test_a_wrong_signature_of_dsa_fails(mechanism: int, key: Any) -> None:
    """The module accepts it, so only the host finds it."""
    with pytest.raises(pytest.fail.Exception):
        sizes.test_sign_and_verify(_pairs(_Module("wrong signature", key.size)), mechanism, key)
    assert classification.get_records()[-1].reason == "wrong_result"


def test_a_wrong_signature_of_ml_dsa_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sizes, "ml_dsa_local", lambda *_args, **_more: False)
    with pytest.raises(pytest.fail.Exception):
        sizes.test_sign_and_verify(_pairs(_Module()), *_ML_DSA_65)


@_EACH
def test_a_module_that_refuses_its_own_signature_fails(mechanism: int, key: Any) -> None:
    with pytest.raises(pytest.fail.Exception):
        sizes.test_sign_and_verify(_pairs(_Module("own signature", key.size)), mechanism, key)


def test_a_host_without_ml_dsa_leaves_it_to_the_module(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sizes, "ml_dsa_local", lambda *_args, **_more: None)
    sizes.test_sign_and_verify(_pairs(_Module()), *_ML_DSA_65)
    with pytest.raises(pytest.fail.Exception):
        bad = _Module("own signature", _ML_DSA_65[1].size)
        sizes.test_sign_and_verify(_pairs(bad), *_ML_DSA_65)


@pytest.mark.parametrize(
    ("case", "may"),
    [
        (_SLH_192F, True),
        ((int(ck.CKM_HASH_SLH_DSA_SHA384), sizes._FAST[2]), False),
        ((int(ck.CKM_DSA_SHA1), sizes._DSA_KEYS[1]), True),
        ((int(ck.CKM_DSA_SHA224), sizes._DSA_KEYS[1]), False),
        (_ML_DSA_65, False),
    ],
)
def test_a_module_may_refuse_a_hash_that_is_weaker_than_the_key(case: Any, may: bool) -> None:
    mechanism, key = case
    refused = pytest.skip.Exception if may else CkrAssertionError
    module = _Module("no signature", key.size, int(ck.CKR_KEY_SIZE_RANGE))
    with pytest.raises(refused):
        sizes.test_sign_and_verify(_pairs(module), mechanism, key)


@pytest.mark.parametrize(
    "code",
    [
        ck.CKR_GENERAL_ERROR,
        ck.CKR_KEY_TYPE_INCONSISTENT,
        ck.CKR_MECHANISM_INVALID,
        ck.CKR_MECHANISM_PARAM_INVALID,
    ],
)
def test_a_code_about_something_else_is_no_answer_to_the_hash(code: int) -> None:
    """The mechanism is announced, the key has its type, and there is no parameter."""
    mechanism, key = _SLH_192F
    module = _Module("no signature", key.size, int(code))
    with pytest.raises(CkrAssertionError):
        sizes.test_sign_and_verify(_pairs(module), mechanism, key)


def test_a_dsa_size_that_is_not_announced_is_not_tried() -> None:
    module = _Module()
    module.high = 2048
    with pytest.raises(pytest.skip.Exception, match="for 1024 to 2048 bits"):
        sizes.test_sign_and_verify(_pairs(module), int(ck.CKM_DSA), sizes._DSA_KEYS[2])
    assert not module.made


def test_an_announced_dsa_size_without_keys_is_no_skip() -> None:
    module = _Module("no key", 3072, int(ck.CKR_ATTRIBUTE_VALUE_INVALID))
    with pytest.raises(CkrAssertionError):
        sizes.test_sign_and_verify(_pairs(module), int(ck.CKM_DSA), sizes._DSA_KEYS[2])


def test_a_parameter_set_that_the_token_does_not_have_is_asked_for_once() -> None:
    _mechanism, key = _SLH_192F
    module = _Module("no key", key.size, int(ck.CKR_ATTRIBUTE_VALUE_INVALID))
    pairs = _pairs(module)
    for mechanism in (ck.CKM_HASH_SLH_DSA, ck.CKM_HASH_SLH_DSA_SHA512):
        with pytest.raises(pytest.skip.Exception, match=key.name):
            sizes.test_sign_and_verify(pairs, int(mechanism), key)
    assert module.made == [key.size]


@pytest.mark.parametrize("bits", [1024, 2048, 3072])
def test_the_domain_parameters_belong_together(bits: int) -> None:
    domain = {int(each): _number(value) for each, value in dsa_domain(bits).items()}
    prime, order, base = (domain[each] for each in (PRIME, SUBPRIME, BASE))
    assert prime.bit_length() == bits
    assert (prime - 1) % order == 0
    assert base not in (0, 1) and pow(base, order, prime) == 1
    assert pow(2, prime - 1, prime) == pow(2, order - 1, order) == 1
