"""The tests of the KEMs of the PKCS #11 3.3 draft, with a good token and with wrong ones."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.raw.rv import ever_accepted
from pkcs11_check.raw.types_std import CKA_SEED, CKA_VALUE
from pkcs11_check.testcases import test_draft_kem as kem_tests
from pkcs11_check.testcases._draft_kems import COMPOSITE_KEM_SETS, DRAFT_KEMS, FRODO_KEMS, DraftKem
from tests._draft_kem_token import DraftKemToken

_BY_NAME = {kem.name: kem for kem in DRAFT_KEMS}
_FRODO, _X25519 = _BY_NAME["FRODOKEM_640_SHAKE"], _BY_NAME["MLKEM768_X25519"]
_P256, _RSA = _BY_NAME["MLKEM768_ECDH_P256"], _BY_NAME["MLKEM768_RSA2048"]
_FEW = (_FRODO, _X25519, _P256, _RSA)


@pytest.fixture(autouse=True)
def _clean() -> Iterator[None]:
    C.clear()
    before = set(ever_accepted)
    yield
    ever_accepted.clear()
    ever_accepted.update(before)
    C.clear()


def _form(kem: DraftKem) -> tuple[Any, ...]:
    return (CKA_SEED, CKA_VALUE) if kem in FRODO_KEMS else (CKA_VALUE,)


_RUNS: dict[str, Callable[[Any, DraftKem], None]] = {
    "some": lambda rs, kem: kem_tests.test_some_parameter_set_works(
        rs, FRODO_KEMS if kem in FRODO_KEMS else COMPOSITE_KEM_SETS
    ),
    "pair": kem_tests.test_key_pair,
    "of the module": kem_tests.test_ciphertext_of_the_module,
    "of the software": kem_tests.test_ciphertext_of_another_implementation,
    "private": lambda rs, kem: kem_tests.test_private_key_of_another_implementation(
        rs, kem, _form(kem)
    ),
    "seed": lambda rs, kem: kem_tests.test_private_key_of_another_implementation(
        rs, kem, (CKA_SEED,)
    ),
    "value": lambda rs, kem: kem_tests.test_private_key_of_another_implementation(
        rs, kem, (CKA_VALUE,)
    ),
    "first byte": lambda rs, kem: kem_tests.test_changed_ciphertext(rs, kem, 0),
    "last byte": lambda rs, kem: kem_tests.test_changed_ciphertext(rs, kem, -1),
    "length": kem_tests.test_ciphertext_with_a_wrong_length,
    "public length": kem_tests.test_public_key_with_a_wrong_length,
}


@pytest.mark.parametrize("name", [name for name in _RUNS if name != "seed"])
@pytest.mark.parametrize("kem", _FEW, ids=lambda kem: kem.name)
@pytest.mark.parametrize("bug", ("", "hides_values", "refuses_the_use"))
def test_a_good_module_has_no_finding(name: str, kem: DraftKem, bug: str) -> None:
    token = DraftKemToken(*filter(None, (bug,)))
    _RUNS[name](token, kem)
    assert [record for record in C.get_records() if record.outcome != "pass"] == []
    assert not token.objects


@pytest.mark.parametrize("kem", DRAFT_KEMS, ids=lambda kem: kem.name)
def test_each_set_goes_both_ways(kem: DraftKem) -> None:
    for name in ("of the module", "of the software", "private"):
        _RUNS[name](DraftKemToken(), kem)
    assert C.get_records() == []


def test_a_seed_alone_is_a_whole_key() -> None:
    _RUNS["seed"](DraftKemToken(), _FRODO)
    assert C.get_records() == []


@pytest.mark.parametrize("name", [name for name in _RUNS if name not in ("some", "seed")])
@pytest.mark.parametrize("bug", ("", "missing_set_other_code"))
def test_a_missing_set_is_a_skip(name: str, bug: str) -> None:
    token = DraftKemToken(*filter(None, (bug,)), only=(_X25519.name,))
    with pytest.raises(pytest.skip.Exception, match=_P256.name):
        _RUNS[name](token, _P256)
    assert C.get_records() == []


@pytest.mark.parametrize("name", [name for name in _RUNS if name != "seed"])
def test_an_rsa_key_may_have_another_exponent(name: str) -> None:
    _RUNS[name](DraftKemToken("small_exponent"), _RSA)
    assert C.get_records() == []


@pytest.mark.parametrize("name", ("some", "pair", "of the software", "length"))
def test_keys_of_another_type_mean_another_mechanism(name: str) -> None:
    token = DraftKemToken("another_key_type")
    with pytest.raises(pytest.skip.Exception, match=r"for keys of another type \(0x1F\)"):
        _RUNS[name](token, _FRODO)
    assert C.get_records() == [] and not token.objects


def test_the_draft_names_no_code_for_a_damaged_ciphertext() -> None:
    _RUNS["last byte"](DraftKemToken("other_code_for_damage"), _RSA)
    assert C.get_records() == []


def test_the_sets_of_a_token_are_no_finding() -> None:
    _RUNS["some"](DraftKemToken(only=(_RSA.name,)), _X25519)
    assert C.get_records() == []


def test_a_token_that_wants_seed_and_value_is_right() -> None:
    with pytest.raises(pytest.skip.Exception, match="from CKA_VALUE alone"):
        _RUNS["value"](DraftKemToken("needs_the_seed"), _FRODO)


_FAIL, _XFAIL = pytest.fail.Exception, pytest.xfail.Exception


@pytest.mark.parametrize(
    "bug, name, kem, outcome, text",
    (
        ("generates_nothing", "some", _FRODO, _XFAIL, "none of its 12 parameter sets works"),
        ("generates_nothing", "pair", _X25519, _XFAIL, "no key pair of MLKEM768_X25519"),
        ("names_another_set", "pair", _FRODO, _FAIL, "CKA_PARAMETER_SET 3, not 2"),
        ("short_public", "of the software", _P256, _FAIL, "has 1248 bytes, not 1249"),
        ("wrong_secret", "pair", _FRODO, _FAIL, "different secrets for one ciphertext"),
        ("wrong_secret", "of the module", _X25519, _FAIL, "for another implementation"),
        ("own_way_to_the_secret", "of the module", _X25519, _FAIL, "for another implementation"),
        ("own_way_to_the_secret", "of the software", _FRODO, _FAIL, "of the software"),
        ("own_way_to_the_secret", "private", _RSA, _FAIL, "a private key of the software"),
        ("long_ciphertext", "of the module", _FRODO, _FAIL, "ciphertext of FRODOKEM_640_SHAKE has"),
        ("seals_nothing", "of the module", _P256, _XFAIL, "no secret for a key of"),
        ("imports_nothing", "of the module", _P256, _XFAIL, "a public key of MLKEM768_ECDH_P256"),
        ("imports_nothing", "private", _RSA, _XFAIL, "a private key of MLKEM768_RSA2048"),
        ("ignores_the_seed", "seed", _FRODO, _FAIL, "a private key of the software"),
        ("opens_everything", "last byte", _P256, _FAIL, "there is none"),
        ("opens_everything", "last byte", _RSA, _FAIL, "there is none"),
        ("takes_any_length", "length", _FRODO, _FAIL, "there is none"),
        ("takes_any_length", "public length", _X25519, _FAIL, "is taken by C_CreateObject and by"),
        ("ignores_the_end", "public length", _RSA, _XFAIL, "the byte behind the RSA key"),
        ("damaged_public", "of the software", _P256, _FAIL, "is no key of MLKEM768_ECDH_P256"),
        ("only_imports_nothing", "of the module", _P256, _XFAIL, "a public key of MLKEM768_ECDH"),
    ),
)
def test_a_difference_is_found(bug: str, name: str, kem: DraftKem, outcome: Any, text: str) -> None:
    token = DraftKemToken(bug)
    with pytest.raises(outcome, match=text):
        _RUNS[name](token, kem)
    assert not token.objects


def test_an_own_way_to_the_secret_is_seen_only_by_another_implementation() -> None:
    """The reason for the software: the module agrees with itself."""
    _RUNS["pair"](DraftKemToken("own_way_to_the_secret"), _X25519)
    assert C.get_records() == []
