"""The tests of composite signatures of the PKCS #11 3.3 draft, with good and wrong tokens."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.raw.rv import ever_accepted
from pkcs11_check.testcases import test_draft_signature as signature_tests
from pkcs11_check.testcases._draft_signatures import DRAFT_SIGNATURES, DraftSignature
from tests._draft_signature_token import DraftSignatureToken

_BY_NAME = {scheme.name: scheme for scheme in DRAFT_SIGNATURES}
_ED25519, _P256 = _BY_NAME["MLDSA44_ED25519_SHA512"], _BY_NAME["MLDSA65_ECDSA_P256_SHA512"]
_ED448, _RSA = _BY_NAME["MLDSA87_ED448_SHAKE256"], _BY_NAME["MLDSA44_RSA2048_PSS_SHA256"]
_FEW = (_ED25519, _P256, _ED448, _RSA)


@pytest.fixture(autouse=True)
def _clean() -> Iterator[None]:
    C.clear()
    before = set(ever_accepted)
    yield
    ever_accepted.clear()
    ever_accepted.update(before)
    C.clear()


_Run = Callable[[Any, DraftSignature], None]


def _with(test: Callable[..., None], *more: Any) -> _Run:
    return lambda rs, scheme: test(rs, scheme, *more)


_FORMS = {
    form.name: form
    for form in (
        signature_tests._PLAIN,
        signature_tests._WITH_CONTEXT,
        signature_tests._HASHED,
        signature_tests._HASHED_WITH_CONTEXT,
    )
}
_RUNS: dict[str, _Run] = {
    "some": lambda rs, _scheme: signature_tests.test_some_parameter_set_works(rs),
    "pair": signature_tests.test_key_pair,
    **{
        f"of the module, {name}": _with(signature_tests.test_signature_of_the_module, form)
        for name, form in _FORMS.items()
    },
    **{
        f"of the software, {name}": _with(
            signature_tests.test_signature_of_another_implementation, form
        )
        for name, form in _FORMS.items()
    },
    "private": signature_tests.test_private_key_of_another_implementation,
    "wrong part": signature_tests.test_a_wrong_part_makes_a_wrong_signature,
    "in parts": signature_tests.test_message_in_parts,
    "no hash": _with(signature_tests.test_hash_with_a_wrong_length, -64),
    "short hash": _with(signature_tests.test_hash_with_a_wrong_length, -1),
    "long hash": _with(signature_tests.test_hash_with_a_wrong_length, 1),
    "long context": signature_tests.test_context_that_is_too_long,
}


@pytest.mark.parametrize("name", _RUNS)
@pytest.mark.parametrize("scheme", _FEW, ids=lambda scheme: scheme.name)
def test_a_good_module_has_no_finding(name: str, scheme: DraftSignature) -> None:
    token = DraftSignatureToken()
    _RUNS[name](token, scheme)
    assert C.get_records() == []
    assert not token.objects


@pytest.mark.parametrize("scheme", DRAFT_SIGNATURES, ids=lambda scheme: scheme.name)
def test_each_set_goes_both_ways(scheme: DraftSignature) -> None:
    for name in ("of the module, context", "of the software, hash", "private"):
        _RUNS[name](DraftSignatureToken(), scheme)
    assert C.get_records() == []


@pytest.mark.parametrize("name", [name for name in _RUNS if name != "some"])
def test_a_missing_set_is_a_skip(name: str) -> None:
    with pytest.raises(pytest.skip.Exception, match=_P256.name):
        _RUNS[name](DraftSignatureToken(only=(_RSA.name,)), _P256)
    assert C.get_records() == []


@pytest.mark.parametrize("name", ("of the module, hash", "of the software, hash", "short hash"))
def test_the_form_with_a_hash_is_a_mechanism_of_its_own(name: str) -> None:
    with pytest.raises(pytest.skip.Exception, match="CKM_COMP_SIG_EXTERNAL_HASH not supported"):
        _RUNS[name](DraftSignatureToken("no_hash_form"), _ED25519)


_FAIL, _XFAIL = pytest.fail.Exception, pytest.xfail.Exception


@pytest.mark.parametrize(
    "bug, name, scheme, outcome, text",
    (
        ("signs_nothing", "pair", _P256, _XFAIL, "no signature"),
        ("imports_nothing", "private", _RSA, _XFAIL, "a private key of MLDSA44_RSA2048_PSS_SHA256"),
        ("half_a_signature", "pair", _P256, _FAIL, "a signature from this module"),
        ("half_a_signature", "of the module, message", _RSA, _FAIL, "calls it invalid"),
        ("forgets_the_context", "of the module, context", _ED25519, _FAIL, "calls it invalid"),
        ("forgets_the_context", "of the software, context", _P256, _FAIL, "C_Verify calls it"),
        ("checks_one_part", "wrong part", _P256, _FAIL, "the classical part of another message"),
        ("checks_one_part", "wrong part", _ED448, _FAIL, "the classical part of another message"),
        ("invalid_other_code", "wrong part", _ED25519, _XFAIL, "the ML-DSA part of another"),
        # A failure counts more than the expected failure before it.
        ("undefined_code_for_a_short_one", "wrong part", _P256, _FAIL, "only the classical part"),
        ("keeps_the_last_part", "in parts", _P256, _FAIL, "for another implementation"),
        ("takes_any_hash", "short hash", _P256, _XFAIL, "63 bytes in place of 64"),
        ("takes_any_hash", "long hash", _RSA, _XFAIL, "33 bytes in place of 32"),
        ("takes_any_hash", "no hash", _ED448, _XFAIL, "a hash of 0 bytes in place of 64"),
        ("takes_a_long_context", "long context", _ED25519, _XFAIL, "256 bytes of context"),
    ),
)
def test_a_difference_is_found(
    bug: str, name: str, scheme: DraftSignature, outcome: Any, text: str
) -> None:
    token = DraftSignatureToken(bug)
    with pytest.raises(outcome, match=text):
        _RUNS[name](token, scheme)
    assert not token.objects
