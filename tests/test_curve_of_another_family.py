"""Each EC key pair generation mechanism makes keys on the curves of its own family only."""

from __future__ import annotations

import ctypes
from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw.ec import encode_named_curve_parameters
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_CURVE_NOT_SUPPORTED,
    CKR_DOMAIN_PARAMS_INVALID,
    CKR_GENERAL_ERROR,
)
from pkcs11_check.testcases import test_ec_curves

_CASES = test_ec_curves.OTHER_FAMILIES
_FOREIGN = [case for case in _CASES if case[1] != "secp256r1"]


@pytest.fixture(autouse=True)
def _clean() -> Iterator[None]:
    classification.clear()
    yield
    classification.clear()


def _run(monkeypatch: pytest.MonkeyPatch, name: str, curve: str, *answers: int) -> list[bytes]:
    """The module answers the request for its own curve, and then the one for the other."""
    asked: list[bytes] = []

    def generate(_raw: Any, _sh: int, _mechanism: int, pub: Any, *_a: Any, **_k: Any) -> Any:
        parameters = pub[0].attribute
        asked.append(ctypes.string_at(parameters.pValue, parameters.ulValueLen))
        if answers[len(asked) - 1]:
            raise CkrAssertionError("refused", answers[len(asked) - 1], "C_GenerateKeyPair")
        return 1, 2

    monkeypatch.setattr(test_ec_curves, "gen_keypair", generate)
    monkeypatch.setattr(test_ec_curves, "destroy_quietly", lambda *_a: None)
    rs = SimpleNamespace(
        raw=None,
        sh=1,
        slot_id=0,
        has_mechanism=lambda _name: True,
        has_mechanism_flag=lambda *_args: True,
    )
    test_ec_curves.TestECKeygen().test_curve_of_another_family(rs, name, curve)
    return asked


@pytest.mark.parametrize(("name", "curve"), _CASES)
def test_the_code_for_it_passes(monkeypatch: pytest.MonkeyPatch, name: str, curve: str) -> None:
    asked = _run(monkeypatch, name, curve, 0, CKR_CURVE_NOT_SUPPORTED)
    assert encode_named_curve_parameters(curve) in asked[1]
    assert asked[0] != asked[1]
    assert not classification.get_records()


@pytest.mark.parametrize(("name", "curve"), _CASES)
def test_a_key_fails(monkeypatch: pytest.MonkeyPatch, name: str, curve: str) -> None:
    with pytest.raises(pytest.fail.Exception):
        _run(monkeypatch, name, curve, 0, 0)
    (record,) = classification.get_records()
    # A bad request was served; no rule about an attribute or a permission was broken.
    assert (record.kind, record.severity) == ("metadata", "HIGH")


@pytest.mark.parametrize(("name", "curve"), _FOREIGN)
def test_the_standard_names_one_code(
    monkeypatch: pytest.MonkeyPatch, name: str, curve: str
) -> None:
    for code in (CKR_DOMAIN_PARAMS_INVALID, CKR_ATTRIBUTE_VALUE_INVALID):
        with pytest.raises(pytest.xfail.Exception):
            _run(monkeypatch, name, curve, 0, code)


def test_a_nist_curve_has_no_named_code(monkeypatch: pytest.MonkeyPatch) -> None:
    for code in (CKR_DOMAIN_PARAMS_INVALID, CKR_ATTRIBUTE_VALUE_INVALID):
        _run(monkeypatch, "EC_EDWARDS_KEY_PAIR_GEN", "secp256r1", 0, code)
    assert not classification.get_records()


def test_without_the_own_curve_nothing_is_shown(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(pytest.skip.Exception):
        _run(monkeypatch, *_CASES[0], CKR_CURVE_NOT_SUPPORTED, 0)
    with pytest.raises(pytest.xfail.Exception):
        _run(monkeypatch, *_CASES[0], CKR_GENERAL_ERROR, 0)
