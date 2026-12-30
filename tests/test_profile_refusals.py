"""The profile and the tests agree on which answers say "I do not do this"."""

from __future__ import annotations

from typing import Any

import pytest

from pkcs11_check.core.characterization.observation import valid_observation
from pkcs11_check.raw.rv import REFUSAL_RVS, ckr_name
from pkcs11_check.raw.types_std import (
    CKM_EDDSA,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_CURVE_NOT_SUPPORTED,
    CKR_DEVICE_ERROR,
    CKR_DOMAIN_PARAMS_INVALID,
    CKR_GENERAL_ERROR,
    CKR_OPERATION_NOT_INITIALIZED,
    CKR_PARAMETER_SET_NOT_SUPPORTED,
    CKR_TOKEN_WRITE_PROTECTED,
)
from pkcs11_check.testcases.characterization_disposable._crypto import CryptoObservation


def _answer(rv: int, stage: str, **more: Any) -> tuple[bool, list[Any]]:
    values: list[Any] = []
    observation = CryptoObservation(
        "C_Sign",
        CKM_EDDSA,
        {"curve": "Ed448", "key_usage": "sign", "key_encoding": "rfc8410-oid"},
        "example",
        lambda _name, value: values.append(value),
    )
    return observation.refusal_if_measured(int(rv), stage, **more), values


@pytest.mark.parametrize("rv", sorted(REFUSAL_RVS), ids=ckr_name)
@pytest.mark.parametrize("stage", ["C_CreateObject", "C_GenerateKeyPair"])
def test_a_refused_key_is_an_answer(rv: int, stage: str) -> None:
    measured, values = _answer(rv, stage)
    assert measured
    assert [item["ckr"] for item in values] == [rv]
    assert all(map(valid_observation, values))


@pytest.mark.parametrize(
    "rv",
    [CKR_CURVE_NOT_SUPPORTED, CKR_DOMAIN_PARAMS_INVALID, CKR_PARAMETER_SET_NOT_SUPPORTED],
    ids=ckr_name,
)
def test_a_curve_can_also_be_refused_at_the_operation(rv: int) -> None:
    measured, values = _answer(rv, "C_SignInit")
    assert measured and valid_observation(values[0])


@pytest.mark.parametrize(
    ("rv", "stage"),
    [
        (CKR_GENERAL_ERROR, "C_CreateObject"),
        (CKR_DEVICE_ERROR, "C_GenerateKeyPair"),
        (CKR_ATTRIBUTE_VALUE_INVALID, "C_SignInit"),
    ],
)
def test_other_answers_stay_errors(rv: int, stage: str) -> None:
    measured, _ = _answer(rv, stage)
    assert not measured


@pytest.mark.parametrize("stage", ["C_CreateObject", "C_GenerateKeyPair", "C_UnwrapKey"])
def test_a_token_that_is_protected_against_new_objects_gives_an_answer(stage: str) -> None:
    measured, [value] = _answer(CKR_TOKEN_WRITE_PROTECTED, stage)
    assert measured and value["behavior"] == "refused" and valid_observation(value)


def test_no_operation_for_the_first_part_is_a_refusal_of_parts() -> None:
    """The start was accepted and no data was taken: the mechanism works only in one call."""
    measured, [value] = _answer(CKR_OPERATION_NOT_INITIALIZED, "C_SignUpdate", first_part=True)
    assert measured and value["behavior"] == "refused" and valid_observation(value)
    assert not _answer(CKR_OPERATION_NOT_INITIALIZED, "C_SignUpdate")[0]
    assert not _answer(CKR_DEVICE_ERROR, "C_SignUpdate", first_part=True)[0]
