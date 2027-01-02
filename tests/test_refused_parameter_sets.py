# ruff: noqa: N802 - the functions of a module
"""One test judges the code for a parameter set that the token does not have."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812 - existing classification convention
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases import _capability_claims, test_parameter_sets
from pkcs11_check.testcases._key_strength import LENGTHS
from pkcs11_check.testcases._pairs_of_a_set import SETS
from tests._scripted_objects import KeyMakingStore, parse, session

OK = int(ck.CKR_OK)
GENERATOR, ONE = ck.CKM_ML_DSA_KEY_PAIR_GEN, int(ck.CKP_ML_DSA_87)
_EACH = pytest.mark.parametrize(
    ("mechanism", "number"), [(each, number) for each, sets in SETS.items() for number in sets]
)


class _Module(KeyMakingStore):
    """It has all sets but ``missing``, and refuses these with ``code``."""

    def __init__(self, code: int = OK, *missing: int) -> None:
        super().__init__()
        self.code, self.missing = int(code), missing
        self.low = self.high = 0
        self.policy = False
        self.asked: list[int] = []

    def C_GetMechanismInfo(self, _slot: int, _mechanism: int, out: Any) -> int:
        out._obj.ulMinKeySize, out._obj.ulMaxKeySize = self.low, self.high
        out._obj.flags = int(ck.CKF_GENERATE_KEY_PAIR)
        return OK

    def C_GenerateKeyPair(self, _session: int, _mechanism: Any, *rest: Any) -> int:
        given = parse(rest[0], rest[1])
        self.asked.append(number := int.from_bytes(given[int(ck.CKA_PARAMETER_SET)], "little"))
        if number in self.missing:
            return self.code
        for out in rest[4:]:
            self.add(dict(given), out, "C_GenerateKeyPair")
        return OK

    def C_FindObjects(self, session: int, out: Any, capacity: int, count: Any) -> int:
        self._found = [1] if self.policy else []
        self.policy = False
        return super().C_FindObjects(session, out, capacity, count)


@pytest.fixture(autouse=True)
def _fresh() -> Iterator[None]:
    for reset in (C.clear, _capability_claims.reset_validation_object_cache):
        reset()
    yield
    for reset in (C.clear, _capability_claims.reset_validation_object_cache):
        reset()


def _judge(module: _Module, mechanism: ck.CKM = GENERATOR, number: int = ONE) -> None:
    try:
        test_parameter_sets.test_code_for_a_refused_parameter_set(
            session(module), mechanism, number
        )
    finally:
        assert not module.objects


@_EACH
@pytest.mark.parametrize(
    "code", [ck.CKR_PARAMETER_SET_NOT_SUPPORTED, ck.CKR_OPERATION_NOT_VALIDATED]
)
def test_the_right_code_passes(mechanism: ck.CKM, number: int, code: int) -> None:
    module = _Module(code, number)
    _judge(module, mechanism, number)
    assert module.asked == [number]
    assert not C.get_records()


@_EACH
def test_a_set_that_is_there_gives_nothing_to_judge(mechanism: ck.CKM, number: int) -> None:
    with pytest.raises(pytest.skip.Exception, match=f"has {SETS[mechanism][number]}, so there"):
        _judge(_Module(), mechanism, number)


@_EACH
@pytest.mark.parametrize(
    "code",
    [
        ck.CKR_ATTRIBUTE_VALUE_INVALID,
        ck.CKR_TEMPLATE_INCONSISTENT,
        ck.CKR_MECHANISM_INVALID,
        ck.CKR_KEY_SIZE_RANGE,
        ck.CKR_FUNCTION_FAILED,
        ck.CKR_DEVICE_ERROR,
    ],
)
def test_another_code_is_a_deviation(mechanism: ck.CKM, number: int, code: int) -> None:
    with pytest.raises(pytest.xfail.Exception, match=SETS[mechanism][number]):
        _judge(_Module(code, number), mechanism, number)
    (record,) = C.get_records()
    assert (record.operation, record.reason) == ("C_GenerateKeyPair", "nonspec_reject")


def test_an_undefined_code_fails() -> None:
    with pytest.raises(pytest.fail.Exception):
        _judge(_Module(0x1234, ONE))


def test_no_set_works() -> None:
    """Then the refusal says nothing about this one. A fault of the module stays visible."""
    sets = SETS[GENERATOR]
    with pytest.raises(pytest.skip.Exception, match="no key pair of any set"):
        _judge(_Module(ck.CKR_ATTRIBUTE_VALUE_INVALID, *sets))
    _judge(_Module(ck.CKR_PARAMETER_SET_NOT_SUPPORTED, *sets))  # the code names the set
    with pytest.raises(pytest.xfail.Exception):
        _judge(_Module(ck.CKR_DEVICE_ERROR, *sets))


@pytest.mark.parametrize("mechanism", SETS)
def test_the_announced_sizes_may_explain_it(mechanism: ck.CKM) -> None:
    """They are those of the public keys in bytes: 6.67.4, 6.68.4 and 6.69.4."""
    small, *_, large = sorted(SETS[mechanism], key=lambda each: LENGTHS[mechanism, each][0])
    module = _Module(ck.CKR_KEY_SIZE_RANGE, large)
    module.low = module.high = LENGTHS[mechanism, small][0]
    with pytest.raises(pytest.skip.Exception, match="announces public keys of"):
        _judge(module, mechanism, large)
    module.high = LENGTHS[mechanism, large][0]
    with pytest.raises(pytest.xfail.Exception):
        _judge(module, mechanism, large)


@pytest.mark.parametrize(
    ("code", "outcome"),
    [
        (ck.CKR_ATTRIBUTE_VALUE_INVALID, pytest.skip.Exception),
        (ck.CKR_TEMPLATE_INCONSISTENT, pytest.xfail.Exception),
    ],
)
def test_a_validation_policy_may_explain_an_invalid_value(code: int, outcome: Any) -> None:
    """5.1.6, CKR_OPERATION_NOT_VALIDATED: the token may name the attribute instead."""
    module = _Module(code, ONE)
    module.policy = True
    with pytest.raises(outcome):
        _judge(module)
