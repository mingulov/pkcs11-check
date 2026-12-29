"""A weaker key than requested is a finding of every test that made it."""

from __future__ import annotations

import sys
from collections.abc import Iterator
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check import compliance
from pkcs11_check.raw import recipes
from pkcs11_check.raw.types_std import (
    CKA_KEY_TYPE,
    CKA_PARAMETER_SET,
    CKA_VALUE,
    CKA_VALUE_LEN,
    CKK_AES,
    CKK_ML_DSA,
    CKK_ML_KEM,
    CKK_SLH_DSA,
    CKM_ML_DSA,
    CKM_ML_DSA_KEY_PAIR_GEN,
    CKM_ML_KEM_KEY_PAIR_GEN,
    CKM_SLH_DSA_KEY_PAIR_GEN,
    CKP_ML_DSA_44,
    CKP_ML_DSA_65,
    CKP_ML_DSA_87,
    CKP_ML_KEM_512,
    CKP_ML_KEM_1024,
    CKP_SLH_DSA_SHA2_128F,
    CKP_SLH_DSA_SHA2_128S,
    CKP_SLH_DSA_SHAKE_128S,
    CKR_BUFFER_TOO_SMALL,
    CKR_OK,
)
from pkcs11_check.testcases import conftest, test_key_sizes, test_pqc_sign
from pkcs11_check.testcases._key_strength import _LENGTHS, KeyStrength
from tests._scripted_objects import Attributes, ObjectStore, parse, session, ulong

_SET, _LENGTH, _VALUE = int(CKA_PARAMETER_SET), int(CKA_VALUE_LEN), int(CKA_VALUE)


class _Module(ObjectStore):
    """Makes keys with ``instead``; tells the attributes in ``lies`` as they were asked for."""

    def __init__(self, instead: int | None = None, hides: Any = (), lies: bool = False) -> None:
        super().__init__()
        self.instead, self.hides, self.lies = instead, hides, lies
        self.reads = 0
        self.signature_length = 0

    def _key(self, attributes: Attributes, mechanism: int) -> Attributes:
        made = dict(attributes)
        for attribute in (_SET, _LENGTH):
            if attribute in made and self.instead is not None:
                made[attribute] = ulong(self.instead)
        if _LENGTH in made:
            made[_VALUE] = bytes(int.from_bytes(made[_LENGTH], sys.byteorder))
        else:
            size, self.signature_length = _LENGTHS[
                mechanism, int.from_bytes(made[_SET], sys.byteorder)
            ]
            made[_VALUE] = bytes(size)
        if self.lies:
            made |= attributes
        return {k: v for k, v in made.items() if k not in self.hides}

    def add(self, attributes: Attributes, out: Any, operation: str) -> int:
        return super().add(self._key(attributes, 0), out, operation)

    def C_GenerateKeyPair(self, _sh: int, mech: Any, *rest: Any) -> int:  # noqa: N802
        public, n_public, _private, _n, out_public, out_private = rest
        made = self._key(parse(public, n_public), int(mech._obj.mechanism))
        for out in (out_public, out_private):
            super().add(made, out, "C_GenerateKeyPair")
        return int(CKR_OK)

    def C_GetAttributeValue(self, *args: Any) -> int:  # noqa: N802
        self.reads += 1
        return super().C_GetAttributeValue(*args)

    def C_SignInit(self, *_args: Any) -> int:  # noqa: N802
        return int(CKR_OK)

    def C_Sign(  # noqa: N802
        self, _sh: int, _data: Any, _n: int, out: Any, length: Any
    ) -> int:
        room, length._obj.value = length._obj.value, self.signature_length
        return int(CKR_OK if out is None or room >= self.signature_length else CKR_BUFFER_TOO_SMALL)


@pytest.fixture(autouse=True)
def _clean() -> Iterator[None]:
    C.clear()
    compliance.clear_notes()
    with recipes.observe_keys(KeyStrength()):
        yield
    C.clear()
    compliance.clear_notes()


def _pair(module: Any, mechanism: int, parameter_set: int) -> tuple[int, int]:
    base = [recipes.attr_ulong(CKA_PARAMETER_SET, parameter_set)]
    return recipes.gen_keypair(module, 1, mechanism, base, [], {}, {}, {CKA_PARAMETER_SET})


def _reasons() -> list[str]:
    return [record.reason for record in C.get_records()]


_PAIRS = pytest.mark.parametrize(
    ("mechanism", "asked", "weaker"),
    [
        (CKM_ML_KEM_KEY_PAIR_GEN, CKP_ML_KEM_1024, CKP_ML_KEM_512),
        (CKM_ML_DSA_KEY_PAIR_GEN, CKP_ML_DSA_65, CKP_ML_DSA_44),
        (CKM_SLH_DSA_KEY_PAIR_GEN, CKP_SLH_DSA_SHA2_128F, CKP_SLH_DSA_SHA2_128S),
        (CKM_SLH_DSA_KEY_PAIR_GEN, CKP_SLH_DSA_SHAKE_128S, CKP_SLH_DSA_SHA2_128S),
    ],
)


@_PAIRS
def test_another_parameter_set_is_found_for_every_key(
    mechanism: int, asked: int, weaker: int
) -> None:
    module = _Module(instead=weaker)
    for _ in range(2):
        _pair(module, mechanism, asked)
    assert _reasons() == ["wrong_result"] * 2
    assert C.get_records()[0].operation == "C_GenerateKeyPair"


@pytest.mark.parametrize("hides", [(), (_SET,), (_SET, _VALUE)])
@_PAIRS
def test_the_requested_parameter_set_passes_and_is_read_once(
    mechanism: int, asked: int, weaker: int, hides: tuple[int, ...]
) -> None:
    module = _Module(hides=hides)
    _pair(module, mechanism, asked)
    reads = module.reads
    _pair(module, mechanism, asked)
    assert _reasons() == [] and module.reads == reads <= 4
    assert len(compliance.get_notes()) == (len(hides) == 2)


@pytest.mark.parametrize("asked", [CKP_ML_DSA_65, CKP_ML_DSA_87])
def test_the_public_value_tells_a_set_that_the_module_does_not_tell(asked: int) -> None:
    _pair(_Module(instead=CKP_ML_DSA_44, hides=(_SET,)), int(CKM_ML_DSA_KEY_PAIR_GEN), asked)
    assert _reasons() == ["wrong_result"]
    assert "does not tell CKA_PARAMETER_SET" in C.get_records()[0].summary


@pytest.mark.parametrize("weaker", [CKP_ML_DSA_44, None])
def test_the_length_of_a_signature_finds_a_module_that_lies(weaker: int | None) -> None:
    module = _Module(instead=weaker, lies=True)
    _, private = _pair(module, int(CKM_ML_DSA_KEY_PAIR_GEN), CKP_ML_DSA_87)
    assert _reasons() == []
    recipes.sign_single(module, 1, private, CKM_ML_DSA, b"data")  # type: ignore[arg-type]
    assert _reasons() == ([] if weaker is None else ["wrong_result"])


@pytest.mark.parametrize("more", [0, 1, -1])
@pytest.mark.parametrize(
    ("key_type", "parameter_set", "length"),
    [
        (CKK_ML_DSA, CKP_ML_DSA_65, 3309),
        (CKK_SLH_DSA, CKP_SLH_DSA_SHA2_128S, 7856),
        (CKK_ML_KEM, CKP_ML_KEM_512, None),
    ],
)
def test_the_signature_of_an_imported_key_has_the_length_of_its_parameter_set(
    key_type: int, parameter_set: int, length: int | None, more: int
) -> None:
    """C_Verify of the same module may ignore a byte too many."""
    module = _Module()
    module._key = lambda attributes, _mechanism: attributes  # type: ignore[method-assign]
    key = recipes.import_pqc_private_key(
        module,  # type: ignore[arg-type]
        1,
        key_type=int(key_type),
        value=bytes(64),
        parameter_set=parameter_set,
    )
    module.signature_length = (length or 100) + more
    recipes.sign_single(module, 1, key, CKM_ML_DSA, b"data")  # type: ignore[arg-type]
    assert _reasons() == (["wrong_result"] if more and length else [])
    if more and length:
        assert "an imported" in C.get_records()[0].summary


@pytest.mark.parametrize("asked", [CKP_ML_DSA_44, CKP_ML_DSA_65])
def test_the_parameter_set_test_notices_a_module_that_lies(asked: int) -> None:
    module = _Module(instead=CKP_ML_DSA_44, lies=True)
    test_pqc_sign.TestMLDSAKeyGeneration().test_ml_dsa_keypair_parameter_set(session(module), asked)
    assert _reasons() == ([] if asked == CKP_ML_DSA_44 else ["wrong_result"])


@pytest.mark.parametrize("hides", [(), (_LENGTH,)])
def test_a_shorter_aes_key_than_requested_is_found(hides: tuple[int, ...]) -> None:
    rs = session(_Module(instead=16, hides=hides))
    for bits, found in ((128, 0), (192, 1), (192, 2)):
        test_key_sizes.TestAESKeySizes().test_aes_generate(rs, bits)
        assert _reasons() == ["wrong_result"] * found


@pytest.mark.parametrize("hides", [(), (_LENGTH,), (_LENGTH, _VALUE)])
def test_an_aes_key_of_the_requested_length_passes(hides: tuple[int, ...]) -> None:
    module = _Module(hides=hides)
    for _ in range(2):
        recipes.gen_aes_key(module, 1, 192, {CKA_KEY_TYPE: CKK_AES})  # type: ignore[arg-type]
    assert _reasons() == [] and len(compliance.get_notes()) == (len(hides) == 2)


def test_the_tests_of_key_sizes_check_each_key() -> None:
    """A module may make the right size once, and later fall back to its usual one."""
    module = _Module()
    rs = session(module)
    key_sizes = test_key_sizes.TestAESKeySizes()
    recipes._KEY_OBSERVER = conftest._KEY_STRENGTH
    for instead, found in ((None, 0), (16, 1)):
        module.instead = instead
        running = test_key_sizes._each_key_is_checked.__wrapped__()  # type: ignore[attr-defined]
        next(running)
        key_sizes.test_aes_generate(rs, 256)
        with pytest.raises(StopIteration):
            next(running)
        assert _reasons() == ["wrong_result"] * found
    assert recipes._KEY_OBSERVER is conftest._KEY_STRENGTH


def test_without_an_observer_a_recipe_reads_nothing() -> None:
    """A probe process counts its calls and does not judge."""
    module = _Module(instead=16)
    recipes._KEY_OBSERVER = None  # observe_keys restores it
    recipes.gen_aes_key(module, 1, 256)  # type: ignore[arg-type]
    assert module.reads == 0 and _reasons() == []


def test_every_provider_test_is_watched() -> None:
    running = conftest._keys_as_strong_as_asked_for.__wrapped__()  # type: ignore[attr-defined]
    next(running)
    assert recipes._KEY_OBSERVER is conftest._KEY_STRENGTH
    running.close()
