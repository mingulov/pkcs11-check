"""Every fixed-length digest that a module can offer has published reference values."""

from __future__ import annotations

import hashlib

import pytest

from pkcs11_check.raw.api import ckm_name
from pkcs11_check.raw.types_std import CKF_DIGEST, CKM_SHA512_T
from pkcs11_check.testcases.mechanism_registry import MECHANISM_REGISTRY
from pkcs11_check.testcases.mechanism_vectors import load_positive_vectors

_WITHOUT_VECTORS = {
    # test_blake2.py compares these with hashlib.
    "CKM_BLAKE2B_160",
    "CKM_BLAKE2B_256",
    "CKM_BLAKE2B_384",
    "CKM_BLAKE2B_512",
    # No published value: the first two have no public specification or need a key,
    # and the result of the last one depends on the parameter set of the module.
    "CKM_FASTHASH",
    "CKM_ML_DSA_EXTERNAL_MU_GEN",
    "CKM_GOSTR3411",
}


def test_no_digest_is_without_a_reference() -> None:
    missing = set()
    for mechanism, config in MECHANISM_REGISTRY.items():
        # The length of SHA-512/t is a parameter, so it has no single value.
        if config.expected_flags != CKF_DIGEST or mechanism == CKM_SHA512_T:
            continue
        name = ckm_name(mechanism)
        vectors = load_positive_vectors(config.vector_file) if config.vector_file else []
        found = {vector["input_hex"] for vector in vectors if vector["mechanism_name"] == name}
        # An empty message and another one: the first alone passes when the data is ignored.
        if config.input_constraint != "digest_only" or "" not in found or len(found) < 2:
            missing.add(name)
    assert missing == _WITHOUT_VECTORS


@pytest.mark.parametrize("name", ["md5", "ripemd160"])
def test_published_values_agree_with_hashlib(name: str) -> None:
    vectors = load_positive_vectors("digest_legacy.json")
    mine = [vector for vector in vectors if vector["mechanism_name"] == f"CKM_{name.upper()}"]
    assert len(mine) == 3
    for vector in mine:
        data = bytes.fromhex(vector["input_hex"])
        try:
            expected = hashlib.new(name, data, usedforsecurity=False)
        except ValueError:
            pytest.skip(f"this Python has no {name}")
        assert expected.hexdigest() == vector["digest_hex"]
