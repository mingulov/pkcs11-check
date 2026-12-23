"""A setup key comes from the registry generator, not from the mechanism under test."""

from __future__ import annotations

import ctypes
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.raw.metadata_std import MECHANISM_NAMES
from pkcs11_check.raw.types_std import (
    CKA_KEY_TYPE,
    CKF_GENERATE,
    CKK_GENERIC_SECRET,
    CKK_SHA256_HMAC,
    CKM_AES_CBC,
    CKM_AES_KEY_GEN,
    CKM_GENERIC_SECRET_KEY_GEN,
    CKM_MD5_HMAC,
    CKM_MD5_KEY_DERIVATION,
    CKM_SHA256_HMAC,
    CKM_SHA256_KEY_GEN,
    CKR_OK,
)
from pkcs11_check.testcases import mechanism_helpers as helpers
from pkcs11_check.testcases.mechanism_catalog import MechEntry
from pkcs11_check.testcases.mechanism_registry import MECHANISM_REGISTRY


def _entry(mech_id: int) -> MechEntry:
    return MechEntry(
        mech_id=int(mech_id),
        mech_name=MECHANISM_NAMES[int(mech_id)].removeprefix("CKM_"),
        flags=0,
        min_key_size=None,
        max_key_size=None,
        config=MECHANISM_REGISTRY[int(mech_id)],
    )


class _Raw:
    def __init__(self) -> None:
        self.generated: list[int] = []
        self.key_types: list[int] = []

    def C_GenerateKey(  # noqa: N802
        self, sh: int, mech: Any, tmpl: Any, count: int, handle: Any
    ) -> int:
        self.generated.append(int(mech._obj.mechanism))
        for index in range(count):
            if tmpl[index].type == int(CKA_KEY_TYPE):
                value = ctypes.cast(tmpl[index].pValue, ctypes.POINTER(ctypes.c_ulong))
                self.key_types.append(int(value[0]))
        handle._obj.value = 5
        return int(CKR_OK)


def _generate(mech_id: int) -> _Raw:
    raw = _Raw()
    rs = SimpleNamespace(raw=raw, sh=1)
    entry = _entry(mech_id)
    assert entry.config is not None
    assert helpers.gen_symmetric_key(rs, entry, entry.config) == 5
    return raw


@pytest.mark.parametrize(
    ("mechanism", "generator"),
    [
        (CKM_AES_CBC, CKM_AES_KEY_GEN),
        (CKM_SHA256_HMAC, CKM_GENERIC_SECRET_KEY_GEN),
        (CKM_MD5_HMAC, CKM_GENERIC_SECRET_KEY_GEN),
        (CKM_MD5_KEY_DERIVATION, CKM_GENERIC_SECRET_KEY_GEN),
        (CKM_SHA256_KEY_GEN, CKM_SHA256_KEY_GEN),
        (CKM_AES_KEY_GEN, CKM_AES_KEY_GEN),
    ],
)
def test_setup_key_uses_the_registry_generator(mechanism: int, generator: int) -> None:
    assert _generate(mechanism).generated == [int(generator)]


def test_setup_key_for_hmac_operation_is_a_generic_secret() -> None:
    assert _generate(CKM_SHA256_HMAC).key_types == [int(CKK_GENERIC_SECRET)]
    assert _generate(CKM_SHA256_KEY_GEN).key_types == [int(CKK_SHA256_HMAC)]


def test_no_operation_mechanism_generates_its_own_setup_key() -> None:
    wrong = []
    for mech_id, config in MECHANISM_REGISTRY.items():
        if config.key_type is None or config.is_keypair or config.is_param_gen:
            continue
        if config.keygen_recipe.style not in ("symmetric", "fixed_length", "generic"):
            continue
        if not config.expected_flags or config.expected_flags & CKF_GENERATE:
            continue
        raw = _Raw()
        entry = _entry(mech_id)
        try:
            helpers.gen_symmetric_key(SimpleNamespace(raw=raw, sh=1), entry, config)
        except pytest.skip.Exception:
            continue
        if int(mech_id) in raw.generated:
            wrong.append(entry.mech_name)
    assert wrong == []
