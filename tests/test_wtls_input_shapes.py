"""Stop at the Python template boundary; only tag IDs and field sizes are read."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.raw.types_std import (
    CKA_CLASS,
    CKA_DERIVE,
    CKA_KEY_TYPE,
    CKA_VALUE,
    CKA_VALUE_LEN,
)
from pkcs11_check.testcases import test_wtls as wtls


class _TemplateReadyError(Exception):
    pass


def _sizes(role: str) -> dict[int, int]:
    observed: list[tuple[int, int]] = []

    def stop(attrs: Any, count: int) -> None:
        for i in range(count):
            observed.append((int(attrs[i].type), int(attrs[i].ulValueLen)))
        raise _TemplateReadyError

    if role == "generate":
        raw = SimpleNamespace(C_GenerateKey=lambda _s, _m, t, n, _k: stop(t, n))
        method = wtls.TestWTLSPreMasterKeyGen().test_generate_pre_master_key
    else:
        raw = SimpleNamespace(C_CreateObject=lambda _s, t, n, _k: stop(t, n))
        method = {
            "master": wtls.TestWTLSMasterKeyDerive().test_derive_master_key,
            "dh-ecc": wtls.TestWTLSMasterKeyDeriveDHECC().test_derive_master_key_dh_ecc,
        }[role]

    with pytest.raises(_TemplateReadyError):
        method(SimpleNamespace(raw=raw, sh=5, has_mechanism=lambda _name: True))
    fields = dict(observed)
    assert len(fields) == len(observed)
    assert {CKA_CLASS, CKA_KEY_TYPE, CKA_DERIVE} <= fields.keys()
    return fields


@pytest.mark.parametrize("role", ["master", "dh-ecc"])
def test_wtls_import_does_not_request_a_length(role: str) -> None:
    assert CKA_VALUE_LEN not in _sizes(role), "generic input includes CKA_VALUE_LEN"


@pytest.mark.parametrize(("role", "n"), [("master", 20), ("dh-ecc", 32)])
def test_wtls_import_supplies_the_bytes(role: str, n: int) -> None:
    assert _sizes(role)[CKA_VALUE] == n


def test_wtls_generated_length_is_not_an_import() -> None:
    fields = _sizes("generate")
    assert fields[CKA_VALUE_LEN] > 0
    assert CKA_VALUE not in fields
