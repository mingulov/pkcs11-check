"""CKM_AES_GMAC takes a bare IV of 12 bytes in PKCS#11 2.40, and CK_GCM_PARAMS since 3.0."""

from __future__ import annotations

import ctypes
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.raw.types_std import CK_GCM_PARAMS, CKM_AES_GCM, CKM_AES_GMAC
from pkcs11_check.testcases.mechanism_catalog import MechanismCatalog
from pkcs11_check.testcases.mechanism_helpers import make_mech_param_or_skip


def _parameter(name: str, mechanism: int, version: str | None) -> Any:
    info = {name: {"flags": 0x2800, "min_key_size": 16, "max_key_size": 32}}
    manifest = SimpleNamespace(mechanism_info=info, interface_version=version)
    entry = MechanismCatalog.from_manifest(manifest).get(int(mechanism))
    assert entry is not None
    return make_mech_param_or_skip(entry).ck


def test_version_2_40_gets_the_bare_iv() -> None:
    first, second = (_parameter("AES_GMAC", CKM_AES_GMAC, "2.40") for _ in range(2))
    assert first.ulParameterLen == second.ulParameterLen == 12
    ivs = [ctypes.string_at(each.pParameter, 12) for each in (first, second)]
    assert ivs[0] != ivs[1], "a new IV each time"


@pytest.mark.parametrize("version", ["3.0", "3.1", "3.2", None])
def test_later_versions_get_the_structure(version: str | None) -> None:
    mechanism = _parameter("AES_GMAC", CKM_AES_GMAC, version)
    assert mechanism.ulParameterLen == ctypes.sizeof(CK_GCM_PARAMS)
    given = ctypes.cast(mechanism.pParameter, ctypes.POINTER(CK_GCM_PARAMS)).contents
    assert (given.ulIvLen, given.ulTagBits) == (12, 128)


def test_gcm_itself_does_not_change() -> None:
    mechanism = _parameter("AES_GCM", CKM_AES_GCM, "2.40")
    assert mechanism.ulParameterLen == ctypes.sizeof(CK_GCM_PARAMS)
