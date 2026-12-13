"""Inspect a proposed public CKA_VALUE_LEN, not a key or a native provider."""

from __future__ import annotations

from ctypes import sizeof
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.raw.types_std import (
    CK_ULONG,
    CKA_VALUE_LEN,
    CKF_GENERATE,
    CKM_GENERIC_SECRET_KEY_GEN,
    CKM_SHA256_KEY_GEN,
)
from pkcs11_check.testcases import test_mech_keygen
from pkcs11_check.testcases.mechanism_catalog import MechanismCatalog

GENERIC = int(CKM_GENERIC_SECRET_KEY_GEN)
HASH = int(CKM_SHA256_KEY_GEN)


class _LengthObservedError(Exception):
    """Stop when the key generator would first receive a byte count."""


@pytest.mark.parametrize(
    ("target", "low", "high"),
    [
        pytest.param(GENERIC, 128, 128, id="generic128"),
        pytest.param(GENERIC, 192, 192, id="generic192"),
        pytest.param(GENERIC, 256, 256, id="generic256"),
        pytest.param(GENERIC, 512, 512, id="generic512"),
        pytest.param(GENERIC, 128, 256, id="generic128-256"),
        pytest.param(GENERIC, 128, 4096, id="generic-wide"),
        pytest.param(HASH, 16, 16, id="sha256-16"),
        pytest.param(HASH, 24, 24, id="sha256-24"),
        pytest.param(HASH, 32, 32, id="sha256-32"),
        pytest.param(HASH, 48, 48, id="sha256-48"),
        pytest.param(HASH, 16, 64, id="sha256-wide"),
        pytest.param(HASH, 128, 128, id="sha256-128"),
    ],
)
def test_advertised_generator_length(target: int, low: int, high: int) -> None:
    name = "GENERIC_SECRET_KEY_GEN" if target == GENERIC else "SHA256_KEY_GEN"
    manifest = SimpleNamespace(
        mechanism_info={
            name: {"flags": int(CKF_GENERATE), "min_key_size": low, "max_key_size": high}
        }
    )
    catalog = MechanismCatalog.from_manifest(manifest)
    (entry,) = catalog.filter_registered(int(CKF_GENERATE))
    assert entry.mech_id == target

    def stop(sh: int, mech: Any, tmpl: Any, n: int, out: Any) -> None:
        assert sh == 7 and mech._obj.mechanism == target
        (attr,) = [tmpl[i] for i in range(n) if tmpl[i].type == CKA_VALUE_LEN]
        assert attr.ulValueLen == sizeof(CK_ULONG)
        raise _LengthObservedError(int(CK_ULONG.from_address(attr.pValue).value))

    rs = SimpleNamespace(
        sh=7,
        raw=SimpleNamespace(C_GenerateKey=stop),
        has_mechanism=lambda key: key.removeprefix("CKM_") in manifest.mechanism_info,
    )
    with pytest.raises(_LengthObservedError) as stopped:
        test_mech_keygen.TestMechKeygen().test_generate_key(rs, entry)
    (requested_bytes,) = stopped.value.args
    # Compare in the units of CK_MECHANISM_INFO: 3.2 sections 6.8.3 and 6.22.6.
    request = requested_bytes * 8 if target == GENERIC else requested_bytes
    assert low <= request <= high, f"out of range: {name} requested {requested_bytes} bytes"
