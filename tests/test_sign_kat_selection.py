"""Normal return from the sign KAT requires an eligible positive row.

Real catalog, registry, vectors, selector and KAT. End at first provisioning
boundary; these are routing tests only, not a check of any key or signature.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.core.loader import MechValue
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases import test_mech_sign as sign
from pkcs11_check.testcases.mechanism_catalog import MechanismCatalog
from pkcs11_check.testcases.mechanism_selection import SIGN_VERIFY_ROUNDTRIP
from pkcs11_check.testcases.mechanism_vectors import load_positive_vectors


class _ProvisioningReachedError(Exception):
    pass


def _stop(*args: Any, **kwargs: Any) -> None:
    raise _ProvisioningReachedError


@pytest.mark.parametrize(
    "mechanism",
    [
        pytest.param(ck.CKM_CAST128_MAC, id="fixed-alias"),
        pytest.param(ck.CKM_CAST128_MAC_GENERAL, id="general-alias"),
        pytest.param(ck.CKM_ECDSA, id="raw-ecdsa"),
        pytest.param(ck.CKM_XEDDSA, id="xeddsa"),
        pytest.param(ck.CKM_SHA256_HMAC, id="hmac-control"),
        pytest.param(ck.CKM_CAST_MAC, id="cast-control"),
        pytest.param(ck.CKM_ECDSA_SHA256, id="hashed-control"),
        pytest.param(ck.CKM_EDDSA, id="eddsa-control"),
    ],
)
def test_sign_kat_requires_eligible_positive(
    mechanism: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    flags = int(ck.CKF_SIGN | ck.CKF_VERIFY)
    name = MechValue(mechanism).name
    manifest = SimpleNamespace(mechanism_info={name: {"flags": flags}})
    catalog = MechanismCatalog.from_manifest(manifest)
    (entry,) = catalog.filter_for_scenario(SIGN_VERIFY_ROUNDTRIP)
    assert entry.mech_id == mechanism and entry.config is not None
    filename = entry.config.vector_file
    vectors = load_positive_vectors(filename) if filename else []
    # Constants use the standards' numeric IDs; substring similarity is not identity.
    compatible = any(
        not v.get("mechanism_name")
        or getattr(ck, "CKM_" + v["mechanism_name"].removeprefix("CKM_"), None) == mechanism
        for v in vectors
    )
    if mechanism not in {ck.CKM_ECDSA, ck.CKM_XEDDSA}:
        assert compatible, "a known compatible vector disappeared"

    for fn in (
        "import_secret_key_negotiated",
        "provision_ec_private_key",
        "provision_rsa_private_key",
    ):
        monkeypatch.setattr(sign, fn, _stop)
    try:
        sign.TestMechSignKAT().test_kat_vector(SimpleNamespace(), entry, None)
    except _ProvisioningReachedError:
        assert compatible, "attempted an unrelated mechanism's vector"
        return
    except pytest.skip.Exception as exc:
        assert not compatible and "vector" in str(exc).lower(), (
            "missing-vector skip must be specific"
        )
        return
    pytest.fail("KAT returned normally before provisioning a single eligible row: " + name)
