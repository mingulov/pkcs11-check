"""Measure TLS 1.2 version-bearing master derivation with a public scalar control."""

import ctypes

import pytest

from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.pack import (
    PackedMechanism,
    mech_tls12_extended_master_key_derive,
    mech_tls12_master_key_derive,
)
from pkcs11_check.testcases.characterization._measure import RecordProperty
from pkcs11_check.testcases.characterization_disposable._crypto import OwnedObjects
from pkcs11_check.testcases.characterization_disposable._crypto import (
    disposable_objects as disposable_objects,  # pytest fixture
)
from pkcs11_check.testcases.characterization_disposable.probe_derivation_workflows import (
    _TLS_CLIENT,
    _TLS_SERVER,
)
from pkcs11_check.testcases.characterization_disposable.probe_tls_master_dh import (
    _SESSION_HASH,
    _measure_tls_master,
)

# RFC 5246 §7.4.7.1: two version octets followed by 46 octets.
# This is intentionally public test data; there is no RSA operation or TLS traffic.
_PMS = bytes((3, 3)) + bytes(range(1, 47))


def _versioned_tls_master_recipe(
    mechanism: ck.CKM,
) -> tuple[PackedMechanism, ck.CK_VERSION, bytes, bool]:
    extended = mechanism == ck.CKM_TLS12_EXTENDED_MASTER_KEY_DERIVE
    if extended:
        packed = mech_tls12_extended_master_key_derive(
            mechanism, ck.CKM_SHA256, _SESSION_HASH, with_version=False
        )
        seed = b"extended master secret" + _SESSION_HASH
    else:
        packed = mech_tls12_master_key_derive(
            mechanism, _TLS_CLIENT, _TLS_SERVER, ck.CKM_SHA256, with_version=False
        )
        seed = b"master secret" + _TLS_CLIENT + _TLS_SERVER
    # Carry exactly one typed two-octet output, distinct from the sole key
    # handle returned by C_DeriveKey. The guard checks this object's identity.
    version = ck.CK_VERSION(0x5A, 0xC3)
    packed.params.pVersion = ctypes.addressof(version)
    packed.ck._profile_tls_version_output = version
    return packed, version, seed, extended


@pytest.mark.parametrize(
    "mechanism", (ck.CKM_TLS12_MASTER_KEY_DERIVE, ck.CKM_TLS12_EXTENDED_MASTER_KEY_DERIVE)
)
def test_tls12_versioned_master_public_effect(
    disposable_objects: OwnedObjects, record_property: RecordProperty, mechanism: ck.CKM
) -> None:
    packed, version, seed, extended = _versioned_tls_master_recipe(mechanism)
    _measure_tls_master(
        disposable_objects,
        record_property,
        mechanism,
        packed,
        pms=_PMS,
        seed=seed,
        extended=extended,
        version_output=version,
    )
