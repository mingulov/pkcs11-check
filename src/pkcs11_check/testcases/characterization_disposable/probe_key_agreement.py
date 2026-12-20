"""Standard ECDH key agreement observed through a new session key's AES effect."""

from typing import NamedTuple

import pytest
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, x448, x25519

from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.ec import encode_named_curve_parameters
from pkcs11_check.raw.pack import mech_ecdh
from pkcs11_check.raw.recipes import derive_key, import_ec_private_key
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases.characterization._measure import RecordProperty
from pkcs11_check.testcases.characterization_disposable._crypto import (
    CryptoObservation,
    OwnedObjects,
)
from pkcs11_check.testcases.characterization_disposable._crypto import (
    disposable_objects as disposable_objects,  # pytest fixture
)
from pkcs11_check.testcases.characterization_disposable._key_effect import (
    measure_produced_aes_effect,
)
from pkcs11_check.testcases.characterization_disposable.probe_key_workflows import (
    _AES_EFFECT,
    _OWNED,
)


class _CurveRecipe(NamedTuple):
    mechanism: ck.CKM
    key_type: ck.CKK
    bits: int
    width: int
    encoding: str


_CURVES = {
    # P-256 has cofactor 1; host ECDH is the functional reference for this case.
    "P-256": _CurveRecipe(ck.CKM_ECDH1_COFACTOR_DERIVE, ck.CKK_EC, 256, 32, "x9.62-uncompressed"),
    "P-384": _CurveRecipe(ck.CKM_ECDH1_DERIVE, ck.CKK_EC, 384, 48, "x9.62-uncompressed"),
    "X25519": _CurveRecipe(ck.CKM_ECDH1_DERIVE, ck.CKK_EC_MONTGOMERY, 255, 32, "rfc7748-raw"),
    "X448": _CurveRecipe(ck.CKM_ECDH1_DERIVE, ck.CKK_EC_MONTGOMERY, 448, 56, "rfc7748-raw"),
}
_AES_BYTES = 32


def _reference(curve: str, recipe: _CurveRecipe) -> tuple[bytes, bytes, bytes]:
    """Make deterministic test-only inputs and the independent host answer."""
    if recipe.key_type == ck.CKK_EC:
        host_curve = ec.SECP256R1() if curve == "P-256" else ec.SECP384R1()
        scalar = 0xD4A56EF3  # Public fixture, never used outside this positive control.
        a = ec.derive_private_key(scalar, host_curve)
        b = ec.derive_private_key(0x5E4E6F3C, host_curve).public_key()
        wire = b.public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
        )
        return scalar.to_bytes(recipe.width, "big"), wire, a.exchange(ec.ECDH(), b)
    host_private = bytes(range(1, recipe.width + 1))
    peer_private = bytes(range(81, 81 + recipe.width))
    if curve == "X25519":
        a255 = x25519.X25519PrivateKey.from_private_bytes(host_private)
        b255 = x25519.X25519PrivateKey.from_private_bytes(peer_private).public_key()
        return host_private, b255.public_bytes_raw(), a255.exchange(b255)
    a448 = x448.X448PrivateKey.from_private_bytes(host_private)
    b448 = x448.X448PrivateKey.from_private_bytes(peer_private).public_key()
    return host_private, b448.public_bytes_raw(), a448.exchange(b448)


@pytest.mark.parametrize("curve", tuple(_CURVES))
def test_ec_agreement_public_effect(
    disposable_objects: OwnedObjects, record_property: RecordProperty, curve: str
) -> None:
    recipe = _CURVES[curve]
    obs = CryptoObservation(
        operation="C_DeriveKey",
        mechanism=recipe.mechanism,
        parameters={
            "curve": curve,
            "key_bits": recipe.bits,
            "key_usage": "derive",
            "key_encoding": "ec" if recipe.key_type == ck.CKK_EC else "ec-montgomery",
            "point_encoding": recipe.encoding,
            "target_key_bits": 8 * _AES_BYTES,
            "mechanism_parameters": "explicit",
            "mode": "ckd-null",
            "effect": "aes-ecb-known-answer",
        },
        oracle_id=f"host-{curve.lower()}-ckd-null-aes256-effect",
        record_property=record_property,
        call_shape="sequence",
    )
    s = disposable_objects.session
    obs.no_operation_if_unadvertised(s)
    obs.require_functions(
        s, "C_GetMechanismInfo", "C_CreateObject", "C_DestroyObject", "C_DeriveKey", check_flag=True
    )
    try:
        private_fixture, public_fixture, shared = _reference(curve, recipe)
    except UnsupportedAlgorithm:
        obs.not_attempted("host_oracle_unavailable")
        return
    base = obs.import_handle(
        disposable_objects,
        lambda: import_ec_private_key(
            s.raw,
            s.sh,
            ec_params=encode_named_curve_parameters(curve),
            value=private_fixture,
            key_type=recipe.key_type,
            attrs={**_OWNED, ck.CKA_DERIVE: True},
        ),
    )
    params = mech_ecdh(recipe.mechanism, kdf=ck.CKD_NULL, public_data=public_fixture)
    try:
        derived = disposable_objects.add(
            lambda: derive_key(
                s.raw,
                s.sh,
                base,
                recipe.mechanism,
                {**_AES_EFFECT, ck.CKA_VALUE_LEN: _AES_BYTES},
                mech_param=params,
            )
        )
    except CkrAssertionError as exc:
        if not obs.refusal_if_measured(int(exc.rv), "C_DeriveKey"):
            raise
        return
    # ECDH CKD_NULL removes leading bytes when the target key is shorter.
    # The provider's derived key is never exported.
    measure_produced_aes_effect(disposable_objects, obs, derived, shared[-_AES_BYTES:])
