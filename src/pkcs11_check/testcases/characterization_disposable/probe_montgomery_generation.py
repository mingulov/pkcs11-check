"""Generated Montgomery agreement through a verified public point and opaque AES effect."""

from collections.abc import Callable

import pytest
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import x448, x25519

from pkcs11_check.core.characterization.disposable_admission import AdmissionError
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.ec import encode_named_curve_parameters
from pkcs11_check.raw.pack import mech_ecdh
from pkcs11_check.raw.recipes import derive_key, gen_keypair
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases.characterization._inventory import read_metadata
from pkcs11_check.testcases.characterization._measure import (
    PublicFields,
    RecordProperty,
    emit,
    fail_measurement,
)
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
from pkcs11_check.testcases.characterization_disposable._session_guard import SessionObjectGuard
from pkcs11_check.testcases.characterization_disposable.probe_key_workflows import (
    _AES_EFFECT,
    _OWNED,
)

_CURVES = {"X25519": (255, 32), "X448": (448, 56)}
_AES_WIDTH = 32
_POINT_REFUSALS = {
    ck.CKR_ATTRIBUTE_TYPE_INVALID,
    ck.CKR_ATTRIBUTE_SENSITIVE,
    ck.CKR_BUFFER_TOO_SMALL,
    ck.CKR_FUNCTION_NOT_SUPPORTED,
}


def _reference_peer(curve: str) -> tuple[bytes, Callable[[bytes], bytes]]:
    # RFC 7748 §§6.1–6.2: Bob's fixed, published fixture scalars, never real keys.
    if curve == "X25519":
        peer255 = x25519.X25519PrivateKey.from_private_bytes(
            bytes.fromhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
        )
        return peer255.public_key().public_bytes_raw(), lambda point: peer255.exchange(
            x25519.X25519PublicKey.from_public_bytes(point)
        )
    peer448 = x448.X448PrivateKey.from_private_bytes(
        bytes.fromhex(
            "1c306a7ac2a0e2e0990b294470cba339e6453772b075811d8fad0d1d"
            "6927c120bb5ee8972b0d3e21374c9c921b09d1b0366f10b65173992d"
        )
    )
    return peer448.public_key().public_bytes_raw(), lambda point: peer448.exchange(
        x448.X448PublicKey.from_public_bytes(point)
    )


def _read_point(
    raw: SessionObjectGuard, owned_public: int, width: int, generation: CryptoObservation
) -> bytes | None:
    try:
        point = raw.read_generated_montgomery_public_point(owned_public, width)
    except CkrAssertionError as exc:
        if exc.rv not in _POINT_REFUSALS:
            fail_measurement(generation.record_property, "C_GetAttributeValue", int(exc.rv))
        rv, point = int(exc.rv), None
    else:
        rv = int(ck.CKR_OK)
    context = generation.context("C_GetAttributeValue")
    context.pop("advertised")
    if point is not None:
        context["returned_length"] = len(point)
    emit(
        generation.record_property,
        operation="C_GetAttributeValue",
        mechanism=None,
        parameters={
            **generation.parameters,
            "check_method": "public_invariant",
            "input_form": f"{generation.operation}.{generation.mechanism}",
        },
        context=context,
        ckr=rv,
        behavior="returned" if point is not None else "refused",
        oracle_id="rfc7748-generated-public-point-width",
        comparison="match" if point is not None else "not_applicable",
    )
    return point


@pytest.mark.parametrize("curve", tuple(_CURVES))
def test_generated_montgomery_agreement(
    disposable_objects: OwnedObjects, record_property: RecordProperty, curve: str
) -> None:
    """Compare agreement to the host without reading the generated private key."""
    s = disposable_objects.session
    bits, width = _CURVES[curve]
    params: PublicFields = {
        "curve": curve,
        "key_type": "CKK_EC_MONTGOMERY",
        "key_bits": bits,
        "key_usage": "derive",
        "key_encoding": "rfc8410-oid",
        "point_encoding": "rfc7748-raw",
    }
    gen = CryptoObservation(
        "C_GenerateKeyPair",
        ck.CKM_EC_MONTGOMERY_KEY_PAIR_GEN,
        {**params, "mechanism_parameters": "null"},
        "generated-owned-montgomery-keypair",
        record_property,
        call_shape="sequence",
    )
    gen.no_operation_if_unadvertised(s)
    gen.require_functions(
        s, "C_GetMechanismInfo", "C_GenerateKeyPair", "C_DestroyObject", check_flag=True
    )
    try:
        public, private = disposable_objects.add_pair(
            lambda: gen_keypair(
                s.raw,
                s.sh,
                gen.mechanism,
                [],
                [],
                {
                    ck.CKA_TOKEN: False,
                    ck.CKA_PRIVATE: False,
                    ck.CKA_EC_PARAMS: encode_named_curve_parameters(curve),
                },
                {**_OWNED, ck.CKA_DERIVE: True},
            )
        )
    except CkrAssertionError as exc:
        if not gen.refusal_if_measured(
            int(exc.rv), gen.operation, extra_rejections=(int(ck.CKR_CURVE_NOT_SUPPORTED),)
        ):
            raise
        return

    derive_mech = ck.CKM_ECDH1_DERIVE
    if not s.has_mechanism(str(derive_mech)):
        gen.complete(comparison="not_applicable", facts={"effect": "mechanism-not-advertised"})
        return
    if not {"C_GetAttributeValue", "C_DeriveKey"}.issubset(s.raw.available_function_names()):
        gen.complete(comparison="not_applicable", facts={"effect": "function-unavailable"})
        return
    try:
        peer_point, host_exchange = _reference_peer(curve)
        host_exchange(peer_point)  # Host capability check, not a provider result.
    except UnsupportedAlgorithm:
        gen.complete(comparison="not_applicable", facts={"effect": "host-oracle-unavailable"})
        return
    flags_facts: PublicFields = {}
    try:
        info = read_metadata(s, derive_mech)
        if info["ckrs"][-1] != ck.CKR_OK:
            fail_measurement(record_property, "C_GetMechanismInfo", info["ckrs"][-1], derive_mech)
        if "flags" not in info:
            flags_facts["effect"] = "flags-unproven"
        elif not info["flags"] & ck.CKF_DERIVE:
            flags_facts["effect"] = "flag-not-advertised"
    except Exception:
        flags_facts["effect"] = "flags-unavailable"
        raise
    finally:
        gen.complete(comparison="not_applicable", facts=flags_facts)
    if flags_facts:
        return
    raw = s.raw
    if not isinstance(raw, SessionObjectGuard):
        raise AdmissionError("Generated Montgomery point requires the disposable object guard.")
    point = _read_point(raw, public, width, gen)
    if point is None:
        return
    try:
        reference = host_exchange(point)[-_AES_WIDTH:]
    except ValueError:
        raise AdmissionError("Host could not use the generated public Montgomery point.") from None
    derive = CryptoObservation(
        "C_DeriveKey",
        derive_mech,
        {
            **params,
            "input_form": "generated-public-point-with-rfc7748-peer",
            "target_key_bits": 8 * _AES_WIDTH,
            "mode": "ckd-null",
            "mechanism_parameters": "explicit",
        },
        f"host-{curve.lower()}-generated-pair-aes256-effect",
        record_property,
        call_shape="sequence",
    )
    packed = mech_ecdh(derive_mech, kdf=ck.CKD_NULL, public_data=peer_point)
    try:
        key = disposable_objects.add(
            lambda: derive_key(
                s.raw,
                s.sh,
                private,
                derive_mech,
                {**_AES_EFFECT, ck.CKA_VALUE_LEN: _AES_WIDTH},
                mech_param=packed,
            )
        )
    except CkrAssertionError as exc:
        if not derive.refusal_if_measured(int(exc.rv), derive.operation):
            raise
        return
    measure_produced_aes_effect(disposable_objects, derive, key, reference)
