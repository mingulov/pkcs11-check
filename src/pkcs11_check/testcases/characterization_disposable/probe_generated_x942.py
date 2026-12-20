"""Measure one standard generated X9.42 pair by its public agreement effect."""

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import dh

from pkcs11_check.core.characterization.disposable_admission import AdmissionError
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.recipes import gen_keypair
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases._x942_positive_fixture import (
    X942_APPENDIX_A3_BOB,
    X942_GEN,
    X942_PRIME_2048,
    X942_SUBPRIME,
)
from pkcs11_check.testcases.characterization._inventory import read_metadata
from pkcs11_check.testcases.characterization._measure import RecordProperty, fail_measurement
from pkcs11_check.testcases.characterization_disposable._crypto import (
    CryptoObservation,
    OwnedObjects,
)
from pkcs11_check.testcases.characterization_disposable._crypto import (
    disposable_objects as disposable_objects,  # pytest fixture
)
from pkcs11_check.testcases.characterization_disposable._session_guard import (
    X942_GENERATED_PRIVATE,
    X942_GENERATED_PUBLIC,
    SessionObjectGuard,
)
from pkcs11_check.testcases.characterization_disposable.probe_derivation_workflows import (
    _derive_aes,
)
from pkcs11_check.testcases.characterization_disposable.probe_key_agreement import _x942_mechanism
from pkcs11_check.testcases.characterization_disposable.probe_public_derived_output import (
    _read_receipt,
)

# RFC 5114 Appendix A.3 publishes this host peer fixture (xB).
_PEER_FIXTURE = bytes.fromhex("7D62A7E3EF36DE617B13D1AFB82C780D83A23BD4EE6705645121F371F546A53D")


def _host_x942_reference(public: bytes) -> bytes:
    parameters = dh.DHParameterNumbers(
        int.from_bytes(X942_PRIME_2048),
        int.from_bytes(X942_GEN),
        int.from_bytes(X942_SUBPRIME),
    )
    fixed_peer = dh.DHPrivateNumbers(
        int.from_bytes(_PEER_FIXTURE),
        dh.DHPublicNumbers(int.from_bytes(X942_APPENDIX_A3_BOB), parameters),
    ).private_key()
    generated_peer = dh.DHPublicNumbers(int.from_bytes(public), parameters).public_key()
    return fixed_peer.exchange(generated_peer)[-32:]


def test_generated_x942_pair_public_effect(
    disposable_objects: OwnedObjects, record_property: RecordProperty
) -> None:
    """Observe generated pair use, not domain quality, with no private readback."""
    session = disposable_objects.session
    raw = session.raw
    if not isinstance(raw, SessionObjectGuard):
        raise AdmissionError("Disposable generated X9.42 requires the guarded fixture session.")
    mechanism = ck.CKM_X9_42_DH_KEY_PAIR_GEN
    obs = CryptoObservation(
        operation="C_GenerateKeyPair",
        mechanism=mechanism,
        parameters={
            "parameter_set": "rfc5114-section-2.3",
            "key_bits": 2048,
            "key_type": "CKK_X9_42_DH",
            "key_usage": "derive",
            "mechanism_parameters": "null",
            "effect": "external-agreement-via-aes",
        },
        oracle_id="owned-x942-generated-key-pair",
        record_property=record_property,
    )
    obs.no_operation_if_unadvertised(session)
    obs.require_functions(
        session, "C_GetMechanismInfo", "C_GenerateKeyPair", "C_DestroyObject", check_flag=True
    )
    try:
        public, private = disposable_objects.add_pair(
            lambda: gen_keypair(
                session.raw,
                session.sh,
                mechanism,
                [],
                [],
                X942_GENERATED_PUBLIC,
                X942_GENERATED_PRIVATE,
            )
        )
    except CkrAssertionError as exc:
        if not obs.refusal_if_measured(int(exc.rv), "C_GenerateKeyPair"):
            raise
        return

    available = raw.available_function_names()
    if "C_GetAttributeValue" not in available:
        obs.complete(comparison="not_applicable", facts={"effect": "metadata-function-unavailable"})
        return
    can_derive = "C_DeriveKey" in available and session.has_mechanism("CKM_X9_42_DH_DERIVE")
    obs.complete(
        comparison="not_applicable",
        facts=None if can_derive else {"effect": "x942-derive-unavailable"},
    )
    identity = raw.prove_generated_x942_public(public)
    _read_receipt(obs, identity, check="public_invariant", oracle_id="x942-public-key-identity")
    if identity[1] is not True:
        return

    rv, encoded = raw.read_generated_x942_public_integer(public)
    # This is public integer shape only, not a claim about generation security.
    bounded = (
        None
        if encoded is None
        else 1 < int.from_bytes(encoded) < int.from_bytes(X942_PRIME_2048) - 1
    )
    derive_mechanism = ck.CKM_X9_42_DH_DERIVE
    expected = None
    info_error = None
    effect = None
    if bounded and can_derive and encoded is not None:
        info = read_metadata(session, derive_mechanism)
        if info["ckrs"][-1] != ck.CKR_OK:
            info_error = info["ckrs"][-1]
            effect = "derive-flags-unavailable"
        elif "flags" not in info:
            effect = "derive-flags-unproven"
        elif not info["flags"] & ck.CKF_DERIVE:
            effect = "derive-flag-not-advertised"
        else:
            try:
                expected = _host_x942_reference(encoded)
            except UnsupportedAlgorithm:
                effect = "host-agreement-unavailable"
            except ValueError:
                effect = "host-agreement-input-unusable"
    _read_receipt(
        obs,
        (rv, bounded),
        check="public_invariant",
        oracle_id="x942-public-unsigned-integer",
        effect=effect,
    )
    if info_error is not None:
        fail_measurement(record_property, "C_GetMechanismInfo", info_error, derive_mechanism)
    if expected is None:
        return
    derive = CryptoObservation(
        operation="C_DeriveKey",
        mechanism=derive_mechanism,
        parameters={
            **obs.parameters,
            "key_encoding": "generated-x942-private",
            "input_form": f"C_GenerateKeyPair.{mechanism}",
            "mode": "ckd-null",
            "target_key_bits": 256,
            "mechanism_parameters": "explicit",
        },
        oracle_id="host-x942-generated-phase-aes256-effect",
        record_property=record_property,
        call_shape="sequence",
    )
    _derive_aes(
        disposable_objects, derive, private, expected, _x942_mechanism(X942_APPENDIX_A3_BOB)
    )
