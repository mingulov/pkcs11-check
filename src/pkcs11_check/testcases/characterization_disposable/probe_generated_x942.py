"""Measure standard generated X9.42 and Group14 DH pairs by public agreement effects."""

from collections.abc import Callable, Mapping
from typing import NamedTuple

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import dh

from pkcs11_check.core.characterization.disposable_admission import AdmissionError
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.pack import PackedMechanism, mech_bytes
from pkcs11_check.raw.recipes import gen_keypair
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases._dh_fixture import (
    DH_GEN,
    DH_PRIME_2048,
    GROUP14_ALICE_PRIVATE,
    GROUP14_ALICE_PUBLIC,
)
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
    PKCS_DH_GENERATED_PUBLIC,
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


def _host_dh_reference(
    public: bytes,
    prime: bytes,
    generator: bytes,
    subprime: bytes | None,
    fixture_private: bytes,
    fixture_public: bytes,
) -> bytes:
    parameters = dh.DHParameterNumbers(
        int.from_bytes(prime),
        int.from_bytes(generator),
        None if subprime is None else int.from_bytes(subprime),
    )
    fixed_peer = dh.DHPrivateNumbers(
        int.from_bytes(fixture_private),
        dh.DHPublicNumbers(int.from_bytes(fixture_public), parameters),
    ).private_key()
    generated_peer = dh.DHPublicNumbers(int.from_bytes(public), parameters).public_key()
    return fixed_peer.exchange(generated_peer)[-32:]


def _host_x942_reference(public: bytes) -> bytes:
    return _host_dh_reference(
        public, X942_PRIME_2048, X942_GEN, X942_SUBPRIME, _PEER_FIXTURE, X942_APPENDIX_A3_BOB
    )


def _host_pkcs_reference(public: bytes) -> bytes:
    return _host_dh_reference(
        public, DH_PRIME_2048, DH_GEN, None, GROUP14_ALICE_PRIVATE, GROUP14_ALICE_PUBLIC
    )


class _GeneratedPair(NamedTuple):
    generation: ck.CKM
    derivation: ck.CKM
    key_type: ck.CKK
    group: str
    prime: bytes
    scope: str
    mode: str
    public_template: Mapping[ck.CKA, int | bool | bytes]


_X942 = _GeneratedPair(
    ck.CKM_X9_42_DH_KEY_PAIR_GEN,
    ck.CKM_X9_42_DH_DERIVE,
    ck.CKK_X9_42_DH,
    "rfc5114-section-2.3",
    X942_PRIME_2048,
    "x942",
    "ckd-null",
    X942_GENERATED_PUBLIC,
)
_PKCS = _GeneratedPair(
    ck.CKM_DH_PKCS_KEY_PAIR_GEN,
    ck.CKM_DH_PKCS_DERIVE,
    ck.CKK_DH,
    "rfc3526-group14",
    DH_PRIME_2048,
    "pkcs-dh",
    "big-endian-unsigned",
    PKCS_DH_GENERATED_PUBLIC,
)


def test_generated_x942_pair_public_effect(
    disposable_objects: OwnedObjects, record_property: RecordProperty
) -> None:
    """Observe generated X9.42 pair use, not domain quality or private values."""
    raw = disposable_objects.session.raw
    if not isinstance(raw, SessionObjectGuard):
        raise AdmissionError("Disposable generated X9.42 requires the guarded fixture session.")
    _measure_generated_pair(
        disposable_objects,
        record_property,
        raw,
        _X942,
        raw.prove_generated_x942_public,
        raw.read_generated_x942_public_integer,
        _host_x942_reference,
        _x942_mechanism(X942_APPENDIX_A3_BOB),
    )


def test_generated_pkcs_dh_pair_public_effect(
    disposable_objects: OwnedObjects, record_property: RecordProperty
) -> None:
    """Check a generated PKCS #3 pair in standard Group14 via public interoperation."""
    raw = disposable_objects.session.raw
    if not isinstance(raw, SessionObjectGuard):
        raise AdmissionError("Disposable generated Group14 requires the guarded fixture session.")
    _measure_generated_pair(
        disposable_objects,
        record_property,
        raw,
        _PKCS,
        raw.prove_generated_pkcs_dh_public,
        raw.read_generated_pkcs_dh_public_integer,
        _host_pkcs_reference,
        mech_bytes(ck.CKM_DH_PKCS_DERIVE, GROUP14_ALICE_PUBLIC),
    )


def _measure_generated_pair(
    objects: OwnedObjects,
    record_property: RecordProperty,
    raw: SessionObjectGuard,
    case: _GeneratedPair,
    prove: Callable[[int], tuple[int, bool | None]],
    read_public: Callable[[int], tuple[int, bytes | None]],
    host_reference: Callable[[bytes], bytes],
    agreement_params: PackedMechanism,
) -> None:
    session = objects.session
    mechanism = case.generation
    obs = CryptoObservation(
        operation="C_GenerateKeyPair",
        mechanism=mechanism,
        parameters={
            "parameter_set": case.group,
            "key_bits": 2048,
            "key_type": str(case.key_type),
            "key_usage": "derive",
            "mechanism_parameters": "null",
            "effect": "external-agreement-via-aes",
        },
        oracle_id=f"owned-{case.scope}-generated-key-pair",
        record_property=record_property,
    )
    obs.no_operation_if_unadvertised(session)
    obs.require_functions(
        session, "C_GetMechanismInfo", "C_GenerateKeyPair", "C_DestroyObject", check_flag=True
    )
    try:
        public, private = objects.add_pair(
            lambda: gen_keypair(
                session.raw,
                session.sh,
                mechanism,
                [],
                [],
                case.public_template,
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
    can_derive = "C_DeriveKey" in available and session.has_mechanism(str(case.derivation))
    obs.complete(
        comparison="not_applicable",
        facts=None if can_derive else {"effect": f"{case.scope}-derive-unavailable"},
    )
    identity = prove(public)
    _read_receipt(
        obs, identity, check="public_invariant", oracle_id=f"{case.scope}-public-key-identity"
    )
    if identity[1] is not True:
        return

    rv, encoded = read_public(public)
    # This is public integer shape only, not a claim about generation security.
    bounded = (
        None if encoded is None else 1 < int.from_bytes(encoded) < int.from_bytes(case.prime) - 1
    )
    derive_mechanism = case.derivation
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
                expected = host_reference(encoded)
            except UnsupportedAlgorithm:
                effect = "host-agreement-unavailable"
            except ValueError:
                effect = "host-agreement-input-unusable"
    _read_receipt(
        obs,
        (rv, bounded),
        check="public_invariant",
        oracle_id=f"{case.scope}-public-unsigned-integer",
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
            "key_encoding": f"generated-{case.scope}-private",
            "input_form": f"C_GenerateKeyPair.{mechanism}",
            "mode": case.mode,
            "target_key_bits": 256,
            "mechanism_parameters": "explicit",
        },
        oracle_id=f"host-{case.scope}-generated-phase-aes256-effect",
        record_property=record_property,
        call_shape="sequence",
    )
    _derive_aes(objects, derive, private, expected, agreement_params)
