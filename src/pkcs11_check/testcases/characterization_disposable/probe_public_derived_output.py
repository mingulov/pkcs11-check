"""Measure standard single-output derivations of explicitly public objects."""

from collections.abc import Callable
from typing import Literal

from pkcs11_check.core.characterization.disposable_admission import AdmissionError
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.pack import PackedMechanism, mech_hkdf, mech_simple
from pkcs11_check.raw.recipes import derive_key
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases.characterization._measure import (
    Comparison,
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
from pkcs11_check.testcases.characterization_disposable._public_derived_fixtures import (
    ED25519_DERIVED_PUBLIC_OUTPUT,
    ED25519_PUBLIC_ANSWER,
    HKDF_PUBLIC_ANSWER,
    HKDF_PUBLIC_INFO,
    HKDF_PUBLIC_OUTPUT,
    HKDF_PUBLIC_SALT,
)
from pkcs11_check.testcases.characterization_disposable._session_guard import SessionObjectGuard

_ATTRIBUTE_REFUSALS = (int(ck.CKR_ATTRIBUTE_TYPE_INVALID), int(ck.CKR_ATTRIBUTE_SENSITIVE))


def _read_receipt(
    obs: CryptoObservation,
    measured: tuple[int, bool | None],
    *,
    check: Literal["public_invariant", "known_answer"],
    oracle_id: str,
    effect: str | None = None,
) -> None:
    rv, result = measured
    if rv not in (int(ck.CKR_OK), *_ATTRIBUTE_REFUSALS):
        fail_measurement(obs.record_property, "C_GetAttributeValue", rv)
    context = {
        key: value
        for key, value in obs.context("C_GetAttributeValue").items()
        if key != "advertised"
    }
    comparison: Comparison = "not_applicable"
    if result is not None:
        comparison = "match" if result else "mismatch"
    elif rv == ck.CKR_OK:
        context["effect"] = "output-delivery-unproven"
    if effect is not None:
        context["effect"] = effect
    emit(
        obs.record_property,
        operation="C_GetAttributeValue",
        mechanism=None,
        parameters={
            **obs.parameters,
            "input_form": f"{obs.operation}.{obs.mechanism}",
            "check_method": check,
        },
        context=context,
        ckr=rv,
        behavior="returned" if rv == ck.CKR_OK else "refused",
        oracle_id=oracle_id,
        comparison=comparison,
    )


def test_hkdf_data_public_input_known_answer(
    disposable_objects: OwnedObjects, record_property: RecordProperty
) -> None:
    """Check HKDF_SHA256 on public data without requesting any secret-key value."""
    session = disposable_objects.session
    raw = session.raw
    if not isinstance(raw, SessionObjectGuard):
        raise AdmissionError("Disposable public output requires the guarded fixture session.")
    mechanism = ck.CKM_HKDF_DATA
    obs = CryptoObservation(
        operation="C_DeriveKey",
        mechanism=mechanism,
        parameters={
            "hash": "SHA256",
            "output_length": len(HKDF_PUBLIC_ANSWER),
            "input_form": "public-data-hash-width",
            "mechanism_parameters": "explicit",
            "effect": "public-data-known-answer",
        },
        oracle_id="owned-public-hkdf-data-derive",
        record_property=record_property,
    )
    _measure_public_result(
        obs,
        disposable_objects,
        raw,
        raw.create_hkdf_public_input,
        HKDF_PUBLIC_OUTPUT,
        mech_hkdf(mechanism, hash_mech=ck.CKM_SHA256, salt=HKDF_PUBLIC_SALT, info=HKDF_PUBLIC_INFO),
        raw.prove_hkdf_public_output,
        raw.compare_hkdf_public_output,
        "hkdf-data-public-output-identity",
        "hkdf-sha256-public-data-known-answer",
    )


def test_ed25519_public_key_from_private_known_answer(
    disposable_objects: OwnedObjects, record_property: RecordProperty
) -> None:
    """Check only the derived public point, never the temporary private input."""
    raw = disposable_objects.session.raw
    if not isinstance(raw, SessionObjectGuard):
        raise AdmissionError("Disposable public output requires the guarded fixture session.")
    mechanism = ck.CKM_PUB_KEY_FROM_PRIV_KEY
    obs = CryptoObservation(
        operation="C_DeriveKey",
        mechanism=mechanism,
        parameters={
            "curve": "Ed25519",
            "output_length": len(ED25519_PUBLIC_ANSWER),
            "input_form": "rfc8032-session-fixture",
            "mechanism_parameters": "null",
            "effect": "public-point-known-answer",
        },
        oracle_id="owned-ed25519-public-from-private",
        record_property=record_property,
    )
    _measure_public_result(
        obs,
        disposable_objects,
        raw,
        raw.create_ed25519_public_derive_fixture,
        ED25519_DERIVED_PUBLIC_OUTPUT,
        mech_simple(mechanism),
        raw.prove_derived_ed25519_public,
        raw.compare_derived_ed25519_point,
        "ed25519-derived-public-key-identity",
        "rfc8032-ed25519-derived-public-point",
    )


def _measure_public_result(
    obs: CryptoObservation,
    objects: OwnedObjects,
    raw: SessionObjectGuard,
    create: Callable[[], int],
    template: dict[ck.CKA, int | bool],
    params: PackedMechanism,
    prove: Callable[[int], tuple[int, bool | None]],
    compare: Callable[[int], tuple[int, bool | None]],
    identity_oracle: str,
    answer_oracle: str,
) -> None:
    session = objects.session
    obs.no_operation_if_unadvertised(session)
    obs.require_functions(
        session,
        "C_GetMechanismInfo",
        "C_CreateObject",
        "C_DeriveKey",
        "C_DestroyObject",
        check_flag=True,
    )
    base = obs.import_handle(objects, create)
    try:
        handle = objects.add(
            lambda: derive_key(
                session.raw, session.sh, base, obs.mechanism, template, mech_param=params
            )
        )
    except CkrAssertionError as exc:
        if not obs.refusal_if_measured(int(exc.rv), "C_DeriveKey"):
            raise
        return
    if "C_GetAttributeValue" not in raw.available_function_names():
        obs.complete(comparison="not_applicable", facts={"effect": "metadata-function-unavailable"})
        return
    obs.complete(comparison="not_applicable")
    identity = prove(handle)
    _read_receipt(obs, identity, check="public_invariant", oracle_id=identity_oracle)
    if identity[1] is True:
        _read_receipt(obs, compare(handle), check="known_answer", oracle_id=answer_oracle)
