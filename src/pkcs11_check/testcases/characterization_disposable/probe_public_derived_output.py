"""Measure standard single-output derivations of explicitly public objects."""

from typing import Literal

from pkcs11_check.core.characterization.disposable_admission import AdmissionError
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.pack import mech_hkdf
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
    emit(
        obs.record_property,
        operation="C_GetAttributeValue",
        mechanism=None,
        parameters={
            **obs.parameters,
            "input_form": f"C_DeriveKey.{obs.mechanism}",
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
    obs.no_operation_if_unadvertised(session)
    obs.require_functions(
        session,
        "C_GetMechanismInfo",
        "C_CreateObject",
        "C_DeriveKey",
        "C_DestroyObject",
        check_flag=True,
    )
    base = obs.import_handle(disposable_objects, raw.create_hkdf_public_input)
    params = mech_hkdf(
        mechanism, hash_mech=ck.CKM_SHA256, salt=HKDF_PUBLIC_SALT, info=HKDF_PUBLIC_INFO
    )
    try:
        handle = disposable_objects.add(
            lambda: derive_key(
                raw, session.sh, base, mechanism, HKDF_PUBLIC_OUTPUT, mech_param=params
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
    identity = raw.prove_hkdf_public_output(handle)
    _read_receipt(
        obs, identity, check="public_invariant", oracle_id="hkdf-data-public-output-identity"
    )
    if identity[1] is True:
        _read_receipt(
            obs,
            raw.compare_hkdf_public_output(handle),
            check="known_answer",
            oracle_id="hkdf-sha256-public-data-known-answer",
        )
