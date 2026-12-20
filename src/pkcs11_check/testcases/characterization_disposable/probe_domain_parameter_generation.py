"""Measure standard domain parameter generation and public metadata only."""

import pytest

from pkcs11_check.core.characterization.disposable_admission import AdmissionError
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.pack import mech_simple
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
from pkcs11_check.testcases.characterization_disposable._session_guard import (
    PUBLIC_DOMAIN_GENERATORS,
    SessionObjectGuard,
)
from pkcs11_check.testcases.characterization_disposable.probe_key_generation import (
    _ATTRIBUTE_REFUSALS,
    _generate_owned,
)


@pytest.mark.parametrize("mechanism", tuple(PUBLIC_DOMAIN_GENERATORS))
def test_generated_domain_public_metadata(
    disposable_objects: OwnedObjects,
    record_property: RecordProperty,
    mechanism: ck.CKM,
) -> None:
    """Check returned public class/type/bit metadata, not domain quality or use."""
    raw = disposable_objects.session.raw
    if not isinstance(raw, SessionObjectGuard):
        raise AdmissionError("Disposable domain generation requires the guarded fixture session.")
    key_type, prime_bits, subprime_bits = PUBLIC_DOMAIN_GENERATORS[mechanism]
    obs = CryptoObservation(
        operation="C_GenerateKey",
        mechanism=mechanism,
        parameters={
            "parameter_set": f"L{prime_bits}-N{subprime_bits}"
            if subprime_bits
            else f"L{prime_bits}",
            "key_type": str(key_type),
            "key_usage": "domain-parameter-generation",
            "mechanism_parameters": "null",
        },
        oracle_id="owned-session-domain-generation",
        record_property=record_property,
    )
    template_attrs: dict[ck.CKA, int | bool | bytes] = {
        ck.CKA_TOKEN: False,
        ck.CKA_PRIVATE: False,
        ck.CKA_PRIME_BITS: prime_bits,
    }
    if subprime_bits:
        template_attrs[ck.CKA_SUBPRIME_BITS] = subprime_bits
    handle = _generate_owned(disposable_objects, obs, template_attrs, mech_simple(mechanism))
    if handle is None:
        return
    if "C_GetAttributeValue" not in raw.available_function_names():
        obs.complete(comparison="not_applicable", facts={"effect": "metadata-function-unavailable"})
        return
    obs.complete(comparison="not_applicable")

    rv, observed = raw.read_generated_domain_metadata(handle)
    if rv not in (int(ck.CKR_OK), *_ATTRIBUTE_REFUSALS):
        fail_measurement(record_property, "C_GetAttributeValue", rv)
    context = {k: v for k, v in obs.context("C_GetAttributeValue").items() if k != "advertised"}
    comparison: Comparison = "not_applicable"
    if rv == ck.CKR_OK and observed is not None:
        expected: tuple[int, ...] = (ck.CKO_DOMAIN_PARAMETERS, key_type, prime_bits)
        if subprime_bits:
            expected += (subprime_bits,)
        comparison = "match" if observed == expected else "mismatch"
    elif rv == ck.CKR_OK:
        context["effect"] = "metadata-delivery-unproven"
    emit(
        record_property,
        operation="C_GetAttributeValue",
        mechanism=None,
        parameters={
            **obs.parameters,
            "input_form": f"C_GenerateKey.{mechanism}",
            "check_method": "public_invariant",
        },
        context=context,
        ckr=rv,
        behavior="returned" if rv == ck.CKR_OK else "refused",
        oracle_id="generated-domain-parameter-public-metadata",
        comparison=comparison,
    )
