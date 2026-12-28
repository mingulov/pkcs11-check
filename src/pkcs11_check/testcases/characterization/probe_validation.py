"""Which validations does the module show, and what does it report about a public digest?"""

import pytest

from pkcs11_check.core.loader import P11Module
from pkcs11_check.fixtures import RawSession
from pkcs11_check.raw.types_std import CKM_SHA256, CKR_OK
from pkcs11_check.testcases.characterization import probe_public_digest
from pkcs11_check.testcases.characterization._digest import _require_digest_mechanism
from pkcs11_check.testcases.characterization._measure import (
    EXPLICIT_REFUSALS,
    RecordProperty,
    emit,
    fail_measurement,
    not_attempted,
)
from pkcs11_check.testcases.characterization._validation import (
    FLAGS_FUNCTION,
    ValidationIndicators,
)


def test_validation_objects(
    p11_public_raw_session: RawSession, p11_module: P11Module, record_property: RecordProperty
) -> None:
    """List the CKO_VALIDATION objects with the values that they show; none is an answer too."""
    indicators = ValidationIndicators(p11_public_raw_session, p11_module, record_property)
    failed = indicators.record_validations()
    # An object that cannot be read does not change the answer of the search.
    is_read_error = failed is not None and failed[0] == "C_GetAttributeValue"
    rv = int(CKR_OK) if failed is None or is_read_error else failed[1]
    if failed is not None and rv != CKR_OK and rv not in EXPLICIT_REFUSALS:
        fail_measurement(record_property, *failed)
    emit(
        record_property,
        operation="C_FindObjects",
        mechanism=None,
        parameters={},
        context={
            "profile": "common",
            "fixture": "public_serial_session",
            "call_shape": "query",
        },
        ckr=rv,
        behavior="returned" if rv == CKR_OK else "refused",
        oracle_id=None,
    )
    if failed is not None and is_read_error:
        fail_measurement(record_property, *failed)


@pytest.mark.parametrize("shape", ("single", "multipart"))
def test_sha256_validation_indicator(
    p11_public_raw_session: RawSession,
    p11_module: P11Module,
    record_property: RecordProperty,
    shape: str,
) -> None:
    """The known digest of 'abc', then at once the indicator of this operation."""
    session = p11_public_raw_session
    indicators = ValidationIndicators(session, p11_module, record_property)
    operation = "C_Digest" if shape == "single" else "C_DigestFinal"
    if not indicators.offered:
        not_attempted(
            record_property,
            operation,
            CKM_SHA256,
            shape,
            "function_entry_point_unavailable",
            FLAGS_FUNCTION,
        )
    _require_digest_mechanism(
        session,
        CKM_SHA256,
        record_property=record_property,
        operation="C_Digest" if shape == "single" else "C_DigestFinal",
    )
    recipe = (
        probe_public_digest.test_sha256_abc_single
        if shape == "single"
        else probe_public_digest.test_sha256_abc_stream_1_2
    )
    recipe(indicators.watched(), record_property)
