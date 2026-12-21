"""Read selected advertised digest metadata; these fields are not operation evidence."""

import pytest

from pkcs11_check.core.characterization.fields import FIELD_PROPERTY, stable_fields
from pkcs11_check.fixtures import RawSession
from pkcs11_check.raw.types_std import (
    CKM,
    CKM_SHA3_224,
    CKM_SHA3_256,
    CKM_SHA3_384,
    CKM_SHA3_512,
    CKM_SHA224,
    CKM_SHA256,
    CKM_SHA384,
    CKM_SHA512,
    CKR_MECHANISM_INVALID,
    CKR_OK,
)
from pkcs11_check.testcases.characterization._inventory import read_metadata, require_advertisement
from pkcs11_check.testcases.characterization._measure import (
    EXPLICIT_REFUSALS,
    Behavior,
    PublicFields,
    RecordProperty,
    emit,
    fail_measurement,
)

_MECHANISMS = (
    CKM_SHA224,
    CKM_SHA256,
    CKM_SHA384,
    CKM_SHA512,
    CKM_SHA3_224,
    CKM_SHA3_256,
    CKM_SHA3_384,
    CKM_SHA3_512,
)


@pytest.mark.parametrize("mechanism", _MECHANISMS, ids=[str(m) for m in _MECHANISMS])
def test_advertised_digest_metadata(
    p11_public_raw_session: RawSession, record_property: RecordProperty, mechanism: CKM
) -> None:
    """Get exact unconverted numeric flags/range fields for one named mechanism."""
    s = p11_public_raw_session
    operation = "C_GetMechanismInfo"
    require_advertisement(s, record_property, operation, mechanism, "single", mechanism)
    context: PublicFields = {
        "profile": "common",
        "fixture": "public_serial_session",
        "call_shape": "single",
        "returned_stage": operation,
        "advertised": True,
    }
    row = read_metadata(s, mechanism)
    evidence = row["evidence"]
    record_property(FIELD_PROPERTY, evidence)
    first, *confirmation = row["ckrs"]
    if first != CKR_OK:
        if first in EXPLICIT_REFUSALS:
            behavior: Behavior = "refused"
        elif first == CKR_MECHANISM_INVALID:
            behavior = "rejected"
        else:
            fail_measurement(record_property, operation, first, mechanism)
    else:
        behavior = "returned"
        if confirmation and confirmation[0]:
            context["metadata_confirmation_ckr"] = confirmation[0]
        for name, value in stable_fields(evidence).items():
            if type(value) is int:
                context[name] = value
    emit(
        record_property,
        operation=operation,
        mechanism=mechanism,
        parameters={},
        context=context,
        ckr=first,
        behavior=behavior,
        oracle_id=None,
    )
    if confirmation and row["status"] == "error":
        fail_measurement(record_property, operation, confirmation[0], mechanism)
