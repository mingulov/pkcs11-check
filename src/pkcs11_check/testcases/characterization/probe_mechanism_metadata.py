"""Read selected advertised digest metadata; these fields are not operation evidence."""

import pytest

from pkcs11_check.fixtures import RawSession
from pkcs11_check.raw.recipes import get_mechanism_info
from pkcs11_check.raw.rv import CkrAssertionError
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
from pkcs11_check.testcases.characterization._inventory import require_advertisement
from pkcs11_check.testcases.characterization._measure import (
    EXPLICIT_REFUSALS,
    Behavior,
    PublicFields,
    RecordProperty,
    emit,
    record_error,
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
    try:
        info = get_mechanism_info(s.raw, s.slot_id, mechanism)
    except CkrAssertionError as exc:
        rv = int(exc.rv)
        behavior: Behavior
        if rv in EXPLICIT_REFUSALS:
            behavior = "refused"
        elif rv == CKR_MECHANISM_INVALID:
            behavior = "rejected"
        else:
            record_error(record_property, operation, operation, mechanism, rv)
            raise
        emit(
            record_property,
            operation=operation,
            mechanism=mechanism,
            parameters={},
            context=context,
            ckr=rv,
            behavior=behavior,
            oracle_id=None,
        )
        return

    emit(
        record_property,
        operation=operation,
        mechanism=mechanism,
        parameters={},
        context={
            **context,
            "flags": info["flags"],
            "min_key_size": info["min_key_size"],
            "max_key_size": info["max_key_size"],
        },
        ckr=int(CKR_OK),
        behavior="returned",
        oracle_id=None,
    )
