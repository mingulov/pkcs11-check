"""Observe a bounded RNG call's CKR; do not record output or infer quality."""

from ctypes import byref

from pkcs11_check.fixtures import RawSession
from pkcs11_check.raw.recipes import generate_random
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import CK_TOKEN_INFO, CKF_RNG, CKR_OK, CKR_RANDOM_NO_RNG
from pkcs11_check.testcases.characterization._measure import (
    EXPLICIT_REFUSALS,
    PublicFields,
    RecordProperty,
    emit,
    fail_measurement,
    not_attempted,
    record_error,
)

_REQUESTED_BYTES = 16


def test_advertised_random_return(
    p11_public_raw_session: RawSession, record_property: RecordProperty
) -> None:
    """A single 16-byte request only on a token that reports CKF_RNG."""
    s = p11_public_raw_session
    operation = "C_GenerateRandom"
    info = CK_TOKEN_INFO()
    for initial in (0, CKF_RNG):
        info.flags = initial
        rv = int(s.raw.C_GetTokenInfo(s.slot_id, byref(info)))
        if rv != CKR_OK:
            fail_measurement(record_property, "C_GetTokenInfo", rv)
        if info.flags & CKF_RNG:
            if initial:
                not_attempted(
                    record_property, operation, None, "single", "token_flag_unproven", "CKF_RNG"
                )
            break
    else:
        not_attempted(
            record_property, operation, None, "single", "token_flag_not_advertised", "CKF_RNG"
        )
    if operation not in s.raw.available_function_names():
        not_attempted(
            record_property,
            operation,
            None,
            "single",
            "function_entry_point_unavailable",
            operation,
        )
    parameters: PublicFields = {"requested_bytes": _REQUESTED_BYTES}
    context: PublicFields = {
        "profile": "common",
        "fixture": "public_serial_session",
        "call_shape": "single",
        "returned_stage": operation,
        "advertised": True,
    }
    try:
        # A CKR_OK return is neither evidence of entropy nor an output oracle.
        # The returned bytes are deliberately never emitted or used as input.
        generate_random(s.raw, s.sh, _REQUESTED_BYTES)
    except CkrAssertionError as exc:
        rv = int(exc.rv)
        if rv != CKR_RANDOM_NO_RNG and rv not in EXPLICIT_REFUSALS:
            record_error(record_property, operation, operation, None, rv)
            raise
        emit(
            record_property,
            operation=operation,
            mechanism=None,
            parameters=parameters,
            context=context,
            ckr=rv,
            behavior="refused",
            oracle_id=None,
        )
        return

    emit(
        record_property,
        operation=operation,
        mechanism=None,
        parameters=parameters,
        context=context,
        ckr=int(CKR_OK),
        behavior="returned",
        oracle_id=None,
    )
