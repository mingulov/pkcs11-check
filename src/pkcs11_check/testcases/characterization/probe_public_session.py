"""Observe the negotiated read-only session without inspecting objects."""

from pkcs11_check.core.characterization.profile_auth import profile_user_authenticated
from pkcs11_check.fixtures import RawSession
from pkcs11_check.raw.recipes import get_session_info
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKF_RW_SESSION,
    CKF_SERIAL_SESSION,
    CKR_OK,
    CKS_RO_PUBLIC_SESSION,
    CKS_RO_USER_FUNCTIONS,
)
from pkcs11_check.testcases.characterization._measure import (
    EXPLICIT_REFUSALS,
    PublicFields,
    RecordProperty,
    emit,
    record_error,
)


def test_public_session_info(
    p11_public_raw_session: RawSession, record_property: RecordProperty
) -> None:
    """Are the returned slot, flags and state consistent with the requested session?"""
    s = p11_public_raw_session
    operation = "C_GetSessionInfo"
    expected_state = (
        CKS_RO_USER_FUNCTIONS if profile_user_authenticated() else CKS_RO_PUBLIC_SESSION
    )
    parameters: PublicFields = {"requested_serial": True, "requested_rw": False}
    context: PublicFields = {
        "profile": "common",
        "fixture": "public_serial_session",
        "call_shape": "single",
        "returned_stage": operation,
        "expected_session_state": int(expected_state),
    }
    oracle = "pkcs11-ro-session-slot-flags-state-v2"
    try:
        info = get_session_info(s.raw, s.sh)
    except CkrAssertionError as exc:
        rv = int(exc.rv)
        if rv not in EXPLICIT_REFUSALS:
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
            oracle_id=oracle,
        )
        return

    serial = bool(info["flags"] & CKF_SERIAL_SESSION)
    rw = bool(info["flags"] & CKF_RW_SESSION)
    same_slot = info["slot_id"] == s.slot_id
    state_matches = info["state"] == expected_state
    emit(
        record_property,
        operation=operation,
        mechanism=None,
        parameters=parameters,
        context={
            **context,
            "observed_serial": serial,
            "observed_rw": rw,
            "slot_consistent": same_slot,
            "session_flags": info["flags"],
            "session_state": info["state"],
        },
        ckr=int(CKR_OK),
        behavior="returned",
        oracle_id=oracle,
        comparison="match" if serial and not rw and same_slot and state_matches else "mismatch",
    )
