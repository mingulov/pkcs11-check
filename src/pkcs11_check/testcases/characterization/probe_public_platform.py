"""Read public interface, slot, token and one additional session without login."""

from ctypes import byref

from pkcs11_check.fixtures import RawSession
from pkcs11_check.raw.bootstrap import close_session_quietly, open_session
from pkcs11_check.raw.recipes import get_slot_info
from pkcs11_check.raw.rv import CkrAssertionError, expect_rv
from pkcs11_check.raw.types_std import (
    CK_INFO,
    CK_TOKEN_INFO,
    CKF_SERIAL_SESSION,
    CKR_FUNCTION_NOT_PARALLEL,
    CKR_OK,
    CKR_SESSION_COUNT,
)
from pkcs11_check.testcases.characterization._measure import (
    EXPLICIT_REFUSALS,
    Behavior,
    PublicFields,
    RecordProperty,
    emit,
    fail_measurement,
    not_attempted,
    record_error,
)


def _context(operation: str) -> PublicFields:
    return {
        "profile": "common",
        "fixture": "public_serial_session",
        "call_shape": "single",
        "returned_stage": operation,
    }


def _record(
    record_property: RecordProperty,
    operation: str,
    rv: int,
    behavior: Behavior,
    *,
    parameters: PublicFields | None = None,
    **fields: int,
) -> None:
    emit(
        record_property,
        operation=operation,
        mechanism=None,
        parameters=parameters or {},
        context={**_context(operation), **fields},
        ckr=rv,
        behavior=behavior,
        oracle_id=None,
    )


def _explicit_refusal(
    record_property: RecordProperty, operation: str, exc: CkrAssertionError
) -> None:
    rv = int(exc.rv)
    if rv not in EXPLICIT_REFUSALS:
        record_error(record_property, operation, operation, None, rv)
        raise exc
    _record(record_property, operation, rv, "refused")


def test_library_version(
    p11_public_raw_session: RawSession, record_property: RecordProperty
) -> None:
    """Record numeric versions, not vendor strings or inferred interface support."""
    info = CK_INFO()
    try:
        expect_rv(p11_public_raw_session.raw.C_GetInfo(byref(info)), CKR_OK)
    except CkrAssertionError as exc:
        _explicit_refusal(record_property, "C_GetInfo", exc)
        return
    _record(
        record_property,
        "C_GetInfo",
        int(CKR_OK),
        "returned",
        cryptoki_major=int(info.cryptokiVersion.major),
        cryptoki_minor=int(info.cryptokiVersion.minor),
        library_major=int(info.libraryVersion.major),
        library_minor=int(info.libraryVersion.minor),
    )


def test_slot_metadata(p11_public_raw_session: RawSession, record_property: RecordProperty) -> None:
    """Observe raw slot flags and versions without preserving label or manufacturer."""
    s = p11_public_raw_session
    try:
        info = get_slot_info(s.raw, s.slot_id)
    except CkrAssertionError as exc:
        _explicit_refusal(record_property, "C_GetSlotInfo", exc)
        return
    _record(
        record_property,
        "C_GetSlotInfo",
        int(CKR_OK),
        "returned",
        slot_flags=int(info["flags"]),
        hardware_major=int(info["hardware_version"][0]),
        hardware_minor=int(info["hardware_version"][1]),
        firmware_major=int(info["firmware_version"][0]),
        firmware_minor=int(info["firmware_version"][1]),
    )


def test_token_metadata(
    p11_public_raw_session: RawSession, record_property: RecordProperty
) -> None:
    """Record returned flags and four exact session count fields, including sentinels."""
    s = p11_public_raw_session
    info = CK_TOKEN_INFO()
    try:
        expect_rv(s.raw.C_GetTokenInfo(s.slot_id, byref(info)), CKR_OK)
    except CkrAssertionError as exc:
        _explicit_refusal(record_property, "C_GetTokenInfo", exc)
        return
    _record(
        record_property,
        "C_GetTokenInfo",
        int(CKR_OK),
        "returned",
        token_flags=int(info.flags),
        max_session_count=int(info.ulMaxSessionCount),
        session_count=int(info.ulSessionCount),
        max_rw_session_count=int(info.ulMaxRwSessionCount),
        rw_session_count=int(info.ulRwSessionCount),
        hardware_major=int(info.hardwareVersion.major),
        hardware_minor=int(info.hardwareVersion.minor),
        firmware_major=int(info.firmwareVersion.major),
        firmware_minor=int(info.firmwareVersion.minor),
    )


def test_second_public_session(
    p11_public_raw_session: RawSession, record_property: RecordProperty
) -> None:
    """Attempt exactly one extra RO session; close it, never log in or persist handles."""
    s = p11_public_raw_session
    operation = "C_OpenSession"
    parameters: PublicFields = {"requested_serial": True, "requested_rw": False}
    try:
        session = open_session(s.raw, s.slot_id, CKF_SERIAL_SESSION)
    except CkrAssertionError as exc:
        rv = int(exc.rv)
        if rv in EXPLICIT_REFUSALS:
            _record(record_property, operation, rv, "refused", parameters=parameters)
            return
        if rv == int(CKR_SESSION_COUNT):
            _record(record_property, operation, rv, "rejected", parameters=parameters)
            return
        record_error(record_property, operation, operation, None, rv)
        raise
    try:
        _record(record_property, operation, int(CKR_OK), "returned", parameters=parameters)
    finally:
        close_rv = close_session_quietly(s.raw, session)
        if close_rv is None:
            raise RuntimeError("could not confirm close of the additional public session")
        _record(
            record_property,
            "C_CloseSession",
            close_rv,
            "returned" if close_rv == int(CKR_OK) else "rejected",
        )
        if close_rv != int(CKR_OK):
            raise RuntimeError("failed to close the additional public session")


def test_function_status(
    p11_public_raw_session: RawSession, record_property: RecordProperty
) -> None:
    """Record an idle-session status call only when the selected pointer exists."""
    s = p11_public_raw_session
    if "C_GetFunctionStatus" not in s.raw.available_function_names():
        not_attempted(
            record_property,
            "C_GetFunctionStatus",
            None,
            "single",
            "function_entry_point_unavailable",
            "C_GetFunctionStatus",
        )
    rv = int(s.raw.C_GetFunctionStatus(s.sh))
    if rv not in EXPLICIT_REFUSALS and rv not in (CKR_OK, CKR_FUNCTION_NOT_PARALLEL):
        fail_measurement(record_property, "C_GetFunctionStatus", rv)
    behavior: Behavior = (
        "returned" if rv == int(CKR_OK) else ("refused" if rv in EXPLICIT_REFUSALS else "rejected")
    )
    _record(record_property, "C_GetFunctionStatus", rv, behavior)
