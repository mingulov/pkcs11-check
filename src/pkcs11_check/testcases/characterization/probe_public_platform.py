"""Read public interface, slot, token and one additional session without login."""

from collections.abc import Callable
from ctypes import Structure
from typing import Any

from pkcs11_check.config import P11TestConfig
from pkcs11_check.core.characterization.fields import FIELD_PROPERTY, stable_fields
from pkcs11_check.core.loader import P11Module
from pkcs11_check.fixtures import RawSession
from pkcs11_check.raw.bootstrap import (
    UnconfirmedSessionHandleError,
    close_session_quietly,
    open_session,
    resolve_slot_id,
    slot_positions,
)
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CK_INFO,
    CK_INVALID_HANDLE,
    CK_SLOT_INFO,
    CK_TOKEN_INFO,
    CKF_SERIAL_SESSION,
    CKR_FUNCTION_NOT_PARALLEL,
    CKR_OK,
    CKR_SESSION_COUNT,
    CKR_SLOT_ID_INVALID,
    CKR_TOKEN_NOT_PRESENT,
    CKR_TOKEN_NOT_RECOGNIZED,
)
from pkcs11_check.testcases.characterization._field_reads import read_fields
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
    fixture: str = "public_serial_session",
    fields: PublicFields | None = None,
) -> None:
    emit(
        record_property,
        operation=operation,
        mechanism=None,
        parameters=parameters or {},
        context={**_context(operation), "fixture": fixture, **(fields or {})},
        ckr=rv,
        behavior=behavior,
        oracle_id=None,
    )


_EXPECTED_DISCOVERY_RETURNS = {CKR_SLOT_ID_INVALID, CKR_TOKEN_NOT_PRESENT, CKR_TOKEN_NOT_RECOGNIZED}


def _metadata(
    record_property: RecordProperty,
    operation: str,
    struct: type[Structure],
    invoke: Callable[[Any], int],
) -> None:
    evidence = read_fields(operation, struct, invoke)
    record_property(FIELD_PROPERTY, evidence)
    first, *confirmation = evidence["samples"]
    rv = first["ckr"]
    if rv:
        if rv in EXPLICIT_REFUSALS:
            behavior: Behavior = "refused"
        elif rv in _EXPECTED_DISCOVERY_RETURNS:
            behavior = "rejected"
        else:
            fail_measurement(record_property, operation, rv)
    else:
        behavior = "returned"
    facts: PublicFields = {}
    if confirmation and confirmation[0]["ckr"]:
        facts["metadata_confirmation_ckr"] = confirmation[0]["ckr"]
    for field, value in stable_fields(evidence).items():
        if isinstance(value, list):
            prefix = field.removesuffix("_version")
            facts[f"{prefix}_major"], facts[f"{prefix}_minor"] = value
        elif type(value) is int:
            facts[field] = value
    _record(record_property, operation, rv, behavior, fixture="public_discovery", fields=facts)
    if confirmation and (outer := confirmation[0]["ckr"]):
        if outer not in EXPLICIT_REFUSALS and outer not in _EXPECTED_DISCOVERY_RETURNS:
            fail_measurement(record_property, operation, outer)


def test_library_version(p11_module: P11Module, record_property: RecordProperty) -> None:
    """Observe CK_INFO before opening or selecting a session."""
    _metadata(record_property, "C_GetInfo", CK_INFO, p11_module.raw.C_GetInfo)


def _selected_slot(
    p11_module: P11Module,
    p11_config: P11TestConfig,
    record_property: RecordProperty,
    operation: str,
) -> int:
    try:
        position = resolve_slot_id(slot_positions(p11_module.raw), p11_config.slot)
        assert position is not None
        p11_module.check_selected_slot(p11_config.slot, position)
    except CkrAssertionError as exc:
        record_error(record_property, "C_GetSlotList", "C_GetSlotList", None, int(exc.rv))
        raise
    except (ValueError, IndexError):
        not_attempted(record_property, operation, None, "single", "slot_selection_unproven")
    return position


def test_slot_metadata(
    p11_module: P11Module, p11_config: P11TestConfig, record_property: RecordProperty
) -> None:
    """Observe metadata only for the confirmed present-token index."""
    operation = "C_GetSlotInfo"
    slot = _selected_slot(p11_module, p11_config, record_property, operation)
    _metadata(
        record_property,
        operation,
        CK_SLOT_INFO,
        lambda out: p11_module.raw.C_GetSlotInfo(slot, out),
    )


def test_token_metadata(
    p11_module: P11Module, p11_config: P11TestConfig, record_property: RecordProperty
) -> None:
    """Observe token metadata without opening a session or authenticating."""
    operation = "C_GetTokenInfo"
    slot = _selected_slot(p11_module, p11_config, record_property, operation)
    _metadata(
        record_property,
        operation,
        CK_TOKEN_INFO,
        lambda out: p11_module.raw.C_GetTokenInfo(slot, out),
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
    except UnconfirmedSessionHandleError:
        session = int(CK_INVALID_HANDLE)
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
    owned = session not in (int(CK_INVALID_HANDLE), s.sh)
    try:
        _record(
            record_property,
            operation,
            int(CKR_OK),
            "returned",
            parameters=parameters,
            fields={"session_handle_confirmed": owned},
        )
    finally:
        if owned:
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
