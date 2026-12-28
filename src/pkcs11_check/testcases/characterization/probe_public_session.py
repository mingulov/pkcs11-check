"""Observe the negotiated read-only session without inspecting objects."""

from ctypes import sizeof

from pkcs11_check.core.characterization.fields import FIELD_PROPERTY, Value
from pkcs11_check.core.characterization.profile_auth import profile_user_authenticated
from pkcs11_check.fixtures import RawSession
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.session_evidence import read_session_samples
from pkcs11_check.raw.types_std import (
    CK_ULONG,
    CKF_RW_SESSION,
    CKF_SERIAL_SESSION,
    CKR_OK,
    CKS_RO_PUBLIC_SESSION,
    CKS_RO_USER_FUNCTIONS,
)
from pkcs11_check.testcases.characterization._measure import (
    EXPLICIT_REFUSALS,
    Comparison,
    PublicFields,
    RecordProperty,
    emit,
    fail_measurement,
    not_attempted,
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
    if operation not in s.raw.available_function_names():
        reason = "function_entry_point_unavailable"
        not_attempted(record_property, operation, None, "single", reason, operation)
    try:
        fields = read_session_samples(s.raw, s.sh)
    except CkrAssertionError as exc:
        rv = int(exc.rv)
        record_property(
            FIELD_PROPERTY,
            {
                "operation": operation,
                "word_bits": sizeof(CK_ULONG) * 8,
                "samples": [{"ckr": rv, "fields": {}}],
            },
        )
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

    info = fields.fields
    samples = []
    for index, rv in enumerate(fields.ckrs):
        sample: dict[str, Value] = {}
        if rv == CKR_OK:
            returned = fields.samples[index]
            for member, visible in (
                ("state", "session_state"),
                ("flags", "session_flags"),
                ("device_error", "device_error"),
                ("slot_id", "slot_consistent"),
            ):
                value = returned.get(member)
                # The shared helper can also prove an identical value across
                # complementary prefills after an individual sample collided.
                if value is None and fields.ckrs == (0, 0):
                    value = info.get(member)
                if value is not None:
                    sample[visible] = value == s.slot_id if member == "slot_id" else value
        samples.append({"ckr": rv, "fields": sample})
    record_property(
        FIELD_PROPERTY,
        {
            "operation": operation,
            "word_bits": sizeof(CK_ULONG) * 8,
            "samples": samples,
        },
    )
    if fields.ckrs[-1]:
        context["metadata_confirmation_ckr"] = fields.ckrs[-1]

    comparisons: list[bool | None] = [None, None, None]
    if (flags := info.get("flags")) is not None:
        serial = bool(flags & CKF_SERIAL_SESSION)
        rw = bool(flags & CKF_RW_SESSION)
        context.update(session_flags=flags, observed_serial=serial, observed_rw=rw)
        comparisons[0] = serial and not rw
    if (slot := info.get("slot_id")) is not None:
        context["slot_consistent"] = comparisons[1] = slot == s.slot_id
    if (state := info.get("state")) is not None:
        # Keep the old v2 state field bound. An observed uint of a different
        # size may fail the state comparison but cannot widen that schema.
        if state < 2**53:
            context["session_state"] = state
        comparisons[2] = state == expected_state
    if (device_error := info.get("device_error")) is not None:
        context["device_error"] = device_error
    comparison: Comparison = (
        "mismatch" if False in comparisons else "match" if all(comparisons) else "not_applicable"
    )
    emit(
        record_property,
        operation=operation,
        mechanism=None,
        parameters=parameters,
        context=context,
        ckr=int(CKR_OK),
        behavior="returned",
        oracle_id=oracle,
        comparison=comparison,
    )
    confirmation = fields.ckrs[-1]
    if confirmation and confirmation not in EXPLICIT_REFUSALS:
        fail_measurement(record_property, operation, confirmation)
