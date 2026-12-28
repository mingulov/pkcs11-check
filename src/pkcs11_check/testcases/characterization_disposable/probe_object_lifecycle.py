"""One owned public-test AES object and copy, from import through cleanup."""

from ctypes import byref
from typing import Final

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from pkcs11_check.fixtures import RawSession
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.pack import mech_simple
from pkcs11_check.raw.recipes import copy_object, import_secret_key, set_attributes
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases.characterization._inventory import read_metadata
from pkcs11_check.testcases.characterization._measure import (
    EXPLICIT_REFUSALS,
    Comparison,
    PublicFields,
    RecordProperty,
    emit,
    fail_measurement,
    not_attempted,
)
from pkcs11_check.testcases.characterization_disposable._attribute_observation import (
    clean_refusal_ckr,
    describe_delivery_failure,
)
from pkcs11_check.testcases.characterization_disposable._cipher import cipher_once
from pkcs11_check.testcases.characterization_disposable._crypto import (
    CryptoObservation,
    OwnedObjects,
    read_write_fact,
)
from pkcs11_check.testcases.characterization_disposable._crypto import (
    disposable_objects as disposable_objects,  # pytest fixture
)
from pkcs11_check.testcases.characterization_disposable.probe_key_workflows import (
    _OWNED,
    _read_profile_public_metadata,
)

# Fixed public inputs. Labels exist only in the token's newly owned session
# objects; the report records checked/mismatch, never the label bytes.
_KEY: Final = bytes(range(16))
_BLOCK: Final = bytes(range(16))
_INITIAL_LABEL: Final = "profile-lifecycle-original"
_UPDATED_LABEL: Final = "profile-lifecycle-copy"
_LIFECYCLE_REFUSALS = EXPLICIT_REFUSALS | {
    int(ck.CKR_ACTION_PROHIBITED),
    int(ck.CKR_ATTRIBUTE_READ_ONLY),
    int(ck.CKR_ATTRIBUTE_SENSITIVE),
    int(ck.CKR_ATTRIBUTE_TYPE_INVALID),
    int(ck.CKR_ATTRIBUTE_VALUE_INVALID),
    int(ck.CKR_TEMPLATE_INCONSISTENT),
    int(ck.CKR_INFORMATION_SENSITIVE),
    int(ck.CKR_SESSION_READ_ONLY),
}


def _observe(
    record: RecordProperty,
    operation: str,
    role: str,
    rv: int = int(ck.CKR_OK),
    *,
    facts: PublicFields | None = None,
    comparison: Comparison = "not_applicable",
    oracle: str | None = None,
) -> None:
    if rv != ck.CKR_OK and rv not in _LIFECYCLE_REFUSALS:
        fail_measurement(record, operation, rv)
    emit(
        record,
        operation=operation,
        mechanism=None,
        parameters={
            "key_encoding": "aes",
            "key_bits": 128,
            "key_usage": role,
            **({"check_method": "public_invariant"} if oracle is not None else {}),
        },
        context={
            "profile": "disposable",
            "fixture": "disposable_serial_session",
            "call_shape": "sequence",
            "returned_stage": operation,
            **read_write_fact(),
            **(facts or {}),
        },
        ckr=rv,
        behavior="returned" if rv == ck.CKR_OK else "refused",
        oracle_id=oracle,
        comparison=comparison,
    )


def _size(session: RawSession, record: RecordProperty, handle: int, role: str) -> None:
    sizes = []
    for fill in (0, int(ck.CK_UNAVAILABLE_INFORMATION)):
        size = ck.CK_ULONG(fill)
        rv = int(session.raw.C_GetObjectSize(session.sh, handle, byref(size)))
        if rv != ck.CKR_OK:
            _observe(record, "C_GetObjectSize", role, rv)
            return
        sizes.append(int(size.value))
    facts: PublicFields = {}
    if sizes[0] == sizes[1] and sizes[0] not in (
        ck.CK_UNAVAILABLE_INFORMATION,
        ck.CK_UNAVAILABLE_INFORMATION_32,
    ):
        facts["returned_length"] = sizes[0]
    _observe(record, "C_GetObjectSize", role, facts=facts)


def _label(
    session: RawSession,
    record: RecordProperty,
    handle: int,
    role: str,
    expected: str,
    check: str,
) -> None:
    try:
        values, missing = _read_profile_public_metadata(
            session, handle, (ck.CKA_LABEL,), label="owned session object label"
        )
    except CkrAssertionError as exc:
        _observe(record, "C_GetAttributeValue", role, int(exc.rv), oracle=check)
        return
    if not missing:
        comparison: Comparison = "match" if values[ck.CKA_LABEL] == expected else "mismatch"
        _observe(record, "C_GetAttributeValue", role, comparison=comparison, oracle=check)
        return
    [row] = missing
    _, refusal, _, _ = row
    rv = clean_refusal_ckr(missing)
    if rv is not None:
        _observe(record, "C_GetAttributeValue", role, rv, oracle=check)
    elif refusal is not None:
        raise RuntimeError(f"Unproved object label delivery ({describe_delivery_failure(missing)})")
    else:
        _observe(
            record, "C_GetAttributeValue", role, facts={"effect": "delivery-unproved"}, oracle=check
        )


def test_owned_session_aes_lifecycle(
    disposable_objects: OwnedObjects, record_property: RecordProperty
) -> None:
    session = disposable_objects.session
    available = session.raw.available_function_names()
    required = (
        "C_CreateObject",
        "C_GetObjectSize",
        "C_CopyObject",
        "C_GetAttributeValue",
        "C_SetAttributeValue",
        "C_DestroyObject",
    )
    for function in required:
        if function not in available:
            not_attempted(
                record_property,
                "C_CopyObject",
                None,
                "sequence",
                "function_entry_point_unavailable",
                function,
            )
    try:
        original = disposable_objects.add(
            lambda: import_secret_key(
                session.raw,
                session.sh,
                ck.CKK_AES,
                _KEY,
                {**_OWNED, ck.CKA_ENCRYPT: True, ck.CKA_LABEL: _INITIAL_LABEL},
            )
        )
    except CkrAssertionError as exc:
        _observe(record_property, "C_CreateObject", "original", int(exc.rv))
        return
    _observe(record_property, "C_CreateObject", "original")
    _size(session, record_property, original, "original")
    try:
        copied = disposable_objects.add(
            lambda: copy_object(
                session.raw, session.sh, original, {ck.CKA_TOKEN: False, ck.CKA_PRIVATE: False}
            )
        )
    except CkrAssertionError as exc:
        _observe(record_property, "C_CopyObject", "copy", int(exc.rv))
        return
    _observe(record_property, "C_CopyObject", "copy")
    _size(session, record_property, copied, "copy")
    _label(session, record_property, copied, "copy", _INITIAL_LABEL, "copied-label-delivery")
    try:
        set_attributes(session.raw, session.sh, copied, {ck.CKA_LABEL: _UPDATED_LABEL})
    except CkrAssertionError as exc:
        _observe(record_property, "C_SetAttributeValue", "copy", int(exc.rv))
        return
    _observe(record_property, "C_SetAttributeValue", "copy")
    _label(session, record_property, original, "original", _INITIAL_LABEL, "original-label-stable")
    _label(session, record_property, copied, "copy", _UPDATED_LABEL, "copied-label-updated")
    # Keep successful metadata and copy receipts even if the use prerequisite
    # is missing. Never represent a not-attempted cipher as a CKR.
    if not session.has_mechanism("CKM_AES_ECB") or not {"C_EncryptInit", "C_Encrypt"}.issubset(
        available
    ):
        return
    info = read_metadata(session, ck.CKM_AES_ECB)
    if info["ckrs"][-1] != ck.CKR_OK:
        fail_measurement(record_property, "C_GetMechanismInfo", info["ckrs"][-1], ck.CKM_AES_ECB)
    if not info.get("flags", 0) & ck.CKF_ENCRYPT:
        return
    enc = Cipher(algorithms.AES(_KEY), modes.ECB()).encryptor()  # nosec B305
    expected = enc.update(_BLOCK) + enc.finalize()
    for handle, role in ((original, "original"), (copied, "copy")):
        observation = CryptoObservation(
            operation="C_Encrypt",
            mechanism=ck.CKM_AES_ECB,
            parameters={
                "key_bits": 128,
                "key_usage": role,
                "key_encoding": "aes",
                "output_capacity": len(expected),
                "input_form": "owned-session-object-lifecycle",
                "check_method": "independent_implementation",
            },
            oracle_id="owned-lifecycle-host-aes-known-answer",
            record_property=record_property,
        )
        cipher_once(
            session,
            observation,
            handle,
            mech_simple(ck.CKM_AES_ECB),
            _BLOCK,
            len(expected),
            lambda output: output == expected,
        )
