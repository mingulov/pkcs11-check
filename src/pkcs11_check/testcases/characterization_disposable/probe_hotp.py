"""Check classic HOTP Sign against the public RFC 4226 Appendix D vector."""

from ctypes import addressof, alignment, sizeof
from functools import partial

from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.pack import PackedMechanism
from pkcs11_check.raw.recipes import create_object, to_ubyte_buf
from pkcs11_check.testcases.characterization._measure import RecordProperty
from pkcs11_check.testcases.characterization_disposable._crypto import (
    CryptoObservation,
    OwnedObjects,
)
from pkcs11_check.testcases.characterization_disposable._crypto import (
    disposable_objects as disposable_objects,
)
from pkcs11_check.testcases.characterization_disposable._message_ops import SignatureForm

_SEED = b"12345678901234567890"  # Public RFC 4226 Appendix D key.
_COUNTER = 1
_OTP = b"287082"
_CAPACITY = 512
_VECTOR = f"rfc4226-appendix-d-counter-{_COUNTER}"


def _hotp_parameters() -> PackedMechanism:
    counter = to_ubyte_buf(_COUNTER.to_bytes(8, "big"))
    flags = ck.CK_FLAGS(ck.CKF_EXCLUDE_PIN)
    entries = (ck.CK_OTP_PARAM * 2)(
        ck.CK_OTP_PARAM(ck.CK_OTP_COUNTER, addressof(counter), len(counter)),
        ck.CK_OTP_PARAM(ck.CK_OTP_FLAGS, addressof(flags), sizeof(flags)),
    )
    params = ck.CK_OTP_PARAMS(addressof(entries), len(entries))
    mechanism = ck.CK_MECHANISM(ck.CKM_HOTP, addressof(params), sizeof(params))
    return PackedMechanism(mechanism, storage=(params, entries, counter, flags), params=params)


def _matches_otp(base: int, output: bytes) -> bool:
    header_size = sizeof(ck.CK_OTP_SIGNATURE_INFO)
    if len(output) < header_size:
        return False
    info = ck.CK_OTP_SIGNATURE_INFO.from_buffer_copy(output)
    if not info.pParams or info.pParams % alignment(ck.CK_OTP_PARAM):
        return False
    # Interpret native pointers as bounds-checked offsets into the returned copy.
    entries_start = info.pParams - base
    entry_size = sizeof(ck.CK_OTP_PARAM)
    entries_end = entries_start + entry_size * info.ulCount
    if not (header_size <= entries_start < entries_end <= len(output)):
        return False
    values = []
    for offset in range(entries_start, entries_end, entry_size):
        entry = ck.CK_OTP_PARAM.from_buffer_copy(output, offset)
        if entry.type == ck.CK_OTP_VALUE:
            values.append(entry)
    if len(values) != 1:
        return False
    (value,) = values
    if not value.pValue or value.ulValueLen != len(_OTP):
        return False
    start = value.pValue - base
    end = start + value.ulValueLen
    separate = header_size <= start < end <= entries_start or entries_end <= start < end
    return separate and end <= len(output) and output[start:end] == _OTP


def test_hotp_sign_known_answer(
    disposable_objects: OwnedObjects, record_property: RecordProperty
) -> None:
    s = disposable_objects.session
    create = partial(
        create_object,
        s.raw,
        s.sh,
        {
            ck.CKA_CLASS: ck.CKO_OTP_KEY,
            ck.CKA_KEY_TYPE: ck.CKK_HOTP,
            ck.CKA_TOKEN: False,
            ck.CKA_PRIVATE: False,
            ck.CKA_SIGN: True,
            ck.CKA_SENSITIVE: True,
            ck.CKA_EXTRACTABLE: False,
            ck.CKA_VALUE: _SEED,
            ck.CKA_OTP_COUNTER: bytes(8),
            ck.CKA_OTP_COUNTER_REQUIREMENT: ck.CK_OTP_PARAM_MANDATORY,
            ck.CKA_OTP_PIN_REQUIREMENT: ck.CK_OTP_PARAM_IGNORED,
            ck.CKA_OTP_TIME_REQUIREMENT: ck.CK_OTP_PARAM_IGNORED,
            ck.CKA_OTP_CHALLENGE_REQUIREMENT: ck.CK_OTP_PARAM_IGNORED,
            ck.CKA_OTP_FORMAT: ck.CK_OTP_FORMAT_DECIMAL,
            ck.CKA_OTP_LENGTH: len(_OTP),
        },
    )
    form = SignatureForm("sign", "single")
    obs = CryptoObservation(
        form.operation,
        ck.CKM_HOTP,
        {
            "check_method": "known_answer",
            "fixture": _VECTOR,
            "key_type": "CKK_HOTP",
            "key_bits": len(_SEED) * 8,
            "key_encoding": "raw-otp-key-value",
            "key_usage": "sign",
            "input_form": "otp-counter-uint64-big-endian",
            "output_length": len(_OTP),
            "mode": "decimal-utf8",
            "output_capacity": _CAPACITY,
            "output_buffer": "otp-signature-info",
            "message_length": 0,
            "mechanism_parameters": "explicit",
        },
        _VECTOR,
        record_property,
        call_shape=form.shape,
    )
    form.sign_checked_buffer(
        disposable_objects, obs, create, _hotp_parameters(), (None,), _CAPACITY, _matches_otp
    )
