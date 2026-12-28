"""Mechanism-driven message-based operation tests (v3.0+).

The message-based API (C_MessageEncryptInit / C_EncryptMessage / C_MessageEncryptFinal
and the decrypt equivalents) was introduced in PKCS#11 v3.0.  It allows a single
session initialisation to be reused for many independent messages with per-message
parameters (e.g. different GCM IVs) without a round-trip C_*Init call per message.

Reference: PKCS#11 v3.2 (Message-based encryption functions).
"""

from __future__ import annotations

import ctypes
import os
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from ctypes import byref
from dataclasses import dataclass
from typing import Any, NoReturn

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESCCM, AESGCM, ChaCha20Poly1305

from pkcs11_check.classification import classify, raise_strongest, xfail_as
from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.fixtures import RawSession
from pkcs11_check.raw.pack import PackedMechanism, mech_bytes, mech_simple
from pkcs11_check.raw.pack_mechanisms import (
    mech_ccm,
    mech_ccm_message,
    mech_chacha20_poly1305,
    mech_chacha20_poly1305_message,
    mech_gcm,
    mech_gcm_message,
    mech_salsa20_poly1305,
    mech_salsa20_poly1305_message,
)
from pkcs11_check.raw.recipes import (
    destroy_quietly,
    encrypt_single,
    get_mechanism_info,
    output_bytes,
    output_of,
    read_attributes,
    to_ubyte_buf,
)
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name, expect_rv, is_refusal, refusal_name
from pkcs11_check.raw.types_std import (
    CK_GCM_MESSAGE_PARAMS,
    CK_ULONG,
    CKA_DECRYPT,
    CKA_ENCRYPT,
    CKA_SIGN,
    CKA_TOKEN,
    CKA_VERIFY,
    CKF_ENCRYPT,
    CKF_MESSAGE_DECRYPT,
    CKF_MESSAGE_ENCRYPT,
    CKF_MESSAGE_SIGN,
    CKF_MESSAGE_VERIFY,
    CKG,
    CKG_GENERATE,
    CKG_GENERATE_COUNTER,
    CKG_GENERATE_COUNTER_XOR,
    CKG_GENERATE_RANDOM,
    CKK_AES,
    CKK_GENERIC_SECRET,
    CKM,
    CKM_AES_GCM,
    CKM_BLAKE2B_160_HMAC,
    CKM_BLAKE2B_160_HMAC_GENERAL,
    CKM_BLAKE2B_256_HMAC,
    CKM_BLAKE2B_256_HMAC_GENERAL,
    CKM_BLAKE2B_384_HMAC,
    CKM_BLAKE2B_384_HMAC_GENERAL,
    CKM_BLAKE2B_512_HMAC,
    CKM_BLAKE2B_512_HMAC_GENERAL,
    CKM_GENERIC_SECRET_KEY_GEN,
    CKR_ARGUMENTS_BAD,
    CKR_BUFFER_TOO_SMALL,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_KEY_SIZE_RANGE,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OK,
    CKR_OPERATION_NOT_INITIALIZED,
)
from pkcs11_check.testcases import _generated_iv as generated_iv
from pkcs11_check.testcases._asked_attributes import fail_if_made_differently
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE, attr_or_record
from pkcs11_check.testcases._client_iv import message_params, with_any_iv
from pkcs11_check.testcases._error_tuples import lists_refusal
from pkcs11_check.testcases._generated_key import secret_key_with_known_value
from pkcs11_check.testcases._import_negotiation import refusal_codes
from pkcs11_check.testcases._key_type_contracts import wrong_secret_key_type
from pkcs11_check.testcases._message_operation import end_message, start_message
from pkcs11_check.testcases._named_length import MAX_QUERY_EXCESS
from pkcs11_check.testcases._unjudged_refusal import is_clean_refusal
from pkcs11_check.testcases._unverified_plaintext import note_unverified_plaintext
from pkcs11_check.testcases._well_formed import (
    fail_if_last_start_contradicts,
    judge_valid_request,
)
from pkcs11_check.testcases.conftest import (
    AEAD_CHANGED_DATA_RVS,
    IMPORT_STORAGE_SHAPE_REJECTS,
    assert_correct,
    classify_negative_rv,
    classify_policy_enforcement,
    import_secret_key_negotiated,
    is_refusal_without_a_reason,
    xfail_if_known_ckr,
)
from pkcs11_check.testcases.mechanism_catalog import MechEntry
from pkcs11_check.testcases.mechanism_helpers import (
    gen_symmetric_key,
    generate_key_for_encrypt,
    generate_key_for_sign,
    make_mech_param_or_skip,
)
from pkcs11_check.testcases.mechanism_registry import get_config
from pkcs11_check.testcases.test_blake2 import _blake2b_hmac_reference
from pkcs11_check.testcases.test_message_crypto import (
    _message_sign,
    _message_verify,
    _require_message_functions,
)

pytestmark = [
    pytest.mark.mechanism_coverage,
    pytest.mark.message_based,
]

_CHANGED_INPUT_KEY = bytes(range(32))
_SECRET_KEY_RECIPE_STYLES = frozenset({"symmetric", "fixed_length", "generic"})
_MESSAGE_PERMISSION_RVS = (CKR_KEY_FUNCTION_NOT_PERMITTED,)
_MESSAGE_WRONG_KEY_TYPE_RVS = (CKR_KEY_TYPE_INCONSISTENT,)
_WRONG_MESSAGE_KEY_SETUP_REJECTS = refusal_codes(
    *IMPORT_STORAGE_SHAPE_REJECTS,
    CKR_KEY_SIZE_RANGE,
    CKR_KEY_TYPE_INCONSISTENT,
)
_MESSAGE_MISSING_REQUIRED_PARAM_RVS = (CKR_MECHANISM_PARAM_INVALID,)
_MESSAGE_MALFORMED_REQUIRED_PARAM_RVS = (CKR_MECHANISM_PARAM_INVALID, CKR_ARGUMENTS_BAD)
#: After these answers to an Init without a parameter, NSS uses the classic functions.
_NSS_FALLBACK_RVS = (CKR_FUNCTION_NOT_SUPPORTED, CKR_MECHANISM_INVALID)
_BARE_INIT_REFUSALS = (*_MESSAGE_MALFORMED_REQUIRED_PARAM_RVS, *_NSS_FALLBACK_RVS)


def _xfail_if_message_init_rejected(rv: int, *, label: str) -> None:
    """Phase 6 P3: classify a C_Message*Init result on an advertised mechanism.

    The caller has already confirmed the mechanism advertises the message flag
    (CKF_MESSAGE_*) and the function is present, so the op is *advertised*, and a stub
    that answers CKR_FUNCTION_NOT_SUPPORTED is a refusal like any other:

    - ``CKR_OK`` -> return (pass; caller proceeds),
    - a start that the module accepted before in this run -> ``fail``,
    - a known clean reject code -> ``xfail`` (advertised but not operational),
    - any other code -> the caller fails (unexpected).

    Previously only ``CKR_MECHANISM_INVALID`` was treated as xfail; a different
    clean reject (e.g. CKR_FUNCTION_FAILED) wrongly hard-failed.
    """
    from pkcs11_check.raw.rv import ckr_name
    from pkcs11_check.raw.types_std import (
        CKR_FUNCTION_FAILED,
        CKR_FUNCTION_NOT_SUPPORTED,
        CKR_GENERAL_ERROR,
        CKR_MECHANISM_INVALID,
        CKR_MECHANISM_PARAM_INVALID,
        CKR_OK,
    )

    if rv == int(CKR_OK):
        return
    fail_if_last_start_contradicts(rv, label=label)
    reject = (
        int(CKR_FUNCTION_NOT_SUPPORTED),
        int(CKR_MECHANISM_INVALID),
        int(CKR_MECHANISM_PARAM_INVALID),
        int(CKR_FUNCTION_FAILED),
        int(CKR_DEVICE_ERROR),
        int(CKR_GENERAL_ERROR),
    )
    if lists_refusal(rv, reject):
        classify(
            "not_operational",
            kind="crypto",
            label=label,
            actual=rv,
            summary=f"{label}: advertised message op rejected with {ckr_name(rv)}",
        )


def _judge_message_start(rv: int, function: str, mechanism: str, *, worked: bool = False) -> None:
    """Return if a valid ``C_Message*Init`` was accepted.

    A refusal that `_xfail_if_message_init_rejected` does not list goes to the common rule, like
    that of every other start. Nothing was computed, so it is never a wrong result. If the token
    has just ``worked`` with this key and mechanism, a device error is a failure.
    """
    label = f"{function} ({mechanism})"
    if not (worked and rv == CKR_DEVICE_ERROR):
        _xfail_if_message_init_rejected(rv, label=label)
    expect_rv(rv, CKR_OK, context=label, operation=function)


@contextmanager
def _ended_on_failure(rs: RawSession, final_name: str) -> Iterator[None]:
    """End the message operation when the body does not get there itself.

    The session is shared: a test that stops early would leave it busy and make the
    next tests fail with CKR_OPERATION_ACTIVE. A body that succeeds calls the final
    function itself, so nothing is added for it.
    """
    try:
        yield
    except BaseException:
        end_message(rs.raw, rs.sh, final_name)
        raise


def _multipart_messages_missing(flags: int) -> NoReturn:
    """C_EncryptMessageBegin is not there: skip, unless CKF_MULTI_MESSAGE promised it."""
    from pkcs11_check.raw.types_std import CKF_MULTI_MESSAGE

    if flags & int(CKF_MULTI_MESSAGE):
        xfail_as(
            "not_operational",
            label="C_EncryptMessageBegin (CKM_AES_GCM)",
            operation="C_EncryptMessageBegin",
            mechanism="CKM_AES_GCM",
            summary="CKF_MULTI_MESSAGE is advertised but C_EncryptMessageBegin or "
            "C_EncryptMessageNext is missing or returns CKR_FUNCTION_NOT_SUPPORTED",
        )
    pytest.skip("C_EncryptMessageBegin is not supported (CKF_MULTI_MESSAGE not advertised)")


def _skip_if_not_secret_key_registry_case(entry: MechEntry) -> None:
    config = entry.config
    if config is None:
        pytest.skip(f"{entry.mech_name}: no registry config")
    if config.keygen_recipe.style not in _SECRET_KEY_RECIPE_STYLES:
        pytest.skip(f"{entry.mech_name}: registry message permission test needs secret-key keygen")


def _skip_if_not_required_param_registry_case(entry: MechEntry) -> None:
    config = entry.config
    if config is None:
        pytest.skip(f"{entry.mech_name}: no registry config")
    if not config.param_required:
        pytest.skip(f"{entry.mech_name}: mechanism params are not required")


def _gen_claimed_false_message_key(
    rs: RawSession,
    entry: MechEntry,
    flag: int,
    *,
    companion_attrs: dict[int, Any] | None = None,
) -> int:
    config = entry.config
    assert config is not None
    attrs: dict[int, Any] = {flag: False, CKA_TOKEN: False}
    if companion_attrs:
        attrs.update(companion_attrs)
    return gen_symmetric_key(rs, entry, config, extra_attrs=attrs)


def _wrong_message_secret_key_type(entry: MechEntry) -> int:
    config = entry.config
    assert config is not None
    assert config.key_type is not None
    expected_key_type = int(config.key_type)
    if (
        expected_key_type != int(CKK_GENERIC_SECRET)
        and config.keygen_mech == CKM_GENERIC_SECRET_KEY_GEN
    ):
        pytest.skip(f"{entry.mech_name}: generic-secret key type may be valid")
    return wrong_secret_key_type(entry)


def _import_wrong_message_key_or_xfail(
    rs: RawSession,
    entry: MechEntry,
    *,
    attrs: dict[int, Any],
) -> int:
    try:
        return import_secret_key_negotiated(
            rs,
            _wrong_message_secret_key_type(entry),
            b"\x42" * 32,
            attrs=attrs,
            purpose=f"{entry.mech_name} message wrong-key setup",
        )
    except AssertionError as exc:
        xfail_if_known_ckr(
            exc,
            _WRONG_MESSAGE_KEY_SETUP_REJECTS,
            f"{entry.mech_name}: message wrong-key setup import rejected",
        )
        raise


def _claim_false_or_xfail(rs: RawSession, key: int, flag: int, label: str) -> None:
    attrs = read_attributes(rs.raw, rs.sh, key, [flag])
    value = attr_or_record(
        attrs,
        flag,
        inherit_mechanism=False,
        label=label,
        reason="honest_deviation",
        kind="metadata",
    )
    if value is MISSING_ATTRIBUTE:
        return
    if value is not False:
        classify_policy_enforcement(claimed=False, violated=False, label=label)


@dataclass(frozen=True)
class _AeadMessage:
    """How to pack one kind of AEAD for messages and for C_Encrypt, and who can check it."""

    message: Callable[[CKM, bytes], PackedMechanism]
    one_shot: Callable[[CKM, bytes, bytes], PackedMechanism]
    tag_buffer: str
    nonce_len: int
    reference: Callable[[bytes], Any] | None


_AEAD_TEXT = b"32 bytes for an AEAD message ..."
_AEAD_DATA = b"associated data"
#: By the parameter style of the registry.
_AEAD_MESSAGES = {
    "gcm": _AeadMessage(
        mech_gcm_message,
        lambda mech, nonce, aad: mech_gcm(mech, nonce, aad=aad),
        "tag",
        12,
        AESGCM,
    ),
    "ccm": _AeadMessage(
        lambda mech, nonce: mech_ccm_message(mech, nonce, data_len=len(_AEAD_TEXT)),
        lambda mech, nonce, aad: mech_ccm(mech, nonce, data_len=len(_AEAD_TEXT), aad=aad),
        "mac",
        12,
        AESCCM,
    ),
    "chacha20_poly1305": _AeadMessage(
        mech_chacha20_poly1305_message, mech_chacha20_poly1305, "tag", 12, ChaCha20Poly1305
    ),
    "salsa20_poly1305": _AeadMessage(
        mech_salsa20_poly1305_message, mech_salsa20_poly1305, "tag", 8, None
    ),
}


def _message_init_mech_or_skip(entry: MechEntry) -> Any:
    config = entry.config
    if config is None:
        pytest.skip(f"{entry.mech_name}: no registry config")

    aead = _AEAD_MESSAGES.get(config.param_recipe.style)
    if config.param_required and aead is not None:
        defaults = config.param_recipe.defaults
        nonce_len = defaults.get("iv_len", defaults.get("nonce_len", aead.nonce_len))
        return aead.message(CKM(entry.mech_id), os.urandom(int(nonce_len)))

    mech_param = make_mech_param_or_skip(entry)
    return mech_param if mech_param is not None else mech_simple(CKM(entry.mech_id))


def _message_init_or_xfail(
    rs: RawSession,
    entry: MechEntry,
    *,
    key: int,
    init_name: str,
) -> None:
    mech = _message_init_mech_or_skip(entry)
    rv = start_message(rs.raw, rs.sh, init_name, mech, key)
    _judge_message_start(rv, init_name, f"CKM_{entry.mech_name}")


def _message_final_or_fail(rs: RawSession, entry: MechEntry, *, final_name: str) -> None:
    rv = end_message(rs.raw, rs.sh, final_name)
    assert rv == CKR_OK, f"{final_name}(CKM_{entry.mech_name}) failed: {ckr_name(rv)}"


def _message_permission_init_must_reject(
    rs: RawSession,
    entry: MechEntry,
    *,
    key: int,
    flag: int,
    init_name: str,
    final_name: str,
    label: str,
) -> None:
    _claim_false_or_xfail(rs, key, flag, label)
    mech = _message_init_mech_or_skip(entry)
    rv = start_message(rs.raw, rs.sh, init_name, mech, key)
    if rv == CKR_OK:
        end_message(rs.raw, rs.sh, final_name)
        classify_policy_enforcement(claimed=True, violated=True, label=label)
        return
    classify_negative_rv(rv, _MESSAGE_PERMISSION_RVS, label=label)


def _message_wrong_key_init_must_reject(
    rs: RawSession,
    entry: MechEntry,
    *,
    key: int,
    init_name: str,
    final_name: str,
    label: str,
) -> None:
    mech = _message_init_mech_or_skip(entry)
    rv = start_message(rs.raw, rs.sh, init_name, mech, key)
    if rv == CKR_OK:
        end_message(rs.raw, rs.sh, final_name)
    classify_negative_rv(rv, _MESSAGE_WRONG_KEY_TYPE_RVS, label=label, kind="crypto")


#: The function that takes the parameter with each message, by the Init before it. A signature
#: takes it only at the Init.
_MESSAGE_WITH_ITS_PARAMETER = {
    "C_MessageEncryptInit": "C_EncryptMessage",
    "C_MessageDecryptInit": "C_DecryptMessage",
}


def _message_with_bad_parameter(rs: RawSession, function: str, *, malformed: bool) -> int:
    """One message of two blocks, without associated data: the answer to its bad parameter."""
    # The buffer is large enough for the structure that a module may read by mistake.
    bad = (ctypes.c_ubyte * 256)() if malformed else None
    data = to_ubyte_buf(_AEAD_TEXT)
    out = (ctypes.c_ubyte * (len(_AEAD_TEXT) + 16))()
    out_len = CK_ULONG(len(out))
    size = 1 if malformed else 0
    return int(
        getattr(rs.raw, function)(
            rs.sh, bad, size, None, 0, data, len(_AEAD_TEXT), out, byref(out_len)
        )
    )


def _message_bad_param_init_must_reject(
    rs: RawSession,
    *,
    entry: MechEntry,
    key: int,
    init_name: str,
    final_name: str,
    malformed: bool,
    label: str,
) -> None:
    mech = mech_bytes(entry.mech_id, b"\x00") if malformed else mech_simple(CKM(entry.mech_id))
    rv = start_message(rs.raw, rs.sh, init_name, mech, key)
    expected = (
        _MESSAGE_MALFORMED_REQUIRED_PARAM_RVS if malformed else _MESSAGE_MISSING_REQUIRED_PARAM_RVS
    )
    if rv == CKR_OK:
        function = _MESSAGE_WITH_ITS_PARAMETER.get(init_name)
        if function is not None and hasattr(rs.raw, function):
            # The IV comes with each message, so the module may look for it only there.
            rv = _message_with_bad_parameter(rs, function, malformed=malformed)
            expected = _MESSAGE_MALFORMED_REQUIRED_PARAM_RVS
            label = f"{label}, then {function} with the same"
        end_message(rs.raw, rs.sh, final_name)
    classify_negative_rv(rv, expected, label=label)


def _is_aead_message(entry: MechEntry) -> bool:
    config = entry.config
    return (
        config is not None
        and config.param_recipe.style in _AEAD_MESSAGES
        and bool(config.expected_flags & int(CKF_ENCRYPT))  # not CKM_AES_GMAC
    )


def _aead_message_call(
    rs: RawSession, function: str, parameter: Any, parameter_len: int, data: bytes
) -> tuple[int, bytes]:
    """C_EncryptMessage or C_DecryptMessage: its answer and its output."""
    out = (ctypes.c_ubyte * (len(data) + 16))()
    out_len = CK_ULONG(len(out))
    rv = getattr(rs.raw, function)(
        rs.sh,
        parameter,
        parameter_len,
        to_ubyte_buf(_AEAD_DATA),
        len(_AEAD_DATA),
        to_ubyte_buf(data),
        len(data),
        out,
        byref(out_len),
    )
    return int(rv), output_of(function, rv, out, out_len.value)


def _sealed_message(
    rs: RawSession,
    entry: MechEntry,
    aead: _AeadMessage,
    key: int,
    value: bytes | None,
    nonce: bytes,
) -> bytes | None:
    """The right ciphertext and tag: from the host, or for a hidden key from C_Encrypt."""
    if value is not None and aead.reference is not None:
        return bytes(aead.reference(value).encrypt(nonce, _AEAD_TEXT, _AEAD_DATA))
    mech = CKM(entry.mech_id)
    if not entry.flags & int(CKF_ENCRYPT):
        return None
    try:
        return encrypt_single(
            rs.raw,
            rs.sh,
            key,
            mech,
            _AEAD_TEXT,
            mech_param=aead.one_shot(mech, nonce, _AEAD_DATA),
        )
    except CkrAssertionError as exc:
        if not is_clean_refusal(exc):
            raise
        return None


def _aead_message_must_work(
    rs: RawSession,
    entry: MechEntry,
    aead: _AeadMessage,
    function: str,
    nonce: bytes,
    sealed: bytes | None,
) -> None:
    """One message with its parameter: the bare Init was accepted, so it must be right."""
    label = f"{function} (CKM_{entry.mech_name}) after an Init without its parameter"
    decrypt = function == "C_DecryptMessage"
    if decrypt and sealed is None:
        return
    packed = aead.message(CKM(entry.mech_id), nonce)
    data = _AEAD_TEXT
    if decrypt:
        assert sealed is not None
        data = sealed[:-16]
        storage, _length = packed.buffer_storage(aead.tag_buffer)
        ctypes.memmove(storage, sealed[-16:], 16)
    rv, output = _aead_message_call(
        rs, function, byref(packed.params), ctypes.sizeof(packed.params), data
    )
    if decrypt and rv in AEAD_CHANGED_DATA_RVS:
        classify(
            "wrong_result",
            kind="crypto",
            label=label,
            operation=function,
            expected=CKR_OK,
            actual=rv,
            summary=f"{label}: a correct message is refused with {ckr_name(rv)}",
        )
    # Right after an accepted Init, "not initialized" is a lost state and no refusal.
    lost = rv == CKR_OPERATION_NOT_INITIALIZED
    if rv != CKR_OK and not lost and not is_refusal_without_a_reason(rv):
        xfail_as(
            "not_operational",
            label=label,
            operation=function,
            expected=CKR_OK,
            actual=rv,
            summary=f"{label}: a valid message is refused with {refusal_name(rv)}",
        )
    expect_rv(rv, CKR_OK, operation=function, context=label)
    if decrypt:
        assert_correct(actual=output, expected=_AEAD_TEXT, label=label, operation=function)
    elif sealed is not None:
        made = output + packed.buffer_bytes(aead.tag_buffer)
        assert_correct(actual=made, expected=sealed, label=label, operation=function)


def _check_aead_init_without_parameter(
    rs: RawSession, entry: MechEntry, *, decrypt: bool, malformed: bool
) -> None:
    """An AEAD takes its parameter with each message, so that is where a bad one is refused.

    PKCS#11 v3.2 section 6.13.2 passes the parameter to C_EncryptMessage and does not name
    the Init, so the Init may answer CKR_OK or refuse. After CKR_OK one message must work.
    """
    config = entry.config
    assert config is not None and config.key_type is not None
    aead = _AEAD_MESSAGES[config.param_recipe.style]
    direction = "Decrypt" if decrypt else "Encrypt"
    init_name, function = f"C_Message{direction}Init", f"C_{direction}Message"
    final_name = f"C_Message{direction}Final"
    _require_message_functions(rs, init_name, function, final_name)
    problem = "a malformed parameter" if malformed else "no parameter"
    key, value = generated_iv.key_with_value(
        rs,
        int(config.key_type),
        {CKA_TOKEN: False, CKA_ENCRYPT: True, CKA_DECRYPT: True},
        f"{entry.mech_name} message key",
        lambda: gen_symmetric_key(rs, entry, config),
    )
    try:
        nonce = os.urandom(aead.nonce_len)
        sealed = _sealed_message(rs, entry, aead, key, value, nonce)
        mech = mech_bytes(entry.mech_id, b"\x00") if malformed else mech_simple(CKM(entry.mech_id))
        rv = start_message(rs.raw, rs.sh, init_name, mech, key)
        if rv != CKR_OK:
            if not malformed:
                _note_no_fallback(rv, f"{init_name} (CKM_{entry.mech_name})")
            allowed = _MESSAGE_MALFORMED_REQUIRED_PARAM_RVS if malformed else _BARE_INIT_REFUSALS
            classify_negative_rv(
                rv, allowed, label=f"{init_name} with {problem}", operation=init_name
            )
            return
        with _ended_on_failure(rs, final_name):
            _aead_message_must_work(rs, entry, aead, function, nonce, sealed)
            # The buffer is large enough for the structure that a module may read by mistake.
            bad = (ctypes.c_ubyte * 256)() if malformed else None
            text = sealed[:-16] if decrypt and sealed is not None else _AEAD_TEXT
            rv, _output = _aead_message_call(rs, function, bad, 1 if malformed else 0, text)
            classify_negative_rv(
                rv,
                _MESSAGE_MALFORMED_REQUIRED_PARAM_RVS,
                label=f"{function} with {problem}",
                operation=function,
            )
        end_message(rs.raw, rs.sh, final_name)
        if sealed is None:
            pytest.skip(
                f"{function}: only the refusal of {problem} was checked, because the module "
                "neither shows the key nor makes the same message with C_Encrypt"
            )
    finally:
        destroy_quietly(rs.raw, rs.sh, key)


def _note_no_fallback(rv: int, call: str) -> None:
    """Say which client a refusal of the bare Init stops, although the standard allows it."""
    if rv in _NSS_FALLBACK_RVS or not is_refusal(rv):
        return
    note(
        f"Client compatibility, NSS: {call} without a parameter was refused with "
        f"{refusal_name(rv)}. NSS starts TLS records this way and changes to the classic "
        "functions only after CKR_FUNCTION_NOT_SUPPORTED or CKR_MECHANISM_INVALID, so its "
        "connections fail. The standard allows the refusal.",
        ComplianceLevel.EXTENDED,
        reference="PKCS#11 v3.2 section 6.13.2",
        test_id=call,
    )


class TestRegistryMessageInit:
    """Registry-driven message-init smoke coverage for advertised CKF_MESSAGE_* flags."""

    @pytest.mark.needs_function("C_MessageEncryptInit")
    def test_registry_message_encrypt_init(
        self,
        p11_module_session: RawSession,
        mech_message_encrypt_entry: MechEntry,
    ) -> None:
        rs = p11_module_session
        entry = mech_message_encrypt_entry
        config = entry.config
        assert config is not None
        _require_message_functions(rs, "C_MessageEncryptInit", "C_MessageEncryptFinal")

        encrypt_key, decrypt_key = generate_key_for_encrypt(rs, entry, config)
        try:
            _message_init_or_xfail(
                rs,
                entry,
                key=encrypt_key,
                init_name="C_MessageEncryptInit",
            )
            _message_final_or_fail(rs, entry, final_name="C_MessageEncryptFinal")
        finally:
            destroy_quietly(rs.raw, rs.sh, encrypt_key)
            if decrypt_key is not None:
                destroy_quietly(rs.raw, rs.sh, decrypt_key)

    @pytest.mark.needs_function("C_MessageDecryptInit")
    def test_registry_message_decrypt_init(
        self,
        p11_module_session: RawSession,
        mech_message_decrypt_entry: MechEntry,
    ) -> None:
        rs = p11_module_session
        entry = mech_message_decrypt_entry
        config = entry.config
        assert config is not None
        _require_message_functions(rs, "C_MessageDecryptInit", "C_MessageDecryptFinal")

        encrypt_key, decrypt_key = generate_key_for_encrypt(rs, entry, config)
        try:
            _message_init_or_xfail(
                rs,
                entry,
                key=decrypt_key if decrypt_key is not None else encrypt_key,
                init_name="C_MessageDecryptInit",
            )
            _message_final_or_fail(rs, entry, final_name="C_MessageDecryptFinal")
        finally:
            destroy_quietly(rs.raw, rs.sh, encrypt_key)
            if decrypt_key is not None:
                destroy_quietly(rs.raw, rs.sh, decrypt_key)

    @pytest.mark.needs_function("C_MessageSignInit")
    def test_registry_message_sign_init(
        self,
        p11_module_session: RawSession,
        mech_message_sign_entry: MechEntry,
    ) -> None:
        rs = p11_module_session
        entry = mech_message_sign_entry
        config = entry.config
        assert config is not None
        _require_message_functions(rs, "C_MessageSignInit", "C_MessageSignFinal")

        sign_key, verify_key = generate_key_for_sign(rs, entry, config)
        try:
            _message_init_or_xfail(
                rs,
                entry,
                key=sign_key,
                init_name="C_MessageSignInit",
            )
            _message_final_or_fail(rs, entry, final_name="C_MessageSignFinal")
        finally:
            destroy_quietly(rs.raw, rs.sh, sign_key)
            if verify_key is not None:
                destroy_quietly(rs.raw, rs.sh, verify_key)

    @pytest.mark.needs_function("C_MessageVerifyInit")
    def test_registry_message_verify_init(
        self,
        p11_module_session: RawSession,
        mech_message_verify_entry: MechEntry,
    ) -> None:
        rs = p11_module_session
        entry = mech_message_verify_entry
        config = entry.config
        assert config is not None
        _require_message_functions(rs, "C_MessageVerifyInit", "C_MessageVerifyFinal")

        sign_key, verify_key = generate_key_for_sign(rs, entry, config)
        try:
            _message_init_or_xfail(
                rs,
                entry,
                key=verify_key if verify_key is not None else sign_key,
                init_name="C_MessageVerifyInit",
            )
            _message_final_or_fail(rs, entry, final_name="C_MessageVerifyFinal")
        finally:
            destroy_quietly(rs.raw, rs.sh, sign_key)
            if verify_key is not None:
                destroy_quietly(rs.raw, rs.sh, verify_key)


class TestRegistryMessageWrongKeyType:
    """Message API init must reject a secret key whose type does not match the mechanism."""

    @pytest.mark.needs_function("C_MessageEncryptInit")
    def test_registry_message_encrypt_wrong_key_type(
        self,
        p11_module_session: RawSession,
        mech_message_encrypt_entry: MechEntry,
    ) -> None:
        rs = p11_module_session
        entry = mech_message_encrypt_entry
        _skip_if_not_secret_key_registry_case(entry)
        _require_message_functions(rs, "C_MessageEncryptInit", "C_MessageEncryptFinal")

        key = _import_wrong_message_key_or_xfail(
            rs,
            entry,
            attrs={CKA_TOKEN: False, CKA_ENCRYPT: True, CKA_DECRYPT: True},
        )
        label = f"{entry.mech_name} C_MessageEncryptInit with wrong key type"
        try:
            _message_wrong_key_init_must_reject(
                rs,
                entry,
                key=key,
                init_name="C_MessageEncryptInit",
                final_name="C_MessageEncryptFinal",
                label=label,
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    @pytest.mark.needs_function("C_MessageDecryptInit")
    def test_registry_message_decrypt_wrong_key_type(
        self,
        p11_module_session: RawSession,
        mech_message_decrypt_entry: MechEntry,
    ) -> None:
        rs = p11_module_session
        entry = mech_message_decrypt_entry
        _skip_if_not_secret_key_registry_case(entry)
        _require_message_functions(rs, "C_MessageDecryptInit", "C_MessageDecryptFinal")

        key = _import_wrong_message_key_or_xfail(
            rs,
            entry,
            attrs={CKA_TOKEN: False, CKA_ENCRYPT: True, CKA_DECRYPT: True},
        )
        label = f"{entry.mech_name} C_MessageDecryptInit with wrong key type"
        try:
            _message_wrong_key_init_must_reject(
                rs,
                entry,
                key=key,
                init_name="C_MessageDecryptInit",
                final_name="C_MessageDecryptFinal",
                label=label,
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    @pytest.mark.needs_function("C_MessageSignInit")
    def test_registry_message_sign_wrong_key_type(
        self,
        p11_module_session: RawSession,
        mech_message_sign_entry: MechEntry,
    ) -> None:
        rs = p11_module_session
        entry = mech_message_sign_entry
        _skip_if_not_secret_key_registry_case(entry)
        _require_message_functions(rs, "C_MessageSignInit", "C_MessageSignFinal")

        key = _import_wrong_message_key_or_xfail(
            rs,
            entry,
            attrs={CKA_TOKEN: False, CKA_SIGN: True, CKA_VERIFY: True},
        )
        label = f"{entry.mech_name} C_MessageSignInit with wrong key type"
        try:
            _message_wrong_key_init_must_reject(
                rs,
                entry,
                key=key,
                init_name="C_MessageSignInit",
                final_name="C_MessageSignFinal",
                label=label,
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    @pytest.mark.needs_function("C_MessageVerifyInit")
    def test_registry_message_verify_wrong_key_type(
        self,
        p11_module_session: RawSession,
        mech_message_verify_entry: MechEntry,
    ) -> None:
        rs = p11_module_session
        entry = mech_message_verify_entry
        _skip_if_not_secret_key_registry_case(entry)
        _require_message_functions(rs, "C_MessageVerifyInit", "C_MessageVerifyFinal")

        key = _import_wrong_message_key_or_xfail(
            rs,
            entry,
            attrs={CKA_TOKEN: False, CKA_SIGN: True, CKA_VERIFY: True},
        )
        label = f"{entry.mech_name} C_MessageVerifyInit with wrong key type"
        try:
            _message_wrong_key_init_must_reject(
                rs,
                entry,
                key=key,
                init_name="C_MessageVerifyInit",
                final_name="C_MessageVerifyFinal",
                label=label,
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)


@dataclass(frozen=True)
class _Blake2MessageCase:
    name: str
    mechanism: int
    digest_size: int
    general: bool


_BLAKE2_MESSAGE_CASES: tuple[_Blake2MessageCase, ...] = (
    _Blake2MessageCase("BLAKE2B_160_HMAC", CKM_BLAKE2B_160_HMAC, 20, False),
    _Blake2MessageCase("BLAKE2B_160_HMAC_GENERAL", CKM_BLAKE2B_160_HMAC_GENERAL, 20, True),
    _Blake2MessageCase("BLAKE2B_256_HMAC", CKM_BLAKE2B_256_HMAC, 32, False),
    _Blake2MessageCase("BLAKE2B_256_HMAC_GENERAL", CKM_BLAKE2B_256_HMAC_GENERAL, 32, True),
    _Blake2MessageCase("BLAKE2B_384_HMAC", CKM_BLAKE2B_384_HMAC, 48, False),
    _Blake2MessageCase("BLAKE2B_384_HMAC_GENERAL", CKM_BLAKE2B_384_HMAC_GENERAL, 48, True),
    _Blake2MessageCase("BLAKE2B_512_HMAC", CKM_BLAKE2B_512_HMAC, 64, False),
    _Blake2MessageCase("BLAKE2B_512_HMAC_GENERAL", CKM_BLAKE2B_512_HMAC_GENERAL, 64, True),
)


def _blake2_message_entry(case: _Blake2MessageCase) -> MechEntry:
    config = get_config(case.mechanism)
    assert config is not None, f"{case.name}: no registry config"
    return MechEntry(
        mech_id=case.mechanism,
        mech_name=case.name,
        flags=0,
        min_key_size=0,
        max_key_size=0,
        config=config,
    )


def _blake2_message_expected(case: _Blake2MessageCase, data: bytes, key: bytes) -> bytes:
    # fw#120: CKM_BLAKE2B_*_HMAC is HMAC over BLAKE2b (mechanism name, CKK key
    # type, and real providers agree); the shared reference keeps both oracles
    # consistent by construction. GENERAL truncates to the recipe mac_len (8).
    full = _blake2b_hmac_reference(key, data, case.digest_size)
    return full[:8] if case.general else full


class TestRegistryMessageBlake2GenericSecret:
    """Positive message sign/verify coverage for legal generic-secret BLAKE2 keys."""

    @pytest.mark.parametrize(
        "case", _BLAKE2_MESSAGE_CASES, ids=[c.name for c in _BLAKE2_MESSAGE_CASES]
    )
    @pytest.mark.needs_function("C_MessageSignInit")
    def test_registry_message_blake2_generic_secret_sign(
        self,
        p11_raw_session: RawSession,
        case: _Blake2MessageCase,
    ) -> None:
        rs = p11_raw_session
        if not rs.has_mechanism(case.name):
            pytest.skip(f"CKM_{case.name} not supported")
        if not rs.has_mechanism_flag(case.name, int(CKF_MESSAGE_SIGN)):
            pytest.skip(f"CKM_{case.name} does not advertise CKF_MESSAGE_SIGN")
        _require_message_functions(rs, "C_MessageSignInit", "C_SignMessage", "C_MessageSignFinal")

        entry = _blake2_message_entry(case)
        key_bytes = b"\x42" * 32
        data = b"message BLAKE2 generic-secret sign"
        key = import_secret_key_negotiated(
            rs,
            CKK_GENERIC_SECRET,
            key_bytes,
            attrs={CKA_TOKEN: False, CKA_SIGN: True, CKA_VERIFY: True},
            purpose=f"{case.name} message generic-secret sign setup",
        )
        try:
            retained_mech = _message_init_mech_or_skip(entry)
            rv = start_message(rs.raw, rs.sh, "C_MessageSignInit", retained_mech, key)
            _judge_message_start(rv, "C_MessageSignInit", f"CKM_{case.name}")
            _message_final_or_fail(rs, entry, final_name="C_MessageSignFinal")

            with _ended_on_failure(rs, "C_MessageSignFinal"):
                actual = _message_sign(rs, key, _message_init_mech_or_skip(entry), data)
            expected = _blake2_message_expected(case, data, key_bytes)
            assert_correct(
                actual=actual,
                expected=expected,
                label=f"CKM_{case.name}:C_MessageSign HMAC KAT",
                operation="C_SignMessage",
                mechanism=f"CKM_{case.name}",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    @pytest.mark.parametrize(
        "case", _BLAKE2_MESSAGE_CASES, ids=[c.name for c in _BLAKE2_MESSAGE_CASES]
    )
    @pytest.mark.needs_function("C_MessageVerifyInit")
    def test_registry_message_blake2_generic_secret_verify(
        self,
        p11_raw_session: RawSession,
        case: _Blake2MessageCase,
    ) -> None:
        rs = p11_raw_session
        if not rs.has_mechanism(case.name):
            pytest.skip(f"CKM_{case.name} not supported")
        if not rs.has_mechanism_flag(case.name, int(CKF_MESSAGE_VERIFY)):
            pytest.skip(f"CKM_{case.name} does not advertise CKF_MESSAGE_VERIFY")
        _require_message_functions(
            rs, "C_MessageVerifyInit", "C_VerifyMessage", "C_MessageVerifyFinal"
        )

        entry = _blake2_message_entry(case)
        key_bytes = b"\x42" * 32
        data = b"message BLAKE2 generic-secret verify"
        key = import_secret_key_negotiated(
            rs,
            CKK_GENERIC_SECRET,
            key_bytes,
            attrs={CKA_TOKEN: False, CKA_SIGN: True, CKA_VERIFY: True},
            purpose=f"{case.name} message generic-secret verify setup",
        )
        try:
            retained_mech = _message_init_mech_or_skip(entry)
            rv = start_message(rs.raw, rs.sh, "C_MessageVerifyInit", retained_mech, key)
            _judge_message_start(rv, "C_MessageVerifyInit", f"CKM_{case.name}")
            _message_final_or_fail(rs, entry, final_name="C_MessageVerifyFinal")

            expected = _blake2_message_expected(case, data, key_bytes)
            valid = _message_verify(
                rs,
                key,
                _message_init_mech_or_skip(entry),
                data,
                expected,
            )
            assert_correct(
                actual=valid,
                expected=True,
                label=f"CKM_{case.name}:C_MessageVerify HMAC valid tag",
                operation="C_VerifyMessage",
                mechanism=f"CKM_{case.name}",
            )

            wrong = bytearray(expected)
            wrong[0] ^= 1
            invalid = _message_verify(
                rs,
                key,
                _message_init_mech_or_skip(entry),
                data,
                bytes(wrong),
                expect_valid=False,
            )
            assert_correct(
                actual=invalid,
                expected=False,
                label=f"CKM_{case.name}:C_MessageVerify rejects one-bit tag mutation",
                operation="C_VerifyMessage",
                mechanism=f"CKM_{case.name}",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)


class TestRegistryMessagePermission:
    """Message API init must enforce the same CKA_* usage flags as classic init."""

    @pytest.mark.needs_function("C_MessageEncryptInit")
    def test_registry_message_encrypt_without_flag(
        self,
        p11_module_session: RawSession,
        mech_message_encrypt_entry: MechEntry,
    ) -> None:
        rs = p11_module_session
        entry = mech_message_encrypt_entry
        _skip_if_not_secret_key_registry_case(entry)
        _require_message_functions(rs, "C_MessageEncryptInit", "C_MessageEncryptFinal")

        key = _gen_claimed_false_message_key(
            rs,
            entry,
            CKA_ENCRYPT,
            companion_attrs={CKA_DECRYPT: True},
        )
        label = f"{entry.mech_name} C_MessageEncryptInit with CKA_ENCRYPT=False"
        try:
            _message_permission_init_must_reject(
                rs,
                entry,
                key=key,
                flag=CKA_ENCRYPT,
                init_name="C_MessageEncryptInit",
                final_name="C_MessageEncryptFinal",
                label=label,
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    @pytest.mark.needs_function("C_MessageDecryptInit")
    def test_registry_message_decrypt_without_flag(
        self,
        p11_module_session: RawSession,
        mech_message_decrypt_entry: MechEntry,
    ) -> None:
        rs = p11_module_session
        entry = mech_message_decrypt_entry
        _skip_if_not_secret_key_registry_case(entry)
        _require_message_functions(rs, "C_MessageDecryptInit", "C_MessageDecryptFinal")

        key = _gen_claimed_false_message_key(
            rs,
            entry,
            CKA_DECRYPT,
            companion_attrs={CKA_ENCRYPT: True},
        )
        label = f"{entry.mech_name} C_MessageDecryptInit with CKA_DECRYPT=False"
        try:
            _message_permission_init_must_reject(
                rs,
                entry,
                key=key,
                flag=CKA_DECRYPT,
                init_name="C_MessageDecryptInit",
                final_name="C_MessageDecryptFinal",
                label=label,
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    @pytest.mark.needs_function("C_MessageSignInit")
    def test_registry_message_sign_without_flag(
        self,
        p11_module_session: RawSession,
        mech_message_sign_entry: MechEntry,
    ) -> None:
        rs = p11_module_session
        entry = mech_message_sign_entry
        _skip_if_not_secret_key_registry_case(entry)
        _require_message_functions(rs, "C_MessageSignInit", "C_MessageSignFinal")

        key = _gen_claimed_false_message_key(
            rs,
            entry,
            CKA_SIGN,
            companion_attrs={CKA_VERIFY: True},
        )
        label = f"{entry.mech_name} C_MessageSignInit with CKA_SIGN=False"
        try:
            _message_permission_init_must_reject(
                rs,
                entry,
                key=key,
                flag=CKA_SIGN,
                init_name="C_MessageSignInit",
                final_name="C_MessageSignFinal",
                label=label,
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    @pytest.mark.needs_function("C_MessageVerifyInit")
    def test_registry_message_verify_without_flag(
        self,
        p11_module_session: RawSession,
        mech_message_verify_entry: MechEntry,
    ) -> None:
        rs = p11_module_session
        entry = mech_message_verify_entry
        _skip_if_not_secret_key_registry_case(entry)
        _require_message_functions(rs, "C_MessageVerifyInit", "C_MessageVerifyFinal")

        key = _gen_claimed_false_message_key(
            rs,
            entry,
            CKA_VERIFY,
            companion_attrs={CKA_SIGN: True},
        )
        label = f"{entry.mech_name} C_MessageVerifyInit with CKA_VERIFY=False"
        try:
            _message_permission_init_must_reject(
                rs,
                entry,
                key=key,
                flag=CKA_VERIFY,
                init_name="C_MessageVerifyInit",
                final_name="C_MessageVerifyFinal",
                label=label,
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)


class TestRegistryMessageBadParameters:
    """Missing or malformed required mechanism parameters must be refused.

    An AEAD takes the parameter with each message, the other mechanisms take it at Init.
    """

    @pytest.mark.needs_function("C_MessageEncryptInit")
    def test_registry_message_encrypt_missing_required_param(
        self,
        p11_module_session: RawSession,
        mech_message_encrypt_entry: MechEntry,
    ) -> None:
        rs = p11_module_session
        entry = mech_message_encrypt_entry
        _skip_if_not_required_param_registry_case(entry)
        if _is_aead_message(entry):
            _check_aead_init_without_parameter(rs, entry, decrypt=False, malformed=False)
            return
        config = entry.config
        assert config is not None
        _require_message_functions(rs, "C_MessageEncryptInit", "C_MessageEncryptFinal")

        encrypt_key, decrypt_key = generate_key_for_encrypt(rs, entry, config)
        try:
            _message_bad_param_init_must_reject(
                rs,
                entry=entry,
                key=encrypt_key,
                init_name="C_MessageEncryptInit",
                final_name="C_MessageEncryptFinal",
                malformed=False,
                label=f"{entry.mech_name} C_MessageEncryptInit with missing required params",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, encrypt_key)
            if decrypt_key is not None:
                destroy_quietly(rs.raw, rs.sh, decrypt_key)

    @pytest.mark.needs_function("C_MessageEncryptInit")
    def test_registry_message_encrypt_malformed_required_param(
        self,
        p11_module_session: RawSession,
        mech_message_encrypt_entry: MechEntry,
    ) -> None:
        rs = p11_module_session
        entry = mech_message_encrypt_entry
        _skip_if_not_required_param_registry_case(entry)
        if _is_aead_message(entry):
            _check_aead_init_without_parameter(rs, entry, decrypt=False, malformed=True)
            return
        config = entry.config
        assert config is not None
        _require_message_functions(rs, "C_MessageEncryptInit", "C_MessageEncryptFinal")

        encrypt_key, decrypt_key = generate_key_for_encrypt(rs, entry, config)
        try:
            _message_bad_param_init_must_reject(
                rs,
                entry=entry,
                key=encrypt_key,
                init_name="C_MessageEncryptInit",
                final_name="C_MessageEncryptFinal",
                malformed=True,
                label=f"{entry.mech_name} C_MessageEncryptInit with malformed non-NULL params",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, encrypt_key)
            if decrypt_key is not None:
                destroy_quietly(rs.raw, rs.sh, decrypt_key)

    @pytest.mark.needs_function("C_MessageDecryptInit")
    def test_registry_message_decrypt_missing_required_param(
        self,
        p11_module_session: RawSession,
        mech_message_decrypt_entry: MechEntry,
    ) -> None:
        rs = p11_module_session
        entry = mech_message_decrypt_entry
        _skip_if_not_required_param_registry_case(entry)
        if _is_aead_message(entry):
            _check_aead_init_without_parameter(rs, entry, decrypt=True, malformed=False)
            return
        config = entry.config
        assert config is not None
        _require_message_functions(rs, "C_MessageDecryptInit", "C_MessageDecryptFinal")

        encrypt_key, decrypt_key = generate_key_for_encrypt(rs, entry, config)
        try:
            key = decrypt_key if decrypt_key is not None else encrypt_key
            _message_bad_param_init_must_reject(
                rs,
                entry=entry,
                key=key,
                init_name="C_MessageDecryptInit",
                final_name="C_MessageDecryptFinal",
                malformed=False,
                label=f"{entry.mech_name} C_MessageDecryptInit with missing required params",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, encrypt_key)
            if decrypt_key is not None:
                destroy_quietly(rs.raw, rs.sh, decrypt_key)

    @pytest.mark.needs_function("C_MessageDecryptInit")
    def test_registry_message_decrypt_malformed_required_param(
        self,
        p11_module_session: RawSession,
        mech_message_decrypt_entry: MechEntry,
    ) -> None:
        rs = p11_module_session
        entry = mech_message_decrypt_entry
        _skip_if_not_required_param_registry_case(entry)
        if _is_aead_message(entry):
            _check_aead_init_without_parameter(rs, entry, decrypt=True, malformed=True)
            return
        config = entry.config
        assert config is not None
        _require_message_functions(rs, "C_MessageDecryptInit", "C_MessageDecryptFinal")

        encrypt_key, decrypt_key = generate_key_for_encrypt(rs, entry, config)
        try:
            key = decrypt_key if decrypt_key is not None else encrypt_key
            _message_bad_param_init_must_reject(
                rs,
                entry=entry,
                key=key,
                init_name="C_MessageDecryptInit",
                final_name="C_MessageDecryptFinal",
                malformed=True,
                label=f"{entry.mech_name} C_MessageDecryptInit with malformed non-NULL params",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, encrypt_key)
            if decrypt_key is not None:
                destroy_quietly(rs.raw, rs.sh, decrypt_key)

    @pytest.mark.needs_function("C_MessageSignInit")
    def test_registry_message_sign_missing_required_param(
        self,
        p11_module_session: RawSession,
        mech_message_sign_entry: MechEntry,
    ) -> None:
        rs = p11_module_session
        entry = mech_message_sign_entry
        _skip_if_not_required_param_registry_case(entry)
        config = entry.config
        assert config is not None
        _require_message_functions(rs, "C_MessageSignInit", "C_MessageSignFinal")

        sign_key, verify_key = generate_key_for_sign(rs, entry, config)
        try:
            _message_bad_param_init_must_reject(
                rs,
                entry=entry,
                key=sign_key,
                init_name="C_MessageSignInit",
                final_name="C_MessageSignFinal",
                malformed=False,
                label=f"{entry.mech_name} C_MessageSignInit with missing required params",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, sign_key)
            if verify_key is not None:
                destroy_quietly(rs.raw, rs.sh, verify_key)

    @pytest.mark.needs_function("C_MessageSignInit")
    def test_registry_message_sign_malformed_required_param(
        self,
        p11_module_session: RawSession,
        mech_message_sign_entry: MechEntry,
    ) -> None:
        rs = p11_module_session
        entry = mech_message_sign_entry
        _skip_if_not_required_param_registry_case(entry)
        config = entry.config
        assert config is not None
        _require_message_functions(rs, "C_MessageSignInit", "C_MessageSignFinal")

        sign_key, verify_key = generate_key_for_sign(rs, entry, config)
        try:
            _message_bad_param_init_must_reject(
                rs,
                entry=entry,
                key=sign_key,
                init_name="C_MessageSignInit",
                final_name="C_MessageSignFinal",
                malformed=True,
                label=f"{entry.mech_name} C_MessageSignInit with malformed non-NULL params",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, sign_key)
            if verify_key is not None:
                destroy_quietly(rs.raw, rs.sh, verify_key)

    @pytest.mark.needs_function("C_MessageVerifyInit")
    def test_registry_message_verify_missing_required_param(
        self,
        p11_module_session: RawSession,
        mech_message_verify_entry: MechEntry,
    ) -> None:
        rs = p11_module_session
        entry = mech_message_verify_entry
        _skip_if_not_required_param_registry_case(entry)
        config = entry.config
        assert config is not None
        _require_message_functions(rs, "C_MessageVerifyInit", "C_MessageVerifyFinal")

        sign_key, verify_key = generate_key_for_sign(rs, entry, config)
        try:
            key = verify_key if verify_key is not None else sign_key
            _message_bad_param_init_must_reject(
                rs,
                entry=entry,
                key=key,
                init_name="C_MessageVerifyInit",
                final_name="C_MessageVerifyFinal",
                malformed=False,
                label=f"{entry.mech_name} C_MessageVerifyInit with missing required params",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, sign_key)
            if verify_key is not None:
                destroy_quietly(rs.raw, rs.sh, verify_key)

    @pytest.mark.needs_function("C_MessageVerifyInit")
    def test_registry_message_verify_malformed_required_param(
        self,
        p11_module_session: RawSession,
        mech_message_verify_entry: MechEntry,
    ) -> None:
        rs = p11_module_session
        entry = mech_message_verify_entry
        _skip_if_not_required_param_registry_case(entry)
        config = entry.config
        assert config is not None
        _require_message_functions(rs, "C_MessageVerifyInit", "C_MessageVerifyFinal")

        sign_key, verify_key = generate_key_for_sign(rs, entry, config)
        try:
            key = verify_key if verify_key is not None else sign_key
            _message_bad_param_init_must_reject(
                rs,
                entry=entry,
                key=key,
                init_name="C_MessageVerifyInit",
                final_name="C_MessageVerifyFinal",
                malformed=True,
                label=f"{entry.mech_name} C_MessageVerifyInit with malformed non-NULL params",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, sign_key)
            if verify_key is not None:
                destroy_quietly(rs.raw, rs.sh, verify_key)


def _xfail_missing_gcm_decrypt_function(operation: str) -> NoReturn:
    xfail_as(
        "not_operational",
        kind="lifecycle",
        label="AES_GCM message roundtrip",
        operation=operation,
        mechanism="AES_GCM",
        summary=f"{operation} unavailable; GCM roundtrip not run",
    )


_GENERATORS = (
    CKG_GENERATE,
    CKG_GENERATE_COUNTER,
    CKG_GENERATE_COUNTER_XOR,
    CKG_GENERATE_RANDOM,
)
_GENERATED_IV_CASES = (generated_iv.GCM, generated_iv.CCM)


def _check_generated_ivs(
    rs: RawSession, case: generated_iv.AeadCase, generator: CKG, **options: Any
) -> None:
    if not rs.has_mechanism(case.name):
        pytest.skip(f"{case.name} not supported")
    if not rs.has_mechanism_flag(case.name, int(CKF_MESSAGE_ENCRYPT)):
        pytest.skip(f"{case.name} does not advertise CKF_MESSAGE_ENCRYPT")
    _require_message_functions(
        rs, "C_MessageEncryptInit", "C_EncryptMessage", "C_MessageEncryptFinal"
    )
    key, key_value = generated_iv.make_key(rs, case)
    try:
        generated_iv.check_generated_ivs(rs, case, generator, key, key_value, **options)
    finally:
        destroy_quietly(rs.raw, rs.sh, key)


def _decrypt_one_message(
    rs: RawSession,
    key: int,
    nonce: bytes,
    *,
    ciphertext: bytes,
    tag: bytes,
    aad: bytes,
    plaintext: bytes = b"",
) -> int:
    """One CKM_AES_GCM message decryption from Init to Final: the C_DecryptMessage answer.

    ``plaintext`` is that of a changed message, which must not be in the buffer.
    """
    mech = mech_gcm_message(CKM_AES_GCM, nonce, tag_bits=128)
    rv = start_message(rs.raw, rs.sh, "C_MessageDecryptInit", mech, key)
    _judge_message_start(rv, "C_MessageDecryptInit", "CKM_AES_GCM")
    nonce_buf, tag_buf = to_ubyte_buf(nonce), to_ubyte_buf(tag)
    params = CK_GCM_MESSAGE_PARAMS()
    params.pIv = ctypes.cast(nonce_buf, ctypes.c_void_p)
    params.ulIvLen = len(nonce)
    params.pTag = ctypes.cast(tag_buf, ctypes.c_void_p)
    params.ulTagBits = len(tag) * 8

    def decrypt(room: int) -> tuple[int, int]:
        out, out_len = (ctypes.c_ubyte * room)(), CK_ULONG(room)
        rv = rs.raw.C_DecryptMessage(
            rs.sh,
            byref(params),
            ctypes.sizeof(params),
            to_ubyte_buf(aad),
            len(aad),
            to_ubyte_buf(ciphertext),
            len(ciphertext),
            out,
            byref(out_len),
        )
        if rv != CKR_OK:
            note_unverified_plaintext(
                bytes(out), plaintext, mechanism="CKM_AES_GCM", function="C_DecryptMessage"
            )
        return int(rv), int(out_len.value)

    size = len(ciphertext)
    try:
        rv, named = decrypt(size)
        if rv == CKR_BUFFER_TOO_SMALL and size < named <= size + MAX_QUERY_EXCESS:
            # A token may know the length of a plaintext only at the end (section 5.2).
            rv, named = decrypt(named)
        return rv
    finally:
        end_message(rs.raw, rs.sh, "C_MessageDecryptFinal")


class TestMessageEncrypt:
    """v3.0 C_MessageEncrypt* API tests."""

    @pytest.mark.needs_function("C_MessageEncryptInit")
    def test_message_encrypt_multipart_aes_gcm(self, p11_module_session: RawSession) -> None:
        """Structured AES-GCM parameters survive Init, Begin, and Next."""
        rs = p11_module_session
        if not rs.has_mechanism("AES_GCM"):
            pytest.skip("CKM_AES_GCM not supported")

        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        from pkcs11_check.raw.recipes import get_mechanism_info
        from pkcs11_check.raw.types_std import (
            CK_ULONG,
            CKA_DECRYPT,
            CKA_ENCRYPT,
            CKA_TOKEN,
            CKF_END_OF_MESSAGE,
            CKF_MESSAGE_ENCRYPT,
            CKK_AES,
            CKM_AES_GCM,
            CKR_FUNCTION_NOT_SUPPORTED,
            CKR_OK,
        )

        info = get_mechanism_info(rs.raw, rs.slot_id, CKM_AES_GCM)
        if not (info["flags"] & int(CKF_MESSAGE_ENCRYPT)):
            pytest.skip("CKM_AES_GCM does not advertise CKF_MESSAGE_ENCRYPT")

        _require_message_functions(rs, "C_MessageEncryptInit", "C_MessageEncryptFinal")
        if not (
            hasattr(rs.raw, "C_EncryptMessageBegin") and hasattr(rs.raw, "C_EncryptMessageNext")
        ):
            _multipart_messages_missing(info["flags"])

        key_bytes = bytes(range(32))
        key = import_secret_key_negotiated(
            rs,
            CKK_AES,
            key_bytes,
            attrs={CKA_TOKEN: False, CKA_ENCRYPT: True, CKA_DECRYPT: True},
        )
        try:
            aad = b"message multipart aad"
            plaintext = b"structured multipart AES-GCM"
            aad_buf = to_ubyte_buf(aad)

            def begin(generator: CKG) -> tuple[str, int, PackedMechanism]:
                """Start an operation and its message; a refused message ends the operation."""
                packed = message_params(
                    generated_iv.GCM,
                    bytes(range(12)),
                    data_len=len(plaintext),
                    generator=generator,
                )
                function = "C_MessageEncryptInit"
                rv = start_message(rs.raw, rs.sh, function, packed, key)
                if rv == CKR_OK:
                    with _ended_on_failure(rs, "C_MessageEncryptFinal"):
                        function = "C_EncryptMessageBegin"
                        size = ctypes.sizeof(packed.params)
                        rv = rs.raw.C_EncryptMessageBegin(
                            rs.sh, byref(packed.params), size, aad_buf, len(aad)
                        )
                    if rv != CKR_OK:
                        end_message(rs.raw, rs.sh, "C_MessageEncryptFinal")
                return function, int(rv), packed

            function, rv, packed = with_any_iv(
                "C_EncryptMessage", CKM_AES_GCM, begin, lambda answer: answer[1]
            )
            params = packed.params
            if function == "C_MessageEncryptInit":
                _judge_message_start(rv, function, "CKM_AES_GCM")
            if rv == CKR_FUNCTION_NOT_SUPPORTED:
                _multipart_messages_missing(info["flags"])
            assert rv == CKR_OK, f"C_EncryptMessageBegin failed: {ckr_name(rv)}"
            with _ended_on_failure(rs, "C_MessageEncryptFinal"):
                plaintext_buf = to_ubyte_buf(plaintext)
                ciphertext_len = CK_ULONG(len(plaintext))
                ciphertext_buf = (ctypes.c_ubyte * ciphertext_len.value)()
                rv = rs.raw.C_EncryptMessageNext(
                    rs.sh,
                    byref(params),
                    ctypes.sizeof(params),
                    plaintext_buf,
                    len(plaintext),
                    ciphertext_buf,
                    byref(ciphertext_len),
                    CKF_END_OF_MESSAGE,
                )
                assert rv == CKR_OK, f"C_EncryptMessageNext failed: {ckr_name(rv)}"

                rv = end_message(rs.raw, rs.sh, "C_MessageEncryptFinal")
                assert rv == CKR_OK, f"C_MessageEncryptFinal failed: {ckr_name(rv)}"

            ciphertext = output_bytes("C_EncryptMessageNext", ciphertext_buf, ciphertext_len.value)
            tag = packed.buffer_bytes("tag")
            assert ciphertext != plaintext
            iv = packed.buffer_bytes("iv")  # made by the module if it takes none of the client
            assert AESGCM(key_bytes).decrypt(iv, ciphertext + tag, aad) == plaintext
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    @pytest.mark.needs_function("C_MessageEncryptInit")
    def test_message_encrypt_decrypt_aes_gcm(
        self, p11_module_session: RawSession, request: pytest.FixtureRequest
    ) -> None:
        """Single-message AES-GCM encrypt/decrypt roundtrip via message-based API.

        Verifies the full CK_GCM_MESSAGE_PARAMS packing path through
        C_MessageEncryptInit / C_EncryptMessage / C_MessageEncryptFinal and
        the matching decrypt side, when applicable. Encrypt shape is a separate
        observation; it never substitutes for a plaintext agreement result.

        Reference: PKCS#11 v3.2 (Message-based encryption functions).
        """
        rs = p11_module_session
        if not rs.has_mechanism("AES_GCM"):
            pytest.skip("CKM_AES_GCM not supported")

        from pkcs11_check.raw.pack_mechanisms import mech_gcm_message
        from pkcs11_check.raw.recipes import destroy_quietly, get_mechanism_info
        from pkcs11_check.raw.types_std import (
            CK_ULONG,
            CKA_DECRYPT,
            CKA_ENCRYPT,
            CKA_TOKEN,
            CKF_MESSAGE_DECRYPT,
            CKF_MESSAGE_ENCRYPT,
            CKM_AES_GCM,
            CKR_OK,
        )
        from pkcs11_check.testcases._usable_sizes import gen_aes_key

        info = get_mechanism_info(rs.raw, rs.slot_id, CKM_AES_GCM)
        if not (info["flags"] & int(CKF_MESSAGE_ENCRYPT)):
            pytest.skip("CKM_AES_GCM does not advertise CKF_MESSAGE_ENCRYPT")

        _require_message_functions(
            rs, "C_MessageEncryptInit", "C_EncryptMessage", "C_MessageEncryptFinal"
        )

        decrypt_advertised = bool(info["flags"] & int(CKF_MESSAGE_DECRYPT))
        missing_decrypt_func: str | None = None
        if decrypt_advertised:
            available = rs.raw.available_function_names()
            missing_decrypt_func = next(
                (
                    name
                    for name in (
                        "C_MessageDecryptInit",
                        "C_DecryptMessage",
                        "C_MessageDecryptFinal",
                    )
                    if name not in available
                ),
                None,
            )

        evidence: dict[str, str | bool | int | None] = {
            "schema": 1,
            "encryption": "not run",
            "encryption_shape": "not run",
            "decryption_advertised": decrypt_advertised,
            "missing_decrypt_function": missing_decrypt_func,
            "decryption": "not run",
            "agreement": "not run",
        }
        request.node.user_properties.append(("pkcs11_message_aes_gcm_roundtrip_v1", evidence))

        # gen_aes_key defaults an omitted CKA_DECRYPT to True.
        attrs = {
            CKA_TOKEN: False,
            CKA_ENCRYPT: True,
            CKA_DECRYPT: decrypt_advertised and missing_decrypt_func is None,
        }
        key = gen_aes_key(rs.raw, rs.sh, 256, attrs=attrs)
        try:
            # --- Encrypt side ---
            evidence["encryption"] = "attempted"
            plaintext = b"Hello message-based AEAD!"
            aad = b"additional-data"
            pt_buf = to_ubyte_buf(plaintext)
            aad_buf = to_ubyte_buf(aad)
            # Build per-message CK_GCM_MESSAGE_PARAMS for C_EncryptMessage.
            # A fresh IV is required for each message; pTag receives the auth tag.
            iv_buf = (ctypes.c_ubyte * 12)(*os.urandom(12))
            tag_buf = (ctypes.c_ubyte * 16)()
            msg_params = CK_GCM_MESSAGE_PARAMS()
            msg_params.pIv = ctypes.cast(iv_buf, ctypes.c_void_p)
            msg_params.ulIvLen = 12
            msg_params.ulIvFixedBits = 0
            msg_params.pTag = ctypes.cast(tag_buf, ctypes.c_void_p)
            msg_params.ulTagBits = 128

            def encrypt(generator: CKG) -> tuple[str, int, bytes]:
                """Init, size query and message; a refused message ends the operation."""
                msg_params.ivGenerator = generator
                init_mech = mech_gcm_message(
                    CKM_AES_GCM, os.urandom(12), iv_generator=generator, tag_bits=128
                )
                rv = start_message(rs.raw, rs.sh, "C_MessageEncryptInit", init_mech, key)
                if rv != CKR_OK:
                    return "C_MessageEncryptInit", int(rv), b""
                ct_buf, ct_len = None, CK_ULONG(0)
                with _ended_on_failure(rs, "C_MessageEncryptFinal"):
                    for step in ("C_EncryptMessage (size query)", "C_EncryptMessage"):
                        # The size query may have changed the pointer.
                        msg_params.pTag = ctypes.cast(tag_buf, ctypes.c_void_p)
                        rv = rs.raw.C_EncryptMessage(
                            rs.sh,
                            byref(msg_params),
                            ctypes.sizeof(msg_params),
                            aad_buf,
                            len(aad),
                            pt_buf,
                            len(plaintext),
                            ct_buf,
                            byref(ct_len),
                        )
                        if rv != CKR_OK:
                            break
                        if ct_buf is None:
                            ct_buf = (ctypes.c_ubyte * ct_len.value)()
                if rv != CKR_OK:
                    end_message(rs.raw, rs.sh, "C_MessageEncryptFinal")
                if rv != CKR_OK or ct_buf is None:
                    return step, int(rv), b""
                return step, int(rv), output_bytes(step, ct_buf, ct_len.value)

            step, rv, ciphertext = with_any_iv(
                "C_EncryptMessage", CKM_AES_GCM, encrypt, lambda answer: answer[1]
            )
            if step == "C_MessageEncryptInit":
                _judge_message_start(rv, step, "CKM_AES_GCM")
            assert rv == CKR_OK, f"{step} failed: {ckr_name(rv)}"
            # The IV is the one of the module if it takes none of the client.
            msg_iv, auth_tag = bytes(iv_buf), bytes(tag_buf)
            with _ended_on_failure(rs, "C_MessageEncryptFinal"):
                rv = end_message(rs.raw, rs.sh, "C_MessageEncryptFinal")
                assert rv == CKR_OK, f"C_MessageEncryptFinal failed: {ckr_name(rv)}"

            evidence["encryption"] = "performed"
            evidence["encryption_shape"] = (
                "checked" if ciphertext and ciphertext != plaintext else "wrong_result"
            )
            assert len(ciphertext) > 0
            assert ciphertext != plaintext

            # --- Decrypt side ---
            if not decrypt_advertised:
                pytest.skip("CKF_MESSAGE_DECRYPT not advertised; GCM roundtrip not run")
            if missing_decrypt_func == "C_MessageDecryptInit":
                _xfail_missing_gcm_decrypt_function("C_MessageDecryptInit")
            if missing_decrypt_func == "C_DecryptMessage":
                _xfail_missing_gcm_decrypt_function("C_DecryptMessage")
            if missing_decrypt_func == "C_MessageDecryptFinal":
                _xfail_missing_gcm_decrypt_function("C_MessageDecryptFinal")
            assert missing_decrypt_func is None, "unknown GCM message-decrypt API prerequisite"

            evidence["decryption"] = "attempted"
            dec_init_iv = os.urandom(12)
            dec_init_mech = mech_gcm_message(CKM_AES_GCM, dec_init_iv, tag_bits=128)
            rv = start_message(rs.raw, rs.sh, "C_MessageDecryptInit", dec_init_mech, key)
            _judge_message_start(rv, "C_MessageDecryptInit", "CKM_AES_GCM", worked=True)
            with _ended_on_failure(rs, "C_MessageDecryptFinal"):
                # Reconstruct the ciphertext+tag blob that the token expects.
                # GCM ciphertext from C_EncryptMessage may or may not include the tag;
                # we pass the tag separately via pTag in the per-message params.
                dec_iv_buf = (ctypes.c_ubyte * 12)(*msg_iv)
                dec_tag_buf = (ctypes.c_ubyte * 16)(*auth_tag)
                dec_params = CK_GCM_MESSAGE_PARAMS()
                dec_params.pIv = ctypes.cast(dec_iv_buf, ctypes.c_void_p)
                dec_params.ulIvLen = 12
                dec_params.ulIvFixedBits = 0
                dec_params.ivGenerator = 0
                dec_params.pTag = ctypes.cast(dec_tag_buf, ctypes.c_void_p)
                dec_params.ulTagBits = 128

                ct_in_buf = to_ubyte_buf(ciphertext)

                # Size query
                pt_out_len = CK_ULONG(0)
                rv = rs.raw.C_DecryptMessage(
                    rs.sh,
                    byref(dec_params),
                    ctypes.sizeof(dec_params),
                    aad_buf,
                    len(aad),
                    ct_in_buf,
                    len(ciphertext),
                    None,
                    byref(pt_out_len),
                )
                assert rv == CKR_OK, f"C_DecryptMessage (size query) failed: {ckr_name(rv)}"

                pt_out_buf = (ctypes.c_ubyte * pt_out_len.value)()
                dec_params.pTag = ctypes.cast(dec_tag_buf, ctypes.c_void_p)
                rv = rs.raw.C_DecryptMessage(
                    rs.sh,
                    byref(dec_params),
                    ctypes.sizeof(dec_params),
                    aad_buf,
                    len(aad),
                    ct_in_buf,
                    len(ciphertext),
                    pt_out_buf,
                    byref(pt_out_len),
                )
                assert rv == CKR_OK, f"C_DecryptMessage failed: {ckr_name(rv)}"

                rv = end_message(rs.raw, rs.sh, "C_MessageDecryptFinal")
                assert rv == CKR_OK, f"C_MessageDecryptFinal failed: {ckr_name(rv)}"

            evidence["decryption"] = "performed"
            decoded = output_bytes("C_DecryptMessage", pt_out_buf, pt_out_len.value)
            evidence["agreement"] = "matched" if decoded == plaintext else "different"
            assert decoded == plaintext
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    @pytest.mark.parametrize("change", ["ciphertext", "tag", "aad"])
    def test_message_decrypt_aes_gcm_rejects_changed_input(
        self, p11_module_session: RawSession, change: str
    ) -> None:
        """C_DecryptMessage refuses a changed ciphertext, tag or AAD.

        PKCS#11 v3.2: if the authenticity of the associated data or ciphertext cannot be
        verified, the call fails.
        """
        rs = p11_module_session
        if not rs.has_mechanism("AES_GCM"):
            pytest.skip("CKM_AES_GCM not supported")
        info = get_mechanism_info(rs.raw, rs.slot_id, CKM_AES_GCM)
        if not (info["flags"] & int(CKF_MESSAGE_DECRYPT)):
            pytest.skip("CKM_AES_GCM does not advertise CKF_MESSAGE_DECRYPT")
        _require_message_functions(
            rs, "C_MessageDecryptInit", "C_DecryptMessage", "C_MessageDecryptFinal"
        )

        nonce, aad = os.urandom(12), b"additional-data"
        key, value = secret_key_with_known_value(
            rs,
            lambda: import_secret_key_negotiated(
                rs, CKK_AES, _CHANGED_INPUT_KEY, attrs={CKA_DECRYPT: True, CKA_TOKEN: False}
            ),
            key_type=CKK_AES,
            value=_CHANGED_INPUT_KEY,
            attrs={CKA_DECRYPT: True, CKA_TOKEN: False},
        )
        try:
            # The key may be a generated one: seal with the value that it really has.
            plaintext = b"Hello message-based AEAD!"
            sealed = AESGCM(value).encrypt(nonce, plaintext, aad)
            valid = {"ciphertext": sealed[:-16], "tag": sealed[-16:], "aad": aad}
            changed = dict(valid)
            # The last byte: a module that compares only the start of the tag must not pass.
            changed[change] = valid[change][:-1] + bytes([valid[change][-1] ^ 0x01])

            rv = _decrypt_one_message(rs, key, nonce, plaintext=plaintext, **changed)
            if rv == CKR_OK:
                classify(
                    "accepted_invalid",
                    kind="crypto",
                    label=f"C_DecryptMessage with a changed {change}",
                    operation="C_DecryptMessage",
                    mechanism="CKM_AES_GCM",
                    actual=rv,
                    summary=f"C_DecryptMessage accepted a message with a changed {change}",
                )
            classify_negative_rv(
                rv,
                AEAD_CHANGED_DATA_RVS,
                label=f"C_DecryptMessage with a changed {change}",
                kind="crypto",
                operation="C_DecryptMessage",
                mechanism="CKM_AES_GCM",
            )
            # A refusal shows nothing unless the unchanged message is taken.
            judge_valid_request(
                _decrypt_one_message(rs, key, nonce, **valid),
                "CKM_AES_GCM decryption of the unchanged message",
                "C_DecryptMessage",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    @pytest.mark.needs_function("C_MessageEncryptInit")
    def test_message_encrypt_aes_gcm_generated_iv_writeback(
        self, p11_module_session: RawSession
    ) -> None:
        """C_EncryptMessage with CKG_GENERATE writes the generated IV to pIv.

        This is the standard PKCS#11 v3.x version of provider-generated AEAD
        IV handling. Unlike legacy CKM_AES_GCM parameter mutation, ivGenerator
        support is part of CK_GCM_MESSAGE_PARAMS.
        """
        rs = p11_module_session
        if not rs.has_mechanism("AES_GCM"):
            pytest.skip("CKM_AES_GCM not supported")

        from pkcs11_check.compliance import ComplianceLevel, note
        from pkcs11_check.raw.recipes import destroy_quietly, get_mechanism_info
        from pkcs11_check.raw.types_std import (
            CK_ULONG,
            CKA_DECRYPT,
            CKA_ENCRYPT,
            CKA_TOKEN,
            CKK_AES,
            CKM_AES_GCM,
            CKR_OK,
        )

        info = get_mechanism_info(rs.raw, rs.slot_id, CKM_AES_GCM)
        if not (info["flags"] & int(CKF_MESSAGE_ENCRYPT)):
            pytest.skip("CKM_AES_GCM does not advertise CKF_MESSAGE_ENCRYPT")

        _require_message_functions(
            rs, "C_MessageEncryptInit", "C_EncryptMessage", "C_MessageEncryptFinal"
        )

        note(
            "CK_GCM_MESSAGE_PARAMS ivGenerator writes the generated IV back to pIv",
            ComplianceLevel.STANDARD,
            reference="PKCS#11 v3.x CK_GCM_MESSAGE_PARAMS ivGenerator",
        )

        key_bytes = bytes(range(32))
        key = import_secret_key_negotiated(
            rs,
            CKK_AES,
            key_bytes,
            attrs={CKA_TOKEN: False, CKA_ENCRYPT: True, CKA_DECRYPT: True},
        )
        try:
            case = generated_iv.GCM
            init_mech = case.params(CKG_GENERATE, 0)
            rv = start_message(rs.raw, rs.sh, "C_MessageEncryptInit", init_mech, key)
            _judge_message_start(rv, "C_MessageEncryptInit", "CKM_AES_GCM")
            with _ended_on_failure(rs, "C_MessageEncryptFinal"):
                msg_mech = case.params(CKG_GENERATE, 0)
                msg_params = msg_mech.params
                guard = 0x9C
                guard_size = 32

                class GeneratedOutputProbe(ctypes.Structure):
                    _fields_ = [
                        ("iv", ctypes.c_ubyte * 12),
                        ("iv_guard", ctypes.c_ubyte * guard_size),
                        ("tag", ctypes.c_ubyte * 16),
                        ("tag_guard", ctypes.c_ubyte * guard_size),
                    ]

                probe = GeneratedOutputProbe()
                probe.iv[:] = generated_iv.PATTERN
                for idx in range(guard_size):
                    probe.iv_guard[idx] = guard
                    probe.tag_guard[idx] = guard
                msg_params.pIv = ctypes.cast(probe.iv, ctypes.c_void_p)
                msg_params.pTag = ctypes.cast(probe.tag, ctypes.c_void_p)

                plaintext = generated_iv.PLAINTEXT
                aad = generated_iv.AAD
                pt_buf = to_ubyte_buf(plaintext)
                aad_buf = to_ubyte_buf(aad)
                ct_len = CK_ULONG(len(plaintext) + 16)
                ct_buf = (ctypes.c_ubyte * ct_len.value)()

                rv = rs.raw.C_EncryptMessage(
                    rs.sh,
                    byref(msg_params),
                    ctypes.sizeof(msg_params),
                    aad_buf,
                    len(aad),
                    pt_buf,
                    len(plaintext),
                    ct_buf,
                    byref(ct_len),
                )
                assert rv == CKR_OK, f"C_EncryptMessage failed: {ckr_name(rv)}"

                rv = end_message(rs.raw, rs.sh, "C_MessageEncryptFinal")
                assert rv == CKR_OK, f"C_MessageEncryptFinal failed: {ckr_name(rv)}"

            iv_overwritten = sum(1 for byte in probe.iv_guard if byte != guard)
            tag_overwritten = sum(1 for byte in probe.tag_guard if byte != guard)
            assert iv_overwritten == 0, (
                "C_EncryptMessage wrote past CK_GCM_MESSAGE_PARAMS.pIv: "
                f"{iv_overwritten} guard byte(s) changed"
            )
            assert tag_overwritten == 0, (
                "C_EncryptMessage wrote past CK_GCM_MESSAGE_PARAMS.pTag: "
                f"{tag_overwritten} guard byte(s) changed"
            )
            iv = bytes(probe.iv)
            tag = bytes(probe.tag)
            ciphertext = output_bytes("C_EncryptMessage", ct_buf, ct_len.value)
            assert any(tag), "C_EncryptMessage did not write GCM tag to pTag"
            # Any first value is right, also zero: decryption shows whether it is the used one.
            message = generated_iv.Message(rs.sh, 1, iv, ciphertext + tag)
            raise_strongest(generated_iv.judge(case, CKG_GENERATE, [message], key_value=key_bytes))
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    @pytest.mark.needs_function("C_MessageEncryptInit")
    def test_message_encrypt_aes_ccm_generated_nonce_writeback(
        self, p11_module_session: RawSession
    ) -> None:
        """C_EncryptMessage with CKG_GENERATE writes AES-CCM nonce and MAC outputs."""
        rs = p11_module_session
        if not rs.has_mechanism("AES_CCM"):
            pytest.skip("CKM_AES_CCM not supported")

        from pkcs11_check.compliance import ComplianceLevel, note
        from pkcs11_check.raw.recipes import destroy_quietly, get_mechanism_info
        from pkcs11_check.raw.types_std import (
            CK_ULONG,
            CKA_DECRYPT,
            CKA_ENCRYPT,
            CKA_TOKEN,
            CKK_AES,
            CKM_AES_CCM,
            CKR_OK,
        )

        info = get_mechanism_info(rs.raw, rs.slot_id, CKM_AES_CCM)
        if not (info["flags"] & int(CKF_MESSAGE_ENCRYPT)):
            pytest.skip("CKM_AES_CCM does not advertise CKF_MESSAGE_ENCRYPT")

        _require_message_functions(
            rs, "C_MessageEncryptInit", "C_EncryptMessage", "C_MessageEncryptFinal"
        )

        note(
            "CK_CCM_MESSAGE_PARAMS nonceGenerator writes generated nonce and MAC outputs",
            ComplianceLevel.STANDARD,
            reference="PKCS#11 v3.x CK_CCM_MESSAGE_PARAMS nonceGenerator",
        )

        key_bytes = bytes(range(16))
        plaintext = generated_iv.PLAINTEXT
        aad = generated_iv.AAD
        key = import_secret_key_negotiated(
            rs,
            CKK_AES,
            key_bytes,
            attrs={CKA_TOKEN: False, CKA_ENCRYPT: True, CKA_DECRYPT: True},
        )
        try:
            case = generated_iv.CCM
            init_mech = case.params(CKG_GENERATE, 0)
            rv = start_message(rs.raw, rs.sh, "C_MessageEncryptInit", init_mech, key)
            _judge_message_start(rv, "C_MessageEncryptInit", "CKM_AES_CCM")
            with _ended_on_failure(rs, "C_MessageEncryptFinal"):
                msg_mech = case.params(CKG_GENERATE, 0)
                msg_params = msg_mech.params
                pt_buf = to_ubyte_buf(plaintext)
                aad_buf = to_ubyte_buf(aad)
                ct_len = CK_ULONG(len(plaintext))
                ct_buf = (ctypes.c_ubyte * ct_len.value)()

                rv = rs.raw.C_EncryptMessage(
                    rs.sh,
                    byref(msg_params),
                    ctypes.sizeof(msg_params),
                    aad_buf,
                    len(aad),
                    pt_buf,
                    len(plaintext),
                    ct_buf,
                    byref(ct_len),
                )
                assert rv == CKR_OK, f"C_EncryptMessage failed: {ckr_name(rv)}"

                rv = end_message(rs.raw, rs.sh, "C_MessageEncryptFinal")
                assert rv == CKR_OK, f"C_MessageEncryptFinal failed: {ckr_name(rv)}"

            nonce = msg_mech.buffer_bytes("nonce")
            mac = msg_mech.buffer_bytes("mac")
            ciphertext = output_bytes("C_EncryptMessage", ct_buf, ct_len.value)
            assert any(mac), "C_EncryptMessage did not write CCM MAC"
            message = generated_iv.Message(rs.sh, 1, nonce, ciphertext + mac)
            raise_strongest(generated_iv.judge(case, CKG_GENERATE, [message], key_value=key_bytes))
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    @pytest.mark.needs_function("C_MessageEncryptInit")
    @pytest.mark.parametrize("generator", _GENERATORS, ids=str)
    @pytest.mark.parametrize("case", _GENERATED_IV_CASES, ids=lambda case: case.name)
    def test_generated_iv_is_never_used_twice(
        self, p11_module_session: RawSession, case: generated_iv.AeadCase, generator: CKG
    ) -> None:
        """No generated IV repeats under one key, in one operation, a new one or a new session."""
        _check_generated_ivs(p11_module_session, case, generator)

    @pytest.mark.needs_function("C_MessageEncryptInit")
    @pytest.mark.parametrize("generator", _GENERATORS, ids=str)
    @pytest.mark.parametrize("case", _GENERATED_IV_CASES, ids=lambda case: case.name)
    def test_generated_iv_keeps_the_fixed_bits(
        self, p11_module_session: RawSession, case: generated_iv.AeadCase, generator: CKG
    ) -> None:
        """The first ulIvFixedBits bits stay as given, and the rest still never repeats."""
        _check_generated_ivs(
            p11_module_session, case, generator, fixed_bits=32, second_session=False
        )

    @pytest.mark.needs_function("C_MessageEncryptInit")
    def test_message_encrypt_rejects_decrypt_only_key(self, p11_module_session: RawSession) -> None:
        """C_MessageEncryptInit must reject a key with CKA_ENCRYPT=False.

        Phase 4.5 GAP-A3 closure: the v3.0 message-based API has separate
        code paths from the classical C_EncryptInit / C_DecryptInit flow.
        Key-usage enforcement (CKA_ENCRYPT, CKA_DECRYPT) must apply in
        both paths; a module that only checks usage at C_EncryptInit and
        skips the check at C_MessageEncryptInit allows a decrypt-only
        key to be used for encryption — bypass of the usage attribute.
        """
        rs = p11_module_session
        if not rs.has_mechanism("AES_GCM"):
            pytest.skip("CKM_AES_GCM not supported")

        from pkcs11_check.raw.pack_mechanisms import mech_gcm_message
        from pkcs11_check.raw.recipes import destroy_quietly, get_mechanism_info
        from pkcs11_check.raw.types_std import (
            CKA_DECRYPT,
            CKA_ENCRYPT,
            CKA_TOKEN,
            CKF_MESSAGE_ENCRYPT,
            CKM_AES_GCM,
            CKR_KEY_FUNCTION_NOT_PERMITTED,
            CKR_KEY_HANDLE_INVALID,
            CKR_KEY_TYPE_INCONSISTENT,
            CKR_OK,
        )
        from pkcs11_check.testcases._usable_sizes import gen_aes_key

        info = get_mechanism_info(rs.raw, rs.slot_id, CKM_AES_GCM)
        if not (info["flags"] & int(CKF_MESSAGE_ENCRYPT)):
            pytest.skip("CKM_AES_GCM does not advertise CKF_MESSAGE_ENCRYPT")
        _require_message_functions(rs, "C_MessageEncryptInit")

        # Decrypt-only key: explicitly NOT encrypt-capable.
        key = gen_aes_key(
            rs.raw,
            rs.sh,
            256,
            attrs={CKA_TOKEN: False, CKA_ENCRYPT: False, CKA_DECRYPT: True},
        )
        try:
            iv = os.urandom(12)
            mech = mech_gcm_message(CKM_AES_GCM, iv, tag_bits=128)
            rv = start_message(rs.raw, rs.sh, "C_MessageEncryptInit", mech, key)

            if rv == CKR_OK:
                # Module accepted a decrypt-only key for message-encrypt
                # init — usage enforcement bypass on the v3.0 message API.
                from pkcs11_check.compliance import ComplianceLevel, note

                end_message(rs.raw, rs.sh, "C_MessageEncryptFinal")
                fail_if_made_differently(rs, key, CKA_ENCRYPT, False, "C_GenerateKey")
                note(
                    "C_MessageEncryptInit accepted CKA_ENCRYPT=False key — "
                    "key-usage enforcement bypass on the v3.0 message-"
                    "based API. The classical C_EncryptInit path enforces "
                    "CKA_ENCRYPT; the message API must do the same.",
                    ComplianceLevel.CRITICAL,
                    reference="PKCS#11 v3.2 (CKA_ENCRYPT enforcement for message-based encryption)",
                )
                classify(
                    "self_contradiction",
                    kind="policy",
                    label="C_MessageEncryptInit on a CKA_ENCRYPT=False key",
                    operation="C_MessageEncryptInit",
                    mechanism="CKM_AES_GCM",
                    summary=(
                        "SECURITY: C_MessageEncryptInit accepted a key with "
                        "CKA_ENCRYPT=False — usage-attribute enforcement "
                        "missing on the v3.0 message-based API path."
                    ),
                )

            # CKR_OK was handled above (security finding -> fail). Here the op
            # was rejected: the spec codes pass; any other clean reject is a
            # noted deviation (xfail), not a hard failure (Phase 6 P3/N2).
            from pkcs11_check.testcases.conftest import classify_negative_rv

            accepted_rejection = (
                CKR_KEY_FUNCTION_NOT_PERMITTED,
                CKR_KEY_HANDLE_INVALID,
                CKR_KEY_TYPE_INCONSISTENT,
            )
            classify_negative_rv(
                rv,
                accepted_rejection,
                label="C_MessageEncryptInit on a CKA_ENCRYPT=False key",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    @pytest.mark.needs_function("C_MessageSignInit")
    def test_message_sign_aes_gmac(self, p11_module_session: RawSession) -> None:
        """Message-based sign init/final roundtrip for CKM_AES_GMAC.

        Verifies that C_MessageSignInit accepts a CKM_AES_GMAC mechanism built
        with classic CK_GCM_PARAMS and that C_MessageSignFinal cleanly ends the
        session, exercising the full message-based sign init/cleanup path.

        Reference: PKCS#11 v3.2 (Message-based signing functions).
        """
        rs = p11_module_session
        if not rs.has_mechanism("AES_GMAC"):
            pytest.skip("CKM_AES_GMAC not supported")

        from pkcs11_check.raw.pack_mechanisms import mech_gcm
        from pkcs11_check.raw.recipes import destroy_quietly, get_mechanism_info
        from pkcs11_check.raw.types_std import (
            CKA_SIGN,
            CKA_TOKEN,
            CKF_MESSAGE_SIGN,
            CKM_AES_GMAC,
            CKR_OK,
        )
        from pkcs11_check.testcases._usable_sizes import gen_aes_key

        info = get_mechanism_info(rs.raw, rs.slot_id, CKM_AES_GMAC)
        if not (info["flags"] & int(CKF_MESSAGE_SIGN)):
            pytest.skip("CKM_AES_GMAC does not advertise CKF_MESSAGE_SIGN")

        _require_message_functions(rs, "C_MessageSignInit")

        key = gen_aes_key(
            rs.raw,
            rs.sh,
            256,
            attrs={CKA_TOKEN: False, CKA_SIGN: True},
        )
        try:
            iv = os.urandom(12)
            mech = mech_gcm(CKM_AES_GMAC, iv, tag_bits=128)
            rv = start_message(rs.raw, rs.sh, "C_MessageSignInit", mech, key)
            _judge_message_start(rv, "C_MessageSignInit", "CKM_AES_GMAC")

            rv = end_message(rs.raw, rs.sh, "C_MessageSignFinal")
            if hasattr(rs.raw, "C_MessageSignFinal"):
                assert rv == CKR_OK, f"C_MessageSignFinal failed: {ckr_name(rv)}"
        finally:
            destroy_quietly(rs.raw, rs.sh, key)
