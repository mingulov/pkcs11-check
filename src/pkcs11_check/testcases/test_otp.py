"""OTP and CT-KIP mechanism tests - HOTP, SecurID, ACTI, CT-KIP.

Covers OTP key generation and OTP value generation via sign operations:
- CKM_HOTP_KEY_GEN / CKM_HOTP
- CKM_SECURID_KEY_GEN / CKM_SECURID
- CKM_ACTI_KEY_GEN / CKM_ACTI

Also covers CT-KIP key derivation/wrapping/MAC mechanisms:
- CKM_KIP_DERIVE
- CKM_KIP_WRAP
- CKM_KIP_MAC

These mechanisms are rarely supported by software HSMs. All tests check
mechanism availability and skip cleanly when not supported.

OASIS PKCS#11 v3.2 spec: OTP mechanisms and CT-KIP.
"""

from __future__ import annotations

import ctypes
import time
from collections.abc import Callable
from functools import partial
from typing import Any, NoReturn

import pytest

from pkcs11_check.classification import fail_as, get_records, record_as
from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.raw.api import ckm_name
from pkcs11_check.raw.pack import PackedMechanism, _mech_struct, mech_simple
from pkcs11_check.raw.recipes import (
    OutputLengthOverrunError,
    _alloc_module_output,
    _init_or_recover,
    create_object,
    derive_key,
    destroy_quietly,
    get_mechanism_info,
    read_attributes,
    sign_single,
    to_ubyte_buf,
    verify_single,
    wrap_key,
)
from pkcs11_check.raw.rv import CkrAssertionError, expect_rv
from pkcs11_check.raw.types_std import (
    CK_KIP_PARAMS,
    CK_OTP_COUNTER,
    CK_OTP_FORMAT_DECIMAL,
    CK_OTP_PARAM,
    CK_OTP_PARAM_IGNORED,
    CK_OTP_PARAM_MANDATORY,
    CK_OTP_SIGNATURE_INFO,
    CK_OTP_TIME,
    CK_OTP_VALUE,
    CK_ULONG,
    CK_VOID_PTR,
    CKA_CLASS,
    CKA_DERIVE,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_OTP_COUNTER,
    CKA_OTP_COUNTER_REQUIREMENT,
    CKA_OTP_FORMAT,
    CKA_OTP_LENGTH,
    CKA_OTP_TIME_REQUIREMENT,
    CKA_SENSITIVE,
    CKA_SIGN,
    CKA_TOKEN,
    CKA_VALUE,
    CKA_VALUE_LEN,
    CKA_VERIFY,
    CKA_WRAP,
    CKF_SIGN,
    CKF_VERIFY,
    CKK_ACTI,
    CKK_GENERIC_SECRET,
    CKK_HOTP,
    CKK_SECURID,
    CKM_ACTI,
    CKM_ACTI_KEY_GEN,
    CKM_AES_KEY_WRAP,
    CKM_HOTP,
    CKM_HOTP_KEY_GEN,
    CKM_KIP_DERIVE,
    CKM_KIP_MAC,
    CKM_KIP_WRAP,
    CKM_SECURID,
    CKM_SECURID_KEY_GEN,
    CKM_SHA256,
    CKM_SHA256_HMAC,
    CKO_OTP_KEY,
    CKO_SECRET_KEY,
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_READ_ONLY,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_DATA_INVALID,
    CKR_DATA_LEN_RANGE,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_KEY_HANDLE_INVALID,
    CKR_KEY_SIZE_RANGE,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_NEW_PIN_MODE,
    CKR_NEXT_OTP,
    CKR_OK,
    CKR_SIGNATURE_INVALID,
    CKR_SIGNATURE_LEN_RANGE,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases._genuine_data import require_verified
from pkcs11_check.testcases._key_forms import gen_secret_key
from pkcs11_check.testcases._usable_sizes import gen_aes_key
from pkcs11_check.testcases.conftest import (
    assert_correct,
    classify_negative_rv,
    skip_unless_mechanism,
    skip_unless_mechanism_flag,
    xfail_if_known_ckr,
)
from pkcs11_check.testcases.mechanism_helpers import mech_otp

pytestmark = [pytest.mark.full, pytest.mark.key_is_a_means]

# RFC 4226 recommends 160 bits for HOTP; a SecurID seed has 128.
_OTP_KEY_BYTES = {int(CKK_HOTP): 20, int(CKK_SECURID): 16, int(CKK_ACTI): 20}

_RFC4226_KEY = b"12345678901234567890"
#: The numbers of the table "Decimal"; a value is made of the last digits.
_RFC4226_NUMBERS = (b"1284755224", b"1094287082")

_OTP_NOT_ACCEPTED = (
    CKR_SIGNATURE_INVALID,
    CKR_SIGNATURE_LEN_RANGE,
    CKR_NEW_PIN_MODE,  # "the supplied OTP was not accepted, and the library requests a new OTP"
)

_COUNTER_IS_GIVEN = {CKA_OTP_COUNTER_REQUIREMENT: CK_OTP_PARAM_MANDATORY}

_NOT_WANTED_CKRS = (
    CKR_ATTRIBUTE_READ_ONLY,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_KEY_SIZE_RANGE,
    CKR_TEMPLATE_INCONSISTENT,
)

_OTP_OPERATIONAL_ERROR_CKRS = (
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_KEY_SIZE_RANGE,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
)

_KIP_OPERATIONAL_ERROR_CKRS = (
    *_OTP_OPERATIONAL_ERROR_CKRS,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_KEY_HANDLE_INVALID,
)


def _xfail_otp_reject(exc: AssertionError, msg: str) -> None:
    xfail_if_known_ckr(exc, _OTP_OPERATIONAL_ERROR_CKRS, msg)
    raise exc


def _xfail_kip_reject(exc: AssertionError, msg: str) -> None:
    xfail_if_known_ckr(exc, _KIP_OPERATIONAL_ERROR_CKRS, msg)
    raise exc


def gen_otp_key(
    rs: Any, key_type: int, mechanism: int, *, verify: bool = False, gives_counter: bool = False
) -> int:
    """Generate an OTP key, with a length that the token says it can make.

    PKCS#11 v3.2 section 6.53: the generation mechanism contributes the class. It also
    contributes "at least" CKA_VALUE_LEN, so a module may refuse a length of the caller: then
    the request goes out without one. ``gives_counter`` asks for a key that takes the counter
    from the caller, if the module knows the attribute for this.
    """
    if gives_counter:
        try:
            return _gen_otp_key(rs, key_type, mechanism, verify, _COUNTER_IS_GIVEN)
        except CkrAssertionError as exc:
            if exc.rv not in _NOT_WANTED_CKRS:
                raise
    return _gen_otp_key(rs, key_type, mechanism, verify, {})


def _gen_otp_key(rs: Any, key_type: int, mechanism: int, verify: bool, more: dict[Any, Any]) -> int:
    attrs: dict[Any, Any] = {
        CKA_KEY_TYPE: key_type,
        CKA_TOKEN: False,
        CKA_SENSITIVE: False,
        CKA_EXTRACTABLE: True,
        CKA_SIGN: True,
        **({CKA_VERIFY: True} if verify else {}),
        **more,
    }
    info = get_mechanism_info(rs.raw, rs.slot_id, mechanism)
    length = max(_OTP_KEY_BYTES[int(key_type)], int(info["min_key_size"]))
    if info["max_key_size"]:
        length = min(length, int(info["max_key_size"]))
    try:
        return gen_secret_key(rs.raw, rs.sh, mechanism, {**attrs, CKA_VALUE_LEN: length})
    except CkrAssertionError as exc:
        if exc.rv not in _NOT_WANTED_CKRS:
            raise
        try:
            return gen_secret_key(rs.raw, rs.sh, mechanism, attrs)
        except CkrAssertionError:
            raise exc from None


def _mech_otp(rs: Any, key: int, mechanism: int, counter: int) -> PackedMechanism:
    """CK_OTP_PARAMS with what the key asks for, and always the counter for HOTP.

    A key says in CKA_OTP_COUNTER_REQUIREMENT and CKA_OTP_TIME_REQUIREMENT what a caller has to
    give. CKM_HOTP works with "the current internal counter, or a provided counter", so the
    provided one is right for every module.
    """
    given: list[tuple[int, bytes]] = []
    asks = (CKA_OTP_COUNTER_REQUIREMENT, CKA_OTP_TIME_REQUIREMENT)
    told = read_attributes(rs.raw, rs.sh, key, asks)
    # A key need not have these attributes: then it asks for nothing.
    needed = [attr for attr in asks if attr in told and told[attr] == CK_OTP_PARAM_MANDATORY]
    if mechanism == CKM_HOTP or CKA_OTP_COUNTER_REQUIREMENT in needed:
        given.append((CK_OTP_COUNTER, counter.to_bytes(8, "big")))
    if CKA_OTP_TIME_REQUIREMENT in needed:
        given.append((CK_OTP_TIME, time.strftime("%Y%m%d%H%M%S", time.gmtime()).encode()))
    return mech_otp(mechanism, given)


def _start(rs: Any, operation: str, mech: PackedMechanism, key: int) -> None:
    init = partial(getattr(rs.raw, operation), rs.sh, mech.byref(), key)
    rv = _init_or_recover(rs.raw, rs.sh, init, operation=operation)
    expect_rv(rv, CKR_OK, context=operation, operation=operation)


def _without_data(name: str, attempt: Callable[[Any], int]) -> int:
    """The answer to a whole operation of C_Sign or C_Verify, given its data pointer.

    "pData shall be set to NULL_PTR and ulDataLen shall be set to 0" (v3.2, CKM_SECURID and the
    others). A module that refuses this pointer gets a record, and then an empty buffer, so
    that its values are judged all the same.
    """
    rv = attempt(None)
    if rv != CKR_ARGUMENTS_BAD:
        return rv
    label = f"{name} of a one-time password without data"
    if all(record.label != label for record in get_records()):
        record_as(
            "nonspec_reject",
            kind="metadata",
            label=label,
            operation=name,
            actual=rv,
            spec_ref="PKCS#11 v3.2 section 6.53",
            summary=f"{name} refuses the NULL pointer for the data that the standard demands of "
            "OTP mechanisms (CKR_ARGUMENTS_BAD); the test went on with an empty buffer",
        )
    return attempt(to_ubyte_buf(b""))


def _sign_otp(rs: Any, key: int, mechanism: int, counter: int = 0) -> ctypes.Array[Any]:
    """The output of C_Sign, in the very buffer that the module filled."""
    mech = _mech_otp(rs, key, mechanism, counter)
    outputs: list[ctypes.Array[Any]] = []

    def attempt(data: Any) -> int:
        _start(rs, "C_SignInit", mech, key)
        length = CK_ULONG(0)
        rv = int(rs.raw.C_Sign(rs.sh, data, 0, None, ctypes.byref(length)))
        if rv != CKR_OK:
            return rv
        asked = length.value
        buffer = _alloc_module_output(asked, what="C_Sign")
        rv = int(rs.raw.C_Sign(rs.sh, data, 0, buffer, ctypes.byref(length)))
        if rv == CKR_OK and length.value > asked:
            raise OutputLengthOverrunError(call="C_Sign", capacity=asked, reported=length.value)
        if rv == CKR_OK:
            outputs.append((ctypes.c_ubyte * length.value).from_buffer(buffer))
        return rv

    expect_rv(_without_data("C_Sign", attempt), CKR_OK, context="C_Sign", operation="C_Sign")
    return outputs[0]


def _one_time_password(output: ctypes.Array[Any], mechanism: int) -> bytes:
    """The one-time password in a CK_OTP_SIGNATURE_INFO (v3.2 section 6.53.7.1).

    The caller follows the pointers in the output, so each one is judged before it is used:
    all that they lead to has to be in the buffer that C_Sign got, because the size that it
    told is that of "the structure as well as all the data" (same section).
    """
    name = ckm_name(mechanism)
    start, end = ctypes.addressof(output), ctypes.addressof(output) + len(output)

    def wrong(summary: str, reason: str = "wrong_result") -> NoReturn:
        fail_as(
            reason,
            kind="metadata",
            label=f"{name}: output of C_Sign",
            operation="C_Sign",
            mechanism=name,
            spec_ref="PKCS#11 v3.2 section 6.53.7.1",
            summary=f"{name}: {summary}",
        )

    def follow(what: str, pointer: int | None, length: int) -> bytes:
        if pointer is None or not start <= pointer <= pointer + length <= end:
            wrong(
                f"the pointer to {what} in the output of C_Sign leads out of the buffer of the "
                f"caller, or {length} bytes from there do. An application that follows it reads "
                "memory that is not its own",
                "self_contradiction",
            )
        return bytes(output[pointer - start : pointer - start + length])

    smallest = ctypes.sizeof(CK_OTP_SIGNATURE_INFO) + ctypes.sizeof(CK_OTP_PARAM)
    if len(output) < smallest:
        wrong(
            f"C_Sign returned {len(output)} bytes. The standard wants a CK_OTP_SIGNATURE_INFO "
            f"with the one-time password in it, which takes at least {smallest} bytes"
        )
    info = CK_OTP_SIGNATURE_INFO.from_buffer_copy(output)
    size = ctypes.sizeof(CK_OTP_PARAM)
    entries = follow("the parameters", info.pParams, info.ulCount * size)
    values = []
    for offset in range(0, len(entries), size):
        entry = CK_OTP_PARAM.from_buffer_copy(entries, offset)
        value = b""
        if entry.ulValueLen:
            value = follow(f"parameter {offset // size}", entry.pValue, entry.ulValueLen)
        if entry.type == CK_OTP_VALUE:
            values.append(value)
    if len(values) != 1 or not values[0]:
        wrong(
            f"C_Sign returned {len(values)} parameters CK_OTP_VALUE among {info.ulCount}, and "
            "not one with the one-time password"
        )
    return values[0]


def _verify_attempt(rs: Any, mech: PackedMechanism, key: int, otp: bytes, data: Any) -> int:
    _start(rs, "C_VerifyInit", mech, key)
    return int(rs.raw.C_Verify(rs.sh, data, 0, to_ubyte_buf(otp), len(otp)))


def _check_verify(
    rs: Any, key: int, mechanism: int, otp: bytes, made_by: str, counter: int
) -> None:
    """C_Verify accepts a one-time password, and not one with another last character."""
    name = ckm_name(mechanism)
    # Of the ten values in RFC 4226 none is another one with only the last bit changed, so a
    # module that also accepts the next counters has no reason to accept this.
    for genuine, value in ((True, otp), (False, otp[:-1] + bytes([otp[-1] ^ 1]))):
        mech = _mech_otp(rs, key, mechanism, counter)
        rv = _without_data("C_Verify", partial(_verify_attempt, rs, mech, key, value))
        if not genuine:
            classify_negative_rv(
                rv,
                _OTP_NOT_ACCEPTED,
                label=f"{name}: one-time password with another last character",
                kind="crypto",
                operation="C_Verify",
                mechanism=name,
            )
        elif rv in (CKR_NEXT_OTP, CKR_NEW_PIN_MODE):
            return  # section 6.53.7: the token wants another password first; no verdict on this
        elif rv in (CKR_SIGNATURE_INVALID, CKR_SIGNATURE_LEN_RANGE):
            require_verified(
                False,
                mechanism=mechanism,
                made_by=made_by,
                summary=f"{name}: C_Verify calls the one-time password from {made_by} invalid",
            )
        else:
            expect_rv(rv, CKR_OK, context="C_Verify", operation="C_Verify")


def _ignores_the_counter(rs: Any, key: int) -> bool:
    """The key works with its own counter, which moves with every password."""
    told = read_attributes(rs.raw, rs.sh, key, [CKA_OTP_COUNTER_REQUIREMENT])
    return (
        CKA_OTP_COUNTER_REQUIREMENT in told
        and told[CKA_OTP_COUNTER_REQUIREMENT] == CK_OTP_PARAM_IGNORED
    )


def _sign_and_verify(rs: Any, key_type: int, keygen: int, mechanism: int) -> None:
    """One password of a generated key. The value is not judged: only the module knows the key."""
    verifies = rs.has_mechanism_flag(mechanism, int(CKF_VERIFY))
    counts = mechanism != CKM_SECURID
    key = gen_otp_key(rs, key_type, keygen, verify=verifies, gives_counter=counts)
    try:
        otp = _one_time_password(_sign_otp(rs, key, mechanism), mechanism)
        if verifies and not (counts and _ignores_the_counter(rs, key)):
            _check_verify(rs, key, mechanism, otp, made_by="C_Sign of this module", counter=0)
    finally:
        destroy_quietly(rs.raw, rs.sh, key)


def _create_with_length(rs: Any, template: dict[Any, Any]) -> tuple[int, int]:
    """The key, and the number of digits: a token may have one length only."""
    for digits in (6, 8):
        try:
            return create_object(rs.raw, rs.sh, {**template, CKA_OTP_LENGTH: digits}), digits
        except CkrAssertionError as exc:
            if exc.rv != CKR_ATTRIBUTE_VALUE_INVALID:
                raise
    return create_object(rs.raw, rs.sh, {**template, CKA_OTP_LENGTH: 7}), 7


def _import_without_counter(
    rs: Any, template: dict[Any, Any], refused: CkrAssertionError
) -> tuple[int, int]:
    """The key and its digits. A token may set the counter itself, and then nothing is wrong."""
    key, digits = _create_with_length(rs, template)
    try:
        if _ignores_the_counter(rs, key):
            pytest.skip("the imported HOTP key ignores the counter of the caller")
    except BaseException:
        destroy_quietly(rs.raw, rs.sh, key)
        raise
    record_as(
        "not_operational",
        kind="metadata",
        label="CKM_HOTP: attributes of an OTP key",
        operation="C_CreateObject",
        inherit_mechanism=False,
        actual=refused.rv,
        summary="C_CreateObject takes a HOTP key only without CKA_OTP_COUNTER and "
        "CKA_OTP_COUNTER_REQUIREMENT",
    )
    return key, digits


def _import_hotp_key(rs: Any, usage: int) -> tuple[int, int]:
    """The key of RFC 4226, appendix D, and the number of digits of its values.

    The template is the one that the standard shows for HOTP, without what it leaves to the
    token. A module that knows none of the OTP attributes gets a record and a plain request, and
    one whose tokens count for themselves (CKR_ATTRIBUTE_READ_ONLY) a request without a counter.
    """
    plain: dict[Any, Any] = {
        CKA_CLASS: CKO_OTP_KEY,
        CKA_KEY_TYPE: CKK_HOTP,
        CKA_TOKEN: False,
        usage: True,
        CKA_VALUE: _RFC4226_KEY,
    }
    decimal: dict[Any, Any] = {**plain, CKA_OTP_FORMAT: CK_OTP_FORMAT_DECIMAL}
    counter: dict[Any, Any] = {CKA_OTP_COUNTER: bytes(8), **_COUNTER_IS_GIVEN}
    try:
        return _create_with_length(rs, {**decimal, **counter})
    except CkrAssertionError as exc:
        if exc.rv == CKR_ATTRIBUTE_READ_ONLY:
            return _import_without_counter(rs, decimal, exc)
        if exc.rv not in (CKR_ATTRIBUTE_TYPE_INVALID, CKR_ATTRIBUTE_VALUE_INVALID):
            raise
        key = create_object(rs.raw, rs.sh, plain)
        record_as(
            "not_operational",
            kind="metadata",
            label="CKM_HOTP: attributes of an OTP key",
            operation="C_CreateObject",
            inherit_mechanism=False,
            actual=exc.rv,
            summary="C_CreateObject takes a HOTP key only without CKA_OTP_FORMAT, "
            "CKA_OTP_LENGTH, CKA_OTP_COUNTER and CKA_OTP_COUNTER_REQUIREMENT",
        )
    try:
        told = read_attributes(rs.raw, rs.sh, key, [CKA_OTP_LENGTH])
        if _ignores_the_counter(rs, key):
            pytest.skip("the imported HOTP key ignores the counter of the caller")
    except BaseException:
        destroy_quietly(rs.raw, rs.sh, key)
        raise
    if CKA_OTP_LENGTH in told:
        return key, int(told[CKA_OTP_LENGTH])
    return key, 6


def _bytes_pointer(data: bytes | None, keepalive: list[Any]) -> tuple[Any, int]:
    if data is None:
        return None, 0
    if data:
        storage = (ctypes.c_ubyte * len(data)).from_buffer_copy(data)
    else:
        storage = (ctypes.c_ubyte * 0)()
    keepalive.append(storage)
    return ctypes.cast(storage, CK_VOID_PTR), len(data)


def _mech_kip(
    mechanism: int,
    *,
    underlying_mechanism: int,
    h_key: int = 0,
    seed: bytes | None = None,
) -> PackedMechanism:
    keepalive: list[Any] = []
    underlying = mech_simple(underlying_mechanism)
    params = CK_KIP_PARAMS()
    params.pMechanism = ctypes.cast(ctypes.pointer(underlying.ck), CK_VOID_PTR)
    params.hKey = h_key
    params.pSeed, params.ulSeedLen = _bytes_pointer(seed, keepalive)
    packed = _mech_struct(
        mechanism,
        params,
        "mech_kip",
        keepalive,
        sub_mechanisms={"underlying": int(underlying_mechanism)},
    )
    packed._keepalive.append(underlying)
    return packed


def _create_kip_secret_key(
    rs: Any,
    *,
    derive: bool = False,
    wrap: bool = False,
    sign: bool = False,
    verify: bool = False,
    extractable: bool = True,
    value: bytes = b"pkcs11-check-ct-kip-secret-0001",
) -> int:
    attrs: dict[int, Any] = {
        CKA_CLASS: CKO_SECRET_KEY,
        CKA_KEY_TYPE: CKK_GENERIC_SECRET,
        CKA_VALUE: value,
        CKA_TOKEN: False,
        CKA_SENSITIVE: False,
        CKA_EXTRACTABLE: extractable,
    }
    if derive:
        attrs[CKA_DERIVE] = True
    if wrap:
        attrs[CKA_WRAP] = True
    if sign:
        attrs[CKA_SIGN] = True
    if verify:
        attrs[CKA_VERIFY] = True
    return create_object(rs.raw, rs.sh, attrs)


def _create_kip_aes_wrap_key(rs: Any) -> int:
    return gen_aes_key(
        rs.raw,
        rs.sh,
        128,
        attrs={
            CKA_TOKEN: False,
            CKA_SENSITIVE: False,
            CKA_EXTRACTABLE: True,
            CKA_WRAP: True,
        },
    )


def _kip_derive_attrs() -> dict[int, Any]:
    return {
        CKA_CLASS: CKO_SECRET_KEY,
        CKA_KEY_TYPE: CKK_GENERIC_SECRET,
        CKA_VALUE_LEN: 32,
        CKA_TOKEN: False,
        CKA_SENSITIVE: False,
        CKA_EXTRACTABLE: True,
    }


def _destroy_all(rs: Any, *handles: int) -> None:
    for handle in handles:
        if handle:
            destroy_quietly(rs.raw, rs.sh, handle)


class TestHOTP:
    """Tests for CKM_HOTP_KEY_GEN and CKM_HOTP."""

    def test_hotp_key_gen(self, p11_raw_session: Any) -> None:
        rs = p11_raw_session
        if not rs.has_mechanism("HOTP_KEY_GEN"):
            pytest.skip("CKM_HOTP_KEY_GEN not supported")
        key = 0
        try:
            key = gen_otp_key(rs, CKK_HOTP, CKM_HOTP_KEY_GEN)
            assert key != 0
        except AssertionError as exc:
            _xfail_otp_reject(exc, "CKM_HOTP_KEY_GEN advertised but keygen rejected")
        finally:
            if key:
                destroy_quietly(rs.raw, rs.sh, key)

    def test_hotp_generate_otp(self, p11_raw_session: Any) -> None:
        rs = p11_raw_session
        if not rs.has_mechanism("HOTP_KEY_GEN"):
            pytest.skip("CKM_HOTP_KEY_GEN not supported")
        if not rs.has_mechanism("HOTP"):
            pytest.skip("CKM_HOTP not supported")
        try:
            _sign_and_verify(rs, CKK_HOTP, CKM_HOTP_KEY_GEN, CKM_HOTP)
        except AssertionError as exc:
            _xfail_otp_reject(exc, "CKM_HOTP advertised but not operational")

    def test_hotp_two_otps_differ(self, p11_raw_session: Any) -> None:
        rs = p11_raw_session
        if not rs.has_mechanism("HOTP_KEY_GEN"):
            pytest.skip("CKM_HOTP_KEY_GEN not supported")
        if not rs.has_mechanism("HOTP"):
            pytest.skip("CKM_HOTP not supported")
        key = 0
        try:
            key = gen_otp_key(rs, CKK_HOTP, CKM_HOTP_KEY_GEN, gives_counter=True)
            if _ignores_the_counter(rs, key):
                pytest.skip("the generated HOTP key ignores the counter of the caller")
            # Both buffers stay in use, so the pointers of the second output are its own.
            outputs = [_sign_otp(rs, key, CKM_HOTP, counter=counter) for counter in (0, 1)]
            first, second = (_one_time_password(output, CKM_HOTP) for output in outputs)
            if first == second:
                fail_as(
                    "wrong_result",
                    kind="crypto",
                    label="CKM_HOTP: counters 0 and 1",
                    operation="C_Sign",
                    mechanism="CKM_HOTP",
                    summary="CKM_HOTP: the values for the counters 0 and 1 are the same",
                )
        except AssertionError as exc:
            _xfail_otp_reject(exc, "CKM_HOTP advertised but sign is not operational")
        finally:
            if key:
                destroy_quietly(rs.raw, rs.sh, key)

    def test_hotp_sign_gives_the_values_of_rfc_4226(self, p11_raw_session: Any) -> None:
        """RFC 4226, appendix D: the values for the counters 0 and 1."""
        rs = p11_raw_session
        skip_unless_mechanism(rs, "HOTP")
        skip_unless_mechanism_flag(rs, CKM_HOTP, int(CKF_SIGN))
        key, digits = _import_hotp_key(rs, CKA_SIGN)
        try:
            for counter, number in enumerate(_RFC4226_NUMBERS):
                assert_correct(
                    actual=_one_time_password(_sign_otp(rs, key, CKM_HOTP, counter), CKM_HOTP),
                    expected=number[-digits:],
                    label=f"CKM_HOTP: value for the counter {counter}",
                    operation="C_Sign",
                    mechanism="CKM_HOTP",
                )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_hotp_verify_takes_the_value_of_rfc_4226(self, p11_raw_session: Any) -> None:
        """RFC 4226, appendix D: the value for the counter 1, and no other one."""
        rs = p11_raw_session
        skip_unless_mechanism(rs, "HOTP")
        skip_unless_mechanism_flag(rs, CKM_HOTP, int(CKF_VERIFY))
        key, digits = _import_hotp_key(rs, CKA_VERIFY)
        try:
            value = _RFC4226_NUMBERS[1][-digits:]
            _check_verify(rs, key, CKM_HOTP, value, made_by="RFC 4226, appendix D", counter=1)
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_hotp_sign_with_data(self, p11_raw_session: Any) -> None:
        """A one-time password has no message: "ulDataLen shall be set to 0" (section 6.53).

        A module may refuse one byte of data with a code for that. It may also ignore the byte,
        because the standard tells this to the caller, but then the value has to be the same.
        """
        rs = p11_raw_session
        skip_unless_mechanism(rs, "HOTP")
        skip_unless_mechanism_flag(rs, CKM_HOTP, int(CKF_SIGN))
        key, _digits = _import_hotp_key(rs, CKA_SIGN)
        try:
            right = _sign_otp(rs, key, CKM_HOTP, 1)
            _start(rs, "C_SignInit", _mech_otp(rs, key, CKM_HOTP, 1), key)
            room = 4096
            buffer, length = (ctypes.c_ubyte * room)(), CK_ULONG(room)
            byte = to_ubyte_buf(b"x")
            rv = int(rs.raw.C_Sign(rs.sh, byte, 1, buffer, ctypes.byref(length)))
            if rv != CKR_OK:
                classify_negative_rv(
                    rv,
                    (CKR_DATA_LEN_RANGE, CKR_DATA_INVALID, CKR_ARGUMENTS_BAD),
                    label="CKM_HOTP: C_Sign with 1 byte of data",
                    kind="crypto",
                    operation="C_Sign",
                    mechanism="CKM_HOTP",
                )
                return
            if length.value > room:
                raise OutputLengthOverrunError(call="C_Sign", capacity=room, reported=length.value)
            output = (ctypes.c_ubyte * length.value).from_buffer(buffer)
            assert_correct(
                actual=_one_time_password(output, CKM_HOTP),
                expected=_one_time_password(right, CKM_HOTP),
                label="CKM_HOTP: value with 1 byte of data",
                operation="C_Sign",
                mechanism="CKM_HOTP",
            )
            note(
                "C_Sign (CKM_HOTP) ignores data that a one-time password does not have",
                ComplianceLevel.EXTENDED,
                reference="PKCS#11 v3.2 section 6.53",
                test_id="C_Sign",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)


class TestSecurID:
    """Tests for CKM_SECURID_KEY_GEN and CKM_SECURID."""

    def test_securid_key_gen(self, p11_raw_session: Any) -> None:
        rs = p11_raw_session
        if not rs.has_mechanism("SECURID_KEY_GEN"):
            pytest.skip("CKM_SECURID_KEY_GEN not supported")
        key = 0
        try:
            key = gen_otp_key(rs, CKK_SECURID, CKM_SECURID_KEY_GEN)
            assert key != 0
        except AssertionError as exc:
            _xfail_otp_reject(exc, "CKM_SECURID_KEY_GEN advertised but keygen rejected")
        finally:
            if key:
                destroy_quietly(rs.raw, rs.sh, key)

    def test_securid_generate_otp(self, p11_raw_session: Any) -> None:
        rs = p11_raw_session
        if not rs.has_mechanism("SECURID_KEY_GEN"):
            pytest.skip("CKM_SECURID_KEY_GEN not supported")
        if not rs.has_mechanism("SECURID"):
            pytest.skip("CKM_SECURID not supported")
        try:
            _sign_and_verify(rs, CKK_SECURID, CKM_SECURID_KEY_GEN, CKM_SECURID)
        except AssertionError as exc:
            _xfail_otp_reject(exc, "CKM_SECURID advertised but not operational")


class TestACTI:
    """Tests for CKM_ACTI_KEY_GEN and CKM_ACTI."""

    def test_acti_key_gen(self, p11_raw_session: Any) -> None:
        rs = p11_raw_session
        if not rs.has_mechanism("ACTI_KEY_GEN"):
            pytest.skip("CKM_ACTI_KEY_GEN not supported")
        key = 0
        try:
            key = gen_otp_key(rs, CKK_ACTI, CKM_ACTI_KEY_GEN)
            assert key != 0
        except AssertionError as exc:
            _xfail_otp_reject(exc, "CKM_ACTI_KEY_GEN advertised but keygen rejected")
        finally:
            if key:
                destroy_quietly(rs.raw, rs.sh, key)

    def test_acti_generate_otp(self, p11_raw_session: Any) -> None:
        rs = p11_raw_session
        if not rs.has_mechanism("ACTI_KEY_GEN"):
            pytest.skip("CKM_ACTI_KEY_GEN not supported")
        if not rs.has_mechanism("ACTI"):
            pytest.skip("CKM_ACTI not supported")
        try:
            _sign_and_verify(rs, CKK_ACTI, CKM_ACTI_KEY_GEN, CKM_ACTI)
        except AssertionError as exc:
            _xfail_otp_reject(exc, "CKM_ACTI advertised but not operational")


class TestCTKIP:
    """Tests for CT-KIP mechanisms: CKM_KIP_DERIVE, CKM_KIP_WRAP, CKM_KIP_MAC."""

    def test_kip_derive_derives_generic_secret(
        self,
        p11_raw_session: Any,
    ) -> None:
        rs = p11_raw_session
        if not rs.has_mechanism("KIP_DERIVE"):
            pytest.skip("CKM_KIP_DERIVE not supported")
        base_key = 0
        entropy_key = 0
        derived = 0
        try:
            base_key = _create_kip_secret_key(rs, derive=True)
            entropy_key = _create_kip_secret_key(rs)
            mech_param = _mech_kip(
                CKM_KIP_DERIVE,
                underlying_mechanism=CKM_SHA256,
                h_key=entropy_key,
                seed=b"pkcs11-check-ct-kip-derive-seed",
            )
            derived = derive_key(
                rs.raw,
                rs.sh,
                base_key,
                CKM_KIP_DERIVE,
                attrs=_kip_derive_attrs(),
                mech_param=mech_param,
            )
            assert derived != 0
        except AssertionError as exc:
            _xfail_kip_reject(exc, "CKM_KIP_DERIVE advertised but derive is not operational")
        finally:
            _destroy_all(rs, derived, base_key, entropy_key)

    def test_kip_wrap_wraps_generic_secret(
        self,
        p11_raw_session: Any,
    ) -> None:
        rs = p11_raw_session
        if not rs.has_mechanism("KIP_WRAP"):
            pytest.skip("CKM_KIP_WRAP not supported")
        wrapping_key = 0
        target_key = 0
        try:
            wrapping_key = _create_kip_aes_wrap_key(rs)
            target_key = _create_kip_secret_key(rs)
            mech_param = _mech_kip(
                CKM_KIP_WRAP,
                underlying_mechanism=CKM_AES_KEY_WRAP,
                seed=b"pkcs11-check-ct-kip-wrap-seed",
            )
            wrapped = wrap_key(
                rs.raw,
                rs.sh,
                wrapping_key,
                target_key,
                CKM_KIP_WRAP,
                mech_param=mech_param,
                output_size_hint=128,
            )
            assert len(wrapped) > 0
        except AssertionError as exc:
            _xfail_kip_reject(exc, "CKM_KIP_WRAP advertised but wrap is not operational")
        finally:
            _destroy_all(rs, wrapping_key, target_key)

    def test_kip_mac_signs_and_verifies(
        self,
        p11_raw_session: Any,
    ) -> None:
        rs = p11_raw_session
        if not rs.has_mechanism("KIP_MAC"):
            pytest.skip("CKM_KIP_MAC not supported")
        key = 0
        try:
            key = _create_kip_secret_key(rs, sign=True, verify=True)
            sign_param = _mech_kip(
                CKM_KIP_MAC,
                underlying_mechanism=CKM_SHA256_HMAC,
                h_key=key,
                seed=None,
            )
            data = b"pkcs11-check-ct-kip-mac"
            mac = sign_single(
                rs.raw,
                rs.sh,
                key,
                CKM_KIP_MAC,
                data,
                mech_param=sign_param,
                output_size_hint=64,
            )
            assert len(mac) > 0

            verify_param = _mech_kip(
                CKM_KIP_MAC,
                underlying_mechanism=CKM_SHA256_HMAC,
                h_key=key,
                seed=None,
            )
            require_verified(
                verify_single(
                    rs.raw,
                    rs.sh,
                    key,
                    CKM_KIP_MAC,
                    data,
                    mac,
                    mech_param=verify_param,
                ),
                mechanism=CKM_KIP_MAC,
            )
        except AssertionError as exc:
            _xfail_kip_reject(exc, "CKM_KIP_MAC advertised but sign/verify is not operational")
        finally:
            _destroy_all(rs, key)
