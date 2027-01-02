"""CKM_HOTP calls and the values of RFC 4226, for a test and for a process that a test starts."""

from __future__ import annotations

import ctypes
import hashlib
import hmac
from collections.abc import Sequence
from typing import Any

from pkcs11_check.raw.recipes import fitting
from pkcs11_check.raw.types_std import (
    CK_OTP_PARAM,
    CK_OTP_SIGNATURE_INFO,
    CK_OTP_VALUE,
    CK_ULONG,
    CKM_HOTP,
    CKR_ARGUMENTS_BAD,
    CKR_OK,
)
from pkcs11_check.testcases.mechanism_helpers import mech_otp

#: The key of RFC 4226, appendix D.
RFC4226_KEY = b"12345678901234567890"
#: With this key no value of 6, 7 or 8 digits comes twice for counters below this one.
DISTINCT = 2000
_ROOM = 1024


def rfc4226(counter: int, digits: int) -> bytes:
    """The value for ``counter`` with the key of the RFC, section 5.3."""
    mac = hmac.new(RFC4226_KEY, counter.to_bytes(8, "big"), hashlib.sha1).digest()
    at = mac[-1] & 15
    number = int.from_bytes(mac[at : at + 4], "big") & 0x7FFFFFFF
    return str(number % 10**digits).zfill(digits).encode()


def counters_of(values: Sequence[bytes]) -> list[int | None]:
    """The counter that gives each value, or None for one that no counter below 2000 gives."""
    lengths = {len(value) for value in values} & {6, 7, 8}
    known = {rfc4226(counter, size): counter for size in lengths for counter in range(DISTINCT)}
    return [known.get(value) for value in values]


def start(
    raw: Any, session: int, key: int, given: Sequence[tuple[int, bytes]], function: str
) -> int:
    """C_SignInit or C_VerifyInit with these OTP parameters."""
    mechanism = mech_otp(int(CKM_HOTP), given)
    return int(getattr(raw, function)(session, mechanism.byref(), key))


def finish(raw: Any, session: int, data: Any = None) -> tuple[int, ctypes.Array[Any]]:
    """C_Sign without data: its code, and the output in the very buffer that the module filled."""
    buffer, size = (ctypes.c_ubyte * _ROOM)(), CK_ULONG(_ROOM)
    rv = int(raw.C_Sign(session, data, 0, buffer, ctypes.byref(size)))
    used = fitting("C_Sign", _ROOM, size.value) if rv == CKR_OK else 0
    return rv, (ctypes.c_ubyte * used).from_buffer(buffer)


def password_in(output: ctypes.Array[Any]) -> bytes | None:
    """The one-time password in a CK_OTP_SIGNATURE_INFO, or None if it is not to be found.

    Some modules return the bare digits. `test_otp` tells that; here they are as good.
    """
    data = bytes(output)
    if 6 <= len(data) <= 8 and data.isdigit():
        return data
    if len(data) < ctypes.sizeof(CK_OTP_SIGNATURE_INFO):
        return None
    base, size = ctypes.addressof(output), ctypes.sizeof(CK_OTP_PARAM)
    info = CK_OTP_SIGNATURE_INFO.from_buffer_copy(data)
    first = (info.pParams or 0) - base
    for at in range(first, first + info.ulCount * size, size):
        if not 0 <= at <= len(data) - size:
            return None
        entry = CK_OTP_PARAM.from_buffer_copy(data, at)
        begin = (entry.pValue or 0) - base
        if entry.type == CK_OTP_VALUE and begin >= 0 and entry.ulValueLen <= len(data) - begin:
            return data[begin : begin + entry.ulValueLen]
    return None


def sign(
    raw: Any, session: int, key: int, given: Sequence[tuple[int, bytes]] = ()
) -> tuple[str, int, bytes | None]:
    """One password: the function that answered last, its code, and the value.

    A module that refuses the NULL pointer for the data, which `test_otp` tells, gets an
    empty buffer.
    """
    for data in (None, (ctypes.c_ubyte * 1)()):
        rv = start(raw, session, key, given, "C_SignInit")
        if rv != CKR_OK:
            return "C_SignInit", rv, None
        rv, output = finish(raw, session, data)
        if rv != CKR_ARGUMENTS_BAD:
            break
    return "C_Sign", rv, password_in(output)
