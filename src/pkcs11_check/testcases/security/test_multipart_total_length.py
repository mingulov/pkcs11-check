"""Digests and MACs in many parts whose total length does not fit in 32 bits.

SHA-1, SHA-2 and HMAC end with the length of all the data in bits. A module that counts these
bits in 32 bits gives the right result for every short message and a wrong one from 512 MiB on
(CWE-190). One that counts bytes in 32 bits does so from 4 GiB on. The probes with one call of
more than 4 GiB (``test_digest_length_truncation.py``) do not show the first, because a module
may refuse such a call, and a client with much data sends it in parts.

One small buffer is sent again and again, so neither side needs much memory. How long this takes
depends on the module and the way to it. After two seconds the test ends the operation if all
the data would take too long. It is then a skip that says how fast the module was, but only if
the result is right for the data that were sent until then.
"""

from __future__ import annotations

import hashlib
import hmac
import time
from collections.abc import Callable, Iterator
from typing import Any, cast

import pytest

from pkcs11_check.classification import fail_as, xfail_as
from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.core.time_factor import stretched
from pkcs11_check.raw.recipes import destroy_quietly, digest_multipart, sign_multipart
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name
from pkcs11_check.raw.types_std import (
    CKA_SIGN,
    CKA_TOKEN,
    CKK_GENERIC_SECRET,
    CKM_SHA256,
    CKM_SHA256_HMAC,
    CKM_SHA512,
    CKM_SHA_1,
    CKR_ARGUMENTS_BAD,
    CKR_DATA_LEN_RANGE,
)
from pkcs11_check.testcases._error_tuples import NO_ROOM_RVS
from pkcs11_check.testcases._generated_key import secret_key_for_mechanism
from pkcs11_check.testcases._probes.runner import default_probe_timeout

pytestmark = [pytest.mark.security]

#: Bytes in one call, all multiples of 256. Many tokens take only a few kilobytes at once.
_PART_SIZES = (1 << 16, 1 << 12, 1 << 8)
_MIB = 1 << 20
#: Just over 2**32 bits and just over 2**32 bytes.
_OVER_32_BITS = 512 * _MIB + _PART_SIZES[0]
_OVER_32_BITS_OF_BYTES = 4096 * _MIB + _PART_SIZES[0]

#: So long the speed is measured, and so long all the data may take.
_MEASURED_S = stretched(2.0)
_LIMIT_S = stretched(20.0)

_TOO_LONG = (CKR_DATA_LEN_RANGE, *NO_ROOM_RVS)
#: The same after equal calls that the module accepted: only the length of all the data differs.
_TOO_LONG_IN_ALL = (*_TOO_LONG, CKR_ARGUMENTS_BAD)

_DIGESTS = (
    ("SHA256", CKM_SHA256, hashlib.sha256),
    ("SHA_1", CKM_SHA_1, hashlib.sha1),
    ("SHA512", CKM_SHA512, hashlib.sha512),
)


class _Parts:
    """The same data again and again, up to ``total`` bytes or until that takes too long."""

    def __init__(self, total: int, size: int) -> None:
        self.total = total
        self.data = bytes(range(256)) * (size // 256)
        #: The bytes that the module got, with the part that it has now.
        self.sent = 0
        #: Why it did not get all of them.
        self.too_slow = ""

    def __iter__(self) -> Iterator[bytes]:
        limit = min(_LIMIT_S, default_probe_timeout() / 3)
        begun = time.monotonic()
        while self.sent < self.total:
            used = time.monotonic() - begun
            whole = used * self.total / self.sent if self.sent else 0.0
            if used > _MEASURED_S and whole > limit:
                self.too_slow = (
                    f"{self.sent / used / _MIB:.2g} MiB/s, so {self.total // _MIB} MiB would take "
                    f"about {whole:.0f} s (the limit is {limit:.0f} s)"
                )
                return
            self.sent += len(self.data)
            yield self.data


def _check(
    run: Callable[[list[bytes]], bytes], host: Callable[[], Any], total: int, name: str, update: str
) -> None:
    """Compare what ``run`` makes of ``total`` bytes in parts with the calculation of the host.

    ``update`` is the function that gets the parts, and ``host`` starts the same calculation.
    """
    for size in _PART_SIZES:
        parts = _Parts(total, size)
        try:
            # The recipe goes through them once, so they need not be in memory together.
            actual = run(cast("list[bytes]", parts))
        except CkrAssertionError as refused:
            _xfail_if_limit_in_all(refused, parts, name, update)
            too_long = refused.rv in _TOO_LONG and _called(refused) == update
            if not too_long or size == _PART_SIZES[-1]:
                raise
            note(
                f"{update} ({name}) refused {size} bytes in one call with {ckr_name(refused.rv)}, "
                "so this test used smaller parts",
                ComplianceLevel.STANDARD,
            )
            continue
        break
    expected = host()
    for _ in range(parts.sent // size):
        expected.update(parts.data)
    if actual != expected.digest():
        fail_as(
            "wrong_result",
            kind="crypto",
            label=f"{name} of much data in parts",
            operation=update,
            mechanism=name,
            actual=actual.hex(),
            expected=expected.hexdigest(),
            summary=(
                f"{name} of {parts.sent} bytes in equal parts is not the one of all the data. (A "
                "module that counts the bits in 32 bits is wrong from 512 MiB on, one that counts "
                "the bytes in 32 bits from 4 GiB on.)"
            ),
        )
    if parts.too_slow:
        pytest.skip(
            f"{update} ({name}) took {parts.too_slow}; the result for the first "
            f"{parts.sent} bytes is right"
        )


def _called(refused: CkrAssertionError) -> str | None:
    return refused.called or refused.operation


def _xfail_if_limit_in_all(
    refused: CkrAssertionError, parts: _Parts, name: str, update: str
) -> None:
    """A module may take only so much data in all, but it has to say so."""
    size = len(parts.data)
    function = _called(refused)
    if function == update:
        accepted = parts.sent - size
    elif function == update.replace("Update", "Final"):
        accepted = parts.sent
    else:
        return
    if refused.rv not in _TOO_LONG_IN_ALL or not accepted:
        return
    code = ckr_name(refused.rv)
    better = "" if refused.rv in _TOO_LONG else "; the code for that is CKR_DATA_LEN_RANGE"
    xfail_as(
        "not_operational",
        kind="lifecycle",
        label=f"{function}: {parts.total} bytes in parts",
        operation=function,
        mechanism=name,
        actual=refused.rv,
        summary=(
            f"{function} ({name}) returned {code} after {update} had accepted {accepted} bytes in "
            f"equal parts: the module has a limit on the length of all the data{better}"
        ),
    )


class TestMultipartTotalLength:
    """The length of all the data must not be cut to 32 bits."""

    @pytest.mark.parametrize(
        "total",
        [
            pytest.param(_OVER_32_BITS, id="512MiB"),
            pytest.param(_OVER_32_BITS_OF_BYTES, id="4GiB", marks=pytest.mark.slow),
        ],
    )
    def test_digest(self, p11_raw_session: Any, total: int) -> None:
        """A digest of more data than 32 bits can count must be that of all the data."""
        rs = p11_raw_session
        found = next((each for each in _DIGESTS if rs.has_mechanism(each[0])), None)
        if found is None:
            pytest.skip("none of CKM_SHA256, CKM_SHA_1, CKM_SHA512 is advertised")
        name, mechanism, host = found
        _check(
            lambda parts: digest_multipart(rs.raw, rs.sh, mechanism, parts),
            host,
            total,
            f"CKM_{name}",
            "C_DigestUpdate",
        )

    def test_hmac(self, p11_raw_session: Any) -> None:
        """HMAC-SHA256 has its own count in some modules."""
        rs = p11_raw_session
        if not rs.has_mechanism("SHA256_HMAC"):
            pytest.skip("CKM_SHA256_HMAC not advertised")
        attrs = {CKA_TOKEN: False, CKA_SIGN: True}
        key, value = secret_key_for_mechanism(
            rs, CKM_SHA256_HMAC, CKK_GENERIC_SECRET, bytes(range(32)), attrs
        )
        try:
            _check(
                lambda parts: sign_multipart(rs.raw, rs.sh, key, CKM_SHA256_HMAC, parts),
                lambda: hmac.new(value, digestmod=hashlib.sha256),
                _OVER_32_BITS,
                "CKM_SHA256_HMAC",
                "C_SignUpdate",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)
