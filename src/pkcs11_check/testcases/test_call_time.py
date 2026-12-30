"""The time of a short call, and what is left after a time without calls.

A module may only pass the calls on, to a service or over a network. A small mistake there can
delay each call by a fixed time, and a service may forget an application that is quiet for a
minute. All results stay right in the first case, and no other test waits in the second one.
"""

from __future__ import annotations

import hashlib
from ctypes import byref
from math import ceil
from statistics import median
from time import perf_counter, sleep
from typing import Any

import pytest

from pkcs11_check.classification import fail_as
from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.core.time_factor import stretched
from pkcs11_check.raw.pack import mech_bytes
from pkcs11_check.raw.recipes import destroy_quietly, output_bytes, to_ubyte_buf
from pkcs11_check.raw.rv import ckr_name, expect_rv
from pkcs11_check.raw.types_std import (
    CK_ATTRIBUTE,
    CK_SESSION_INFO,
    CK_ULONG,
    CKA_CLASS,
    CKM_SHA256,
    CKR_OK,
)
from pkcs11_check.testcases._probes.runner import time_for_probes, time_limit_of_the_test
from pkcs11_check.testcases._usable_sizes import gen_aes_key

pytestmark = pytest.mark.key_is_a_means

_CALLS = 100
#: A module may need seconds for each call. Fewer calls are measured then.
_MOST_SECONDS = stretched(30.0)
#: What the calls before and after the wait may take: at least the seconds, and the time of so
#: many calls.
_SPARE_SECONDS, _SPARE_CALLS = stretched(30), 20
_PARTS = (b"before the wait ", b"after the wait")


def test_time_of_a_short_call(p11_public_raw_session: Any) -> None:
    """The median and the slowest of 100 calls of C_GetSessionInfo, to compare two runs."""
    rs = p11_public_raw_session
    times: list[float] = []
    left = time_for_probes()
    most = 1000 * (_MOST_SECONDS if left is None else min(_MOST_SECONDS, left / 4))
    while len(times) < _CALLS and (not times or sum(times) + times[-1] <= most):
        info = CK_SESSION_INFO()
        begun = perf_counter()
        rv = rs.raw.C_GetSessionInfo(rs.sh, byref(info))
        times.append((perf_counter() - begun) * 1000)
        expect_rv(rv, CKR_OK)
    note(
        f"{len(times)} calls of C_GetSessionInfo: median {median(times):.2f} ms, "
        f"slowest {max(times):.2f} ms",
        ComplianceLevel.EXTENDED,
    )


def _expect(what: str, function: str, rv: int, seconds: int) -> None:
    if rv != CKR_OK:
        fail_as(
            "self_contradiction",
            kind="lifecycle",
            label="idle time",
            operation=function,
            mechanism=None,
            inherit_mechanism=False,
            actual=int(rv),
            summary=f"after {seconds} s without a call, {function} returned {ckr_name(int(rv))}: "
            f"{what} is gone, and nothing had ended it",
        )


def test_nothing_is_lost_while_the_application_waits(p11_raw_session: Any, p11_config: Any) -> None:
    """The session, the login, a session object and an operation are there after the wait."""
    seconds = int(getattr(p11_config, "idle_seconds", 0))
    if not seconds:
        pytest.skip("waits only with the setting idle_seconds (P11TEST_IDLE_SECONDS)")
    limit = time_limit_of_the_test()

    def skip_without_time(spare: int) -> None:
        if limit is not None and seconds + spare > limit:
            pytest.skip(f"idle_seconds={seconds} needs --timeout {seconds + spare} or more")

    skip_without_time(_SPARE_SECONDS)
    rs = p11_raw_session
    raw, session = rs.raw, rs.sh
    before = CK_SESSION_INFO()
    begun = perf_counter()
    expect_rv(raw.C_GetSessionInfo(session, byref(before)), CKR_OK)
    skip_without_time(max(_SPARE_SECONDS, ceil(_SPARE_CALLS * (perf_counter() - begun))))
    key = gen_aes_key(raw, session, 128) if rs.has_mechanism("AES_KEY_GEN") else None
    wanted = (CK_ATTRIBUTE * 1)(CK_ATTRIBUTE(CKA_CLASS, None, 0))
    try:
        # Only what works before the wait says something after it.
        if key is not None:
            expect_rv(raw.C_GetAttributeValue(session, key, wanted, 1), CKR_OK)
        digests = rs.has_mechanism("SHA256")
        if digests:
            mechanism = mech_bytes(CKM_SHA256, b"")
            expect_rv(raw.C_DigestInit(session, mechanism.byref()), CKR_OK)
            part = to_ubyte_buf(_PARTS[0])
            expect_rv(raw.C_DigestUpdate(session, part, len(_PARTS[0])), CKR_OK)

        sleep(seconds)

        after = CK_SESSION_INFO()
        rv = raw.C_GetSessionInfo(session, byref(after))
        _expect("the session", "C_GetSessionInfo", rv, seconds)
        if after.state != before.state:
            fail_as(
                "wrong_result",
                kind="lifecycle",
                label="idle time",
                operation="C_GetSessionInfo",
                mechanism=None,
                inherit_mechanism=False,
                summary=f"after {seconds} s without a call, the session state is {after.state} "
                f"instead of {before.state}: the login is gone",
            )
        if key is not None:
            rv = raw.C_GetAttributeValue(session, key, wanted, 1)
            _expect("the session object", "C_GetAttributeValue", rv, seconds)
        if digests:
            part = to_ubyte_buf(_PARTS[1])
            rv = raw.C_DigestUpdate(session, part, len(_PARTS[1]))
            _expect("the operation", "C_DigestUpdate", rv, seconds)
            out, size = to_ubyte_buf(bytes(32)), CK_ULONG(32)
            rv = raw.C_DigestFinal(session, out, byref(size))
            _expect("the operation", "C_DigestFinal", rv, seconds)
            if (
                output_bytes("C_DigestFinal", out, size.value)
                != hashlib.sha256(b"".join(_PARTS)).digest()
            ):
                fail_as(
                    "wrong_result",
                    kind="crypto",
                    label="idle time",
                    operation="C_DigestFinal",
                    mechanism="CKM_SHA256",
                    summary=f"a digest that waited for {seconds} s is not that of its data",
                )
    finally:
        if key is not None:
            destroy_quietly(raw, session, key)
