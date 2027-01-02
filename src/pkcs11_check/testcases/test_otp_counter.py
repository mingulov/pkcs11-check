"""The counter of a HOTP key: each password has a new one, whoever asks.

PKCS#11 v3.2, 6.53.9.3: CKM_HOTP works with "the current internal counter, or a provided
counter". `test_otp` always provides one. Here the key counts for itself. RFC 4226, 7.4: "the
counter on the token is incremented every time a new HOTP is requested by the user", so the same
value twice is a password that is not for one time. Section 7.2 increments first and calculates
then, so a key with the counter 0 may begin with the value for 0 or for 1.

A token may have keys that want the counter from the caller, and then these tests skip.
"""

from __future__ import annotations

import sys
import threading
import time
from collections.abc import Iterator, Mapping, Sequence
from pathlib import Path
from typing import Any, NamedTuple

import pytest

from pkcs11_check.classification import fail_as, xfail_as
from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.core.time_factor import stretched
from pkcs11_check.raw.recipes import create_object, destroy_quietly, to_ubyte_buf
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name, expect_rv
from pkcs11_check.raw.types_std import (
    CK_OTP_COUNTER,
    CK_OTP_FORMAT_DECIMAL,
    CK_OTP_OUTPUT_LENGTH,
    CK_OTP_PARAM_IGNORED,
    CK_OTP_PARAM_MANDATORY,
    CK_OTP_PARAM_OPTIONAL,
    CK_ULONG,
    CKA_CLASS,
    CKA_KEY_TYPE,
    CKA_LABEL,
    CKA_OTP_COUNTER,
    CKA_OTP_COUNTER_REQUIREMENT,
    CKA_OTP_FORMAT,
    CKA_OTP_LENGTH,
    CKA_SIGN,
    CKA_TOKEN,
    CKA_VALUE,
    CKA_VERIFY,
    CKF_SIGN,
    CKF_VERIFY,
    CKK_HOTP,
    CKM_HOTP,
    CKO_OTP_KEY,
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_READ_ONLY,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OK,
    CKR_SIGNATURE_INVALID,
    CKR_SIGNATURE_LEN_RANGE,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases._another_process import result_of
from pkcs11_check.testcases._attempts import Attempts
from pkcs11_check.testcases._further_session import open_alongside
from pkcs11_check.testcases._hotp import (
    DISTINCT,
    RFC4226_KEY,
    counters_of,
    finish,
    password_in,
    rfc4226,
    sign,
    start,
)
from pkcs11_check.testcases._object_labels import new_object_label
from pkcs11_check.testcases._probes.otp_counter import passwords
from pkcs11_check.testcases._probes.runner import run_probe
from pkcs11_check.testcases._side_question import read_or_none
from pkcs11_check.testcases._subprocess_preamble import pin_from_config
from pkcs11_check.testcases.conftest import (
    assert_correct,
    classify_negative_rv,
    skip_if_token_write_protected,
    skip_refused,
    skip_unless_mechanism,
    skip_unless_mechanism_flag,
)

pytestmark = pytest.mark.full

_HOTP, _RFC = "CKM_HOTP", "RFC 4226 section 7.4"
#: A token need not take the attribute or the value in the template of a new key.
_OTHER_TEMPLATE = (
    CKR_ATTRIBUTE_READ_ONLY,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_TEMPLATE_INCONSISTENT,
)
#: Without a counter that it needs. C_Sign does not list the first code.
_NO_COUNTER_GIVEN = (CKR_MECHANISM_PARAM_INVALID, CKR_ARGUMENTS_BAD)
#: As many passwords as each of two processes makes while the other one does.
_TOGETHER = 100


class _Key(NamedTuple):
    handle: int
    #: Whether the token took the counter 0. Otherwise it began where it wanted.
    from_zero: bool


def _create(rs: Any, attrs: Mapping[Any, Any]) -> int | None:
    """The key of RFC 4226 with these attributes, or None if a token need not take them."""
    plain: dict[Any, Any] = {
        CKA_CLASS: CKO_OTP_KEY,
        CKA_KEY_TYPE: CKK_HOTP,
        CKA_TOKEN: False,
        CKA_VALUE: RFC4226_KEY,
    }
    try:
        return create_object(rs.raw, rs.sh, {**plain, **attrs})
    except CkrAssertionError as exc:
        if exc.rv in _OTHER_TEMPLATE:
            return None
        raise


def _number(rs: Any, key: int, attribute: int) -> int | None:
    """What the key says, or None: it need not have these attributes."""
    told = read_or_none(rs.raw, rs.sh, key, attribute)
    return None if told is None else int.from_bytes(told, sys.byteorder)


def _key_that_counts(rs: Any, more: Mapping[Any, Any] | None = None) -> _Key:
    """A key that signs without a counter of the caller, or a skip."""
    skip_unless_mechanism(rs, "HOTP")
    skip_unless_mechanism_flag(rs, CKM_HOTP, int(CKF_SIGN))
    attrs = {CKA_SIGN: True, **(more or {})}
    counter = {CKA_OTP_COUNTER: bytes(8)}
    for given in (
        {**counter, CKA_OTP_COUNTER_REQUIREMENT: CK_OTP_PARAM_OPTIONAL},
        {**counter, CKA_OTP_COUNTER_REQUIREMENT: CK_OTP_PARAM_IGNORED},
        counter,
        {},
    ):
        key = _create(rs, {**attrs, **given})
        if key is None:
            continue
        needs = _number(rs, key, CKA_OTP_COUNTER_REQUIREMENT)
        rv = start(rs.raw, rs.sh, key, [], "C_SignInit")
        if rv == CKR_OK:
            finish(rs.raw, rs.sh)  # ends the operation, and uses one password
            destroy_quietly(rs.raw, rs.sh, key)
            key = _create(rs, {**attrs, **given})
            assert key is not None, "the same template was accepted a moment ago"
            return _Key(key, from_zero=bool(given))
        destroy_quietly(rs.raw, rs.sh, key)
        if needs in (CK_OTP_PARAM_OPTIONAL, CK_OTP_PARAM_IGNORED) or rv not in _NO_COUNTER_GIVEN:
            expect_rv(rv, CKR_OK, operation="C_SignInit", context="a HOTP key with its own counter")
    pytest.skip("the HOTP keys of this token want the counter from the caller")


@pytest.fixture
def counting(p11_raw_session: Any) -> Iterator[_Key]:
    rs = p11_raw_session
    key = _key_that_counts(rs)
    try:
        yield key
    finally:
        destroy_quietly(rs.raw, rs.sh, key.handle)


def _next(rs: Any, key: _Key, session: int | None = None) -> bytes:
    function, rv, value = sign(rs.raw, session or rs.sh, key.handle)
    expect_rv(rv, CKR_OK, operation=function, context="a password without a given counter")
    return _readable(value)


def _readable(value: bytes | None) -> bytes:
    if value is None:
        pytest.skip("no password is to be found in the output of C_Sign, which `test_otp` judges")
    return value


def _counters(key: _Key, values: Sequence[bytes], where: str) -> list[int]:
    """The counter of each value, all different, or a failure."""

    def wrong(summary: str) -> None:
        fail_as(
            "wrong_result",
            kind="crypto",
            label=f"{_HOTP}: passwords {where}",
            operation="C_Sign",
            mechanism=_HOTP,
            spec_ref=_RFC,
            summary=f"{_HOTP}: {summary}",
        )

    found = counters_of(values)
    unknown = [value.decode("ascii", "replace") for value, c in zip(values, found) if c is None]
    counters = [counter for counter in found if counter is not None]
    twice = sorted({counter for counter in counters if counters.count(counter) > 1})
    if twice:
        wrong(f"{where} the same one-time password came again, for the counters {twice[:5]}")
    if unknown:
        if not key.from_zero:
            pytest.skip("the token did not take the counter 0, and where it began is not known")
        wrong(
            f"{where} C_Sign gave {unknown[0]}, which is the value of RFC 4226 for no counter "
            f"below {DISTINCT}, but the key began with 0"
        )
    if key.from_zero and min(counters) > 1:
        wrong(f"{where} the first password was for the counter {min(counters)} and not for 0 or 1")
    return counters


def _in_order(counters: Sequence[int], where: str) -> None:
    """Each one is for a later counter. The standard does not forbid to leave some out."""
    if list(counters) != sorted(counters):
        fail_as(
            "wrong_result",
            kind="crypto",
            label=f"{_HOTP}: order of the passwords {where}",
            operation="C_Sign",
            mechanism=_HOTP,
            spec_ref=_RFC,
            summary=f"{_HOTP}: {where} the counters of the passwords were {list(counters)[:8]}, "
            "so the counter went back",
        )
    if counters[-1] - counters[0] >= len(counters):
        note(
            f"{_HOTP}: {where} the counters of the passwords were {list(counters)[:8]}, so some "
            "are lost. A server finds the next one only in a window",
            ComplianceLevel.STANDARD,
            reference=_RFC,
        )


class TestCounterOfTheKey:
    def test_each_password_has_a_new_counter(self, p11_raw_session: Any, counting: _Key) -> None:
        rs, where = p11_raw_session, "in one session"
        before = read_or_none(rs.raw, rs.sh, counting.handle, CKA_OTP_COUNTER)
        counters = _counters(counting, [_next(rs, counting) for _ in range(4)], where)
        _in_order(counters, where)
        after = read_or_none(rs.raw, rs.sh, counting.handle, CKA_OTP_COUNTER)
        if not before or not after:
            pytest.skip("the passwords are right, but the token does not show CKA_OTP_COUNTER")
        # The last one that was used, or the next one, also if the token leaves some out.
        step = counters[-1] - counters[-2]
        right = [(counters[-1] + more).to_bytes(8, "big") for more in range(step + 1)]
        if after not in right:
            fail_as(
                "self_contradiction" if after == before else "wrong_result",
                kind="metadata",
                label="CKA_OTP_COUNTER after C_Sign",
                operation="C_GetAttributeValue",
                mechanism=_HOTP,
                spec_ref="PKCS#11 v3.2 section 6.53.9.1",
                expected=[each.hex() for each in right],
                actual=after.hex(),
                summary=f"CKA_OTP_COUNTER is {after.hex()} after a password for the counter "
                f"{counters[-1]}" + (", as it was before the first one" if after == before else ""),
            )

    def test_two_sessions_have_one_counter(self, p11_raw_session: Any, counting: _Key) -> None:
        """Both start before one of them signs, so a counter that is read at the start shows."""
        rs, values = p11_raw_session, []
        second = open_alongside(rs)
        try:
            values.append(_next(rs, counting))
            values.append(_next(rs, counting, second))
            for data in (None, to_ubyte_buf(bytes(1))):  # some refuse NULL, see `_hotp.sign`
                for session in (rs.sh, second):
                    rv = start(rs.raw, session, counting.handle, [], "C_SignInit")
                    expect_rv(rv, CKR_OK, operation="C_SignInit")
                ends = [finish(rs.raw, session, data) for session in (second, rs.sh)]
                if all(rv != CKR_ARGUMENTS_BAD for rv, _ in ends):
                    break
            for rv, output in ends:
                expect_rv(rv, CKR_OK, operation="C_Sign")
                values.append(_readable(password_in(output)))
            values.append(_next(rs, counting))
        finally:
            rs.raw.C_CloseSession(second)
        _counters(counting, values, "in two sessions")

    def test_two_processes_have_one_counter(
        self, p11_raw_session: Any, p11_config: Any, tmp_path: Path
    ) -> None:
        """A key on the token: the other process begins after this one, and both go on together.

        A last process begins when the others have made theirs. It sees what is on the token.
        """
        rs = p11_raw_session
        skip_if_token_write_protected(rs.raw, rs.slot_id)
        label = new_object_label()
        key = _key_that_counts(rs, {CKA_TOKEN: True, CKA_LABEL: label.encode()})
        ours: dict[str, Any] = {"values": [], "refused": None}

        def other(count: int, meet_in: str = "") -> dict[str, Any]:
            params = {
                "module_path": str(p11_config.module),
                "slot_id": p11_config.slot,
                "label": label,
                "count": count,
                "meet_in": meet_in,
            }
            child = run_probe(
                "otp_counter",
                params,
                pin=pin_from_config(p11_config),
                interface=getattr(p11_config, "interface", "auto"),
            )
            done = result_of(child, "a HOTP key in another process")
            if done["found"] != 1:
                pytest.skip("another process does not find the key, so it is for this one only")
            return done

        def sign_when_it_is_ready() -> None:
            until = time.monotonic() + stretched(60.0)
            while not (tmp_path / "ready").exists():
                if time.monotonic() > until or ended.is_set():
                    return
                time.sleep(0.0001)
            (tmp_path / "go").touch()
            ours.update(passwords(rs.raw, rs.sh, key.handle, _TOGETHER))

        ended = threading.Event()
        try:
            first = [_next(rs, key) for _ in range(3)]
            # This thread calls nothing of the module until the other one is done.
            here = threading.Thread(target=sign_when_it_is_ready)
            here.start()
            try:
                theirs = other(_TOGETHER, str(tmp_path))
            finally:
                ended.set()
                here.join()
            last = other(2)
        finally:
            destroy_quietly(rs.raw, rs.sh, key.handle)
        others = [[each.encode() for each in done["values"]] for done in (ours, theirs, last)]
        counters = _counters(
            key, [*first, *(v for each in others for v in each)], "in two processes"
        )
        if last["values"]:
            new = len(last["values"])
            _in_order([max(counters[:-new]), *counters[-new:]], "after the end of a process")
        refused = [done["refused"] for done in (ours, theirs, last) if done["refused"]]
        with Attempts() as attempts:
            for function, rv in refused:
                with attempts.one():
                    skip_refused(
                        rv,
                        "the passwords are right, but the token refused some of them while two "
                        f"processes used it: {ckr_name(rv)}",
                        label="one-time passwords in two processes at the same time",
                        operation=function,
                        mechanism=_HOTP,
                    )


def _plain_key(rs: Any, flag: Any, attrs: Mapping[Any, Any]) -> int | None:
    skip_unless_mechanism(rs, "HOTP")
    skip_unless_mechanism_flag(rs, CKM_HOTP, int(flag))
    return _create(rs, attrs)


def _judge_length(value: bytes, digits: int, *, ignores: bool, what: str) -> None:
    """The value for the counter 1 that was given, or a first one of a key that ignores it."""
    first = rfc4226(0, digits)
    assert_correct(
        actual=value,
        expected=first if ignores and value == first else rfc4226(1, digits),
        label=f"{_HOTP}: value with {what} {digits}",
        operation="C_Sign",
        mechanism=_HOTP,
    )


def _ignores(rs: Any, key: int) -> bool:
    return bool(_number(rs, key, CKA_OTP_COUNTER_REQUIREMENT) == CK_OTP_PARAM_IGNORED)


def _with_counter(counter: int) -> tuple[int, bytes]:
    return int(CK_OTP_COUNTER), counter.to_bytes(8, "big")


class TestWhatTheKeyAsksFor:
    def test_a_mandatory_counter_is_asked_for(self, p11_raw_session: Any) -> None:
        """6.53.5: CK_OTP_PARAM_MANDATORY is "A counter value must be supplied"."""
        rs, need = p11_raw_session, CKA_OTP_COUNTER_REQUIREMENT
        attrs = {CKA_SIGN: True, CKA_OTP_COUNTER: bytes(8), need: CK_OTP_PARAM_MANDATORY}
        key = _plain_key(rs, CKF_SIGN, attrs)
        if key is None:
            pytest.skip("the token takes no HOTP key with CKA_OTP_COUNTER_REQUIREMENT")
        try:
            if _number(rs, key, need) != CK_OTP_PARAM_MANDATORY:
                pytest.skip("the key does not say that it needs a counter")
            function, rv, _ = sign(rs.raw, rs.sh, key, [_with_counter(1)])
            expect_rv(rv, CKR_OK, operation=function, context="with the counter")
            function, rv, _ = sign(rs.raw, rs.sh, key)
        finally:
            destroy_quietly(rs.raw, rs.sh, key)
        label = "a HOTP key with a mandatory counter, and none given"
        if rv == CKR_OK:
            # The caller broke the rule, and the password is one of the key all the same.
            xfail_as(
                "honest_deviation",
                kind="metadata",
                label=label,
                operation=function,
                mechanism=_HOTP,
                expected=_NO_COUNTER_GIVEN,
                actual=rv,
                spec_ref="PKCS#11 v3.2 section 6.53.7.1",
                summary=f"{label}: C_Sign gave a password, but the key says that a counter must "
                "be supplied",
            )
        classify_negative_rv(
            rv, _NO_COUNTER_GIVEN, label=label, operation=function, mechanism=_HOTP
        )

    @pytest.mark.parametrize("digits", [6, 7, 8])
    def test_the_length_of_the_key_is_used(self, p11_raw_session: Any, digits: int) -> None:
        """6.53.5: CKA_OTP_LENGTH is the "Default length of OTP values" of the key."""
        rs = p11_raw_session
        attrs = {CKA_SIGN: True, CKA_OTP_FORMAT: CK_OTP_FORMAT_DECIMAL, CKA_OTP_LENGTH: digits}
        key = _plain_key(rs, CKF_SIGN, attrs)
        if key is None:
            pytest.skip(f"the token takes no HOTP key with CKA_OTP_LENGTH {digits}")
        try:
            ignores = _ignores(rs, key)
            function, rv, value = sign(rs.raw, rs.sh, key, [_with_counter(1)])
            expect_rv(rv, CKR_OK, operation=function, context=f"a key for {digits} digits")
        finally:
            destroy_quietly(rs.raw, rs.sh, key)
        _judge_length(_readable(value), digits, ignores=ignores, what="CKA_OTP_LENGTH")

    def test_the_length_of_the_call_goes_first(self, p11_raw_session: Any) -> None:
        """CK_OTP_OUTPUT_LENGTH: "Desired output length (overrides any default value)"."""
        rs = p11_raw_session
        key = _plain_key(rs, CKF_SIGN, {CKA_SIGN: True})
        if key is None:
            pytest.skip("the token takes no HOTP key")
        try:
            digits = 8 if (_number(rs, key, CKA_OTP_LENGTH) or 6) != 8 else 6
            ignores = _ignores(rs, key)
            given = [_with_counter(1), (int(CK_OTP_OUTPUT_LENGTH), bytes(CK_ULONG(digits)))]
            function, rv, value = sign(rs.raw, rs.sh, key, given)
        finally:
            destroy_quietly(rs.raw, rs.sh, key)
        if rv in _NO_COUNTER_GIVEN:
            pytest.skip(f"the token does not take CK_OTP_OUTPUT_LENGTH {digits}: {ckr_name(rv)}")
        expect_rv(rv, CKR_OK, operation=function, context=f"CK_OTP_OUTPUT_LENGTH {digits}")
        what = "CK_OTP_OUTPUT_LENGTH"
        _judge_length(_readable(value), digits, ignores=ignores, what=what)

    def test_verify_without_a_counter(self, p11_raw_session: Any) -> None:
        """6.53.9.3: for verify operations the counter "must be provided ... to C_VerifyInit".

        The same section also names "the current internal counter" for the verification. So a
        module may take the call, but it must not accept a password that is none.
        """
        rs = p11_raw_session
        key = _plain_key(rs, CKF_VERIFY, {CKA_VERIFY: True})
        if key is None:
            pytest.skip("the token takes no HOTP key")
        try:
            rv = start(rs.raw, rs.sh, key, [_with_counter(1)], "C_VerifyInit")
            expect_rv(rv, CKR_OK, operation="C_VerifyInit", context="with the counter")
            right = to_ubyte_buf(rfc4226(1, int(_number(rs, key, CKA_OTP_LENGTH) or 6)))
            rs.raw.C_Verify(rs.sh, None, 0, right, len(right))  # `test_otp` judges it
            function = "C_VerifyInit"
            rv = start(rs.raw, rs.sh, key, [], function)
            if taken := rv == CKR_OK:
                right[-1] ^= 1  # no value of the first counters, see `test_otp`
                function = "C_Verify"
                rv = int(rs.raw.C_Verify(rs.sh, None, 0, right, len(right)))
        finally:
            destroy_quietly(rs.raw, rs.sh, key)
        if taken:
            note(
                "C_VerifyInit (CKM_HOTP) takes a call without CK_OTP_COUNTER",
                ComplianceLevel.EXTENDED,
                reference="PKCS#11 v3.2 section 6.53.9.3",
            )
        classify_negative_rv(
            rv,
            (*_NO_COUNTER_GIVEN, *((CKR_SIGNATURE_INVALID, CKR_SIGNATURE_LEN_RANGE) * taken)),
            label=f"{_HOTP}: a wrong password without a counter"
            if taken
            else f"{_HOTP}: C_VerifyInit without a counter",
            kind="crypto",
            operation=function,
            mechanism=_HOTP,
        )
