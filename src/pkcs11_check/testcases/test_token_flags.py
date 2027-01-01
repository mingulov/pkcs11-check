"""Token info and flags validation tests.

Verifies CK_TOKEN_INFO fields are consistent and sensible.
From OASIS PKCS#11 specification - token info requirements.
"""

from __future__ import annotations

from ctypes import byref
from typing import Any

import pytest

from pkcs11_check.classification import classify, fail_as
from pkcs11_check.raw.bootstrap import get_slot_ids
from pkcs11_check.raw.recipes import generate_random, get_slot_info
from pkcs11_check.raw.rng_evidence import observe_rng_flag
from pkcs11_check.raw.rv import (
    CkrAssertionError,
    expect_rv,
    is_standard_ckr,
    is_vendor_defined_ckr,
)
from pkcs11_check.raw.types_std import (
    CK_INFO,
    CK_SLOT_INFO,
    CK_TOKEN_INFO,
    CK_UNAVAILABLE_INFORMATION,
    CK_UNAVAILABLE_INFORMATION_32,
    CKF_CLOCK_ON_TOKEN,
    CKF_TOKEN_INITIALIZED,
    CKF_TOKEN_PRESENT,
    CKF_USER_PIN_FINAL_TRY,
    CKF_USER_PIN_INITIALIZED,
    CKF_USER_PIN_LOCKED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_OK,
    CKR_RANDOM_NO_RNG,
)
from pkcs11_check.testcases._clock_time import fail_unless_time
from pkcs11_check.testcases._further_session import open_alongside
from pkcs11_check.testcases._interface_version import is_older_version
from pkcs11_check.testcases.conftest import xfail_unproved_rng_capability

pytestmark = pytest.mark.access


def _check_text(info: Any, field: str, *, operation: str, may_end_with_nul: bool = False) -> None:
    """The text in a field of fixed size "MUST be padded with the blank character".

    A zero byte in the token structure is never right ("MUST NOT be null-terminated"). For the
    others that is only a "should", so one zero byte before the blanks or at the very end, as
    ``snprintf`` writes it, is allowed. A client that removes the blanks finds the token by this
    text and does not expect other bytes in it.
    """
    value = bytes(getattr(info, field))
    if may_end_with_nul:
        value = value.replace(b"\0", b" ", 1)
    if b"\0" not in value:
        return
    name = f"{type(info).__name__}.{field}"
    fail_as(
        "wrong_result",
        kind="metadata",
        label=name,
        operation=operation,
        inherit_mechanism=False,
        summary=f"{operation}: {name} has a zero byte at position {value.index(0)}. The text has "
        "to be filled up with blanks",
    )


class TestTokenInfo:
    """Validate CK_TOKEN_INFO fields."""

    def _get_token_info(self, rs: Any) -> CK_TOKEN_INFO:
        info = CK_TOKEN_INFO()
        rv = rs.raw.C_GetTokenInfo(rs.slot_id, byref(info))
        expect_rv(rv, CKR_OK)
        return info

    def test_token_has_label(self, p11_raw_session: Any) -> None:
        """The label is text, filled up with blanks."""
        _check_text(self._get_token_info(p11_raw_session), "label", operation="C_GetTokenInfo")

    def test_token_has_manufacturer(self, p11_raw_session: Any) -> None:
        """The manufacturer ID is text, filled up with blanks."""
        _check_text(
            self._get_token_info(p11_raw_session), "manufacturerID", operation="C_GetTokenInfo"
        )

    def test_token_has_model(self, p11_raw_session: Any) -> None:
        """The model is text, filled up with blanks."""
        _check_text(self._get_token_info(p11_raw_session), "model", operation="C_GetTokenInfo")

    def test_token_has_serial(self, p11_raw_session: Any) -> None:
        """The serial number is text, filled up with blanks."""
        _check_text(
            self._get_token_info(p11_raw_session), "serialNumber", operation="C_GetTokenInfo"
        )

    def test_token_hardware_version_is_valid(self, p11_raw_session: Any) -> None:
        """CK_TOKEN_INFO.hardwareVersion fields must be readable CK_BYTE values."""
        info = self._get_token_info(p11_raw_session)
        major = info.hardwareVersion.major
        minor = info.hardwareVersion.minor
        assert (major, minor) != (0xFF, 0xFF), (
            f"hardware_version {major}.{minor} looks like uninitialized memory"
        )

    def test_token_firmware_version_is_valid(self, p11_raw_session: Any) -> None:
        """CK_TOKEN_INFO.firmwareVersion fields must be readable CK_BYTE values."""
        info = self._get_token_info(p11_raw_session)
        major = info.firmwareVersion.major
        minor = info.firmwareVersion.minor
        assert (major, minor) != (0xFF, 0xFF), (
            f"firmware_version {major}.{minor} looks like uninitialized memory"
        )

    def test_token_clock(self, p11_raw_session: Any) -> None:
        """A token with CKF_CLOCK_ON_TOKEN gives a time. Without the flag the field says nothing."""
        info = self._get_token_info(p11_raw_session)
        if not info.flags & CKF_CLOCK_ON_TOKEN:
            pytest.skip("the token has no clock (CKF_CLOCK_ON_TOKEN is not set)")
        fail_unless_time(
            bytes(info.utcTime), label="CK_TOKEN_INFO.utcTime", operation="C_GetTokenInfo"
        )

    def test_open_session_is_counted(self, p11_raw_session: Any) -> None:
        """ulSessionCount counts the sessions of this application, so also the one of this test."""
        info = self._get_token_info(p11_raw_session)
        total, writable = int(info.ulSessionCount), int(info.ulRwSessionCount)
        unknown = (int(CK_UNAVAILABLE_INFORMATION), int(CK_UNAVAILABLE_INFORMATION_32))
        if total in unknown:
            pytest.skip("the module does not tell the number of open sessions")
        if total == 0 or (writable not in unknown and writable > total):
            fail_as(
                "wrong_result",
                kind="metadata",
                label="CK_TOKEN_INFO.ulSessionCount",
                operation="C_GetTokenInfo",
                inherit_mechanism=False,
                summary=f"C_GetTokenInfo reports {total} open sessions, {writable} of them "
                "read/write, while the session of this test is open",
            )

    def test_session_count_follows_the_sessions(self, p11_raw_session: Any) -> None:
        """Both numbers go up by one with a further read/write session, and down after it."""
        rs = p11_raw_session

        def numbers() -> tuple[int, int]:
            info = self._get_token_info(rs)
            return int(info.ulSessionCount), int(info.ulRwSessionCount)

        before = numbers()
        known = [
            each not in (int(CK_UNAVAILABLE_INFORMATION), int(CK_UNAVAILABLE_INFORMATION_32))
            for each in before
        ]
        if not any(known):
            pytest.skip("the module does not tell the number of open sessions")
        further = open_alongside(rs)
        try:
            during = numbers()
        finally:
            expect_rv(rs.raw.C_CloseSession(further), CKR_OK, context="C_CloseSession")
        seen = before, during, numbers()
        for name, told, (first, second, third) in zip(
            ("ulSessionCount", "ulRwSessionCount"), known, zip(*seen, strict=True), strict=True
        ):
            if told and (second, third) != (first + 1, first):
                fail_as(
                    "wrong_result",
                    kind="metadata",
                    label=f"CK_TOKEN_INFO.{name}",
                    operation="C_GetTokenInfo",
                    inherit_mechanism=False,
                    summary=f"C_GetTokenInfo: {name} is {first}, then {second} with one more "
                    f"read/write session, and {third} after that one was closed",
                )


class TestTokenFlags:
    """Validate token flags are consistent with behavior."""

    def test_rng_flag_matches_capability(self, p11_raw_session: Any) -> None:
        """CKF_RNG must agree with C_GenerateRandom behavior."""
        rs = p11_raw_session
        flag = observe_rng_flag(rs.raw, rs.slot_id)
        expect_rv(flag.return_codes[-1], CKR_OK, operation="C_GetTokenInfo")

        try:
            data = generate_random(rs.raw, rs.sh, 32)
        except CkrAssertionError as exc:
            if flag.advertised is True:
                reason = (
                    "not_operational"
                    if is_standard_ckr(exc.rv) or is_vendor_defined_ckr(exc.rv)
                    else "self_contradiction"
                )
                classify(
                    reason,
                    kind="metadata",
                    label="CKF_RNG",
                    operation="C_GenerateRandom",
                    actual=exc.rv,
                    summary=(
                        f"CKF_RNG is set but C_GenerateRandom refused a positive operation: {exc}"
                    ),
                )
            if exc.rv in (int(CKR_RANDOM_NO_RNG), int(CKR_FUNCTION_NOT_SUPPORTED)):
                if flag.advertised is None:
                    xfail_unproved_rng_capability(exc.rv)
                return
            raise

        assert len(data) == 32
        if flag.advertised is None:
            xfail_unproved_rng_capability(int(CKR_OK))
        if flag.advertised is False:
            classify(
                "self_contradiction",
                kind="metadata",
                label="CKF_RNG",
                operation="C_GenerateRandom",
                actual=CKR_OK,
                summary="C_GenerateRandom succeeded but CKF_RNG is not set",
            )

    def test_token_initialized(self, p11_raw_session: Any) -> None:
        """Token should report as initialized (we initialized it in setup)."""
        rs = p11_raw_session
        info = CK_TOKEN_INFO()
        rv = rs.raw.C_GetTokenInfo(rs.slot_id, byref(info))
        expect_rv(rv, CKR_OK)
        flags = info.flags
        assert isinstance(flags, int)

    def test_token_initialized_flag_set(self, p11_raw_session: Any) -> None:
        """CKF_TOKEN_INITIALIZED must be set on an initialized token."""
        rs = p11_raw_session
        info = CK_TOKEN_INFO()
        rv = rs.raw.C_GetTokenInfo(rs.slot_id, byref(info))
        expect_rv(rv, CKR_OK)
        assert info.flags & CKF_TOKEN_INITIALIZED, (
            f"CKF_TOKEN_INITIALIZED must be set on initialized token; flags=0x{info.flags:08x}"
        )

    def test_user_pin_initialized_flag(self, p11_raw_session: Any, p11_config: Any) -> None:
        """CKF_USER_PIN_INITIALIZED must be set when a PIN was configured.

        PKCS#11 spec: CKF_USER_PIN_INITIALIZED is set after the user PIN has
        been initialized via C_InitPIN or C_SetPIN.

        Some modules do not set CKF_USER_PIN_INITIALIZED even when a PIN is
        configured, because the slot is reported as not requiring a user PIN.
        """
        rs = p11_raw_session
        if p11_config.pin is None:
            pytest.skip("No PIN configured -- CKF_USER_PIN_INITIALIZED check requires a PIN")
        info = CK_TOKEN_INFO()
        rv = rs.raw.C_GetTokenInfo(rs.slot_id, byref(info))
        expect_rv(rv, CKR_OK)
        if not (info.flags & CKF_USER_PIN_INITIALIZED):
            from pkcs11_check.compliance import ComplianceLevel, note

            note(
                f"CKF_USER_PIN_INITIALIZED not set on token with configured PIN; "
                f"flags=0x{info.flags:08x} -- "
                f"module may report this slot as not requiring a user PIN",
                ComplianceLevel.NOT_RECOMMENDED,
                reference="PKCS#11 spec CKF_USER_PIN_INITIALIZED",
            )
            classify(
                "honest_deviation",
                kind="metadata",
                label="CKF_USER_PIN_INITIALIZED",
                operation="C_GetTokenInfo",
                summary=(
                    f"Module does not set CKF_USER_PIN_INITIALIZED on this slot "
                    f"(flags=0x{info.flags:08x}) -- "
                    f"token does not report user PIN as initialized"
                ),
            )
        assert info.flags & CKF_USER_PIN_INITIALIZED, (
            f"CKF_USER_PIN_INITIALIZED must be set; flags=0x{info.flags:08x}"
        )

    def test_pin_locked_flags_not_both_set(self, p11_raw_session: Any) -> None:
        """CKF_USER_PIN_FINAL_TRY and CKF_USER_PIN_LOCKED must not both be set."""
        rs = p11_raw_session
        info = CK_TOKEN_INFO()
        rv = rs.raw.C_GetTokenInfo(rs.slot_id, byref(info))
        expect_rv(rv, CKR_OK)
        final_try = bool(info.flags & CKF_USER_PIN_FINAL_TRY)
        locked = bool(info.flags & CKF_USER_PIN_LOCKED)
        assert not (final_try and locked), (
            "CKF_USER_PIN_FINAL_TRY and CKF_USER_PIN_LOCKED cannot both be set simultaneously"
        )


class TestSlotInfo:
    """Validate slot info fields."""

    def test_slot_count(self, p11_raw_session: Any) -> None:
        """Module should report at least one slot."""
        rs = p11_raw_session
        slots = get_slot_ids(rs.raw, token_present=False)
        assert len(slots) >= 1

    def test_slots_with_tokens(self, p11_raw_session: Any) -> None:
        """At least one slot should have a token."""
        rs = p11_raw_session
        slots = get_slot_ids(rs.raw, token_present=True)
        assert len(slots) >= 1

    def test_slot_info_readable(self, p11_raw_session: Any) -> None:
        """All slots should have readable info."""
        rs = p11_raw_session
        for slot_id in get_slot_ids(rs.raw, token_present=True):
            get_slot_info(rs.raw, slot_id)

    def test_slot_text_is_padded_with_blanks(self, p11_raw_session: Any) -> None:
        """The description and the manufacturer ID are filled up with blanks."""
        info = CK_SLOT_INFO()
        rs = p11_raw_session
        expect_rv(rs.raw.C_GetSlotInfo(rs.slot_id, byref(info)), CKR_OK, context="C_GetSlotInfo")
        for field in ("slotDescription", "manufacturerID"):
            _check_text(info, field, operation="C_GetSlotInfo", may_end_with_nul=True)

    def test_slot_has_token_present_flag(self, p11_raw_session: Any) -> None:
        """Slots from get_slot_ids(token_present=True) must have CKF_TOKEN_PRESENT set."""
        rs = p11_raw_session
        for slot_id in get_slot_ids(rs.raw, token_present=True):
            info = get_slot_info(rs.raw, slot_id)
            assert info["flags"] & CKF_TOKEN_PRESENT, (
                f"Slot {slot_id} returned by token_present=True must have "
                f"CKF_TOKEN_PRESENT; flags=0x{info['flags']:08x}"
            )

    def test_slot_hardware_version_is_valid(self, p11_raw_session: Any) -> None:
        """CK_SLOT_INFO.hardwareVersion fields must be readable CK_BYTE values."""
        rs = p11_raw_session
        for slot_id in get_slot_ids(rs.raw, token_present=True):
            info = get_slot_info(rs.raw, slot_id)
            hw = info["hardware_version"]
            assert hw != (0xFF, 0xFF), (
                f"slot {slot_id} hardware_version looks like uninitialized memory"
            )

    def test_slot_firmware_version_is_valid(self, p11_raw_session: Any) -> None:
        """CK_SLOT_INFO.firmwareVersion fields must be readable CK_BYTE values."""
        rs = p11_raw_session
        for slot_id in get_slot_ids(rs.raw, token_present=True):
            info = get_slot_info(rs.raw, slot_id)
            fw = info["firmware_version"]
            assert fw != (0xFF, 0xFF), (
                f"slot {slot_id} firmware_version looks like uninitialized memory"
            )


class TestLibraryInfo:
    """Validate library info fields via C_GetInfo."""

    def test_library_text_is_padded_with_blanks(self, p11_raw_session: Any) -> None:
        """The manufacturer ID and the description are filled up with blanks."""
        info = CK_INFO()
        expect_rv(p11_raw_session.raw.C_GetInfo(byref(info)), CKR_OK, context="C_GetInfo")
        for field in ("manufacturerID", "libraryDescription"):
            _check_text(info, field, operation="C_GetInfo", may_end_with_nul=True)

    def test_cryptoki_version_at_least_240(self, p11_raw_session: Any) -> None:
        """C_GetInfo cryptokiVersion must be >= 2.40 per PKCS#11 baseline.

        This is the only test that judges an old version, also one of the function table.
        """
        rs = p11_raw_session
        info = CK_INFO()
        rv = rs.raw.C_GetInfo(byref(info))
        expect_rv(rv, CKR_OK)
        major = info.cryptokiVersion.major
        minor = info.cryptokiVersion.minor
        assert (major, minor) >= (2, 40), (
            f"cryptoki version {major}.{minor} is below the required 2.40 baseline"
        )
        table = rs.raw.interface_version
        assert not is_older_version(table), (
            f"function table version {table} is below the required 2.40 baseline"
        )
