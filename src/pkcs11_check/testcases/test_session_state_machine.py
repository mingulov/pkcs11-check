"""Session state machine verification tests.

Verifies PKCS#11 session state transitions per the OASIS spec
session-management functions - login states, session flags, concurrent
session behavior, and logout effects.

States:
  - Public session (R/O or R/W): no login, only public objects visible.
  - User Functions session (R/O or R/W): after C_Login(USER).
  - SO Functions session (R/W only): after C_Login(SO).
"""

from __future__ import annotations

import re
import sys
from ctypes import byref, c_ubyte
from typing import Any

import pytest
from _pytest.outcomes import Failed, XFailed

from pkcs11_check.classification import (
    Classification,
    classify,
    fail_as,
    get_records,
    raise_for_record,
    raise_strongest,
    record_as,
    xfail_as,
)
from pkcs11_check.raw.bootstrap import (
    close_session_quietly,
    logout_quietly,
    usual_flags,
)
from pkcs11_check.raw.bootstrap import (
    open_session as raw_open_session,
)
from pkcs11_check.raw.pack import attr_bytes, mech_simple, template_from_dict
from pkcs11_check.raw.recipes import (
    create_object as _raw_create_object,
)
from pkcs11_check.raw.recipes import (
    destroy_labeled,
    destroy_quietly,
    digest_single,
    find_objects,
    find_objects_if_offered,
    generate_random,
    get_session_info,
    read_attributes,
    to_ubyte_buf,
    told_attribute,
)
from pkcs11_check.raw.rv import (
    CkrAssertionError,
    ckr_name,
    expect_rv,
    gives_no_reason,
    is_standard_ckr,
    is_vendor_defined_ckr,
)
from pkcs11_check.raw.types_std import (
    CK_OBJECT_HANDLE,
    CK_SESSION_INFO,
    CK_ULONG,
    CK_UTF8CHAR,
    CKA_CLASS,
    CKA_LABEL,
    CKA_PRIVATE,
    CKA_TOKEN,
    CKA_VALUE,
    CKF_ENCRYPT,
    CKF_GENERATE,
    CKF_RW_SESSION,
    CKF_SERIAL_SESSION,
    CKK_AES,
    CKM_AES_KEY_GEN,
    CKM_SHA256,
    CKO_DATA,
    CKO_PRIVATE_KEY,
    CKO_SECRET_KEY,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_KEY_HANDLE_INVALID,
    CKR_OBJECT_HANDLE_INVALID,
    CKR_OK,
    CKR_RANDOM_NO_RNG,
    CKR_SESSION_CLOSED,
    CKR_SESSION_HANDLE_INVALID,
    CKR_SESSION_READ_ONLY,
    CKR_SESSION_READ_ONLY_EXISTS,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
    CKR_USER_ALREADY_LOGGED_IN,
    CKR_USER_ANOTHER_ALREADY_LOGGED_IN,
    CKR_USER_NOT_LOGGED_IN,
    CKR_USER_TYPE_INVALID,
    CKS_RO_PUBLIC_SESSION,
    CKS_RO_USER_FUNCTIONS,
    CKS_RW_PUBLIC_SESSION,
    CKU_SO,
    CKU_USER,
)
from pkcs11_check.testcases import _throwaway_token as throwaway
from pkcs11_check.testcases._asked_attributes import fail_if_other, fail_if_public
from pkcs11_check.testcases._attribute_values import (
    MISSING_ATTRIBUTE,
    attr_or_record,
    refusal_rv_for,
)
from pkcs11_check.testcases._block_cipher import block_cipher_or_skip
from pkcs11_check.testcases._copy_mutability import classify_rv_validity_or_none
from pkcs11_check.testcases._error_tuples import lists_refusal
from pkcs11_check.testcases._further_session import (
    check_probe_refusal,
    further_or_own_session,
    key_of_read_only_session,
    open_alongside,
    open_in_place,
    several_writers,
    writer_and_other,
    writer_then_other,
)
from pkcs11_check.testcases._generated_key import generated_instead
from pkcs11_check.testcases._host_digest import require_digest
from pkcs11_check.testcases._login_state import (
    fail_if_private_without_login,
    judge_logout,
    judge_second_login,
    log_out,
    logged_out,
    login_after_logout,
    logout_after_login,
    require_state,
    skip_if_open_to_all,
    skip_if_random_wants_a_login,
    used_without_login,
)
from pkcs11_check.testcases._object_labels import new_object_label
from pkcs11_check.testcases._own_objects import new_label
from pkcs11_check.testcases._probes import token_admin
from pkcs11_check.testcases._probes.runner import run_probe
from pkcs11_check.testcases._so_login import (
    NO_SO_PIN,
    guard_so_lockout,
    resolve_so_pin,
    skip_if_so_pin_rejected,
    so_session,
)
from pkcs11_check.testcases._subprocess_preamble import pin_from_config
from pkcs11_check.testcases._usable_sizes import AES, normal_size
from pkcs11_check.testcases._well_formed import (
    is_device_or_general_error,
    token_has_no_generator,
)
from pkcs11_check.testcases._wrong_refusal import fail_if_done, made_with_label
from pkcs11_check.testcases.conftest import (
    AES_KEYGEN_RUNTIME_REJECT_RVS,
    classify_lifecycle_effect,
    classify_negative_rv,
    classify_refusal,
    gen_aes_key_or_xfail,
    get_pin_bytes,
    is_refusal_without_a_reason,
    negative_rv_record,
    reject_or_classify,
    skip_refused,
    skip_unless_generate_random_supported,
    skip_unless_mechanism,
    skip_unless_mechanism_flag,
    xfail_if_known_ckr,
)
from pkcs11_check.testcases.security.conftest import assert_subprocess_no_crash

pytestmark = pytest.mark.access


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


_DATA_OBJECT_SETUP_REJECT_RVS = (
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
)


def _create_public_object(rs: Any, sh: int, label: str, *, token: bool) -> tuple[int, int]:
    """Create an object with CKA_PRIVATE=FALSE; return its handle and its class.

    A data object, or a generated key if the module does not take that.
    """
    common = {CKA_LABEL: label, CKA_TOKEN: token, CKA_PRIVATE: False}
    try:
        attrs: dict[Any, Any] = {CKA_CLASS: CKO_DATA, CKA_VALUE: b"public-data", **common}
        return _raw_create_object(rs.raw, sh, attrs), int(CKO_DATA)
    except AssertionError as exc:
        key = generated_instead(rs, exc, key_type=CKK_AES, size=16, attrs=common, session=sh)
        if key is not None:
            return key, int(CKO_SECRET_KEY)
        xfail_if_known_ckr(
            exc,
            _DATA_OBJECT_SETUP_REJECT_RVS,
            "session-state data object setup rejected by the provider",
        )
    raise


def _told_private(raw: Any, sh: int, handle: int) -> Any:
    """CKA_PRIVATE, or None if the module does not tell it."""
    try:
        return told_attribute(raw, sh, handle, CKA_PRIVATE)
    except CkrAssertionError as exc:
        if is_refusal_without_a_reason(exc.rv):
            raise
        return None


def _xfail_if_aes_setup_rv(rs: Any, rv: int, context: str) -> None:
    """Classify key-generation setup rejects returned directly as CK_RV."""
    if lists_refusal(rv, AES_KEYGEN_RUNTIME_REJECT_RVS):
        if not (rs.has_mechanism("AES_KEY_GEN") or is_device_or_general_error(rv)):
            pytest.skip(f"the token does not list CKM_AES_KEY_GEN and refused: {ckr_name(rv)}")
        classify(
            "not_operational",
            label=context,
            operation="C_GenerateKey",
            actual=rv,
            summary=f"{context}: {ckr_name(rv)}",
        )


def _login_user_raw(raw: Any, sh: int, pin_bytes: bytes | None) -> None:
    """Login as USER, tolerating already-logged-in at token level."""
    if pin_bytes is None:
        return
    pin_buf = (CK_UTF8CHAR * len(pin_bytes))(*pin_bytes)
    rv = raw.C_Login(sh, CKU_USER, pin_buf, len(pin_bytes))
    if rv not in (CKR_OK, CKR_USER_ALREADY_LOGGED_IN, CKR_USER_TYPE_INVALID):
        expect_rv(rv, CKR_OK)


def _logout_safe(raw: Any, sh: int) -> None:
    """Logout ignoring not-logged-in or closed-session errors."""
    logout_quietly(raw, sh)


def _cleanup_owned_token_object(
    raw: Any, sh: int, pin_bytes: bytes | None, tmpl: Any, label: str
) -> None:
    """Best-effort destroy of an owned private token object (P1).

    Token objects survive logout and session close, so a terminal
    verdict must not leak them. The object is reacquired by exact
    template -- relogging in first when it is invisible in the public
    state -- and everything found with its label is destroyed. A cleanup failure is
    noted on the primary exception when one is in flight and otherwise
    raised, so the primary finding is never masked and a leak is never
    silent.
    """
    pending = sys.exception()
    try:
        found = find_objects(raw, sh, tmpl)
        if not found:
            _login_user_raw(raw, sh, pin_bytes)
            found = find_objects(raw, sh, tmpl)
        destroy_labeled(raw, sh, found, label)
    except Exception as exc:  # cleanup must never mask the primary verdict
        if pending is None:
            raise
        pending.add_note(f"owned token cleanup also raised {type(exc).__name__}: {exc}")


# ---------------------------------------------------------------------------
# Login state transitions
# ---------------------------------------------------------------------------


class TestLoginStateTransitions:
    """Verify login state transitions per OASIS spec."""

    @pytest.mark.login_state
    def test_open_session_is_public(self, p11_raw_session: Any, p11_config: Any) -> None:
        """Newly opened session (no login) is in public state.

        Public state means private objects are not visible.
        """
        rs = p11_raw_session
        flags = CKF_SERIAL_SESSION | CKF_RW_SESSION
        test_sh = open_in_place(rs, flags, opener=raw_open_session)
        try:
            # F-008: login is token-wide and the fixture may hold one, so a
            # fresh handle does not imply public state. Settle to logged-out
            # first (safe: this fixture is function-scoped and its teardown
            # logout tolerates the logged-out state)...
            log_out(rs, test_sh)
            # ...and prove it with an explicit state observation.
            state = int(get_session_info(rs.raw, test_sh)["state"])
            if state not in (int(CKS_RO_PUBLIC_SESSION), int(CKS_RW_PUBLIC_SESSION)):
                skip_if_open_to_all(rs, f"the session state reads {state}")
                xfail_as(
                    "honest_deviation",
                    kind="lifecycle",
                    label="public session precondition",
                    detail={"session_state": state},
                    summary=(
                        "session still reports non-public state "
                        f"{state:#x} after settling logout; cannot probe "
                        "public-state visibility"
                    ),
                )
            # Without login, private objects should be invisible
            tmpl = template_from_dict({CKA_CLASS: CKO_PRIVATE_KEY, CKA_PRIVATE: True})
            found = find_objects(rs.raw, test_sh, tmpl)
            if found:
                skip_if_open_to_all(rs, "a search without a login finds private objects")
                fail_as(
                    "self_contradiction",
                    kind="lifecycle",
                    label="private objects visible in a public session",
                    summary=(
                        f"{len(found)} private key(s) visible in a session reporting public state"
                    ),
                )
        finally:
            close_session_quietly(rs.raw, test_sh)

    def test_login_user_enables_private_access(self, p11_raw_session: Any, p11_config: Any) -> None:
        """After C_Login(USER), private objects become accessible."""
        pin_bytes = get_pin_bytes(p11_config)
        if pin_bytes is None:
            pytest.skip("No PIN configured - cannot test USER login")
        rs = p11_raw_session
        flags = CKF_SERIAL_SESSION | CKF_RW_SESSION
        test_sh = open_in_place(rs, flags, opener=raw_open_session)
        try:
            with logged_out(rs, pin_bytes, sh=test_sh):
                login_after_logout(rs, test_sh, pin_bytes)
                # Generate a private-key object to confirm access
                key_h = gen_aes_key_or_xfail(
                    rs,
                    attrs={CKA_TOKEN: False, CKA_PRIVATE: True},
                    sh=test_sh,
                )
                assert key_h != 0
                destroy_quietly(rs.raw, test_sh, key_h)
        finally:
            close_session_quietly(rs.raw, test_sh)

    def test_logout_returns_to_public(self, p11_raw_session: Any, p11_config: Any) -> None:
        """After C_Logout, session returns to public state."""
        pin_bytes = get_pin_bytes(p11_config)
        if pin_bytes is None:
            pytest.skip("No PIN configured")
        rs = p11_raw_session
        flags = CKF_SERIAL_SESSION | CKF_RW_SESSION
        test_sh = open_in_place(rs, flags, opener=raw_open_session)
        key_h = 0
        # A label of its own: a run that failed may have left an object of this test.
        label = new_object_label()
        tmpl = template_from_dict({CKA_CLASS: CKO_SECRET_KEY, CKA_LABEL: label})
        try:
            _login_user_raw(rs.raw, test_sh, pin_bytes)

            # Create a private token object while logged in
            key_h = gen_aes_key_or_xfail(
                rs,
                attrs={
                    CKA_TOKEN: True,
                    CKA_PRIVATE: True,
                    CKA_LABEL: label,
                },
                sh=test_sh,
            )
            assert key_h != 0

            # Logout - should return to public state
            log_out(rs, test_sh)

            # Private objects should no longer be visible
            found = find_objects(rs.raw, test_sh, tmpl)
            fail_if_public(rs, test_sh, found, label)
            fail_if_private_without_login(rs, found)
        finally:
            if key_h:
                _cleanup_owned_token_object(rs.raw, test_sh, pin_bytes, tmpl, label)
            _logout_safe(rs.raw, test_sh)
            close_session_quietly(rs.raw, test_sh)

    def test_login_logout_login_cycle(self, p11_raw_session: Any, p11_config: Any) -> None:
        """Login -> logout -> login cycle works without error."""
        pin_bytes = get_pin_bytes(p11_config)
        if pin_bytes is None:
            pytest.skip("No PIN configured")
        rs = p11_raw_session
        flags = CKF_SERIAL_SESSION | CKF_RW_SESSION
        test_sh = open_in_place(rs, flags, opener=raw_open_session)
        try:
            with logged_out(rs, pin_bytes, sh=test_sh):
                login_after_logout(rs, test_sh, pin_bytes)
                logout_after_login(rs, test_sh)
                login_after_logout(rs, test_sh, pin_bytes)

                # Verify we are logged in by creating a private object
                key_h = gen_aes_key_or_xfail(
                    rs,
                    attrs={CKA_TOKEN: False, CKA_PRIVATE: True},
                    sh=test_sh,
                )
                assert key_h != 0
                destroy_quietly(rs.raw, test_sh, key_h)
        finally:
            close_session_quietly(rs.raw, test_sh)


# ---------------------------------------------------------------------------
# SO login state
# ---------------------------------------------------------------------------


class TestSOLoginState:
    """Verify SO login state transitions.

    SO login requires RW session and no USER logged in.
    SO state allows token management but not normal crypto on private keys.
    Marked destructive because SO login may affect token state.
    """

    @pytest.mark.destructive
    def test_so_logout_returns_to_public(self, p11_raw_session: Any, p11_config: Any) -> None:
        """After SO logout, session returns to public state."""
        pin_bytes = get_pin_bytes(p11_config)
        if pin_bytes is None:
            pytest.skip("No PIN configured")
        rs = p11_raw_session
        with so_session(rs, p11_config) as so_sh:
            logout_after_login(rs, so_sh)
            require_state(rs, so_sh, (int(CKS_RW_PUBLIC_SESSION),), label="state after SO logout")
            # After logout, should be able to login as USER
            login_after_logout(rs, so_sh, pin_bytes)


# ---------------------------------------------------------------------------
# Double login / login conflict
# ---------------------------------------------------------------------------


class TestLoginConflicts:
    """Verify login conflict behaviour per OASIS spec."""

    def test_so_login_while_user_logged_in(self, p11_raw_session: Any, p11_config: Any) -> None:
        """C_Login(SO) while USER is logged in must fail."""
        pin_bytes = get_pin_bytes(p11_config)
        if pin_bytes is None:
            pytest.skip("No PIN configured")
        rs = p11_raw_session
        so_pin, explicit = resolve_so_pin(p11_config)
        if so_pin is None:
            pytest.skip(NO_SO_PIN)  # a module that looks at the PIN first would count a try
        guard_so_lockout(rs.raw, rs.slot_id, explicit=explicit)
        flags = CKF_SERIAL_SESSION | CKF_RW_SESSION
        test_sh = open_in_place(rs, flags, opener=raw_open_session)
        try:
            _login_user_raw(rs.raw, test_sh, pin_bytes)

            pin_buf = (CK_UTF8CHAR * len(so_pin))(*so_pin)
            rv = rs.raw.C_Login(test_sh, CKU_SO, pin_buf, len(so_pin))
            skip_if_so_pin_rejected(rv, explicit=explicit)
            classify_negative_rv(
                rv,
                (CKR_USER_ANOTHER_ALREADY_LOGGED_IN,),
                label="C_Login(SO) while a USER session is logged in",
            )
        finally:
            _logout_safe(rs.raw, test_sh)
            close_session_quietly(rs.raw, test_sh)

    def test_user_login_via_second_session_rejected(
        self, p11_raw_session: Any, p11_config: Any
    ) -> None:
        """With the user logged in through one session, C_Login(USER) in another one must
        raise UserAlreadyLoggedIn (login is token-wide), and the login stays."""
        pin_bytes = get_pin_bytes(p11_config)
        if pin_bytes is None:
            pytest.skip("No PIN configured")
        rs = p11_raw_session
        with writer_and_other(rs, opener=raw_open_session, closer=close_session_quietly) as (
            s1,
            s2,
        ):
            pin_buf = (CK_UTF8CHAR * len(pin_bytes))(*pin_bytes)
            rv = rs.raw.C_Login(s2, CKU_USER, pin_buf, len(pin_bytes))
            judge_second_login(
                rs,
                rv,
                CKR_USER_ALREADY_LOGGED_IN,
                sh=s1,
                label="second C_Login(USER) via a different session (login is token-wide)",
            )


# ---------------------------------------------------------------------------
# Concurrent session shared login state
# ---------------------------------------------------------------------------


class TestConcurrentSessionLogin:
    """Verify that login state is shared across sessions on the same token."""

    def test_login_in_one_session_visible_in_another(
        self, p11_raw_session: Any, p11_config: Any
    ) -> None:
        """Login via session A, session B inherits the logged-in state."""
        pin_bytes = get_pin_bytes(p11_config)
        if pin_bytes is None:
            pytest.skip("No PIN configured")
        rs = p11_raw_session
        with writer_then_other(rs, opener=raw_open_session, closer=close_session_quietly) as (
            s1,
            other_session,
        ):
            try:
                _login_user_raw(rs.raw, s1, pin_bytes)

                # Create a private session object in s1
                label = new_object_label()
                key_h = gen_aes_key_or_xfail(
                    rs,
                    attrs={
                        CKA_TOKEN: True,
                        CKA_PRIVATE: True,
                        CKA_LABEL: label,
                    },
                    sh=s1,
                )

                # Open second session - should inherit login state
                s2 = other_session()
                tmpl = template_from_dict({CKA_LABEL: label})
                found = find_objects(rs.raw, s2, tmpl)
                assert len(found) >= 1, "Session B cannot see private object - login not shared"
                destroy_quietly(rs.raw, s1, key_h)
            finally:
                _logout_safe(rs.raw, s1)

    def test_logout_affects_all_sessions(self, p11_raw_session: Any, p11_config: Any) -> None:
        """Logout via session A revokes login state for session B too."""
        pin_bytes = get_pin_bytes(p11_config)
        if pin_bytes is None:
            pytest.skip("No PIN configured")
        rs = p11_raw_session
        with writer_and_other(rs, opener=raw_open_session, closer=close_session_quietly) as (
            s1,
            s2,
        ):
            key_h = 0
            label = new_object_label()
            tmpl = template_from_dict({CKA_CLASS: CKO_SECRET_KEY, CKA_LABEL: label})
            try:
                _login_user_raw(rs.raw, s1, pin_bytes)

                # Create private token object
                key_h = gen_aes_key_or_xfail(
                    rs,
                    attrs={
                        CKA_TOKEN: True,
                        CKA_PRIVATE: True,
                        CKA_LABEL: label,
                    },
                    sh=s1,
                )

                # Logout via s1
                log_out(rs, s1)

                # s2 should also lose access to private objects
                found = find_objects(rs.raw, s2, tmpl)
                fail_if_public(rs, s2, found, label)
                fail_if_private_without_login(rs, found)
            finally:
                if key_h:
                    _cleanup_owned_token_object(rs.raw, s1, pin_bytes, tmpl, label)
                _logout_safe(rs.raw, s1)


# ---------------------------------------------------------------------------
# Session flags verification
# ---------------------------------------------------------------------------


def _open_writer(raw: Any, slot_id: int, flags: int) -> int:
    """For the tests of the read/write session itself: no read-only one instead."""
    return raw_open_session(raw, slot_id, flags, exact=True)


class TestSessionFlags:
    """Verify session flag properties (rw, etc.)."""

    def test_rw_session_flag(self, p11_raw_session: Any, p11_config: Any) -> None:
        """R/W session reports rw=True."""
        rs = p11_raw_session
        flags = CKF_SERIAL_SESSION | CKF_RW_SESSION
        test_sh = open_in_place(rs, flags, opener=_open_writer)
        try:
            is_rw = bool(get_session_info(rs.raw, test_sh)["flags"] & CKF_RW_SESSION)
            assert is_rw is True, "C_GetSessionInfo calls a read-write session read-only"
        finally:
            close_session_quietly(rs.raw, test_sh)

    def test_ro_session_flag(self, p11_raw_session: Any, p11_config: Any) -> None:
        """R/O session reports rw=False."""
        rs = p11_raw_session
        flags = CKF_SERIAL_SESSION
        test_sh = open_in_place(rs, flags, opener=raw_open_session)
        try:
            is_rw = bool(get_session_info(rs.raw, test_sh)["flags"] & CKF_RW_SESSION)
            assert is_rw is False, "C_GetSessionInfo calls a read-only session read-write"
        finally:
            close_session_quietly(rs.raw, test_sh)

    def test_rw_and_ro_sessions_coexist(self, p11_raw_session: Any, p11_config: Any) -> None:
        """R/W and R/O sessions can coexist on the same token."""
        rs = p11_raw_session
        ro_sh = open_alongside(rs, flags=CKF_SERIAL_SESSION, opener=raw_open_session)
        try:
            with further_or_own_session(
                rs, held=2, opener=_open_writer, closer=close_session_quietly
            ) as rw_sh:
                is_rw = bool(get_session_info(rs.raw, rw_sh)["flags"] & CKF_RW_SESSION)
                assert is_rw is True, "C_GetSessionInfo calls a read-write session read-only"

                is_rw = bool(get_session_info(rs.raw, ro_sh)["flags"] & CKF_RW_SESSION)
                assert is_rw is False, "C_GetSessionInfo calls a read-only session read-write"
        finally:
            close_session_quietly(rs.raw, ro_sh)

    def test_multiple_rw_sessions(self, p11_raw_session: Any, p11_config: Any) -> None:
        """Multiple R/W sessions can be opened simultaneously: three, or two."""
        rs = p11_raw_session
        with several_writers(rs, 3, opener=_open_writer, closer=close_session_quietly) as sessions:
            for sh in sessions:
                is_rw = bool(get_session_info(rs.raw, sh)["flags"] & CKF_RW_SESSION)
                assert is_rw is True, "C_GetSessionInfo calls a read-write session read-only"


# ---------------------------------------------------------------------------
# Logout object-lifetime oracles (QC9b)
#
# A successful C_Logout invalidates every old private-object handle
# (session and token alike, permanently) and destroys the application's
# private session objects; public session objects remain and private token
# objects persist (PKCS#11 v3.0 section 5.6.10). Shared with
# security/test_cve_regression.py, which owns the repaired single-session
# premise.
# ---------------------------------------------------------------------------


def _note_logout_observation(description: str) -> None:
    """Record a neutral logout-lifetime observation (never a verdict)."""
    from pkcs11_check.compliance import ComplianceLevel, note

    note(description, ComplianceLevel.STANDARD, reference="PKCS#11 v3.0 section 5.6.10")


def _assert_explicit_lifetime_attrs(
    raw: Any,
    sh: int,
    handle: int,
    *,
    label: str,
    want_private: bool,
    want_token: bool,
) -> None:
    """Prove a logout-lifetime stimulus: read back CKA_PRIVATE/CKA_TOKEN.

    The destruction/hiding/persistence oracles are only sound for an object
    proven to carry the requested visibility attributes. A module that
    accepted creation but stored something else claimed success then
    contradicted it (fail); unreadable attributes leave the premise
    unprovable (xfail).
    """
    attrs = read_attributes(raw, sh, handle, [CKA_PRIVATE, CKA_TOKEN])
    private_raw = attr_or_record(
        attrs,
        CKA_PRIVATE,
        label=f"{label} CKA_PRIVATE readback",
        reason="not_operational",
        kind="metadata",
        inherit_mechanism=False,
        strict_delivery=True,
    )
    token_raw = attr_or_record(
        attrs,
        CKA_TOKEN,
        label=f"{label} CKA_TOKEN readback",
        reason="not_operational",
        kind="metadata",
        inherit_mechanism=False,
        strict_delivery=True,
    )
    if private_raw is MISSING_ATTRIBUTE or token_raw is MISSING_ATTRIBUTE:
        # Severity-first: a mismatch proven by a CLEAN sibling fails
        # before the unreadable premise yields (a missing value can
        # neither match nor mismatch honestly, so only clean values
        # compare here).
        clean_contradicted = (
            private_raw is not MISSING_ATTRIBUTE and private_raw is not want_private
        ) or (token_raw is not MISSING_ATTRIBUTE and token_raw is not want_token)
        if clean_contradicted:
            classify_lifecycle_effect(
                claimed_success=True,
                effect_observed=True,
                label=f"{label} honors requested CKA_PRIVATE/CKA_TOKEN at creation",
            )
        xfail_as(
            "not_operational",
            kind="metadata",
            label=f"{label} lifetime",
            summary=f"{label}: CKA_PRIVATE/CKA_TOKEN unreadable, so this check is not possible",
        )
    classify_lifecycle_effect(
        claimed_success=True,
        effect_observed=(private_raw is not want_private or token_raw is not want_token),
        label=f"{label} honors requested CKA_PRIVATE/CKA_TOKEN at creation",
    )


def _assert_old_private_handle_invalid(
    raw: Any, sh: int, handle: int, *, label: str, phase: str
) -> None:
    """Probe an old private handle after logout; it must be unusable.

    C_GetAttributeValue on an invalidated handle must reject with
    CKR_OBJECT_HANDLE_INVALID: usability is a lifecycle self-contradiction
    (fail), another clean code an honest deviation (xfail). ``phase`` names
    the checkpoint: immediately after logout, or after relogin before
    reacquisition.

    ``read_attributes`` absorbs CKR_ATTRIBUTE_SENSITIVE and
    CKR_ATTRIBUTE_TYPE_INVALID into its ``refusals`` channel instead of
    raising; those refusals are non-canonical clean rejects (xfail with the
    original RV), never usable handles (no fabricated ``accepted_invalid``).
    A refusal-with-data (refusal CKR plus returned bytes) is a measured
    self-contradiction, not a clean rejection: it is recorded structurally
    via ``attr_or_record`` and then failed, never xfailed.
    """
    probe_label = f"old private handle for {label} ({phase})"
    try:
        observed = read_attributes(raw, sh, handle, [CKA_CLASS])
    except CkrAssertionError as exc:
        reject_or_classify(
            exc,
            (CKR_OBJECT_HANDLE_INVALID,),
            label=probe_label,
            kind="lifecycle",
        )
    else:
        refusal_rv = refusal_rv_for(observed, CKA_CLASS)
        if refusal_rv is not None:
            reject_or_classify(
                CkrAssertionError(
                    f"Unexpected CK_RV {ckr_name(refusal_rv)}",
                    refusal_rv,
                ),
                (CKR_OBJECT_HANDLE_INVALID,),
                label=probe_label,
                kind="lifecycle",
            )
        else:
            probe_value = attr_or_record(
                observed,
                CKA_CLASS,
                label=f"{probe_label} CKA_CLASS readback",
                reason="not_operational",
                kind="lifecycle",
                inherit_mechanism=False,
            )
            if probe_value is MISSING_ATTRIBUTE:
                classify_lifecycle_effect(
                    claimed_success=True,
                    effect_observed=True,
                    label=f"{probe_label} neither usable nor cleanly rejected",
                )
            else:
                reject_or_classify(
                    None,
                    (CKR_OBJECT_HANDLE_INVALID,),
                    label=probe_label,
                    kind="lifecycle",
                )


def _assert_post_relogin_presence(*, found: bool, must_exist: bool, label: str) -> None:
    """Verdict for a post-relogin reacquisition search after logout.

    The claimed success is the successful C_Logout. The contradicting
    effect is a must-be-destroyed object reappearing (hidden, not
    destroyed) or a must-persist object gone. Handle integers are never
    compared: a reacquired handle may reuse the old integer.
    """
    classify_lifecycle_effect(
        claimed_success=True,
        effect_observed=(found != must_exist),
        label=label,
    )


def _assert_reacquired_token_handle_usable(
    raw: Any,
    sh: int,
    handle: int,
    *,
    label: str,
    want_class: int,
    want_label: str,
) -> None:
    """Prove a reacquired token handle usable with the expected identity.

    A post-relogin search returning a handle is not enough: the handle
    must answer attribute reads and report the expected class and label.
    The search just claimed the object persists, so any unusability or
    identity mismatch is a lifecycle self-contradiction (fail). Handle
    integers are never compared: a reused integer is accepted.
    """
    try:
        attrs = read_attributes(raw, sh, handle, [CKA_CLASS, CKA_LABEL])
    except CkrAssertionError as exc:
        classify_lifecycle_effect(
            claimed_success=True,
            effect_observed=True,
            label=f"{label} reacquired handle unusable (observed {ckr_name(exc.rv)})",
        )
        return
    class_raw = attr_or_record(
        attrs,
        CKA_CLASS,
        label=f"{label} reacquired CKA_CLASS readback",
        reason="not_operational",
        kind="metadata",
        inherit_mechanism=False,
        strict_delivery=True,
    )
    label_raw = attr_or_record(
        attrs,
        CKA_LABEL,
        label=f"{label} reacquired CKA_LABEL readback",
        reason="not_operational",
        kind="metadata",
        inherit_mechanism=False,
        strict_delivery=True,
    )
    if class_raw is MISSING_ATTRIBUTE or label_raw is MISSING_ATTRIBUTE:
        classify_lifecycle_effect(
            claimed_success=True,
            effect_observed=True,
            label=f"{label} reacquired handle reports expected identity",
        )
        return
    identity_ok = class_raw == want_class and label_raw == want_label
    classify_lifecycle_effect(
        claimed_success=True,
        effect_observed=not identity_ok,
        label=f"{label} reacquired handle reports expected identity",
    )


def _stage_held_open_find(raw: Any, sh: int) -> bool:
    """Stage a held-open find for the logout observation leg."""
    rv = raw.C_FindObjectsInit(sh, None, 0)
    if rv != CKR_OK:
        _note_logout_observation(
            "Find-operation logout observation not staged: C_FindObjectsInit "
            f"rejected with {ckr_name(rv)}"
        )
        return False
    return True


def _observe_held_open_find(raw: Any, sh: int) -> None:
    """Continue the held-open find after logout; either outcome is conformant."""
    buf = (CK_OBJECT_HANDLE * 8)()
    count = CK_ULONG(0)
    rv = raw.C_FindObjects(sh, buf, 8, byref(count))
    raw.C_FindObjectsFinal(sh)
    if rv == CKR_OK:
        _note_logout_observation(
            "Active C_FindObjects search survived C_Logout (remains usable); "
            "PKCS#11 v3.0 section 5.6.10 permits active operations to remain "
            "or terminate -- observation only"
        )
    else:
        _note_logout_observation(
            "Active C_FindObjects search ended across C_Logout "
            f"(terminated with {ckr_name(rv)}); PKCS#11 v3.0 section 5.6.10 "
            "permits active operations to remain or terminate -- observation only"
        )


def _stage_held_open_digest(rs: Any, sh: int) -> bool:
    """Stage a held-open digest for the logout observation leg."""
    if not rs.has_mechanism("SHA256"):
        _note_logout_observation(
            "Digest-operation logout observation not staged: CKM_SHA256 unavailable"
        )
        return False
    mech = mech_simple(CKM_SHA256)
    rv = rs.raw.C_DigestInit(sh, mech.byref())
    if rv != CKR_OK:
        _note_logout_observation(
            "Digest-operation logout observation not staged: C_DigestInit "
            f"rejected with {ckr_name(rv)}"
        )
        return False
    return True


def _observe_held_open_digest(raw: Any, sh: int) -> None:
    """Continue the held-open digest after logout; either outcome is conformant."""
    data = b"qc9b-digest-probe"
    in_buf = to_ubyte_buf(data)
    rv = raw.C_DigestUpdate(sh, in_buf, len(data))
    out_buf = (c_ubyte * 64)()
    out_len = CK_ULONG(64)
    raw.C_DigestFinal(sh, out_buf, byref(out_len))
    if rv == CKR_OK:
        _note_logout_observation(
            "Active C_Digest operation survived C_Logout (remains usable); "
            "PKCS#11 v3.0 section 5.6.10 permits active operations to remain "
            "or terminate -- observation only"
        )
    else:
        _note_logout_observation(
            "Active C_Digest operation ended across C_Logout "
            f"(terminated with {ckr_name(rv)}); PKCS#11 v3.0 section 5.6.10 "
            "permits active operations to remain or terminate -- observation only"
        )


def _abandon_held_open_operations(
    raw: Any, find_sh: int, digest_sh: int, *, find_staged: bool, digest_staged: bool
) -> None:
    """Release staged observation operations when logout fails (no verdicts)."""
    if find_staged:
        raw.C_FindObjectsFinal(find_sh)
    if digest_staged:
        out_buf = (c_ubyte * 64)()
        out_len = CK_ULONG(64)
        raw.C_DigestFinal(digest_sh, out_buf, byref(out_len))


# ---------------------------------------------------------------------------
# Logout effects on private objects
# ---------------------------------------------------------------------------


def _deferred_stale_use_record(by_name: dict[str, int], *, label: str) -> Classification | None:
    """Grade the stale target-handle use without raising (R2C4).

    Runs the original reject_or_classify verdict but DEFERS its
    outcome: the record is retained and returned so the searches'
    evidence joins the strongest-verdict selection. A proved
    surviving witness (find FAIL) thus outranks an alternate stale-use
    xfail, while a proved stale-handle effect still outranks a
    find-refusal skip. Only pytest outcomes are deferred; any other
    exception propagates unchanged.
    """
    before = len(get_records())
    try:
        _judge_cross_token_stale_use(by_name, label=label)
    except (Failed, XFailed):
        pass
    fresh = get_records()[before:]
    assert len(fresh) <= 1, f"{label}: stale-use judge recorded {len(fresh)} records"
    return fresh[0] if fresh else None


def _judge_cross_token_trace(trace: Any) -> None:
    """Judge the qc9b_cross_token child trace (#52.3 cross-token leg).

    The probe inits two tokens on the throwaway conf, logs into both,
    creates a private session witness on each, proves both witnesses
    are findable private session objects, logs out on the target,
    then reports: INV lines for the successful finds (in leg order),
    ``control_use`` (attribute read on the control witness WITHOUT
    relogin) with a USE integrity line, and ``target_stale_use``
    (attribute read on the target witness handle). The gate (NO_SLOTS
    / ASSUMPTION_FAILED / setup-failure skips) is applied by the
    caller. Every observation is collected before any terminal: the
    strongest record wins (any fail beats any xfail beats a skip), so
    neither a use xfail nor one leg's refusal can hide the other
    leg's proved finding.
    """
    label = "cross-token logout"
    by_name = {step.name: step.rv for step in trace.steps}
    for required in (
        "target_logout",
        "target_find",
        "control_find",
        "control_use",
        "target_stale_use",
    ):
        assert required in by_name, f"{label}: probe contract broken (no {required} step)"
    if by_name["target_logout"] != int(CKR_OK):
        skip_refused(
            by_name["target_logout"],
            f"{label}: target logout failed "
            f"({ckr_name(by_name['target_logout'])}); cross-token leg untestable "
            "(see same-slot logout tests)",
            label=label,
            operation="C_Logout",
        )
    # R4F11: validity grades first -- an undefined find RV fails the
    # metadata contract before any candidate is collected, so no
    # lifecycle fail or vendor xfail can mask an uninterpretable trace.
    for leg in ("target_find", "control_find"):
        rv = by_name[leg]
        if rv != int(CKR_OK) and not is_standard_ckr(rv) and not is_vendor_defined_ckr(rv):
            fail_as(
                "self_contradiction",
                kind="metadata",
                label=label,
                operation="C_FindObjects",
                mechanism=None,
                inherit_mechanism=False,
                actual=rv,
                summary=(f"{label}: {leg} refused with undefined CK_RV {ckr_name(rv)}"),
            )
    candidates: list[Classification] = []
    # Use observations are independent direct reads: a broken control
    # fails, and CKR_OK with changed bytes fails (the USE line carries
    # length + hash for independent verification).
    if by_name["control_use"] != int(CKR_OK):
        curv = by_name["control_use"]
        # R3F11: validity grades first -- an undefined RV fails the
        # metadata contract, a vendor RV xfails as the alternate, and
        # only a defined standard refusal keeps the lifecycle fail
        # (the pre-logout byte-exact readability premise isolates the
        # logout as the cause).
        if not is_standard_ckr(curv) and not is_vendor_defined_ckr(curv):
            candidates.append(
                record_as(
                    "self_contradiction",
                    kind="metadata",
                    label=label,
                    operation="C_GetAttributeValue",
                    mechanism=None,
                    inherit_mechanism=False,
                    actual=curv,
                    summary=(
                        f"{label}: control witness use returned undefined CK_RV {ckr_name(curv)}"
                    ),
                )
            )
        elif is_vendor_defined_ckr(curv):
            candidates.append(
                record_as(
                    "nonspec_reject",
                    kind="lifecycle",
                    label=label,
                    operation="C_GetAttributeValue",
                    mechanism=None,
                    inherit_mechanism=False,
                    actual=curv,
                    summary=(
                        f"{label}: control witness use refused with vendor-defined "
                        f"{ckr_name(curv)} (alternate refusal; standard outcome unproved)"
                    ),
                )
            )
        else:
            candidates.append(
                record_as(
                    "self_contradiction",
                    kind="lifecycle",
                    label=label,
                    operation="C_GetAttributeValue",
                    mechanism=None,
                    inherit_mechanism=False,
                    actual=curv,
                    summary=(
                        f"{label}: control witness unusable without relogin ({ckr_name(curv)})"
                    ),
                )
            )
    else:
        expected_len, expected_hash = token_admin.qc9b_witness_digest()
        controls = [use for use in trace.use_checks if use.name == "control"]
        assert len(controls) == 1, (
            f"{label}: probe contract broken (need 1 control USE line, got {len(controls)})"
        )
        (check,) = controls
        if (check.length, check.sha256) != (expected_len, expected_hash):
            candidates.append(
                record_as(
                    "self_contradiction",
                    kind="lifecycle",
                    label=label,
                    operation="C_GetAttributeValue",
                    mechanism=None,
                    inherit_mechanism=False,
                    actual=int(CKR_OK),
                    summary=(
                        f"{label}: control witness bytes changed after logout "
                        f"(len {check.length}, expected {expected_len})"
                    ),
                    detail={
                        "observed_len": check.length,
                        "expected_len": expected_len,
                        "observed_sha256": check.sha256,
                        "expected_sha256": expected_hash,
                    },
                )
            )
    stale_record = _deferred_stale_use_record(by_name, label=label)
    if stale_record is not None:
        candidates.append(stale_record)
    # R4F11: the probe emits a target_stale USE line only when the dead
    # handle served bytes (on success or on refusal) -- a stale-handle
    # leak fails loud, whatever the step RV claimed.
    if any(use.name == "target_stale" for use in trace.use_checks):
        candidates.append(
            record_as(
                "accepted_invalid",
                kind="lifecycle",
                label=label,
                operation="C_GetAttributeValue",
                mechanism=None,
                inherit_mechanism=False,
                actual=by_name["target_stale_use"],
                summary=(f"{label}: stale target handle served bytes after logout"),
            )
        )
    # Find legs evaluate independently: the probe emits INV lines only
    # for successful finds (in leg order), so a refused leg consumes no
    # line and never hides its sibling's evidence.
    inv_iter = iter(trace.inv_objects)
    refused: list[str] = []
    target_found: int | None = None
    control_found: int | None = None
    if by_name["target_find"] != int(CKR_OK):
        refused.append("target_find")
    else:
        try:
            target_found = next(inv_iter)
        except StopIteration:
            raise AssertionError(
                f"{label}: probe contract broken (target_find OK without an INV line)"
            ) from None
    if by_name["control_find"] != int(CKR_OK):
        refused.append("control_find")
    else:
        try:
            control_found = next(inv_iter)
        except StopIteration:
            raise AssertionError(
                f"{label}: probe contract broken (control_find OK without an INV line)"
            ) from None
    surplus = list(inv_iter)
    assert not surplus, f"{label}: probe contract broken ({len(surplus)} surplus INV lines)"
    if target_found is not None and target_found != 0:
        candidates.append(
            record_as(
                "self_contradiction",
                kind="lifecycle",
                label=label,
                operation="C_Logout",
                mechanism=None,
                inherit_mechanism=False,
                summary=(
                    f"{label}: target private witness still found after logout "
                    f"(count {target_found})"
                ),
                detail={"target_found": target_found, "control_found": control_found},
            )
        )
    if control_found is not None and control_found != 1:
        candidates.append(
            record_as(
                "self_contradiction",
                kind="lifecycle",
                label=label,
                operation="C_Logout",
                mechanism=None,
                inherit_mechanism=False,
                summary=(f"{label}: control witness lost without relogin (count {control_found})"),
                detail={"target_found": target_found, "control_found": control_found},
            )
        )
    # Deliberate order (not the canonical reducer): grade-ordered fail-fast --
    # the first fail, else the first xfail, in leg order.
    fails = [record for record in candidates if record.outcome == "fail"]
    if fails:
        raise_for_record(fails[0])
    xfails = [record for record in candidates if record.outcome == "xfail"]
    if xfails:
        raise_for_record(xfails[0])
    if refused:
        # A code that can be about the search voids into the skip. The other codes are
        # expected failures, and undefined RVs failed above.
        unobservable = "; ".join(f"{leg} ({ckr_name(by_name[leg])})" for leg in refused)
        worst = max(
            (by_name[leg] for leg in refused),
            key=lambda rv: gives_no_reason(rv) or is_refusal_without_a_reason(rv),
        )
        skip_refused(
            worst,
            f"{label}: post-logout finds unobservable ({unobservable}); find-count leg untestable",
            label=f"{label}: post-logout find",
            operation="C_FindObjects",
        )


def _judge_cross_token_stale_use(by_name: dict[str, int], *, label: str) -> None:
    """Grade the stale target-handle use (independent of the searches)."""
    stale_rv = by_name["target_stale_use"]
    if stale_rv == int(CKR_OK):
        reject_or_classify(
            None,
            (CKR_OBJECT_HANDLE_INVALID,),
            label=f"{label} stale target handle",
            kind="lifecycle",
        )
    else:
        reject_or_classify(
            CkrAssertionError(f"stale target handle {ckr_name(stale_rv)}", stale_rv),
            (CKR_OBJECT_HANDLE_INVALID,),
            label=f"{label} stale target handle",
            kind="lifecycle",
        )


def _run_qc9b_cross_token_node(
    cap: throwaway.ThrowawayCapability,
    p11_config: Any,
    *,
    _session_factory: throwaway.SessionFactory = throwaway.admin_session,
    _launch: throwaway.LaunchProbe = throwaway.launch_admin_probe,
) -> None:
    with _session_factory(cap, prefix="pkcs11_check_qc9b_", p11_config=p11_config) as minted:
        rc, out, err = _launch(minted, "qc9b_cross_token", {}, p11_config=p11_config)
        trace = token_admin.check_child_output(rc, out, err, label="cross-token logout")
        _judge_cross_token_trace(trace)


class TestLogoutEffects:
    """Verify that logout makes private objects inaccessible."""

    def test_private_session_key_invisible_after_logout(
        self, p11_raw_session: Any, p11_config: Any
    ) -> None:
        """Private session key vanishes from search after logout."""
        pin_bytes = get_pin_bytes(p11_config)
        if pin_bytes is None:
            pytest.skip("No PIN configured")
        rs = p11_raw_session
        flags = CKF_SERIAL_SESSION | CKF_RW_SESSION
        test_sh = open_in_place(rs, flags, opener=raw_open_session)
        try:
            _login_user_raw(rs.raw, test_sh, pin_bytes)
            label = new_object_label()
            gen_aes_key_or_xfail(
                rs,
                attrs={
                    CKA_TOKEN: False,
                    CKA_PRIVATE: True,
                    CKA_LABEL: label,
                },
                sh=test_sh,
            )
            # Confirm visible while logged in
            tmpl = template_from_dict({CKA_LABEL: label})
            found = find_objects(rs.raw, test_sh, tmpl)
            assert len(found) >= 1

            log_out(rs, test_sh)

            # Should be invisible now
            found = find_objects(rs.raw, test_sh, tmpl)
            fail_if_public(rs, test_sh, found, label)
            fail_if_private_without_login(rs, found)
        finally:
            # Session key is gone after logout (or session close)
            close_session_quietly(rs.raw, test_sh)

    def test_public_object_remains_after_logout(
        self, p11_raw_session: Any, p11_config: Any
    ) -> None:
        """Public (CKA_PRIVATE=False) objects remain visible after logout."""
        pin_bytes = get_pin_bytes(p11_config)
        if pin_bytes is None:
            pytest.skip("No PIN configured")
        rs = p11_raw_session
        flags = CKF_SERIAL_SESSION | CKF_RW_SESSION
        test_sh = open_in_place(rs, flags, opener=raw_open_session)
        label = new_object_label()
        wanted, made = None, 0
        try:
            _login_user_raw(rs.raw, test_sh, pin_bytes)
            made, kind = _create_public_object(rs, test_sh, label, token=True)
            wanted = template_from_dict({CKA_CLASS: kind, CKA_LABEL: label})
            # Afterwards the object may be hidden, if it is a private one.
            maker = "C_CreateObject" if kind == CKO_DATA else "C_GenerateKey"
            fail_if_other(_told_private(rs.raw, test_sh, made), CKA_PRIVATE, False, maker)
            log_out(rs, test_sh)
            if not find_objects(rs.raw, test_sh, wanted):
                fail_as(
                    "wrong_result",
                    kind="lifecycle",
                    label="public token object after C_Logout",
                    operation="C_FindObjects",
                    inherit_mechanism=False,
                    expected="the object with CKA_PRIVATE=FALSE",
                    actual="no object",
                    summary="a token object with CKA_PRIVATE=FALSE is not found after C_Logout",
                )
        finally:
            if wanted is not None:  # it needs the user again
                _login_user_raw(rs.raw, test_sh, pin_bytes)
                left = find_objects_if_offered(rs.raw, test_sh, wanted)
                destroy_labeled(rs.raw, test_sh, (made,) if left is None else left, label)
            _logout_safe(rs.raw, test_sh)
            close_session_quietly(rs.raw, test_sh)

    def test_logout_object_lifetime_across_two_sessions(
        self, p11_raw_session: Any, p11_config: Any
    ) -> None:
        """QC9b: logout destroys private session objects and invalidates handles.

        Explicit private-session, public-session and private-token objects
        across two sessions. A successful C_Logout invalidates ALL old
        private handles, checked immediately after logout and after relogin
        before reacquisition: the private session object is destroyed, the
        public session object remains, and the private token object persists
        and is reacquirable. Held-open crypto/find operations are observed
        only (PKCS#11 v3.0 section 5.6.10 permits either outcome).
        """
        pin_bytes = get_pin_bytes(p11_config)
        if pin_bytes is None:
            pytest.skip("No PIN configured")
        rs = p11_raw_session
        with writer_and_other(rs, opener=raw_open_session, closer=close_session_quietly) as (
            s1,
            s2,
        ):
            tok_label: str | None = None
            tok_created = False
            tok_cleaned = False
            try:
                _login_user_raw(rs.raw, s1, pin_bytes)

                priv_label = new_object_label()
                pub_label = new_object_label()
                tok_label = new_object_label()
                priv_h = gen_aes_key_or_xfail(
                    rs,
                    128,
                    attrs={
                        CKA_TOKEN: False,
                        CKA_PRIVATE: True,
                        CKA_LABEL: priv_label,
                    },
                    purpose="private session object",
                    sh=s1,
                )
                _assert_explicit_lifetime_attrs(
                    rs.raw,
                    s1,
                    priv_h,
                    label="private session object",
                    want_private=True,
                    want_token=False,
                )
                pub_h, pub_class = _create_public_object(rs, s2, pub_label, token=False)
                _assert_explicit_lifetime_attrs(
                    rs.raw,
                    s2,
                    pub_h,
                    label="public session object",
                    want_private=False,
                    want_token=False,
                )
                tok_h = gen_aes_key_or_xfail(
                    rs,
                    128,
                    attrs={
                        CKA_TOKEN: True,
                        CKA_PRIVATE: True,
                        CKA_LABEL: tok_label,
                    },
                    purpose="private token object",
                    sh=s1,
                )
                tok_created = True
                _assert_explicit_lifetime_attrs(
                    rs.raw,
                    s1,
                    tok_h,
                    label="private token object",
                    want_private=True,
                    want_token=True,
                )

                # Setup proof: each object is visible before logout.
                tmpl_priv = template_from_dict({CKA_CLASS: CKO_SECRET_KEY, CKA_LABEL: priv_label})
                tmpl_pub = template_from_dict({CKA_CLASS: pub_class, CKA_LABEL: pub_label})
                tmpl_tok = template_from_dict({CKA_CLASS: CKO_SECRET_KEY, CKA_LABEL: tok_label})
                assert priv_h in find_objects(rs.raw, s1, tmpl_priv, known=(priv_h,))
                assert pub_h in find_objects(rs.raw, s2, tmpl_pub, known=(pub_h,))
                assert tok_h in find_objects(rs.raw, s2, tmpl_tok, known=(tok_h,))

                # Stage held-open operations for the observation legs.
                find_staged = _stage_held_open_find(rs.raw, s1)
                digest_staged = _stage_held_open_digest(rs, s2)

                # Logout via s1; the oracle below needs it to succeed.
                logout_rv = rs.raw.C_Logout(s1)
                if logout_rv != CKR_OK:  # the objects are still there: remove them first
                    _abandon_held_open_operations(
                        rs.raw, s1, s2, find_staged=find_staged, digest_staged=digest_staged
                    )
                    destroy_quietly(rs.raw, s1, priv_h)
                    destroy_quietly(rs.raw, s2, pub_h)
                    destroy_quietly(rs.raw, s1, tok_h)
                    tok_cleaned = True
                    expect_rv(logout_rv, CKR_OK, operation="C_Logout")
                judge_logout(rs, s1, int(logout_rv))
                skip_if_open_to_all(rs, "a logout need not end anything")

                # Successful logout invalidates all old private handles:
                # probe immediately after logout, from both sessions.
                for sh in (s1, s2):
                    _assert_old_private_handle_invalid(
                        rs.raw,
                        sh,
                        priv_h,
                        label="private session object",
                        phase="immediately after C_Logout",
                    )
                    _assert_old_private_handle_invalid(
                        rs.raw,
                        sh,
                        tok_h,
                        label="private token object",
                        phase="immediately after C_Logout",
                    )
                # The public session object remains usable across logout:
                # any unusability right after logout fails, whatever the code.
                try:
                    pub_attrs = read_attributes(rs.raw, s2, pub_h, [CKA_CLASS])
                except CkrAssertionError as exc:
                    pub_usable: bool = False
                    pub_observed = ckr_name(exc.rv)
                else:
                    pub_usable = CKA_CLASS in pub_attrs
                    pub_observed = "CKR_OK with no CKA_CLASS" if not pub_usable else "CKR_OK"
                classify_lifecycle_effect(
                    claimed_success=True,
                    effect_observed=not pub_usable,
                    label="public session object remains usable across C_Logout "
                    f"(observed {pub_observed})",
                )

                # Held-open operations: observe only, never a verdict.
                if find_staged:
                    _observe_held_open_find(rs.raw, s1)
                if digest_staged:
                    _observe_held_open_digest(rs.raw, s2)

                # Relogin, then probe the old private handles again BEFORE
                # reacquisition: relogin must not resurrect them.
                _login_user_raw(rs.raw, s1, pin_bytes)
                for sh in (s1, s2):
                    _assert_old_private_handle_invalid(
                        rs.raw,
                        sh,
                        priv_h,
                        label="private session object",
                        phase="after relogin before reacquisition",
                    )
                    _assert_old_private_handle_invalid(
                        rs.raw,
                        sh,
                        tok_h,
                        label="private token object",
                        phase="after relogin before reacquisition",
                    )

                # Reacquisition verdicts. The private session object was
                # destroyed (reappearing means hidden, not destroyed); the
                # public session object remains; the private token object
                # persists. Reacquired integers are never compared.
                found_priv = find_objects(rs.raw, s1, tmpl_priv)
                _assert_post_relogin_presence(
                    found=len(found_priv) > 0,
                    must_exist=False,
                    label="private session object destroyed by C_Logout",
                )
                found_pub = find_objects(rs.raw, s2, tmpl_pub)
                _assert_post_relogin_presence(
                    found=len(found_pub) > 0,
                    must_exist=True,
                    label="public session object remains across C_Logout",
                )
                found_tok = find_objects(rs.raw, s2, tmpl_tok)
                _assert_post_relogin_presence(
                    found=len(found_tok) > 0,
                    must_exist=True,
                    label="private token object persists across C_Logout",
                )
                if len(found_tok) > 0:
                    _assert_reacquired_token_handle_usable(
                        rs.raw,
                        s2,
                        found_tok[0],
                        label="private token object",
                        want_class=int(CKO_SECRET_KEY),
                        want_label=tok_label,
                    )
                destroy_labeled(rs.raw, s2, found_pub, pub_label)
                destroy_labeled(rs.raw, s1, found_tok, tok_label)
                tok_cleaned = True
            finally:
                if tok_created and not tok_cleaned and tok_label is not None:
                    _cleanup_owned_token_object(
                        rs.raw,
                        s1,
                        pin_bytes,
                        template_from_dict({CKA_CLASS: CKO_SECRET_KEY, CKA_LABEL: tok_label}),
                        tok_label,
                    )
                _logout_safe(rs.raw, s2)
                _logout_safe(rs.raw, s1)

    def test_generate_random_works_after_logout(
        self, p11_raw_session: Any, p11_config: Any
    ) -> None:
        """C_GenerateRandom works in public state, unless the token wants a login for it."""
        pin_bytes = get_pin_bytes(p11_config)
        if pin_bytes is None:
            pytest.skip("No PIN configured")
        rs = p11_raw_session
        skip_unless_generate_random_supported(rs, length=4)
        flags = CKF_SERIAL_SESSION | CKF_RW_SESSION
        test_sh = open_in_place(rs, flags, opener=raw_open_session)
        refused = None
        try:
            _login_user_raw(rs.raw, test_sh, pin_bytes)
            log_out(rs, test_sh)
            rand = generate_random(rs.raw, test_sh, 4)
            assert len(rand) == 4  # 32 bits = 4 bytes
        except CkrAssertionError as exc:
            refused = exc
        finally:
            close_session_quietly(rs.raw, test_sh)
        if refused is not None:
            if refused.called == "C_GenerateRandom":
                skip_if_random_wants_a_login(rs, refused.rv, p11_config)
            raise refused

    @pytest.mark.destructive
    def test_logout_cross_token_control_usable(self, p11_config: Any) -> None:
        """QC9b (#52.3): logout on one token leaves another token usable.

        Two self-provisioned tokens on a sacrificial conf: after
        logging out on the target, the target private witness must
        be gone and its handle dead, while the control token stays
        logged in with a usable witness and no fresh login.
        """
        cap = throwaway.require_throwaway_capability()
        _run_qc9b_cross_token_node(cap, p11_config)


# ---------------------------------------------------------------------------
# Session close effects
# ---------------------------------------------------------------------------


class TestSessionCloseEffects:
    """Verify that closing one session does not affect others."""

    def test_close_one_session_others_remain(self, p11_raw_session: Any, p11_config: Any) -> None:
        """Closing session A does not invalidate session B."""
        pin_bytes = get_pin_bytes(p11_config)
        rs = p11_raw_session
        s1 = open_alongside(rs, read_only_ok=True, opener=raw_open_session)
        s1_closed = False
        try:
            with further_or_own_session(
                rs, held=2, opener=raw_open_session, closer=close_session_quietly
            ) as s2:
                try:
                    _login_user_raw(rs.raw, s1, pin_bytes)

                    # The close under test is checked: a refused close is a finding,
                    # never a silent pass. A successful close clears ownership so the
                    # best-effort cleanup in finally never closes s1 a second time.
                    expect_rv(rs.raw.C_CloseSession(s1), CKR_OK)
                    s1_closed = True

                    # s2 should still work. Witness liveness on s2 itself, not via
                    # C_GenerateRandom: a token may honestly have no RNG.
                    info = get_session_info(rs.raw, s2)
                    assert info["slot_id"] == rs.slot_id, (
                        "C_GetSessionInfo names another slot than the one of the session"
                    )
                finally:
                    _logout_safe(rs.raw, s2)
        finally:
            if not s1_closed:
                close_session_quietly(rs.raw, s1)

    @pytest.mark.parametrize("function", ["C_CloseSession", "C_GetSessionInfo"])
    def test_a_closed_session_is_refused(self, p11_raw_session: Any, function: str) -> None:
        """The handle names no session any more.

        CKR_OK for a second close hides that a client mixed up its sessions. With threads the
        handle may belong to another one by then.
        """
        rs = p11_raw_session
        closed = open_alongside(rs, read_only_ok=True)
        expect_rv(rs.raw.C_CloseSession(closed), CKR_OK, context="C_CloseSession")
        more = (byref(CK_SESSION_INFO()),) if function == "C_GetSessionInfo" else ()
        classify_negative_rv(
            getattr(rs.raw, function)(closed, *more),
            (CKR_SESSION_HANDLE_INVALID, CKR_SESSION_CLOSED),
            label=f"{function} with the handle of a closed session",
            kind="lifecycle",
            operation=function,
        )

    def test_close_session_destroys_its_session_objects(
        self, p11_raw_session: Any, p11_config: Any
    ) -> None:
        """Session objects belong to their session; closing destroys them."""
        pin_bytes = get_pin_bytes(p11_config)
        if pin_bytes is None:
            pytest.skip("No PIN configured")
        rs = p11_raw_session
        flags = CKF_SERIAL_SESSION | CKF_RW_SESSION
        s1 = open_in_place(rs, flags, opener=raw_open_session)
        try:
            _login_user_raw(rs.raw, s1, pin_bytes)
            label = new_object_label()
            gen_aes_key_or_xfail(
                rs,
                attrs={CKA_TOKEN: False, CKA_LABEL: label},
                sh=s1,
            )
            close_session_quietly(rs.raw, s1)

            s2 = open_in_place(rs, flags, opener=raw_open_session)
            try:
                _login_user_raw(rs.raw, s2, pin_bytes)
                tmpl = template_from_dict({CKA_LABEL: label})
                found = find_objects(rs.raw, s2, tmpl)
                assert len(found) == 0, "Session object survived session close"
            finally:
                _logout_safe(rs.raw, s2)
                close_session_quietly(rs.raw, s2)
        except Exception:
            # If s1 wasn't closed yet, try closing
            close_session_quietly(rs.raw, s1)
            raise

    @pytest.mark.subprocess
    def test_closed_session_object_handle_is_refused(
        self, p11_raw_session: Any, p11_config: Any
    ) -> None:
        """The handle of a session key is invalid in every session once its session is closed.

        PKCS#11 v3.2 section 5.6.2: closing a session destroys its session objects "even if the
        application has other sessions 'using' the objects". A child process uses the handle
        from a second session before the close (control) and after it.
        """
        rs = p11_raw_session
        skip_unless_mechanism_flag(rs, int(CKM_AES_KEY_GEN), int(CKF_GENERATE))
        block_cipher_or_skip(rs, int(CKF_ENCRYPT))
        label = "session key used after C_CloseSession of its session"
        result = run_probe(
            "operation_state_uaf",
            {
                "module_path": str(p11_config.module),
                "slot_id": p11_config.slot,
                "probe": "closed_session",
            },
            pin=pin_from_config(p11_config),
            coverage="session",
            interface=getattr(p11_config, "interface", "auto"),
        )
        assert_subprocess_no_crash(
            result.returncode,
            result.stdout,
            result.stderr,
            context=label,
            observation=result.observation,
        )
        check_probe_refusal(rs, result.stdout)
        reports = re.findall(r"^(C_\w+):0x([0-9a-f]+)$", result.stdout, re.MULTILINE)
        codes = {operation: int(value, 16) for operation, value in reports}
        completed = [op for op in ("C_GetAttributeValue", "C_Encrypt") if codes.get(op) == CKR_OK]
        if completed:
            fail_as(
                "self_contradiction",
                kind="lifecycle",
                label=label,
                operation=completed[-1],
                actual=CKR_OK,
                summary=f"{label}: {' and '.join(completed)} completed on the destroyed key",
            )
        for operation, expected in (
            ("C_GetAttributeValue", CKR_OBJECT_HANDLE_INVALID),
            ("C_EncryptInit", CKR_KEY_HANDLE_INVALID),
            ("C_Encrypt", CKR_KEY_HANDLE_INVALID),
        ):
            rv = codes.get(operation)
            if rv is None:  # C_Encrypt runs only after an accepted C_EncryptInit.
                assert operation == "C_Encrypt", f"the child did not report {operation}"
            elif rv == CKR_OK:  # C_Encrypt then refused, so the key was not used.
                record_as(
                    "honest_deviation",
                    kind="lifecycle",
                    label=f"{label}: refused only by C_Encrypt",
                    operation=operation,
                    expected=expected,
                    actual=rv,
                )
            else:
                negative_rv_record(
                    rv, (expected,), label=label, kind="lifecycle", operation=operation
                )
        raise_strongest(get_records())

    def test_token_object_survives_session_close(
        self, p11_raw_session: Any, p11_config: Any
    ) -> None:
        """Token objects (CKA_TOKEN=True) persist across session close."""
        pin_bytes = get_pin_bytes(p11_config)
        if pin_bytes is None:
            pytest.skip("No PIN configured")
        rs = p11_raw_session
        flags = CKF_SERIAL_SESSION | CKF_RW_SESSION
        label = new_object_label()
        s1 = open_in_place(rs, flags, opener=raw_open_session)
        try:
            _login_user_raw(rs.raw, s1, pin_bytes)
            key_h = gen_aes_key_or_xfail(
                rs,
                attrs={CKA_TOKEN: True, CKA_LABEL: label},
                sh=s1,
            )
            assert key_h != 0
        finally:
            _logout_safe(rs.raw, s1)
            close_session_quietly(rs.raw, s1)

        s2 = open_in_place(rs, flags, opener=raw_open_session)
        try:
            _login_user_raw(rs.raw, s2, pin_bytes)
            tmpl = template_from_dict({CKA_LABEL: label})
            found = find_objects(rs.raw, s2, tmpl)
            assert len(found) >= 1, "Token object did not survive session close"
            destroy_labeled(rs.raw, s2, found, label)
        finally:
            _logout_safe(rs.raw, s2)
            close_session_quietly(rs.raw, s2)


# ---------------------------------------------------------------------------
# RW vs RO session state
# ---------------------------------------------------------------------------


class TestROvsRWSessionState:
    """Verify R/O vs R/W session differences per spec."""

    def test_ro_session_can_login_user(self, p11_raw_session: Any, p11_config: Any) -> None:
        """R/O session allows C_Login(USER)."""
        pin_bytes = get_pin_bytes(p11_config)
        if pin_bytes is None:
            pytest.skip("No PIN configured")
        rs = p11_raw_session
        flags = CKF_SERIAL_SESSION
        test_sh = open_in_place(rs, flags, opener=raw_open_session)
        try:
            with logged_out(rs, pin_bytes, sh=test_sh):
                login_after_logout(rs, test_sh, pin_bytes)
                require_state(
                    rs, test_sh, (int(CKS_RO_USER_FUNCTIONS),), label="R/O session after login"
                )
        finally:
            close_session_quietly(rs.raw, test_sh)

    def test_ro_session_cannot_create_token_objects(
        self, p11_raw_session: Any, p11_config: Any
    ) -> None:
        """R/O session cannot create CKA_TOKEN=True objects."""
        pin_bytes = get_pin_bytes(p11_config)
        if pin_bytes is None:
            pytest.skip("No PIN configured")
        rs = p11_raw_session
        flags = CKF_SERIAL_SESSION
        test_sh = open_in_place(rs, flags, opener=raw_open_session)
        try:
            _login_user_raw(rs.raw, test_sh, pin_bytes)

            from pkcs11_check.raw.pack import attr_bool, attr_ulong, template
            from pkcs11_check.raw.types_std import (
                CK_OBJECT_HANDLE,
                CKA_KEY_TYPE,
                CKA_VALUE_LEN,
                CKK_AES,
                CKM_AES_KEY_GEN,
            )

            tmpl = template(
                attr_ulong(CKA_CLASS, CKO_SECRET_KEY),
                attr_ulong(CKA_KEY_TYPE, CKK_AES),
                attr_ulong(CKA_VALUE_LEN, normal_size(rs, AES, 128) // 8),
                attr_bool(CKA_TOKEN, True),
                attr_bytes(CKA_LABEL, own := new_label()),
            )
            from pkcs11_check.raw.pack import mech_simple

            mech = mech_simple(CKM_AES_KEY_GEN)
            key_h = CK_OBJECT_HANDLE(0)
            rv = rs.raw.C_GenerateKey(test_sh, mech.byref(), tmpl.ptr, tmpl.count, byref(key_h))
            fail_if_done(
                rv,
                (CKR_SESSION_READ_ONLY,),
                function="C_GenerateKey",
                label="C_GenerateKey with CKA_TOKEN=True on a read-only session",
                happened=lambda: made_with_label(rs, own, CKA_TOKEN),
            )
            _xfail_if_aes_setup_rv(
                rs,
                rv,
                "AES_KEY_GEN advertised but RO token-object setup is not operational",
            )
            classify_negative_rv(
                rv,
                (CKR_SESSION_READ_ONLY,),
                label="C_GenerateKey with CKA_TOKEN=True on a read-only session",
            )
        finally:
            _logout_safe(rs.raw, test_sh)
            close_session_quietly(rs.raw, test_sh)

    def test_ro_session_can_create_session_objects(
        self, p11_raw_session: Any, p11_config: Any
    ) -> None:
        """R/O session can create session objects (CKA_TOKEN=False)."""
        pin_bytes = get_pin_bytes(p11_config)
        if pin_bytes is None:
            pytest.skip("No PIN configured")
        rs = p11_raw_session
        flags = CKF_SERIAL_SESSION
        test_sh = open_in_place(rs, flags, opener=raw_open_session)
        try:
            _login_user_raw(rs.raw, test_sh, pin_bytes)
            key_h = key_of_read_only_session(rs, test_sh)
            assert key_h != 0, "C_GenerateKey returned CKR_OK and the handle 0"
            destroy_quietly(rs.raw, test_sh, key_h)
        finally:
            _logout_safe(rs.raw, test_sh)
            close_session_quietly(rs.raw, test_sh)

    def test_ro_session_can_digest(self, p11_raw_session: Any, p11_config: Any) -> None:
        """R/O session can perform digest (no key needed)."""
        rs = p11_raw_session
        skip_unless_mechanism(rs, "SHA256")
        flags = CKF_SERIAL_SESSION
        test_sh = open_in_place(rs, flags, opener=raw_open_session)
        try:
            # The login of the run ends if it had to close its session for this one.
            _login_user_raw(rs.raw, test_sh, get_pin_bytes(p11_config))
            data = b"RO session digest"
            require_digest(digest_single(rs.raw, test_sh, CKM_SHA256, data), data)
        finally:
            close_session_quietly(rs.raw, test_sh)

    def test_so_login_requires_rw_session(self, p11_raw_session: Any, p11_config: Any) -> None:
        """C_Login(SO) on an R/O session must fail."""
        pin_bytes = get_pin_bytes(p11_config)
        if pin_bytes is None:
            pytest.skip("No PIN configured")
        rs = p11_raw_session
        so_pin, explicit = resolve_so_pin(p11_config)
        if so_pin is None:
            pytest.skip(NO_SO_PIN)  # a module that looks at the PIN first would count a try
        guard_so_lockout(rs.raw, rs.slot_id, explicit=explicit)
        flags = CKF_SERIAL_SESSION
        test_sh = open_in_place(rs, flags, opener=raw_open_session)
        try:
            # With the user logged in, a module may as well name the other user.
            with logged_out(rs, pin_bytes, sh=test_sh):
                pin_buf = (CK_UTF8CHAR * len(so_pin))(*so_pin)
                rv = rs.raw.C_Login(test_sh, CKU_SO, pin_buf, len(so_pin))
                skip_if_so_pin_rejected(rv, explicit=explicit)
                classify_negative_rv(
                    rv,
                    (CKR_SESSION_READ_ONLY_EXISTS,),
                    label="C_Login(SO) on a read-only session (SO requires a R/W session)",
                )
        finally:
            close_session_quietly(rs.raw, test_sh)


# ---------------------------------------------------------------------------
# Logout without login
# ---------------------------------------------------------------------------


@pytest.mark.login_state
class TestLogoutWithoutLogin:
    """Verify behaviour when logout is called without prior login."""

    def test_logout_without_login_raises(self, p11_raw_session: Any, p11_config: Any) -> None:
        """C_Logout without prior C_Login should raise CKR_USER_NOT_LOGGED_IN."""
        rs = p11_raw_session
        flags = CKF_SERIAL_SESSION | CKF_RW_SESSION

        # Clear any residual token-level login
        cleanup_sh = open_in_place(rs, flags, opener=raw_open_session)
        try:
            log_out(rs, cleanup_sh)
        finally:
            close_session_quietly(rs.raw, cleanup_sh)

        test_sh = open_in_place(rs, flags, opener=raw_open_session)
        try:
            # Now no login should be active on this token
            rv = rs.raw.C_Logout(test_sh)
            if rv == CKR_USER_NOT_LOGGED_IN:
                pass  # Correct per spec
            elif rv == CKR_OK:
                # Some modules silently accept logout without login
                from pkcs11_check.compliance import ComplianceLevel, note

                note(
                    "C_Logout without prior C_Login did not raise CKR_USER_NOT_LOGGED_IN",
                    ComplianceLevel.NOT_RECOMMENDED,
                    reference="PKCS#11 spec: C_Logout when not logged in",
                )
            else:
                classify_refusal(
                    rv,
                    (CKR_USER_NOT_LOGGED_IN,),
                    label="C_Logout without prior C_Login",
                    operation="C_Logout",
                )
        finally:
            close_session_quietly(rs.raw, test_sh)


# ---------------------------------------------------------------------------
# Session context manager equivalent
# ---------------------------------------------------------------------------


def _judge_closed_handle(function: str, rv: int) -> None:
    """``function`` got the handle of a session that was closed."""
    if rv == CKR_OK:
        from pkcs11_check.compliance import ComplianceLevel, note

        note(
            f"{function} returned CKR_OK on a closed session handle "
            "(spec requires CKR_SESSION_HANDLE_INVALID or CKR_SESSION_CLOSED)",
            ComplianceLevel.NOT_RECOMMENDED,
            reference="PKCS#11 spec session-management functions",
        )
        fail_as(
            "self_contradiction",
            kind="lifecycle",
            label=f"{function}:stale-session-handle",
            operation=function,
            mechanism=None,
            inherit_mechanism=False,
            actual=rv,
            expected=[CKR_SESSION_HANDLE_INVALID, CKR_SESSION_CLOSED],
            summary=(
                f"Module returns CKR_OK on {function} with a stale (closed) session handle "
                "(spec requires CKR_SESSION_HANDLE_INVALID or CKR_SESSION_CLOSED)"
            ),
        )
    classify_rv_validity_or_none(
        rv,
        label=f"{function}:stale-session-handle",
        operation=function,
        kind="lifecycle",
        expected=[CKR_SESSION_HANDLE_INVALID, CKR_SESSION_CLOSED],
    )
    assert rv in (
        CKR_SESSION_HANDLE_INVALID,
        CKR_SESSION_CLOSED,
    ), f"Expected SESSION_HANDLE_INVALID or SESSION_CLOSED, got {ckr_name(rv)}"


class TestSessionContextManager:
    """Verify session open/close lifecycle."""

    def test_open_close_session_works(self, p11_raw_session: Any, p11_config: Any) -> None:
        """Opening and closing a session works cleanly.

        After closing a session, operations on the stale handle must return
        CKR_SESSION_HANDLE_INVALID or CKR_SESSION_CLOSED per the PKCS#11 spec
        session-management functions.

        Asked with C_GetSessionInfo, which every module has, and with C_GenerateRandom: some
        modules check the handle in the one and not in the other. A module that takes a closed
        handle (handle reuse or session ID recycling) contradicts its own C_CloseSession.
        """
        rs = p11_raw_session
        flags = usual_flags(rs.slot_id)
        test_sh = open_in_place(rs, flags, opener=raw_open_session)
        reported = get_session_info(rs.raw, test_sh)["flags"]
        assert (reported ^ flags) & CKF_RW_SESSION == 0, (
            f"a session was opened with the flags {flags:#x}, and C_GetSessionInfo says "
            f"{reported:#x}"
        )
        close_session_quietly(rs.raw, test_sh)

        # Session should be closed - operations should fail
        _judge_closed_handle(
            "C_GetSessionInfo", rs.raw.C_GetSessionInfo(test_sh, byref(CK_SESSION_INFO()))
        )
        rv = rs.raw.C_GenerateRandom(test_sh, (c_ubyte * 8)(), 8)
        no_generator = rv in (CKR_RANDOM_NO_RNG, CKR_FUNCTION_NOT_SUPPORTED)
        if not (no_generator and token_has_no_generator(rs)):
            _judge_closed_handle("C_GenerateRandom", rv)

    def test_open_close_with_login(self, p11_raw_session: Any, p11_config: Any) -> None:
        """Session with user login works end-to-end."""
        pin_bytes = get_pin_bytes(p11_config)
        if pin_bytes is None:
            pytest.skip("No PIN configured")
        rs = p11_raw_session
        flags = CKF_SERIAL_SESSION | CKF_RW_SESSION
        test_sh = open_in_place(rs, flags, opener=raw_open_session)
        try:
            _login_user_raw(rs.raw, test_sh, pin_bytes)
            key_h = gen_aes_key_or_xfail(
                rs,
                attrs={CKA_TOKEN: False, CKA_PRIVATE: True},
                sh=test_sh,
            )
            assert key_h != 0
            destroy_quietly(rs.raw, test_sh, key_h)
        finally:
            _logout_safe(rs.raw, test_sh)
            close_session_quietly(rs.raw, test_sh)


# ---------------------------------------------------------------------------
# Login type specificity
# ---------------------------------------------------------------------------


class TestLoginTypeSpecificity:
    """Verify that different login types result in appropriate state."""

    def test_user_login_creates_session_objects(
        self, p11_raw_session: Any, p11_config: Any
    ) -> None:
        """USER login allows creating private session objects."""
        pin_bytes = get_pin_bytes(p11_config)
        if pin_bytes is None:
            pytest.skip("No PIN configured")
        rs = p11_raw_session
        flags = CKF_SERIAL_SESSION | CKF_RW_SESSION
        test_sh = open_in_place(rs, flags, opener=raw_open_session)
        try:
            _login_user_raw(rs.raw, test_sh, pin_bytes)
            key_h = gen_aes_key_or_xfail(
                rs,
                attrs={CKA_TOKEN: False, CKA_PRIVATE: True},
                sh=test_sh,
            )
            assert key_h != 0
            destroy_quietly(rs.raw, test_sh, key_h)
        finally:
            _logout_safe(rs.raw, test_sh)
            close_session_quietly(rs.raw, test_sh)

    def test_generate_random_without_login(self, p11_raw_session: Any, p11_config: Any) -> None:
        """C_GenerateRandom works in public state, unless the token wants a login for it."""
        rs = p11_raw_session
        skip_unless_generate_random_supported(rs, length=16)
        flags = CKF_SERIAL_SESSION | CKF_RW_SESSION
        test_sh = open_in_place(rs, flags, opener=raw_open_session)
        try:
            with used_without_login(rs, get_pin_bytes(p11_config)):
                rand = generate_random(rs.raw, test_sh, 16)
            assert len(rand) == 16  # 128 bits = 16 bytes
        finally:
            close_session_quietly(rs.raw, test_sh)

    def test_digest_without_login(self, p11_raw_session: Any, p11_config: Any) -> None:
        """C_Digest works in public state, unless the token wants a login for it."""
        rs = p11_raw_session
        skip_unless_mechanism(rs, "SHA256")
        flags = CKF_SERIAL_SESSION | CKF_RW_SESSION
        test_sh = open_in_place(rs, flags, opener=raw_open_session)
        try:
            with used_without_login(rs, get_pin_bytes(p11_config)):
                digest = digest_single(rs.raw, test_sh, CKM_SHA256, b"no-login-digest")
            require_digest(digest, b"no-login-digest")
        finally:
            close_session_quietly(rs.raw, test_sh)
