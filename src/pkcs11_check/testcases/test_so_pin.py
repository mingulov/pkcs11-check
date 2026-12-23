"""SO (Security Officer) login and PIN management tests.

Tests C_Login with CKU_SO, C_InitPIN, C_SetPIN.
Marked @destructive - these modify token PIN state.

Note: These tests require --p11-destructive flag AND knowledge of the
SO PIN. Many modules use a default SO PIN equal to the user PIN at init time.
Tests skip if SO login fails.

QC11c (below) adds a sacrificial-token provisioning journey: InitToken ->
SO -> InitPIN -> USER -> SetPIN -> old rejected/new accepted -> restart ->
verify, ALL on throwaway tokens behind the explicit capability, judged
against declared behavior (genuinely unsupported steps become an explicit
unexercised-lifecycle outcome, never a green journey).
"""

from __future__ import annotations

from contextlib import AbstractContextManager, ExitStack, suppress
from ctypes import byref
from typing import Any

import pytest

from pkcs11_check.classification import (
    Classification,
    fail_as,
    raise_strongest,
    record_as,
    xfail_as,
)
from pkcs11_check.raw.bootstrap import (
    close_session_quietly,
    login_user,
)
from pkcs11_check.raw.bootstrap import (
    open_session as raw_open_session,
)
from pkcs11_check.raw.recipes import (
    destroy_quietly,
    gen_aes_key,
    set_pin,
)
from pkcs11_check.raw.rv import ckr_name, is_standard_ckr, is_vendor_defined_ckr
from pkcs11_check.raw.types_std import (
    CK_TOKEN_INFO,
    CK_UTF8CHAR,
    CKF_TOKEN_INITIALIZED,
    CKF_USER_PIN_INITIALIZED,
    CKR_ARGUMENTS_BAD,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_OK,
    CKR_PIN_INCORRECT,
    CKR_PIN_INVALID,
    CKR_PIN_LEN_RANGE,
    CKR_PIN_LOCKED,
    CKR_SESSION_READ_ONLY,
    CKR_TOKEN_WRITE_PROTECTED,
    CKR_USER_ALREADY_LOGGED_IN,
    CKR_USER_ANOTHER_ALREADY_LOGGED_IN,
    CKR_USER_NOT_LOGGED_IN,
    CKR_USER_PIN_NOT_INITIALIZED,
    CKR_USER_TYPE_INVALID,
    CKU_SO,
    CKU_USER,
)
from pkcs11_check.testcases import _throwaway_token as throwaway
from pkcs11_check.testcases._further_session import further_or_own_session
from pkcs11_check.testcases._login_state import (
    judge_wrong_pin,
    logged_out,
    officer_login_after,
    skip_at_pin_reader,
)
from pkcs11_check.testcases._probes import token_admin
from pkcs11_check.testcases._so_login import NO_SO_PIN, guard_so_lockout, resolve_so_pin
from pkcs11_check.testcases._subprocess_preamble import wrong_pin_like
from pkcs11_check.testcases.conftest import (
    classify_negative_rv,
    get_pin_bytes,
    is_known_error,
    xfail_if_known_ckr,
)

# SO-login guards classify 3-way via classify_negative_rv: a wrong-PIN /
# conflicting SO login that succeeds (CKR_OK) -> fail, the spec-preferred code
# -> pass, any other clean reject (CKR_PIN_LOCKED, CKR_ARGUMENTS_BAD, ...) ->
# xfail.


def _session_for_call(rs: Any) -> AbstractContextManager[int]:
    """A further session for the call; the test's own where the token has no other."""
    return further_or_own_session(rs, opener=raw_open_session, closer=close_session_quietly)


_SET_PIN_POLICY_REJECT_RVS = (
    CKR_ARGUMENTS_BAD,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_PIN_INCORRECT,
    CKR_PIN_INVALID,
    CKR_PIN_LEN_RANGE,
    CKR_PIN_LOCKED,
    CKR_SESSION_READ_ONLY,
    CKR_TOKEN_WRITE_PROTECTED,
    CKR_USER_NOT_LOGGED_IN,
)

_SET_PIN_RUNTIME_REJECT_RVS = (
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_GENERAL_ERROR,
)

pytestmark = [pytest.mark.security, pytest.mark.destructive]


class TestSOLogin:
    """Test Security Officer login behavior."""

    def test_so_login_wrong_pin(self, p11_raw_session: Any, p11_config: Any) -> None:
        """SO login with wrong PIN must fail."""
        rs = p11_raw_session
        # Deliberate wrong-PIN probe: burns one SO retry-counter step. Only run
        # with a pristine counter - skip if ANY CKF_SO_PIN_* counter flag is set.
        so_pin, _ = resolve_so_pin(p11_config)
        if so_pin is None:
            pytest.skip(NO_SO_PIN)  # no good SO login would follow the wrong one
        skip_at_pin_reader(rs)
        guard_so_lockout(rs.raw, rs.slot_id, explicit=False, require_pristine=True)
        with _session_for_call(rs) as test_sh:
            wrong_pin = wrong_pin_like(so_pin)
            pin_buf = (CK_UTF8CHAR * len(wrong_pin))(*wrong_pin)
            # With the user logged in, the module refuses before it looks at the PIN.
            with logged_out(rs, get_pin_bytes(p11_config)):
                with officer_login_after(rs, test_sh, so_pin):
                    rv = rs.raw.C_Login(test_sh, CKU_SO, pin_buf, len(wrong_pin))
                    judge_wrong_pin(
                        rs,
                        rv,
                        (CKR_PIN_INCORRECT,),
                        label="C_Login(SO) with a wrong SO PIN",
                        user_type=CKU_SO,
                    )

    def test_user_and_so_cannot_coexist(self, p11_raw_session: Any, p11_config: Any) -> None:
        """Cannot login as SO when already logged in as user (same session)."""
        rs = p11_raw_session
        # p11_raw_session is already logged in as user
        # Trying SO login should fail
        so_pin, explicit = resolve_so_pin(p11_config)
        if so_pin is None:
            pytest.skip(NO_SO_PIN)
        if get_pin_bytes(p11_config) is None:
            pytest.skip("No PIN configured")  # without the user PIN nobody is logged in
        guard_so_lockout(rs.raw, rs.slot_id, explicit=explicit)
        pin_buf = (CK_UTF8CHAR * len(so_pin))(*so_pin)
        rv = rs.raw.C_Login(rs.sh, CKU_SO, pin_buf, len(so_pin))
        # M-19: a *different* user type already logged in -> ANOTHER_ALREADY
        # (ALREADY is same-type double login; see CKR_SESSION table entry).
        classify_negative_rv(
            rv,
            (CKR_USER_ANOTHER_ALREADY_LOGGED_IN,),
            label="C_Login(SO) while already logged in as USER on the same session",
        )

    def test_so_empty_pin_must_not_fail_open(self, p11_raw_session: Any) -> None:
        """SO login with an empty PIN on an unprovisioned token must be rejected.

        PKCS#11 §11.4 C_Login: authentication must not succeed unless a valid
        credential was previously established via C_InitToken/C_SetPIN. A token
        that has never been provisioned has no SO PIN set; accepting an empty PIN
        would grant an authenticated RW_SO session without any credential, violating
        the authentication requirement (fail-open / auth bypass).

        Safety gate: if the token is already provisioned (CKF_TOKEN_INITIALIZED or
        CKF_USER_PIN_INITIALIZED set), this probe is not applicable — the token has
        a real SO PIN and the empty-PIN rejection does not distinguish auth enforcement
        from PIN mismatch.  Skip without mutating any state.
        """
        rs = p11_raw_session

        # This probe deliberately does NOT call guard_so_lockout (unlike the other
        # CKU_SO login sites in this module): the applicability gate below already
        # skips whenever CKF_TOKEN_INITIALIZED or CKF_USER_PIN_INITIALIZED is set,
        # and any token exposing SO-counter flags is necessarily provisioned - so
        # this probe can never reach C_Login on a real, counter-bearing token.

        # Safety gate: read token flags (read-only, no state mutation).
        token_info = CK_TOKEN_INFO()
        info_rv = rs.raw.C_GetTokenInfo(rs.slot_id, byref(token_info))
        if info_rv == CKR_OK:
            flags = token_info.flags
            if (flags & CKF_TOKEN_INITIALIZED) or (flags & CKF_USER_PIN_INITIALIZED):
                pytest.skip(
                    "token already provisioned — empty-SO-PIN fail-open probe not applicable"
                )

        # Probe: open a RW session and attempt SO login with an empty PIN.
        # Only read-only C_GetTokenInfo has run so far; nothing has mutated token state.
        with _session_for_call(rs) as probe_sh:
            # An empty PIN is a NON-NULL pointer to a zero-length buffer with ulPinLen=0.
            # A NULL pPin (per PKCS#11 §11.4) would request the protected authentication
            # path instead, which is a different operation than an empty-PIN credential.
            empty_pin = (CK_UTF8CHAR * 1)()
            rv = rs.raw.C_Login(probe_sh, CKU_SO, empty_pin, 0)
            if rv == CKR_OK:
                # Authenticated RW_SO session granted with no credential: auth fail-open.
                # Logout best-effort before classifying (do NOT mutate state while logged in).
                rs.raw.C_Logout(probe_sh)
                fail_as(
                    "self_contradiction",
                    kind="policy",
                    label=(
                        "SO login with an empty PIN succeeded on an unprovisioned token"
                        " (authentication fail-open / bypass)"
                    ),
                )
            classify_negative_rv(
                rv,
                (
                    CKR_PIN_INCORRECT,
                    CKR_PIN_LEN_RANGE,
                    CKR_USER_PIN_NOT_INITIALIZED,
                    CKR_USER_TYPE_INVALID,
                    CKR_ARGUMENTS_BAD,
                ),
                label="C_Login(SO, empty PIN) on an unprovisioned token is rejected",
                kind="policy",
            )


class TestSetPIN:
    """Test C_SetPIN - user changes their own PIN."""

    def test_set_pin_changes_pin(self, p11_raw_session: Any, p11_config: Any) -> None:
        """User can change their PIN, then login with new PIN."""
        pin_bytes = get_pin_bytes(p11_config)
        if pin_bytes is None:
            pytest.skip("No PIN configured")
        rs = p11_raw_session

        new_pin = pin_bytes + b"X"

        # Open a session and change the PIN
        with _session_for_call(rs) as s1:
            login_user(rs.raw, s1, CKU_USER, pin_bytes)
            try:
                set_pin(rs.raw, s1, pin_bytes, new_pin)
            except AssertionError as exc:
                if is_known_error(exc, _SET_PIN_POLICY_REJECT_RVS):
                    pytest.skip(f"C_SetPIN not usable with configured token policy: {exc}")
                xfail_if_known_ckr(
                    exc,
                    _SET_PIN_RUNTIME_REJECT_RVS,
                    "C_SetPIN rejected valid PIN-change setup",
                )
                raise  # unreachable
            rs.raw.C_Logout(s1)

        # Login with new PIN should work
        second = ExitStack()
        try:
            s2 = second.enter_context(_session_for_call(rs))
        except BaseException:
            # No new session to restore in: the changed PIN must not stay.
            with suppress(AssertionError):
                set_pin(rs.raw, rs.sh, new_pin, pin_bytes)
            raise
        with second:
            try:
                login_user(rs.raw, s2, CKU_USER, new_pin)
                key_h = gen_aes_key(rs.raw, s2, 256)
                assert key_h != 0
                destroy_quietly(rs.raw, s2, key_h)
            finally:
                # Restore original PIN
                try:
                    set_pin(rs.raw, s2, new_pin, pin_bytes)
                except AssertionError:
                    pass  # audit-ok: best-effort PIN restore in cleanup, not the tested claim
                rs.raw.C_Logout(s2)


# --- QC11c: sacrificial provisioning journey (#52.8) ----------------------------

_QC11C_JOURNEY_POSITIVE_STEPS = ("init_token", "so_login", "init_pin", "user_login", "set_pin")
_QC11C_STEP_OPERATIONS = {
    "init_token": "C_InitToken",
    "so_login": "C_Login",
    "init_pin": "C_InitPIN",
    "user_login": "C_Login",
    "set_pin": "C_SetPIN",
    "old_rejected": "C_Login",
    "new_accepted": "C_Login",
    "create_canary": "C_CreateObject",
}
_QC11C_CANONICAL_OLD_REJECTED = (int(CKR_PIN_INCORRECT),)
#: C_Login answers that deny the user PIN which C_InitPIN has just set.
_QC11C_PIN_DENIED = (int(CKR_USER_PIN_NOT_INITIALIZED), int(CKR_PIN_INCORRECT))


def _qc11c_step_map(trace: token_admin.AdminTrace) -> dict[str, int]:
    by_name: dict[str, int] = {}
    for step in trace.steps:
        by_name.setdefault(step.name, step.rv)
    return by_name


def _assess_old_new_login(
    by_name: dict[str, int],
    label: str,
    records: list[Classification],
    detail: dict[str, Any],
    *,
    old_accepted_phrase: str,
    new_refused_infix: str,
) -> None:
    """Classify the old-rejected / new-accepted login probes.

    Shared by the journey and persistence assessors. The two summary
    wordings differ per assessor ("after SetPIN" vs "after restart")
    and arrive as fragments; everything else is identical.
    """
    old = by_name.get("old_rejected")
    assert old is not None, f"{label}: missing old_rejected step"
    if old == int(CKR_OK):
        records.append(
            record_as(
                "accepted_invalid",
                kind="lifecycle",
                label=f"{label}: old_rejected",
                operation="C_Login",
                mechanism=None,
                inherit_mechanism=False,
                expected=_QC11C_CANONICAL_OLD_REJECTED,
                actual=old,
                summary=f"{label}: old PIN {old_accepted_phrase}",
                detail=detail,
            )
        )
    elif not (is_standard_ckr(old) or is_vendor_defined_ckr(old)):
        records.append(
            record_as(
                "self_contradiction",
                kind="metadata",
                label=f"{label}: old_rejected",
                operation="C_Login",
                mechanism=None,
                inherit_mechanism=False,
                actual=old,
                summary=f"{label}: old-PIN probe returned undefined CK_RV",
                detail=detail,
            )
        )
    elif old != int(CKR_PIN_INCORRECT):
        records.append(
            record_as(
                "nonspec_reject",
                label=f"{label}: old_rejected",
                operation="C_Login",
                mechanism=None,
                inherit_mechanism=False,
                expected=_QC11C_CANONICAL_OLD_REJECTED,
                actual=old,
                summary=f"{label}: old PIN rejected with {ckr_name(old)}",
                detail=detail,
            )
        )
    new = by_name.get("new_accepted")
    assert new is not None, f"{label}: missing new_accepted step"
    if new == int(CKR_OK):
        pass
    elif not (is_standard_ckr(new) or is_vendor_defined_ckr(new)):
        records.append(
            record_as(
                "self_contradiction",
                kind="metadata",
                label=f"{label}: new_accepted",
                operation="C_Login",
                mechanism=None,
                inherit_mechanism=False,
                actual=new,
                summary=f"{label}: new-PIN probe returned undefined CK_RV",
                detail=detail,
            )
        )
    else:
        records.append(
            record_as(
                "not_operational",
                label=f"{label}: new_accepted",
                operation="C_Login",
                mechanism=None,
                inherit_mechanism=False,
                actual=new,
                summary=f"{label}: new PIN refused {new_refused_infix}with {ckr_name(new)}",
                detail=detail,
            )
        )


def _assess_provision_journey(
    trace: token_admin.AdminTrace,
) -> tuple[list[Classification], bool]:
    """Assess one journey trace; returns (records, reached-provisioned-state)."""
    by_name = _qc11c_step_map(trace)
    by_flag = dict(trace.flags)
    records: list[Classification] = []
    label = "QC11c provisioning journey"
    detail: dict[str, Any] = {
        "steps": {step.name: ckr_name(step.rv) for step in trace.steps},
        "inv": list(trace.inv_objects),
    }
    # F1: token-info reads that went undefined FAIL, even when the functional
    # legs passed (same doctrine as R19-04 phase-two snapshots).
    records.extend(token_admin.undefined_snapshot_records(trace, label=label, detail=detail))
    reached = True
    refused_name: str | None = None
    for name in _QC11C_JOURNEY_POSITIVE_STEPS:
        rv = by_name.get(name)
        assert rv is not None, f"{label}: journey trace incomplete at {name}"
        if rv == int(CKR_OK):
            continue
        reached = False
        refused_name = name
        operation = _QC11C_STEP_OPERATIONS[name]
        if name == "user_login" and rv in _QC11C_PIN_DENIED:
            records.append(
                record_as(
                    "self_contradiction",
                    kind="lifecycle",
                    label=f"{label}: {name}",
                    operation=operation,
                    mechanism=None,
                    inherit_mechanism=False,
                    expected=int(CKR_OK),
                    actual=rv,
                    summary=f"{label}: C_InitPIN returned CKR_OK, but C_Login with that PIN "
                    f"answers {ckr_name(rv)}",
                    detail=detail,
                )
            )
        elif not (is_standard_ckr(rv) or is_vendor_defined_ckr(rv)):
            records.append(
                record_as(
                    "self_contradiction",
                    kind="metadata",
                    label=f"{label}: {name}",
                    operation=operation,
                    mechanism=None,
                    inherit_mechanism=False,
                    actual=rv,
                    summary=f"{label}: {name} returned undefined CK_RV",
                    detail=detail,
                )
            )
        else:
            records.append(
                record_as(
                    "not_operational",
                    label=f"{label}: {name}",
                    operation=operation,
                    mechanism=None,
                    inherit_mechanism=False,
                    actual=rv,
                    summary=f"{label}: unexercised lifecycle: {name} refused with {ckr_name(rv)}",
                    detail=detail,
                )
            )
        break
    if not reached:
        assert refused_name is not None
        _assess_journey_refusal_fallout(trace, by_name, by_flag, refused_name, records, detail)
        return records, False
    _assess_old_new_login(
        by_name,
        label,
        records,
        detail,
        old_accepted_phrase="still accepted after SetPIN",
        new_refused_infix="",
    )
    canary = by_name.get("create_canary")
    assert canary is not None, f"{label}: missing create_canary step"
    canary_ok = canary == int(CKR_OK)
    if not canary_ok:
        if not (is_standard_ckr(canary) or is_vendor_defined_ckr(canary)):
            records.append(
                record_as(
                    "self_contradiction",
                    kind="metadata",
                    label=f"{label}: create_canary",
                    operation="C_CreateObject",
                    mechanism=None,
                    inherit_mechanism=False,
                    actual=canary,
                    summary=f"{label}: canary create returned undefined CK_RV",
                    detail=detail,
                )
            )
        else:
            records.append(
                record_as(
                    "not_operational",
                    label=f"{label}: create_canary",
                    operation="C_CreateObject",
                    mechanism=None,
                    inherit_mechanism=False,
                    actual=canary,
                    summary=f"{label}: canary create refused with {ckr_name(canary)}",
                    detail=detail,
                )
            )
    if canary_ok:
        if not trace.inv_objects:
            records.append(
                record_as(
                    "not_operational",
                    label=f"{label}: inventory",
                    operation="C_FindObjects",
                    mechanism=None,
                    inherit_mechanism=False,
                    summary=f"{label}: canary inventory unreadable",
                    detail=detail,
                )
            )
        elif trace.inv_objects[-1] == 0:
            records.append(
                record_as(
                    "self_contradiction",
                    kind="lifecycle",
                    label=f"{label}: inventory",
                    operation="C_FindObjects",
                    mechanism=None,
                    inherit_mechanism=False,
                    summary=f"{label}: canary created-then-gone",
                    detail=detail,
                )
            )
    after_init = by_flag.get("after_init_token")
    if after_init is not None and not (after_init & int(CKF_TOKEN_INITIALIZED)):
        records.append(
            record_as(
                "honest_deviation",
                kind="metadata",
                label=f"{label}: after_init_token",
                operation="C_GetTokenInfo",
                mechanism=None,
                inherit_mechanism=False,
                summary=f"{label}: TOKEN_INITIALIZED unset after successful InitToken",
                detail=detail,
            )
        )
    after_ip = by_flag.get("after_init_pin")
    if after_ip is not None and not (after_ip & int(CKF_USER_PIN_INITIALIZED)):
        records.append(
            record_as(
                "honest_deviation",
                kind="metadata",
                label=f"{label}: after_init_pin",
                operation="C_GetTokenInfo",
                mechanism=None,
                inherit_mechanism=False,
                summary=f"{label}: USER_PIN_INITIALIZED unset after successful InitPIN",
                detail=detail,
            )
        )
    return records, True


def _assess_journey_refusal_fallout(
    trace: token_admin.AdminTrace,
    by_name: dict[str, int],
    by_flag: dict[str, int | None],
    refused_name: str,
    records: list[Classification],
    detail: dict[str, Any],
) -> None:
    """No-mutation checks for the refused provisioning step (refused ops stay inert)."""
    label = "QC11c provisioning journey"
    if refused_name == "init_pin":
        after = by_flag.get("after_init_pin")
        if after is not None and (after & int(CKF_USER_PIN_INITIALIZED)):
            records.append(
                record_as(
                    "self_contradiction",
                    kind="lifecycle",
                    label=f"{label}: after_init_pin",
                    operation="C_GetTokenInfo",
                    mechanism=None,
                    inherit_mechanism=False,
                    summary=f"{label}: refused InitPIN left USER_PIN_INITIALIZED set",
                    detail=detail,
                )
            )
        return
    if refused_name != "set_pin":
        return
    old_probe = by_name.get("verify:old_after_refused_setpin")
    new_probe = by_name.get("verify:new_after_refused_setpin")
    assert old_probe is not None and new_probe is not None, (
        f"{label}: missing verify steps after refused SetPIN"
    )
    if new_probe == int(CKR_OK):
        records.append(
            record_as(
                "self_contradiction",
                kind="lifecycle",
                label=f"{label}: verify:new_after_refused_setpin",
                operation="C_Login",
                mechanism=None,
                inherit_mechanism=False,
                actual=new_probe,
                summary=f"{label}: SetPIN refused yet new PIN works",
                detail=detail,
            )
        )
    elif not (is_standard_ckr(new_probe) or is_vendor_defined_ckr(new_probe)) or not (
        is_standard_ckr(old_probe) or is_vendor_defined_ckr(old_probe)
    ):
        records.append(
            record_as(
                "self_contradiction",
                kind="metadata",
                label=f"{label}: verify",
                operation="C_Login",
                mechanism=None,
                inherit_mechanism=False,
                summary=f"{label}: no-mutation probes returned undefined CK_RV",
                detail=detail,
            )
        )
    elif old_probe == int(CKR_OK) and new_probe == int(CKR_PIN_INCORRECT):
        pass
    elif old_probe == int(CKR_OK):
        records.append(
            record_as(
                "nonspec_reject",
                label=f"{label}: verify:new_after_refused_setpin",
                operation="C_Login",
                mechanism=None,
                inherit_mechanism=False,
                expected=_QC11C_CANONICAL_OLD_REJECTED,
                actual=new_probe,
                summary=(
                    f"{label}: new PIN rejected with {ckr_name(new_probe)} after refused SetPIN"
                ),
                detail=detail,
            )
        )
    else:
        records.append(
            record_as(
                "not_operational",
                label=f"{label}: verify:old_after_refused_setpin",
                operation="C_Login",
                mechanism=None,
                inherit_mechanism=False,
                actual=old_probe,
                summary=f"{label}: old-PIN login refused after refused SetPIN (state unreadable)",
                detail=detail,
            )
        )
    after_refused = by_flag.get("after_refused_setpin")
    if after_refused is not None and not (after_refused & int(CKF_USER_PIN_INITIALIZED)):
        records.append(
            record_as(
                "self_contradiction",
                kind="lifecycle",
                label=f"{label}: after_refused_setpin",
                operation="C_GetTokenInfo",
                mechanism=None,
                inherit_mechanism=False,
                summary=f"{label}: refused SetPIN cleared USER_PIN_INITIALIZED",
                detail=detail,
            )
        )


def _canary_established(phase1: token_admin.AdminTrace) -> bool:
    """True when phase 1 proved a live canary (created OK and inventoried present)."""
    if _qc11c_step_map(phase1).get("create_canary") != int(CKR_OK):
        return False
    return bool(phase1.inv_objects) and phase1.inv_objects[-1] > 0


def _assess_provision_persistence(
    trace: token_admin.AdminTrace, *, canary_established: bool
) -> list[Classification]:
    """Assess the restart re-verification trace (new PIN works, old rejected, canary kept)."""
    by_name = _qc11c_step_map(trace)
    records: list[Classification] = []
    label = "QC11c provisioning persistence"
    detail: dict[str, Any] = {
        "steps": {step.name: ckr_name(step.rv) for step in trace.steps},
        "inv": list(trace.inv_objects),
    }
    # F1: token-info reads that went undefined FAIL, even when the functional
    # legs passed (same doctrine as R19-04 phase-two snapshots).
    records.extend(token_admin.undefined_snapshot_records(trace, label=label, detail=detail))
    _assess_old_new_login(
        by_name,
        label,
        records,
        detail,
        old_accepted_phrase="accepted after restart",
        new_refused_infix="after restart ",
    )
    # Without phase-1 establishment the canary leg is unexercised (the phase-1
    # setup-failure records carry the verdict); only an established-then-lost
    # canary proves a persistence failure.
    if not canary_established:
        return records
    if not trace.inv_objects:
        records.append(
            record_as(
                "not_operational",
                label=f"{label}: inventory",
                operation="C_FindObjects",
                mechanism=None,
                inherit_mechanism=False,
                summary=f"{label}: canary inventory unreadable after restart",
                detail=detail,
            )
        )
    elif trace.inv_objects[-1] == 0:
        records.append(
            record_as(
                "self_contradiction",
                kind="lifecycle",
                label=f"{label}: inventory",
                operation="C_FindObjects",
                mechanism=None,
                inherit_mechanism=False,
                summary=f"{label}: canary lost across restart",
                detail=detail,
            )
        )
    return records


def _raise_qc11c_fail_grades(records: list[Classification]) -> None:
    """Raise the strongest fail-grade record; xfail grades never preempt a skip."""
    fails = [rec for rec in records if rec.outcome == "fail"]
    if fails:
        raise_strongest(fails)


def _qc11c_snapshot_detail(trace: token_admin.AdminTrace) -> dict[str, Any]:
    """Steps/inv detail for QC11c same-trace snapshot prescans (R20-01).

    Mirrors the detail the QC11c assessors attach to their snapshot records so
    the prescan judges the same grades the gate skip would otherwise mask.
    """
    return {
        "steps": {step.name: ckr_name(step.rv) for step in trace.steps},
        "inv": list(trace.inv_objects),
    }


def _gate_journey_phase_trace(
    rc: int, out: str, err: str, *, gate_label: str
) -> token_admin.AdminTrace:
    """Parse + would-skip-conditional snapshot prescan + gate for a journey leg.

    Shared R20-01a/R21-01 gate for the two ``qc11c_journey`` legs (journey-node
    phase 1, reset provision): when the leg would skip, its own
    undefined-snapshot FAIL grades preempt the skip via the raising twin (the
    assessor asserts completeness a setup-failed trace lacks). The prescan
    label mirrors the assessor's (``QC11c provisioning journey``) so it judges
    the same grades the gate skip would otherwise mask; the gate/parse label
    stays the caller's (``QC11c journey`` / ``QC11c reset/provision``).
    """
    raw = token_admin.parse_child_output(rc, out, err, label=gate_label)
    if token_admin.trace_skip_reason(raw) is not None:
        token_admin.fail_on_undefined_snapshots(
            raw,
            label="QC11c provisioning journey",
            detail=_qc11c_snapshot_detail(raw),
        )
    return token_admin.gate_child_trace(raw, label=gate_label)


def _run_qc11c_journey_node(
    cap: throwaway.ThrowawayCapability,
    p11_config: Any,
    *,
    _session_factory: throwaway.SessionFactory = throwaway.admin_session,
    _launch: throwaway.LaunchProbe = throwaway.launch_admin_probe,
) -> None:
    with _session_factory(cap, prefix="pkcs11_check_qc11c_") as minted:
        rc1, out1, err1 = _launch(minted, "qc11c_journey", {}, p11_config=p11_config)
        # R20-01a collect-then-judge (same trace): when phase one would skip,
        # its own undefined-snapshot FAIL grades preempt the skip (shared
        # journey-leg gate).
        phase1 = _gate_journey_phase_trace(rc1, out1, err1, gate_label="QC11c journey")
        records1, reached = _assess_provision_journey(phase1)
        if not reached:
            assert records1, "QC11c journey: unreached without any record"
            raise_strongest(records1)
            return
        rc2, out2, err2 = _launch(minted, "qc11c_verify", {}, p11_config=p11_config)
        # R19-02 collect-then-judge: when phase two would skip, phase-one FAIL
        # grades preempt the skip.
        phase2_raw = token_admin.parse_child_output(rc2, out2, err2, label="QC11c verify")
        if token_admin.trace_skip_reason(phase2_raw, no_slots="fail") is not None:
            _raise_qc11c_fail_grades(records1)
        phase2 = token_admin.gate_child_trace(phase2_raw, label="QC11c verify", no_slots="fail")
        records2 = _assess_provision_persistence(
            phase2, canary_established=_canary_established(phase1)
        )
        raise_strongest(records1 + records2)


def _prescan_concurrent_pin_fails(trace: token_admin.AdminTrace) -> None:
    """FAIL-grade half of the concurrent-PIN judge (R2C5c, R19-02).

    Runs before the trace gate so observed writes and logins grade
    before any final setup refusal can hide them; xfail tiers and
    skips stay suppressed, never raised.
    """
    _judge_concurrent_pin_trace(trace, fails_only=True)


def _judge_concurrent_pin_trace(trace: token_admin.AdminTrace, *, fails_only: bool = False) -> None:
    """Judge concurrent SetPIN linearization (#52.8 threaded leg).

    Threads race user-PIN changes from the same old PIN; each tags
    its final PIN P1..P4 (P0 is the pre-race PIN). At most one write
    may succeed (a second success accepted a stale old PIN); exactly
    one candidate may work at the end, and a successful write must
    retire P0. Zero workers means corruption (unless blocked checks
    left the tail unproved: then the winner may sit behind them and
    the leg skips), several workers (or a failed write working) means
    an invalid credential was accepted. A sole winner with blocked
    alternatives xfails (uniqueness unproved, never passed). Undefined
    RVs fail loud; with no successful write the race is untestable
    (skip). With fails_only, only FAIL grades raise (prescan).
    """
    label = "QC11c concurrent PIN"
    # Observed evidence grades BEFORE completeness (R2C5c/R3F6): a
    # truncated tail (e.g. final_open refused) must never mask a
    # proved double write or login contradiction with an assertion.
    thread_rvs = {step.name: step.rv for step in trace.steps if step.name.startswith("thread:")}
    for name, rv in sorted(thread_rvs.items()):
        if not (is_standard_ckr(rv) or is_vendor_defined_ckr(rv)):
            fail_as(
                "self_contradiction",
                kind="metadata",
                label=f"{label}: {name}",
                operation="C_SetPIN",
                mechanism=None,
                inherit_mechanism=False,
                actual=rv,
                summary=f"{label}: thread step returned undefined CK_RV {ckr_name(rv)}",
            )
    login_idx = {
        name.split(":")[1]
        for name in thread_rvs
        if name.endswith(":login") and name.count(":") == 2
    }
    setpin = {
        name.split(":")[1]: rv
        for name, rv in thread_rvs.items()
        if name.endswith(":setpin") and name.count(":") == 2
    }
    # Every thread logs in before any thread changes the PIN.
    refused = {
        i: thread_rvs[f"thread:{i}:login"]
        for i in sorted(login_idx)
        if thread_rvs[f"thread:{i}:login"] not in (int(CKR_OK), int(CKR_USER_ALREADY_LOGGED_IN))
    }
    for index, rv in refused.items():
        if rv in _QC11C_PIN_DENIED:
            fail_as(
                "self_contradiction",
                kind="lifecycle",
                label=f"{label}: thread:{index}:login",
                operation="C_Login",
                mechanism=None,
                inherit_mechanism=False,
                expected=int(CKR_OK),
                actual=rv,
                summary=f"{label}: C_InitPIN returned CKR_OK, but C_Login with that PIN "
                f"answers {ckr_name(rv)}",
            )

    def name_refused_logins() -> None:
        if refused and not fails_only:
            xfail_as(
                "not_operational",
                label=f"{label}: thread login",
                operation="C_Login",
                mechanism=None,
                inherit_mechanism=False,
                actual=next(iter(refused.values())),
                summary=f"{label}: C_Login refused for {len(refused)} of {len(login_idx)} "
                "threads ("
                + ", ".join(f"{i}: {ckr_name(rv)}" for i, rv in refused.items())
                + "); they did not take part in the race",
            )

    final = {
        name.rpartition(":")[2]: rv
        for name, rv in (
            (step.name, step.rv) for step in trace.steps if step.name.startswith("final:login:")
        )
    }
    if not fails_only:
        # Completeness belongs to the final oracle only: post-gate
        # traces promise it (the prescan grades observed evidence on
        # possibly truncated traces and never asserts it).
        assert thread_rvs, f"{label}: probe contract broken (no thread steps)"
        assert login_idx, f"{label}: probe contract broken (no thread logins)"
        assert set(setpin) == login_idx - set(refused), (
            f"{label}: probe contract broken (threads that called C_SetPIN {sorted(setpin)}, "
            f"threads that logged in {sorted(login_idx - set(refused))})"
        )
        # The child tries every candidate PIN, whether or not its thread took part.
        expected_final = {"P0"} | {f"P{int(i) + 1}" for i in login_idx}
        assert (
            set(final) >= expected_final - {f"P{int(i) + 1}" for i in refused}
            and set(final) <= expected_final
        ), (
            f"{label}: probe contract broken (final coverage {sorted(final)} "
            f"vs {sorted(expected_final)})"
        )
    for tag, rv in sorted(final.items()):
        if not (is_standard_ckr(rv) or is_vendor_defined_ckr(rv)):
            fail_as(
                "self_contradiction",
                kind="metadata",
                label=f"{label}: final:login:{tag}",
                operation="C_Login",
                mechanism=None,
                inherit_mechanism=False,
                actual=rv,
                summary=f"{label}: final login returned undefined CK_RV {ckr_name(rv)}",
            )
    successful = {f"P{int(i) + 1}" for i, rv in setpin.items() if rv == int(CKR_OK)}
    if not successful:
        # A race that never ran has no fail-grade evidence: the prescan
        # returns silently (the gate, then the judge, decides the skip).
        if fails_only:
            return
        name_refused_logins()
        pytest.skip(f"{label}: no SetPIN succeeded; races untestable")
    if len(successful) > 1:
        fail_as(
            "accepted_invalid",
            label=label,
            operation="C_SetPIN",
            mechanism=None,
            inherit_mechanism=False,
            summary=(
                f"{label}: {len(successful)} writes succeeded from the same old PIN "
                f"({', '.join(sorted(successful))}); all but one accepted a stale PIN"
            ),
            detail={"successful": sorted(successful)},
        )
    working = {tag for tag, rv in final.items() if rv == int(CKR_OK)}
    locked = {tag for tag, rv in final.items() if rv == int(CKR_PIN_LOCKED)}
    # Blocked alternatives: neither working nor proved-negative
    # (CKR_PIN_INCORRECT). A winner may sit behind them, so any
    # uniqueness claim stays unproved while they stand.
    unproved = {
        tag for tag, rv in final.items() if rv != int(CKR_OK) and rv != int(CKR_PIN_INCORRECT)
    }
    detail = {
        "successful": sorted(successful),
        "working": sorted(working),
        "locked": sorted(locked),
        "unproved": sorted(unproved),
        "final": {tag: ckr_name(rv) for tag, rv in sorted(final.items())},
    }
    if not working:
        if not final:
            # R4-F6: no final checks recorded (the tail never ran -- the
            # winner-first open refused before the first final): nothing
            # observed, nothing fail-grade. The prescan returns silently;
            # the full judge never reaches here (completeness asserts).
            return
        if unproved and not fails_only:
            pytest.skip(
                f"{label}: no PIN works and {len(unproved)} final checks are "
                f"unproved ({', '.join(sorted(unproved))}); "
                "the winner may sit behind them"
            )
        elif not unproved:
            fail_as(
                "self_contradiction",
                label=label,
                operation="C_Login",
                mechanism=None,
                inherit_mechanism=False,
                summary=(
                    f"{label}: 0 PINs work after the race "
                    f"({', '.join(sorted(successful))} set); exactly one must"
                ),
                detail=detail,
            )
    if len(working) > 1:
        fail_as(
            "accepted_invalid",
            label=label,
            operation="C_Login",
            mechanism=None,
            inherit_mechanism=False,
            summary=(
                f"{label}: {len(working)} PINs work after the race "
                f"({', '.join(sorted(working))}); exactly one must"
            ),
            detail=detail,
        )
    if not working:
        # Prescan fall-through (fails_only with unproved alternatives):
        # nothing fail-grade observed, verdict left to the gate + judge.
        return
    sole = next(iter(working))
    if sole == "P0":
        fail_as(
            "self_contradiction",
            label=label,
            operation="C_Login",
            mechanism=None,
            inherit_mechanism=False,
            summary=(
                f"{label}: pre-race PIN still works after a successful write "
                f"({', '.join(sorted(successful))}); the write had no effect"
            ),
            detail=detail,
        )
    if sole not in successful:
        fail_as(
            "accepted_invalid",
            label=label,
            operation="C_Login",
            mechanism=None,
            inherit_mechanism=False,
            summary=f"{label}: failed-write PIN {sole} works after the race",
            detail=detail,
        )
    blocked = {tag for tag in unproved if tag != sole}
    if blocked and not fails_only:
        xfail_as(
            "honest_deviation",
            label=label,
            operation="C_Login",
            mechanism=None,
            inherit_mechanism=False,
            summary=(
                f"{label}: winner {sole} works but {len(blocked)} alternatives "
                f"are unproved ({', '.join(sorted(blocked))}); uniqueness unproved"
            ),
            detail=detail,
        )
    name_refused_logins()


def _run_qc11c_concurrent_node(
    cap: throwaway.ThrowawayCapability,
    p11_config: Any,
    *,
    _session_factory: throwaway.SessionFactory = throwaway.admin_session,
    _launch: throwaway.LaunchProbe = throwaway.launch_admin_probe,
) -> None:
    with _session_factory(cap, prefix="pkcs11_check_qc11c_") as minted:
        rc, out, err = _launch(
            minted, "qc11c_concurrent_pin", {}, p11_config=p11_config, timeout=60
        )
        # R19-02 collect-then-judge: observed writes and logins grade
        # before the gate, so a final setup refusal can never hide a
        # proved double write or login contradiction behind a skip.
        raw = token_admin.parse_child_output(rc, out, err, label="QC11c concurrent PIN")
        _prescan_concurrent_pin_fails(raw)
        trace = token_admin.gate_child_trace(raw, label="QC11c concurrent PIN")
        _judge_concurrent_pin_trace(trace)


class TestSacrificialProvisioningJourney:
    """Full provisioning journey with restart re-verification (QC11c)."""

    def test_sacrificial_provisioning_journey(self, p11_config: Any) -> None:
        cap = throwaway.require_throwaway_capability()
        _run_qc11c_journey_node(cap, p11_config)

    def test_concurrent_pin_linearization(self, p11_config: Any) -> None:
        """QC11c (#52.8): concurrent SetPIN linearizes to exactly one PIN.

        Four threads race user-PIN changes on a sacrificial token
        (own OS-locking init in the child); exactly one candidate
        PIN may work afterwards. No crash, hang, or undefined RV.
        """
        cap = throwaway.require_throwaway_capability()
        _run_qc11c_concurrent_node(cap, p11_config)
