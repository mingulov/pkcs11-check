"""Session exhaustion tests.

Opens sessions until the module refuses (CKR_SESSION_COUNT or similar),
then verifies the error is graceful and the module recovers.

A token may allow very few sessions, down to the one that the test already has, or only
read-only ones. That is no fault. Every session that a test opens is closed again, also
after a failure.

QC11b (below) adds declared-vs-enforced session-limit coverage: the new test
reads the advertised maxima FIRST and judges the refusal position against
them, plus sacrificial-token PIN-length legs via InitPIN/SetPIN.
"""

from __future__ import annotations

import ctypes
import time
from collections.abc import Iterator
from itertools import repeat
from typing import Any, NamedTuple

import pytest

from pkcs11_check import classification
from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.core.time_factor import stretched
from pkcs11_check.raw.bootstrap import (
    login_user,
    usual_flags,
)
from pkcs11_check.raw.bootstrap import (
    open_session as raw_open_session,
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
    CK_EFFECTIVELY_INFINITE,
    CK_TOKEN_INFO,
    CK_UNAVAILABLE_INFORMATION,
    CK_UNAVAILABLE_INFORMATION_32,
    CKF_RW_SESSION,
    CKF_SERIAL_SESSION,
    CKR_DEVICE_ERROR,
    CKR_OK,
    CKR_PIN_LEN_RANGE,
    CKR_SESSION_COUNT,
    CKU_USER,
)
from pkcs11_check.testcases import _throwaway_token as throwaway
from pkcs11_check.testcases._copy_mutability import classify_rv_validity_or_none
from pkcs11_check.testcases._probes import token_admin
from pkcs11_check.testcases.conftest import gen_aes_key_or_xfail, skip_refused

pytestmark = pytest.mark.security

_READ_WRITE = int(CKF_SERIAL_SESSION | CKF_RW_SESSION)
_READ_ONLY = int(CKF_SERIAL_SESSION)


def _open_another(raw: Any, slot_id: int) -> tuple[int, int]:
    """Open one more session and return it with its flags.

    A token may allow read-only sessions when it allows no (further) read/write one.
    """
    try:
        return raw_open_session(raw, slot_id, _READ_WRITE), _READ_WRITE
    except CkrAssertionError as exc:
        if exc.rv != int(CKR_SESSION_COUNT):
            raise
    return raw_open_session(raw, slot_id, _READ_ONLY), _READ_ONLY


def _record_lifecycle_refusal(
    exc: CkrAssertionError,
    *,
    operation: str,
    expected: int,
    phase: str,
    handle: int | None = None,
    noncanonical_reason: str = "not_operational",
) -> classification.Classification:
    """Defer a lifecycle CK_RV without inheriting a surrounding mechanism."""
    detail: dict[str, object] = {"phase": phase}
    if handle is not None:
        detail["handle"] = handle
    if is_standard_ckr(exc.rv) or is_vendor_defined_ckr(exc.rv):
        reason = noncanonical_reason
        kind = "lifecycle"
        summary = f"{operation} during {phase} refused with {ckr_name(exc.rv)}"
    else:
        reason = "self_contradiction"
        kind = "metadata"
        summary = (
            f"{operation} during {phase} returned undefined CK_RV {ckr_name(exc.rv)}; "
            f"expected {ckr_name(int(expected))}"
        )
    return classification.record_as(
        reason,
        kind=kind,
        label=f"{operation} during {phase}",
        operation=operation,
        mechanism=None,
        inherit_mechanism=False,
        expected=expected,
        actual=exc.rv,
        detail=detail,
        summary=summary,
    )


def _record_shared_handle(handle: int, opened: int) -> classification.Classification:
    """Two open sessions with one handle: a call cannot say which it means.

    The handle is closed only once, for the session that got it first.
    """
    return classification.record_as(
        "self_contradiction",
        kind="lifecycle",
        label="handle of a new session",
        operation="C_OpenSession",
        mechanism=None,
        inherit_mechanism=False,
        actual=CKR_OK,
        summary=(
            f"C_OpenSession returned CKR_OK and handle {handle:#x} after {opened} other sessions, "
            "which is the handle of a session that is still open"
        ),
    )


def _close_owned_sessions(
    raw: Any,
    owned: list[tuple[int, str]],
    deferred: list[classification.Classification],
    cleanup_errors: list[BaseException],
) -> int:
    """Attempt each owned handle exactly once, preserving every cleanup observation.

    Returns the count of verified clean closes, so callers can tell a
    freed handle (reopen must succeed) from an unproved one.
    """
    closed = 0
    for handle, phase in owned:
        try:
            expect_rv(raw.C_CloseSession(handle), CKR_OK)
        except CkrAssertionError as exc:
            deferred.append(
                _record_lifecycle_refusal(
                    exc,
                    operation="C_CloseSession",
                    expected=CKR_OK,
                    phase=phase,
                    handle=handle,
                )
            )
        except BaseException as exc:
            exc.add_note(f"C_CloseSession cleanup raised for owned handle {handle} during {phase}")
            cleanup_errors.append(exc)
        else:
            closed += 1
    owned.clear()
    return closed


def _finish_session_attempt(
    pending: BaseException | None,
    cleanup_errors: list[BaseException],
    deferred: list[classification.Classification],
) -> None:
    """Raise the strongest honest terminal outcome after all owned cleanup."""
    if cleanup_errors:
        errors = ([pending] if pending is not None else []) + cleanup_errors
        if len(errors) == 1:
            raise errors[0]
        raise BaseExceptionGroup("session lifecycle failures", errors)
    if pending is not None:
        if isinstance(pending, pytest.skip.Exception) and deferred:
            selected = classification.strongest_record(deferred)
            assert selected is not None  # deferred is non-empty on this path
            selected.detail = {
                **(selected.detail or {}),
                "capability_skip": {
                    "exception_type": type(pending).__name__,
                    "reason": str(pending),
                },
            }
            try:
                classification.raise_for_record(selected)
            except BaseException as terminal:
                raise terminal from pending
        else:
            # A failing pending outcome still carries the cleanup RVs as
            # notes: deferred close refusals are evidence, never dropped.
            for record in deferred:
                pending.add_note(
                    f"cleanup also recorded {record.reason} ({record.operation} {record.summary})"
                )
        raise pending
    if deferred:
        classification.raise_strongest(deferred)


class TestSessionExhaustion:
    """Test behavior when opening many sessions."""

    def test_open_many_sessions(
        self,
        p11_raw_session: Any,
        p11_config: Any,
    ) -> None:
        """Open sessions until limit or 100, verify all work, close all."""
        rs = p11_raw_session
        pin = p11_config.pin.get_secret_value() if p11_config.pin else None
        flags = _READ_WRITE
        only_session = False

        owned: list[tuple[int, str]] = []
        deferred: list[classification.Classification] = []
        cleanup_errors: list[BaseException] = []
        pending: BaseException | None = None
        recovery_allowed = False

        try:
            try:
                s0, flags = _open_another(rs.raw, rs.slot_id)
            except CkrAssertionError as exc:
                only_session = exc.rv == int(CKR_SESSION_COUNT)
                if not only_session:
                    deferred.append(
                        _record_lifecycle_refusal(
                            exc,
                            operation="C_OpenSession",
                            expected=CKR_OK,
                            phase="initial",
                        )
                    )
            except BaseException as exc:
                pending = exc
            else:
                owned.append((s0, "initial"))
                if pin is not None:
                    try:
                        login_user(rs.raw, s0, CKU_USER, pin.encode("utf-8"))
                    except CkrAssertionError as exc:
                        deferred.append(
                            _record_lifecycle_refusal(
                                exc,
                                operation="C_Login",
                                expected=CKR_OK,
                                phase="initial",
                                handle=s0,
                            )
                        )
                    except BaseException as exc:
                        pending = exc

                if pending is None and not deferred:
                    for _ in range(99):
                        try:
                            sh = raw_open_session(rs.raw, rs.slot_id, flags)
                        except CkrAssertionError as exc:
                            if exc.rv == int(CKR_SESSION_COUNT):
                                recovery_allowed = True
                                break
                            deferred.append(
                                _record_lifecycle_refusal(
                                    exc,
                                    operation="C_OpenSession",
                                    expected=CKR_SESSION_COUNT,
                                    phase="saturation",
                                    noncanonical_reason="nonspec_reject",
                                )
                            )
                            recovery_allowed = True
                            break
                        except BaseException as exc:
                            pending = exc
                            break
                        else:
                            if sh == rs.sh or any(sh == each for each, _phase in owned):
                                deferred.append(_record_shared_handle(sh, len(owned)))
                                break
                            owned.append((sh, "saturation"))
                    else:
                        recovery_allowed = True
        finally:
            _close_owned_sessions(rs.raw, owned, deferred, cleanup_errors)

        if only_session:
            # The limit was reached by the session of this test. It must work as before.
            assert gen_aes_key_or_xfail(rs, 128, sh=rs.sh) != 0

        if pending is None and recovery_allowed and not cleanup_errors:
            recovery: int | None = None
            recovery_failed = False
            try:
                try:
                    recovery = raw_open_session(rs.raw, rs.slot_id, flags)
                except CkrAssertionError as exc:
                    recovery_failed = True
                    deferred.append(
                        _record_lifecycle_refusal(
                            exc,
                            operation="C_OpenSession",
                            expected=CKR_OK,
                            phase="recovery",
                        )
                    )
                except BaseException as exc:
                    recovery_failed = True
                    pending = exc
                else:
                    owned.append((recovery, "recovery"))
                    if pin is not None:
                        try:
                            login_user(
                                rs.raw,
                                recovery,
                                CKU_USER,
                                pin.encode("utf-8"),
                            )
                        except CkrAssertionError as exc:
                            recovery_failed = True
                            deferred.append(
                                _record_lifecycle_refusal(
                                    exc,
                                    operation="C_Login",
                                    expected=CKR_OK,
                                    phase="recovery",
                                    handle=recovery,
                                )
                            )
                        except BaseException as exc:
                            recovery_failed = True
                            pending = exc
                    if pending is None and not recovery_failed:
                        key = gen_aes_key_or_xfail(rs, 128, sh=recovery)
                        assert key != 0
            except BaseException as exc:
                pending = exc
            finally:
                _close_owned_sessions(rs.raw, owned, deferred, cleanup_errors)

        _finish_session_attempt(pending, cleanup_errors, deferred)

    def test_session_close_frees_resources(
        self,
        p11_raw_session: Any,
        p11_config: Any,
    ) -> None:
        """Opening and closing sessions in a loop doesn't leak."""
        rs = p11_raw_session
        pin = p11_config.pin.get_secret_value() if p11_config.pin else None
        flags = _READ_WRITE

        for opened in range(50):
            try:
                if opened:
                    sh = raw_open_session(rs.raw, rs.slot_id, flags)
                else:
                    sh, flags = _open_another(rs.raw, rs.slot_id)
            except CkrAssertionError as exc:
                if exc.rv != int(CKR_SESSION_COUNT):
                    raise
                if not opened:
                    pytest.skip("the token allows no second session")
                classification.fail_as(
                    "self_contradiction",
                    kind="lifecycle",
                    label="session close",
                    operation="C_OpenSession",
                    mechanism=None,
                    inherit_mechanism=False,
                    expected=CKR_OK,
                    actual=exc.rv,
                    summary=(
                        f"C_OpenSession returned CKR_SESSION_COUNT after {opened} sessions were "
                        "opened and closed one by one: closed sessions still count"
                    ),
                    detail={"opened_and_closed": opened},
                )
            deferred: list[classification.Classification] = []
            cleanup_errors: list[BaseException] = []
            pending: BaseException | None = None
            try:
                if pin is not None:
                    login_user(rs.raw, sh, CKU_USER, pin.encode("utf-8"))
            except BaseException as exc:
                pending = exc
            finally:
                _close_owned_sessions(rs.raw, [(sh, "loop")], deferred, cleanup_errors)
            _finish_session_attempt(pending, cleanup_errors, deferred)


# --- QC11b: advertised-vs-enforced session limits + PIN lengths (#52.7) --------

_QC11B_SESSION_SAFETY_CAP = 100
_ANNOUNCED_LIMIT_CAP = 1000
_BEYOND_THE_CAP_SECONDS = stretched(10.0)
_QC11B_CANONICAL_SESSION_REFUSAL = (int(CKR_SESSION_COUNT),)
_QC11B_CANONICAL_PIN_LEN = (int(CKR_PIN_LEN_RANGE),)
_QC11B_PIN_LENGTH_OPS = {"init_pin": "C_InitPIN", "set_pin": "C_SetPIN"}


class SessionLimitPolicy(NamedTuple):
    max_total: int | None
    max_rw: int | None
    ambient_total: int | None
    ambient_rw: int | None


def _attempts(policy: SessionLimitPolicy) -> Iterator[None]:
    """One for each session to open: the usual number, or one more than the announced maximum.

    That maximum counts only up to a number, and only while the module opens sessions quickly.
    """
    # Neither an unknown maximum nor CK_EFFECTIVELY_INFINITE, which is 0, is a number to try.
    wanted = min((m for m in (policy.max_total, policy.max_rw) if m), default=0) + 1
    end = time.monotonic() + _BEYOND_THE_CAP_SECONDS
    yield from repeat(None, _QC11B_SESSION_SAFETY_CAP)
    if wanted <= _ANNOUNCED_LIMIT_CAP + 1:
        for _ in range(_QC11B_SESSION_SAFETY_CAP, wanted):
            if time.monotonic() > end:
                return
            yield


def _is_unavailable(value: int) -> bool:
    """Both all-ones spellings (64-bit and LLP64 32-bit) mean undeclared."""
    return value in (int(CK_UNAVAILABLE_INFORMATION), int(CK_UNAVAILABLE_INFORMATION_32))


def _read_session_policy(raw: Any, slot_id: int) -> tuple[SessionLimitPolicy | None, int]:
    """Read the advertised session maxima; (None, rv) when unreadable."""
    info = CK_TOKEN_INFO()
    rv = int(raw.C_GetTokenInfo(slot_id, ctypes.byref(info)))
    if rv != int(CKR_OK):
        return None, rv
    max_total = int(info.ulMaxSessionCount)
    max_rw = int(info.ulMaxRwSessionCount)
    ambient_total = int(info.ulSessionCount)
    ambient_rw = int(info.ulRwSessionCount)
    return SessionLimitPolicy(
        max_total=None if _is_unavailable(max_total) else max_total,
        max_rw=None if _is_unavailable(max_rw) else max_rw,
        ambient_total=None if _is_unavailable(ambient_total) else ambient_total,
        ambient_rw=None if _is_unavailable(ambient_rw) else ambient_rw,
    ), int(CKR_OK)


def _read_policy_or_skip(rs: Any) -> SessionLimitPolicy:
    """Read the advertised policy or void the leg (R3F12: validity-graded).

    An undefined read RV fails the metadata contract, a vendor one
    xfails as the alternate; only a defined standard refusal skips
    as untestable.
    """
    policy, info_rv = _read_session_policy(rs.raw, rs.slot_id)
    classify_rv_validity_or_none(
        info_rv, label="session limits", operation="C_GetTokenInfo", kind="metadata"
    )
    if policy is None:
        pytest.skip(
            f"C_GetTokenInfo refused ({ckr_name(info_rv)}); "
            "advertised session maxima unreadable; limit MUSTs untestable"
        )
    return policy


def _judge_session_exhaustion(
    *,
    policy: SessionLimitPolicy,
    own_opens: int,
    refused_rv: int | None,
    total_now: int | None,
    rw_now: int | None,
    reread_rv: int = int(CKR_OK),
    read_only_refused: bool = False,
) -> None:
    """Judge an open-until-refusal run against the advertised maxima.

    The outcomes: the limit is where the token says, or the token does not declare it, and
    the code is CKR_SESSION_COUNT (pass); the same with another clean code (xfail); the
    refusal comes earlier than the declared maxima allow (fail). That includes a token that
    declares "no practical limit" (0, CK_EFFECTIVELY_INFINITE) and has one. A maximum may
    also be unavailable (None here): the token does not tell, and it may be the one that was
    reached. ``read_only_refused`` says that a read-only session was refused as well, so
    the maximum for read/write sessions does not explain the refusal.

    R4F12: both operation/RV pairs grade here (the node only collects):
    an undefined saturation refusal fails before the reread validity
    classifies, so a vendor reread can never xfail it away. The vacuous
    no-refusal skip still grades after the reread, preserving the R3
    alternate when the boundary went untested. Callers modelling no
    reread leave the default clean OK.
    """
    label = "session limits"
    detail: dict[str, Any] = {
        "advertised_max_total": policy.max_total,
        "advertised_max_rw": policy.max_rw,
        "ambient_before_total": policy.ambient_total,
        "ambient_before_rw": policy.ambient_rw,
        "own_opens": own_opens,
        "observed_total": total_now,
        "observed_rw": rw_now,
        "refused_rv": ckr_name(refused_rv) if refused_rv is not None else None,
        "read_only_refused": read_only_refused,
    }
    if refused_rv is not None and not (
        is_standard_ckr(refused_rv) or is_vendor_defined_ckr(refused_rv)
    ):
        classification.fail_as(
            "self_contradiction",
            kind="metadata",
            label=label,
            operation="C_OpenSession",
            mechanism=None,
            inherit_mechanism=False,
            expected=_QC11B_CANONICAL_SESSION_REFUSAL,
            actual=refused_rv,
            summary=f"{label}: saturation refusal is an undefined CK_RV",
            detail=detail,
        )
    classify_rv_validity_or_none(
        reread_rv,
        label=label,
        operation="C_GetTokenInfo",
        kind="metadata",
    )
    # A count below the sessions of this test is wrong, so it shows no early refusal.
    counts = [None if n is not None and n < own_opens else n for n in (total_now, rw_now)]
    limits = list(zip((policy.max_total, policy.max_rw), counts, strict=True))
    unlimited = int(CK_EFFECTIVELY_INFINITE)
    finite_dims = [(mx, now) for mx, now in limits if mx is not None and mx != unlimited]
    over = any(now is not None and now > mx for mx, now in finite_dims)
    if over:
        classification.xfail_as(
            "honest_deviation",
            kind="metadata",
            label=label,
            operation="C_OpenSession",
            mechanism=None,
            inherit_mechanism=False,
            actual=CKR_OK if refused_rv is None else refused_rv,
            summary=f"{label}: token admitted more sessions than advertised (benign over-delivery)",
            detail=detail,
        )
    if refused_rv is None:
        pytest.skip(
            f"{label}: opened {own_opens} sessions with no refusal "
            f"(advertised max total={policy.max_total}, rw={policy.max_rw}); "
            "boundary-untested, never a pass"
        )
    # The maximum for all sessions, or for read/write ones, may be the reached one although
    # the token does not declare it. A count that is not known may have reached a finite one.
    undeclared = policy.max_total is None or (policy.max_rw is None and not read_only_refused)
    below = all(now is not None and now < mx for mx, now in finite_dims)
    if refused_rv == int(CKR_SESSION_COUNT):
        early = below and not undeclared
    else:
        # Not the code of a session limit, so an undeclared one is no excuse. A token without
        # a finite maximum may still run out of something else, such as memory.
        early = below and bool(finite_dims)
    if early:
        classification.fail_as(
            "self_contradiction",
            kind="metadata",
            label=label,
            operation="C_OpenSession",
            mechanism=None,
            inherit_mechanism=False,
            actual=refused_rv,
            summary=f"{label}: refused after {own_opens} own opens, earlier than advertised maxima",
            detail=detail,
        )
    reached = any((now is not None and now >= mx) or own_opens >= mx for mx, now in finite_dims)
    if reached or undeclared or not finite_dims:
        if refused_rv == int(CKR_SESSION_COUNT):
            if not reached:
                note(
                    f"The token does not declare the session limit that was reached after "
                    f"{own_opens} more sessions",
                    ComplianceLevel.STANDARD,
                    reference="PKCS#11 v3.2 CK_TOKEN_INFO, CK_UNAVAILABLE_INFORMATION",
                )
            return
        classification.xfail_as(
            "nonspec_reject",
            label=label,
            operation="C_OpenSession",
            mechanism=None,
            inherit_mechanism=False,
            expected=_QC11B_CANONICAL_SESSION_REFUSAL,
            actual=refused_rv,
            summary=f"{label}: boundary refusal is {ckr_name(refused_rv)}, not CKR_SESSION_COUNT",
            detail=detail,
        )
    classification.xfail_as(
        "honest_deviation",
        kind="metadata",
        label=label,
        operation="C_OpenSession",
        mechanism=None,
        inherit_mechanism=False,
        actual=refused_rv,
        summary=f"{label}: refused after {own_opens} own opens; the token does not report "
        "correctly how many sessions are open, so its declared maxima cannot be compared",
        detail=detail,
    )


def _judge_capacity_returned(
    *,
    baseline_total: int | None,
    total_after_close_all: int | None,
    reopen_rv: int | None,
    own_opens: int,
    verified_closes: int,
    reread_rv: int,
    recovery_verified: bool,
) -> None:
    """Judge capacity restoration after closing saturation sessions (QC11b).

    Called after closing every owned session and attempting one reopen:
    the reopen must succeed once a close is verified (a handle was just
    freed) and the ambient total must return to its pre-saturation
    baseline. Reopen validity grades first (undefined fails, vendor
    xfails); then a refused reopen with zero verified closes voids
    the leg (nothing was freed, so the refusal is expected). The
    baseline comparison requires every relevant close verified: a
    known remaining session (refused saturation or recovery close)
    voids the count leg as unproved, never fails it as a leak (the
    close outcomes ride the deferred records). Unknown counts skip
    the count leg (fail-safe, like the exhaustion judge); a missing
    reopen attempt breaks the caller contract.
    """
    label = "capacity return"
    if reopen_rv is None:
        raise ValueError(f"{label}: reopen attempt missing (caller contract broken)")
    unverified_closes = (own_opens - verified_closes) + (0 if recovery_verified else 1)
    detail: dict[str, Any] = {
        "baseline_total": baseline_total,
        "observed_total": total_after_close_all,
        "reopen_rv": reopen_rv,
        "own_opens": own_opens,
        "verified_closes": verified_closes,
        "unverified_closes": unverified_closes,
        "reread_rv": ckr_name(reread_rv),
    }
    # R4F12: both operation/RV pairs grade here (the node only collects):
    # an undefined reopen fails before the reread validity classifies,
    # so a vendor reread can never xfail it away.
    if reopen_rv != int(CKR_OK) and not (
        is_standard_ckr(reopen_rv) or is_vendor_defined_ckr(reopen_rv)
    ):
        classification.fail_as(
            "self_contradiction",
            kind="metadata",
            label=label,
            operation="C_OpenSession",
            mechanism=None,
            inherit_mechanism=False,
            actual=reopen_rv,
            summary=(f"{label}: reopen refusal is an undefined CK_RV"),
            detail=detail,
        )
    classify_rv_validity_or_none(
        reread_rv,
        label=label,
        operation="C_GetTokenInfo",
        kind="metadata",
    )
    if reopen_rv != int(CKR_OK):
        # R3F12: validity grades before the close-count arms (mirroring
        # the exhaustion judge and the caller R2C5b arms): a vendor
        # reopen xfails, an operational one xfails as non-adjudicating,
        # and only a defined standard refusal reaches the verified-closes
        # logic. The undefined arm graded above, ahead of the reread.
        if is_vendor_defined_ckr(reopen_rv):
            classification.xfail_as(
                "nonspec_reject",
                kind="metadata",
                label=label,
                operation="C_OpenSession",
                mechanism=None,
                inherit_mechanism=False,
                actual=reopen_rv,
                summary=(
                    f"{label}: reopen refused with vendor-defined {ckr_name(reopen_rv)} "
                    "(alternate refusal; restoration unproved)"
                ),
                detail=detail,
            )
        if reopen_rv == int(CKR_DEVICE_ERROR):
            # R4F12: an operational reopen refusal never fails as
            # unrestored capacity (mirrors the deferred not_operational
            # lifecycle arm for refused closes).
            classification.xfail_as(
                "not_operational",
                kind="lifecycle",
                label=label,
                operation="C_OpenSession",
                mechanism=None,
                inherit_mechanism=False,
                actual=reopen_rv,
                summary=(
                    f"{label}: reopen refused with {ckr_name(reopen_rv)} "
                    "(operational refusal; restoration unproved)"
                ),
                detail=detail,
            )
        if verified_closes == 0:
            pytest.skip(
                f"{label}: reopen refused with {ckr_name(reopen_rv)} but no owned "
                "close verified; restoration unproved"
            )
        classification.fail_as(
            "self_contradiction",
            kind="metadata",
            label=label,
            operation="C_OpenSession",
            mechanism=None,
            inherit_mechanism=False,
            actual=reopen_rv,
            summary=f"{label}: reopen after close refused with {ckr_name(reopen_rv)}",
            detail=detail,
        )
    if baseline_total is not None and total_after_close_all is not None:
        if total_after_close_all != baseline_total:
            if unverified_closes:
                pytest.skip(
                    f"{label}: ambient total {total_after_close_all} != baseline "
                    f"{baseline_total} with {unverified_closes} owned close(s) "
                    "unverified; known remaining, restoration unproved"
                )
            classification.fail_as(
                "self_contradiction",
                kind="metadata",
                label=label,
                operation="C_OpenSession",
                mechanism=None,
                inherit_mechanism=False,
                summary=(
                    f"{label}: ambient total {total_after_close_all} != "
                    f"pre-saturation baseline {baseline_total} (sessions leaked)"
                ),
                detail=detail,
            )


def _judge_pin_lengths(trace: token_admin.AdminTrace, *, op: str) -> None:
    """Judge one PIN-length sweep against the declared ulMin/ulMaxPinLen."""
    try:
        operation = _QC11B_PIN_LENGTH_OPS[op]
    except KeyError:
        raise ValueError(f"unknown op {op!r}") from None
    label = f"{op} lengths"
    # F3: an undefined bounds read FAILs (same doctrine as R19-04 snapshots);
    # only defined failures degrade to the untestable skip below.
    token_admin.fail_on_undefined_snapshots(trace, label=label, detail={"op": op})
    if trace.pin_bounds is None:
        pytest.skip(f"{label}: PIN bounds unreadable; length MUSTs untestable")
    min_pin, max_pin = trace.pin_bounds
    if min_pin > max_pin:
        classification.fail_as(
            "self_contradiction",
            kind="metadata",
            label=label,
            operation=operation,
            mechanism=None,
            inherit_mechanism=False,
            summary=f"{label}: declared PIN bounds impossible (min {min_pin} > max {max_pin})",
            detail={"op": op, "bounds": [min_pin, max_pin]},
        )
    legs = [
        (int(step.name.removeprefix("setlen:")), step.rv)
        for step in trace.steps
        if step.name.startswith("setlen:")
    ]
    assert legs, f"{label}: probe contract broken (no setlen legs)"
    detail: dict[str, Any] = {
        "op": op,
        "bounds": [min_pin, max_pin],
        "legs": [{"length": length, "rv": ckr_name(rv)} for length, rv in legs],
    }
    records: list[classification.Classification] = []
    for length, rv in legs:
        leg_label = f"{label}: len {length}"
        if length < min_pin or length > max_pin:
            if rv == int(CKR_OK):
                records.append(
                    classification.record_as(
                        "accepted_invalid",
                        label=leg_label,
                        operation=operation,
                        mechanism=None,
                        inherit_mechanism=False,
                        expected=_QC11B_CANONICAL_PIN_LEN,
                        actual=rv,
                        summary=f"{leg_label}: out-of-bounds PIN accepted against declared bounds",
                        detail=detail,
                    )
                )
            elif not (is_standard_ckr(rv) or is_vendor_defined_ckr(rv)):
                records.append(
                    classification.record_as(
                        "self_contradiction",
                        kind="metadata",
                        label=leg_label,
                        operation=operation,
                        mechanism=None,
                        inherit_mechanism=False,
                        actual=rv,
                        summary=f"{leg_label}: length leg returned undefined CK_RV",
                        detail=detail,
                    )
                )
            elif rv == int(CKR_PIN_LEN_RANGE):
                continue
            else:
                records.append(
                    classification.record_as(
                        "nonspec_reject",
                        label=leg_label,
                        operation=operation,
                        mechanism=None,
                        inherit_mechanism=False,
                        expected=_QC11B_CANONICAL_PIN_LEN,
                        actual=rv,
                        summary=f"{leg_label}: out-of-bounds PIN refused with {ckr_name(rv)}",
                        detail=detail,
                    )
                )
        elif rv == int(CKR_OK):
            continue
        elif not (is_standard_ckr(rv) or is_vendor_defined_ckr(rv)):
            records.append(
                classification.record_as(
                    "self_contradiction",
                    kind="metadata",
                    label=leg_label,
                    operation=operation,
                    mechanism=None,
                    inherit_mechanism=False,
                    actual=rv,
                    summary=f"{leg_label}: length leg returned undefined CK_RV",
                    detail=detail,
                )
            )
        else:
            records.append(
                classification.record_as(
                    "not_operational",
                    label=leg_label,
                    operation=operation,
                    mechanism=None,
                    inherit_mechanism=False,
                    expected=(int(CKR_OK),),
                    actual=rv,
                    summary=f"{leg_label}: in-bounds PIN refused with {ckr_name(rv)}",
                    detail=detail,
                )
            )
    if token_admin.pin_sweep_capped(min_pin, max_pin):
        records.append(
            classification.record_as(
                "not_operational",
                label=label,
                operation=operation,
                mechanism=None,
                inherit_mechanism=False,
                summary=(
                    f"{label}: declared PIN bounds (min {min_pin}, max {max_pin}) exceed "
                    f"the length-sweep cap {token_admin.PIN_SWEEP_CAP}; "
                    "over-cap legs untestable, never a pass"
                ),
                detail=detail,
            )
        )
    if records:
        classification.raise_strongest(records)


def _run_qc11b_pin_length_node(
    cap: throwaway.ThrowawayCapability,
    p11_config: Any,
    *,
    op: str,
    _session_factory: throwaway.SessionFactory = throwaway.admin_session,
    _launch: throwaway.LaunchProbe = throwaway.launch_admin_probe,
) -> None:
    if op not in _QC11B_PIN_LENGTH_OPS:
        raise ValueError(f"unknown op {op!r}")
    with _session_factory(cap, prefix="pkcs11_check_qc11b_", p11_config=p11_config) as minted:
        rc, out, err = _launch(minted, "qc11b_pin_lengths", {"op": op}, p11_config=p11_config)
        trace = token_admin.check_child_output(rc, out, err, label=f"{op}")
        _judge_pin_lengths(trace, op=op)


class TestAdvertisedSessionLimits:
    """Open-until-refusal judged against the ADVERTISED session maxima (QC11b)."""

    def test_session_limit_matches_advertised_maxima(self, p11_raw_session: Any) -> None:
        rs = p11_raw_session
        policy = _read_policy_or_skip(rs)
        flags = _READ_WRITE
        read_only_refused = False
        owned: list[tuple[int, str]] = []
        deferred: list[classification.Classification] = []
        cleanup_errors: list[BaseException] = []
        pending: BaseException | None = None
        own_opens = 0
        refused_rv: int | None = None
        try:
            try:
                for _ in _attempts(policy):
                    try:
                        handle = raw_open_session(rs.raw, rs.slot_id, flags)
                    except CkrAssertionError as exc:
                        refused_rv = exc.rv
                        break
                    owned.append((handle, "saturation"))
                    own_opens += 1
                if usual_flags(rs.slot_id) == _READ_ONLY:
                    # The token is write-protected: only the limit of its read-only sessions counts.
                    policy, read_only_refused = policy._replace(max_rw=None), True
                reread, reread_rv = _read_session_policy(rs.raw, rs.slot_id)
                total_now = reread.ambient_total if reread is not None else None
                rw_now = reread.ambient_rw if reread is not None else None
                if (
                    refused_rv == int(CKR_SESSION_COUNT)
                    and policy.max_total is not None
                    and policy.max_rw is None
                    and not read_only_refused
                ):
                    # Is it the undeclared limit for read/write sessions, or the one for all?
                    try:
                        extra = raw_open_session(rs.raw, rs.slot_id, _READ_ONLY)
                    except CkrAssertionError as exc:
                        read_only_refused = exc.rv == int(CKR_SESSION_COUNT)
                    else:
                        owned.append((extra, "read-only"))
                _judge_session_exhaustion(
                    policy=policy,
                    own_opens=own_opens,
                    refused_rv=refused_rv,
                    total_now=total_now,
                    rw_now=rw_now,
                    reread_rv=reread_rv,
                    read_only_refused=read_only_refused,
                )
            except BaseException as exc:
                pending = exc
        finally:
            _close_owned_sessions(rs.raw, owned, deferred, cleanup_errors)
        _finish_session_attempt(pending, cleanup_errors, deferred)

    def test_session_capacity_returns_after_close(self, p11_raw_session: Any) -> None:
        """Saturation then close-all must restore capacity (QC11b reopen leg).

        Saturate to a real refusal, close every owned session, reopen
        once (must succeed — a handle was just freed), close all, and
        prove the ambient total returned to its pre-saturation
        baseline. Refusal-code verdicts belong to the exhaustion
        test; this leg owns restoration only. Providers that admit
        the full safety cap without refusal cannot saturate, so
        the leg is untestable there (explicit skip, same doctrine
        as unreadable policy).
        """
        rs = p11_raw_session
        policy = _read_policy_or_skip(rs)
        baseline_total = policy.ambient_total
        flags = _READ_WRITE
        owned: list[tuple[int, str]] = []
        deferred: list[classification.Classification] = []
        cleanup_errors: list[BaseException] = []
        pending: BaseException | None = None
        refused_rv: int | None = None
        reopen_rv: int | None = None
        try:
            try:
                for _ in _attempts(policy):
                    try:
                        if owned:
                            handle = raw_open_session(rs.raw, rs.slot_id, flags)
                        else:
                            handle, flags = _open_another(rs.raw, rs.slot_id)
                    except CkrAssertionError as exc:
                        refused_rv = exc.rv
                        break
                    owned.append((handle, "saturation"))
                own_opens = len(owned)
                if refused_rv is None:
                    pytest.skip(
                        f"provider admitted {own_opens} opens without refusal; "
                        "the limit was not reached"
                    )
                # R2C5b: validity grades before any skip. A first-open
                # refusal with an undefined or vendor RV must fail or
                # xfail, never skip as vacuous.
                if not (is_standard_ckr(refused_rv) or is_vendor_defined_ckr(refused_rv)):
                    classification.fail_as(
                        "self_contradiction",
                        kind="metadata",
                        label="capacity return",
                        operation="C_OpenSession",
                        mechanism=None,
                        inherit_mechanism=False,
                        actual=refused_rv,
                        summary=("capacity return: saturation refusal is an undefined CK_RV"),
                        detail={"own_opens": own_opens},
                    )
                if is_vendor_defined_ckr(refused_rv):
                    classification.xfail_as(
                        "nonspec_reject",
                        kind="metadata",
                        label="capacity return",
                        operation="C_OpenSession",
                        mechanism=None,
                        inherit_mechanism=False,
                        actual=refused_rv,
                        summary=(
                            "capacity return: saturation refused with vendor-defined "
                            f"{ckr_name(refused_rv)} (alternate refusal; restoration unproved)"
                        ),
                        detail={"own_opens": own_opens},
                    )
                if gives_no_reason(refused_rv):  # so this may be no limit at all
                    skip_refused(
                        refused_rv,
                        "no limit was reached",
                        label="capacity return",
                        operation="C_OpenSession",
                    )
                if own_opens == 0:
                    if refused_rv == int(CKR_SESSION_COUNT):
                        pytest.skip(
                            "the token allows no second session, so none can be "
                            "closed and opened again beside the one of this test"
                        )
                    pytest.skip(
                        f"first open refused ({ckr_name(refused_rv)}); the limit was not reached"
                    )
                if refused_rv != int(CKR_SESSION_COUNT):
                    pytest.skip(
                        f"saturation refused with {ckr_name(refused_rv)}, not "
                        "CKR_SESSION_COUNT, so it is not shown that the limit was reached"
                    )
                verified_closes = _close_owned_sessions(rs.raw, owned, deferred, cleanup_errors)
                owned.clear()
                recovery_verified = True
                try:
                    reopened = raw_open_session(rs.raw, rs.slot_id, flags)
                except CkrAssertionError as exc:
                    reopen_rv = exc.rv
                else:
                    reopen_rv = int(CKR_OK)
                    # R2C5b: the recovery close is a relevant close like
                    # any other: its outcome is preserved (deferred) and
                    # its verified bit gates the baseline comparison.
                    recovery_verified = (
                        _close_owned_sessions(
                            rs.raw, [(reopened, "recovery")], deferred, cleanup_errors
                        )
                        == 1
                    )
                reread, reread_rv = _read_session_policy(rs.raw, rs.slot_id)
                total_after_close_all = reread.ambient_total if reread is not None else None
                _judge_capacity_returned(
                    baseline_total=baseline_total,
                    total_after_close_all=total_after_close_all,
                    reopen_rv=reopen_rv,
                    own_opens=own_opens,
                    verified_closes=verified_closes,
                    reread_rv=reread_rv,
                    recovery_verified=recovery_verified,
                )
            except BaseException as exc:
                pending = exc
        finally:
            _close_owned_sessions(rs.raw, owned, deferred, cleanup_errors)
        _finish_session_attempt(pending, cleanup_errors, deferred)


@pytest.mark.destructive
class TestPinLengthPolicyOnDisposableToken:
    """PIN-length policy via InitPIN/SetPIN on disposable state (QC11b)."""

    def test_init_pin_length_policy(self, p11_config: Any) -> None:
        cap = throwaway.require_throwaway_capability()
        _run_qc11b_pin_length_node(cap, p11_config, op="init_pin")

    def test_set_pin_length_policy(self, p11_config: Any) -> None:
        cap = throwaway.require_throwaway_capability()
        _run_qc11b_pin_length_node(cap, p11_config, op="set_pin")
