"""Claim-layer verdict for advertised-but-refused (mechanism, operation) roundtrips.

The test_mech_* registry suites are the per-(mechanism, operation) claim layer:
their roundtrip IS the canonical operation for the advertised capability
(C_GetMechanismList + CK_MECHANISM_INFO flags). A clean refusal of that
roundtrip is classified here:

- CKR_OPERATION_NOT_VALIDATED  the v3.2 spec-sanctioned validation-policy
  refusal; does not contradict the advertisement -> the test PASSES and a
  compliance note records the policy refusal (and whether the token exposes
  CKO_VALIDATION objects -- capability-based, no provider identity).
- any other clean CKR          advertised but not operational -> xfail with
  the shared not_operational_reason wording. No CKR allowlist (model
  positive-op row; same rationale as _operability.classify_kat_clean_error).
- non-CKR exception            wrong-output assert or harness bug -> re-raise.

Design: advertised-capability-honesty model (see docs/architecture.md).

Coverage note: the report's rejected bucket aggregates mechanisms with
non-OK returns and no recorded CKR_OK. That aggregate alone does not
prove this claim layer ran a canonical operation for the mechanism, so
the report labels the bucket by its evidence, not by this layer.
"""

from __future__ import annotations

import inspect
from typing import Any, Literal

from pkcs11_check import compliance
from pkcs11_check.classification import classify, xfail_as
from pkcs11_check.compliance import ComplianceLevel
from pkcs11_check.raw.pack import attr_ulong, template
from pkcs11_check.raw.recipes import find_objects
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name
from pkcs11_check.raw.types_std import (
    CKA_CLASS,
    CKO_VALIDATION,
    CKR_OPERATION_NOT_VALIDATED,
)
from pkcs11_check.testcases._genuine_data import fail_if_called_invalid
from pkcs11_check.testcases._operability import not_operational_reason

# Successful enumeration results cached per discovery context (module
# instance, generation, slot) via the fixture-owned epoch token, so a
# same-process reinitialization cannot replay the previous inventory.
# CKR refusals are NOT cached (a later clean-session probe may succeed),
# and a session whose context cannot be proven is never cached.
_VALIDATION_CACHE: dict[int, str] = {}


def reset_validation_object_cache() -> None:
    """Test hook: forget the cached CKO_VALIDATION presence."""
    _VALIDATION_CACHE.clear()


def _enclosing_test_qualname() -> str:
    """Walk the stack outward to the nearest enclosing ``test_*`` frame.

    ``claim_refusal_passes`` is often called from inside a helper (e.g.
    ``_digest_or_xfail``, ``_run_asymmetric_sign_kat``) rather than directly
    from the test body. The compliance note must attribute to the test, not
    the helper, so we skip our own frame and search outward for the first
    frame whose function name starts with ``test_``. Falls back to the
    immediate caller's qualname if none is found within a sane bound.

    Failure modes: if a helper is itself named ``test_*`` it wins the walk
    before the real test frame; non-test callers (e.g. unit tests of this
    module) fall back to the immediate caller's qualname.
    """
    frame = inspect.currentframe()
    try:
        # Skip this function's own frame; start at our caller (claim_refusal_passes).
        caller = frame.f_back if frame else None
        immediate = caller.f_back if caller else None
        fallback = immediate.f_code.co_qualname if immediate else ""
        cursor = immediate
        for _ in range(10):
            if cursor is None:
                break
            if cursor.f_code.co_name.startswith("test_"):
                return cursor.f_code.co_qualname
            cursor = cursor.f_back
        return fallback
    finally:
        # Release frame references to avoid reference cycles (inspect hygiene).
        del frame


def _discovery_cache_key(rs: Any) -> int | None:
    """Return the stable discovery epoch for *rs*, or None if unprovable.

    Real sessions expose ``discovery_epoch`` (fixture-owned state keyed by
    raw identity, generation and slot). Duck-typed sessions carrying only
    ``raw`` and ``slot_id`` resolve through the same fixture helper. Any
    other shape cannot prove a stable context, so the caller re-queries
    instead of caching under a process-wide key.
    """
    epoch = getattr(rs, "discovery_epoch", None)
    if isinstance(epoch, int) and not isinstance(epoch, bool):
        return epoch
    raw = getattr(rs, "raw", None)
    slot_id = getattr(rs, "slot_id", None)
    if raw is None or not isinstance(slot_id, int) or isinstance(slot_id, bool):
        return None
    try:
        from pkcs11_check.fixtures import discovery_epoch_for

        return discovery_epoch_for(raw, slot_id)
    except Exception:  # Context cannot be proven: prefer re-query.
        return None


def _validation_objects_present(rs: Any) -> str:
    """Return a presence description for CKO_VALIDATION objects.

    Returns:
        ``"True"``  -- at least one CKO_VALIDATION object was found.
        ``"False"`` -- enumeration succeeded but returned no objects.
        ``"unknown (CKR_*)"`` -- enumeration was refused with a CKR; NOT cached
            so a later probe on a fresh session can succeed.

    Non-CkrAssertionError exceptions (harness bugs) propagate unchanged.
    """
    cache_key = _discovery_cache_key(rs)
    if cache_key is not None and cache_key in _VALIDATION_CACHE:
        return _VALIDATION_CACHE[cache_key]
    tmpl = template(attr_ulong(CKA_CLASS, CKO_VALIDATION))
    try:
        handles = find_objects(rs.raw, rs.sh, tmpl)
    except CkrAssertionError as exc:
        # Transient refusal -- do NOT cache so future clean-session probes work.
        return f"unknown ({ckr_name(exc.rv)})"
    # Successful enumeration: cache the outcome for this context only.
    presence = "True" if handles else "False"
    if cache_key is not None:
        _VALIDATION_CACHE[cache_key] = presence
    return presence


def claim_refusal_passes(
    exc: AssertionError,
    rs: Any,
    *,
    probe_key: str,
    operation: str | None = None,
    source: str | None = None,
    vector_id: str | None = None,
) -> Literal[True]:
    """Classify a clean refusal of an advertised (mechanism, operation) roundtrip.

    Returns True for the spec-sanctioned validation-policy refusal
    (CKR_OPERATION_NOT_VALIDATED): the caller must end the test immediately
    (``return``) so it records as PASS; the compliance note carries the
    evidence. Otherwise xfails (any clean CKR) or re-raises (non-CKR). The data of a
    roundtrip is genuine, so a code that calls it invalid fails as a wrong result.

    The record carries the typed refusal stage (explicit ``operation``, else
    the exception's own) plus the caller's reproducer identity (``source`` /
    ``vector_id``) when the refusal stopped a known vector row, so grouped
    runs stay attributable without reruns.
    """
    if not isinstance(exc, CkrAssertionError):
        raise exc
    if operation is None:
        operation = exc.operation
    if exc.rv == int(CKR_OPERATION_NOT_VALIDATED):
        # Attribute the note to the enclosing test, not an intermediate helper.
        caller_qualname = _enclosing_test_qualname()
        presence = _validation_objects_present(rs)
        compliance.note(
            f"{probe_key}: refused via sanctioned CKR_OPERATION_NOT_VALIDATED "
            f"(validation-policy refusal; CKO_VALIDATION objects present: {presence})",
            ComplianceLevel.STANDARD,
            reference="PKCS#11 v3.2 CKR_OPERATION_NOT_VALIDATED / Sec. 4.15",
            test_id=caller_qualname,
        )
        classify(
            "sanctioned_refusal",
            label=probe_key,
            actual=exc.rv,
            operation=operation,
            source=source,
            vector_id=vector_id,
            summary=(
                f"{probe_key}: refused via sanctioned CKR_OPERATION_NOT_VALIDATED "
                f"(validation-policy refusal; CKO_VALIDATION objects present: {presence})"
            ),
        )
        return True
    fail_if_called_invalid(
        exc, label=probe_key, holds_valid_key=True, source=source, vector_id=vector_id
    )
    xfail_as(
        "not_operational",
        label=probe_key,
        actual=exc.rv,
        operation=operation,
        source=source,
        vector_id=vector_id,
        summary=not_operational_reason(probe_key, ckr_name(exc.rv)),
    )
