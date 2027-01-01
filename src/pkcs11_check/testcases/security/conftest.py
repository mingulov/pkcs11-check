"""Shared helpers for security vulnerability tests.

CKR error code sets for classifying module responses to malformed inputs.
Subprocess wrapper for crash-safe test execution.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

import pytest

from pkcs11_check.classification import fail_as, raise_for_record, record_as, xfail_as
from pkcs11_check.raw.rv import (
    CkrAssertionError,
    ckr_name,
    is_refusal,
    refusal_name,
)
from pkcs11_check.raw.types_std import (
    CKR_ARGUMENTS_BAD,
    CKR_DATA_INVALID,
    CKR_DATA_LEN_RANGE,
    CKR_DEVICE_ERROR,
    CKR_ENCRYPTED_DATA_INVALID,
    CKR_ENCRYPTED_DATA_LEN_RANGE,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_KEY_SIZE_RANGE,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OBJECT_HANDLE_INVALID,
    CKR_OK,
    CKR_SESSION_HANDLE_INVALID,
    CKR_WRAPPED_KEY_INVALID,
    CKR_WRAPPED_KEY_LEN_RANGE,
)
from pkcs11_check.testcases._probes._emit import (
    PROVIDER_FINDING_MARKER,
    SETUP_REFUSED_PREFIX,
    parse_provider_finding,
)
from pkcs11_check.testcases._probes.honeypot import NO_MEMORY, SETUP_XFAIL_PREFIX
from pkcs11_check.testcases._probes.runner import ProbeResult
from pkcs11_check.testcases._subprocess_result import assert_subprocess_completed
from pkcs11_check.testcases._well_formed import skip_missing_function
from pkcs11_check.testcases.ckr._subprocess import parse_setup_refused_payload
from pkcs11_check.testcases.conftest import classify_negative_rv, skip_if_start_refused

# Clean rejection of boundary/invalid inputs (not crash, not OK)
BOUNDARY_REJECT_CKRS = {
    CKR_ARGUMENTS_BAD,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_SESSION_HANDLE_INVALID,
    CKR_OBJECT_HANDLE_INVALID,
    CKR_KEY_SIZE_RANGE,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_FUNCTION_FAILED,
    CKR_GENERAL_ERROR,
    CKR_DEVICE_ERROR,
}

# Clean rejection of bad ciphertext/wrapped data
DATA_REJECT_CKRS = {
    CKR_ENCRYPTED_DATA_INVALID,
    CKR_ENCRYPTED_DATA_LEN_RANGE,
    CKR_WRAPPED_KEY_INVALID,
    CKR_WRAPPED_KEY_LEN_RANGE,
    CKR_DATA_INVALID,
    CKR_DATA_LEN_RANGE,
    CKR_GENERAL_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_DEVICE_ERROR,
    CKR_ARGUMENTS_BAD,
}

# Codes that fit a refused NULL pointer or wrong length in any function. A device or general
# error is none of them: it says nothing about the argument.
BAD_ARGUMENT_RVS = (
    CKR_ARGUMENTS_BAD,
    CKR_DATA_INVALID,
    CKR_DATA_LEN_RANGE,
    CKR_ENCRYPTED_DATA_INVALID,
    CKR_ENCRYPTED_DATA_LEN_RANGE,
    CKR_FUNCTION_FAILED,
)

# CKR names for subprocess output parsing
BOUNDARY_REJECT_NAMES = frozenset(ckr_name(int(c)) for c in BOUNDARY_REJECT_CKRS)
DATA_REJECT_NAMES = frozenset(ckr_name(int(c)) for c in DATA_REJECT_CKRS)
# SETUP_XFAIL_PREFIX (the parent<->child sentinel) is imported from the probe layer above,
# so this conftest's scanners use the single canonical definition rather than a local copy.


def assert_subprocess_no_crash(
    rc: int,
    stdout: str,
    stderr: str,
    *,
    context: str,
    observation: dict[str, object] | None = None,
) -> None:
    """Assert a subprocess completed without crashing or child-script failure.

    Args:
        rc: subprocess returncode. Negative means killed by signal; positive
            means the child script failed before completing the probe.
        stdout: subprocess stdout.
        stderr: subprocess stderr.
        context: Human-readable test description for failure message.
        observation: Runner-built ``ProbeResult.observation`` when available;
            its termination governs instead of a stderr re-derivation.
    """
    assert_subprocess_completed(rc, stdout, stderr, context=context, observation=observation)
    for line in stdout.splitlines():
        judge_unfinished_setup(line, context=context)
        judge_refused_setup(line, context=context)


def judge_unfinished_setup(stdout: str, *, context: str) -> None:
    """Xfail if the module did not do what comes before the probe.

    An advertised capability is not operational then. Without the memory for the probe nobody
    asked the module anything, so that is no result about it, but a skip.
    """
    for line in stdout.splitlines():
        if line.startswith(SETUP_XFAIL_PREFIX):
            said = line.removeprefix(SETUP_XFAIL_PREFIX).strip()
            if NO_MEMORY in said:
                pytest.skip(f"this computer has no memory for the test: {said}")
            xfail_as("not_operational", label=context, summary=said)


def skip_if_probe_start_refused(
    rs: Any, result: ProbeResult, rv: int, function: str, mechanism: int, *, context: str
) -> None:
    """`skip_if_start_refused` for a call in a probe, which also has to end in order."""
    try:
        skip_if_start_refused(rs, rv, function, mechanism)
    except pytest.skip.Exception:
        assert_subprocess_completed(
            result.returncode,
            result.stdout,
            result.stderr,
            context=context,
            observation=result.observation,
        )
        raise


def judge_refused_setup(stdout: str, *, context: str) -> None:
    """End the test if a call that the probe needs first was answered with an error."""
    for line in stdout.splitlines():
        if not line.startswith(SETUP_REFUSED_PREFIX):
            continue
        payload = line.removeprefix(SETUP_REFUSED_PREFIX).strip()
        refused = parse_setup_refused_payload(payload)
        if refused is None:
            fail_as(
                "probe_incomplete",
                label=context,
                summary=f"{context}: malformed SETUP_REFUSED marker {payload!r}",
            )
        function, rv = refused
        require_accepted(rv, function, context=context)


def printed_number(stdout: str, name: str) -> int | None:
    """The number that a probe printed last as ``name=<int>``."""
    mark = f"{name}="
    found = [line.removeprefix(mark) for line in stdout.splitlines() if line.startswith(mark)]
    return int(found[-1]) if found else None


def require_accepted(rv: int, function: str, *, context: str) -> None:
    """End the test unless ``function`` accepted a valid request with ``rv``."""
    if rv == CKR_OK:
        return
    if rv == CKR_FUNCTION_NOT_SUPPORTED:
        pytest.skip(f"{function} is not supported by the module")
    if is_refusal(rv):
        xfail_as(
            "not_operational",
            label=context,
            operation=function,
            inherit_mechanism=False,
            expected=CKR_OK,
            actual=rv,
            summary=f"{context}: {function} refused a valid request with {refusal_name(rv)}",
        )
    raise CkrAssertionError(
        f"{context}: {function} answered a valid request with {ckr_name(rv)}", rv, function
    )


def _answer(stdout: str, steps: Sequence[tuple[str, str]], context: str) -> int:
    """The code of the call that a probe is about (``rv=<int>``).

    ``steps`` are the valid calls before it: the name under which the probe printed the code,
    and the function. If one was refused, the test ends there.
    """
    for name, function in steps:
        code = printed_number(stdout, name)
        if code is not None:
            require_accepted(code, function, context=context)
    rv = printed_number(stdout, "rv")
    assert rv is not None, f"{context}: the probe did not report rv: {stdout[-300:]}"
    return rv


def judge_length_query(
    stdout: str, function: str, *, context: str, steps: Sequence[tuple[str, str]] = ()
) -> None:
    """Judge a call with a NULL output buffer: it asks for the length and must succeed."""
    require_accepted(_answer(stdout, steps, context), function, context=context)


def judge_bad_argument(
    stdout: str,
    function: str,
    expected: Sequence[int] = (),
    *,
    context: str,
    steps: Sequence[tuple[str, str]] = (),
    may_accept: bool = False,
) -> int:
    """Judge a call with a bad argument, and return its code.

    ``expected`` are the codes that fit besides `BAD_ARGUMENT_RVS`. ``may_accept`` is for a
    call that the standard allows to succeed.
    """
    rv = _answer(stdout, steps, context)
    if rv == CKR_FUNCTION_NOT_SUPPORTED:
        skip_missing_function(function)
    classify_negative_rv(
        rv,
        (*expected, *BAD_ARGUMENT_RVS),
        label=context,
        kind="policy",
        operation=function,
        allow_ok=may_accept,
    )
    return rv


def judge_null_pin(stdout: str, function: str, expected: Sequence[int], *, context: str) -> None:
    """Judge a call with a NULL PIN: right only for a token that asks for the PIN itself."""
    asks = printed_number(stdout, "protected_path") == 1
    judge_bad_argument(stdout, function, expected, context=context, may_accept=asks)


def handle_child_provider_finding(
    rc: int,
    stdout: str,
    stderr: str,
    *,
    context: str,
    expected_reason: str,
    expected_kind: str,
    operation: str,
    mechanism: str | None,
) -> bool:
    """Handle a validated provider marker before applying child process disposition.

    A marker is an observation, not a verdict emitted by the child.  The parent records
    it before looking at ``rc`` so a later cleanup failure cannot erase provider evidence.
    A missing marker is the normal path and returns ``False``.  A malformed marker is
    deliberately left as ``probe_incomplete``: the parser never guesses that the
    provider or the harness is responsible for a broken wire protocol.
    """
    payload, parse_error = parse_provider_finding(stdout)
    if payload is None:
        if parse_error is None:
            return False
        assert_subprocess_completed(rc, stdout, stderr, context=context)
        fail_as(
            "probe_incomplete",
            label=context,
            summary=f"{context}: malformed {PROVIDER_FINDING_MARKER[:-1]} marker",
            detail={"protocol": "malformed_provider_finding", "error": parse_error},
        )

    assert payload is not None
    marker_reason = payload["reason"]
    marker_kind = payload["kind"]
    marker_operation = payload["operation"]
    marker_mechanism = payload["mechanism"]
    if (
        marker_reason != expected_reason
        or marker_kind != expected_kind
        or marker_operation != operation
        or marker_mechanism != mechanism
    ):
        assert_subprocess_completed(rc, stdout, stderr, context=context)
        fail_as(
            "probe_incomplete",
            label=context,
            summary=f"{context}: provider-finding marker identity does not match probe",
            detail={
                "protocol": "provider_finding_identity",
                "expected_reason": expected_reason,
                "actual_reason": marker_reason,
                "expected_kind": expected_kind,
                "actual_kind": marker_kind,
                "expected_operation": operation,
                "actual_operation": marker_operation,
                "expected_mechanism": mechanism,
                "actual_mechanism": marker_mechanism,
            },
        )

    child_detail = payload["detail"]
    assert isinstance(child_detail, str)
    finding = record_as(
        expected_reason,
        kind=expected_kind,
        label=f"{context}: {child_detail}",
        operation=operation,
        mechanism=mechanism,
        inherit_mechanism=False,
        summary=f"{context}: provider terminal evidence: {child_detail}",
        detail={"protocol": "provider_finding", "child_detail": child_detail},
    )
    assert_subprocess_completed(
        rc,
        stdout,
        stderr,
        context=context,
        already_attributed=True,
    )
    if finding.outcome in {"fail", "xfail"}:
        raise_for_record(finding)
    return True


def child_setup_reject_known(
    exc: BaseException,
    known_ckrs: tuple[int, ...],
    purpose: str,
) -> bool:
    """Classify a setup reject inside a crash-isolated child script.

    If ``exc`` matches one of ``known_ckrs`` (a clean, advertised-but-not-
    operational reject; see `lists_refusal` for a vendor-defined code), emit a
    ``SETUP_XFAIL`` marker on stdout and return True so the caller can stop the probe
    cleanly; the parent's ``assert_subprocess_no_crash`` turns the marker into a classified
    ``not_operational`` xfail.
    Otherwise return False so the caller re-raises -- an unexpected error or
    crash must still surface, never be hidden by the setup guard.
    """
    from pkcs11_check.testcases.conftest import is_known_refusal

    rv = getattr(exc, "rv", None)
    if is_known_refusal(exc, known_ckrs):
        detail = refusal_name(rv) if rv is not None else str(exc)
        print(f"{SETUP_XFAIL_PREFIX}{purpose}: {detail}", flush=True)
        return True
    return False


# NOTE: the legacy f-string demand-zero honeypot template (HONEYPOT_MMAP_CODE) was removed
# after the probe-extraction migration; probes now call _probes/honeypot.demand_zero_buffer().
