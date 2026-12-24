"""Safety properties of application-supplied mutex callbacks.

PKCS#11 v3.2 §5.4 says the library may call into application-supplied
mutex callbacks at any time on any thread.  Two properties matter for
robustness:

1.  If the application's callback returns a non-CKR_OK value, the
    library must propagate the failure cleanly (not crash, not deadlock).
2.  If the application's callback raises an exception (in a language
    binding like Python), the library must not be left in inconsistent
    state.

Modules that ignore caller-side error returns from mutex callbacks risk
silent data races — they think they hold a lock that the callback
refused to take.

Each test initializes and finalizes the module in its own subprocess. Nothing
here logs in or touches the token, so the tests run by default.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Literal

import pytest

from pkcs11_check import compliance
from pkcs11_check.classification import (
    Classification,
    derive_verdict,
    fail_as,
    raise_for_record,
    record,
    xfail_as,
)
from pkcs11_check.raw.bootstrap import resolve_slot_id, slot_positions
from pkcs11_check.raw.rv import (
    ckr_name,
    is_standard_ckr,
    is_undefined_ckr,
    is_vendor_defined_ckr,
)
from pkcs11_check.raw.types_std import (
    CKR_CANT_LOCK,
    CKR_CRYPTOKI_NOT_INITIALIZED,
    CKR_OK,
    CKR_OPERATION_ACTIVE,
    CKR_OPERATION_NOT_INITIALIZED,
    CKR_SESSION_HANDLE_INVALID,
)
from pkcs11_check.testcases._further_session import READ_ONLY, check_session_count_refusal
from pkcs11_check.testcases._probes.runner import run_probe
from pkcs11_check.testcases._subprocess_preamble import pin_from_config
from pkcs11_check.testcases._subprocess_result import assert_subprocess_completed
from pkcs11_check.testcases.ckr._subprocess import refused_start

pytestmark = [pytest.mark.access]

_RV_VALUE_RE = re.compile(r"0x[0-9a-f]{8,16}")
_CALLED_RE = re.compile(r"CALLED=(C_\w+):(\d+)")


def _run_callback_probe(
    p11_config: Any, probe: str, timeout: int | None = None
) -> tuple[int, str, str]:
    """Run the mutex-callback probe in a subprocess and return (rc, stdout, stderr).

    The child (``_probes/mutex_callback_safety.py``) loads the module via raw ctypes and
    exercises ``C_Initialize`` with application-supplied mutex callbacks selected by
    ``probe``.  The raw CDLL path has no RawPKCS11 wrapper, so coverage routes to the raw
    accumulator (``coverage="raw"``).  No PIN / session / login is involved (I3).
    """
    result = run_probe(
        "mutex_callback_safety",
        {"module_path": str(p11_config.module), "slot_id": p11_config.slot, "probe": probe},
        timeout=timeout,
        coverage="raw",
    )
    # Preserve marker lines byte-for-byte.  In particular, stripping stdout
    # would turn a producer-impossible trailing space into valid provider
    # evidence before the exact marker parser sees it.
    return result.returncode, result.stdout, result.stderr


@dataclass(frozen=True)
class _ProbeValues:
    """Validated, mutually-exclusive values emitted by one mutex probe."""

    rv: int | None = None
    init_rv: int | None = None
    call_rv: int | None = None


def _protocol_error(context: str, protocol: str, summary: str) -> Classification:
    outcome, severity = derive_verdict("harness_error", None)
    return Classification(
        reason="harness_error",
        outcome=outcome,
        severity=severity,
        label=context,
        summary=summary,
        detail={"probe_incomplete": True, "protocol": protocol},
    )


def _is_defined_ckr(rv: int) -> bool:
    """Recognize standard/vendor CKRs within the 32-bit PKCS#11 value domain."""
    return 0 <= rv <= 0xFFFFFFFF and (is_standard_ckr(rv) or is_vendor_defined_ckr(rv))


def _parse_marker(
    lines: list[str],
    prefix: str,
    *,
    context: str,
    protocol_errors: list[Classification],
) -> tuple[int | None, bool]:
    """Parse one exact marker family; return (value, marker_was_present)."""
    matching = [line for line in lines if line.startswith(prefix)]
    if len(matching) > 1:
        protocol_errors.append(
            _protocol_error(
                context,
                f"duplicate_{prefix[:-1].lower()}",
                f"{context}: duplicate {prefix[:-1]} markers (incomplete protocol)",
            )
        )
        return None, True
    if not matching:
        return None, False
    # The probe emits the marker as one exact line.  Do not normalize its
    # payload: whitespace would be an impossible producer result and must not
    # be accepted as provider evidence.
    payload = matching[0][len(prefix) :]
    if _RV_VALUE_RE.fullmatch(payload) is None:
        protocol_errors.append(
            _protocol_error(
                context,
                f"malformed_{prefix[:-1].lower()}",
                f"{context}: malformed {prefix[:-1]} marker (incomplete protocol)",
            )
        )
        return None, True
    value = int(payload, 16)
    return value, True


def _rv_record(
    rv: int, *, label: str, operation: str, expected: tuple[int, ...] = ()
) -> Classification | None:
    """Return a provider record for an undefined callback result, if any."""
    if _is_defined_ckr(rv):
        return None
    outcome, severity = derive_verdict("self_contradiction", "metadata")
    return Classification(
        reason="self_contradiction",
        outcome=outcome,
        severity=severity,
        kind="metadata",
        label=label,
        operation=operation,
        expected_ckr=[ckr_name(code) for code in expected] or None,
        actual_ckr=ckr_name(rv),
        summary=f"{label}: returned undefined CK_RV {ckr_name(rv)}",
    )


def _lock_init_record(rv: int) -> Classification | None:
    if rv == CKR_CANT_LOCK:
        return None
    if _is_defined_ckr(rv):
        outcome, severity = derive_verdict("nonspec_reject", None)
        return Classification(
            reason="nonspec_reject",
            outcome=outcome,
            severity=severity,
            label="C_Initialize with failing LockMutex callback",
            operation="C_Initialize",
            expected_ckr=[ckr_name(CKR_CANT_LOCK)],
            actual_ckr=ckr_name(rv),
            summary=(
                "C_Initialize with failing LockMutex callback: returned "
                f"{ckr_name(rv)} instead of the capability-specific {ckr_name(CKR_CANT_LOCK)}"
            ),
        )
    return _rv_record(
        rv,
        label="C_Initialize with failing LockMutex callback",
        operation="C_Initialize",
        expected=(CKR_CANT_LOCK,),
    )


def _ignored_callback_record(callback: str, operation: str) -> Classification:
    """The callback reported a failure to ``operation``, which then returned CKR_OK."""
    outcome, severity = derive_verdict("honest_deviation", "lifecycle")
    return Classification(
        reason="honest_deviation",
        outcome=outcome,
        severity=severity,
        kind="lifecycle",
        label=f"{callback} callback returning CKR_GENERAL_ERROR",
        operation=operation,
        actual_ckr=ckr_name(CKR_OK),
        summary=(
            f"{operation} returned CKR_OK although its {callback} callback returned "
            "CKR_GENERAL_ERROR. A module that ignores mutex errors risks data races."
        ),
    )


def _callback_calls(lines: list[str], operations: tuple[str, ...]) -> dict[str, int] | None:
    """Return how often each operation ran the failing callback, or None if not reported."""
    found = [_CALLED_RE.fullmatch(line) for line in lines if line.startswith("CALLED=")]
    counts = {match[1]: int(match[2]) for match in found if match is not None}
    if len(counts) != len(found) or set(counts) != set(operations):
        return None
    return counts


def _assert_normal_probe(
    rc: int,
    stdout: str,
    stderr: str,
    *,
    context: str,
    mode: Literal["rv", "lock"] = "rv",
    provider_factory: Callable[[int], Classification | None] | None = None,
    failing_callback: str | None = None,
) -> _ProbeValues | None:
    """Parse one complete callback result, then apply process disposition once."""
    protocol_errors: list[Classification] = []
    lines = stdout.splitlines()
    setup_lines = [line for line in lines if line.startswith("SETUP_XFAIL:")]
    all_result_lines = [line for line in lines if line.startswith(("RV=", "INIT_RV=", "CALL_RV="))]
    setup_conflict = bool(setup_lines and all_result_lines)
    if setup_conflict:
        protocol_errors.append(
            _protocol_error(
                context,
                "setup_result_conflict",
                f"{context}: setup/result markers are mutually exclusive (setup/result conflict)",
            )
        )
    elif setup_lines:
        protocol_errors.append(
            _protocol_error(
                context,
                "unexpected_setup",
                (
                    f"{context}: duplicate setup refusal markers are an unexpected setup "
                    "state for mutex callback probe"
                    if len(setup_lines) > 1
                    else f"{context}: unexpected setup refusal marker for mutex callback probe"
                ),
            )
        )

    if mode == "rv":
        unexpected = [line for line in lines if line.startswith(("INIT_RV=", "CALL_RV="))]
        if unexpected:
            protocol_errors.append(
                _protocol_error(
                    context,
                    "unexpected_result_marker",
                    f"{context}: unexpected INIT_RV/CALL_RV marker for RV probe",
                )
            )
        rv, rv_present = _parse_marker(
            lines, "RV=", context=context, protocol_errors=protocol_errors
        )
        values = _ProbeValues(rv=rv)
        complete_result = rv_present and rv is not None
    else:
        unexpected = [line for line in lines if line.startswith("RV=")]
        if unexpected:
            protocol_errors.append(
                _protocol_error(
                    context,
                    "unexpected_result_marker",
                    f"{context}: unexpected RV marker for INIT_RV/CALL_RV probe",
                )
            )
        init_rv, init_present = _parse_marker(
            lines, "INIT_RV=", context=context, protocol_errors=protocol_errors
        )
        call_rv, call_present = _parse_marker(
            lines, "CALL_RV=", context=context, protocol_errors=protocol_errors
        )
        marker_sequence = [
            "CALL_RV" if line.startswith("CALL_RV=") else "INIT_RV"
            for line in lines
            if line.startswith(("INIT_RV=", "CALL_RV="))
        ]
        if marker_sequence and (
            marker_sequence[0] != "INIT_RV"
            or ("CALL_RV" in marker_sequence and marker_sequence.index("CALL_RV") != 1)
        ):
            protocol_errors.append(
                _protocol_error(
                    context,
                    "invalid_marker_order",
                    (f"{context}: invalid lock result marker order; INIT_RV must precede CALL_RV"),
                )
            )
        values = _ProbeValues(init_rv=init_rv, call_rv=call_rv)
        complete_result = init_present and init_rv is not None
        if init_rv == CKR_OK and not call_present:
            # Delay this required-marker error until after process disposition so a
            # crash does not become a fabricated harness finding.
            complete_result = False
        if init_rv != CKR_OK and init_rv is not None and call_present:
            protocol_errors.append(
                _protocol_error(
                    context,
                    "call_after_init_refusal",
                    f"{context}: CALL_RV is invalid after non-OK INIT_RV",
                )
            )
            complete_result = False

    provider_record: Classification | None = None
    if not setup_conflict and not protocol_errors and complete_result:
        if mode == "rv" and values.rv is not None and provider_factory is not None:
            provider_record = provider_factory(values.rv)
        elif (
            mode == "lock"
            and values.init_rv is not None
            and values.init_rv == CKR_OK
            and values.call_rv is not None
        ):
            provider_record = _rv_record(
                values.call_rv,
                label="C_GetInfo after failing LockMutex callback",
                operation="C_GetInfo",
            )
        elif mode == "lock" and values.init_rv is not None and values.init_rv != CKR_OK:
            provider_record = _lock_init_record(values.init_rv)

    # The result only says something about the callback if the module called it.
    final_rv = values.rv if mode == "rv" else values.call_rv
    answered = failing_callback is not None and complete_result and final_rv is not None
    calls: dict[str, int] | None = None
    if answered and not setup_conflict and not protocol_errors:
        assert failing_callback is not None
        operations = ("C_Initialize",) if mode == "rv" else ("C_Initialize", "C_GetInfo")
        calls = _callback_calls(lines, operations)
        # C_GetInfo only runs after C_Initialize returned CKR_OK.
        succeeded = operations if final_rv == CKR_OK else operations[:-1]
        ignored_by = [name for name in reversed(succeeded) if calls and calls[name]]
        if ignored_by:
            ignored = _ignored_callback_record(failing_callback, ignored_by[0])
            if provider_record is None:
                provider_record = ignored
            else:
                record(ignored)
    if provider_record is not None:
        record(provider_record)
    for error in protocol_errors:
        record(error)

    _termination, explicit_harness = assert_subprocess_completed(
        rc, stdout, stderr, context=context
    )
    if explicit_harness:
        return None
    # Deliberate order (not the canonical reducer): the first protocol error
    # fails fast, before any provider verdict.
    if protocol_errors:
        raise_for_record(protocol_errors[0])
    if mode == "lock" and values.init_rv is None:
        fail_as(
            "probe_incomplete",
            label=context,
            summary=f"{context}: probe incomplete: missing INIT_RV marker",
            detail={"probe_incomplete": True, "protocol": "missing_init_rv"},
        )
    if mode == "lock" and values.init_rv == CKR_CANT_LOCK:
        pytest.skip(
            "module returned CKR_CANT_LOCK for app-supplied mutex callbacks; "
            "LockMutex failure path is not applicable"
        )
    if mode == "lock" and values.init_rv == CKR_OK and values.call_rv is None:
        fail_as(
            "probe_incomplete",
            label=context,
            summary=f"{context}: missing CALL_RV marker after CKR_OK INIT_RV",
            detail={"probe_incomplete": True, "protocol": "missing_call_rv"},
        )
    if mode == "rv" and values.rv is None and not setup_lines:
        fail_as(
            "probe_incomplete",
            label=context,
            summary=f"{context}: probe incomplete: missing RV marker",
            detail={"probe_incomplete": True, "protocol": "missing_rv"},
        )
    if provider_record is not None:
        raise_for_record(provider_record)
    if answered and calls is None:
        fail_as(
            "probe_incomplete",
            label=context,
            summary=f"{context}: probe incomplete: missing or malformed callback count",
            detail={"probe_incomplete": True, "protocol": "missing_callback_count"},
        )
    if calls is not None and not any(calls.values()):
        pytest.skip(
            f"module never called the {failing_callback} callback, "
            "so how it handles a failure was not observed"
        )
    return values


def _create_result(rv: int) -> Classification | None:
    return _rv_record(
        rv,
        label="CreateMutex callback returning CKR_GENERAL_ERROR",
        operation="C_Initialize",
    )


def _python_exception_result(rv: int) -> Classification | None:
    return _rv_record(
        rv,
        label="C_Initialize with Python exception in CreateMutex callback",
        operation="C_Initialize",
    )


class TestMutexCallbackErrorHandling:
    """When application callbacks signal failure, the module must not crash."""

    def test_create_mutex_callback_returning_general_error(self, p11_config: Any) -> None:
        """CreateMutex returning CKR_GENERAL_ERROR — module should propagate cleanly.

        Per spec §5.4 the module sees the failed return and should fail
        C_Initialize with a defined CKR.  Crash here is a real bug.
        """
        rc, stdout, stderr = _run_callback_probe(p11_config, "create_returns_general_error")
        _assert_normal_probe(
            rc,
            stdout,
            stderr,
            context="C_Initialize with failing CreateMutex callback",
            mode="rv",
            provider_factory=_create_result,
            failing_callback="CreateMutex",
        )

    def test_lock_mutex_callback_returning_general_error_during_call(self, p11_config: Any) -> None:
        """LockMutex returning CKR_GENERAL_ERROR during a normal C_* call.

        After init, make some PKCS#11 call that internally locks; the
        callback fails.  Module should propagate as defined CKR.
        """
        rc, stdout, stderr = _run_callback_probe(p11_config, "lock_returns_general_error")
        _assert_normal_probe(
            rc,
            stdout,
            stderr,
            context="LockMutex callback returning CKR_GENERAL_ERROR during C_GetInfo",
            mode="lock",
            failing_callback="LockMutex",
        )

    def test_python_exception_in_create_mutex_callback(self, p11_config: Any) -> None:
        """A Python exception thrown from a mutex callback must not crash the module.

        ctypes propagates the exception by returning a default value (0)
        and printing a traceback.  The module sees CKR_OK, so success from
        C_Initialize is correct; only a crash or an undefined value is a finding.
        """
        rc, _stdout, stderr = _run_callback_probe(p11_config, "python_exception_in_create")
        _assert_normal_probe(
            rc,
            _stdout,
            stderr,
            context="CreateMutex callback raising Python exception",
            mode="rv",
            provider_factory=_python_exception_result,
        )
        # stderr will contain the callback traceback; that is expected evidence.


# A session of one's own cannot lose its operation or its handle because of other threads.
_THREAD_BREAKAGE = tuple(
    ckr_name(rv)
    for rv in (
        CKR_CRYPTOKI_NOT_INITIALIZED,
        CKR_OPERATION_ACTIVE,
        CKR_OPERATION_NOT_INITIALIZED,
        CKR_SESSION_HANDLE_INVALID,
    )
)


class TestMutexCallbackUse:
    """A library that uses the application's mutexes must use them correctly."""

    def test_threaded_digests_with_application_mutexes(
        self, p11_config: Any, request: pytest.FixtureRequest
    ) -> None:
        """Threads with their own sessions digest known data over real application locks.

        PKCS#11 v3.2 section 5.4.1 mode 3: the library "needs to use the supplied function
        pointers for mutex-handling to ensure safe multi-threaded access", or return
        CKR_CANT_LOCK. A library that needs no lock may call none, so no call at all is only
        noted. Wrong digests, and a mutex used in a way no correct caller can use it, fail.
        Destroying a locked mutex, or leaving one locked, is only noted: section 3.7 says
        nothing about it. A run in which no two digest calls overlapped is skipped, because
        it did not exercise concurrency.
        """
        result = run_probe(
            "mutex_workload",
            {"module_path": str(p11_config.module), "slot_id": p11_config.slot},
            pin=pin_from_config(p11_config),
            coverage="session",
            interface=getattr(p11_config, "interface", "auto"),
        )
        context = "threaded digests with application mutex callbacks"
        assert_subprocess_completed(
            result.returncode, result.stdout, result.stderr, context=context
        )
        refused = refused_start(result.stdout, context=context)
        if refused is not None:
            record(refused)
            raise_for_record(refused)
        lines = result.stdout.splitlines()
        setup = [line for line in lines if line.startswith("SETUP_XFAIL:")]
        if setup:
            xfail_as(
                "not_operational",
                label=context,
                summary=setup[0].removeprefix("SETUP_XFAIL:"),
            )
        if "NO_MECHANISM" in lines:
            pytest.skip("CKM_SHA256 not supported")
        found = [line for line in lines if line.startswith("REPORT:")]
        if not found:
            fail_as("probe_incomplete", label=f"{context}: the probe did not report its results")
        report = json.loads(found[0].removeprefix("REPORT:"))
        _check_session_refusal(report, request, p11_config)
        _judge_mutex_use(report, context)


def _check_session_refusal(
    report: dict[str, Any], request: pytest.FixtureRequest, p11_config: Any
) -> None:
    """Compare a refused session of the child with what the token declares."""
    refused = [
        report[phase]["session_refusal"]
        for phase in ("control", "threaded")
        if "session_refusal" in report.get(phase, {})
    ]
    if not refused:
        return
    # Load the module here only when a child was refused a session.
    raw = request.getfixturevalue("p11_module").raw
    slot_id = resolve_slot_id(slot_positions(raw), p11_config.slot)
    assert slot_id is not None
    check_session_count_refusal(raw, slot_id, flags=READ_ONLY, held=max(refused))


def _fail_for_undefined_code(errors: list[str], context: str) -> None:
    """Fail for the first ``<function>:<code>`` whose code is no CK_RV; it has no name."""
    for error in errors:
        function, code = error.split(":", 1)
        if code.startswith("0x") and is_undefined_ckr(int(code, 16)):
            fail_as(
                "self_contradiction",
                kind="metadata",
                label=context,
                operation=function,
                actual=int(code, 16),
                summary=f"{context}: {function} returned the undefined code {code}",
            )


def _judge_mutex_use(report: dict[str, Any], context: str) -> None:
    init = report["init"]
    if init == CKR_CANT_LOCK:
        pytest.skip("module returned CKR_CANT_LOCK for application mutex callbacks")
    if report["violations"]:
        fail_as(
            "self_contradiction",
            kind="lifecycle",
            label=f"{context}: {'; '.join(report['violations'])}",
            operation="C_Initialize",
        )
    if init != CKR_OK:
        xfail_as("not_operational", label=context, operation="C_Initialize", actual=init)
    control, threaded = report["control"], report["threaded"]
    final = f"C_Finalize:{ckr_name(report['final'])}"
    _fail_for_undefined_code([*control["errors"], *threaded["errors"], final], context)
    if control.get("needs_pin"):
        pytest.skip("digests need a login and no PIN is configured")
    if control["wrong"] or threaded["wrong"]:
        fail_as(
            "wrong_result",
            kind="crypto",
            label=f"{context}: {control['wrong'] + threaded['wrong']} wrong digests",
            operation="C_Digest",
            mechanism="CKM_SHA256",
        )
    if control["errors"]:
        xfail_as(
            "not_operational",
            label=f"{context}: one thread already fails: {', '.join(control['errors'])}",
            mechanism="CKM_SHA256",
        )
    broken = [e for e in threaded["errors"] if e.split(":", 1)[1] in _THREAD_BREAKAGE]
    if broken:
        fail_as(
            "self_contradiction",
            kind="lifecycle",
            label=f"{context}: threads disturb each other's sessions: {', '.join(broken)}",
            mechanism="CKM_SHA256",
        )
    if threaded["errors"] or report["final"] != CKR_OK:
        xfail_as(
            "not_operational",
            label=f"{context}: {', '.join(threaded['errors']) or 'C_Finalize refused'}",
            mechanism="CKM_SHA256",
        )
    notes = list(report["observations"])
    if not report["calls"]["LockMutex"]:
        notes.append("the module never called LockMutex")
    if report["never_destroyed"]:
        notes.append(f"{report['never_destroyed']} mutexes not destroyed by C_Finalize")
    if report["null_destroys"]:
        notes.append("DestroyMutex was called with NULL")
    for text in notes:
        compliance.note(f"{context}: {text}", compliance.ComplianceLevel.STANDARD)
    if threaded["sessions"] < 2:
        pytest.skip("the token gives only one session: concurrency was not exercised")
    if not threaded["overlapped"]:
        pytest.skip("no two digest calls overlapped: concurrency was not exercised")
