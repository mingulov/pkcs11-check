"""Shared child-side emit helpers for coverage (I6) and rv-trace (I7).

Both RawPKCS11-backed (session.py) and ctypes.CDLL-backed (raw_session.py) entry
points write coverage and emit the rv-trace line using these functions so there is
ONE implementation of each protocol.

Coverage shape (I6):
    {"call_log": dict[str, int], "mechanism_counts": dict[str, int],
     "call_log_ok": dict[str, int], "mechanism_rv_counts": dict[str, dict[str, int]],
     "call_counters": list[[module, fn, rv_or_None, count]],  # fw#73; only when provided
     "probes_lost": int,  # fw#73; child-side losses, always present
     "lost_keys": list[{"parent_uuid": str, "probe_seq": int}],  # rc3-F; only when non-empty
     "receipt": {"worker_uuid": str, "probe_seq": int},  # rc2; only when assigned
     "receipts": list[{"worker_uuid": str, "probe_seq": int}]}  # rc2; only when non-empty

The ``call_counters`` key is present only when the child passed flattened
counters: its absence means "no counters reported" (pre-channel payload), which
the parent's ingest readers report as a lost child. ``probes_lost`` carries the
child's own lost-probe count (losses below it); readers use ``.get`` with a
zero default so payloads written before the key existed still read as zero.
``receipt`` echoes the parent-assigned probe seqno (the parent accepts it only
on an exact match); ``receipts`` propagates grandchild receipts upward.
``lost_keys`` carries the child's keyed-loss set (unkeyed remainder is the
scalar minus its length); readers union it item-tolerantly, so payloads
written before the key existed still read as fully unkeyed.

RV-trace shape (I7):
    "P11_RV_TRACE_JSON:" + json.dumps(list[dict])
"""

from __future__ import annotations

import json
import os
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from re import fullmatch
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from pkcs11_check.raw.recipes import OutputLengthOverrunError

_RV_TRACE_MARKER = "P11_RV_TRACE_JSON:"

# Private coverage path for the isolation grandchild (subprocess_safety): the
# grandchild must not share its probe-child parent's _P11CHECK_SUBPROCESS_COVERAGE
# file (a stale grandchild write would blind the abrupt-exit detector), so the
# probe child hands it a private path under this key and ingests it afterwards.
GRANDCHILD_COVERAGE_ENV = "_P11CHECK_GRANDCHILD_COVERAGE"


def _coverage_path() -> str | None:
    """Resolve the coverage file this process should write (I6).

    The standard key wins; the grandchild key is the fallback for the
    isolation grandchild, which never has the standard key set.
    """
    return os.environ.get("_P11CHECK_SUBPROCESS_COVERAGE") or os.environ.get(
        GRANDCHILD_COVERAGE_ENV
    )


def helper_environment() -> dict[str, str]:
    """The environment for a process that a probe starts itself, for example with the PIN (I3).

    It must not write where the probe writes. Its coverage in the file of the probe would make
    a later C ``exit()`` of the probe look like the ordinary end of a Python program, and its
    counts in the file of the probe would stand for those of the probe, which are then lost
    without a word. Nor may it add to the evidence of the cleanup, which belongs to the
    attempt. So the caller names files of its own and takes over what is in them.

    ``PROBE_SEQ_ENV`` stays: a number alone names no file.
    """
    from pkcs11_check.core._counters_durability import (
        PROBE_ATTEMPT_ENV,
        PROBE_ISOLATION_ENV,
        PROBE_PARENT_ENV,
        PROBE_ROLE_ENV,
        PROBE_RUN_ENV,
        PROBE_SIDECAR_ENV,
        PROBE_UNIT_ENV,
    )

    env = dict(os.environ)
    for key in (
        "_P11CHECK_SUBPROCESS_COVERAGE",
        "PKCS11_CHECK_CLEANUP_EVIDENCE",
        PROBE_SIDECAR_ENV,
        PROBE_PARENT_ENV,
        PROBE_RUN_ENV,
        PROBE_UNIT_ENV,
        PROBE_ATTEMPT_ENV,
        PROBE_ROLE_ENV,
        PROBE_ISOLATION_ENV,
    ):
        env.pop(key, None)
    return env


# Child -> parent line for a call with valid inputs that the module answered with an error, so
# the call under test did not run: ``SETUP_REFUSED:<function>:0x<code>``. The parent judges it.
SETUP_REFUSED_PREFIX = "SETUP_REFUSED:"


def emit_setup_xfail(function: str, rv: int, reason: str) -> None:
    """Report that ``function``, a setup call with valid inputs, answered with the error ``rv``.

    A defined code is an expected failure with the text ``reason``. An undefined one is no
    refusal, so the parent gets the code itself and fails the test.
    """
    from pkcs11_check.raw.rv import ckr_name, is_undefined_ckr
    from pkcs11_check.testcases._probes.honeypot import SETUP_XFAIL_PREFIX

    if is_undefined_ckr(rv):
        emit_setup_refused(function, rv)
    else:
        print(f"{SETUP_XFAIL_PREFIX}{reason}: {ckr_name(rv)}", flush=True)


# Where a probe child says how far it got, for a parent that had to end it at the time limit:
# in its setup, in the probe's own calls, or closing after them. Behind the phase stands the
# time at which the oldest call that has not returned began, and which call it is if the probe
# gave that call a very large region.
PROBE_PHASE_ENV = "_P11CHECK_PROBE_PHASE"
PROBE_PHASE_MARKER = "_P11CHECK_PROBE_PHASE:"
#: The module gave the probe no function list, so nothing was tested. ``run_probe`` ends the
#: test then, in every file alike.
NO_FUNCTION_LIST_MARKER = "SETUP_XFAIL:C_GetFunctionList "
PROBE_PHASES = ("setup", "call", "closing")
# What the parent makes of "call" when the calls returned and only the last one was young.
PROBE_PHASE_SLOW = "slow calls"
# What the parent makes of "call" when the request is so large that work on it may take longer.
PROBE_PHASE_LARGE = "large request"
# The runner says here what such a call was doing when its time was over (empty otherwise).
PROBE_PROGRESS_MARKER = "_P11CHECK_PROBE_PROGRESS:"
# The runner says here why a probe had less than the common limit (empty if it had it).
PROBE_LIMIT_MARKER = "_P11CHECK_PROBE_LIMIT:"
_phase_path: str | None = None
_phase: str = "setup"
_phase_since = 0.0
_phase_call = ""
# For each thread the call that has not returned: when it began, and its name if it is large.
_running_calls: dict[int, tuple[float, str]] = {}
_large_region = False
_next_large_call = ""
# Not every call is written: this is how far the noted time may be behind.
_PHASE_STEP_SECONDS = 0.5


def note_probe_phase(phase: str) -> None:
    """Write the phase this probe child has reached (diagnostic: never fails a probe)."""
    global _phase_path, _phase
    # Taken out of the environment, so a process that the probe starts cannot write it.
    _phase_path = os.environ.pop(PROBE_PHASE_ENV, None) or _phase_path
    _phase = phase
    _write_phase(time.monotonic())


def note_large_region() -> None:
    """The probe has gigabytes of memory that a module can really use."""
    global _large_region
    _large_region = True


def note_large_request(function: str) -> None:
    """The next call of ``function`` gets the large region, and no other call does.

    PKCS#11 sets no time limit for a call, so the parent does not call a module hung that may
    still be working on it when the time of the probe is over. This does nothing if there is no
    such region: a module has no work with a length that nothing stands behind.
    """
    global _next_large_call
    _next_large_call = function


def _write_phase(since: float, call: str = "") -> None:
    global _phase_since, _phase_call
    _phase_since, _phase_call = since, call
    if _phase_path is None:
        return
    # One write of a fixed length over the old one: a child that is ended here leaves no
    # half-written file.
    with suppress(OSError), open(_phase_path, "r+", encoding="ascii") as handle:
        handle.write(f"{_phase} {since:.3f} {call}".ljust(100))


def note_call_begins(call: str) -> None:
    """The probe is about to call this function of the module."""
    global _next_large_call
    is_large = call == _next_large_call
    if is_large:
        _next_large_call = ""
    large_call = call if is_large and _large_region else ""
    _running_calls[threading.get_ident()] = (time.monotonic(), large_call)
    # A copy: another thread may begin a call meanwhile.
    since, oldest = min(list(_running_calls.values()))
    if oldest != _phase_call or since - _phase_since >= _PHASE_STEP_SECONDS:
        _write_phase(since, oldest)


def note_call_returned() -> None:
    _running_calls.pop(threading.get_ident(), None)


# Child -> parent sentinel for a failure in the HARNESS, not in the module (GH #9/#11).
# Only harness-side cleanup emits it. Everything else keeps its previous attribution, so
# a real module fault -- notably a Windows SEH fault, which surfaces as a catchable
# OSError and a positive exit code rather than a signal -- can never be hidden by it.
HARNESS_ERROR_MARKER = "HARNESS_ERROR:"

# Child -> parent sentinel for a provider observation that was made before a later
# Python-level cleanup/teardown failure.  The child only emits facts; the parent owns
# classification.  Keeping this protocol separate from HARNESS_ERROR is important:
# the latter deliberately removes a record from provider totals.
PROVIDER_FINDING_MARKER = "PROVIDER_FINDING:"
_PROVIDER_FINDING_SCHEMA = 1
_PROVIDER_FINDING_KEYS = frozenset({"schema", "reason", "kind", "operation", "mechanism", "detail"})
_PROVIDER_FINDING_REASONS = frozenset(
    {
        "wrong_result",
        "accepted_invalid",
        "self_contradiction",
        "oracle",
        "not_operational",
        "nonspec_reject",
        "honest_deviation",
        "undeclared_capability",
        "sanctioned_refusal",
    }
)
_PROVIDER_FINDING_KINDS = frozenset({"crypto", "policy", "lifecycle", "metadata"})

# Exceptions that mean "the module did something to us" and must therefore never be
# swallowed as harness noise: they stay findings. Everything else raised while releasing
# our own resources is our bug.
_MODULE_FAULT_EXCEPTIONS = (OSError, MemoryError, SystemError)


def _object_pairs_without_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
    """Build a JSON object while rejecting duplicate keys."""
    payload: dict[str, object] = {}
    for key, value in pairs:
        if key in payload:
            raise ValueError(f"duplicate provider-finding key: {key!r}")
        payload[key] = value
    return payload


def _validate_provider_finding(payload: object) -> tuple[dict[str, Any] | None, str | None]:
    """Validate the provider-observation wire payload without importing classification."""
    if not isinstance(payload, dict):
        return None, "payload is not an object"
    if set(payload) != _PROVIDER_FINDING_KEYS:
        return None, "payload keys do not match the provider-finding schema"
    if type(payload["schema"]) is not int or payload["schema"] != _PROVIDER_FINDING_SCHEMA:
        return None, "unsupported provider-finding schema"
    reason = payload["reason"]
    if not isinstance(reason, str) or reason not in _PROVIDER_FINDING_REASONS:
        return None, "invalid provider-finding reason"
    kind = payload["kind"]
    if not isinstance(kind, str) or kind not in _PROVIDER_FINDING_KINDS:
        return None, "invalid provider-finding kind"
    operation = payload["operation"]
    if not isinstance(operation, str) or fullmatch(r"C_[A-Za-z0-9_]+", operation) is None:
        return None, "invalid provider-finding operation"
    mechanism = payload["mechanism"]
    if mechanism is not None and (
        not isinstance(mechanism, str) or fullmatch(r"CKM_[A-Za-z0-9_]+", mechanism) is None
    ):
        return None, "invalid provider-finding mechanism"
    detail = payload["detail"]
    if not isinstance(detail, str) or not detail:
        return None, "invalid provider-finding detail"
    try:
        detail_bytes = detail.encode("utf-8")
    except UnicodeEncodeError:
        return None, "invalid provider-finding detail"
    if len(detail_bytes) > 2048 or any(not char.isprintable() for char in detail):
        return None, "invalid provider-finding detail"
    return dict(payload), None


def emit_setup_refused(function: str, rv: int) -> None:
    """Report that ``function`` answered a valid request with the error ``rv``."""
    print(f"{SETUP_REFUSED_PREFIX}{function}:0x{int(rv):08x}", flush=True)


@contextmanager
def refusals_go_to_the_parent() -> Iterator[None]:
    """For the calls that a probe needs first: the parent judges an error of one of them.

    A clean refusal leaves the probe uncaught, as everywhere, for the common rule. Any other
    code is reported with its function, and the probe goes on after the block.
    """
    from pkcs11_check.raw.rv import CkrAssertionError
    from pkcs11_check.testcases._unjudged_refusal import is_clean_refusal

    try:
        yield
    except CkrAssertionError as exc:
        function = exc.called or exc.operation
        if is_clean_refusal(exc) or function is None:
            raise
        emit_setup_refused(function, exc.rv)


def emit_provider_finding(
    *,
    reason: str,
    kind: str,
    operation: str,
    mechanism: str | None,
    detail: str,
) -> None:
    """Emit one validated provider observation for parent-side classification.

    This helper intentionally has no dependency on ``classification`` or pytest.  A
    child may be killed immediately after this line, so the marker is flushed before
    the probe raises the assertion that describes the provider observation.
    """
    payload: dict[str, Any] = {
        "schema": _PROVIDER_FINDING_SCHEMA,
        "reason": reason,
        "kind": kind,
        "operation": operation,
        "mechanism": mechanism,
        "detail": detail,
    }
    valid, error = _validate_provider_finding(payload)
    if valid is None:
        raise ValueError(error or "invalid provider-finding payload")
    print(PROVIDER_FINDING_MARKER + json.dumps(valid, separators=(",", ":")), flush=True)


def parse_provider_finding(
    stdout: str,
) -> tuple[dict[str, Any] | None, str | None]:
    """Parse at most one strict provider-finding marker from child stdout.

    Returns ``(payload, None)`` for a valid marker, ``(None, None)`` when no marker
    was emitted, and ``(None, error)`` for malformed/duplicate markers.  The latter
    deliberately remains a process-protocol failure at the parent, never a synthetic
    provider classification.
    """
    lines = [line for line in stdout.splitlines() if line.startswith(PROVIDER_FINDING_MARKER)]
    if not lines:
        return None, None
    if len(lines) != 1:
        return None, "duplicate provider-finding marker"
    raw_payload = lines[0].removeprefix(PROVIDER_FINDING_MARKER)
    try:
        payload: object = json.loads(
            raw_payload,
            object_pairs_hook=_object_pairs_without_duplicates,
        )
    except (ValueError, json.JSONDecodeError, RecursionError):
        return None, "provider-finding marker is not valid JSON"
    return _validate_provider_finding(payload)


def rv_trace_enabled() -> bool:
    """True when rv-trace is requested via PKCS11_CHECK_RV_TRACE or the compact variant."""
    value = os.environ.get("PKCS11_CHECK_RV_TRACE", "").strip().lower()
    if value in {"1", "true", "yes", "on"}:
        return True
    return bool(os.environ.get("PKCS11_CHECK_RV_TRACE_COMPACT"))


def rv_trace_maxlen() -> int | None:
    """Ring-buffer window size from PKCS11_CHECK_RV_TRACE_COMPACT, or None (full)."""
    value = os.environ.get("PKCS11_CHECK_RV_TRACE_COMPACT")
    if not value:
        return None
    try:
        maxlen = int(value)
    except ValueError:
        return None
    return maxlen if maxlen > 0 else None


def mark_python_finalized() -> None:
    """Leave proof that CPython finalization ran, if nothing else already has.

    Registered by ``probe_main``/``probe_main_raw`` as their FIRST action, before the
    params file or the module can fail to load. ``atexit`` is LIFO, so this runs last --
    after the real coverage write -- and it never clobbers it: it writes only when the
    coverage file is still empty or unparseable.

    The parent uses the presence of a parseable coverage file to tell "the module called
    exit() from inside a PKCS#11 call and took the process down" apart from "Python
    raised and died normally". Without this, a child that died BEFORE registering its
    teardown would leave the same empty file as a module-terminated process, and would be
    reported as a provider crash. Registering first closes that window.
    """
    path = _coverage_path()
    if not path:
        return
    try:
        with open(path, encoding="utf-8") as fh:
            if isinstance(json.load(fh), dict):
                return
    except (OSError, ValueError, RecursionError):
        pass
    try:
        with open(path, "w", encoding="utf-8") as fh:
            json.dump({"python_finalized": True}, fh)
    except OSError:
        pass


def write_coverage(
    call_log: dict[str, int],
    mechanism_counts: dict[str, int],
    call_log_ok: dict[str, int] | None = None,
    mechanism_rv_counts: dict[str, dict[str, int]] | None = None,
    call_counters: list[list[str | int | None]] | None = None,
    probes_lost: int = 0,
    receipt: dict[str, Any] | None = None,
    receipts: list[dict[str, Any]] | None = None,
    lost_keys: list[dict[str, Any]] | None = None,
    strict: bool = False,
    sidecar_digest: str | None = None,
) -> None:
    """Write function/mechanism counts and their successful/return-value subsets (I6).

    The parent's subprocess coverage readers consume exactly this shape. ``call_log_ok`` feeds
    the hollow-pass oracle; ``mechanism_rv_counts`` feeds accepted/rejected mechanism state.
    ``call_counters`` carries the child's flattened fw#73 counters (module ids +
    fn names + RV ints + counts only -- never PINs or key material); the key
    is omitted when None so the parent can tell "no counters reported" apart
    from "zero calls". ``probes_lost``
    carries the child's own lost-probe count so losses below it propagate to the
    parent (which accumulates them only when the counters channel is usable).
    ``receipt``/``receipts`` carry the echoed seqno receipt and propagated
    grandchild receipts (omitted when None/empty, so legacy payloads are
    byte-identical). ``lost_keys`` carries the child's keyed-loss set
    (omitted when None/empty, same legacy rule); the parent unions it and
    treats the scalar minus its length as unkeyed. ``sidecar_digest``
    carries the digest of the child's flushed sidecar bytes (omitted
    when None, same legacy rule) for the parent's attestation basis.
    No-op when the environment variable is absent. Write failures are
    swallowed (best-effort exit path) unless ``strict`` is set, in
    which case they propagate so the caller can warn loudly (the fork
    grandchild's ``CHILD_WARN:gcov-unwritten``).
    """
    path = _coverage_path()
    if not path:
        return
    try:
        payload: dict[str, Any] = {
            "call_log": call_log,
            "mechanism_counts": mechanism_counts,
            "call_log_ok": call_log_ok or {},
            "mechanism_rv_counts": mechanism_rv_counts or {},
            "probes_lost": probes_lost,
        }
        if call_counters is not None:
            payload["call_counters"] = call_counters
        if receipt is not None:
            payload["receipt"] = receipt
        if receipts:
            payload["receipts"] = receipts
        if lost_keys:
            payload["lost_keys"] = lost_keys
        if sidecar_digest is not None:
            payload["sidecar_digest"] = sidecar_digest
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(payload, fh)
    except (OSError, TypeError, ValueError):
        if strict:
            raise


def probe_coverage_receipt() -> dict[str, Any] | None:
    """Build this probe child's echoed receipt, or None when unassigned.

    Reads the parent-assigned seqno from the environment (garbage reads as
    unassigned: the child reports legacy-style and the parent folds the
    counters without a receipt). Never raises.
    """
    from pkcs11_check.core._counters_durability import PROBE_SEQ_ENV
    from pkcs11_check.core.call_counters import get_worker_uuid

    try:
        seq = int(os.environ.get(PROBE_SEQ_ENV, ""))
    except (TypeError, ValueError):
        return None
    if seq < 0:
        return None
    return {"worker_uuid": get_worker_uuid(), "probe_seq": seq}


def flush_probe_sidecar(
    counters: list[list[str | int | None]] | None,
    *,
    lost_keys: list[dict[str, Any]] | None = None,
    probes_lost: int = 0,
) -> str | None:
    """Write this probe child's counters sidecar for the parent's fallback.

    The parent deletes the sidecar after a coverage commit
    (flush-then-delete) and folds it as partial evidence (receipt
    suppressed) when the coverage file is torn. ``lost_keys`` carries the
    child's keyed-loss set (omitted when None/empty, so legacy sidecars
    are byte-identical). ``probes_lost`` carries the child's cumulative
    loss total the same way (omitted when 0). The F2 parent-identity block rides along when the
    runner exported it (each field omitted when unset or malformed, so a
    partial export still yields a parseable sidecar). No-op when the
    parent did not assign a sidecar path. Never raises. Delegates to the
    core writer shared with the mid-run record-path trigger, so both
    emit byte-identical shapes.

    Returns the sha256 of the exact serialized bytes landed (the
    caller's attestation basis), or None when skipped or failed
    (#88R44-F5: the exit coverage carries this digest -- never a
    file re-read, which would attest whatever occupies the name).
    """
    from pkcs11_check.core._counters_durability import (
        PROBE_SIDECAR_ENV,
        birth_token_for_pid,
        probe_sidecar_identity_from_env,
        write_probe_sidecar,
    )

    path = os.environ.get(PROBE_SIDECAR_ENV)
    if not path or counters is None:
        return None
    receipt = probe_coverage_receipt()
    if receipt is None:
        return None
    try:
        return write_probe_sidecar(
            path,
            worker_uuid=receipt["worker_uuid"],
            probe_seq=receipt["probe_seq"],
            counters=counters,
            lost_keys=lost_keys,
            identity=probe_sidecar_identity_from_env(os.environ),
            probes_lost=probes_lost,
            pid=os.getpid(),
            birth=birth_token_for_pid(os.getpid()),
        )
    except (OSError, TypeError, ValueError):
        return None


def emit_harness_error(exc: BaseException, *, phase: str) -> None:
    """Print the HARNESS_ERROR: marker so the parent blames us, not the module.

    ``phase`` names the harness-side step that broke (e.g. "mmap release"), so the
    report says which of our own operations failed rather than only the exception type.
    """
    try:
        print(f"{HARNESS_ERROR_MARKER}{phase}: {type(exc).__name__}: {exc}", flush=True)
    except (OSError, ValueError):
        pass


@contextmanager
def cleanup_guard(phase: str) -> Iterator[None]:
    """Run harness-side cleanup so a failure in it cannot destroy an emitted verdict.

    A probe prints its measurement and *then* releases its resources. Before this guard,
    an exception in that release exited the child non-zero and the parent recorded a
    ``crash`` finding against the module -- for a measurement the module had answered
    correctly (GH #11: ctypes.cast on a from_buffer array left an mmap export
    outstanding, so every close() raised BufferError).

    Module faults (OSError and friends) still propagate: those are findings.
    """
    try:
        yield
    except _MODULE_FAULT_EXCEPTIONS:
        raise
    except Exception as exc:  # noqa: BLE001 - reported via the marker, never silent
        emit_harness_error(exc, phase=phase)


def emit_rv_trace(trace: list[dict[str, Any]]) -> None:
    """Print the P11_RV_TRACE_JSON: marker line to stdout (I7).

    Called from atexit when rv-trace is enabled.  Passing an empty list is fine;
    the parent's record_subprocess_rv_trace ignores an empty trace.
    """
    try:
        print(
            _RV_TRACE_MARKER + json.dumps(trace, separators=(",", ":")),
            flush=True,
        )
    except (OSError, TypeError, ValueError):
        pass


#: The line of a probe that was ended by a length beyond the buffer.
_OUTPUT_OVERRUN = "OUTPUT_OVERRUN:"


def emit_output_overrun(exc: OutputLengthOverrunError) -> None:
    """Tell the parent about a length beyond the buffer; the parent judges it."""
    from pkcs11_check.raw import probe_lines

    probe_lines.tell(_OUTPUT_OVERRUN, [exc.call, exc.capacity, exc.reported, exc.what])


def overrun_from(stdout: str) -> OutputLengthOverrunError | None:
    """The error that `emit_output_overrun` told, or None."""
    from pkcs11_check.raw import probe_lines
    from pkcs11_check.raw.recipes import OutputLengthOverrunError

    for told in probe_lines.take(_OUTPUT_OVERRUN, stdout)[0]:
        if isinstance(told, list) and len(told) == 4:
            call, capacity, reported, what = told
            return OutputLengthOverrunError(
                call=str(call), capacity=int(capacity), reported=int(reported), what=str(what)
            )
    return None
