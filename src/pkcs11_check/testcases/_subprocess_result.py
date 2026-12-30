"""Shared subprocess result assertions for crash-survival tests."""

from __future__ import annotations

import re

import pytest

from pkcs11_check.classification import Classification, classify, fail_as, record
from pkcs11_check.core.crash_codes import (
    crash_detail_name,
    external_kill_cause,
    external_kill_text,
)
from pkcs11_check.core.process_observation import termination_from_returncode
from pkcs11_check.core.subprocess_trace import (
    RV_TRACE_MARKER,
    record_subprocess_rv_trace,
)
from pkcs11_check.core.time_factor import MEMORY_NOTE
from pkcs11_check.testcases._probes._emit import (
    HARNESS_ERROR_MARKER,
    PROBE_LIMIT_MARKER,
    PROBE_PHASE_LARGE,
    PROBE_PHASE_MARKER,
    PROBE_PHASE_SLOW,
    PROBE_PROGRESS_MARKER,
    overrun_from,
)
from pkcs11_check.testcases._probes._progress import NEW_MEMORY_NOTE
from pkcs11_check.testcases._subprocess_preamble import SUBPROCESS_TIMEOUT_MARKER

# The two process-level dispositions ``assert_subprocess_completed`` can record for a
# non-zero exit. Callers that defer a process disposition until provider evidence has had
# its turn must check for BOTH: they describe how the child ENDED, not what the module
# did, so a real provider finding parsed from the same output always outranks them.
PROCESS_DISPOSITION_REASONS = frozenset({"harness_error", "probe_incomplete"})

#: Admitted crash phases for the ``crash_phase`` extension (#116). ``None``
#: (default) keeps the legacy headlines byte-identical for every existing
#: caller; a named phase selects that phase's headline ONLY. A phase asserts
#: an OBSERVED lifecycle position (markers), never a cause: ``post_finalize``
#: requires an observed Finalize return, ``finalize`` is ENTER-without-return
#: (the child died inside the call).
CRASH_PHASES = frozenset({"setup", "finalize", "post_finalize", "unknown"})

_MISSING_FUNCTION_ERROR = re.compile(
    r"AttributeError: C_[A-Za-z0-9_]+ not available in this module"
)


def _format_subprocess_stream(text: str, *, limit: int = 500, tail: int = 800) -> str:
    """Return a short subprocess stream excerpt while preserving RV trace markers.

    Keeps the tail as well as the head. A Python traceback carries its exception type and
    message on the LAST line, so a head-only excerpt of a failing child reports the
    traceback header and silently drops the actual error -- the defect that made GH #9
    impossible to diagnose from harness output alone.
    """
    if len(text) <= limit + tail:
        excerpt = text
    else:
        omitted = len(text) - limit - tail
        excerpt = f"{text[:limit]}\n... [{omitted} chars omitted] ...\n{text[-tail:]}"
    marker_lines = [line for line in text.splitlines() if line.startswith(RV_TRACE_MARKER)]
    for line in marker_lines:
        if line not in excerpt:
            excerpt += f"\n{line}"
    return excerpt


def _harness_error_line(stdout: str, stderr: str) -> str | None:
    """Return the harness-error detail the child reported, or None if it reported none."""
    for stream in (stdout, stderr):
        for line in stream.splitlines():
            if line.startswith(HARNESS_ERROR_MARKER):
                return line.removeprefix(HARNESS_ERROR_MARKER).strip()
    return None


def _is_dispatcher_capability_error(stderr: str) -> bool:
    """Whether Python ended because the module lacks a function. The module may write after it."""
    _, traceback, rest = stderr.rpartition("Traceback (most recent call last):")
    lines = [line for line in rest.splitlines() if line.strip() and not line[0].isspace()]
    raised = lines[0 if traceback else -1] if lines else ""
    return _MISSING_FUNCTION_ERROR.fullmatch(raised.strip()) is not None


_OBSERVED_TERMINATION_KINDS = frozenset(
    {"exit", "signal", "exception", "timeout", "abrupt_exit", "external-kill"}
)


def _observed_termination(observation: dict[str, object] | None) -> dict[str, object] | None:
    """Return the runner-built termination when it carries a recognized kind."""
    if not isinstance(observation, dict):
        return None
    termination = observation.get("termination")
    if not isinstance(termination, dict):
        return None
    if termination.get("kind") not in _OBSERVED_TERMINATION_KINDS:
        return None
    return dict(termination)


def _report_harness_error(
    detail: str,
    *,
    rc: int,
    stdout: str,
    stderr: str,
    context: str,
    classification_detail: dict[str, object] | None = None,
) -> bool:
    """Record a defect the harness ANNOUNCED about itself, never against the module.

    Only ever called for an explicit ``HARNESS_ERROR:`` marker: the child said, in its own
    words, that pkcs11-check's code broke. That is the one claim strong enough to earn a
    `harness_error` reason, because that reason removes the record from the provider's
    fail total, severity sections, and cross-provider correlation.

    Exit 0 means the probe delivered its measurement and only cleanup broke: record the
    defect (never silent, and it rides to report.jsonl) and let the caller go on to read
    the verdict the module legitimately produced. The return value tells callers that
    this explicit harness marker was handled. A non-zero exit means the harness did not
    complete a supported process protocol, so the test fails.
    """
    summary = (
        f"{context}: pkcs11-check itself failed, NOT the module under test -- {detail}\n"
        f"stdout: {_format_subprocess_stream(stdout)}\n"
        f"stderr: {_format_subprocess_stream(stderr)}"
    )
    if rc == 0:
        record(
            Classification(
                reason="harness_error",
                outcome="fail",
                severity="HIGH",
                label=context,
                summary=summary,
                detail=classification_detail,
            )
        )
        return True
    fail_as("harness_error", label=context, summary=summary, detail=classification_detail)
    return False


def _report_probe_incomplete(
    detail: str,
    *,
    stdout: str,
    stderr: str,
    context: str,
    classification_detail: dict[str, object] | None = None,
) -> None:
    """Fail with attribution UNRESOLVED when a child exits without a known protocol.

    This is the inference path, and it must not assert a conclusion. A non-zero exit that
    matches no supported protocol tells us only that the measurement is missing -- not
    whose fault that is. The child's own traceback frequently contains a module
    observation: a probe that detects a provider defect and raises a bare ``AssertionError``
    lands here, byte-identical in shape to a real harness bug.

    Blaming the harness here is the expensive direction. ``harness_error`` is in
    ``HARNESS_REASONS``, so it is stripped from the provider's fail total, severity
    sections and cross-provider correlation -- a module that wrote past a caller-declared
    output length reached the rendered report as "a defect in this tool, not in the module
    under test", excluded from every provider count. ``probe_incomplete`` keeps the record
    in the provider's counts, states only what is known, and points the reader at the
    captured streams, which is where the answer actually is.
    """
    summary = (
        f"{context}: probe child exited without completing a recognized protocol -- "
        f"{detail}. Attribution unresolved: the captured streams below may contain a "
        f"module observation (a probe that detected a provider defect and raised rather "
        f"than emitting a marker looks identical here) or a genuine pkcs11-check defect.\n"
        f"stdout: {_format_subprocess_stream(stdout)}\n"
        f"stderr: {_format_subprocess_stream(stderr)}"
    )
    fail_as("probe_incomplete", label=context, summary=summary, detail=classification_detail)


def _last_note(stderr: str, marker: str) -> str | None:
    """What the runner wrote behind ``marker``: the last such line, or ``None``."""
    for line in reversed(stderr.splitlines()):
        if line.startswith(marker):
            return line.removeprefix(marker)
    return None


def _probe_phase(stderr: str) -> str | None:
    """The phase the runner recorded for a probe that it had to end, or ``None``."""
    return _last_note(stderr, PROBE_PHASE_MARKER)


def probe_progress(stderr: str) -> str:
    """What a call with a very large request was doing when its probe was ended, or ``""``."""
    return _last_note(stderr, PROBE_PROGRESS_MARKER) or ""


_KILLED_DURING = {
    "setup": " before the call under test was made (loading, C_Initialize, session or login)",
    "call": " while the call under test was running",
    PROBE_PHASE_LARGE: " while the call under test was running",
    "closing": " after the calls of the probe had returned, while it was closing",
}


def _report_killed_from_outside(
    rc: int, *, stdout: str, stderr: str, context: str, detail: dict[str, object]
) -> None:
    """Fail because something else ended the child: no fault of a module sends this signal.

    The result is missing. The text says only what is known, and how far the probe got.
    """
    during = _KILLED_DURING.get(_probe_phase(stderr) or "", " at an unknown point")
    fail_as(
        "probe_incomplete",
        label=context,
        summary=(
            f"{context}: the probe process was {external_kill_text(rc)}{during}"
            f"{_probe_limit_note(stderr)}, so its result is missing; {external_kill_cause(rc)}\n"
            f"stdout: {_format_subprocess_stream(stdout)}\n"
            f"stderr: {_format_subprocess_stream(stderr)}"
        ),
        detail=detail,
    )


def took_the_memory(stderr: str) -> bool:
    """Whether the runner ended the probe because its process had taken too much memory."""
    return MEMORY_NOTE in (_last_note(stderr, PROBE_LIMIT_MARKER) or "")


def was_using_new_memory(stderr: str) -> bool:
    """Whether the call of the ended probe still went on to memory that it had not read before."""
    return NEW_MEMORY_NOTE in probe_progress(stderr)


def _probe_limit_note(stderr: str) -> str:
    """Why the runner gave a probe less than the common limit, as a suffix for the headline."""
    note = _last_note(stderr, PROBE_LIMIT_MARKER)
    return f" ({note})" if note else ""


def _crash_headline(
    termination_kind: object,
    *,
    rc: int,
    context: str,
    stdout: str,
    stderr: str,
    termination: dict[str, object],
    crash_phase: str | None,
) -> str:
    """Select the crash headline for a termination kind + lifecycle phase.

    ``crash_phase=None`` reproduces the legacy headlines byte-identically (every
    existing caller). A named phase selects that phase's wording ONLY -- a
    headline asserting an unestablished cause is itself a finding, so phased
    wordings state the observed sequence, never the cause.
    """
    streams = (
        f"stdout: {_format_subprocess_stream(stdout)}\nstderr: {_format_subprocess_stream(stderr)}"
    )
    if termination_kind == "timeout":
        if crash_phase is None and _probe_phase(stderr) == "closing":
            return (
                f"{context}: module hung while closing -- the probe's calls had returned, "
                f"but the process did not end within the time limit (a new session, session close, "
                f"C_Finalize, library unload or process exit)"
                f"{_probe_limit_note(stderr)}\n{streams}"
            )
        if crash_phase is None:
            return (
                f"{context}: module hung -- subprocess timed out without returning "
                f"on the probe input (must reject impossible inputs, not hang)"
                f"{_probe_limit_note(stderr)}\n{streams}"
            )
        if crash_phase == "setup":
            return (
                f"{context}: module hung -- subprocess timed out during setup/stimulus "
                f"(before C_Finalize)\n{streams}"
            )
        if crash_phase == "post_finalize":
            return (
                f"{context}: module hung -- worker threads did not exit within the "
                f"join bound after C_Finalize returned\n{streams}"
            )
        if crash_phase == "finalize":
            return (
                f"{context}: module hung -- subprocess timed out inside C_Finalize "
                f"(FINALIZE_ENTER observed, no return observed)\n{streams}"
            )
        return (
            f"{context}: module hung -- subprocess timed out without returning "
            f"(no phase evidence)\n{streams}"
        )
    if termination_kind == "abrupt_exit":
        if crash_phase == "post_finalize":
            return (
                f"{context}: module terminated the calling process with exit code {rc} "
                f"after C_Finalize returned -- the child never reached its own exit "
                f"path\n{streams}"
            )
        if crash_phase == "unknown":
            return (
                f"{context}: module terminated the calling process with exit code {rc} "
                f"with no phase evidence -- the child never reached its own exit "
                f"path\n{streams}"
            )
        if crash_phase == "finalize":
            return (
                f"{context}: module terminated the calling process with exit code {rc} "
                f"inside C_Finalize (FINALIZE_ENTER observed, no return observed) "
                f"-- the child never reached its own exit path\n{streams}"
            )
        # The child never reached its own exit path -- CPython finalization did not
        # run, so the module called exit()/_exit() from inside the PKCS#11 call.
        # (Observed: SoftHSM2 C_Digest -> ByteString -> SecureAllocator::allocate
        # throws std::bad_alloc -> its own catch(...) calls FatalException(), which
        # wipes secure memory and exit(5)s the CALLING APPLICATION.) A library that
        # terminates its host instead of returning a CK_RV is a crash finding.
        return (
            f"{context}: module terminated the calling process with exit code {rc} "
            f"from inside the PKCS#11 call -- it never returned a CK_RV, and the "
            f"child never reached its own exit path\n{streams}"
        )
    if termination_kind == "signal":
        # No cause asserted: the wording holds for every phase unchanged.
        crash_name = f"signal {-rc}" if rc < 0 else "signal"
        return f"{context}: module crashed with {crash_name}\n{streams}"
    windows_status = termination.get("windows_status")
    crash_code = windows_status if isinstance(windows_status, int) else rc
    return (
        f"{context}: module crashed with Windows exception "
        f"{crash_detail_name(crash_code)}\n{streams}"
    )


def assert_subprocess_completed(
    rc: int,
    stdout: str,
    stderr: str,
    *,
    context: str,
    already_attributed: bool = False,
    observation: dict[str, object] | None = None,
    crash_kind: str | None = None,
    crash_phase: str | None = None,
    crash_detail: dict[str, object] | None = None,
) -> tuple[dict[str, object], bool]:
    """Fail if a crash-survival subprocess crashed or failed internally.

    On a non-terminating path, return the normalized process termination and whether an
    explicit HARNESS_ERROR marker was handled. Callers that know their own output
    protocol can use the latter to continue reading a valid measurement after cleanup.

    Pass ``already_attributed=True`` when the caller has POSITIVELY identified why the
    child exited non-zero (e.g. it parsed a malformed marker and recorded its own
    ``harness_error``). The unresolved-attribution fallback is then suppressed so the
    caller's own, better-informed record stands alone. Crash, hang, and explicit
    ``HARNESS_ERROR:`` dispositions and a kill from outside are unaffected -- a crash
    still outranks everything, which is why callers invoke this before acting on their own
    protocol findings.

    Pass ``observation`` (``ProbeResult.observation``) when the caller has it: the
    runner-built termination then governs instead of a re-derivation from stderr text,
    so provider-copied marker text cannot rewrite the verdict. Without it the timeout
    marker scan below still applies, preserving every existing caller.

    Crash-record extension (#116): ``crash_kind`` is recorded as the crash kind,
    ``crash_phase`` (one of CRASH_PHASES) selects the phase headline, and
    ``crash_detail`` mappings merge into the record detail (the ``termination``
    key stays helper-owned). All three default to absent, preserving every
    existing caller's emitted summary + record byte-identically.
    """
    if crash_phase is not None and crash_phase not in CRASH_PHASES:
        raise ValueError(f"unknown crash_phase {crash_phase!r} (want one of CRASH_PHASES)")
    record_subprocess_rv_trace(stdout, stderr)
    observed = _observed_termination(observation)
    if observed is not None:
        termination = observed
    else:
        timed_out = SUBPROCESS_TIMEOUT_MARKER in stderr
        termination = termination_from_returncode(rc, timed_out=timed_out, stderr=stderr)
    termination_kind = termination["kind"]
    if termination_kind == "timeout" and crash_phase is None and _probe_phase(stderr) == "setup":
        # The call under test was never made, so there is no proof of a hang in it.
        _report_probe_incomplete(
            "the setup of the probe did not finish within the time limit, so the call under "
            "test was never made (loading, C_Initialize, session or login were still running)"
            f"{_probe_limit_note(stderr)}",
            stdout=stdout,
            stderr=stderr,
            context=context,
            classification_detail={"probe_incomplete": True, "termination": termination},
        )
    if termination_kind == "external-kill":
        _report_killed_from_outside(
            rc,
            stdout=stdout,
            stderr=stderr,
            context=context,
            detail={"probe_incomplete": True, "termination": termination},
        )
    if (
        termination_kind == "timeout"
        and crash_phase is None
        and _probe_phase(stderr) == PROBE_PHASE_SLOW
    ):
        # Its calls returned until then, so there is no proof of a hang either.
        _report_probe_incomplete(
            "the probe did not finish within the time limit, but its last call had begun only "
            "shortly before, so the module or the machine is slow, or the last call hangs"
            f"{_probe_limit_note(stderr)}",
            stdout=stdout,
            stderr=stderr,
            context=context,
            classification_detail={"probe_incomplete": True, "termination": termination},
        )
    if (
        termination_kind == "timeout"
        and crash_phase is None
        and _probe_phase(stderr) == PROBE_PHASE_LARGE
    ):
        # The memory is really there, so the module may work on it, for as long as it needs.
        doing = probe_progress(stderr)
        fail_as(
            "probe_incomplete",
            label=context,
            summary=(
                f"{context}: the call had not returned when its probe was ended, and how it would "
                f"have ended is unknown{_probe_limit_note(stderr)}. {doing}. PKCS#11 sets no "
                "time limit for such a large request, so this alone is no proof of a "
                "hang\n"
                f"stdout: {_format_subprocess_stream(stdout)}\n"
                f"stderr: {_format_subprocess_stream(stderr)}"
            ),
            detail={"probe_incomplete": True, "termination": termination, "progress": doing},
        )
    if termination_kind in {"signal", "exception", "timeout", "abrupt_exit"}:
        # The module hung on the probe input (subprocess timed out without
        # returning). A conformant module must reject an impossible input, not
        # hang on it -- classify as a crash-class finding, never a record-less
        # runtime-gate leak. (Checked first: the sentinel rc is incidental.)
        summary = _crash_headline(
            termination_kind,
            rc=rc,
            context=context,
            stdout=stdout,
            stderr=stderr,
            termination=termination,
            crash_phase=crash_phase,
        )
        detail: dict[str, object] = {"termination": termination}
        if crash_detail:
            for key, value in crash_detail.items():
                if key != "termination":
                    detail[key] = value
        classify(
            "crash",
            kind=crash_kind,
            label=context,
            detail=detail,
            summary=summary,
        )
        return termination, False
    if (harness_error := _harness_error_line(stdout, stderr)) is not None:
        explicit_harness = _report_harness_error(
            harness_error,
            rc=rc,
            stdout=stdout,
            stderr=stderr,
            context=context,
            classification_detail={"termination": termination},
        )
        return termination, explicit_harness
    if rc != 0:
        # A child that exited cleanly (non-zero, not a signal) only because it
        # called a PKCS#11 function the module does not implement is a capability
        # gap, not a crash/finding: the dispatcher raises
        # AttributeError("<C_Fn> not available in this module"). Skip rather than
        # fail.
        if rc == 1 and _is_dispatcher_capability_error(stderr):
            pytest.skip(
                f"{context}: a PKCS#11 function used by this probe is not "
                "implemented by the module (absent from the function list)"
            )
        if rc == 1 and (overrun := overrun_from(stdout)) is not None:
            raise overrun  # before the caller's reason: the probe could not go on after it
        if rc == 1 and not already_attributed:
            from pkcs11_check.raw.without_login import refusal_from
            from pkcs11_check.raw.write_protection import refused_write_from
            from pkcs11_check.testcases._unjudged_refusal import refused_call_from

            refusal = (
                refused_write_from(stdout) or refusal_from(stdout) or refused_call_from(stdout)
            )
            if refusal is not None:
                raise refusal  # judged by the rule for every unjudged refusal
        if already_attributed:
            # The caller knows why this child died and has recorded it. Adding an
            # "attribution unresolved" record on top would be false and duplicative.
            return termination, False
        # Anything else is an exit we do not recognize. We know the measurement is
        # missing; we do NOT know whose fault that is, and we must not guess. The child
        # reached its own exit path (otherwise termination_kind would be "abrupt_exit"
        # above), so this is a Python-level death -- which is just as often a probe that
        # detected a provider defect and raised a bare AssertionError as it is a real
        # harness bug. Blaming the harness here removes a genuine provider finding from
        # the provider's counts; see _report_probe_incomplete.
        _report_probe_incomplete(
            f"subprocess exited with code {rc}",
            stdout=stdout,
            stderr=stderr,
            context=context,
            classification_detail={
                "probe_incomplete": True,
                "termination": termination,
            },
        )
        return termination, False
    return termination, False
