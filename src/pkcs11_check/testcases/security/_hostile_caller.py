"""What a module did with a call that no application may make.

The probe printed `HOSTILE_CALLER_PREFIX` and then gave the module a length with no memory behind
it, or a pointer that is not aligned. The caller is at fault, whatever comes next: a crash, a hang,
an error code or success. So it becomes a note, never a failure.
"""

from __future__ import annotations

from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.core.crash_codes import crash_detail_name, is_crash_returncode, is_external_kill
from pkcs11_check.raw.rv import ckr_name
from pkcs11_check.testcases._probes.honeypot import HOSTILE_CALLER_PREFIX
from pkcs11_check.testcases._subprocess_preamble import SUBPROCESS_TIMEOUT_MARKER
from pkcs11_check.testcases._subprocess_result import assert_subprocess_completed

_ANSWERS = ("TARGET_RV:", "rv=")


def is_hostile_caller(stdout: str) -> bool:
    """Whether the probe made the call that no application may make."""
    return any(line.startswith(HOSTILE_CALLER_PREFIX) for line in stdout.splitlines())


def _answer(stdout: str) -> int | None:
    """The return value of the call, from ``rv=5``, ``TARGET_RV:0x5`` or ``TARGET_RV:C_Sign:5``."""
    for line in stdout.splitlines():
        if line.startswith(_ANSWERS):
            try:
                return int(line.replace("=", ":").rsplit(":", 1)[1], 0)
            except ValueError:
                return None
    return None


def observe_hostile_caller_robustness(
    rc: int,
    stdout: str,
    stderr: str,
    *,
    context: str,
    test_id: str,
    input_desc: str = "an explicitly unbacked huge length",
    reference: str = "P11C-0198-010",
) -> None:
    """Write the note. Only a fault of the probe or a kill from outside ends the test."""
    if is_external_kill(rc):
        # Nothing was observed: no note, a missing result.
        assert_subprocess_completed(rc, stdout, stderr, context=context)
    answer = _answer(stdout)
    returned = f"returned {ckr_name(answer)}" if answer is not None else ""
    if is_crash_returncode(rc):
        crash = crash_detail_name(rc)
        if returned:
            outcome = f"{returned}, and after that the child crashed ({crash}) with no call running"
        else:
            outcome = f"terminated the child ({crash})"
    elif SUBPROCESS_TIMEOUT_MARKER in stderr:
        outcome = "timed out without returning"
    elif rc == 0:
        outcome = returned or "completed"
    elif "Traceback (most recent call last)" in stderr:
        raise AssertionError(
            f"{context}: hostile-path probe bug -- child exited {rc} with a "
            f"Python traceback after printing the {HOSTILE_CALLER_PREFIX} marker; "
            f"not provider behavior:\n{stderr[-1500:]}"
        )
    else:
        outcome = f"ended with exit code {rc} and no Python traceback"
    note(
        f"hostile-caller robustness observation (non-normative): {context} with {input_desc} "
        f"{outcome}; out-of-contract caller input -- the caller owns the fault, not the "
        "provider; not a conformance or security finding",
        ComplianceLevel.EXTENDED,
        reference=reference,
        test_id=test_id,
    )
