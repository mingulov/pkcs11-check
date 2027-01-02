"""What an application gets when the other side of its module goes away.

A module may only pass the calls on, to a service or over a network. When that is gone, each
call has to return an error. The application must not be ended by SIGPIPE, and must not wait
without an end. Only the user can stop the other side, so the test needs a command for it.
"""

from __future__ import annotations

import shlex
from typing import Any

import pytest

from pkcs11_check.classification import fail_as
from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.core.operator_command import limit_seconds
from pkcs11_check.core.time_factor import stretched
from pkcs11_check.raw.rv import ckr_name
from pkcs11_check.raw.types_std import (
    CKR_DEVICE_ERROR,
    CKR_DEVICE_REMOVED,
    CKR_FUNCTION_FAILED,
    CKR_GENERAL_ERROR,
    CKR_OK,
    CKR_SESSION_CLOSED,
    CKR_SESSION_HANDLE_INVALID,
    CKR_TOKEN_NOT_PRESENT,
)
from pkcs11_check.testcases._attempts import Attempts
from pkcs11_check.testcases._probes.runner import ProbeResult, run_probe, time_limit_of_the_test
from pkcs11_check.testcases._subprocess_preamble import pin_from_config
from pkcs11_check.testcases.conftest import classify_refusal
from pkcs11_check.testcases.security.conftest import assert_subprocess_no_crash

_LOST = "the other side of the module was stopped"
_ERRORS = (
    CKR_DEVICE_ERROR,
    CKR_DEVICE_REMOVED,
    CKR_TOKEN_NOT_PRESENT,
    CKR_GENERAL_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_SESSION_HANDLE_INVALID,
    CKR_SESSION_CLOSED,
)
#: How long the module may need to work again.
_BACK_SECONDS = stretched(20)
#: For the end of the test: the second command, and the wait until the module works again.
_SPARE_SECONDS = limit_seconds() + _BACK_SECONDS + stretched(10)
#: What the calls need at least, with the first command.
_FEWEST_SECONDS = 2 * limit_seconds()
_WITHOUT_LIMIT = stretched(120)


def _bring_back(p11_config: Any) -> ProbeResult:
    """Start the other side again, if there is a command, and wait until a session opens."""
    command = p11_config.restore_connection_cmd
    result = run_probe(
        "restored_connection",
        {
            "module_path": str(p11_config.module),
            "slot_id": p11_config.slot,
            "command": shlex.split(command) if command else [],
            "seconds": _BACK_SECONDS,
        },
        timeout=_SPARE_SECONDS,
        interface=getattr(p11_config, "interface", "auto"),
    )
    if "BACK" not in result.stdout.splitlines():
        why = [x for x in result.stdout.splitlines() if x.startswith(("NOT_BACK:", "HARNESS_"))]
        note(
            f"after this test the module does not work again ({why[-1] if why else 'no answer'}), "
            "so later tests of this run can fail for that reason alone",
            ComplianceLevel.STANDARD,
        )
    return result


def test_a_lost_connection_gives_an_error(p11_config: Any) -> None:
    """Each call returns an error after the other side is gone, and the process lives on."""
    command = getattr(p11_config, "lost_connection_cmd", None)
    if not command:
        pytest.skip(
            "needs a command that stops the other side of the module: the setting "
            "lost_connection_cmd (P11TEST_LOST_CONNECTION_CMD)"
        )
    limit = time_limit_of_the_test()
    seconds = _WITHOUT_LIMIT if limit is None else int(limit * 0.8) - _SPARE_SECONDS
    if seconds < _FEWEST_SECONDS:
        needed = (_FEWEST_SECONDS + _SPARE_SECONDS) * 5 // 4
        pytest.skip(f"lost_connection_cmd needs --timeout {needed} or more")
    back = result = None
    try:
        result = run_probe(
            "lost_connection",
            {
                "module_path": str(p11_config.module),
                "slot_id": p11_config.slot,
                "command": shlex.split(command),
                "seconds": seconds,
            },
            pin=pin_from_config(p11_config),
            timeout=seconds,
            interface=getattr(p11_config, "interface", "auto"),
        )
    finally:
        if result is None or "STOPPING" in result.stdout.splitlines():
            back = _bring_back(p11_config)
    _judge(result)
    if back is not None:
        assert_subprocess_no_crash(
            back.returncode,
            back.stdout,
            back.stderr,
            context="the module after its other side was started again",
            observation=back.observation,
        )


def _judge(result: ProbeResult) -> None:
    lines = result.stdout.splitlines()
    answers = [
        (name, int(rv, 16), int(ms))
        for name, rv, ms in (x.split(":")[1:] for x in lines if x.startswith("AFTER:"))
    ]
    termination: Any = (result.observation or {}).get("termination") or {}
    if termination.get("signal_name") == "SIGPIPE":
        began = [x.partition(":")[2] for x in lines if x.startswith("CALL:")]
        where = f"in {began[-1]}" if began and "DONE" not in lines else "at the end"
        fail_as(
            "crash",
            label=_LOST,
            operation=began[-1] if began and "DONE" not in lines else None,
            inherit_mechanism=False,
            detail={"termination": termination},
            summary=f"{_LOST}: SIGPIPE ended the process {where}. The module writes to the closed "
            "connection and does not keep the signal from the application",
        )
    assert_subprocess_no_crash(
        result.returncode,
        result.stdout,
        result.stderr,
        context=f"calls after {_LOST}",
        observation=result.observation,
    )
    if "DONE" not in lines:
        fail_as("probe_incomplete", label=_LOST, summary=f"{_LOST}: the probe did not finish")
    for line in lines:
        if line.startswith("UNWRITTEN:"):
            name = line.partition(":")[2]
            fail_as(
                "wrong_result",
                kind="crypto",
                label=_LOST,
                operation=name,
                inherit_mechanism=False,
                actual=CKR_OK,
                summary=f"{_LOST}: {name} returned CKR_OK and wrote nothing",
            )
    refused = [(name, rv) for name, rv, _ in answers if rv != CKR_OK]
    if not refused:
        pytest.skip(
            f"{len(answers)} calls still worked after lost_connection_cmd: it stopped nothing "
            "that they need, or it was back at once"
        )
    with Attempts() as attempts:
        for name, rv in refused:
            with attempts.one():
                classify_refusal(rv, _ERRORS, label=f"{name} after {_LOST}", operation=name)
    name, rv = refused[0]
    slowest = max(answers, key=lambda each: each[2])
    note(
        f"after {_LOST}, {len(refused)} of {len(answers)} calls returned an error, the first one "
        f"was {ckr_name(rv)} from {name}; the slowest call was {slowest[0]} with {slowest[2]} ms",
        ComplianceLevel.EXTENDED,
    )
