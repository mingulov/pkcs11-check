"""Several applications use one token at the same time, each in a process of its own.

PKCS#11 v3.2, 4.1 and 5.6: an application is one process with its threads. A login counts for
all sessions of an application and for no other one, and the token objects belong to all. A
module that serves one process at a time says so with an error code, and nothing is judged then.

One process does the work alone first, so only what several processes break is judged here.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from pkcs11_check.classification import fail_as, xfail_as
from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.raw.rv import ckr_name, is_standard_ckr, is_vendor_defined_ckr
from pkcs11_check.testcases._probes.runner import run_probe, stress_time
from pkcs11_check.testcases._probes.several_processes import LIMITS
from pkcs11_check.testcases._subprocess_preamble import pin_from_config
from pkcs11_check.testcases._subprocess_result import assert_subprocess_completed
from pkcs11_check.testcases.conftest import skip_if_token_write_protected

pytestmark = pytest.mark.stress

PROCESSES = 10
SECONDS = 10.0
#: case -> rounds. A token may write each login and each token object to slow flash memory.
_ROUNDS = {
    "login-together": 3,
    "others-log-in": 5,
    "state-of-others": 1,
    "own-objects": 2,
    "one-is-killed": 3,
}


def _known(rv: int) -> bool:
    return is_standard_ckr(rv) or is_vendor_defined_ckr(rv)


def _crash_name(status: int) -> str:
    if status < 0:
        return f"by signal {-status}"
    return f"with exit code {status:#x}" if status > 0xFFFF else f"with exit code {status}"


def judge(case: str, result: dict[str, Any]) -> None:
    """Turn the result of the child into one verdict, the worst one first."""
    label = f"processes:{case}"
    several = f"{result['processes'] or 'several'} processes"
    if result["ended"]:
        what, status = result["ended"][0]
        fail_as(
            "crash",
            kind="lifecycle",
            label=label,
            summary=f"{label}: a process ended {_crash_name(status)} during {what!r} "
            f"({len(result['ended'])} of {several})",
            detail={"ended": result["ended"]},
        )
    if result["late"]:
        what, function, hangs = max(result["late"], key=lambda it: bool(it[2]))
        text = f"{label}: no answer to {what!r} within the time limit"
        if hangs:
            fail_as(
                "crash",
                kind="lifecycle",
                label=label,
                operation=function,
                summary=f"{text}: {function} does not return",
                detail={"late": result["late"]},
            )
        fail_as(
            "probe_incomplete",
            label=label,
            summary=f"{text}, but its calls return, so the module or the machine is slow",
            detail={"late": result["late"]},
        )
    when = "with one process alone" if result.get("alone") else f"with {several}"
    if result["wrong"]:
        fail_as(
            "wrong_result",
            kind="lifecycle",
            label=label,
            summary=f"{label}: {when}, {'; '.join(sorted(set(result['wrong'])))}",
        )
    if "one_process" in result:
        which, function, rv = result["one_process"]
        if rv is not None and not _known(rv):
            fail_as(
                "self_contradiction",
                kind="metadata",
                label=label,
                operation=function,
                actual=rv,
                summary=f"{label}: {function} returned the undefined code {ckr_name(rv)} "
                "to a further process",
            )
        said = "it shows no token there" if rv is None else f"{function}: {ckr_name(rv)}"
        # The process of the tests has a session too, so the first one is already a further one.
        pytest.skip(f"the module does not support a further process at the same time ({said})")
    for function, rv in sorted(result["refused"], key=lambda it: (_known(it[1]), it[1] in LIMITS)):
        text = f"{label}: {function} returned {ckr_name(rv)} {when}"
        if result.get("alone"):
            xfail_as("not_operational", label=label, operation=function, actual=rv, summary=text)
        if rv in LIMITS or (is_vendor_defined_ckr(rv) and not is_standard_ckr(rv)):
            # Nobody knows whether a vendor code means a limit.
            xfail_as("honest_deviation", label=label, operation=function, actual=rv, summary=text)
        fail_as(
            "self_contradiction",
            kind="lifecycle" if _known(rv) else "metadata",
            label=label,
            operation=function,
            actual=rv,
            summary=f"{text}, but not to one process alone",
        )
    if "limit" in result:
        function, rv = result["limit"]
        note(
            f"only {result['processes']} of {PROCESSES} processes can use the token at the same "
            f"time ({function}: {ckr_name(rv)})",
            ComplianceLevel.STANDARD,
        )


def _run(p11_config: Any, case: str) -> dict[str, Any]:
    pin = pin_from_config(p11_config)
    if pin is None:
        pytest.skip("this needs a login, and no PIN is configured")
    asked = getattr(p11_config, "stress_seconds", 0)
    seconds, limit = stress_time(asked) if asked else (SECONDS, 120)
    child = run_probe(
        "several_processes",
        {
            "module_path": str(p11_config.module),
            "slot_id": p11_config.slot,
            "case": case,
            "processes": PROCESSES,
            "rounds": 10**6 if asked else _ROUNDS[case],
            "seconds": seconds,
            "limit": limit * 0.8,
        },
        pin=pin,
        timeout=limit,
        interface=getattr(p11_config, "interface", "auto"),
    )
    context = f"processes:{case}"
    assert_subprocess_completed(
        child.returncode,
        child.stdout,
        child.stderr,
        context=context,
        observation=child.observation,
        crash_kind="lifecycle",
    )
    lines = [line for line in child.stdout.splitlines() if line.startswith("RESULT:")]
    if len(lines) != 1:
        fail_as(
            "harness_error", label=context, summary=f"{context}: {len(lines)} results, expected 1"
        )
    return dict(json.loads(lines[0].removeprefix("RESULT:")))


class TestSeveralProcesses:
    """What one application does must not break another one."""

    def test_all_log_in_at_the_same_time(
        self, p11_public_raw_session: Any, p11_config: Any
    ) -> None:
        """Each process gives the right PIN, so each one gets CKR_OK."""
        judge("login-together", _run(p11_config, "login-together"))

    def test_work_while_others_log_in_and_out(
        self, p11_public_raw_session: Any, p11_config: Any
    ) -> None:
        """A login elsewhere is no reason for an error in C_OpenSession or C_GetTokenInfo."""
        judge("others-log-in", _run(p11_config, "others-log-in"))

    def test_login_counts_for_one_process_only(
        self, p11_public_raw_session: Any, p11_config: Any
    ) -> None:
        """A login or logout changes the session state in its own process only."""
        judge("state-of-others", _run(p11_config, "state-of-others"))

    def test_each_process_finds_its_own_object(
        self, p11_public_raw_session: Any, p11_config: Any
    ) -> None:
        """Each process makes, finds and destroys its own token object, and nothing is left."""
        rs = p11_public_raw_session
        if not rs.has_mechanism("AES_KEY_GEN"):
            pytest.skip("CKM_AES_KEY_GEN not supported")
        skip_if_token_write_protected(rs.raw, rs.slot_id)
        judge("own-objects", _run(p11_config, "own-objects"))

    def test_a_killed_process_disturbs_nobody(
        self, p11_public_raw_session: Any, p11_config: Any
    ) -> None:
        """One process ends without C_Logout and C_Finalize; the others and a new one work."""
        judge("one-is-killed", _run(p11_config, "one-is-killed"))
