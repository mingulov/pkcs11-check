"""Several threads work in one module at the same time, each with its own session.

PKCS#11 v3.2 (C_Initialize): with ``CKF_OS_LOCKING_OK`` the module must be safe for access
from several threads, or refuse with ``CKR_CANT_LOCK``. Without the flag the application
promises not to do this, so nothing is tested then. The shared session of the other tests
is opened without it; the threads therefore run in a child process with its own
``C_Initialize``. The work is done by one thread first, and only what works there is judged.

Runs by default: the threads make session objects only.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from pkcs11_check.classification import fail_as, xfail_as
from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.raw.rv import ckr_name, is_standard_ckr, is_vendor_defined_ckr
from pkcs11_check.raw.types_std import (
    CKR_BUFFER_TOO_SMALL,
    CKR_CRYPTOKI_NOT_INITIALIZED,
    CKR_DEVICE_MEMORY,
    CKR_HOST_MEMORY,
    CKR_KEY_HANDLE_INVALID,
    CKR_MUTEX_BAD,
    CKR_MUTEX_NOT_LOCKED,
    CKR_OBJECT_HANDLE_INVALID,
    CKR_OK,
    CKR_OPERATION_ACTIVE,
    CKR_OPERATION_NOT_INITIALIZED,
    CKR_SESSION_CLOSED,
    CKR_SESSION_COUNT,
    CKR_SESSION_HANDLE_INVALID,
    CKR_TOKEN_RESOURCE_EXCEEDED,
    CKR_USER_NOT_LOGGED_IN,
)
from pkcs11_check.testcases._further_session import (
    NO_FURTHER_SESSION,
    READ_ONLY,
    check_session_count_refusal,
)
from pkcs11_check.testcases._probes.runner import ProbeResult, run_probe
from pkcs11_check.testcases._subprocess_preamble import pin_from_config
from pkcs11_check.testcases._subprocess_result import assert_subprocess_completed
from pkcs11_check.testcases._well_formed import skip_if_no_generator

pytestmark = pytest.mark.stress

THREADS = 8
ROUNDS = 40

#: workload -> mechanisms that it needs
_WORKLOADS = {
    "digest": ("SHA256",),
    "encrypt": ("AES_KEY_GEN", "AES_CBC"),
    "keygen": ("AES_KEY_GEN",),
    "random": (),
    "search": ("AES_KEY_GEN",),
}
#: workload -> the function that gives its result
_RESULT_OF = {
    "digest": "C_DigestFinal",
    "encrypt": "C_EncryptFinal",
    "keygen": "C_GenerateKey",
    "random": "C_GenerateRandom",
    "search": "C_FindObjects",
}
_SAME_VALUES = {
    "keygen": "two live objects have the same handle",
    "random": "C_GenerateRandom gave the same 32 bytes twice",
}
_WRONG = {
    "digest": "a digest is not that of the data of its thread",
    "encrypt": "a ciphertext differs from the first one of the same data",
    "search": "an object that existed all the time was not found, or another one was",
}
#: These say that an own, live session, object, operation or login does not exist, that
#: there is a second operation, that a large enough buffer is too small, or that a mutex of
#: the application is bad, which has none. Each thread has only its own things, and one
#: thread alone got none of these, so the module lost track.
_LOST_STATE = frozenset(
    int(rv)
    for rv in (
        CKR_BUFFER_TOO_SMALL,
        CKR_CRYPTOKI_NOT_INITIALIZED,
        CKR_KEY_HANDLE_INVALID,
        CKR_MUTEX_BAD,
        CKR_MUTEX_NOT_LOCKED,
        CKR_OBJECT_HANDLE_INVALID,
        CKR_OPERATION_ACTIVE,
        CKR_OPERATION_NOT_INITIALIZED,
        CKR_SESSION_CLOSED,
        CKR_SESSION_HANDLE_INVALID,
        CKR_USER_NOT_LOGGED_IN,
    )
)

#: One thread alone does not need as much memory or as many sessions as several do.
_LIMITS = frozenset(
    int(rv)
    for rv in (
        CKR_DEVICE_MEMORY,
        CKR_HOST_MEMORY,
        CKR_SESSION_COUNT,
        CKR_TOKEN_RESOURCE_EXCEEDED,
    )
)


def _result(child: ProbeResult, context: str) -> dict[str, Any]:
    """Judge how the child ended, then return what it printed."""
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
    result = dict(json.loads(lines[0].removeprefix("RESULT:")))
    for line in child.stdout.splitlines():
        if line.startswith("FINALIZE:") and (rv := int(line.removeprefix("FINALIZE:"))) != CKR_OK:
            result["refused"].append(["C_Finalize", rv])
    return result


def judge(workload: str, result: dict[str, Any]) -> None:
    """Turn the result of the child into one verdict, the worst one first."""
    label = f"threading:{workload}"
    if result.get("cant_lock"):
        pytest.skip("the module returned CKR_CANT_LOCK for CKF_OS_LOCKING_OK")
    if result.get("no_pin"):
        pytest.skip("this needs a login, and no PIN is configured")
    operation = _RESULT_OF[workload]
    kind = "lifecycle" if workload in ("keygen", "search") else "crypto"
    if result.get("alone") == "wrong result":
        fail_as(
            "wrong_result",
            kind=kind,
            label=label,
            operation=operation,
            summary=f"{label}: with one thread alone, {_WRONG[workload]}",
        )
    if result.get("alone"):
        rv = result["rv"]
        name = result["function"] or None
        xfail_as(
            "not_operational",
            label=label,
            operation=name,
            actual=rv,
            summary=f"{label}: {name or 'the preparation'} was refused with {ckr_name(rv)}"
            " for one thread alone; threads were not started",
        )
    if result["crashed"]:
        fail_as(
            "crash",
            kind="lifecycle",
            label=label,
            summary=f"{label}: the module crashed in a thread ({', '.join(result['crashed'])})",
        )
    if result["internal"]:
        fail_as("harness_error", label=label, summary=f"{label}: {result['internal'][0]}")
    detail = {name: result[name] for name in ("threads", "wrong", "refused")}
    if result["wrong"]:
        fail_as(
            "wrong_result",
            kind=kind,
            label=label,
            operation=operation,
            summary=f"{label}: {_WRONG[workload]} ({result['wrong']} times)",
            detail=detail,
        )
    if result["same_values"]:
        fail_as(
            "wrong_result" if workload == "random" else "self_contradiction",
            kind=kind,
            label=label,
            operation=operation,
            summary=f"{label}: {_SAME_VALUES[workload]}",
            detail=detail,
        )
    if result["no_handle"]:
        fail_as(
            "self_contradiction",
            kind="lifecycle",
            label=label,
            operation="C_OpenSession",
            summary=f"{label}: C_OpenSession returned CKR_OK without a session handle",
            detail=detail,
        )
    if result["same_session_handles"]:
        fail_as(
            "self_contradiction",
            kind="lifecycle",
            label=label,
            operation="C_OpenSession",
            summary=f"{label}: two open sessions have the same handle",
            detail=detail,
        )
    # A limit on the number of sessions is allowed; fewer threads did the work then.
    refused = [
        (function, rv)
        for function, rv in result["refused"]
        if (function, rv) != ("C_OpenSession", int(CKR_SESSION_COUNT))
    ]

    def known(rv: int) -> bool:
        return is_standard_ckr(rv) or is_vendor_defined_ckr(rv)

    def broken(rv: int) -> bool:
        return rv in _LOST_STATE or not known(rv)

    def promised(function: str, rv: int) -> bool:
        """One thread did this, and C_Initialize had accepted CKF_OS_LOCKING_OK for several.

        Nobody knows whether a vendor code means a limit. C_Finalize was not called before.
        """
        limit = rv in _LIMITS or is_vendor_defined_ckr(rv)
        return broken(rv) or (function != "C_Finalize" and not limit)

    for function, rv in sorted(refused, key=lambda it: (not broken(it[1]), not promised(*it))):
        when = "after the threads" if function == "C_Finalize" else "but not to one thread alone"
        if function == "C_OpenSession":
            when = "but one thread alone got a further session"
        text = f"{label}: {function} returned {ckr_name(rv)}, {when}"
        if promised(function, rv):
            fail_as(
                "self_contradiction",
                kind="lifecycle" if known(rv) else "metadata",
                label=label,
                operation=function,
                actual=rv,
                summary=text,
                detail=detail,
            )
        xfail_as(
            "honest_deviation",
            label=label,
            operation=function,
            actual=rv,
            summary=text,
            detail=detail,
        )
    if result["threads"] < 2:
        pytest.skip("the token gives no second thread a session of its own")


def _check_session_refusal(rs: Any, result: dict[str, Any]) -> None:
    """Compare a refused session of the child with what the token declares."""
    refused = result.get("alone") == "refused" and result["function"] == "C_OpenSession"
    if refused and result["rv"] == CKR_SESSION_COUNT:
        check_session_count_refusal(rs.raw, rs.slot_id, flags=READ_ONLY)
        pytest.skip(NO_FURTHER_SESSION)
    if "session_refusal" not in result:
        return
    flags, held = result["session_refusal"]
    check_session_count_refusal(rs.raw, rs.slot_id, flags=flags, held=held)
    if 2 <= result["threads"] < THREADS:
        note(
            f"the token gives a session to only {result['threads']} of {THREADS} threads",
            ComplianceLevel.STANDARD,
            reference="PKCS#11 v3.2 CK_TOKEN_INFO ulMaxSessionCount",
        )


class TestConcurrentUnderOSLocking:
    """Threads with their own sessions must not disturb each other."""

    @pytest.mark.parametrize("workload", list(_WORKLOADS))
    def test_concurrent_workload_os_locking(
        self, p11_public_raw_session: Any, p11_config: Any, workload: str
    ) -> None:
        for mechanism in _WORKLOADS[workload]:
            if not p11_public_raw_session.has_mechanism(mechanism):
                pytest.skip(f"CKM_{mechanism} not supported")
        child = run_probe(
            "concurrent_sessions",
            {
                "module_path": str(p11_config.module),
                "slot_id": p11_config.slot,
                "workload": workload,
                "threads": THREADS,
                "rounds": ROUNDS,
            },
            pin=pin_from_config(p11_config),
            timeout=120,
            interface=getattr(p11_config, "interface", "auto"),
        )
        result = _result(child, f"threading:{workload}")
        if result.get("alone") == "refused" and result["function"] == "C_GenerateRandom":
            skip_if_no_generator(p11_public_raw_session, result["rv"])
        _check_session_refusal(p11_public_raw_session, result)
        judge(workload, result)
