"""Several threads work in one module at the same time, each with its own session.

PKCS#11 v3.2 (C_Initialize): with ``CKF_OS_LOCKING_OK`` the module must be safe for access
from several threads, or refuse with ``CKR_CANT_LOCK``. Without the flag the application
promises not to do this, so nothing is tested then. The shared session of the other tests
is opened without it; the threads therefore run in a child process with its own
``C_Initialize``. The work is done by one thread first, and only what works there is judged.

Runs by default: the threads make session objects, except in one test, which makes token
objects and removes them again. ``stress_seconds`` repeats the work for longer.
"""

from __future__ import annotations

import json
import math
from typing import Any

import pytest

from pkcs11_check.classification import fail_as, xfail_as
from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.core.time_factor import stretched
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
from pkcs11_check.testcases._probes.runner import (
    ProbeResult,
    run_probe,
    stress_time,
    time_for_probes,
)
from pkcs11_check.testcases._subprocess_preamble import pin_from_config
from pkcs11_check.testcases._subprocess_result import assert_subprocess_completed
from pkcs11_check.testcases._tagged_objects import TaggedObjects
from pkcs11_check.testcases._well_formed import skip_if_no_generator
from pkcs11_check.testcases.conftest import skip_if_token_write_protected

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
#: The workloads in which threads destroy, close and create while others work, and the number of
#: rounds. A token object may cost a slow write to flash memory, so there are few of these.
_CHANGING = {"destroy-same": 40, "destroy-used": 40, "open-close": 20, "token-objects": 3}
#: After one of these a token object may be left.
_MAY_LEAVE = ("alone", "wrong", "refused", "crashed", "internal", "no_handle")
_NEEDS = {"destroy-used": ("AES_KEY_GEN", "AES_CBC")}
#: workload -> the function that gives its result
_RESULT_OF = {
    "destroy-same": "C_DestroyObject",
    "destroy-used": "C_Encrypt",
    "open-close": "C_FindObjects",
    "token-objects": "C_FindObjects",
    "long-call": "C_GetSessionInfo",
    "digest": "C_DigestFinal",
    "encrypt": "C_EncryptFinal",
    "keygen": "C_GenerateKey",
    "random": "C_GenerateRandom",
    "search": "C_FindObjects",
}
_CRYPTO = ("destroy-used", "digest", "encrypt", "random")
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
            "probe_incomplete",
            label=context,
            summary=f"{context}: {len(lines)} results, expected 1",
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
    kind = "crypto" if workload in _CRYPTO else "lifecycle"
    wrong = "; ".join(result.get("texts") or [result.get("text") or _WRONG.get(workload, "")])
    if result.get("alone") == "wrong result":
        fail_as(
            "wrong_result",
            kind=kind,
            label=label,
            operation=operation,
            summary=f"{label}: with one thread alone, {wrong}",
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
            summary=f"{label}: {wrong} ({result['wrong']} times)",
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
    for function, rv in sorted(result.get("other_codes", ()), key=lambda it: known(it[1])):
        judge_other = xfail_as if known(rv) else fail_as
        judge_other(
            "honest_deviation" if known(rv) else "self_contradiction",
            kind="lifecycle" if known(rv) else "metadata",
            label=label,
            operation=function,
            actual=rv,
            summary=f"{label}: {function} returned {ckr_name(rv)} for an object that another "
            "thread had destroyed",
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


def _run(p11_config: Any, workload: str, rounds: int, tag: str = "") -> dict[str, Any]:
    asked = getattr(p11_config, "stress_seconds", 0)
    params = {
        "module_path": str(p11_config.module),
        "slot_id": p11_config.slot,
        "workload": workload,
        "threads": THREADS,
        "rounds": rounds,
        "tag": tag,
    }
    left = time_for_probes()
    limit = stretched(120)
    if left is not None:
        limit = max(stretched(5), min(limit, math.floor(left)))
    if asked:
        seconds, limit = stress_time(asked)
        params |= {"rounds": 10**9, "seconds": seconds}
    if tag:
        limit = math.floor(limit * 0.7)  # the rest is for the removal of what may be left
    child = run_probe(
        "concurrent_sessions",
        params,
        pin=pin_from_config(p11_config),
        timeout=limit,
        interface=getattr(p11_config, "interface", "auto"),
    )
    return _result(child, f"threading:{workload}")


class TestConcurrentUnderOSLocking:
    """Threads with their own sessions must not disturb each other."""

    @pytest.mark.parametrize("workload", list(_WORKLOADS))
    def test_concurrent_workload_os_locking(
        self, p11_public_raw_session: Any, p11_config: Any, workload: str
    ) -> None:
        for mechanism in _WORKLOADS[workload]:
            if not p11_public_raw_session.has_mechanism(mechanism):
                pytest.skip(f"CKM_{mechanism} not supported")
        result = _run(p11_config, workload, ROUNDS)
        if result.get("alone") == "refused" and result["function"] == "C_GenerateRandom":
            skip_if_no_generator(p11_public_raw_session, result["rv"])
        _check_session_refusal(p11_public_raw_session, result)
        judge(workload, result)

    @pytest.mark.parametrize("workload", list(_CHANGING))
    def test_objects_and_sessions_change_meanwhile(
        self, p11_public_raw_session: Any, p11_config: Any, workload: str
    ) -> None:
        """Threads destroy, close and create while others work with their own things."""
        rs = p11_public_raw_session
        for mechanism in _NEEDS.get(workload, ("AES_KEY_GEN",)):
            if not rs.has_mechanism(mechanism):
                pytest.skip(f"CKM_{mechanism} not supported")
        if workload == "token-objects":
            skip_if_token_write_protected(rs.raw, rs.slot_id)
        if workload == "token-objects":
            with TaggedObjects(p11_config) as left:
                result = _run(p11_config, workload, _CHANGING[workload], left.tag)
                left.all_removed = not any(result.get(each) for each in _MAY_LEAVE)
        else:
            result = _run(p11_config, workload, _CHANGING[workload])
        _check_session_refusal(rs, result)
        judge(workload, result)

    def test_long_call_of_another_thread(
        self, p11_public_raw_session: Any, p11_config: Any
    ) -> None:
        """How long a short call waits while another thread generates a key.

        A module may do one thing at a time, so a long wait is no fault. An application with
        many threads has to know it.
        """
        rs = p11_public_raw_session
        if not rs.has_mechanism("RSA_PKCS_KEY_PAIR_GEN"):
            pytest.skip("CKM_RSA_PKCS_KEY_PAIR_GEN not supported")
        result = _run(p11_config, "long-call", 1)
        _check_session_refusal(rs, result)
        judge("long-call", result)
        note(
            f"while one thread generated an RSA key of {result['bits']} bits "
            f"({result['call'] * 1000:.0f} ms), the longest C_GetSessionInfo of another thread "
            f"took {result['longest'] * 1000:.1f} ms (alone usually {result['usual'] * 1000:.1f} "
            f"ms, {result['asked']} calls)",
            ComplianceLevel.EXTENDED,
        )
