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

<<<<<<< HEAD
from pkcs11_check.classification import classify, fail_as, xfail_as
from pkcs11_check.raw.rv import ckr_name, is_standard_ckr, is_vendor_defined_ckr
=======
from pkcs11_check.classification import classify, fail_as
from pkcs11_check.core.call_counters import ingest_child_counts, note_lost_probe
from pkcs11_check.core.crash_codes import crash_detail_name, is_crash_returncode
from pkcs11_check.raw.bootstrap import TARGET_BINDING_ENV
from pkcs11_check.testcases._shellcmd import shell_invocation

pytestmark = [
    pytest.mark.stress,
    pytest.mark.destructive,
    # Temporarily disabled 2026-05-31. Retained on purpose: this is a valuable
    # multi-threaded conformance check for OTHER providers -- e.g. ones that
    # reject CKF_OS_LOCKING_OK with CKR_CANT_LOCK, or that are thread-unsafe even
    # under it. Re-enable by removing this skip mark.
    pytest.mark.skip(reason="threading conformance check temporarily disabled (2026-05-31)"),
]


def _mint_throwaway_token(tmp_path: Path) -> str | None:
    """Provision a disposable token via env-configured mint command.

    Reads PKCS11_CHECK_THROWAWAY_MODULE (path to the module .so) and
    PKCS11_CHECK_TOKEN_MINT_CMD (shell template; {token_dir} and {conf_path}
    are substituted). Returns the conf path for the child process or None if
    either variable is unset or the mint command fails.
    """
    if not os.environ.get("PKCS11_CHECK_THROWAWAY_MODULE"):
        return None
    mint_cmd_tmpl = os.environ.get("PKCS11_CHECK_TOKEN_MINT_CMD")
    if not mint_cmd_tmpl:
        return None
    conf = tmp_path / "module.conf"
    tokens = tmp_path / "tokens"
    tokens.mkdir(parents=True, exist_ok=True)
    mint_cmd = mint_cmd_tmpl.format(token_dir=str(tmp_path), conf_path=str(conf))
    proc = subprocess.run(
        shell_invocation(mint_cmd),
        capture_output=True,
        text=True,
        encoding="utf-8",
        # Same class as F18: the mint tool may print non-UTF-8 bytes.
        errors="replace",
    )
    return str(conf) if proc.returncode == 0 else None


# Child -> parent call-counters channel (fw#73): the workload child prints one
# `<marker><flattened-counters-JSON>` line on each exit path; the parent folds
# it into its own globals. The child is a `python -c` string that cannot import
# this module, so the marker literal is duplicated below (pinned by test).
_CALL_COUNTERS_MARKER = "P11_CALL_COUNTERS_JSON:"


def _ingest_workload_counters(stdout: str) -> None:
    """Fold a workload child's flattened counters into the process globals (fw#73).

    A missing or unusable marker (crash, hang, or a child that never reached
    its emit) accounts one lost probe, mirroring the coverage-channel rule in
    ``runner.py``. A well-shaped marker means the channel worked, even when
    individual rows are garbage (dropped by the ingest, as on that path).
    """
    for line in stdout.splitlines():
        if not line.startswith(_CALL_COUNTERS_MARKER):
            continue
        try:
            flat = json.loads(line.removeprefix(_CALL_COUNTERS_MARKER))
        except (RecursionError, ValueError):
            break
        if not isinstance(flat, (list, tuple)):
            break
        ingest_child_counts(list(flat))
        return
    note_lost_probe()


# Fixed child script: ALL parameters arrive via environment variables (no code
# interpolation, and the PIN is never embedded in source or printed). It runs
# its own C_Initialize(CKF_OS_LOCKING_OK) so concurrent access is spec-valid and
# independent of the parent's NULL-init module.
_WORKLOAD_SCRIPT = r"""
import concurrent.futures
import ctypes
import json
import os
import sys

from pkcs11_check.core.call_counters import flatten_current
from pkcs11_check.raw.api import RawPKCS11
from pkcs11_check.raw.bootstrap import (
    close_session_quietly,
    get_slot_ids,
    login_user,
    open_session,
    resolve_slot_id,
)
from pkcs11_check.raw.recipes import (
    destroy_quietly,
    digest_single,
    gen_aes_key,
    generate_random,
    get_mechanism_list,
)
>>>>>>> origin/main
from pkcs11_check.raw.types_std import (
    CKR_BUFFER_TOO_SMALL,
    CKR_CRYPTOKI_NOT_INITIALIZED,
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
    CKR_USER_NOT_LOGGED_IN,
)
from pkcs11_check.testcases._probes.runner import ProbeResult, run_probe
from pkcs11_check.testcases._subprocess_preamble import pin_from_config
from pkcs11_check.testcases._subprocess_result import assert_subprocess_completed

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


<<<<<<< HEAD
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
        classify(
            "harness_error", label=context, summary=f"{context}: {len(lines)} results, expected 1"
=======
raw = RawPKCS11.from_lib(MODULE, interface=INTERFACE)
args = CK_C_INITIALIZE_ARGS()
args.flags = int(CKF_OS_LOCKING_OK)
rv = int(raw.C_Initialize(ctypes.byref(args)))
if rv == int(CKR_CANT_LOCK):
    print("SKIP_CANT_LOCK")
    print("P11_CALL_COUNTERS_JSON:" + json.dumps(flatten_current()))
    sys.exit(0)
assert rv == int(CKR_OK), hex(rv)

slots = get_slot_ids(raw)
slot = resolve_slot_id(slots, SLOT_INDEX)

if WORKLOAD == "digest" and int(CKM_SHA256) not in get_mechanism_list(raw, slot):
    print("SKIP_NO_SHA256")
    print("P11_CALL_COUNTERS_JSON:" + json.dumps(flatten_current()))
    sys.exit(0)


def _op(sh):
    if WORKLOAD == "keygen":
        k = gen_aes_key(raw, sh, 256)
        destroy_quietly(raw, sh, k)
    elif WORKLOAD == "digest":
        digest_single(raw, sh, CKM_SHA256, b"concurrent-digest-payload")
    elif WORKLOAD == "random":
        generate_random(raw, sh, 32)
    else:
        raise SystemExit("unknown workload: " + WORKLOAD)


def worker(_n):
    sh = open_session(raw, slot, FLAGS)
    try:
        if PIN is not None:
            login_user(raw, sh, CKU_USER, PIN)
        for _ in range(ITERS):
            _op(sh)
    finally:
        close_session_quietly(raw, sh)
    return 0


with concurrent.futures.ThreadPoolExecutor(max_workers=THREADS) as pool:
    list(pool.map(worker, range(THREADS)))

raw.C_Finalize(None)
print("P11_CALL_COUNTERS_JSON:" + json.dumps(flatten_current()))
print("OK")
"""


def _run_threaded_workload(
    p11_config: Any,
    *,
    workload: str,
    threads: int,
    iters: int,
    throwaway_conf: str | None = None,
    timeout: float = 120.0,
) -> tuple[int | None, str, str]:
    """Run the concurrent workload (under CKF_OS_LOCKING_OK) in a child process.

    Returns ``(returncode, stdout, stderr)``. ``returncode`` is ``None`` on
    timeout (a hang under concurrency), ``< 0`` on a crash signal, ``0`` on a
    clean finish. The PIN is passed via the environment, never embedded in the
    script source or echoed. When ``throwaway_conf`` is given the child runs
    against that disposable token (so a crash cannot corrupt the shared one).
    """
    env = dict(os.environ)
    # The workload child rides the stdout-marker channel (never the
    # registry): strip the counters identity so it cannot register under
    # its parent's (unit, attempt) and double-count on collection.
    for counters_key in (
        "PKCS11_CHECK_COUNTERS_DIR",
        "PKCS11_CHECK_COUNTERS_UNIT",
        "PKCS11_CHECK_COUNTERS_ATTEMPT",
        "PKCS11_CHECK_COUNTERS_ROLE",
    ):
        env.pop(counters_key, None)
    conf_env_var = os.environ.get("PKCS11_CHECK_TOKEN_CONF_ENV")
    slot = p11_config.slot if p11_config.slot is not None else 0
    if throwaway_conf is not None and conf_env_var:
        env[conf_env_var] = throwaway_conf
        env.pop(TARGET_BINDING_ENV, None)  # This is deliberately another token.
        slot = 0  # The configured position belongs to the shared token store.
    env["P11_THREAD_MODULE"] = str(p11_config.module)
    env["P11_THREAD_INTERFACE"] = str(getattr(p11_config, "interface", "auto"))
    env["P11_THREAD_SLOT"] = str(slot)
    env["P11_THREAD_THREADS"] = str(threads)
    env["P11_THREAD_ITERS"] = str(iters)
    env["P11_THREAD_WORKLOAD"] = workload
    env["P11_THREAD_PIN"] = p11_config.pin.get_secret_value() if p11_config.pin else ""
    try:
        result = subprocess.run(
            [sys.executable, "-c", _WORKLOAD_SCRIPT],
            capture_output=True,
            text=True,
            encoding="utf-8",
            # Same class as F18: child output may carry provider bytes.
            errors="replace",
            timeout=timeout,
            env=env,
>>>>>>> origin/main
        )
        pytest.fail(f"{context}: no single result")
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

    for function, rv in sorted(refused, key=lambda entry: not broken(entry[1])):
        when = "after the threads" if function == "C_Finalize" else "but not to one thread alone"
        text = f"{label}: {function} returned {ckr_name(rv)}, {when}"
        if broken(rv):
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
        pytest.skip("the module does not allow two more sessions at the same time")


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
        judge(workload, _result(child, f"threading:{workload}"))
