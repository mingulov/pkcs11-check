"""Probes: subprocess-safety scenarios (post-Finalize, reinit, fork, reload cycles).

Ported verbatim from the legacy inline child-scripts of
``testcases/test_subprocess_safety.py`` (``_run_script`` + ``_inject_rv_trace_emitter``).
Every probe runs at ``Level.LOAD`` -- the entry point does ``from_lib`` only and the probe
drives its own ``C_Initialize`` / ``C_Finalize`` (and, for the isolation/reload probes, its
own session + login), exactly like the legacy scripts.  rv-trace + coverage are handled by
``probe_main`` (I7/I6); ``_inject_rv_trace_emitter`` is intentionally NOT reproduced here.

Dispatch on ``extra["probe"]``:
  ``"post_finalize_get_slot_list"`` -> C_GetSlotList after C_Finalize must not crash
  ``"reinitialize_after_finalize"`` -> C_Initialize after C_Finalize must work
  ``"fork_after_initialize"``       -> fork after C_Initialize; inherited child is a
                                       bounded, phase-aware robustness observation (POSIX)
  ``"session_object_isolation"``    -> cross-process session-object isolation: parent
                                       setup plus a spawned fresh-interpreter child
  ``"session_object_isolation_child"`` -> the spawned isolation child (never forked)
  ``"reload_cycle_5x"``             -> load->init->ops->finalize x5 in one process

os.fork nuance (``fork_after_initialize`` only): the forked GRANDCHILD branch terminates
with ``os._exit(<code>)`` (never return / sys.exit) so it does NOT re-run ``probe_main``'s
atexit handlers (coverage write + C_Finalize) a second time -- each of those must fire
once, in the parent process only.  The exact fork sequence, waitpid/status handling, and
every printed marker are preserved byte-for-byte for the parent classifiers in
``test_subprocess_safety.py`` (I5).  P11C-0198-017: PKCS #11 gives no portability guarantee
for an inherited child after a multithreaded fork, so the parent bounds the wait and the
parent test treats every inherited-child disposition as an observation, never a verdict.

Spawn nuance (``session_object_isolation``): the child is a fresh interpreter launched via
``sys.executable -u -m ...subprocess_safety`` (argv list, no shell -- I11), so the
isolation premise holds on Windows too.  The parent relays the child's ``CHILD_*`` lines
and appends the terminal status itself, reconstructing the exact fork-era transcript shape
for the unchanged parent parser (I5).

PIN handling (I3): the probes that log in read the PIN from ``_P11CHECK_PIN`` (set by
``run_probe(pin=...)`` and inherited by the spawned child) -- never from params/argv/
source.  ``ProbeParams.dump`` structurally rejects PIN-bearing keys in the spawned child's
params.  This CLOSES the two legacy leaks that baked the PIN literal into the generated
child script.

Launch with ``coverage="session"``.
"""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import uuid
from ctypes import byref
from typing import Any

from pkcs11_check.core.call_counters import note_lost_probe
from pkcs11_check.core.child_output import child_output
from pkcs11_check.raw import red_zones
from pkcs11_check.raw.api import RawPKCS11
from pkcs11_check.raw.bootstrap import (
    TargetNotConfirmedError,
    close_session_quietly,
    get_slot_ids,
    login_user,
    open_session,
    resolve_slot_id,
)
from pkcs11_check.raw.pack import attr_bool, attr_bytes, attr_ulong, template
from pkcs11_check.raw.recipes import destroy_quietly
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CK_OBJECT_HANDLE,
    CK_ULONG,
    CKA_CLASS,
    CKA_LABEL,
    CKA_PRIVATE,
    CKA_TOKEN,
    CKA_VALUE,
    CKF_RW_SESSION,
    CKF_SERIAL_SESSION,
    CKO_DATA,
    CKR_OK,
    CKR_USER_ALREADY_LOGGED_IN,
    CKR_USER_TYPE_INVALID,
)
from pkcs11_check.testcases._probes._emit import GRANDCHILD_COVERAGE_ENV, HARNESS_ERROR_MARKER
from pkcs11_check.testcases._probes.params import ProbeParams
from pkcs11_check.testcases._probes.session import Level, ProbeContext, probe_main
from pkcs11_check.testcases._subprocess_preamble import ingest_subprocess_coverage
from pkcs11_check.testcases._usable_sizes import gen_aes_key

#: Bound on the inherited fork child's lifetime; the outer probe timeout is 15 s.
_FORK_CHILD_TIMEOUT_S = 10.0
#: Bound on the spawned isolation child's lifetime; the outer probe timeout is 90 s.
_ISOLATION_CHILD_TIMEOUT_S = 60.0
_ISOLATION_CHILD_PROBE = "session_object_isolation_child"

#: Spawned-child stdout lines relayed verbatim to the parent transcript (I5/I7).
_CHILD_RELAY_PREFIXES = (
    "CHILD_FATAL:",
    "CHILD_EXC:",
    "CHILD_TARGET:",
    "CHILD_FOUND:",
    "CHILD_PHASE:",
    "P11_RV_TRACE_JSON:",
    HARNESS_ERROR_MARKER,
    red_zones.LINE,
)


def _pin_bytes() -> bytes | None:
    """User PIN as bytes from ``_P11CHECK_PIN`` (I3), or None when unset."""
    pin = os.environ.get("_P11CHECK_PIN")
    return pin.encode() if pin is not None else None


def _post_finalize_get_slot_list(ctx: ProbeContext, _extra: dict[str, Any]) -> None:
    """C_GetSlotList after C_Finalize must not crash."""
    raw = ctx.raw
    raw.C_Initialize(None)
    get_slot_ids(raw)
    raw.C_Finalize(None)
    try:
        count = CK_ULONG(0)
        raw.C_GetSlotList(1, None, byref(count))
        print("OK: returned after finalize")
    except Exception as e:  # noqa: BLE001 - crash-safety: a survivable post-finalize error is the finding, not a swallow
        print(f"OK: raised {type(e).__name__}")


def _reinitialize_after_finalize(ctx: ProbeContext, _extra: dict[str, Any]) -> None:
    """C_Initialize after C_Finalize must work."""
    raw = ctx.raw
    raw.C_Initialize(None)
    raw.C_Finalize(None)
    raw.C_Initialize(None)
    slots = get_slot_ids(raw)
    print(f"OK: reinit, {len(slots)} slots")
    raw.C_Finalize(None)


def _wait_child_bounded(pid: int, timeout_s: float) -> tuple[str, int | None]:
    """Reap a forked child, SIGKILLing it past *timeout_s* (POSIX-only).

    Returns ``("exit", code)``, ``("signal", sig)``, or ``("timeout", None)``. A child
    that exits in the race between the last poll and SIGKILL keeps its real disposition.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        done, status = os.waitpid(pid, os.WNOHANG)
        if done != 0:
            if os.WIFSIGNALED(status):
                return ("signal", os.WTERMSIG(status))
            return ("exit", os.WEXITSTATUS(status))
        if time.monotonic() >= deadline:
            break
        time.sleep(0.05)
    try:
        os.kill(pid, signal.SIGKILL)
    except ProcessLookupError:
        _, status = os.waitpid(pid, 0)
        if os.WIFSIGNALED(status):
            return ("signal", os.WTERMSIG(status))
        return ("exit", os.WEXITSTATUS(status))
    # os.kill succeeds on a zombie, so a child that exited in the race between
    # the last poll and SIGKILL reaps here with its real disposition. Only death
    # by our own SIGKILL reports a timeout.
    _, status = os.waitpid(pid, 0)
    if os.WIFSIGNALED(status) and os.WTERMSIG(status) == signal.SIGKILL:
        return ("timeout", None)
    if os.WIFSIGNALED(status):
        return ("signal", os.WTERMSIG(status))
    return ("exit", os.WEXITSTATUS(status))


def _fork_after_initialize(ctx: ProbeContext, _extra: dict[str, Any]) -> None:
    """Fork after C_Initialize - inherited child is a bounded observation (POSIX-only).

    P11C-0198-017: PKCS #11 gives no portability guarantee after a multithreaded fork,
    so the child reports flushed CHILD_PHASE progress lines and the parent bounds the
    wait at _FORK_CHILD_TIMEOUT_S (CHILD_TIMEOUT past it). An inherited-child deadlock
    therefore surfaces as a phase-aware observation, never as an outer-timeout crash.
    """
    raw = ctx.raw
    rv = raw.C_Initialize(None)
    if rv != CKR_OK:
        print(f"SETUP_XFAIL:Parent_Init:0x{rv:08x}")
        return
    gcov_fd, gcov_path = tempfile.mkstemp(suffix=".json", prefix="p11-fork-child-cov-")
    os.close(gcov_fd)
    _prev_gcov = os.environ.get(GRANDCHILD_COVERAGE_ENV)
    os.environ[GRANDCHILD_COVERAGE_ENV] = gcov_path
    try:
        pid = os.fork()
    except OSError:
        _release_grandchild_slot(gcov_path, _prev_gcov)
        raise
    if pid == 0:
        # Grandchild: os._exit so probe_main's atexit handlers do NOT run a second time.
        _fork_child_isolate_counters()
        try:
            _fork_child_reset_counters(raw)
        except Exception as exc:  # noqa: BLE001 - marked exit, then bare: no gcov without a baseline
            print(f"CHILD_EXC:{type(exc).__name__}:{exc}", flush=True)
            os._exit(1)
        try:
            print("CHILD_PHASE:FinalizeInherited", flush=True)
            raw.C_Finalize(None)
            print("CHILD_PHASE:Init", flush=True)
            rv = raw.C_Initialize(None)
            if rv != CKR_OK:
                print(f"CHILD_FATAL:Init:0x{rv:08x}", flush=True)
                _fork_child_exit_with_coverage(raw, 2)
            try:
                print("CHILD_PHASE:Slot", flush=True)
                get_slot_ids(raw)
            except CkrAssertionError as exc:
                print(f"CHILD_FATAL:Slot:0x{exc.rv:08x}", flush=True)
                _fork_child_exit_with_coverage(raw, 7)
            print("CHILD_PHASE:Finalize", flush=True)
            raw.C_Finalize(None)
            _fork_child_exit_with_coverage(raw, 0)
        except TargetNotConfirmedError as exc:  # --uri only: the parent fails the test
            print(f"CHILD_TARGET:{exc}", flush=True)
            _fork_child_exit_with_coverage(raw, 8)
        except Exception as exc:  # noqa: BLE001 - crash-safety: report child exception, never swallow
            print(f"CHILD_EXC:{type(exc).__name__}:{exc}", flush=True)
            _fork_child_exit_with_coverage(raw, 1)
    else:
        if _prev_gcov is None:
            os.environ.pop(GRANDCHILD_COVERAGE_ENV, None)
        else:
            os.environ[GRANDCHILD_COVERAGE_ENV] = _prev_gcov
        try:
            disposition, value = _wait_child_bounded(pid, _FORK_CHILD_TIMEOUT_S)
            # Fold the fork child's gcov delta; a child whose counters
            # never arrived (crash/timeout/corrupt) counts one lost probe
            # (fw#73), as before.
            if not ingest_subprocess_coverage(gcov_path):
                note_lost_probe()
            if disposition == "timeout":
                print("CHILD_TIMEOUT", flush=True)
            elif value is None:
                # Unreachable: the wait helper pairs every non-timeout disposition with a value.
                raise AssertionError(f"missing {disposition} value")
            elif disposition == "signal":
                print(f"CHILD_SIGNAL:{value}", flush=True)
            else:
                print(f"CHILD_EXIT:{value}", flush=True)
        finally:
            try:
                os.unlink(gcov_path)
            except OSError:
                pass
        raw.C_Finalize(None)


# Login error swallow rule: catch only the two documented "already logged in / wrong user
# type" cases per the project login policy / PIN handling section. Other login failures
# must surface.
_LOGIN_OK_TO_IGNORE = (CKR_USER_ALREADY_LOGGED_IN, CKR_USER_TYPE_INVALID)


def _safe_login(raw_obj: RawPKCS11, sess_h: int, user_type: int, pin_bytes: bytes) -> None:
    try:
        login_user(raw_obj, sess_h, user_type, pin_bytes)
    except CkrAssertionError as exc:
        if exc.rv not in _LOGIN_OK_TO_IGNORE:
            raise


def _isolation_child_params(
    module_path: str, interface: str, slot_index: int, label: str
) -> dict[str, Any]:
    """Build the spawned isolation child's params (I3: dump rejects PIN-bearing keys)."""
    return ProbeParams.dump(
        {
            "module_path": module_path,
            "interface": interface,
            "slot_id": slot_index,
            "extra": {"probe": _ISOLATION_CHILD_PROBE, "label": label},
        }
    )


def _isolation_child_argv(params_path: str) -> list[str]:
    """Fresh-interpreter argv for the isolation child (argv list, no shell -- I11)."""
    return [
        sys.executable,
        "-u",
        "-m",
        "pkcs11_check.testcases._probes.subprocess_safety",
        params_path,
    ]


def _stream_text(value: str | bytes | None) -> str:
    """Decode a possibly-bytes partial stream from ``TimeoutExpired`` to text."""
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode(errors="replace")
    return value


def _fork_child_isolate_counters() -> None:
    """Isolate a fork grandchild's counters from its parent (CoW copy).

    Drops the inherited probe sidecar slot (the record-path trigger
    reads it fresh every mark; flushing the outer probe's slot would
    alias and false-heal), the standard coverage key (so writes fall
    through to this child's gcov path), and the counters identity (so
    the child never registers as a phantom producer). The seq stays for
    shape-consistency with the spawned-grandchild path (this leg
    currently drops receipts rather than propagating them).
    All inherited-copy-only.
    """
    from pkcs11_check.core._counters_durability import COUNTERS_DIR_ENV, PROBE_SIDECAR_ENV

    os.environ.pop(PROBE_SIDECAR_ENV, None)
    os.environ.pop("_P11CHECK_SUBPROCESS_COVERAGE", None)
    os.environ.pop(COUNTERS_DIR_ENV, None)


def _fork_child_reset_counters(raw: Any) -> None:
    """Reset every counter accumulator to a fresh fork-child baseline.

    Without this, the gcov write would repeat the parent's pre-fork
    traffic and the parent's ingest would double-count it. Identity
    remints automatically on next record (pid guard); buckets are moot
    (flatten drops them; the parent applies its own). Direct calls (no
    getattr guards): a missing reset is a silent double count, so it
    must fail loud, never skip.
    """
    from pkcs11_check.core.call_counters import reset_for_tests

    reset_for_tests()
    raw.reset_call_log()
    raw.reset_used_mechanisms()


def _release_grandchild_slot(gcov_path: str, prev: str | None) -> None:
    """Restore the pre-fork gcov env and remove the gcov file. Never raises."""
    if prev is None:
        os.environ.pop(GRANDCHILD_COVERAGE_ENV, None)
    else:
        os.environ[GRANDCHILD_COVERAGE_ENV] = prev
    try:
        os.unlink(gcov_path)
    except OSError:
        pass


def _fork_child_exit_with_coverage(raw: Any, code: int) -> None:
    """Write this fork child's gcov delta, then os._exit (never returns).

    Best-effort: any failure still exits with the given code, with one
    stderr line (the parent notes a lost probe when the gcov never
    arrives, as before).
    """
    from pkcs11_check.core.call_counters import (
        current_receipts,
        flatten_current,
        lost_probe_keys,
        probes_lost,
    )
    from pkcs11_check.testcases._probes._emit import (
        probe_coverage_receipt,
        write_coverage,
    )

    # Fork children attest nothing (#88R44-F5): they hold no sidecar
    # slot (the isolation env strips it; fork inherits the parent's
    # slot, which would attest the parent's bytes as their own
    # contribution), and their counts ride the gcov delta, never a
    # healable loss. A None digest omits attestation, failing closed
    # at any veto that would need it.
    try:
        write_coverage(
            dict(raw.call_log),
            {str(k): v for k, v in raw.mechanism_counts.items()},
            dict(raw.call_log_ok),
            {
                str(mechanism): {str(rv): count for rv, count in counts.items()}
                for mechanism, counts in raw.mechanism_rv_counts.items()
            },
            call_counters=flatten_current(),
            probes_lost=probes_lost(),
            receipt=probe_coverage_receipt(),
            receipts=current_receipts() or None,
            lost_keys=lost_probe_keys() or None,
            sidecar_digest=None,
            # Strict: a swallowed write would silence the CHILD_WARN
            # below (codex RC4-R1-3); the exit code still wins.
            strict=True,
        )
    except Exception as exc:  # noqa: BLE001 - exit path: trace, never fail the exit
        try:
            sys.stderr.write(f"CHILD_WARN:gcov-unwritten:{exc}\n")
            sys.stderr.flush()
        except OSError:
            pass
    os._exit(code)


def _isolation_child_env() -> dict[str, str]:
    """Child env: inherits ``_P11CHECK_PIN`` (I3) but not the parent coverage sentinel.

    The child must not write the parent's ``_P11CHECK_SUBPROCESS_COVERAGE`` file: a stale
    child write would make a later parent C-``exit()`` look like a clean Python death to
    the abrupt-exit detector. The caller hands the grandchild a private path under
    ``GRANDCHILD_COVERAGE_ENV`` and ingests it afterwards, so its C_* traffic still
    folds into this probe child's globals (fw#73).

    The probe sidecar slot and the F2 parent-identity block strip for the
    same reason: the grandchild runs ``probe_main``, so an inherited slot
    would let it overwrite the outer probe's sidecar -- and an orphaned
    late write would then heal the outer probe's loss claim with
    grandchild-only evidence (codex CX1). ``PROBE_SEQ_ENV`` stays: a bare
    sequence aliases no file (this leg currently drops receipts rather
    than propagating them), so keeping it is safe.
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
    env.pop("_P11CHECK_SUBPROCESS_COVERAGE", None)
    # FW2: a grandchild must never append cleanup evidence into the
    # owning attempt's sidecar (attempt ownership, ruling row 5).
    env.pop("PKCS11_CHECK_CLEANUP_EVIDENCE", None)
    for key in (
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


def _session_object_isolation(ctx: ProbeContext, _extra: dict[str, Any]) -> None:
    """Cross-process session-object isolation (spawned fresh-interpreter child).

    A session object created in the parent process must NOT be visible to a child process
    that Initializes the module from a clean image (distinct applications per PKCS#11
    v3.2). P11C-0198-017: the child is spawned, never forked, so the isolation premise
    holds on Windows too and no inherited post-fork state is involved.
    """
    pin = _pin_bytes()
    slot = ctx.slot_id if ctx.slot_id is not None else 0
    label = b"crossproc-" + uuid.uuid4().bytes.hex().encode()[:16]

    # --- Parent: initialize, create session object ---
    raw = ctx.raw
    rv = raw.C_Initialize(None)
    if rv != CKR_OK:
        print(f"SETUP_XFAIL:Parent_Init:0x{rv:08x}")
        return
    try:
        slot_list = get_slot_ids(raw)
    except CkrAssertionError as exc:
        print(f"SETUP_XFAIL:Parent_GetSlotList:0x{exc.rv:08x}")
        raw.C_Finalize(None)
        return
    if slot >= len(slot_list):
        print(f"SETUP_EXC:Parent_Slot:{slot}>={len(slot_list)}", flush=True)
        raw.C_Finalize(None)
        return
    slot_id = slot_list[slot]
    try:
        sh = open_session(raw, slot_id, CKF_RW_SESSION | CKF_SERIAL_SESSION)
    except CkrAssertionError as exc:
        print(f"SETUP_XFAIL:Parent_OpenSession:0x{exc.rv:08x}")
        raw.C_Finalize(None)
        return
    if pin is not None:
        try:
            _safe_login(raw, sh, 1, pin)
        except CkrAssertionError as exc:
            print(f"SETUP_XFAIL:Parent_Login:0x{exc.rv:08x}")
            close_session_quietly(raw, sh)
            raw.C_Finalize(None)
            return
    tmpl = template(
        attr_ulong(CKA_CLASS, CKO_DATA),
        attr_bool(CKA_TOKEN, False),
        attr_bool(CKA_PRIVATE, False),
        attr_bytes(CKA_LABEL, label),
        attr_bytes(CKA_VALUE, b"parent-data"),
    )
    h = CK_OBJECT_HANDLE(0)
    rv = raw.C_CreateObject(sh, tmpl.ptr, tmpl.count, byref(h))
    if rv != CKR_OK:
        print(f"SETUP_XFAIL:Parent_CreateObject:0x{rv:08x}")
        close_session_quietly(raw, sh)
        raw.C_Finalize(None)
        return
    print(f"PARENT_LABEL:{label.decode()}")

    # --- Spawn a fresh-interpreter child (a different application) ---
    child_params = _isolation_child_params(ctx.module_path, ctx.interface, slot, label.decode())
    params_fd, params_path = tempfile.mkstemp(suffix=".json", prefix="p11-isolation-child-")
    gcov_fd, gcov_path = tempfile.mkstemp(suffix=".json", prefix="p11-grandchild-cov-")
    os.close(gcov_fd)
    child_env = _isolation_child_env()
    # The grandchild's own coverage path: it must not share this probe child's
    # file (see _isolation_child_env), but its C_* traffic still folds into
    # this child's globals below so it rides this child's own coverage write.
    child_env[GRANDCHILD_COVERAGE_ENV] = gcov_path
    try:
        with os.fdopen(params_fd, "w", encoding="utf-8") as fh:
            json.dump(child_params, fh)
        with child_output() as files:
            proc = subprocess.Popen(
                _isolation_child_argv(params_path),
                stdout=files.stdout,
                stderr=files.stderr,
                env=child_env,
            )
            try:
                out, err = files.decoded(proc.communicate(timeout=_ISOLATION_CHILD_TIMEOUT_S))
                timed_out = False
            except subprocess.TimeoutExpired as exc:
                proc.kill()
                rest_out, rest_err = files.decoded(proc.communicate())
                out = _stream_text(exc.stdout) + rest_out
                err = _stream_text(exc.stderr) + rest_err
                timed_out = True
            except BaseException:
                proc.kill()
                proc.wait()
                raise
        # Fold the grandchild's C_* traffic into this probe child's globals; a
        # grandchild whose counters never arrived (crash/timeout/corrupt) counts
        # one lost probe (fw#73). The legacy accumulators this also updates are
        # never read in a probe child (its own coverage write uses raw.*
        # directly), so they die here; only the counters propagate.
        if not ingest_subprocess_coverage(gcov_path):
            note_lost_probe()
    finally:
        for _path in (params_path, gcov_path):
            try:
                os.unlink(_path)
            except OSError:
                pass
    for line in out.splitlines():
        if line.startswith(_CHILD_RELAY_PREFIXES):
            print(line, flush=True)
    if err:
        print(err, file=sys.stderr, end="")
    child_rc = proc.returncode
    if timed_out:
        print("CHILD_TIMEOUT", flush=True)
    elif child_rc is not None and child_rc < 0:
        print(f"CHILD_SIGNAL:{-child_rc}", flush=True)
    elif child_rc is not None and child_rc <= 255:
        print(f"CHILD_EXIT:{child_rc}", flush=True)
    # else: no terminal marker for an unrepresentable exit code (notably a Windows
    # crash code above 255). The parent then reports missing child status -- loud and
    # unresolved, never a fabricated signal number.
    # Parent cleanup
    raw.C_DestroyObject(sh, h)
    close_session_quietly(raw, sh)
    raw.C_Finalize(None)


def _session_object_isolation_child(ctx: ProbeContext, extra: dict[str, Any]) -> None:
    """Spawned isolation child: fresh image, find the parent's label, report, exit.

    Never forked: ``probe_main`` loaded the module cleanly at Level.LOAD and this handler
    drives its own Initialize/session/login/find over ``ctx.raw``. Every step reports a
    flushed CHILD_PHASE line first; refusal markers and exit codes match the fork-era
    child byte-for-byte so the parent transcript shape (I5) is unchanged. ``sys.exit``
    raises SystemExit (BaseException), so refusal exits are never caught by the
    in-process ``except Exception`` below.
    """
    pin = _pin_bytes()
    slot = ctx.slot_id if ctx.slot_id is not None else 0
    raw = ctx.raw
    try:
        label = extra["label"].encode()
        print("CHILD_PHASE:Init", flush=True)
        rv = raw.C_Initialize(None)
        if rv != CKR_OK:
            print(f"CHILD_FATAL:Init:0x{rv:08x}", flush=True)
            sys.exit(2)
        print("CHILD_PHASE:Slot", flush=True)
        try:
            slot_list = get_slot_ids(raw)
        except CkrAssertionError as exc:
            print(f"CHILD_FATAL:Slot:0x{exc.rv:08x}", flush=True)
            sys.exit(7)
        if slot >= len(slot_list):
            print(f"CHILD_EXC:SlotRange:{slot}>={len(slot_list)}", flush=True)
            sys.exit(5)
        slot_id = slot_list[slot]
        print("CHILD_PHASE:Open", flush=True)
        try:
            sh = open_session(raw, slot_id, CKF_RW_SESSION | CKF_SERIAL_SESSION)
        except CkrAssertionError as exc:
            print(f"CHILD_FATAL:Open:0x{exc.rv:08x}", flush=True)
            sys.exit(8)
        if pin is not None:
            print("CHILD_PHASE:Login", flush=True)
            try:
                _safe_login(raw, sh, 1, pin)
            except CkrAssertionError as exc:
                print(f"CHILD_FATAL:Login:0x{exc.rv:08x}", flush=True)
                sys.exit(6)
        # Find-objects by the parent's label.
        find_tmpl = template(
            attr_bytes(CKA_LABEL, label),
            attr_ulong(CKA_CLASS, CKO_DATA),
        )
        print("CHILD_PHASE:FindInit", flush=True)
        rv = raw.C_FindObjectsInit(sh, find_tmpl.ptr, find_tmpl.count)
        if rv != CKR_OK:
            print(f"CHILD_FATAL:FindInit:0x{rv:08x}", flush=True)
            sys.exit(3)
        print("CHILD_PHASE:Find", flush=True)
        handles = (CK_OBJECT_HANDLE * 8)()
        count = CK_ULONG(0)
        rv = raw.C_FindObjects(sh, handles, 8, byref(count))
        if rv != CKR_OK:
            print(f"CHILD_FATAL:Find:0x{rv:08x}", flush=True)
            sys.exit(4)
        print("CHILD_PHASE:FindFinal", flush=True)
        rv = raw.C_FindObjectsFinal(sh)
        if rv != CKR_OK:
            print(f"CHILD_FATAL:FindFinal:0x{rv:08x}", flush=True)
            sys.exit(9)
        print(f"CHILD_FOUND:{count.value}", flush=True)
        close_session_quietly(raw, sh)
        raw.C_Finalize(None)
        sys.exit(0)
    except TargetNotConfirmedError as exc:  # --uri only: the parent fails the test
        print(f"CHILD_TARGET:{exc}", flush=True)
        sys.exit(10)
    except Exception as exc:  # noqa: BLE001 - crash-safety: disambiguate in-process error from init failure, not a swallow
        # `except Exception` (not BaseException) so the sys.exit() refusal exits above
        # (SystemExit) and KeyboardInterrupt propagate normally. The exit-5 path is only
        # for in-process Python errors that the parent can use to disambiguate
        # "init worked but a later step broke" from "init never started".
        print(f"CHILD_EXC:{type(exc).__name__}:{exc}", flush=True)
        sys.exit(5)


def _reload_cycle_5x(ctx: ProbeContext, _extra: dict[str, Any]) -> None:
    """Load -> init -> ops -> finalize, 5 times. No crash or leak."""
    pin = _pin_bytes()
    for _i in range(5):
        raw = RawPKCS11.from_lib(ctx.module_path, interface=ctx.interface)
        raw.C_Initialize(None)
        try:
            slot_id = resolve_slot_id(get_slot_ids(raw), ctx.slot_id)
            sh = open_session(raw, slot_id, CKF_RW_SESSION | CKF_SERIAL_SESSION)
            if pin is not None:
                login_user(raw, sh, 1, pin)
            key = gen_aes_key(raw, sh, 128)
            destroy_quietly(raw, sh, key)
            raw.C_CloseSession(sh)
        finally:
            raw.C_Finalize(None)
    print("OK: 5 cycles")


_PROBES = {
    "post_finalize_get_slot_list": _post_finalize_get_slot_list,
    "reinitialize_after_finalize": _reinitialize_after_finalize,
    "fork_after_initialize": _fork_after_initialize,
    "session_object_isolation": _session_object_isolation,
    _ISOLATION_CHILD_PROBE: _session_object_isolation_child,
    "reload_cycle_5x": _reload_cycle_5x,
}


def _run(ctx: ProbeContext, extra: dict[str, Any]) -> None:
    probe = extra["probe"]
    try:
        handler = _PROBES[probe]
    except KeyError:
        raise ValueError(f"unknown probe {probe!r}") from None
    handler(ctx, extra)


if __name__ == "__main__":
    probe_main(_run, level=Level.LOAD)
