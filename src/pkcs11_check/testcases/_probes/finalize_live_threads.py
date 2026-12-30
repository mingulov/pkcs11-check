"""Child probe: finalize-with-live-threads workload (#116).

Owns its PKCS#11 lifecycle fully (``probe_main`` LOAD level: no automatic
init/finalize -- the observed ``C_Finalize`` is the measurement, so the
init-args matrix helper's per-case teardown shape is NOT reused).

Sequence per leg: init ``CKF_OS_LOCKING_OK`` -> resolve slot -> probe
stimulus support (main thread) -> N workers (session -> login -> GenerateRandom
+ AES/RSA keygen + digest -> destroy-then-close with RV verification) ->
crypto barrier (logout is token-wide: none before ALL crypto is done) ->
logout + close per worker -> idle barrier (alive, idle, zero calls in
flight) -> ``FINALIZE_ENTER`` + ``C_Finalize`` + ``FINALIZE_RV`` (main leg)
or release + join first (join-first control) -> join against one shared
deadline (``THREAD_TIMEOUT`` on miss) -> terminal ``OK``.

With ``unload`` the module leaves the memory right after ``C_Finalize``
(``UNLOAD_ENTER``, ``UNLOADED:<0|1>``): before the idle threads end, or with
the join-first control after that. The control then loads it once more and
makes a few calls (``LOADED_AGAIN``).

The child prints DATA only (I4): every terminal state is a marker line and
exit 0, except child-reported stuck workers (exit 3, already attributed by
markers -- via ``os._exit`` after the coverage proof is written, so stuck
non-daemon workers cannot hold the exit at interpreter shutdown) and
genuine Python failures (traceback, exit 1, loud).
"""

from __future__ import annotations

import ctypes
import os
import sys
import threading
import time
from collections.abc import Collection, Iterator
from contextlib import contextmanager, suppress
from typing import Any, NoReturn

from pkcs11_check.core.crash_codes import ctypes_access_violation_code
from pkcs11_check.core.time_factor import stretched
from pkcs11_check.raw.api import RawPKCS11
from pkcs11_check.raw.bootstrap import (
    get_slot_ids,
    login_user,
    logout,
    open_session,
    resolve_slot_id,
)
from pkcs11_check.raw.recipes import (
    ImplausibleModuleLengthError,
    destroy_quietly,
    digest_single,
    generate_random,
)
from pkcs11_check.raw.rv import (
    Asked,
    CkrAssertionError,
    ckr_name,
    is_undefined_ckr,
    last_asked,
    was_accepted,
)
from pkcs11_check.raw.types_std import (
    CK_C_INITIALIZE_ARGS,
    CK_MECHANISM_INFO,
    CK_TOKEN_INFO,
    CK_TRUE,
    CK_ULONG,
    CKA_TOKEN,
    CKF_DIGEST,
    CKF_GENERATE,
    CKF_GENERATE_KEY_PAIR,
    CKF_OS_LOCKING_OK,
    CKF_RNG,
    CKF_RW_SESSION,
    CKF_SERIAL_SESSION,
    CKM_AES_KEY_GEN,
    CKM_RSA_PKCS_KEY_PAIR_GEN,
    CKM_SHA256,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_CANT_LOCK,
    CKR_DEVICE_ERROR,
    CKR_DEVICE_MEMORY,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OK,
    CKR_PIN_INCORRECT,
    CKR_RANDOM_NO_RNG,
    CKR_TEMPLATE_INCONSISTENT,
    CKR_TOKEN_WRITE_PROTECTED,
    CKR_USER_NOT_LOGGED_IN,
    CKU_USER,
)
from pkcs11_check.testcases._key_pairs import gen_rsa_keypair
from pkcs11_check.testcases._probes._emit import emit_harness_error, mark_python_finalized
from pkcs11_check.testcases._probes.session import Level, ProbeContext, probe_main
from pkcs11_check.testcases._usable_sizes import gen_aes_key

#: Mint-convention test PIN for the throwaway path (I3: the configured PIN is
#: never forwarded to a sacrificial child; same value as token_admin's).
THROWAWAY_TEST_PIN = b"1234"

#: RSA stimulus size: widest acceptance (incl. FIPS-minimum tokens).
RSA_STIMULUS_BITS = 2048

#: Join bound (adopted) + second-chance grace before STILL_ALIVE. Each is ONE
#: shared deadline for the whole worker set per pass (never per-thread: N=4
#: would bill 160 s and N=16 640 s against the 120 s outer budget, and the
#: launcher would kill the child before its exit-3 proof).
JOIN_BOUND_SECONDS = stretched(10)
REJOIN_GRACE_SECONDS = stretched(30)

#: Round-robin join slice inside one shared deadline: each alive thread waits
#: at most this long per round, so a stuck thread can never starve healthy
#: siblings out of the pass (which would misreport them STILL_ALIVE).
_JOIN_POLL_SLICE_SECONDS = 0.1

#: Random-probe refusals that positively establish an RNG-less token (same
#: pair as ``recipes._RNG_ABSENCE_RVS`` and
#: ``conftest.skip_unless_generate_random_supported``): anything else leaves
#: the RNG precondition unestablished instead of skipping.
_RNG_ABSENCE_RVS = frozenset({int(CKR_RANDOM_NO_RNG), int(CKR_FUNCTION_NOT_SUPPORTED)})

#: Stimulus-op refusals shaped as capability (bits/params), not findings.
_RSA_CAPABILITY_RVS = frozenset(
    {
        int(CKR_ATTRIBUTE_VALUE_INVALID),
        int(CKR_TEMPLATE_INCONSISTENT),
        int(CKR_MECHANISM_PARAM_INVALID),
    }
)

#: Codes that no thread goes on after: two are a finding in every call, and a wrong PIN is a
#: mistake of the settings.
_BROKEN_RVS = frozenset({int(CKR_DEVICE_ERROR), int(CKR_GENERAL_ERROR), int(CKR_PIN_INCORRECT)})

#: Time for the work of all threads. The rest of the outer budget belongs to the start of
#: the child, C_Finalize and the join.
WORK_SECONDS = stretched(60)
#: So many key pairs start at once, before anything is known about the speed of the token.
FIRST_PAIRS = 2
#: The time to find an RSA key varies from pair to pair, so count on slower ones.
RSA_TIME_MARGIN = 3

_DIGEST_MESSAGE = b"i116-finalize-live-threads-stimulus"

#: Worker error tags proving a HARNESS-side defect (our bug, never a provider
#: finding): a rejected configured PIN, or a destroy that never produced a
#: provider RV (dead binding, bad handle shape). ANY worker carrying one
#: poisons the whole leg -- the main thread exits loud (HARNESS_ERROR + rc 1)
#: instead of reading provider evidence from a child whose own machinery broke.
_LOGIN_PIN_INCORRECT_TAG = "login_pin_incorrect"
_DESTROY_NO_RV_TAG = "destroy_no_provider_rv"
_HARNESS_SIDE_TAGS = (_LOGIN_PIN_INCORRECT_TAG, _DESTROY_NO_RV_TAG)


#: Serializes child stdout: concurrent print() calls from N workers interleave
#: mid-line without it (observed: WORKER_DONE:7WORKER_DONE:11...), which the
#: parent must then reject as malformed. Every marker goes through _say().
_SAY_LOCK = threading.Lock()


def _say(line: str) -> None:
    with _SAY_LOCK:
        print(line, flush=True)


def _mech_supported(raw: RawPKCS11, slot_id: int, mechanism: int, flag: int) -> bool:
    """Whether the slot lists the mechanism for the operation ``flag`` names."""
    info = CK_MECHANISM_INFO()
    rv = int(raw.C_GetMechanismInfo(slot_id, mechanism, ctypes.byref(info)))
    return rv == int(CKR_OK) and bool(int(info.flags) & flag)


def _in_time(enough: bool, name: str) -> bool:
    """Report a step that is left out because the token is slow."""
    if not enough:
        _say(f"STIMULUS_SKIPPED:{name}:no-time")
    return enough


class Pace:
    """Fits the work of the threads to a slow token without a call of its own.

    All threads start cold and together, because the first calls are where a race shows.
    The first key pairs are timed, and the others start if the time is enough for them.
    A token may serve one call at a time, so their times are added up.
    """

    def __init__(self) -> None:
        self._deadline = time.monotonic() + WORK_SECONDS
        self._changed = threading.Condition()
        self._first_start = 0.0
        self._started = self._finished = 0
        self._more = 0.0

    def time_left(self) -> float:
        return self._deadline - time.monotonic()

    def start_pair(self) -> bool:
        """Whether the calling thread may make a key pair; call `end_pair` after it."""
        with self._changed:
            if self._started >= FIRST_PAIRS:
                self._changed.wait_for(lambda: self._finished >= FIRST_PAIRS)
                self._more -= 1
                return self._more >= 0
            if self.time_left() <= 0:
                return False
            if not self._started:
                self._first_start = time.monotonic()
            self._started += 1
            return True

    def end_pair(self) -> None:
        with self._changed:
            self._finished += 1
            if self._finished == FIRST_PAIRS:
                each = (time.monotonic() - self._first_start) / FIRST_PAIRS * RSA_TIME_MARGIN
                self._more = max(0.0, self.time_left()) // max(each, 0.001)
                self._changed.notify_all()


class LeftOut:
    """The steps that a thread left out because the module says that it has no such function.

    A token that is protected against every new object says so in its own way, for a key.
    A module that has it for one thread only fails. The refusal may come before the first
    success of another thread, so the steps are compared again when all threads are done.
    """

    def __init__(self) -> None:
        self._steps: list[tuple[str, Asked, int]] = []  # list.append is safe between threads

    def is_missing(self, step: str, rv: int, function: str, mechanism: int | None = None) -> bool:
        """Whether ``step`` may be left out after ``function`` returned ``rv``."""
        asked = last_asked(function, mechanism, rv)
        protected = rv == CKR_TOKEN_WRITE_PROTECTED and function.startswith("C_GenerateKey")
        if not (protected or rv == CKR_FUNCTION_NOT_SUPPORTED) or was_accepted(asked, rv):
            return False
        self._steps.append((step, asked, int(rv)))
        return True

    def worked_elsewhere(self) -> list[tuple[str, int]]:
        """The steps left out by one thread that the module accepted from another, and why."""
        return [(step, rv) for step, asked, rv in self._steps if was_accepted(asked, rv)]


@contextmanager
def _may_want_a_login(step: str, pin: bytes | None) -> Iterator[None]:
    """Leave out what a token refuses for want of a login that nobody can do.

    The parent judges the refusal: it knows what worked without a login elsewhere.
    """
    try:
        yield
    except CkrAssertionError as exc:
        if pin is not None or exc.rv != CKR_USER_NOT_LOGGED_IN:
            raise
        _say(f"STIMULUS_SKIPPED:{step}:0x{exc.rv:08x}")


class Refusals:
    """The refusals after which a thread goes on with its other work.

    ``"any"`` is for one thread alone: nothing disturbs it, so a refusal says nothing about
    threads, or about what comes after it. For several threads it is what the module answers to
    one thread too, as ``step:why``. A broken code and a wrong PIN are never left out.
    """

    def __init__(self, known: str | Collection[str] = ()) -> None:
        self._known = known

    @contextmanager
    def may_end(self, step: str) -> Iterator[None]:
        try:
            yield
        except (CkrAssertionError, AttributeError, ImplausibleModuleLengthError) as error:
            why = self._why(error)
            if not why or (self._known != "any" and f"{step}:{why}" not in self._known):
                raise
            _say(f"STIMULUS_SKIPPED:{step}:{why}:refused")

    @staticmethod
    def _why(error: Exception) -> str:
        if isinstance(error, CkrAssertionError):
            broken = error.rv in _BROKEN_RVS or is_undefined_ckr(error.rv)
            return "" if broken else f"0x{error.rv:08x}"
        if isinstance(error, ImplausibleModuleLengthError):
            return type(error).__name__
        return "missing" if str(error).startswith("C_") else ""


def _worker(
    idx: int,
    raw: RawPKCS11,
    slot_id: int,
    pin: bytes | None,
    stimulus: dict[str, bool],
    crypto_barrier: threading.Barrier,
    idle_barrier: threading.Barrier,
    release: threading.Event,
    errors: list[str],
    errors_lock: threading.Lock,
    pace: Pace,
    left_out: LeftOut,
    refusals: Refusals,
) -> None:
    op = "open_session"
    try:
        sh = open_session(raw, slot_id, CKF_SERIAL_SESSION | CKF_RW_SESSION)
        if pin is not None:
            op = "login"
            with refusals.may_end(op):
                login_user(raw, sh, CKU_USER, pin)
        if stimulus["random"]:
            op = "random"
            with refusals.may_end(op), _may_want_a_login(op, pin):
                generate_random(raw, sh, 64)
        handles: list[int] = []
        if stimulus["aes"] and _in_time(pace.time_left() > 0, "aes"):
            op = "aes_keygen"
            with refusals.may_end(op):
                try:
                    handles.append(gen_aes_key(raw, sh, 256, attrs={CKA_TOKEN: False}))
                except CkrAssertionError as exc:
                    if exc.rv != CKR_DEVICE_MEMORY and not left_out.is_missing(
                        f"{idx}:{op}", exc.rv, "C_GenerateKey", int(CKM_AES_KEY_GEN)
                    ):
                        raise
                    _say(f"STIMULUS_SKIPPED:aes:0x{exc.rv:08x}")
        if stimulus["rsa"] and _in_time(pace.start_pair(), "rsa"):
            op = "rsa_keygen"
            with refusals.may_end(op):
                try:
                    pub, priv = gen_rsa_keypair(
                        raw,
                        sh,
                        RSA_STIMULUS_BITS,
                        public_attrs={CKA_TOKEN: False},
                        private_attrs={CKA_TOKEN: False},
                    )
                except CkrAssertionError as exc:
                    refused = exc.rv in _RSA_CAPABILITY_RVS or exc.rv == CKR_DEVICE_MEMORY
                    if refused or left_out.is_missing(
                        f"{idx}:{op}", exc.rv, "C_GenerateKeyPair", int(CKM_RSA_PKCS_KEY_PAIR_GEN)
                    ):
                        _say(f"STIMULUS_SKIPPED:rsa:0x{exc.rv:08x}")
                    else:
                        raise
                else:
                    handles.extend((pub, priv))
                finally:
                    pace.end_pair()
        if stimulus["digest"] and _in_time(pace.time_left() > 0, "digest"):
            # The parent only enables this stimulus when SHA-256 is
            # advertised (_mech_supported), so a refusal here is a
            # provider finding (WORKER_FAILED), never a skipped
            # stimulus -- mirroring the RSA precedent, which excludes
            # CKR_MECHANISM_INVALID from capability refusals.
            op = "digest"
            with refusals.may_end(op), _may_want_a_login(op, pin):
                digest_single(raw, sh, CKM_SHA256, _DIGEST_MESSAGE)
        for handle in handles:
            op = "destroy"
            drv = destroy_quietly(raw, sh, handle)
            if drv is None:
                # Harness-side: the call never produced a provider RV, so
                # there is no refusal to attribute to the module. Flagged
                # for the main thread (only it can exit nonzero), which
                # exits loud -- never a provider wrong_result (F-H2).
                with errors_lock:
                    errors.append(f"worker{idx}:destroy:{_DESTROY_NO_RV_TAG}")
                _say(f"WORKER_FAILED:{idx}:destroy:{_DESTROY_NO_RV_TAG}")
                crypto_barrier.abort()
                idle_barrier.abort()
                return
            if left_out.is_missing(f"{idx}:{op}", drv, "C_DestroyObject"):
                # The session keys end with their session.
                _say(f"STIMULUS_SKIPPED:destroy:0x{drv:08x}")
                break
            if drv != int(CKR_OK):
                with errors_lock:
                    errors.append(f"worker{idx}:destroy:0x{drv:08x}")
                _say(f"CLEANUP_FAILED:destroy:0x{drv:08x}")
                crypto_barrier.abort()
                idle_barrier.abort()
                return
        # Logout is token-wide: no worker logs out until ALL crypto is done.
        crypto_barrier.wait()
        if pin is not None:
            op = "logout"
            with refusals.may_end(op):
                logout(raw, sh)
        op = "close"
        crv = int(raw.C_CloseSession(sh))
        if crv != int(CKR_OK):
            with errors_lock:
                errors.append(f"worker{idx}:close:0x{crv:08x}")
            _say(f"CLEANUP_FAILED:close:0x{crv:08x}")
            idle_barrier.abort()
            return
        _say(f"WORKER_DONE:{idx}")
        idle_barrier.wait()
        release.wait()
    except CkrAssertionError as exc:
        # B5a: a rejected PIN is operator config (configured PIN) or a broken
        # mint convention (throwaway PIN) -- either way harness-side, flagged
        # for the main thread (only it can exit nonzero; SystemExit here would
        # kill just this thread). Never a provider finding.
        pin_rejected = op == "login" and exc.rv == int(CKR_PIN_INCORRECT) and pin is not None
        tag = _LOGIN_PIN_INCORRECT_TAG if pin_rejected else f"0x{exc.rv:08x}"
        with errors_lock:
            errors.append(f"worker{idx}:{op}:{tag}")
        _say(f"WORKER_FAILED:{idx}:{op}:{tag}")
        crypto_barrier.abort()
        idle_barrier.abort()
    except Exception as exc:
        # A Windows access violation arrives here as OSError (ctypes
        # translates the AV instead of dying), so the generic FAILURE shape
        # would misrecord a crash as wrong_result. Detect it exactly like the
        # quiet teardown helpers do and report it as a crash with its
        # NTSTATUS code; anything else stays a worker failure.
        av_code = ctypes_access_violation_code(exc)
        if av_code is not None:
            with errors_lock:
                errors.append(f"worker{idx}:{op}:0x{av_code:08x}:crash")
            _say(f"WORKER_CRASH:{idx}:{op}:0x{av_code:08x}")
        else:
            # Worker state must reach the parent as data, never as a bare crash.
            with errors_lock:
                errors.append(f"worker{idx}:{op}:{type(exc).__name__}:internal")
            _say(f"WORKER_FAILED:{idx}:{op}:{type(exc).__name__}")
        crypto_barrier.abort()
        idle_barrier.abort()


def _harness_side_error(errors: list[str]) -> str | None:
    """Return the first harness-side worker error, or None (pure scan).

    ANY worker proving our own defect wins over provider evidence from the
    same leg: the child's own machinery broke, so no observation it made
    afterwards can be trusted.
    """
    for entry in errors:
        for tag in _HARNESS_SIDE_TAGS:
            if tag in entry:
                return entry
    return None


def _exit_still_alive(ctx: ProbeContext, stuck: list[str]) -> NoReturn:
    """Exit 3 for stuck workers WITHOUT joining them (F-H1).

    Workers are non-daemon (a stuck worker must hold the child through the
    pre-finalize phase), so a plain ``SystemExit`` would join them at
    interpreter shutdown and hang to the outer kill instead of exiting 3.
    ``os._exit`` skips that join -- but also every atexit handler, so the
    coverage proof is written explicitly first: without a parseable
    coverage file the launcher would read our own exit 3 as a module
    abrupt-exit (a false cause -- the module did not terminate us).
    ``ctx.cleanup()`` is idempotent and performs no joins (LOAD level:
    snapshot + write only); the ``mark_python_finalized`` belt covers a
    snapshot racing a truly pathological stuck worker. Telemetry here is
    best-effort: the STILL_ALIVE marker is already flushed, and the
    verdict never depends on coverage.
    """
    _say(f"STILL_ALIVE:{','.join(stuck)}")
    # Best-effort telemetry on a terminal path: nothing here may block the
    # exit-3 verdict, and the STILL_ALIVE marker above is already flushed.
    with suppress(Exception):
        ctx.cleanup()
    with suppress(Exception):  # belt: finalizer proof even if the snapshot raced
        mark_python_finalized()
    with suppress(OSError, ValueError):
        sys.stdout.flush()
        sys.stderr.flush()
    os._exit(3)


def _join_pass(threads: list[threading.Thread], bound: float) -> None:
    """Wait for threads up to ONE shared deadline, round-robin (bounded).

    Total wall time never exceeds ``bound`` for any worker count: every join
    is clamped to the remaining budget, and the loop re-checks the deadline
    each round. Finished threads cost nothing (their join returns at once);
    stuck threads each burn at most one slice per round, so healthy siblings
    behind a stuck one still get joined instead of starved.
    """
    deadline = time.monotonic() + bound
    while True:
        alive = [thread for thread in threads if thread.is_alive()]
        if not alive:
            return
        if deadline - time.monotonic() <= 0:
            return
        for thread in alive:
            if not thread.is_alive():
                continue
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return
            thread.join(timeout=min(_JOIN_POLL_SLICE_SECONDS, remaining))


def _join_workers(
    threads: list[threading.Thread],
) -> list[str]:
    """Join every worker against one shared deadline per pass (bounded).

    Costs at most JOIN_BOUND_SECONDS + REJOIN_GRACE_SECONDS for ANY worker
    count, so THREAD_TIMEOUT/STILL_ALIVE always fires inside the outer
    budget. A miss on the first pass is recorded and retried in grace; only
    threads still alive after grace are reported stuck.
    """
    _join_pass(threads, JOIN_BOUND_SECONDS)
    missed = [thread.name for thread in threads if thread.is_alive()]
    if missed:
        _say(f"THREAD_TIMEOUT:{','.join(missed)}")
        _join_pass([thread for thread in threads if thread.is_alive()], REJOIN_GRACE_SECONDS)
    return [thread.name for thread in threads if thread.is_alive()]


#: So long the process waits after the unload: a thread that the module itself left behind runs
#: into the missing code then, and not into the code that is loaded again.
_AFTER_THE_UNLOAD_SECONDS = stretched(0.3)


def _unload(raw: RawPKCS11) -> None:
    """Take the module out of memory, and say whether it left."""
    _say("UNLOAD_ENTER")
    _say(f"UNLOADED:{int(raw.unload_library())}")
    time.sleep(_AFTER_THE_UNLOAD_SECONDS)


def _load_again(raw: RawPKCS11, interface: str, args: CK_C_INITIALIZE_ARGS) -> None:
    """Load the module once more. It has to work as after the first time."""
    try:
        raw.load_library_again(interface)
    except (OSError, RuntimeError) as exc:
        if ctypes_access_violation_code(exc) is not None:
            raise
        _say(f"AGAIN_REFUSED:load:{' '.join(str(exc).split())}")
        return
    count = CK_ULONG()
    for function, given in (
        ("C_Initialize", (ctypes.byref(args),)),
        ("C_GetSlotList", (CK_TRUE, None, ctypes.byref(count))),
        ("C_Finalize", (None,)),
    ):
        rv = int(getattr(raw, function)(*given))
        if rv != int(CKR_OK):
            _say(f"AGAIN_REFUSED:{function}:0x{rv:08x}")
            return
    _say("LOADED_AGAIN")


def _run_case(ctx: ProbeContext, extra: dict[str, Any]) -> None:
    raw = ctx.raw
    try:
        workers = int(extra.get("workers", 0))
    except (TypeError, ValueError):
        workers = 0
    join_first = bool(extra.get("join_first", False))
    throwaway = bool(extra.get("throwaway", False))
    unload = bool(extra.get("unload", False))
    if workers <= 0:
        emit_harness_error(
            ValueError(f"bad workers param {extra.get('workers')!r}"),
            phase="finalize_live_threads params",
        )
        raise SystemExit(1)
    _say(f"TOKEN_KIND:{'throwaway' if throwaway else 'configured'}")
    _say(f"WORKERS:{workers}")
    _say(f"JOIN_FIRST:{1 if join_first else 0}")

    args = CK_C_INITIALIZE_ARGS()
    args.flags = int(CKF_OS_LOCKING_OK)
    init_rv = int(raw.C_Initialize(ctypes.byref(args)))
    if init_rv == int(CKR_CANT_LOCK):
        _say("SKIP_CANT_LOCK")
        return
    if init_rv != int(CKR_OK):
        _say(f"SETUP_XFAIL:C_Initialize refused with 0x{init_rv:08x} ({ckr_name(init_rv)})")
        return

    try:
        slots = get_slot_ids(raw)
    except CkrAssertionError as exc:
        _say(f"SETUP_XFAIL:C_GetSlotList refused with 0x{exc.rv:08x} ({ckr_name(exc.rv)})")
        return
    if not slots:
        _say("SETUP_XFAIL:no slot with a present token")
        return
    slot_id = resolve_slot_id(slots, ctx.slot_id)

    if throwaway:
        pin: bytes | None = THROWAWAY_TEST_PIN
    else:
        pin_env = os.environ.get("_P11CHECK_PIN")
        pin = pin_env.encode() if pin_env is not None else None

    stimulus = {
        "aes": _mech_supported(raw, slot_id, int(CKM_AES_KEY_GEN), int(CKF_GENERATE)),
        "rsa": _mech_supported(
            raw, slot_id, int(CKM_RSA_PKCS_KEY_PAIR_GEN), int(CKF_GENERATE_KEY_PAIR)
        ),
        "digest": _mech_supported(raw, slot_id, int(CKM_SHA256), int(CKF_DIGEST)),
    }
    for name, supported in stimulus.items():
        if not supported:
            _say(f"STIMULUS_SKIPPED:{name}:unsupported")
    if pin is None:
        # Keygen needs a login on several tokens even for session objects
        # (SoftHSM: CKR_USER_NOT_LOGGED_IN); without a PIN the legs run
        # random + digest stimulus only, and the reduction is recorded.
        for name in ("aes", "rsa"):
            if stimulus[name]:
                _say(f"STIMULUS_SKIPPED:{name}:no-pin")
                stimulus[name] = False

    stimulus["random"] = True
    token_info = CK_TOKEN_INFO()
    info_rv = int(raw.C_GetTokenInfo(slot_id, ctypes.byref(token_info)))
    if info_rv != int(CKR_OK):
        _say(f"SETUP_XFAIL:C_GetTokenInfo refused with 0x{info_rv:08x} ({ckr_name(info_rv)})")
        return
    if not (token_info.flags & int(CKF_RNG)):
        try:
            probe_sh = open_session(raw, slot_id, CKF_SERIAL_SESSION | CKF_RW_SESSION)
        except CkrAssertionError as exc:
            _say(f"SETUP_XFAIL:C_OpenSession refused with 0x{exc.rv:08x} ({ckr_name(exc.rv)})")
            return
        probe_buf = (ctypes.c_ubyte * 8)()
        probe_rv = int(raw.C_GenerateRandom(probe_sh, probe_buf, 8))
        probe_close_rv = int(raw.C_CloseSession(probe_sh))
        if probe_close_rv != int(CKR_OK):
            # The close is an independent observation: a refused close of a
            # valid probe session is a cleanup finding in its own right, and
            # wins over whatever the random probe said (the random outcome
            # rides along for forensics -- it cannot take a second marker,
            # which would contradict this terminal).
            _say(f"CLEANUP_FAILED:close:0x{probe_close_rv:08x}:random=0x{probe_rv:08x}")
            return
        if probe_rv == int(CKR_OK) or (pin is None and probe_rv == int(CKR_USER_NOT_LOGGED_IN)):
            pass  # The flag lies but the RNG works, or the threads meet the refusal again.
        elif probe_rv in _RNG_ABSENCE_RVS:
            # Random numbers are only one way to give the threads something to do.
            stimulus["random"] = False
            if not any(stimulus.values()):
                _say(f"SKIP_NO_RNG:CKF_RNG unset, GenerateRandom refused with 0x{probe_rv:08x}")
                return
            _say(f"STIMULUS_SKIPPED:random:0x{probe_rv:08x}")
        else:
            _say(
                f"SETUP_XFAIL:C_GenerateRandom refused with 0x{probe_rv:08x} ({ckr_name(probe_rv)})"
            )
            return

    crypto_barrier = threading.Barrier(workers)
    idle_barrier = threading.Barrier(workers + 1)
    release = threading.Event()
    errors: list[str] = []
    errors_lock = threading.Lock()
    pace = Pace()
    left_out = LeftOut()
    refusals = Refusals(extra.get("refusals", ()))
    threads = [
        threading.Thread(
            target=_worker,
            args=(
                i,
                raw,
                slot_id,
                pin,
                stimulus,
                crypto_barrier,
                idle_barrier,
                release,
                errors,
                errors_lock,
                pace,
                left_out,
                refusals,
            ),
            daemon=False,
            name=f"flive-w{i}",
        )
        for i in range(workers)
    ]
    for thread in threads:
        thread.start()
    try:
        idle_barrier.wait()
    except threading.BrokenBarrierError:
        with errors_lock:
            snapshot = list(errors)
        harness_side = _harness_side_error(snapshot)
        if harness_side is not None:
            # Our defect, positively identified: marker + nonzero exit; the
            # parent raises one harness_error fail (mirrors probe_main's
            # LOGIN handling). Never a provider finding.
            with _SAY_LOCK:
                if _LOGIN_PIN_INCORRECT_TAG in harness_side:
                    # B5a: the configured PIN was rejected -- operator
                    # config, never not_operational.
                    emit_harness_error(
                        CkrAssertionError(
                            "C_Login rejected with CKR_PIN_INCORRECT", int(CKR_PIN_INCORRECT)
                        ),
                        phase="C_Login with configured PIN",
                    )
                else:
                    emit_harness_error(
                        RuntimeError("C_DestroyObject produced no provider RV"),
                        phase="worker cleanup destroy",
                    )
            raise SystemExit(1)
        first = snapshot[0] if snapshot else "unknown"
        _say(f"BARRIER_BROKEN:{first}")
        return

    if worked := left_out.worked_elsewhere():
        release.set()
        stuck = _join_workers(threads)
        if stuck:
            _exit_still_alive(ctx, stuck)
        for step, refused in worked:
            _say(f"WORKER_FAILED:{step}:0x{refused:08x}")
        _say("BARRIER_BROKEN:worker{}:0x{:08x}".format(*worked[0]))
        return

    if join_first:
        release.set()
        stuck = _join_workers(threads)
        if stuck:
            _exit_still_alive(ctx, stuck)
        _say("FINALIZE_ENTER")
        finalize_rv = int(raw.C_Finalize(None))
        _say(f"FINALIZE_RV=0x{finalize_rv:08x}")
        if unload and finalize_rv == int(CKR_OK):
            _unload(raw)
            _load_again(raw, ctx.interface, args)
        _say("OK")
        return

    _say("FINALIZE_ENTER")
    finalize_rv = int(raw.C_Finalize(None))
    _say(f"FINALIZE_RV=0x{finalize_rv:08x}")
    if unload and finalize_rv == int(CKR_OK):
        _unload(raw)
    release.set()
    stuck = _join_workers(threads)
    if stuck:
        _exit_still_alive(ctx, stuck)
    _say("OK")


def main() -> None:
    probe_main(_run_case, level=Level.LOAD)


if __name__ == "__main__":
    main()
