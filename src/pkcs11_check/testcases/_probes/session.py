"""Child-side entry point for probes that drive the module via RawPKCS11.

Mirrors subprocess_session_preamble's runtime behaviour as real, typed code: load the
module, optionally init / open-session / login, hand control to run_fn, and on exit dump
coverage + the rv-trace line.  The PIN is read from _P11CHECK_PIN only (Invariant I3).

Real API names resolved from _subprocess_preamble.subprocess_session_preamble:
- open_session(raw, slot_id, CKF_SERIAL_SESSION | CKF_RW_SESSION) from bootstrap
- login_user(raw, sh, CKU_USER, pin.encode())                      from bootstrap
- close_session_quietly(raw, sh)                                    from bootstrap
- raw.call_log          -> dict[str, int]  (already str-keyed)
- raw.mechanism_counts  -> dict[int, int]  (must str()-convert keys for JSON, I6)
- raw.mechanism_rv_counts -> dict[int, dict[int, int]] (same JSON key normalization)
- raw.rv_trace          -> list[dict]      (I7)
- raw.enable_rv_trace(maxlen=...) to activate tracing

Probe-invariant legend (I1–I12): bare ``(I#)`` cites across the framework resolve
here — NOT June-gap I1–I7 or FABLE I-1–I-5. I1 crash isolation (crash-is-a-finding);
I2 honeypot (demand-zero mmap) semantics; I3 no PIN leakage (child gets the PIN via
_P11CHECK_PIN only); I4 classification stays parent-side (child prints data, never
classify/fail_as/xfail_as); I5 each family's output protocol unchanged; I6 coverage
preserved; I7 rv-trace preserved; I8 hang → rc 124 + timeout marker (crash-class
finding); I9 pytest markers unchanged; I10 behavioral equivalence via
compare-results; I11 Windows ABI (argv list, no shell quoting); I12 vendor-neutral
probes.
"""

from __future__ import annotations

import atexit
import ctypes
import os
import sys
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum
from types import SimpleNamespace
from typing import Any

from pkcs11_check.core import changed_pins
from pkcs11_check.core.call_counters import (
    current_receipts,
    flatten_current,
    lost_probe_keys,
    note_own_probe_spawn,
    probes_lost,
)
from pkcs11_check.core.cleanup_evidence import (
    KIND_MODULE_FINALIZE,
    KIND_SESSION_CLOSE,
    record_cleanup_intent,
    record_cleanup_outcome,
)
from pkcs11_check.core.crash_codes import ctypes_access_violation_code
from pkcs11_check.raw import (
    probe_lines,
    red_zones,
    types_std,
    without_login,
    write_protection,
)
from pkcs11_check.raw.api import RawPKCS11
from pkcs11_check.raw.bootstrap import (
    close_session_quietly,
    get_slot_ids,
    login_user,
    open_session,
    resolve_slot_id,
)
from pkcs11_check.raw.recipes import OutputLengthOverrunError
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name, expect_rv, is_undefined_ckr
from pkcs11_check.raw.types_std import (
    CK_MECHANISM_INFO,
    CK_MECHANISM_TYPE,
    CK_ULONG,
    CKF_RW_SESSION,
    CKF_SERIAL_SESSION,
    CKR_CRYPTOKI_ALREADY_INITIALIZED,
    CKR_MECHANISM_INVALID,
    CKR_OK,
    CKR_PIN_INCORRECT,
    CKU_USER,
)
from pkcs11_check.testcases._probes._emit import (
    emit_harness_error,
    emit_output_overrun,
    emit_rv_trace,
    flush_probe_sidecar,
    mark_python_finalized,
    note_call_begins,
    note_call_returned,
    note_probe_phase,
    probe_coverage_receipt,
    rv_trace_enabled,
    rv_trace_maxlen,
    write_coverage,
)
from pkcs11_check.testcases._probes._survival import Survival
from pkcs11_check.testcases._probes.params import ProbeParams
from pkcs11_check.testcases._usable_sizes import start_probe_with


class Level(StrEnum):
    LOAD = "load"  # from_lib only; no C_Initialize
    INIT = "init"  # + C_Initialize; no session
    SESSION = "session"  # + open session; no login
    LOGIN = "login"  # + C_Login (only when _P11CHECK_PIN is set; I3)


@dataclass
class ProbeContext:
    raw: RawPKCS11
    sh: int | None
    slot_id: int | None
    cleanup: Callable[[], None]
    module_path: str
    interface: str = "auto"
    #: The AES mode that the parent process chose, see `_block_cipher`.
    block_cipher: str | None = None


def leave_open(ctx: ProbeContext) -> None:
    """Let the process end without C_CloseSession and C_Finalize."""
    assert isinstance(ctx.cleanup, _ProbeTeardown)
    ctx.cleanup.sh, ctx.cleanup.initialized = None, False


def mechanism_advertised(ctx: ProbeContext, mechanism: int) -> bool:
    """Whether the module's mechanism list provably includes ``mechanism``.

    Absence must be proven, never inferred: any query failure (no slot, a
    refused list call, a broken reply, an absurd count) returns True so the
    caller proceeds unguarded exactly as it did before the guard existed.
    The count is capped before allocation -- the list comes from an
    untrusted provider.
    """
    try:
        slot_id = ctx.slot_id
        if slot_id is None:
            return True
        needed = CK_ULONG(0)
        if ctx.raw.C_GetMechanismList(slot_id, None, ctypes.byref(needed)) != CKR_OK:
            return True
        count = needed.value
        if count > 100_000:
            return True
        # Prefill with the queried mechanism: entries the provider never
        # writes still read as "present", so a short fill can never
        # manufacture proof of absence. (Zero is a real mechanism --
        # CKM_RSA_PKCS_KEY_PAIR_GEN -- so it cannot sentinel here.)
        mechs = (CK_MECHANISM_TYPE * count)(*([mechanism] * count))
        if ctx.raw.C_GetMechanismList(slot_id, mechs, ctypes.byref(needed)) != CKR_OK:
            return True
        if needed.value != count:
            # The provider changed its story between calls: absence is
            # unproven.
            return True
    except OSError as exc:
        if ctypes_access_violation_code(exc) is not None:
            raise
        return True
    except Exception:
        return True
    return any(int(mech) == mechanism for mech in mechs)


def mechanism_can(ctx: ProbeContext, mechanism: int, flag: int) -> bool:
    """Whether the module's information about ``mechanism`` has ``flag``; no if it gives none."""
    info = CK_MECHANISM_INFO()
    try:
        slot_id = ctx.slot_id
        if slot_id is None:
            return False
        if ctx.raw.C_GetMechanismInfo(slot_id, mechanism, ctypes.byref(info)) != CKR_OK:
            return False
    except OSError as exc:
        if ctypes_access_violation_code(exc) is not None:
            raise
        return False
    except Exception:
        return False
    return bool(int(info.flags) & flag)


def as_session(ctx: ProbeContext, sh: int) -> Any:
    """What the session fixtures give to a test, for helpers that the tests use too."""

    def number(name: str) -> int:
        return int(getattr(types_std, f"CKM_{name}"))

    return SimpleNamespace(
        raw=ctx.raw,
        sh=sh,
        slot_id=ctx.slot_id,
        has_mechanism=lambda name: mechanism_advertised(ctx, number(name)),
        has_mechanism_flag=lambda name, flag: mechanism_can(ctx, number(name), flag),
    )


# ---------------------------------------------------------------------------
# Internal helpers (thin wrappers over _emit.py; keep RawPKCS11-specific logic here)
# ---------------------------------------------------------------------------


def _emit_rv_trace(raw: RawPKCS11) -> None:
    """Emit the P11_RV_TRACE_JSON: marker to stdout (atexit-registered; I7)."""
    emit_rv_trace(raw.rv_trace)


@dataclass(frozen=True)
class _LegacyCoverageSnapshot:
    """Frozen legacy coverage fields, snapshotted before cleanup (C1).

    ``_ProbeTeardown`` freezes these BEFORE ``C_CloseSession``/``C_Finalize``
    (which advance the live ``RawPKCS11`` logs) and writes them AFTER, so the
    legacy payload bytes are identical to the old write-first order while the
    flattened counters include cleanup traffic. Shapes match the ``RawPKCS11``
    accessors exactly (integer mechanism/RV keys; ``_write_coverage`` converts).
    """

    call_log: dict[str, int]
    mechanism_counts: dict[int, int]
    call_log_ok: dict[str, int]
    mechanism_rv_counts: dict[int, dict[int, int]]


def _write_coverage(raw: RawPKCS11 | _LegacyCoverageSnapshot) -> None:
    """Write function/mechanism counts and RV state to subprocess coverage (I6).

    Integer mechanism and return-value keys are converted to strings for JSON compatibility.
    The flattened fw#73 counters ride along under ``call_counters`` so the parent can
    fold this child's C_* traffic into its own globals, with the echoed probe
    receipt plus propagated grandchild receipts; the same counters flush to
    the probe sidecar for the parent's torn-coverage fallback.
    """
    flattened = flatten_current()
    keys = lost_probe_keys()
    # One captured contribution (#88R44-F5ar2): the sidecar flush and
    # the coverage write carry the same loss scalar, so a mid-write
    # loss can never split the pair.
    lost = probes_lost()
    sidecar_digest = flush_probe_sidecar(flattened, lost_keys=keys or None, probes_lost=lost)
    write_coverage(
        raw.call_log,
        {str(k): v for k, v in raw.mechanism_counts.items()},
        raw.call_log_ok,
        {
            str(mechanism): {str(rv): count for rv, count in counts.items()}
            for mechanism, counts in raw.mechanism_rv_counts.items()
        },
        call_counters=flattened,
        probes_lost=lost,
        receipt=probe_coverage_receipt(),
        receipts=current_receipts() or None,
        lost_keys=keys or None,
        sidecar_digest=sidecar_digest,
    )


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------


def _snapshot_legacy_coverage(raw: RawPKCS11) -> _LegacyCoverageSnapshot:
    """Freeze the legacy coverage fields before cleanup mutates them (C1).

    The defensive ``getattr`` defaults keep partial test doubles (which stub
    only the ``C_*`` surface) working; the real ``RawPKCS11`` always provides
    all four accessors. Copies are detached, so later cleanup traffic cannot
    leak into the frozen payload.
    """
    call_log = getattr(raw, "call_log", None)
    mechanism_counts = getattr(raw, "mechanism_counts", None)
    call_log_ok = getattr(raw, "call_log_ok", None)
    mechanism_rv_counts = getattr(raw, "mechanism_rv_counts", None)
    return _LegacyCoverageSnapshot(
        call_log=dict(call_log) if isinstance(call_log, dict) else {},
        mechanism_counts=dict(mechanism_counts) if isinstance(mechanism_counts, dict) else {},
        call_log_ok=dict(call_log_ok) if isinstance(call_log_ok, dict) else {},
        mechanism_rv_counts=(
            {m: dict(c) for m, c in mechanism_rv_counts.items() if isinstance(c, dict)}
            if isinstance(mechanism_rv_counts, dict)
            else {}
        ),
    )


def _note_each_call(raw: RawPKCS11) -> None:
    """Let the parent see when a call began, so that slow calls are not taken for a hang."""
    call = getattr(raw, "_call", None)
    if call is None:
        return

    def noted(name: str, *args: Any) -> Any:
        note_call_begins(name)
        try:
            return call(name, *args)
        finally:
            note_call_returned()

    setattr(raw, "_call", noted)


class _ProbeTeardown:
    """Idempotent child teardown: snapshot legacy, close/finalize, write once -- at most once.

    Extracted from ``probe_main`` so the run-at-most-once contract is directly testable. It is
    both registered via ``atexit`` and exposed as ``ctx.cleanup`` (a probe may trigger it
    explicitly). ``probe_main`` also invokes it from normal control flow so an access violation
    cannot be hidden by Python's atexit exception handling. Double invocation is a no-op after
    the first run.

    The single coverage write happens AFTER cleanup with the legacy snapshot
    plus a fresh ``flatten_current()`` (C1): cleanup traffic is counted, the
    legacy bytes are unchanged, and a cleanup crash writes nothing, so the
    launcher honestly accounts the child as lost.
    """

    def __init__(self, raw: RawPKCS11) -> None:
        self.raw = raw
        self.sh: int | None = None
        self.initialized = False
        self.survival: Survival | None = None
        self._done = False

    @property
    def is_done(self) -> bool:
        return self._done

    def __call__(self) -> None:
        if self._done:
            return
        self._done = True
        legacy = _snapshot_legacy_coverage(self.raw)
        if self.sh is not None:
            # FW2: durable intent-before-call + outcome-after-return, so a
            # hang/abort inside C_CloseSession leaves attributable evidence.
            record_cleanup_intent(KIND_SESSION_CLOSE)
            try:
                close_rv = close_session_quietly(self.raw, self.sh)
            except OSError as exc:
                if ctypes_access_violation_code(exc) is not None:
                    record_cleanup_outcome(
                        KIND_SESSION_CLOSE, outcome="crashed", error=f"OSError: {exc}"
                    )
                raise
            except Exception as exc:  # noqa: BLE001 - record exact, then propagate
                record_cleanup_outcome(
                    KIND_SESSION_CLOSE,
                    outcome="error",
                    error=f"{type(exc).__name__}: {exc}",
                )
                raise
            record_cleanup_outcome(
                KIND_SESSION_CLOSE,
                rv=close_rv,
                outcome="ok" if close_rv == 0 else "error",
                error=None if close_rv is not None else "close raised or returned None",
            )
            if self.survival is not None:
                self.survival.closed_at_the_end(close_rv)
        if self.initialized:
            record_cleanup_intent(KIND_MODULE_FINALIZE)
            finalize_rv: int | None = None
            finalize_outcome = "ok"
            finalize_error: str | None = None
            try:
                _fin_rv = self.raw.C_Finalize(None)
            except OSError as exc:
                if ctypes_access_violation_code(exc) is not None:
                    record_cleanup_outcome(
                        KIND_MODULE_FINALIZE, outcome="crashed", error=f"OSError: {exc}"
                    )
                    raise
                finalize_outcome = "error"
                finalize_error = f"OSError: {exc}"
            except (AttributeError, ctypes.ArgumentError) as exc:
                record_cleanup_outcome(
                    KIND_MODULE_FINALIZE, outcome="error", error=f"{type(exc).__name__}: {exc}"
                )
                _write_coverage(legacy)
                return
            except Exception as exc:  # noqa: BLE001 - record exact, then propagate (HEAD parity)
                record_cleanup_outcome(
                    KIND_MODULE_FINALIZE, outcome="error", error=f"{type(exc).__name__}: {exc}"
                )
                raise
            else:
                try:
                    finalize_rv = int(_fin_rv) if _fin_rv is not None else None
                except Exception as exc:  # noqa: BLE001 - conversion of a foreign return type
                    record_cleanup_outcome(
                        KIND_MODULE_FINALIZE,
                        outcome="error",
                        error=f"{type(exc).__name__}: {exc}",
                    )
                    _write_coverage(legacy)
                    return
            if finalize_rv is None and finalize_outcome == "ok":
                finalize_outcome = "error"
                finalize_error = "C_Finalize returned None"
            elif finalize_rv is not None and finalize_rv != 0:
                finalize_outcome = "error"
            record_cleanup_outcome(
                KIND_MODULE_FINALIZE,
                rv=finalize_rv,
                outcome=finalize_outcome,
                error=finalize_error,
            )
        _write_coverage(legacy)


def replace_session(ctx: ProbeContext, sh: int | None) -> None:
    """Note that the probe closed its session and has ``sh`` instead, for the end of the probe."""
    ctx.sh = sh
    if isinstance(ctx.cleanup, _ProbeTeardown):
        ctx.cleanup.sh = sh


def _emit_refused_call(raw: RawPKCS11, slot_id: int | None, exc: CkrAssertionError) -> None:
    """Tell the parent which call a refusal came from; the parent judges it (I4)."""
    from pkcs11_check.raw.recipes import get_mechanism_info, get_mechanism_list
    from pkcs11_check.testcases._mechanism_requirements import FLAG_OF_FUNCTION
    from pkcs11_check.testcases._unjudged_refusal import is_clean_refusal, refused_call_line

    if not is_clean_refusal(exc):
        return
    offered: bool | None = None
    flagged: bool | None = None
    if slot_id is not None and exc.mechanism is not None and exc.rv == CKR_MECHANISM_INVALID:
        try:
            offered = exc.mechanism in {int(m) for m in get_mechanism_list(raw, slot_id)}
            if offered and (flag := FLAG_OF_FUNCTION.get(exc.called or "")):
                flagged = bool(get_mechanism_info(raw, slot_id, exc.mechanism)["flags"] & flag)
        except (AttributeError, CkrAssertionError, NotImplementedError):
            pass  # not known, so nothing is excused
    print(refused_call_line(exc, offered, flagged), flush=True)


def _report_refused_start(function: str, exc: CkrAssertionError) -> None:
    """Tell the parent that the module refused a call that every probe needs.

    A number that is no CK_RV is not a refusal: the child names the call and ends with the error,
    so that every parent fails, also one that knows only the text of a refusal.
    """
    if is_undefined_ckr(exc.rv):
        print(f"SETUP_REFUSED:{function}:0x{exc.rv:08x}", flush=True)
        raise exc
    print(f"SETUP_XFAIL:{function} rejected with {ckr_name(exc.rv)}")


def probe_main(
    run_fn: Callable[[ProbeContext, dict[str, Any]], None],
    *,
    level: Level = Level.LOGIN,
    bad_arguments: bool = True,
) -> None:
    """Child-side entry point: load module, set up to *level*, call *run_fn*, exit.

    A probe that has a session is followed by the question whether the module survived it, see
    `_survival`. ``bad_arguments=False`` is for a probe that makes only calls that a module
    must be able to take, or that simulates errors: it does without the two calls for that.

    Invariants honoured:

    I3 — PIN travels only via _P11CHECK_PIN env var; never serialised into params/argv.
         C_Login is skipped when the env var is absent.
    I4 — child never calls classify()/fail_as()/xfail_as(); a clean setup failure
         prints SETUP_XFAIL:<reason> to stdout and exits 0; an undefined code
         prints SETUP_REFUSED:<function>:<code> and exits 1. A wrong
         configured PIN (B5a: operator config, never not_operational)
         prints HARNESS_ERROR: and exits 1, so the parent raises one
         harness_error fail instead of xfail.
    I6 — atexit writes call, mechanism, OK, and mechanism-RV counts to
         _P11CHECK_SUBPROCESS_COVERAGE so the parent's get_preamble_subprocess_coverage()
         can aggregate it.
    I7 — atexit emits P11_RV_TRACE_JSON:<json> when PKCS11_CHECK_RV_TRACE is set,
         matching the format record_subprocess_rv_trace() expects.
    """
    # FIRST, before anything can fail: proof that CPython finalization ran. atexit is
    # LIFO so this fires last and never clobbers the real coverage write. The parent
    # reads its absence as 'the module terminated the process from inside a PKCS#11
    # call', so a load failure here must not look the same as one.
    atexit.register(mark_python_finalized)
    note_probe_phase("setup")
    # SECOND, before any provider call: the child's own launch record, so a
    # supervisor that dies before its parent-side note flushes still leaves
    # this launch attributable (#88R23-1). After the atexit registration so
    # a fail-closed spawn refusal still finalizes (Python-level death, not
    # a module termination).
    note_own_probe_spawn()
    probe_lines.listen()
    write_protection.tell_parent()
    red_zones.tell_parent()
    red_zones.watch_memory(red_zones.WATCH_ENV in os.environ, changed_pins.remark)
    without_login.probe_started(os.environ)
    params = ProbeParams.load(sys.argv[1])
    requested_interface = getattr(params, "interface", None)
    interface = requested_interface or "auto"
    if requested_interface is None:
        raw = RawPKCS11.from_lib(params.module_path)
    else:
        raw = RawPKCS11.from_lib(params.module_path, interface=interface)

    _note_each_call(raw)

    # Enable RV trace before any C_* calls so initialisation appears in the trace (I7).
    # The atexit handler is registered first; atexit is LIFO so it fires *after* the
    # coverage/cleanup handler below -- matching the preamble's registration order.
    if rv_trace_enabled():
        raw.enable_rv_trace(maxlen=rv_trace_maxlen())
        atexit.register(_emit_rv_trace, raw)

    teardown = _ProbeTeardown(raw)
    atexit.register(teardown)
    survival: Survival | None = None

    start_probe_with(params.extra.pop("key_sizes", None))
    try:
        slot_id = params.slot_id
        ctx = ProbeContext(
            raw=raw,
            sh=None,
            slot_id=slot_id,
            cleanup=teardown,
            module_path=params.module_path,
            interface=interface,
            block_cipher=params.extra.pop("block_cipher", None),
        )

        if level == Level.LOAD:
            note_probe_phase("call")
            run_fn(ctx, params.extra)
            return

        # --- C_Initialize (all levels above LOAD) ---
        # A clean provider refusal is evidence that the advertised operation is not
        # operational, not a Python/bootstrap failure.  Emit a terminal marker and
        # return normally so the parent can classify it after inspecting process
        # disposition.  Only CkrAssertionError is caught here; OSError/SEH and all
        # other Python defects must retain their crash/harness attribution.
        try:
            rv = raw.C_Initialize(None)
            expect_rv(rv, CKR_OK, CKR_CRYPTOKI_ALREADY_INITIALIZED)
        except CkrAssertionError as exc:
            _report_refused_start("C_Initialize", exc)
            return
        teardown.initialized = True

        if level == Level.INIT:
            note_probe_phase("call")
            run_fn(ctx, params.extra)
            return

        # --- Slot discovery (SESSION and LOGIN) ---
        # params.slot_id is a slot INDEX (config.slot semantics), not a raw slot ID: resolve it
        # through the present-token slot list exactly as fixtures.py does. Passing the raw index to
        # C_OpenSession crashes with CKR_SLOT_ID_INVALID on dynamic-slot modules (index != id).
        try:
            slots = get_slot_ids(raw)
        except CkrAssertionError as exc:
            _report_refused_start("C_GetSlotList", exc)
            return
        if not slots:
            print("SETUP_XFAIL:no slot with a present token")
            return
        slot_id = resolve_slot_id(slots, slot_id)
        ctx.slot_id = slot_id

        # --- Open session ---
        try:
            sh = open_session(raw, slot_id, CKF_SERIAL_SESSION | CKF_RW_SESSION)
        except CkrAssertionError as exc:
            # R1-F4: SLOT_ID_INVALID against our own resolved id stays
            # xfail: a yanked token or renumbering module explains it as
            # well as a harness bug, and the RV alone cannot establish
            # the cause -- explicit self-blame would be unsound.
            _report_refused_start("C_OpenSession", exc)
            return
        teardown.sh = sh
        ctx.sh = sh

        # --- Login (I3: only when PIN env var is set; never call login with None PIN) ---
        if level == Level.LOGIN:
            pin = os.environ.get("_P11CHECK_PIN")
            if pin is not None:
                try:
                    login_user(raw, sh, CKU_USER, pin.encode())
                except CkrAssertionError as exc:
                    if exc.rv == int(CKR_PIN_INCORRECT):
                        # B5a: the configured PIN was rejected -- never
                        # not_operational. On bare-pytest runs this is operator
                        # config (the CLI preflight already refuses it there);
                        # under the CLI the same PIN passed preflight, so a
                        # later rejection means token state changed mid-run
                        # (e.g. a destructive test re-set the PIN) or the
                        # module contradicts itself (Q2-M3).
                        # R1-F3: exit nonzero with the marker: the parent
                        # raises a single harness_error fail for rc != 0,
                        # while exit 0 would record-then-continue into a
                        # misleading probe_incomplete follow-on.
                        emit_harness_error(exc, phase="C_Login with configured PIN")
                        raise SystemExit(1) from None
                    _report_refused_start("C_Login", exc)
                    return

        if bad_arguments:
            survival = Survival(raw, slot_id)
            survival.watch()
        note_probe_phase("call")
        run_fn(ctx, params.extra)
    except CkrAssertionError as exc:
        if not write_protection.tell_the_end(exc) and not without_login.tell_the_end(exc):
            _emit_refused_call(raw, ctx.slot_id if ctx.sh is not None else None, exc)
        raise
    except AssertionError as exc:
        without_login.tell_the_end(exc)
        raise
    except OutputLengthOverrunError as exc:
        emit_output_overrun(exc)
        raise
    finally:
        note_probe_phase("closing")
        # Not after a fault that Windows reports as an exception: the module is broken then.
        if survival is not None and not teardown.is_done:
            if not isinstance(sys.exception(), OSError):
                teardown.survival = survival
                replace_session(ctx, survival.ask(ctx.sh))
        # Do teardown in ordinary control flow: exceptions raised by atexit handlers do not
        # affect the child exit code, which would otherwise hide a Windows provider fault.
        teardown()
