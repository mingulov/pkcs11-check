"""pytest fixtures for PKCS#11 testing."""

from __future__ import annotations

import contextvars
import os
import threading
import time
import warnings
from collections.abc import Callable, Generator
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, ClassVar

import pytest

from pkcs11_check._plugin_state import Running
from pkcs11_check.core import changed_pins, device_gone
from pkcs11_check.core.call_counters import counted_bucket
from pkcs11_check.core.checked_settings import load_settings
from pkcs11_check.core.loader import (
    SUPPORTED_INTERFACES,
    P11Module,
    load_module,
)
from pkcs11_check.core.time_factor import stretched
from pkcs11_check.raw import without_login
from pkcs11_check.raw.api import RawPKCS11

if TYPE_CHECKING:
    from pkcs11_check.config import P11TestConfig

_RV_TRACE_TRUTHY = frozenset({"1", "true", "yes", "on"})
MODULE_SESSION_CALL_FAILED_ATTR = "_pkcs11_module_session_call_failed"


def _empty_module_session_health_metrics() -> dict[str, int | float]:
    return {"checks": 0, "duration_s": 0.0}


def _resolve_rv_trace(
    *,
    opt_trace: bool,
    opt_compact: int | None,
    env_trace: str | None,
    env_compact: str | None,
) -> tuple[bool, int | None]:
    """Resolve ``(enabled, maxlen)`` for the CK_RV trace from options + env.

    Options take precedence over env; a compact window size (``maxlen``) implies
    tracing is enabled. ``maxlen is None`` means full (unbounded) capture.
    """
    compact = opt_compact
    if compact is None and env_compact:
        try:
            compact = int(env_compact)
        except ValueError:
            compact = None
    compact_requested = compact is not None
    if compact is not None and compact <= 0:
        # A nonsensical window (<=0 would be a deque(maxlen) ValueError, or maxlen=0
        # silently records nothing) -> fall back to full capture, still enabled.
        compact = None
    env_on = (env_trace or "").strip().lower() in _RV_TRACE_TRUTHY
    enabled = bool(opt_trace) or env_on or compact_requested
    return enabled, compact


def _apply_rv_trace(raw: RawPKCS11, p11_config: P11TestConfig) -> None:
    """Arm (and per-test reset) the CK_RV trace on ``raw`` when configured on.

    Called at each session fixture's reset point, i.e. *after* bootstrap/login,
    so the PIN-bearing C_Login and session-open calls stay out of the test-body
    trace for successful fixture setup. It is also called before bootstrap so
    setup failures can carry the failing CK_RV; successful fixtures reset it
    again before yielding. ``enable_rv_trace`` doubles as the per-test reset.
    """
    if p11_config.rv_trace:
        raw.enable_rv_trace(maxlen=p11_config.rv_trace_compact)
    else:
        _end_own_rv_trace(raw, p11_config)


def _end_own_rv_trace(raw: RawPKCS11, p11_config: P11TestConfig) -> None:
    """Switch off a trace that a test enabled for itself.

    ``raw`` lives as long as the process, so the trace would go on in every later test. The
    session fixtures call this after the test too: a test that uses only ``p11_module`` has no
    reset point of its own. The report of the test already has its trace by then.
    """
    disable = getattr(raw, "disable_rv_trace", None)
    if disable is not None and not p11_config.rv_trace:
        disable()


def resolve_cli_settings(module_path: Path | str, getoption: Callable[..., Any]) -> P11TestConfig:
    """Build merged settings from CLI options over env/TOML (#89, #88R32-6).

    Every CLI-forwardable option is passed when explicitly set -- including
    explicit empty strings, which override env/TOML -- while options left
    at their plugin defaults fall through to env, then TOML, then defaults.
    Shared by the runtime session fixtures and the collection probers so
    both resolve identical settings (a probe that reads raw CLI options
    logs itself out whenever the pin comes from another layer).
    """
    kwargs: dict[str, Any] = {"module": Path(module_path)}
    pin_value = getoption("p11_pin")
    interface = getoption("p11_interface")
    if interface is not None:
        kwargs["interface"] = interface
    slot = getoption("p11_slot")
    if slot is not None:
        kwargs["slot"] = slot
    # Only the option allows them: the run says that it ignores the variable and the file.
    kwargs["destructive"] = bool(getoption("p11_destructive"))
    if pin_value is not None:
        kwargs["pin"] = pin_value
    so_pin_value = getoption("p11_so_pin", default=None)
    if so_pin_value is not None:
        kwargs["so_pin"] = so_pin_value
    rv_trace_enabled, rv_trace_compact = _resolve_rv_trace(
        opt_trace=bool(getoption("p11_rv_trace", default=False)),
        opt_compact=getoption("p11_rv_trace_compact", default=None),
        env_trace=os.environ.get("PKCS11_CHECK_RV_TRACE"),
        env_compact=os.environ.get("PKCS11_CHECK_RV_TRACE_COMPACT"),
    )
    if rv_trace_enabled:
        kwargs["rv_trace"] = True
        kwargs["rv_trace_compact"] = rv_trace_compact
    key_inject = getoption("p11_key_inject", default="off")
    if key_inject != "off":
        kwargs["key_inject"] = key_inject
    wrap_key_source = getoption("p11_wrap_key_source", default="bootstrap")
    if wrap_key_source != "bootstrap":
        kwargs["wrap_key_source"] = wrap_key_source
    wrap_key_label = getoption("p11_wrap_key_label", default=None)
    if wrap_key_label is not None:
        kwargs["wrap_key_label"] = wrap_key_label
    wrap_key_handle = getoption("p11_wrap_key_handle", default=None)
    if wrap_key_handle is not None:
        kwargs["wrap_key_handle"] = wrap_key_handle
    wrap_key_value = getoption("p11_wrap_key_value", default=None)
    if wrap_key_value is not None:
        kwargs["wrap_key_value"] = wrap_key_value
    wrap_mech = getoption("p11_wrap_mech", default=None)
    if wrap_mech is not None:
        kwargs["wrap_mech"] = wrap_mech
    wrap_rsa_bits = getoption("p11_wrap_rsa_bits", default=2048)
    if wrap_rsa_bits != 2048:
        kwargs["wrap_rsa_bits"] = wrap_rsa_bits
    wrap_oaep_hash = getoption("p11_wrap_oaep_hash", default="auto")
    if wrap_oaep_hash != "auto":
        kwargs["wrap_oaep_hash"] = wrap_oaep_hash
    allow_external = getoption("p11_allow_external_provision", default=False)
    if allow_external:
        kwargs["allow_external_provision"] = True
    ext_cmd = getoption("p11_external_provision_cmd", default=None)
    if ext_cmd is not None:
        kwargs["external_provision_cmd"] = ext_cmd
    cfg = load_settings(**kwargs)
    # The interface validates once, here, for both paths (#88R33-5):
    # collection and runtime must agree before either loads the
    # module. Empty normalizes to auto (explicitly unset); anything
    # outside the loader's set fails fast as a usage error.
    interface = cfg.interface or "auto"
    if interface not in SUPPORTED_INTERFACES:
        raise pytest.UsageError(
            f"Unknown interface {cfg.interface!r}; must be one of "
            f"{list(SUPPORTED_INTERFACES)} (from --p11-interface, "
            "P11TEST_INTERFACE, or pkcs11_check.toml)"
        )
    cfg.interface = interface
    return cfg


@pytest.fixture(scope="session")
def p11_config(request: pytest.FixtureRequest) -> P11TestConfig:
    """Merged configuration from CLI options, env vars, and TOML."""
    module_path = request.config.getoption("p11_module")
    if module_path is None:
        pytest.skip("No --p11-module specified")
    settings = resolve_cli_settings(module_path, request.config.getoption)
    from pkcs11_check.testcases._probes.runner import set_selected_slot

    set_selected_slot(settings.slot)
    without_login.configured(pin=settings.pin is not None)
    return settings


@pytest.fixture(scope="session")
def p11_module(p11_config: P11TestConfig, request: pytest.FixtureRequest) -> P11Module:
    """Loaded and negotiated PKCS#11 module."""
    from pkcs11_check._plugin_state import _P11_MODULE

    owner = request.config.stash.get(_P11_MODULE, None)
    if owner is not None and (
        owner.path.resolve() != p11_config.module.resolve()
        or owner.requested_interface != p11_config.interface
    ):
        raise ValueError("Collection initialized a different module or interface")
    module = load_module(p11_config.module, interface=p11_config.interface)
    if owner is not None and owner.owns_initialization is True:
        # CTS collection initialized this module in this process. Keep a
        # fresh runtime call log, but transfer the single teardown obligation.
        owner.owns_initialization = False
        module.owns_initialization = True
    # Discovery may never open a session. Retain the module for teardown
    # even when a later fixture or the selected-slot check fails.
    request.config.stash[_P11_MODULE] = module
    manifest_path = request.config.getoption("p11_manifest", default=None)
    if manifest_path:
        from pkcs11_check.core.preflight import load_manifest

        manifest = load_manifest(Path(manifest_path))
        if manifest.selected_slot_id is not None:
            if (
                Path(manifest.module_path).resolve() != p11_config.module.resolve()
                or manifest.slot_index != p11_config.slot
                or manifest.requested_interface != p11_config.interface
                or type(manifest.selected_slot_id) is not int
            ):
                raise ValueError("Selected slot discovery belongs to a different configuration")
            module.bound_slot = (manifest.slot_index, manifest.selected_slot_id)
            if manifest.token_flags is not None:
                without_login.flags_known(manifest.selected_slot_id, manifest.token_flags)
    return module


@pytest.fixture(scope="session")
def p11_interface_version(p11_module: P11Module) -> str:
    """Negotiated interface version string."""
    return p11_module.interface_version


def _open_raw_session(
    p11_module: P11Module,
    p11_config: P11TestConfig,
    *,
    public_only: bool = False,
) -> tuple[RawPKCS11, int, int, bool]:
    """Open a raw PKCS#11 session and optionally login.

    Returns (raw, session_handle, slot_id, logged_in).
    Caller is responsible for logout and close.
    """
    from pkcs11_check.core.process_observation import active_item
    from pkcs11_check.raw.bootstrap import login_user, resolve_slot_id, slot_positions
    from pkcs11_check.raw.bootstrap import open_session as raw_open_session
    from pkcs11_check.raw.rv import ckr_name
    from pkcs11_check.raw.types_std import (
        CKF_RW_SESSION,
        CKF_SERIAL_SESSION,
        CKR_PIN_INCORRECT,
        CKR_PIN_LOCKED,
        CKU_USER,
    )

    raw = p11_module.raw
    _apply_rv_trace(raw, p11_config)
    # config.slot is an index into the present-token slots (shared resolver: the probe harness
    # uses the same one, so parent and probe subprocess always pick the same slot).
    slot_id = resolve_slot_id(slot_positions(raw), p11_config.slot)
    assert slot_id is not None  # The resolver rejects an unconfirmed position.
    if isinstance(p11_module, P11Module):
        p11_module.check_selected_slot(p11_config.slot, slot_id)

    flags = CKF_SERIAL_SESSION if public_only else CKF_SERIAL_SESSION | CKF_RW_SESSION
    sh = raw_open_session(raw, slot_id, flags)
    if public_only:
        return raw, sh, slot_id, False  # Never read the PIN or log out borrowed state.

    pin = p11_config.pin.get_secret_value() if p11_config.pin else None
    logged_in = False
    if pin is not None:
        try:
            login_user(raw, sh, CKU_USER, pin.encode("utf-8"))
            logged_in = True
            changed_pins.accepted()
        except Exception as login_exc:
            if (answer := getattr(login_exc, "rv", None)) in (CKR_PIN_INCORRECT, CKR_PIN_LOCKED):
                changed_pins.refused(ckr_name(int(answer)), active_item())
            # IN12: retain the login failure itself BEFORE cleanup -- a
            # crashing close would otherwise replace it as the propagated
            # exception and erase the original evidence.
            _login_extra: dict[str, Any] = {}
            _attempt_now = _CURRENT_RECOVERY_ATTEMPT.get()
            if _attempt_now is not None:
                _login_extra["recovery_attempt"] = _attempt_now
            _record_recovery(
                "attempt_failed" if _attempt_now is not None else "initial_failure",
                login_exc,
                operation="login",
                fixture_name="open_or_reinit",
                **_login_extra,
            )
            _teardown_session(raw, sh, False, fixture_name="open_or_reinit")
            raise

    return raw, sh, slot_id, logged_in


# --- provider/proxy restart recovery (proxy restart window) ------------------
# A proxied provider crash + restart is NOT instantaneous: a proxy/daemon
# restarts the provider and restores access over seconds, during which the
# surviving client module returns a "connection lost" CK_RV for every call.
# Recovery is a BOUNDED wait-and-reconnect loop -- reconnect (C_Finalize +
# C_Initialize), then re-open + re-login -- so the restart window does not
# cascade onto every remaining test in the file. The loop is bounded by a time
# AND an attempt budget, so a genuinely dead provider fails as a finding (never
# hangs). The triggering test still records its own (real) result; every
# reconnect is surfaced (warning + reinit_count). No CLI/env knob by design --
# tune the constants here if a deployment needs a different window.
_RECONNECT_TIMEOUT_S = 20.0  # total wall-clock budget for one session bootstrap
_RECONNECT_MAX_ATTEMPTS = 64  # hard backstop on reconnect attempts
_RECONNECT_INITIAL_DELAY_S = 0.1  # first backoff sleep
_RECONNECT_MAX_DELAY_S = 2.0  # backoff cap


def _restart_signature_rvs(
    *,
    include_ambiguous_general_error: bool = False,
) -> frozenset[int]:
    """CK_RVs that, *at session bootstrap*, mean "the connection/session is gone".

    Recovery triggers ONLY at the fixture open/login layer, where these codes
    cannot mean a legitimately-rejected operation. They must NEVER be treated as
    a restart signal inside a test-body assertion path -- e.g. CKR_DEVICE_ERROR
    is also a known legitimate provider return for a rejected signature, so misusing it there
    would mask real findings.
    """
    from pkcs11_check.raw.types_std import (
        CKR_CRYPTOKI_NOT_INITIALIZED,
        CKR_DEVICE_ERROR,
        CKR_DEVICE_REMOVED,
        CKR_GENERAL_ERROR,
        CKR_SESSION_CLOSED,
        CKR_SESSION_HANDLE_INVALID,
    )

    values = [
        CKR_CRYPTOKI_NOT_INITIALIZED,
        CKR_SESSION_HANDLE_INVALID,
        CKR_SESSION_CLOSED,
        CKR_DEVICE_ERROR,
        CKR_DEVICE_REMOVED,
    ]
    if include_ambiguous_general_error:
        # CKR_GENERAL_ERROR is too broad to mean "dead provider" in normal
        # operation or initial bootstrap. During a reopen after an already-held
        # session became unhealthy, it is an ambiguous bootstrap symptom worth
        # one bounded reconnect path before surfacing as a finding.
        values.append(CKR_GENERAL_ERROR)
    return frozenset(int(rv) for rv in values)


# IN12: current recovery-loop attempt for numbering login rows recorded
# deep inside _open_raw_session. A contextvar (not a parameter) keeps
# the private helper's signature stable for existing doubles/callers.
_CURRENT_RECOVERY_ATTEMPT: contextvars.ContextVar[int | None] = contextvars.ContextVar(
    "p11c_current_recovery_attempt", default=None
)


def _record_recovery(phase: str, exc: BaseException | None = None, **extra: Any) -> None:
    """IN12: retain every recovery phase as a structured observation.

    Informational only: recovery rows mint no outcome-counted diagnostics
    (existing crash/error policy decides those downstream); obs_seq +
    attempt_id stamps give producer/sequence identity for dedup there.
    Later success never erases an earlier independently classified
    failure, and recovered transport alone is not proof of clean reset.
    """
    from pkcs11_check.core.process_observation import record_process_observation

    record: dict[str, Any] = {"kind": "recovery", "recovery_phase": phase}
    if exc is not None:
        record["error"] = f"{type(exc).__name__}: {exc}"
        from pkcs11_check.core.crash_codes import (
            crash_detail_name,
            ctypes_access_violation_code,
        )

        av_code = ctypes_access_violation_code(exc)
        if av_code is not None:
            # IN12: retain the independently classified crash even when a
            # later attempt succeeds (windows_status + crash_detail are the
            # classifier inputs; a bare error string is not evidence).
            record["outcome"] = "crashed"
            record["windows_status"] = av_code
            record["crash_detail"] = crash_detail_name(av_code)
        rv = getattr(exc, "rv", None)
        if isinstance(rv, int) and not isinstance(rv, bool):
            record["rv"] = rv
    record.update(extra)
    stamped = record_process_observation(record)
    if exc is not None:
        # IN12: one physical exception mints one crash row per episode.
        # Downstream re-recording of the SAME object (login failure
        # re-raised into _open_or_reinit) checks the episode mark.
        from pkcs11_check.core.process_observation import (
            mark_recovery_recorded,
            set_recovery_obs_id,
        )

        mark_recovery_recorded(exc)
        set_recovery_obs_id(exc, stamped.get("obs_seq"), stamped.get("pid"))


@counted_bucket("session_provisioning")
def _open_or_reinit(
    p11_module: P11Module,
    p11_config: P11TestConfig,
    *,
    public_only: bool = False,
    recover_ambiguous_bootstrap_general_error: bool = False,
) -> tuple[RawPKCS11, int, int, bool]:
    """Open a session, and wait for a device that is gone, but not again for each test."""
    from pkcs11_check.core.process_observation import active_item

    start = time.time()
    try:
        opened = _open_or_wait(
            p11_module,
            p11_config,
            public_only=public_only,
            recover_ambiguous_bootstrap_general_error=recover_ambiguous_bootstrap_general_error,
        )
    except Exception:
        device_gone.note_failed_test(active_item(), start)
        raise
    device_gone.note_open_session()
    return opened


def _open_or_wait(
    p11_module: P11Module,
    p11_config: P11TestConfig,
    *,
    public_only: bool,
    recover_ambiguous_bootstrap_general_error: bool,
) -> tuple[RawPKCS11, int, int, bool]:
    """Open a session; bridge a provider/proxy restart with a bounded wait loop.

    A proxied provider crash + proxy restart leaves the surviving
    client module returning a restart-signature CK_RV (NOT_INITIALIZED, a stale
    SESSION_HANDLE_INVALID / SESSION_CLOSED, or a transport DEVICE_ERROR /
    DEVICE_REMOVED) -- or a transport ``OSError`` -- for the whole restart
    window. On the clean path the open succeeds once with zero added latency and
    no reinit. On a restart signature we reconnect (``reinitialize``) and retry
    the open, sleeping with capped exponential backoff between attempts until the
    provider returns or the time/attempt budget is exhausted (bounded -- never an
    infinite loop, and at most half of what the time limit of the test leaves).
    Any *non*-restart CKR (e.g. a clean CKR_PIN_INCORRECT)
    propagates unchanged. The triggering test still records its own result; this
    only un-cascades the *subsequent* tests in the file.

    If an earlier test of the run waited in vain and no session has opened since, there is
    one attempt and no wait (see ``core.device_gone``).

    ``CKR_GENERAL_ERROR`` is included only when explicitly requested by a caller
    that is reopening after a previously healthy session became unusable. The
    same CKR during initial bootstrap still propagates immediately.
    """
    from pkcs11_check.raw.bootstrap import TargetNotConfirmedError
    from pkcs11_check.raw.rv import CkrAssertionError

    restart_rvs = _restart_signature_rvs(
        include_ambiguous_general_error=recover_ambiguous_bootstrap_general_error
    )
    from pkcs11_check.core.process_observation import (
        begin_recovery_episode,
    )
    from pkcs11_check.core.process_observation import (
        recovery_already_recorded as _recovery_already_recorded,
    )

    begin_recovery_episode()

    def _is_restart(exc: BaseException) -> bool:
        # A transport failure (OSError) or a bootstrap-layer "connection gone"
        # CK_RV. A RuntimeError from reinitialize() (C_Initialize still failing)
        # is handled as retryable by the loop below, not here.
        if isinstance(exc, OSError):
            return True
        # Under --uri the token is confirmed first, so it can meet the restart first.
        if not isinstance(exc, (CkrAssertionError, TargetNotConfirmedError)):
            return False
        return exc.rv is not None and int(exc.rv) in restart_rvs

    def open_session() -> tuple[RawPKCS11, int, int, bool]:
        if public_only:
            return _open_raw_session(p11_module, p11_config, public_only=True)
        return _open_raw_session(p11_module, p11_config)

    try:
        return open_session()
    except (CkrAssertionError, TargetNotConfirmedError, OSError) as exc:
        if not _is_restart(exc):
            raise
        last_exc: BaseException = exc
        if not _recovery_already_recorded(exc):
            _record_recovery("initial_failure", exc, operation="open_session")

    deadline = time.monotonic() + device_gone.longest_wait(stretched(_RECONNECT_TIMEOUT_S))
    most = 1 if device_gone.is_gone() else _RECONNECT_MAX_ATTEMPTS
    stage = "reinitialize"
    for attempt in range(1, most + 1):
        try:
            stage = "reinitialize"
            p11_module.reinitialize(recovery_attempt=attempt)  # reconnect after restart
            stage = "open_session"
            _attempt_token = _CURRENT_RECOVERY_ATTEMPT.set(attempt)
            try:
                result = open_session()  # preserve public vs. configured mode after reconnect
            finally:
                _CURRENT_RECOVERY_ATTEMPT.reset(_attempt_token)
        except (CkrAssertionError, TargetNotConfirmedError) as exc:
            if not _is_restart(exc):
                # IN12: terminal rejection row before the finding propagates.
                _record_recovery(
                    "attempt_rejected", exc, operation="open_session", recovery_attempt=attempt
                )
                raise  # a genuine non-restart CKR is a finding -- do not retry/mask
            last_exc = exc
            if not _recovery_already_recorded(exc):
                _record_recovery(
                    "attempt_failed", exc, operation="open_session", recovery_attempt=attempt
                )
        except (OSError, RuntimeError) as exc:
            # OSError = transport still down; RuntimeError = C_Initialize still
            # failing. Both are restart-window symptoms -> retry within budget.
            last_exc = exc
            if not _recovery_already_recorded(exc):
                _record_recovery("attempt_failed", exc, operation=stage, recovery_attempt=attempt)
        except (ValueError, IndexError, AttributeError) as exc:
            # IN12: terminal row (e.g. zero token-present slots after a
            # successful reinit) -- the episode must not end silently at
            # a successful C_Initialize.
            _record_recovery("attempt_rejected", exc, operation=stage, recovery_attempt=attempt)
            raise
        else:
            _record_recovery(
                "recovered",
                None,
                operation="open_session",
                recovery_attempt=attempt,
                reinit_count=int(getattr(p11_module, "reinit_count", 0) or 0),
            )
            warnings.warn(
                "PKCS#11 library reconnected after a likely provider/proxy restart "
                f"(reinit #{p11_module.reinit_count}, recovered on attempt {attempt})",
                stacklevel=2,
            )
            return result
        if attempt >= most or time.monotonic() >= deadline:
            break
        delay = min(
            _RECONNECT_INITIAL_DELAY_S * 2 ** (attempt - 1), stretched(_RECONNECT_MAX_DELAY_S)
        )
        time.sleep(max(0.0, min(delay, deadline - time.monotonic())))
    # Terminal row only: no exc re-classification (the attempt rows above
    # already carry the crash evidence; re-recording would re-mint it).
    _record_recovery(
        "exhausted",
        None,
        operation=stage,
        recovery_attempts=attempt,
        error=f"{type(last_exc).__name__}: {last_exc}",
    )
    device_gone.note_wait_in_vain()
    raise last_exc


@pytest.fixture
def p11_session(p11_module: P11Module, p11_config: P11TestConfig) -> Generator[Any]:
    """Open PKCS#11 session with login. Yields RawSession, closes after test.

    After the test, we attempt to logout so the next test can login fresh.
    This avoids UserAlreadyLoggedIn / UserTypeInvalid cascading failures.
    """
    from pkcs11_check.raw.recipes import consume_session_reopen_request

    raw, sh, slot_id, logged_in = _open_or_reinit(p11_module, p11_config)
    bootstrap_log = dict(raw.call_log)
    raw.reset_call_log()
    raw.reset_used_mechanisms()
    _apply_rv_trace(raw, p11_config)
    try:
        yield RawSession(raw, sh, slot_id, bootstrap_call_counts=bootstrap_log)
    finally:
        _end_own_rv_trace(raw, p11_config)
        _teardown_session(raw, sh, logged_in, fixture_name="p11_session")
        # This is a fresh function-scoped session: a reopen request raised by a
        # recipe here refers to THIS (now-closed) session, not the shared one, so
        # discard it to keep it from leaking to a later module-scoped handout.
        consume_session_reopen_request()


def _build_ckm_alias_map() -> dict[int, list[str]]:
    """Build a reverse map from CKM int value to all CKM_* names for that value."""
    import importlib as _il
    from collections import defaultdict

    _ts = _il.import_module("pkcs11_check.raw.types_std")
    by_val: dict[int, list[str]] = defaultdict(list)
    for attr_name in dir(_ts):
        if attr_name.startswith("CKM_") and attr_name.isupper():
            val = getattr(_ts, attr_name)
            if isinstance(val, int):
                by_val[int(val)].append(attr_name)
    return {v: names for v, names in by_val.items() if len(names) > 1}


_CKM_ALIAS_MAP: dict[int, list[str]] | None = None

# Module-level mechanism cache: populated after the first C_GetMechanismList call
# and reused by all subsequent RawSession instances in the same process.
# The mechanism list is a slot property that does not change between tests.
_MECHANISM_CACHE: frozenset[str] | None = None
_MECHANISM_ID_CACHE: frozenset[int] | None = None

# Per-(slot, mechanism) cache of C_GetMechanismInfo results, mirroring
# _MECHANISM_CACHE: module-level, populated once, reused across the per-test
# RawSession instances within a subprocess. Cold again in the next file's
# subprocess (per-file isolation), which is correct.
_MECH_INFO_CACHE: dict[tuple[int, int], dict[str, int]] = {}

# Discovery context: mechanism metadata (and any other skip decision derived
# from it) is valid only for one (module instance, generation, slot) triple.
# The generation advances on every accepted reinitialization; a new module
# wrapper is simply a different raw identity. _EPOCH_TOKENS maps each triple
# to a stable opaque token and keeps a reference to the raw wrapper so its id
# cannot be recycled while a token for it is outstanding.
#
# _DISCOVERY_LOCK guards every read/write of the cache globals and the context
# token. Compare+publish at the end of a fetch, every context switch or
# invalidation, and every sync+snapshot read run under it, so the token
# comparison and the assignment (or the snapshot a caller consumes) are
# one atomic step: a session paused after its comparison cannot have another
# session's entry overwritten when it resumes, and a session paused after
# syncing cannot consume another session's entry, because that other session
# cannot switch or publish until the lock is released. Fetches themselves run
# OUTSIDE the lock -- holding it across a provider call would serialize (and
# could deadlock) unrelated sessions. Reentrant so helpers called with the
# lock held (e.g. _sync_discovery_context -> discovery_epoch_for) compose.
_DISCOVERY_LOCK = threading.RLock()
_DISCOVERY_GENERATION = 0
_DISCOVERY_CONTEXT_TOKEN: int | None = None
_EPOCH_TOKENS: dict[tuple[int, int, int], tuple[Any, int]] = {}
_EPOCH_SEQ = 0


def discovery_epoch_for(raw: Any, slot_id: int) -> int:
    """Return the stable discovery epoch token for (raw, generation, slot)."""
    global _EPOCH_SEQ
    with _DISCOVERY_LOCK:
        key = (id(raw), _DISCOVERY_GENERATION, slot_id)
        entry = _EPOCH_TOKENS.get(key)
        if entry is None or entry[0] is not raw:
            _EPOCH_SEQ += 1
            entry = (raw, _EPOCH_SEQ)
            _EPOCH_TOKENS[key] = entry
        return entry[1]


def invalidate_discovery_caches() -> None:
    """Drop all cached discovery metadata after an accepted reinitialization."""
    global _MECHANISM_CACHE, _MECHANISM_ID_CACHE, _DISCOVERY_GENERATION
    global _DISCOVERY_CONTEXT_TOKEN
    with _DISCOVERY_LOCK:
        _DISCOVERY_GENERATION += 1
        _MECHANISM_CACHE = None
        _MECHANISM_ID_CACHE = None
        _MECH_INFO_CACHE.clear()
        _DISCOVERY_CONTEXT_TOKEN = None


def _sync_discovery_context_locked(raw: Any, slot_id: int) -> int:
    """Sync the shared context to (raw, slot); caller must hold the lock."""
    global _MECHANISM_CACHE, _MECHANISM_ID_CACHE, _DISCOVERY_CONTEXT_TOKEN
    token = discovery_epoch_for(raw, slot_id)
    if token != _DISCOVERY_CONTEXT_TOKEN:
        _MECHANISM_CACHE = None
        _MECHANISM_ID_CACHE = None
        _MECH_INFO_CACHE.clear()
        _DISCOVERY_CONTEXT_TOKEN = token
    return token


def _sync_discovery_context(raw: Any, slot_id: int) -> int:
    """Return the current epoch token, clearing caches if the context changed."""
    with _DISCOVERY_LOCK:
        return _sync_discovery_context_locked(raw, slot_id)


def _sync_and_snapshot_mechanisms(
    raw: Any, slot_id: int
) -> tuple[int, frozenset[str] | None, frozenset[int] | None]:
    """Sync context and snapshot the mechanism caches in one lock hold.

    The snapshot a caller consumes must come from the same lock
    acquisition that synced its context: a competing session syncing (and
    publishing) in a gap between sync and read would otherwise hand this
    caller the other context's inventory.
    """
    with _DISCOVERY_LOCK:
        token = _sync_discovery_context_locked(raw, slot_id)
        return token, _MECHANISM_CACHE, _MECHANISM_ID_CACHE


def _sync_and_snapshot_mech_info(
    raw: Any, slot_id: int, key: tuple[int, int]
) -> tuple[int, dict[str, int] | None]:
    """Sync context and snapshot one mech-info entry in one lock hold."""
    with _DISCOVERY_LOCK:
        token = _sync_discovery_context_locked(raw, slot_id)
        return token, _MECH_INFO_CACHE.get(key)


def _get_ckm_aliases(types_std_mod: Any, mech_int: int) -> list[str]:
    """Return alias CKM names for a mechanism value (empty if no aliases)."""
    global _CKM_ALIAS_MAP
    with _DISCOVERY_LOCK:
        if _CKM_ALIAS_MAP is None:
            _CKM_ALIAS_MAP = _build_ckm_alias_map()
        return _CKM_ALIAS_MAP.get(mech_int, [])


@dataclass
class RawSession:
    """Raw PKCS#11 session.

    Exposes raw, sh (session handle), slot_id, and convenience wrappers
    for common operations. Mechanism list is cached lazily on first access.
    """

    raw: RawPKCS11
    sh: int
    slot_id: int
    _mechanisms: frozenset[str] | None = field(default=None, repr=False)
    _mechanism_ids: frozenset[int] | None = field(default=None, repr=False)
    bootstrap_call_counts: dict[str, int] = field(default_factory=dict, repr=False)
    module_session_health_metrics: dict[str, int | float] = field(
        default_factory=_empty_module_session_health_metrics,
        repr=False,
    )
    #: Shared session only: replace a session that a leaked operation blocks.
    reopen: Callable[[], None] | None = field(default=None, repr=False)
    #: Shared session only: imports that it refused, with the code and how often one was
    #: wanted (see _import_negotiation).
    refused_imports: dict[tuple[Any, ...], tuple[int, int]] = field(
        default_factory=dict, repr=False
    )

    @property
    def mechanisms(self) -> frozenset[str]:
        """Cached mechanism name set (both 'CKM_AES_ECB' and 'AES_ECB' forms).

        Includes alias names (e.g. 'EC_KEY_PAIR_GEN' for CKM_ECDSA_KEY_PAIR_GEN).
        The result is stored in a module-level cache after the first call so that
        subsequent RawSession instances (one per test function) skip the
        C_GetMechanismList round-trips entirely. The shared cache is scoped to
        one discovery context (module instance, generation, slot); a session
        from another context refetches instead of inheriting stale metadata.
        """
        global _MECHANISM_CACHE, _MECHANISM_ID_CACHE
        if self._mechanisms is None:
            # Sync + snapshot under one lock hold, so a competing session
            # cannot publish its inventory into the gap between them.
            token, cached_mechanisms, cached_ids = _sync_and_snapshot_mechanisms(
                self.raw, self.slot_id
            )
            if cached_mechanisms is not None:
                self._mechanisms = cached_mechanisms
                self._mechanism_ids = cached_ids
            else:
                import importlib as _importlib

                from pkcs11_check.raw.extensions import lookup_symbol_name
                from pkcs11_check.raw.metadata_std import MECHANISM_NAMES
                from pkcs11_check.raw.recipes import get_mechanism_list
                from pkcs11_check.raw.rv import CkrAssertionError
                from pkcs11_check.raw.types_std import CKR_FUNCTION_NOT_SUPPORTED

                _ts = _importlib.import_module("pkcs11_check.raw.types_std")
                try:
                    mechs = get_mechanism_list(self.raw, self.slot_id)
                except CkrAssertionError as exc:
                    if exc.rv != CKR_FUNCTION_NOT_SUPPORTED:
                        raise
                    mechs = []  # A module without the function lists nothing.
                names: set[str] = set()
                for m in mechs:
                    # Vendor-registered names (e.g. --p11-vendor-mechanism) advertise
                    # alongside standard ones; an id known to no table, or claimed by
                    # two vendors, stays unnamed rather than misattributed.
                    mname = (
                        MECHANISM_NAMES.get(m, "") or lookup_symbol_name("mechanisms", int(m)) or ""
                    )
                    if mname:
                        names.add(mname)
                        if mname.startswith("CKM_"):
                            names.add(mname[4:])
                    for alias in _get_ckm_aliases(_ts, int(m)):
                        names.add(alias)
                        if alias.startswith("CKM_"):
                            names.add(alias[4:])
                self._mechanisms = frozenset(names)
                self._mechanism_ids = frozenset(int(m) for m in mechs)
                # Publish only if this fetch still owns the shared context:
                # another session (or an invalidation) may have switched it
                # while the fetch was in flight. The compare and the assignment
                # run under the discovery lock, atomically with any context
                # switch, so a pause between them cannot let another session's
                # entry be overwritten on resume. The instance copy above is
                # always this session's own inventory either way.
                with _DISCOVERY_LOCK:
                    if _DISCOVERY_CONTEXT_TOKEN == token:
                        _MECHANISM_CACHE = self._mechanisms
                        _MECHANISM_ID_CACHE = self._mechanism_ids
        return self._mechanisms

    @property
    def discovery_epoch(self) -> int:
        """Opaque token for this session's discovery context.

        Same token for every session of the same module instance, generation
        and slot; different after an accepted reinitialization, on another
        slot, or for another module instance. Test-local caches keyed by this
        token (e.g. unsupported-curve decisions) must not carry a decision
        from one context into another.
        """
        return discovery_epoch_for(self.raw, self.slot_id)

    def has_mechanism(self, name: str) -> bool:
        """Check if a mechanism is supported by name (prefix-optional)."""
        return name in self.mechanisms

    def advertised_mechanism_id(self, mechanism: str | int) -> int | None:
        """Resolve *mechanism* to one advertised CKM id, else None.

        *mechanism* is a CKM int or a name (with or without the ``CKM_``
        prefix). Names resolve exactly as in :meth:`has_mechanism_flag`
        (standard constants first, then the vendor extension registry);
        ints -- zero included -- must be members of the advertised id set.
        Returns None for an unadvertised id, an unknown name, or a name with
        no known code point. Used by selectors that must query
        C_GetMechanismInfo for exactly one advertised mechanism.
        """
        if isinstance(mechanism, str):
            if not self.has_mechanism(mechanism):
                return None
            from pkcs11_check.raw import types_std
            from pkcs11_check.raw.extensions import lookup_mechanism_id

            name = mechanism if mechanism.startswith("CKM_") else "CKM_" + mechanism
            mech_int_opt = getattr(types_std, name, None)
            if mech_int_opt is None:
                # Vendor-registered name (e.g. --p11-vendor-mechanism): resolve via
                # the extension registry instead of the standard constants.
                mech_int_opt = lookup_mechanism_id(name)
            if mech_int_opt is None:
                return None
            return int(mech_int_opt)
        mech_int = int(mechanism)
        if self._mechanisms is None:
            _ = self.mechanisms  # populate the id set alongside names
        advertised = getattr(self, "_mechanism_ids", None)
        if advertised is not None and mech_int not in advertised:
            # Same advertisement check the str branch performs; a reverse
            # name lookup would wrongly exclude advertised vendor ids.
            return None
        return mech_int

    def has_mechanism_flag(self, mechanism: str | int, flag: int) -> bool:
        """True if C_GetMechanismInfo reports *flag* set for *mechanism*.

        *mechanism* is a CKM int or a name (with or without the ``CKM_`` prefix).
        Returns ``False`` when the mechanism is not advertised, the name is
        unknown, or the requested flag is unset. An advertised mechanism whose
        info query fails remains a provider finding. Result is memoized in
        ``_MECH_INFO_CACHE``.
        """
        if isinstance(mechanism, str):
            if not self.has_mechanism(mechanism):
                return False
            from pkcs11_check.raw import types_std
            from pkcs11_check.raw.extensions import lookup_mechanism_id

            name = mechanism if mechanism.startswith("CKM_") else "CKM_" + mechanism
            mech_int_opt = getattr(types_std, name, None)
            if mech_int_opt is None:
                # Vendor-registered name (e.g. --p11-vendor-mechanism): resolve via
                # the extension registry instead of the standard constants.
                mech_int_opt = lookup_mechanism_id(name)
            if mech_int_opt is None:
                return False
            mech_int = int(mech_int_opt)
        else:
            mech_int = int(mechanism)
            if self._mechanisms is None:
                _ = self.mechanisms  # populate the id set alongside names
            advertised = getattr(self, "_mechanism_ids", None)
            if advertised is not None and mech_int not in advertised:
                # Same advertisement check the str branch performs; a reverse
                # name lookup would wrongly exclude advertised vendor ids.
                return False

        key = (self.slot_id, mech_int)
        # Sync + snapshot under one lock hold, as in ``mechanisms``.
        token, cached_info = _sync_and_snapshot_mech_info(self.raw, self.slot_id, key)
        if cached_info is not None:
            return bool(cached_info["flags"] & flag)

        from pkcs11_check.raw.recipes import get_mechanism_info

        fetched = get_mechanism_info(self.raw, self.slot_id, mech_int)
        # Same owner binding as the mechanism list: never publish fetched
        # flags under a context another session switched to mid-fetch. The
        # compare+publish is atomic under the discovery lock, as there.
        with _DISCOVERY_LOCK:
            if _DISCOVERY_CONTEXT_TOKEN == token:
                _MECH_INFO_CACHE[key] = fetched
        return bool(fetched["flags"] & flag)

    def generate_random(self, bits: int) -> bytes:
        """Generate random bytes via C_GenerateRandom.

        Args:
            bits: Number of bits to generate. Must be a multiple of 8.

        Returns:
            bytes of length bits // 8.

        Raises:
            ValueError: *bits* is not a multiple of 8 (caller bug, rejected
                instead of silently truncated).
        """
        from pkcs11_check.raw.recipes import generate_random as _generate_random

        if bits % 8 != 0:
            raise ValueError(f"bits must be a multiple of 8, got {bits}")
        length = bits // 8
        data = _generate_random(self.raw, self.sh, length)
        if len(data) != length:
            from pkcs11_check import classification as _classification

            _classification.classify(
                "wrong_result",
                kind="metadata",
                label="C_GenerateRandom output length",
                operation="C_GenerateRandom",
                inherit_mechanism=False,
                summary=(
                    f"C_GenerateRandom returned {len(data)} bytes for a {length}-byte request"
                ),
                # Byte counts are measurements, not return codes: keep them in
                # detail so they are never rendered as CKR names.
                detail={"expected_bytes": length, "actual_bytes": len(data)},
            )
        return data

    def seed_random(self, seed: bytes, *, extra_ok: tuple[int, ...] = ()) -> int:
        """Seed the RNG via C_SeedRandom.  Returns the raw CK_RV."""
        from pkcs11_check.raw.recipes import seed_random as _seed_random

        return _seed_random(self.raw, self.sh, seed, extra_ok=extra_ok)


def _record_fixture_cleanup(
    operation: str,
    rv: int | None,
    *,
    fixture_name: str,
    outcome: str | None = None,
    error: str | None = None,
) -> None:
    """IN6a: structured fixture-cleanup observation via the IN7 channel.

    Recorded in memory only (IN6b durable journal deferred): process
    death any time before the drain/report write loses ALL undrained
    rows (a segfault in close also loses the successful logout row),
    so no crash-cleanup qualification claim may be made from IN6a alone.
    The plugin drain stamps phase/item_seq/owner on top.
    """
    from pkcs11_check.core.process_observation import record_process_observation

    record: dict[str, Any] = {
        "kind": "fixture_cleanup",
        "operation": operation,
        "fixture": fixture_name,
        "outcome": outcome if outcome is not None else ("ok" if rv == 0 else "error"),
    }
    if rv is not None:
        record["rv"] = rv
    if error is not None:
        record["error"] = error
    elif rv is None and record["outcome"] == "error":
        record["error"] = "no RV returned (swallowed raise)"
    record_process_observation(record)


def _teardown_session(raw: RawPKCS11, sh: int, logged_in: bool, *, fixture_name: str) -> None:
    """Logout (when logged in) + close, recording each exact outcome (IN6a)."""
    from pkcs11_check.core.crash_codes import ctypes_access_violation_code
    from pkcs11_check.raw.bootstrap import close_session_quietly, logout_quietly

    if logged_in:
        try:
            logout_rv = logout_quietly(raw, sh)
        except OSError as exc:
            if ctypes_access_violation_code(exc) is not None:
                _record_fixture_cleanup(
                    "logout",
                    None,
                    fixture_name=fixture_name,
                    outcome="crashed",
                    error=f"OSError: {exc}",
                )
            raise
        except Exception as exc:  # noqa: BLE001 - record exact, then propagate
            _record_fixture_cleanup(
                "logout",
                None,
                fixture_name=fixture_name,
                outcome="error",
                error=f"{type(exc).__name__}: {exc}",
            )
            raise
        _record_fixture_cleanup("logout", logout_rv, fixture_name=fixture_name)
    try:
        close_rv = close_session_quietly(raw, sh)
    except OSError as exc:
        if ctypes_access_violation_code(exc) is not None:
            _record_fixture_cleanup(
                "close_session",
                None,
                fixture_name=fixture_name,
                outcome="crashed",
                error=f"OSError: {exc}",
            )
        raise
    except Exception as exc:  # noqa: BLE001 - record exact, then propagate
        _record_fixture_cleanup(
            "close_session",
            None,
            fixture_name=fixture_name,
            outcome="error",
            error=f"{type(exc).__name__}: {exc}",
        )
        raise
    _record_fixture_cleanup("close_session", close_rv, fixture_name=fixture_name)


@pytest.fixture
def p11_raw_session(
    p11_module: P11Module,
    p11_config: P11TestConfig,
) -> Generator[RawSession]:
    """Open a raw PKCS#11 session.

    Yields RawSession with raw, session_handle, slot_id, and cached
    mechanism discovery. Handles login/logout.

    Note: this opens a separate session from p11_session. Both can coexist
    because PKCS#11 login is per-token, and login_user() accepts
    CKR_USER_ALREADY_LOGGED_IN.
    """
    yield from _raw_session_lifetime(p11_module, p11_config, public_only=False)


@pytest.fixture
def p11_public_raw_session(
    p11_module: P11Module, p11_config: P11TestConfig, request: pytest.FixtureRequest
) -> Generator[RawSession]:
    """Use the ordinary public fixture unless a dedicated Profile requests USER."""
    from pkcs11_check.core.characterization.profile_auth import profile_user_fixture_enabled

    if profile_user_fixture_enabled(request.config):
        from pkcs11_check.core.characterization.disposable_admission import config_admission
        from pkcs11_check.core.test_selection import get_testcases_root
        from pkcs11_check.testcases.characterization import probe_files

        root = get_testcases_root()
        case_file = request.node.path.resolve()
        if case_file.is_relative_to(root / "characterization") and case_file in probe_files(root):
            from pkcs11_check.testcases.characterization._profile_session import profile_ro_session

            with profile_ro_session(
                p11_module,
                p11_config,
                authenticated=True,
                disposable=config_admission(request.config) is not None,
                fixture_name="p11_public_raw_session",
                request=request,
            ) as session:
                yield session
            return
    yield from _raw_session_lifetime(p11_module, p11_config, public_only=True)


def _open_beside_the_file_session(
    p11_module: P11Module, p11_config: P11TestConfig, *, public_only: bool
) -> tuple[RawPKCS11, int, int, bool]:
    """A session for one test, also where the token allows no second one.

    The session that the test file shares may still be open. Only after CKR_SESSION_COUNT it
    is closed and the token asked once more; the next test that shares it opens a new one.
    """
    from pkcs11_check.raw.rv import CkrAssertionError
    from pkcs11_check.raw.types_std import CKR_SESSION_COUNT

    def open_it() -> tuple[RawPKCS11, int, int, bool]:
        if public_only:
            return _open_or_reinit(p11_module, p11_config, public_only=True)
        return _open_or_reinit(p11_module, p11_config)

    try:
        return open_it()
    except CkrAssertionError as exc:
        holder = _ModuleSessionHolder.current
        if exc.rv != int(CKR_SESSION_COUNT) or holder is None or not holder.make_room():
            raise
    return open_it()


def _raw_session_lifetime(
    p11_module: P11Module, p11_config: P11TestConfig, *, public_only: bool
) -> Generator[RawSession]:
    from pkcs11_check.raw.recipes import consume_session_reopen_request

    raw, sh, slot_id, logged_in = _open_beside_the_file_session(
        p11_module, p11_config, public_only=public_only
    )
    bootstrap_log = dict(raw.call_log)
    raw.reset_call_log()
    raw.reset_used_mechanisms()
    _apply_rv_trace(raw, p11_config)
    try:
        yield RawSession(raw, sh, slot_id, bootstrap_call_counts=bootstrap_log)
    finally:
        _end_own_rv_trace(raw, p11_config)
        name = "p11_public_raw_session" if public_only else "p11_raw_session"
        _teardown_session(raw, sh, logged_in, fixture_name=name)
        # Fresh function-scoped session: discard any reopen request a recipe
        # raised here so it cannot leak to a later shared-session handout.
        consume_session_reopen_request()


class _ModuleSessionHolder:
    """Holds a module-scoped PKCS#11 session with self-healing.

    The session is opened once per test module and reused across all tests
    in the module. Before each handout, the session is health-checked via
    C_GetSessionInfo. If a prior test closed the session or logged out the
    token, a fresh session is opened transparently for the next test.

    PKCS#11 spec note: C_*Init does NOT silently cancel a pending operation of
    the same class -- it returns CKR_OPERATION_ACTIVE. So a provider that fails
    to terminate an operation when the spec requires it (e.g. some modules
    leave a verify op active after C_Verify rejects a signature,
    violating "a call to C_Verify always terminates the active verification
    operation") would leave the shared session dirty. The single-shot recipes
    handle this reactively: ``_init_or_recover`` cancels the stale op and
    retries the init once if (and only if) a C_*Init returns
    CKR_OPERATION_ACTIVE, so one provider misbehavior cannot cascade onto
    sibling tests -- with zero extra round-trips on the clean path. Outright
    C_CloseSession / C_Logout / C_Finalize damage is detected by the health
    check below and triggers a reopen.
    """

    #: The holder of the test file that runs now.
    current: ClassVar[_ModuleSessionHolder | None] = None

    def __init__(self, p11_module: P11Module, p11_config: P11TestConfig) -> None:
        self._module = p11_module
        self._config = p11_config
        self._sh: int | None = None
        self._slot_id: int | None = None
        self._logged_in: bool = False
        self._bootstrap_log: dict[str, int] = {}
        self._reopen_count: int = 0
        #: Lives as long as the session: a new one is asked again.
        self.refused_imports: dict[tuple[Any, ...], tuple[int, int]] = {}
        self._health_check_required: bool = False
        self._health_check_count: int = 0
        self._health_check_duration_s: float = 0.0

    @property
    def raw(self) -> RawPKCS11:
        return self._module.raw

    @property
    def reopen_count(self) -> int:
        """Number of times the session was re-opened due to damage."""
        return self._reopen_count

    def require_health_check(self) -> None:
        """Force a health check before the next shared-session handout."""
        self._health_check_required = True

    def consume_health_metrics_delta(self) -> dict[str, int | float]:
        metrics = {
            "checks": self._health_check_count,
            "duration_s": self._health_check_duration_s,
        }
        self._health_check_count = 0
        self._health_check_duration_s = 0.0
        return metrics

    def get_session(self, *, skip_health_check: bool = False) -> tuple[int, int, dict[str, int]]:
        """Return (sh, slot_id, bootstrap_log); reopen if damaged or if a prior test
        left an unclearable active operation (see recipes._init_or_recover)."""
        from pkcs11_check.raw.recipes import consume_session_reopen_request

        # Consume the reopen request FIRST (unconditionally) so it is always
        # cleared -- a short-circuit on the health check must not leave a stale
        # request that triggers a spurious reopen on a later handout.
        reopen_requested = consume_session_reopen_request()
        if reopen_requested:
            self._reopen()
            self._health_check_required = False
        elif self._sh is None:
            self._reopen()
        elif self._health_check_required or not skip_health_check:
            if not self._is_healthy():
                self._reopen()
            self._health_check_required = False
        assert self._sh is not None and self._slot_id is not None
        return self._sh, self._slot_id, dict(self._bootstrap_log)

    def _is_healthy(self) -> bool:
        if self._sh is None:
            return False
        import ctypes

        from pkcs11_check.core.crash_codes import ctypes_access_violation_code
        from pkcs11_check.raw.types_std import CK_SESSION_INFO, CKR_OK

        info = CK_SESSION_INFO()
        start = time.monotonic()
        try:
            rv = self.raw.C_GetSessionInfo(self._sh, ctypes.byref(info))
        except (AttributeError, OSError, ctypes.ArgumentError) as exc:
            self._record_health_check(time.monotonic() - start)
            if ctypes_access_violation_code(exc) is not None:
                raise
            return False
        self._record_health_check(time.monotonic() - start)
        if rv != CKR_OK:
            return False
        if self._logged_in:
            # CKS_RO_PUBLIC_SESSION=0, CKS_RW_PUBLIC_SESSION=2 mean login was dropped.
            if int(info.state) in (0, 2):
                return False
        return True

    def _record_health_check(self, duration_s: float) -> None:
        self._health_check_count += 1
        self._health_check_duration_s += max(duration_s, 0.0)

    def _reopen(self) -> None:
        recover_general_error = self._sh is not None
        self._close()
        raw, sh, slot_id, logged_in = _open_or_reinit(
            self._module,
            self._config,
            recover_ambiguous_bootstrap_general_error=recover_general_error,
        )
        self._sh = sh
        self.refused_imports.clear()
        self._slot_id = slot_id
        self._logged_in = logged_in
        self._bootstrap_log = dict(raw.call_log)
        self._reopen_count += 1

    def _close(self) -> None:
        if self._sh is None:
            return
        _teardown_session(self.raw, self._sh, self._logged_in, fixture_name="module_session_holder")
        self._sh = None
        self._logged_in = False

    def close(self) -> None:
        self._close()

    def make_room(self) -> bool:
        """Close the session after the token refused a further one; False if none is open."""
        from pkcs11_check.testcases._further_session import READ_WRITE, check_session_count_refusal

        if self._sh is None or self._slot_id is None:
            return False
        check_session_count_refusal(self.raw, self._slot_id, flags=READ_WRITE)
        self._close()
        return True


@pytest.fixture(scope="module")
def _p11_module_session_holder(
    p11_module: P11Module,
    p11_config: P11TestConfig,
) -> Generator[_ModuleSessionHolder]:
    """Module-scoped holder; lifecycle bound to the test module."""
    holder = _ModuleSessionHolder(p11_module, p11_config)
    _ModuleSessionHolder.current = holder
    try:
        yield holder
    finally:
        _ModuleSessionHolder.current = None
        holder.close()


@pytest.fixture
def p11_module_session(
    _p11_module_session_holder: _ModuleSessionHolder, p11_config: P11TestConfig
) -> Generator[RawSession]:
    """Module-scoped PKCS#11 session with per-test counter reset.

    Open + login happens ONCE per test module (file). All tests in the
    module share the same session handle and logged-in token state.
    Per-test call_log and used_mechanisms are reset so coverage tracking
    stays accurate.

    Before each test, the session is health-checked via C_GetSessionInfo.
    If a prior test closed the session or logged out the token, the next
    test transparently receives a fresh session+login.

    Use this for read-only verification tests (Wycheproof, ACVP vectors)
    where each test independently imports key material and runs one
    crypto operation. DO NOT use for tests that test session lifecycle,
    login/logout/PIN behavior, or require a freshly-opened session per
    invocation -- use ``p11_raw_session`` (function-scoped) for those.

    Performance: avoids the per-test C_OpenSession + C_Login overhead,
    which can be tens of milliseconds per login on modules with PBKDF2-based
    PIN derivation or RPC-backed transports. For a 28,915-test file that adds
    up to tens of minutes of pure login overhead.
    """
    holder, test = _p11_module_session_holder, Running.test
    assert test is not None
    fast_reuse = test.get_closest_marker("module_session_fast") is not None
    sh, slot_id, bootstrap_log = holder.get_session(skip_health_check=fast_reuse)
    health_metrics = holder.consume_health_metrics_delta()
    raw = holder.raw
    raw.reset_call_log()
    raw.reset_used_mechanisms()
    _apply_rv_trace(raw, p11_config)
    session = RawSession(
        raw,
        sh,
        slot_id,
        bootstrap_call_counts=bootstrap_log,
        module_session_health_metrics=health_metrics,
        refused_imports=holder.refused_imports,
    )

    def reopen() -> None:
        from pkcs11_check.raw.recipes import request_session_reopen

        request_session_reopen()
        session.sh, session.slot_id, _ = holder.get_session()

    session.reopen = reopen
    try:
        yield session
    finally:
        _end_own_rv_trace(raw, p11_config)
        if fast_reuse and getattr(test, MODULE_SESSION_CALL_FAILED_ATTR, False):
            holder.require_health_check()
