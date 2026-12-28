"""Crashing-daemon recovery policy (roadmap #2 / GH issue #5).

External-first, liveness-gated recovery for a daemon-backed PKCS#11 provider whose daemon crashes
mid-suite. The framework does NOT restart the service (that is the operator's / supervisor's job);
it detects the death via a fresh-subprocess liveness probe, records the crash finding, waits (or
invokes an opt-in no-shell command) for the daemon to return, supersedes the cascade of false
failures, and resumes or aborts honestly.

This module is the POLICY, deliberately isolated from the runner loop and unit-testable via
injected ``probe``/``recover`` callables. See the spec
``docs/superpowers/specs/2026-07-16-crashing-daemon-recovery-design.md`` (rev. 3) and the plan
``docs/superpowers/plans/2026-07-17-crashing-daemon-recovery.md``.
"""

from __future__ import annotations

import os
import shlex
import subprocess
import tempfile
from collections.abc import Callable
from contextlib import suppress
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Literal

from pkcs11_check.core.operator_command import without_secrets
from pkcs11_check.core.preflight import (
    PreflightCounters,
    run_preflight_subprocess,
)
from pkcs11_check.core.time_factor import stretched

RecoveryMode = Literal["off", "wait", "cmd"]

#: Registry/sidecar unit key for recovery liveness probes (distinct from the
#: CLI census ``preflight`` unit so the two never share an identity).
RECOVERY_UNIT = "recovery"

#: Attempt sequence for env-resolved recovery probes (attempt 0 is reserved
#: for the CLI census). Probes run sequentially from the controller, so a
#: process-global counter suffices; tests reset it explicitly.
_recovery_probe_attempt = 0


def reset_probe_attempts_for_tests() -> None:
    """Reset the recovery-probe attempt sequence (tests only)."""
    global _recovery_probe_attempt
    _recovery_probe_attempt = 0


# Unit outcomes that count as a failure for streak/suspicion purposes. A "passed" unit proves
# the provider is live and breaks the streak; anything else neutral (skips) is left untouched.
_FAILURE_STATUSES = frozenset({"failed", "crashed", "error", "timeout"})


class Liveness(Enum):
    """A probe's answer to "is the provider live": proven alive, proven dead, or unknown.

    UNKNOWN is an unconfirmed child exit (``preflight_unreaped``): the probe
    was killed but never reaped, so nobody observed whether the provider
    answered. It is also a probe that could not start, as on a full disk.
    Unknown authorizes neither a death declaration nor a recovery
    confirmation (S128 policy 3, tier-2 R2).
    """

    ALIVE = "alive"
    DEAD = "dead"
    UNKNOWN = "unknown"


def _next_recovery_attempt() -> int:
    """Return the next recovery-probe attempt number (1-based; 0 is the census)."""
    global _recovery_probe_attempt
    _recovery_probe_attempt += 1
    return _recovery_probe_attempt


def probe_provider_liveness_detailed(
    module: Path,
    *,
    interface: str,
    slot: int,
    timeout: int,
    counters: PreflightCounters | None = None,
) -> Liveness:
    """Probe provider liveness in a fresh subprocess; answer ALIVE/DEAD/UNKNOWN.

    ALIVE iff the manifest status is ``"ok"`` (observed liveness -- the only
    answer that permits a recovery confirmation). UNKNOWN iff the child exit
    was never observed (``preflight_unreaped``). Anything else, including any
    exception (a module that cannot even be loaded), is DEAD. Running in a
    subprocess is deliberate: a probe against a crashing provider must not
    take the runner down with it.

    Counter engagement: an explicit ``counters`` wins; otherwise the probe
    resolves from the environment (counters dir + run id + evidence path,
    unit ``recovery``, next attempt) and stays uncounted when any key is
    absent. The file runner passes nothing, so in-run probes engage
    automatically under the CLI-seeded environment.

    NOTE: this is reachability-only. The spec's optional crypto-liveness step (a capability-gated
    ``C_GenerateRandom`` to catch a "reachable but crypto-dead" daemon) is deferred: doing it
    in-process would add a crypto crash surface to the recovery probe itself, and doing it in the
    subprocess is a separate preflight change. The residual (a daemon whose RPC front-end answers
    but whose crypto backend died) records real per-op results verbatim -- recorded, never hidden.
    """
    engaged = counters
    if engaged is None:
        engaged = PreflightCounters.resolve_from_env(
            unit=RECOVERY_UNIT, attempt=_next_recovery_attempt()
        )
    try:
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as fh:
            output_path = Path(fh.name)
    except OSError:
        return Liveness.UNKNOWN  # nobody asked the provider
    try:
        manifest = run_preflight_subprocess(
            module,
            interface=interface,
            slot=slot,
            timeout=timeout,
            output_path=output_path,
            counters=engaged,
        )
    except (OSError, ValueError):
        return Liveness.DEAD
    finally:
        with suppress(OSError):
            output_path.unlink()
    if getattr(manifest, "reason", None) == "preflight_unreaped":
        return Liveness.UNKNOWN
    if getattr(manifest, "status", None) == "ok":
        return Liveness.ALIVE
    return Liveness.DEAD


def probe_provider_liveness(
    module: Path,
    *,
    interface: str,
    slot: int,
    timeout: int,
    counters: PreflightCounters | None = None,
) -> bool:
    """Return True iff the provider is not proven dead (the death question).

    An unconfirmed child exit (``preflight_unreaped``) proves neither
    liveness nor death, so it reads as not-dead: recovery requires proven
    death, and must never restart a provider -- or authorize another
    attempt -- on the basis of an exit nobody observed (S128 policy 3).
    The unit's own failures stay recorded verbatim; only the death
    declaration is withheld. Recovery CONFIRMATION needs observed liveness
    instead: see ``probe_provider_liveness_detailed``.
    """
    return (
        probe_provider_liveness_detailed(
            module,
            interface=interface,
            slot=slot,
            timeout=timeout,
            counters=counters,
        )
        is not Liveness.DEAD
    )


def run_recover_cmd(argv: list[str], *, timeout: float) -> bool:
    """Run the operator recovery command as an argv list, NEVER via a shell.

    ``shell=False`` and no metacharacter interpretation, so provider-controlled output can never
    inject. Returns True iff the command exits 0. Any failure to launch, non-zero exit, or timeout
    returns False (the caller counts it as a failed recovery attempt).
    """
    try:
        completed = subprocess.run(
            argv, shell=False, timeout=timeout, check=False, env=without_secrets(os.environ)
        )
    except (OSError, subprocess.TimeoutExpired, subprocess.SubprocessError):
        return False
    return completed.returncode == 0


@dataclass(frozen=True)
class RecoveryConfig:
    """Immutable recovery policy configuration (built from CLI/env/TOML; see to_recovery_config)."""

    mode: RecoveryMode
    recover_cmd: list[str] | None
    wait_s: float
    max_attempts: int
    max_total: int
    hint_rvs: frozenset[str]
    consecutive_threshold: int
    quarantine_after: int
    cmd_timeout_s: float
    probe_timeout_s: float


def build_recovery_config(
    *,
    mode: str = "off",
    recover_cmd: str | None = None,
    wait_s: float = 5.0,
    max_attempts: int = 12,
    max_total: int = 20,
    hint_rv: str = "CKR_DEVICE_REMOVED",
    consecutive_threshold: int = 3,
    quarantine_after: int = 2,
    cmd_timeout_s: float = 30.0,
    probe_timeout_s: float = 30.0,
) -> RecoveryConfig:
    """Build a RecoveryConfig from raw CLI/env values (defaults sized for a real supervisor).

    ``recover_cmd`` is tokenized with ``shlex.split`` (tokenize only, never shell-executed).
    Providing ``--recover-cmd`` with ``mode`` left ``"off"`` implies ``"cmd"``; ``mode == "cmd"``
    without a command is a configuration error. ``wait_s`` * ``max_attempts`` (~60s by default)
    is how long ``wait`` mode waits for the external supervisor before aborting -- it must exceed
    the supervisor's worst-case restart+backoff window.
    """
    cmd_list = shlex.split(recover_cmd) if recover_cmd else None
    effective_mode: RecoveryMode
    if mode == "off" and cmd_list:
        effective_mode = "cmd"  # --recover-cmd alone implies cmd
    elif mode in ("off", "wait", "cmd"):
        effective_mode = mode  # type: ignore[assignment]
    else:
        raise ValueError(f"invalid recover-mode {mode!r} (expected off|wait|cmd)")
    if effective_mode == "cmd" and not cmd_list:
        raise ValueError("recover-mode 'cmd' requires --recover-cmd")
    hint_rvs = frozenset(h.strip() for h in hint_rv.split(",") if h.strip())
    return RecoveryConfig(
        mode=effective_mode,
        recover_cmd=cmd_list,
        wait_s=stretched(wait_s),
        max_attempts=max_attempts,
        max_total=max_total,
        hint_rvs=hint_rvs,
        consecutive_threshold=consecutive_threshold,
        quarantine_after=quarantine_after,
        cmd_timeout_s=stretched(cmd_timeout_s),
        probe_timeout_s=stretched(probe_timeout_s),
    )


class RecoveryOutcome(Enum):
    """What the runner should do with the current unit after an assessment."""

    CONTINUE = "continue"
    RECOVERED_RETRY = "recovered_retry"
    QUARANTINE = "quarantine"
    ABORT = "abort"


@dataclass
class RecoveryAssessment:
    """The controller's verdict for one unit: outcome + any units to re-queue + records to emit."""

    outcome: RecoveryOutcome
    requeue_units: list[str] = field(default_factory=list)
    records: list[dict[str, Any]] = field(default_factory=list)


class RecoveryController:
    """Stateful across the run: current failure streak, per-unit recovery counts, total recoveries.

    ``assess`` is called once per completed unit. ``probe`` returns True iff the provider is live;
    ``recover`` performs one recovery cycle (wait-only in ``wait`` mode, or run the command then
    wait in ``cmd`` mode) and returns whether it ran without error. Inert when ``config.mode`` is
    ``"off"``: ``assess`` returns CONTINUE without ever probing.

    ``confirm`` (optional) answers the post-restart question with observed
    liveness: only ALIVE permits a RECOVERED verdict; UNKNOWN aborts the
    episode honestly instead of requeueing on an unobserved exit (S128
    policy 3, tier-2 R2). Defaults to deriving ALIVE/DEAD from ``probe``
    (no UNKNOWN), so probe-only tests keep their exact behavior.
    """

    def __init__(
        self,
        config: RecoveryConfig,
        *,
        probe: Callable[[], bool],
        recover: Callable[[], bool],
        confirm: Callable[[], Liveness] | None = None,
    ) -> None:
        self.config = config
        self._probe = probe
        self._recover = recover
        self._confirm = confirm
        self._streak: list[str] = []
        self._recover_counts: dict[str, int] = {}
        self._total = 0

    def _event_record(self, trigger_unit: str) -> dict[str, Any]:
        """The immutable synthetic finding emitted on each confirmed daemon death.

        Standalone record (its own synthetic identity) carrying the streak as candidate causes.
        Never written over a unit's records, so it always survives the re-queue.
        """
        return {
            "reason": "crash",
            "kind": "lifecycle",
            "label": "provider became unreachable (liveness probe failed)",
            "trigger_unit": trigger_unit,
            "streak": list(self._streak),
        }

    def _unconfirmed_detail(self) -> dict[str, Any]:
        """The honest diagnostic for a recovery whose liveness was never observed.

        Nested under the single crash finding (never a second record: one
        daemon death is exactly one synthetic crash). Mode-neutral -- the
        controller cannot know whether the injected recover step restarted
        anything (wait mode only sleeps), so the label claims only what was
        observed: the attempt ran, the confirmation probe's exit never did.
        """
        return {
            "reason": "recovery_unconfirmed",
            "label": (
                "liveness remained unconfirmed after the recovery attempt "
                "(probe child never reaped); stopping rather than "
                "retrying blind"
            ),
        }

    def assess(
        self, unit: str, unit_status: str, unit_hint_rvs: frozenset[str]
    ) -> RecoveryAssessment:
        """Assess one completed unit and decide the recovery action (see module docstring).

        Two-stage, liveness-gated: a cheap suspicion hint decides WHEN to run the fresh-subprocess
        probe; only a failing probe (provider actually unreachable) ever recovers. A passing probe
        records the unit's result normally and resets the consecutive-failure counter.
        """
        cfg = self.config
        if cfg.mode == "off":
            return RecoveryAssessment(RecoveryOutcome.CONTINUE)

        if unit_status not in _FAILURE_STATUSES:
            if unit_status == "passed":
                self._streak.clear()  # a real pass proves liveness; break the streak
            return RecoveryAssessment(RecoveryOutcome.CONTINUE)

        # A failing / crashing unit: extend the streak, then decide whether to probe.
        self._streak.append(unit)
        suspicious = (
            bool(unit_hint_rvs & cfg.hint_rvs)
            or len(self._streak) >= cfg.consecutive_threshold
            or unit_status == "crashed"
        )
        if not suspicious:
            return RecoveryAssessment(RecoveryOutcome.CONTINUE)

        if self._probe():
            # Provider is alive: the failures are real (never masked); reset the counter so a
            # legitimately-failing provider does not re-probe on every subsequent failure.
            self._streak.clear()
            return RecoveryAssessment(RecoveryOutcome.CONTINUE)

        # Provider is down. Record the immutable crash finding FIRST, then recover.
        event = self._event_record(unit)
        self._total += 1
        if self._total > cfg.max_total:
            return RecoveryAssessment(RecoveryOutcome.ABORT, records=[event])

        recovered = False
        for _ in range(cfg.max_attempts):
            self._recover()
            if self._confirm is None:
                confirmed = Liveness.ALIVE if self._probe() else Liveness.DEAD
            else:
                confirmed = self._confirm()
            if confirmed is Liveness.ALIVE:
                recovered = True
                break
            if confirmed is Liveness.UNKNOWN:
                # The recovery step ran (on proven death), but nobody
                # observed the provider come back: no further restarts,
                # no requeue -- abort with the single crash finding
                # carrying the unconfirmed diagnostic (tier-2 R3).
                event["recovery"] = self._unconfirmed_detail()
                return RecoveryAssessment(RecoveryOutcome.ABORT, records=[event])
        if not recovered:
            return RecoveryAssessment(RecoveryOutcome.ABORT, records=[event])

        self._recover_counts[unit] = self._recover_counts.get(unit, 0) + 1
        if self._recover_counts[unit] >= cfg.quarantine_after:
            # This unit reproducibly kills the daemon -> confirmed finding + quarantine.
            self._streak.clear()
            return RecoveryAssessment(RecoveryOutcome.QUARANTINE, records=[event])

        requeue = list(self._streak)
        self._streak.clear()
        return RecoveryAssessment(
            RecoveryOutcome.RECOVERED_RETRY, requeue_units=requeue, records=[event]
        )
