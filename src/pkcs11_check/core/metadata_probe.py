"""Crash-isolated PKCS#11 library metadata (C_GetInfo) for results provenance.

The metadata child loads the module and reads ``CK_INFO`` in a short-lived
helper process: a hostile module must never take the CLI down with it, and
the run must proceed (module-reported keys absent) when the child dies.
This child is NOT the mandatory preflight gate -- it runs after the census,
only on the main path, and its failure never fails the run.

Counter bucketing (plan risk flag, settled here): the child's provider
calls -- the loader traffic plus the single ``C_GetInfo`` -- count under
the existing ``module_init`` harness bucket child-side (``load_module``
already counts there, so metadata traffic joins the loader bucket instead
of inventing one; ``counted_bucket`` rejects anything outside the four
harness buckets). The parent retains the evidence through the existing
preflight machinery (unit ``metadata``, role ``preflight``), which
re-buckets everything to ``preflight`` in the synth record.

Parent controls: a parent-enforced deadline, then kill, then a bounded
post-kill wait -- then ABANDON (never an indefinite wait: an unkillable
child must not hang the suite). The child's output file is read only when
it is a regular file within a byte budget.
"""

from __future__ import annotations

import argparse
import json
import stat
import subprocess
import sys
from ctypes import byref
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pkcs11_check.core._durability_io import write_sidecar_atomic
from pkcs11_check.core.call_counters import (
    CounterPersistenceError,
    counted_bucket,
    flush_counters,
)
from pkcs11_check.core.crash_codes import crash_detail_name, is_crash_returncode
from pkcs11_check.core.loader import load_module
from pkcs11_check.core.preflight import (
    COUNTER_PERSISTENCE_REASON,
    PreflightCounters,
    append_preflight_evidence,
    collect_preflight_counters,
    preflight_child_env,
    retain_child_snapshot,
)
from pkcs11_check.core.probe_cleanup import (
    ProbeLifetime,
    checkpoint_id_for_child,
    pending_cleanup,
    read_pending_checkpoint,
    with_cleanup,
)
from pkcs11_check.core.process_observation import build_process_observation
from pkcs11_check.raw.types_std import CK_INFO, CKR_OK

#: Registry/sidecar unit key for metadata children (distinct from the CLI
#: census ``preflight`` and recovery ``recovery`` units so no two probes
#: ever share an identity).
METADATA_UNIT = "metadata"

#: Role tag carried by metadata-phase process observations.
METADATA_PHASE = "metadata"

#: Parent-enforced deadline for the metadata child. Shorter than the census
#: gate's up-to-60s band: this child performs load + one call, not a full
#: enumeration.
METADATA_CHILD_TIMEOUT_SECONDS = 30

#: Bounded post-kill wait before the parent abandons an unkillable child.
METADATA_POST_KILL_WAIT_SECONDS = 5

#: Largest metadata-child output the parent will read (the payload is < 1 KiB).
METADATA_OUTPUT_BUDGET_BYTES = 1 << 20

#: Raw payload keys a successful child must carry (hex strings + versions).
_INFO_KEYS = ("manufacturer_id", "library_description", "cryptoki_version", "library_version")

_CKR_OK_INT = int(CKR_OK)

#: Attempt sequence for env-resolved metadata children (attempt 0 is
#: reserved for the CLI census). Children run sequentially from the CLI,
#: so a process-global counter suffices; tests reset it explicitly.
_metadata_attempt = 0


def _next_metadata_attempt() -> int:
    """Return the next metadata-child attempt number (1-based; 0 is the census)."""
    global _metadata_attempt
    _metadata_attempt += 1
    return _metadata_attempt


def reset_metadata_attempts_for_tests() -> None:
    """Reset the metadata-child attempt sequence (tests only)."""
    global _metadata_attempt
    _metadata_attempt = 0


def engaged_metadata_counters() -> PreflightCounters | None:
    """Resolve counter engagement from the CLI-seeded environment, else None.

    Mirrors the recovery probe: counters dir + run id + evidence path with
    the ``metadata`` unit and the next attempt. ``None`` (doctor-style
    direct use) keeps the child uncounted; metadata collection works either
    way. The attempt burns even when disengaged (gaps are harmless).
    """
    return PreflightCounters.resolve_from_env(unit=METADATA_UNIT, attempt=_next_metadata_attempt())


def collect_library_info(
    module_path: str | Path, *, interface: str = "auto", lifetime: ProbeLifetime | None = None
) -> dict[str, Any]:
    """Load the module and read ``CK_INFO``; return the raw child payload.

    Runs in the metadata child (and in-process in tests). The ``C_GetInfo``
    counts under the ``module_init`` harness bucket alongside the loader
    traffic. CK strings ride as hex (JSON cannot carry bytes); the parent
    sanitizes them. A clean non-OK refusal returns a ``non_ok`` payload;
    load/query failures return an ``error`` payload (``module_unloadable``
    only when the load itself failed -- the module may be fine while a
    later step is at fault); counter-persistence failures keep their own
    harness reason, mirroring the census probe.
    """
    try:
        p11 = load_module(Path(module_path), interface=interface)
        if lifetime is not None:
            lifetime.module = p11
    except CounterPersistenceError as exc:
        return {
            "status": "error",
            "error": f"call-counter persistence failed: {exc}",
            "reason": COUNTER_PERSISTENCE_REASON,
        }
    except ValueError as exc:
        # A bad interface string is a caller fault, never module blame.
        return {"status": "error", "error": f"{type(exc).__name__}: {exc}"}
    except Exception as exc:  # noqa: BLE001 -- provider failures are payloads, not crashes
        return {
            "status": "error",
            "error": f"{type(exc).__name__}: {exc}",
            "reason": "module_unloadable",
        }
    try:
        info = CK_INFO()
        with counted_bucket("module_init"):
            rv = int(p11.raw.C_GetInfo(byref(info)))
    except CounterPersistenceError as exc:
        return {
            "status": "error",
            "error": f"call-counter persistence failed: {exc}",
            "reason": COUNTER_PERSISTENCE_REASON,
        }
    except Exception as exc:  # noqa: BLE001 -- provider failures are payloads, not crashes
        return {
            "status": "error",
            "error": f"{type(exc).__name__}: {exc}",
            "reason": "c_get_info_failed",
        }
    if rv != _CKR_OK_INT:
        return {"status": "non_ok", "rv": rv}
    return {
        "status": "ok",
        "rv": rv,
        "manufacturer_id": bytes(info.manufacturerID).hex(),
        "library_description": bytes(info.libraryDescription).hex(),
        "cryptoki_version": {
            "major": int(info.cryptokiVersion.major),
            "minor": int(info.cryptokiVersion.minor),
        },
        "library_version": {
            "major": int(info.libraryVersion.major),
            "minor": int(info.libraryVersion.minor),
        },
    }


@dataclass(frozen=True)
class MetadataResult:
    """One metadata-child outcome: the info payload or phase-attributed evidence."""

    status: str  # ok | non_ok | error | timeout | crashed
    info: dict[str, Any] | None = None
    rv: int | None = None
    error: str | None = None
    observation: dict[str, Any] | None = None
    abandoned: bool = False
    # Machine reason for status="error": the child's reason verbatim, or the
    # parent's diagnosis for anomalies it detected itself (output unusable,
    # exit without output, nonzero exit). The CLI warns on every error
    # reason except the census-owned load/query pair (CX7a).
    reason: str | None = None
    helper_cleanup: dict[str, Any] | None = None


class _OutputError(ValueError):
    """The child's output file cannot be trusted (budget/type/parse/shape)."""


def _read_child_output(output_path: Path) -> dict[str, Any]:
    """Read the child's JSON output: regular file + byte budget + object shape.

    The budget is enforced twice: the stat size rejects the obvious case,
    and the bounded read below closes the stat-to-read race (a swapped-in
    huge file cannot exhaust memory).
    """
    try:
        st = output_path.stat()
    except OSError as exc:
        raise _OutputError(f"cannot stat metadata output: {exc}") from exc
    if not stat.S_ISREG(st.st_mode):
        raise _OutputError("metadata output is not a regular file")
    if st.st_size > METADATA_OUTPUT_BUDGET_BYTES:
        raise _OutputError(
            f"metadata output exceeds the {METADATA_OUTPUT_BUDGET_BYTES}-byte budget"
        )
    try:
        with output_path.open("rb") as handle:
            raw = handle.read(METADATA_OUTPUT_BUDGET_BYTES + 1)
    except OSError as exc:
        raise _OutputError(f"cannot read metadata output: {exc}") from exc
    if len(raw) > METADATA_OUTPUT_BUDGET_BYTES:
        raise _OutputError(
            f"metadata output exceeds the {METADATA_OUTPUT_BUDGET_BYTES}-byte budget"
        )
    try:
        text = raw.decode("utf-8")
    except ValueError as exc:
        raise _OutputError(f"cannot read metadata output: {exc}") from exc
    try:
        data = json.loads(text)
    except ValueError as exc:
        raise _OutputError(f"metadata output is not valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise _OutputError("metadata output is not an object")
    return data


def _kill_and_reap(process: Any, post_kill_wait: float) -> tuple[int | None, bool]:
    """Kill the child and wait bounded; return (returncode, abandoned).

    ``abandoned`` is True only when the child survived kill + the bounded
    wait (D-state / unkillable): the caller must proceed without reaping it.
    """
    try:
        process.kill()
    except OSError:
        pass
    try:
        return process.wait(timeout=post_kill_wait), False
    except subprocess.TimeoutExpired:
        return None, True


def run_metadata_child(
    module: Path,
    *,
    interface: str = "auto",
    timeout: float = METADATA_CHILD_TIMEOUT_SECONDS,
    post_kill_wait: float = METADATA_POST_KILL_WAIT_SECONDS,
    output_path: Path,
    counters: PreflightCounters | None = None,
) -> MetadataResult:
    """Collect ``CK_INFO`` in a bounded helper process.

    Parent-enforced ``timeout``, then kill, then a bounded ``post_kill_wait``
    -- then ABANDON (never an indefinite wait). Counter retention mirrors
    the census gate (warn-only, never raises, never alters the result).
    ``OSError`` from an unlaunchable child propagates (the CLI caller warns
    and proceeds); ``KeyboardInterrupt`` kills the child, then re-raises.
    """
    cmd = [
        sys.executable,
        "-m",
        "pkcs11_check.core.metadata_probe",
        "--module",
        str(module),
        "--interface",
        interface,
        "--output",
        str(output_path),
    ]
    env = preflight_child_env(counters)
    checkpoint_id = checkpoint_id_for_child(env)
    process = subprocess.Popen(cmd, env=env)
    raw_pid = getattr(process, "pid", None)
    child_pid = raw_pid if isinstance(raw_pid, int) else None
    observed_exit = False

    def _retain(
        status: str, reason: str | None, *, returncode: int | None, timed_out: bool
    ) -> None:
        if counters is None:
            return
        retain_child_snapshot(
            f"metadata counter evidence for {counters.unit}",
            lambda: collect_preflight_counters(
                counters,
                child_pid=child_pid,
                returncode=returncode,
                timed_out=timed_out,
                manifest_status=status,
                manifest_reason=reason,
            ),
            lambda records: append_preflight_evidence(counters.evidence_path, records),
            exit_observed=observed_exit,
        )

    def _interrupted_fields() -> dict[str, Any]:
        if not observed_exit:
            return {}
        pending = read_pending_checkpoint(output_path, checkpoint_id)
        if pending is None:
            return {}
        rv = pending.get("rv")
        return {
            "rv": rv if type(rv) is int else None,
            "info": {k: pending[k] for k in _INFO_KEYS}
            if all(k in pending for k in _INFO_KEYS)
            else None,
            "helper_cleanup": pending["helper_cleanup"],
            "reason": "helper_finalize_interrupted",
        }

    try:
        try:
            returncode = process.wait(timeout=timeout)
            observed_exit = True
        except subprocess.TimeoutExpired:
            killed_rc, abandoned = _kill_and_reap(process, post_kill_wait)
            observed_exit = not abandoned
            observation = build_process_observation(
                str(module), METADATA_PHASE, 0, killed_rc, timed_out=True
            )
            details = _interrupted_fields()
            _retain("timeout", details.get("reason"), returncode=killed_rc, timed_out=True)
            return MetadataResult(
                status="timeout", observation=dict(observation), abandoned=abandoned, **details
            )
    except BaseException:
        try:
            _, reap_abandoned = _kill_and_reap(process, post_kill_wait)
            observed_exit = not reap_abandoned
        except BaseException:
            pass
        _retain("aborted", None, returncode=None, timed_out=False)
        raise

    if returncode == 0 and output_path.exists():
        try:
            data = _read_child_output(output_path)
        except _OutputError as exc:
            # Exit-0 collection cannot prove never-entered, so it stays
            # loud even though the output itself is unusable.
            _retain("error", None, returncode=returncode, timed_out=False)
            return MetadataResult(status="error", error=str(exc), reason="metadata_output_unusable")
        child_status = data.get("status")
        helper = data.get("helper_cleanup")
        helper = (
            {k: v for k, v in helper.items() if k != "checkpoint_id"}
            if isinstance(helper, dict)
            else None
        )
        if child_status == "ok":
            try:
                info = {key: data[key] for key in _INFO_KEYS}
            except KeyError as exc:
                _retain("error", None, returncode=returncode, timed_out=False)
                return MetadataResult(
                    status="error",
                    error=f"metadata output lacks {exc}",
                    reason="metadata_output_unusable",
                )
            rv = data.get("rv")
            _retain("ok", None, returncode=returncode, timed_out=False)
            ok_rv = rv if isinstance(rv, int) and not isinstance(rv, bool) else None
            return MetadataResult(status="ok", info=info, rv=ok_rv, helper_cleanup=helper)
        if child_status == "non_ok":
            rv = data.get("rv")
            if not isinstance(rv, int) or isinstance(rv, bool):
                _retain("error", None, returncode=returncode, timed_out=False)
                return MetadataResult(
                    status="error",
                    error="metadata non_ok lacks an int rv",
                    reason="metadata_output_unusable",
                )
            _retain("error", "c_get_info_non_ok", returncode=returncode, timed_out=False)
            return MetadataResult(status="non_ok", rv=rv, helper_cleanup=helper)
        if child_status == "error":
            reason = data.get("reason")
            _retain(
                "error",
                reason if isinstance(reason, str) else None,
                returncode=returncode,
                timed_out=False,
            )
            error = data.get("error")
            rv = data.get("rv")
            return MetadataResult(
                status="error",
                rv=rv if helper and type(rv) is int else None,
                error=error if isinstance(error, str) else "metadata child reported an error",
                reason=reason if isinstance(reason, str) else None,
                info={k: data[k] for k in _INFO_KEYS}
                if helper and all(k in data for k in _INFO_KEYS)
                else None,
                helper_cleanup=helper,
            )
        _retain("error", None, returncode=returncode, timed_out=False)
        return MetadataResult(
            status="error",
            error=f"unknown metadata status {child_status!r}",
            reason="metadata_output_unusable",
        )

    if returncode == 0:
        # Clean exit, no output: the child lied (or the file vanished).
        _retain("error", None, returncode=returncode, timed_out=False)
        return MetadataResult(
            status="error",
            error="metadata child exited 0 without output",
            reason="metadata_child_exit_without_output",
        )

    if is_crash_returncode(returncode):
        details = _interrupted_fields()
        _retain("crashed", details.get("reason"), returncode=returncode, timed_out=False)
        return MetadataResult(
            status="crashed",
            error=f"metadata child crashed ({crash_detail_name(returncode)})",
            observation=dict(build_process_observation(str(module), METADATA_PHASE, 0, returncode)),
            **details,
        )
    details = _interrupted_fields()
    _retain("error", details.get("reason"), returncode=returncode, timed_out=False)
    return MetadataResult(
        status="error",
        error=f"metadata child exited with code {returncode}",
        **({"reason": "metadata_child_exit_nonzero"} | details),
    )


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Write a PKCS#11 library-info payload")
    parser.add_argument("--module", required=True)
    parser.add_argument("--interface", default="auto")
    parser.add_argument("--output", required=True)
    return parser.parse_args()


def main() -> None:
    """CLI entry point for the helper subprocess."""
    args = _parse_args()
    output_path = Path(args.output)
    lifetime = ProbeLifetime()
    try:
        payload = collect_library_info(
            Path(args.module), interface=args.interface, lifetime=lifetime
        )
        output_path.parent.mkdir(parents=True, exist_ok=True)
        if lifetime.owns_initialization:
            write_sidecar_atomic(output_path, with_cleanup(payload, pending_cleanup()))
    finally:
        cleanup = lifetime.finish()
    if cleanup is not None:
        payload = with_cleanup(payload, cleanup)
    try:
        flush_counters()
    except CounterPersistenceError as exc:
        # Do not certify an undercounted read, but retain the observed fields.
        payload.update(
            status="error",
            error=f"call-counter persistence failed: {exc}",
            reason=COUNTER_PERSISTENCE_REASON,
        )
    write_sidecar_atomic(output_path, payload)


if __name__ == "__main__":
    main()
