"""Collection-safe PKCS#11 capability probing via a helper subprocess.

Counter accounting (rc2 Task 4): the census probe (``test`` CLI) and the
recovery liveness probes count their provider calls through the standard
``_call`` choke point into durability sidecars (role ``preflight``); the
parent collects each child into synthesized ``preflight``-bucket session
records (or gap-only partials + identity-bearing losses) appended to a
retained counter-only JSONL evidence file. ``doctor`` and the pytest-plugin
manifest re-probe never engage: their children inherit a scrubbed env, so a
stray caller ``PKCS11_CHECK_COUNTERS_DIR`` cannot leak registrations into
a run they do not belong to (the ``test`` CLI drops such a value outright
and allocates its own run-owned dir instead).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import threading
import warnings
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path
from typing import Any

from pkcs11_check.core import module_end
from pkcs11_check.core._counters_durability import (
    COUNTERS_ATTEMPT_ENV,
    COUNTERS_DIR_ENV,
    COUNTERS_ROLE_ENV,
    COUNTERS_UNIT_ENV,
    JOURNAL_SUFFIX,
    PROBE_ATTEMPT_ENV,
    PROBE_ISOLATION_ENV,
    PROBE_PARENT_ENV,
    PROBE_ROLE_ENV,
    PROBE_RUN_ENV,
    PROBE_SEQ_ENV,
    PROBE_SIDECAR_ENV,
    PROBE_UNIT_ENV,
    SIDECAR_SUFFIX,
    end_state_for_attempt,
    read_json_file,
    read_registry_file,
    reject_reserved_run_id,
)
from pkcs11_check.core.call_counters import (
    RUN_ID_ENV,
    CounterPersistenceError,
    flush_counters,
)
from pkcs11_check.core.counters_schema import (
    REGISTRY_DIRNAME,
    ensure_five_buckets,
    is_module_first_block,
    is_preflight_synth_record,
    is_receipt,
    is_worker_uuid,
    merge_by_mechanism,
)
from pkcs11_check.core.crash_codes import (
    crash_detail_name,
    ctypes_access_violation_code,
    death_text,
    is_crash_returncode,
)
from pkcs11_check.core.loader import RawSlot, load_module, positioned_slots
from pkcs11_check.core.process_log import note_end_of
from pkcs11_check.core.process_observation import (
    SUBPROCESS_ABRUPT_EXIT_MARKER,
    build_process_observation,
)
from pkcs11_check.core.second_token import OTHER_PIN_ENV, OTHER_SO_PIN_ENV, PIN_ENVIRONMENT
from pkcs11_check.core.target_binding import read_token, select_by_uri
from pkcs11_check.core.time_factor import slow_module_advice, stretched
from pkcs11_check.raw.bootstrap import TARGET_BINDING_ENV, resolve_slot_id
from pkcs11_check.raw.extensions import STANDARD_MECHANISM_IDS
from pkcs11_check.raw.rv import CkrAssertionError

#: Env key carrying the retained preflight evidence path (parent-side only;
#: never forwarded to the child). Set by the ``test`` CLI; recovery probes
#: resolve it from the environment.
PREFLIGHT_EVIDENCE_ENV = "PKCS11_CHECK_PREFLIGHT_EVIDENCE"

#: Registry/sidecar unit key for the CLI census probe.
PREFLIGHT_UNIT = "preflight"

#: The same for the looks at the token of a worker during a run.
WORKER_CHECK_UNIT = "worker-check"

#: Reason carried by error manifests caused by counter persistence (never the
#: load-failure reason: the module may be fine while counting is broken).
COUNTER_PERSISTENCE_REASON = "counter_persistence"

#: Child-env keys scrubbed from every preflight child. Disengaged children
#: (doctor, plugin re-probe) inherit none of them, so they can neither
#: register nor flush; engaged children get the overlay below instead.
#: Asks the child to resolve this URI to a slot position; never inherited.
TARGET_REQUEST_ENV = "PKCS11_CHECK_TARGET_REQUEST"
TARGET_IDENTIFY_ENV = "PKCS11_CHECK_TARGET_IDENTIFY"
#: Asks the child for the flags of the token info.
TOKEN_FLAGS_ENV = "PKCS11_CHECK_TOKEN_FLAGS"
_UNFINISHED_STATUS = "unfinished"  # The child's manifest until probing has returned.

_SCRUBBED_CHILD_ENV_KEYS = frozenset(
    {
        COUNTERS_DIR_ENV,
        COUNTERS_UNIT_ENV,
        COUNTERS_ATTEMPT_ENV,
        COUNTERS_ROLE_ENV,
        RUN_ID_ENV,
        PREFLIGHT_EVIDENCE_ENV,
        TARGET_REQUEST_ENV,
        TARGET_IDENTIFY_ENV,
        TOKEN_FLAGS_ENV,
        TARGET_BINDING_ENV,  # A caller that wants a selection confirmed passes it.
        # Secrets for the tests alone. The module could read them in this process.
        OTHER_PIN_ENV,
        OTHER_SO_PIN_ENV,
        "P11TEST_WRAP_KEY_VALUE",
        PROBE_SEQ_ENV,
        PROBE_SIDECAR_ENV,
        PROBE_PARENT_ENV,
        PROBE_RUN_ENV,
        PROBE_UNIT_ENV,
        PROBE_ATTEMPT_ENV,
        PROBE_ROLE_ENV,
        PROBE_ISOLATION_ENV,
    }
)


@dataclass(frozen=True)
class PreflightCounters:
    """Parent-side engagement for one counted preflight child."""

    counters_dir: Path
    run_id: str
    unit: str
    attempt: int
    evidence_path: Path

    def __post_init__(self) -> None:
        # Direct construction bypasses resolve_from_env, so the
        # dataclass itself rejects the sentinel (codex R10-F2).
        reject_reserved_run_id(self.run_id)

    @classmethod
    def resolve_from_env(cls, *, unit: str, attempt: int) -> PreflightCounters | None:
        """Resolve engagement from the environment, else None (disengaged).

        All three keys (CLI-allocated counters dir, CLI-seeded run id,
        CLI-set evidence path) must be present and non-empty; anything less
        is an ordinary uncounted probe, never a partial engagement.
        """
        counters_dir = os.environ.get(COUNTERS_DIR_ENV, "").strip()
        run_id = os.environ.get(RUN_ID_ENV, "").strip()
        evidence = os.environ.get(PREFLIGHT_EVIDENCE_ENV, "").strip()
        if not counters_dir or not run_id or not evidence:
            return None
        reject_reserved_run_id(run_id)
        return cls(
            counters_dir=Path(counters_dir),
            run_id=run_id,
            unit=unit,
            attempt=attempt,
            evidence_path=Path(evidence),
        )


def preflight_child_env(counters: PreflightCounters | None) -> dict[str, str]:
    """Build the preflight child's environment (scrubbed, then overlaid).

    The scrub always applies: even a disengaged child must not inherit a
    stale caller identity. The overlay (dir + run id + preflight role)
    applies only when engaged.
    """
    env = {key: value for key, value in os.environ.items() if key not in _SCRUBBED_CHILD_ENV_KEYS}
    if counters is not None:
        env[COUNTERS_DIR_ENV] = str(counters.counters_dir)
        env[COUNTERS_UNIT_ENV] = counters.unit
        env[COUNTERS_ATTEMPT_ENV] = str(counters.attempt)
        env[COUNTERS_ROLE_ENV] = PREFLIGHT_UNIT
        env[RUN_ID_ENV] = counters.run_id
    return env


def preflight_evidence_path_for_state(state_file: Path) -> Path:
    """Return the accumulating evidence file for one isolated run series.

    A pure function of the state path (like the recovery sidecar), so the
    F-038 state guard already covers it and resume rounds accumulate while
    fresh runs reset it.
    """
    return state_file.with_name(f"{state_file.name}.preflight-counters.jsonl")


def rebucket_to_preflight(block: Any) -> dict[str, Any] | None:
    """Re-bucket a module-first block entirely under ``preflight``, else None.

    The child records under its natural buckets (loader traffic lands in
    ``module_init``, the census under the default phase); the parent
    synthesizes one ``preflight`` bucket per module with merged functions,
    RVs, and mechanisms, zero-filling the other four buckets (uniform-five
    emission). Totals, RV/mechanism names, and the ``sum(by_rv) <= calls``
    bound are preserved exactly; garbage in yields None (never invented
    counts).
    """
    if not is_module_first_block(block):
        return None
    by_module: dict[str, Any] = {}
    total = 0
    for module, module_block in block["by_module"].items():
        merged_by_fn: dict[str, Any] = {}
        calls = 0
        for bucket in module_block["buckets"].values():
            calls += bucket["calls"]
            for fn, fn_block in bucket["by_fn"].items():
                target = merged_by_fn.setdefault(fn, {"calls": 0, "by_rv": {}})
                target["calls"] += fn_block["calls"]
                for rv, leaf in fn_block["by_rv"].items():
                    slot = target["by_rv"].setdefault(rv, {"name": leaf["name"], "count": 0})
                    slot["count"] += leaf["count"]
                merge_by_mechanism(target, fn_block)
        by_module[module] = {
            "calls": calls,
            "buckets": ensure_five_buckets({"preflight": {"calls": calls, "by_fn": merged_by_fn}}),
        }
        total += calls
    uniform = {"total_calls": total, "by_module": by_module}
    return uniform if is_module_first_block(uniform) else None


def _is_pid(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _valid_receipts(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, list):
        return []
    return [
        {"worker_uuid": entry["worker_uuid"], "probe_seq": entry["probe_seq"]}
        for entry in value
        if is_receipt(entry)
    ]


def _journal_for_sidecar(sidecar_path: Path) -> Path:
    if sidecar_path.name.endswith(SIDECAR_SUFFIX):
        stem = sidecar_path.name[: -len(SIDECAR_SUFFIX)]
    else:
        stem = sidecar_path.name
    return sidecar_path.with_name(stem + JOURNAL_SUFFIX)


def _consume_preflight_files(paths: list[Path]) -> None:
    """Delete collected evidence files (best effort, never raises)."""
    for path in paths:
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass
        try:
            tmps = list(path.parent.glob(f"{path.name}.tmp-*"))
        except OSError:
            continue
        for tmp in tmps:
            try:
                tmp.unlink()
            except OSError:
                pass


@dataclass
class _ProducerEvidence:
    """One collected producer: identity + sidecar payload + owned files."""

    worker_uuid: str | None
    pid: int | None
    sidecar: dict[str, Any] | None
    sidecar_missing: bool
    journal_lines: list[str]
    files: list[Path]


def _matching_preflight_producers(counters: PreflightCounters) -> list[_ProducerEvidence]:
    """Collect the evidence bundles for one (run, unit, attempt) launch.

    Registry matches are strict on all three keys; sidecars without a
    matching registry are adopted by their self-described identity (torn
    registry, surviving sidecar). Anything else in the dir belongs to
    another producer and is left untouched.
    """
    bundles: list[_ProducerEvidence] = []
    seen_uuids: set[str] = set()
    reg_dir = counters.counters_dir / REGISTRY_DIRNAME
    if reg_dir.is_dir():
        for registry_path in sorted(reg_dir.glob("*.json")):
            content = read_registry_file(registry_path)
            if content is None:
                continue
            if (
                content.get("run_id") != counters.run_id
                or content.get("unit") != counters.unit
                or content.get("attempt") != counters.attempt
            ):
                continue
            uuid = content["worker_uuid"]
            seen_uuids.add(uuid)
            sidecar_path = Path(str(content.get("sidecar", "")))
            sidecar = read_json_file(sidecar_path)
            journal_path = _journal_for_sidecar(sidecar_path)
            bundles.append(
                _ProducerEvidence(
                    worker_uuid=uuid,
                    pid=content.get("pid") if _is_pid(content.get("pid")) else None,
                    sidecar=sidecar if isinstance(sidecar, dict) else None,
                    sidecar_missing=not sidecar_path.exists(),
                    journal_lines=_read_journal_lines(journal_path),
                    files=[registry_path, sidecar_path, journal_path],
                )
            )
    for sidecar_path in sorted(counters.counters_dir.glob(f"*{SIDECAR_SUFFIX}")):
        sidecar = read_json_file(sidecar_path)
        if not isinstance(sidecar, dict):
            continue
        uuid = sidecar.get("worker_uuid")
        if not is_worker_uuid(uuid) or uuid in seen_uuids:
            continue
        assert isinstance(uuid, str)
        if (
            sidecar.get("run_id") != counters.run_id
            or sidecar.get("unit") != counters.unit
            or sidecar.get("attempt") != counters.attempt
        ):
            continue
        seen_uuids.add(uuid)
        journal_path = _journal_for_sidecar(sidecar_path)
        bundles.append(
            _ProducerEvidence(
                worker_uuid=uuid,
                pid=sidecar.get("pid") if _is_pid(sidecar.get("pid")) else None,
                sidecar=sidecar,
                sidecar_missing=False,
                journal_lines=_read_journal_lines(journal_path),
                files=[sidecar_path, journal_path],
            )
        )
    return bundles


def _read_journal_lines(journal_path: Path) -> list[str]:
    try:
        raw = journal_path.read_text(encoding="utf-8")
    except (OSError, ValueError):
        return []
    return [line for line in raw.splitlines() if line.strip()]


def _synth_session_record(
    *,
    pid: int,
    worker_uuid: str,
    run_id: str,
    block: dict[str, Any],
    receipts: list[dict[str, Any]],
) -> dict[str, Any] | None:
    """Build the authoritative preflight synth, else None (never invalid)."""
    record: dict[str, Any] = {
        "$report_type": "CallCountersReport",
        "pid": pid,
        "worker_uuid": worker_uuid,
        "isolation": "none",
        "probes_lost": 0,
        "run_id": run_id,
        "role": "preflight",
        "total_calls": block["total_calls"],
        "by_module": block["by_module"],
    }
    if receipts:
        record["receipts"] = sorted(
            receipts, key=lambda item: (item["worker_uuid"], item["probe_seq"])
        )
    return record if is_preflight_synth_record(record) else None


def _preflight_partial_record(
    *,
    worker_uuid: str,
    run_id: str,
    unit: str,
    attempt: int,
    pid: int | None,
    block: dict[str, Any],
    receipts: list[dict[str, Any]],
) -> dict[str, Any]:
    record: dict[str, Any] = {
        "$report_type": "CallCountersPartial",
        "worker_uuid": worker_uuid,
        "truncated": True,
        "total_calls": block["total_calls"],
        "by_module": block["by_module"],
        "run_id": run_id,
        "unit": unit,
        "attempt": attempt,
        "role": "preflight",
        "isolation": "none",
        "probe_snapshots": [],
    }
    if pid is not None:
        record["pid"] = pid
    if receipts:
        record["receipts"] = sorted(
            receipts, key=lambda item: (item["worker_uuid"], item["probe_seq"])
        )
    return record


def _preflight_lost_record(
    *,
    end_state: str,
    worker_uuid: str | None,
    pid: int | None,
    run_id: str,
    unit: str,
    attempt: int,
) -> dict[str, Any] | None:
    """Build an identity-bearing loss, else None when nothing is nameable."""
    if worker_uuid is None and pid is None:
        return None
    record: dict[str, Any] = {
        "$report_type": "CallCountersLost",
        "end_state": end_state,
        "scope_index": 0,  # placeholder: the extractor rebases to the assembly scope
        "run_id": run_id,
        "unit": unit,
        "attempt": attempt,
    }
    if worker_uuid is not None:
        record["worker_uuid"] = worker_uuid
    if pid is not None:
        record["pid"] = pid
    return record


def collect_preflight_counters(
    counters: PreflightCounters,
    *,
    child_pid: int | None,
    returncode: int | None,
    timed_out: bool,
    manifest_status: str,
    manifest_reason: str | None,
) -> tuple[list[dict[str, Any]], Callable[[], None]]:
    """Collect one preflight child's counter evidence into JSONL records.

    A clean exit with evidence yields the authoritative preflight synth
    (re-bucketed session); a dead child with evidence yields a gap-only
    partial plus an identity-bearing loss; no evidence after possible
    provider entry yields a pid-bearing loss -- except ``module_unloadable``
    with no registration, which proves the provider was never entered and
    yields nothing. A ``PreflightNote`` heads every non-trivial outcome; it
    explains, never replaces, the evidence.

    Non-consuming: returns ``(records, commit)`` where collection itself
    is read-only. The caller appends and closes the retained JSONL
    evidence FIRST and calls the (best-effort, never-raising) commit
    only on success; on failure the source files stay for a retry.
    A repeated collection returns the same records -- the extractor
    folds uuid-bearing sessions first-wins, so a torn-append retry
    counts exactly once. Only after commit does a second collection
    find nothing (loud unknown loss on ``ok``, never a double count).
    """
    bundles = _matching_preflight_producers(counters)
    owned: list[Path] = []
    for bundle in bundles:
        owned.extend(bundle.files)

    def _commit() -> None:
        _consume_preflight_files(owned)

    clean_exit = returncode == 0 and not timed_out
    attempt_end = end_state_for_attempt(
        status=manifest_status, returncode=returncode, timed_out=timed_out
    )
    records: list[dict[str, Any]] = []
    for bundle in sorted(bundles, key=lambda item: item.worker_uuid or f"pid-{item.pid}"):
        records.extend(
            _bundle_records(
                counters,
                bundle,
                child_pid=child_pid,
                clean_exit=clean_exit,
                attempt_end=attempt_end,
            )
        )
    if not bundles:
        if clean_exit and manifest_reason == "module_unloadable":
            return [], _commit
        lost = _preflight_lost_record(
            end_state=attempt_end if not clean_exit else "unknown",
            worker_uuid=None,
            pid=child_pid,
            run_id=counters.run_id,
            unit=counters.unit,
            attempt=counters.attempt,
        )
        if lost is not None:
            records.append(lost)
    if not records:
        return [], _commit
    if manifest_status != "ok" or any(
        record.get("$report_type") == "CallCountersLost" for record in records
    ):
        records.insert(
            0,
            {
                "$report_type": "PreflightNote",
                "status": manifest_status,
                "reason": manifest_reason or manifest_status,
                "run_id": counters.run_id,
                "unit": counters.unit,
            },
        )
    return records, _commit


def _bundle_records(
    counters: PreflightCounters,
    bundle: _ProducerEvidence,
    *,
    child_pid: int | None,
    clean_exit: bool,
    attempt_end: str,
) -> list[dict[str, Any]]:
    """Fold one producer bundle into synth / partial+lost / lost records."""
    pid = bundle.pid if bundle.pid is not None else child_pid
    assert bundle.worker_uuid is not None  # registries and adoptees always name one
    in_progress = bundle.sidecar.get("in_progress") if bundle.sidecar is not None else None
    block = in_progress if is_module_first_block(in_progress) else None
    receipts = _valid_receipts(bundle.sidecar.get("receipts") if bundle.sidecar else None)
    # Torn means evidence corruption (present but unusable); a missing file
    # is absence, not corruption, and reads the attempt's end state.
    torn = (bundle.sidecar is not None and block is None) or (
        bundle.sidecar is None and not bundle.sidecar_missing
    )
    foreign_journal = bool(bundle.journal_lines)  # preflight children never publish windows
    rebucketed = rebucket_to_preflight(block) if block is not None else None
    if clean_exit and not torn and not foreign_journal and block is not None:
        if pid is not None and rebucketed is not None:
            synth = _synth_session_record(
                pid=pid,
                worker_uuid=bundle.worker_uuid,
                run_id=counters.run_id,
                block=rebucketed,
                receipts=receipts,
            )
            if synth is not None:
                return [synth]
        # A clean exit whose synth cannot be built honestly (invalid shape,
        # unnameable pid) keeps its counts as a partial plus a conflict.
        fallback = rebucketed if rebucketed is not None else block
        lost = _preflight_lost_record(
            end_state="conflict",
            worker_uuid=bundle.worker_uuid,
            pid=pid,
            run_id=counters.run_id,
            unit=counters.unit,
            attempt=counters.attempt,
        )
        partial = _preflight_partial_record(
            worker_uuid=bundle.worker_uuid,
            run_id=counters.run_id,
            unit=counters.unit,
            attempt=counters.attempt,
            pid=pid,
            block=fallback,
            receipts=receipts,
        )
        return [partial, lost] if lost is not None else [partial]
    if block is not None and rebucketed is not None:
        # Clean exits with clean evidence returned above; a surviving
        # journal on a clean exit is corruption, hence conflict.
        end_state = "conflict" if clean_exit else attempt_end
        lost = _preflight_lost_record(
            end_state=end_state,
            worker_uuid=bundle.worker_uuid,
            pid=pid,
            run_id=counters.run_id,
            unit=counters.unit,
            attempt=counters.attempt,
        )
        partial = _preflight_partial_record(
            worker_uuid=bundle.worker_uuid,
            run_id=counters.run_id,
            unit=counters.unit,
            attempt=counters.attempt,
            pid=pid,
            block=rebucketed,
            receipts=receipts,
        )
        return [partial, lost] if lost is not None else [partial]
    if torn or foreign_journal:
        end_state = "conflict"
    elif clean_exit:
        end_state = "unknown"
    else:
        end_state = attempt_end
    lost = _preflight_lost_record(
        end_state=end_state,
        worker_uuid=bundle.worker_uuid,
        pid=pid,
        run_id=counters.run_id,
        unit=counters.unit,
        attempt=counters.attempt,
    )
    return [lost] if lost is not None else []


#: Several workers look at their tokens at the same time and add to one file.
_evidence_lock = threading.Lock()


def append_preflight_evidence(evidence_path: Path, records: list[dict[str, Any]]) -> int:
    """Append one bookended evidence scope; return the records appended.

    A no-op (the file untouched) when there is nothing to retain. Raises
    ``OSError`` on I/O failure -- the caller warns, never fails the run.
    Threads of this process may call it at the same time.
    """
    if not records:
        return 0
    evidence_path.parent.mkdir(parents=True, exist_ok=True)
    # LF-exact bytes on every platform (machine artifact, like report.jsonl).
    with _evidence_lock, evidence_path.open("a", encoding="utf-8", newline="\n") as handle:
        handle.write(json.dumps({"$report_type": "SessionStart"}) + "\n")
        for record in records:
            handle.write(json.dumps(record) + "\n")
        handle.write(json.dumps({"$report_type": "SessionFinish", "exitstatus": 0}) + "\n")
    return len(records)


@dataclass(frozen=True)
class CapabilityManifest:
    """Minimal capability snapshot used for safe skip decisions."""

    status: str
    module_path: str
    requested_interface: str
    interface_version: str | None
    slot_index: int
    slot_count: int | None
    mechanisms: list[str]
    functions: list[str] = field(default_factory=list)
    error: str | None = None
    reason: str | None = None
    mechanism_info: dict[str, dict[str, Any]] = field(default_factory=dict)
    process_observation: dict[str, Any] | None = None
    # Local process binding only, never provider identity or portable report data.
    selected_slot_id: int | None = None
    # True only for a cooperative read/selection failure, not a process failure.
    profile_discovery_blocked: bool = False
    # Digest of the token a URI selected, for the parent's binding. Never written to disk
    # by the parent, and absent altogether without --uri.
    target_identity: str | None = None
    # The flags of the token info, asked for only when no user PIN is configured: they tell
    # whether the token needs one. None if not asked for or not answered.
    token_flags: int | None = None
    # What the module did wrong in C_Finalize, in its unload or when the process of the preflight
    # ended. All answers were there by then. Only for the parent, never written to disk.
    died_at_end: str | None = None


def _mechanism_name(value: object) -> str:
    name = getattr(value, "name", None)
    if isinstance(name, str):
        return name
    if name is not None:
        return str(name)
    if isinstance(value, int):
        return f"0x{value:08x}"
    return str(value)


def _token_flags(slot: Any) -> int | None:
    try:
        return int(slot.get_token().flags)
    except CkrAssertionError:
        return None  # a test about C_GetTokenInfo judges that


def probe_capabilities(
    module: Path,
    interface: str,
    slot: int,
    target_uri: str | None = None,
    identify: bool = False,
    token_flags: bool = False,
) -> CapabilityManifest:
    """Probe module capabilities inside a short-lived helper process.

    With ``target_uri`` the slot position is the one token the URI matches, and
    ``slot`` is only what the manifest reports when nothing could be resolved.
    """
    load_failure = False
    selection_blocked = False
    established_slot: int | None = None
    target_identity: str | None = None
    try:
        try:
            p11 = module_end.to_close(load_module(module, interface=interface))
        except Exception:
            load_failure = True
            raise
        try:
            slots = positioned_slots(p11, token_present=True)
            # Single slot resolver (H-9): the old `slot >= len(slots)` guard let a
            # negative index wrap to the last slot. Out-of-range now raises
            # IndexError, caught below as an error manifest -- never a wrong slot.
            if target_uri is not None:
                positions = [getattr(s, "slot_id", None) for s in slots]
                slot, target_identity = select_by_uri(p11.raw, positions, target_uri)
            slot_obj = resolve_slot_id(slots, slot)
            assert slot_obj is not None  # The positional resolver rejects holes.
            candidate_slot = getattr(slot_obj, "slot_id", None)
            established_slot = candidate_slot if type(candidate_slot) is int else None
            if identify and target_identity is None and established_slot is not None:
                target_identity = read_token(
                    p11.raw, established_slot, with_slot_info=False
                ).identity
            raw_mechs = slot_obj.get_mechanisms()
        except (ValueError, IndexError, CkrAssertionError):
            selection_blocked = True
            raise
        mechanisms = sorted(_mechanism_name(mech) for mech in raw_mechs)
        mech_info: dict[str, dict[str, Any]] = {}
        for mech in raw_mechs:
            name = _mechanism_name(mech)
            try:
                if isinstance(slot_obj, RawSlot):
                    observed = slot_obj.inspect_mechanism_info(mech)
                    row: dict[str, Any] = dict(observed.fields)
                    if len(row) != 3:
                        row["error"] = "incomplete or changing C_GetMechanismInfo output"
                        row["ckrs"] = list(observed.ckrs)
                        if "flags" not in row and not any(observed.ckrs):
                            row["set_flags"] = observed.set_flags
                    mech_info[name] = row
                    continue
                info = slot_obj.get_mechanism_info(mech)
            except CounterPersistenceError:
                # S68: a local accounting failure is a harness error, never a
                # per-mechanism refusal. Re-raise so the outer handler owns it
                # (error manifest with the counter_persistence reason); the
                # broad catch below stays for ordinary provider refusals.
                raise
            except Exception as exc:
                # One hostile mechanism must not void the whole manifest:
                # record the failure against that mechanism and continue.
                # Downstream (MechanismCatalog.from_manifest) tolerates the
                # missing flags/min/max keys via .get() defaults.
                mech_info[name] = {"error": f"{type(exc).__name__}: {exc}"}
                continue
            mech_info[name] = {
                "flags": int(info.flags),
                "min_key_size": int(info.min_key_length),
                "max_key_size": int(info.max_key_length),
            }
        return CapabilityManifest(
            status="ok",
            module_path=str(module),
            requested_interface=interface,
            interface_version=p11.interface_version,
            slot_index=slot,
            slot_count=len(slots),
            mechanisms=mechanisms,
            functions=sorted(p11.raw.available_function_names()),
            mechanism_info=mech_info,
            selected_slot_id=(
                slot_obj.slot_id if type(getattr(slot_obj, "slot_id", None)) is int else None
            ),
            target_identity=target_identity,
            token_flags=_token_flags(slot_obj) if token_flags else None,
        )
    except CounterPersistenceError as exc:
        # Harness-side counting failure (sealed/unwritable dir): the provider
        # call that triggered it never ran (record-before-invoke at the
        # choke point), so the census is incomplete for harness reasons --
        # never the load-failure reason, which claims the module is at fault.
        return CapabilityManifest(
            status="error",
            module_path=str(module),
            requested_interface=interface,
            interface_version=None,
            slot_index=slot,
            slot_count=None,
            mechanisms=[],
            error=f"call-counter persistence failed: {exc}",
            reason=COUNTER_PERSISTENCE_REASON,
        )
    except Exception as exc:
        windows_status = ctypes_access_violation_code(exc)
        return CapabilityManifest(
            status="crashed" if windows_status is not None else "error",
            module_path=str(module),
            requested_interface=interface,
            interface_version=None,
            slot_index=slot,
            slot_count=None,
            mechanisms=[],
            error=(
                f"provider call crashed ({crash_detail_name(windows_status)}): {exc}"
                if windows_status is not None
                else f"{type(exc).__name__}: {exc}"
            ),
            reason="module_unloadable" if load_failure else None,
            # An unresolved URI has no slot that discovery could read in its place.
            profile_discovery_blocked=selection_blocked
            and windows_status is None
            and (target_uri is None or target_identity is not None),
            selected_slot_id=established_slot,
            target_identity=target_identity,
        )


def load_manifest(path: Path) -> CapabilityManifest:
    """Load a capability manifest from disk."""
    raw = json.loads(path.read_text(encoding="utf-8"))
    return CapabilityManifest(**raw)


def save_manifest(path: Path, manifest: CapabilityManifest) -> None:
    """Persist a capability manifest as JSON."""
    path.parent.mkdir(parents=True, exist_ok=True)
    data = asdict(manifest)
    if manifest.target_identity is None:
        del data["target_identity"]
    if manifest.token_flags is None:
        del data["token_flags"]
    del data["died_at_end"]
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _build_mechanism_name_to_id() -> dict[str, int]:
    """Reverse mechanism map, mirroring MechanismCatalog.from_manifest exactly.

    Both the full ``CKM_`` spelling and the short spelling resolve, in the
    same iteration order, so an unknown name here is exactly the name the
    catalog drops there. Kept in sync manually: core must not import
    testcases (import cycle), so the tiny rule is duplicated, not shared.
    """
    name_to_id: dict[str, int] = {}
    for mech_name, mech_id in STANDARD_MECHANISM_IDS.items():
        name_to_id[mech_name] = mech_id
        short = mech_name.removeprefix("CKM_")
        if short != mech_name:
            name_to_id[short] = mech_id
    return name_to_id


_MECHANISM_NAME_TO_ID = _build_mechanism_name_to_id()


@dataclass(frozen=True)
class CapabilityCatalogEntryV1:
    """One effective catalog row: a registered mechanism selection can see."""

    mechanism_id: int
    mechanism_name: str
    flags: int
    min_key_size: int
    max_key_size: int
    #: A per-mechanism probe error was observed (presence only: raw error
    #: text is excluded from identity). An error entry is NOT equivalent to
    #: default-zero flags -- the error means the values are unproven.
    has_error: bool


@dataclass(frozen=True)
class CapabilityIdentityV1:
    """Content identity over exactly the manifest fields selection consumes.

    The spec's capability projection: resolved interface version, the
    effective (registered) mechanism catalog with exact flags/sizes, the
    advertised mechanism names, and the available function names. Excluded:
    local module path, requested interface/slot, slot count, status and raw
    error text, and process observation -- a renamed file with equal content
    yields an equal identity. Construction normalizes to canonical form
    (catalog sorted by ``(id, name)``, names unique sorted), so equal content
    is always ``==`` regardless of input order.
    """

    schema: int = 1
    resolved_interface_version: str | None = None
    effective_catalog: tuple[CapabilityCatalogEntryV1, ...] = ()
    advertised_mechanisms: tuple[str, ...] = ()
    available_functions: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.schema != 1:
            raise ValueError(f"unsupported capability identity schema: {self.schema!r}")
        object.__setattr__(
            self,
            "effective_catalog",
            tuple(sorted(self.effective_catalog, key=lambda e: (e.mechanism_id, e.mechanism_name))),
        )
        object.__setattr__(
            self, "advertised_mechanisms", tuple(sorted(set(self.advertised_mechanisms)))
        )
        object.__setattr__(
            self, "available_functions", tuple(sorted(set(self.available_functions)))
        )

    def to_dict(self) -> dict[str, Any]:
        """The spec's exact projection shape (plus error presence per entry)."""
        return {
            "schema": self.schema,
            "resolved_interface_version": self.resolved_interface_version,
            "effective_catalog": [
                {
                    "mechanism_id": entry.mechanism_id,
                    "mechanism_name": entry.mechanism_name,
                    "flags": entry.flags,
                    "min_key_size": entry.min_key_size,
                    "max_key_size": entry.max_key_size,
                    "has_error": entry.has_error,
                }
                for entry in self.effective_catalog
            ],
            "advertised_mechanisms": list(self.advertised_mechanisms),
            "available_functions": list(self.available_functions),
        }

    def digest(self) -> str:
        """SHA-256 over canonical JSON of the projection (stable across runs)."""
        canonical = json.dumps(
            self.to_dict(), sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
        return hashlib.sha256(canonical).hexdigest()


def _identity_str_list(value: Any, field_name: str) -> list[str]:
    if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
        raise ValueError(f"capability manifest field {field_name!r} must be a list of strings")
    return list(value)


def _identity_entry_int(info: dict[str, Any], key: str, mech_name: str) -> int:
    value = info.get(key, 0)
    if not isinstance(value, int):
        raise ValueError(
            f"capability manifest mechanism_info[{mech_name!r}][{key!r}] "
            f"must be an int, got {type(value).__name__}"
        )
    return value


def capability_identity_v1(manifest: CapabilityManifest) -> CapabilityIdentityV1:
    """Derive the content identity of a capability manifest (pure function).

    Covers every manifest field ``pytest_generate_tests``/selection consumes
    (resolved interface version, effective catalog names/flags/sizes, the
    advertised names, the available functions); provenance (path, requested
    interface/slot, status, error text, process data) is excluded, so
    renamed-equal content yields an equal identity. ``status == "ok"`` is a
    precondition the CALLER enforces (admission/collection refuse non-ok
    manifests); this function only projects content. Malformed content
    raises ``ValueError`` naming the field.
    """
    interface_version = manifest.interface_version
    if interface_version is not None and not isinstance(interface_version, str):
        raise ValueError("capability manifest field 'interface_version' must be a string or null")
    advertised = _identity_str_list(manifest.mechanisms, "mechanisms")
    functions = _identity_str_list(manifest.functions, "functions")
    mechanism_info = manifest.mechanism_info
    if not isinstance(mechanism_info, dict):
        raise ValueError("capability manifest field 'mechanism_info' must be an object")
    entries: list[CapabilityCatalogEntryV1] = []
    seen_ids: dict[int, str] = {}
    for name, info in mechanism_info.items():
        if not isinstance(name, str):
            raise ValueError("capability manifest mechanism_info keys must be strings")
        if not isinstance(info, dict):
            raise ValueError(f"capability manifest mechanism_info[{name!r}] must be an object")
        mech_id = _MECHANISM_NAME_TO_ID.get(name)
        if mech_id is None:
            # Dropped by catalog construction exactly as here; the advertised
            # list still covers names the probe reported.
            continue
        if mech_id in seen_ids:
            # Two spellings of one mechanism (e.g. AES_CBC + CKM_AES_CBC):
            # the sorted identity cannot see input order but catalog
            # construction lets the last spelling win, so equal identities
            # would serve different effective flags. Fail loud (CX10).
            raise ValueError(
                f"capability manifest mechanism_info has ambiguous aliases for "
                f"mechanism 0x{mech_id:08x}: {seen_ids[mech_id]!r} and {name!r}"
            )
        seen_ids[mech_id] = name
        entries.append(
            CapabilityCatalogEntryV1(
                mechanism_id=mech_id,
                mechanism_name=name,
                flags=_identity_entry_int(info, "flags" if "flags" in info else "set_flags", name),
                min_key_size=_identity_entry_int(info, "min_key_size", name),
                max_key_size=_identity_entry_int(info, "max_key_size", name),
                has_error="error" in info,
            )
        )
    return CapabilityIdentityV1(
        resolved_interface_version=interface_version,
        effective_catalog=tuple(entries),
        advertised_mechanisms=tuple(advertised),
        available_functions=tuple(functions),
    )


def observed_mechanism_flags(
    capability: CapabilityIdentityV1, mechanism_info: object
) -> tuple[tuple[int, int], ...]:
    """Only observations, never a default zero synthesized by identity v1.

    A vector worker also checks this projection against the transported
    original preflight. Unknown or erroneous rows cannot prove absence.
    """
    if not isinstance(mechanism_info, dict):
        return ()
    result = []
    for entry in capability.effective_catalog:
        info = mechanism_info.get(entry.mechanism_name)
        if entry.has_error or not isinstance(info, dict) or "error" in info:
            continue
        flags = info.get("flags")
        if type(flags) is int and flags >= 0 and flags == entry.flags:
            result.append((entry.mechanism_id, flags))
    return tuple(result)


def _snapshot_warning(label: str, stage: str, exc: Exception) -> None:
    """Warn that a retention stage failed, staying visible as errors (S129).

    Under a warnings-as-errors filter the warn raises UserWarning, which used
    to displace an in-flight cancellation or re-enter timeout cleanup. Catch
    it and fall back to stderr (guarded: a missing or broken stderr cannot
    guarantee delivery, but must not raise either). Only UserWarning is
    caught: anything else from the warning machinery stays loud.
    """
    try:
        warnings.warn(f"{label} not {stage}: {exc}", UserWarning, stacklevel=4)
    except UserWarning:
        if sys.stderr is not None:
            try:
                print(f"warning: {label} not {stage}", file=sys.stderr)
            except (OSError, ValueError):
                pass


def retain_child_snapshot(
    label: str,
    collect: Callable[[], tuple[list[dict[str, Any]], Callable[[], None]]],
    append: Callable[[list[dict[str, Any]]], int],
    *,
    exit_observed: bool,
) -> None:
    """Retain one child's counter snapshot: append-before-commit (S129).

    One retention transaction shared by the preflight and metadata probes: a
    closed append is required before consuming any source, and no failed
    append is ever retried under a new outcome. Retention failures warn (via
    _snapshot_warning, which stays visible under warnings-as-errors) and
    never raise, never alter the caller's result, and never reset warning
    filters. The caller owns the child and the warning label.

    Two independent facts gate consumption: the append must have closed AND
    the child's exit must have been observed. A retained snapshot whose exit
    is still unconfirmed keeps its source files for a later verified
    hand-off (S128).
    """
    try:
        records, commit = collect()
    except Exception as exc:  # noqa: BLE001 -- preserve the collector policy
        _snapshot_warning(label, "collected", exc)
        return
    try:
        append(records)
    except OSError as exc:
        _snapshot_warning(label, "retained", exc)
        return
    if exit_observed:
        commit()


_CLEANUP_WAIT_SECONDS = 5


_token_flags_wanted: ContextVar[bool] = ContextVar("token_flags_wanted", default=False)


@contextmanager
def asking_for_token_flags(wanted: bool) -> Iterator[None]:
    """Let the preflights in this block read the token flags too, which costs one more call."""
    token = _token_flags_wanted.set(wanted)
    try:
        yield
    finally:
        _token_flags_wanted.reset(token)


#: Seconds for the first look at a module where no ``--timeout`` can be given: a planned shard,
#: its plan, and plain pytest. It asks about every mechanism, so a slow module needs long.
FIRST_LOOK_SECONDS = 180


def run_preflight_subprocess(
    module: Path,
    *,
    interface: str,
    slot: int,
    timeout: int,
    output_path: Path,
    counters: PreflightCounters | None = None,
    target_uri: str | None = None,
    target_binding: str | None = None,
    identify: bool = False,
    environment: Mapping[str, str | None] | None = None,
    on_start: Callable[[subprocess.Popen[bytes]], None] | None = None,
) -> CapabilityManifest:
    """Probe capabilities in a fresh Python subprocess and load the manifest.

    ``target_uri`` asks the child to resolve a URI selection; ``target_binding`` makes
    it re-confirm an earlier one. ``identify`` reports the digest of the token at
    ``slot`` too, so that two selections of one token can be recognized.

    ``environment`` changes the child's environment (``None`` removes a variable) and
    ``on_start`` is given the child, for a caller that must be able to end it.

    ``counters`` engages counter collection (census/recovery); ``None``
    (doctor, plugin re-probe) keeps today's uncounted behavior with a
    scrubbed child env. Collection never alters the returned manifest and
    never raises: evidence failures warn.
    """
    cmd = [
        sys.executable,
        "-m",
        "pkcs11_check.core.preflight",
        "--module",
        str(module),
        "--interface",
        interface,
        "--slot",
        str(slot),
        "--output",
        str(output_path),
    ]
    from pkcs11_check.core.characterization.discovery import discovery_request_args

    env = preflight_child_env(counters) | module_end.end_environment(output_path)
    for name, value in (environment or {}).items():
        if value is None:
            env.pop(name, None)
        else:
            env[name] = value
    if target_binding is not None:
        env[TARGET_BINDING_ENV] = target_binding
    if target_uri is not None:
        env[TARGET_REQUEST_ENV] = target_uri
    if identify:
        env[TARGET_IDENTIFY_ENV] = "1"
    if _token_flags_wanted.get():
        env[TOKEN_FLAGS_ENV] = "1"
    if discovery_request_args():
        env = {k: v for k, v in env.items() if k.upper() not in PIN_ENVIRONMENT}
    # A caller that must be able to end the child kills its process group.
    if on_start is None:
        process = subprocess.Popen(cmd, env=env)
    else:
        process = subprocess.Popen(cmd, env=env, start_new_session=True)
        on_start(process)
    raw_pid = getattr(process, "pid", None)
    child_pid = raw_pid if isinstance(raw_pid, int) else None
    observed_exit = False

    def _retain(
        status: str, reason: str | None, *, returncode: int | None, timed_out: bool
    ) -> None:
        note_end_of(process)
        if counters is None:
            return
        retain_child_snapshot(
            f"preflight counter evidence for {counters.unit}",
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

    def _ended(
        complete: CapabilityManifest, text: str | None, returncode: int | None, *, timed_out: bool
    ) -> CapabilityManifest:
        """The answers count. How the module ends is something that the tests can judge."""
        save_manifest(output_path, replace(complete, target_identity=None))
        _retain(complete.status, complete.reason, returncode=returncode, timed_out=timed_out)
        return replace(complete, died_at_end=text)

    try:
        try:
            returncode = process.wait(timeout=timeout)
            observed_exit = True
        except subprocess.TimeoutExpired:
            process.kill()
            try:
                returncode = process.wait(timeout=stretched(_CLEANUP_WAIT_SECONDS))
                observed_exit = True
            except subprocess.TimeoutExpired:
                returncode = None
            end = module_end.take_end(output_path, None, timeout)
            complete = _complete_manifest(output_path, saved=end.step is not None)
            if complete is not None and end.step in ("C_Finalize", "unload"):
                return _ended(complete, end.text, returncode, timed_out=True)
            # One reason for both the manifest and the retained evidence:
            # the PreflightNote must preserve the unreaped distinction,
            # never reduce it to a plain timeout (tier-2 R1 F1).
            timeout_reason = "preflight_unreaped" if returncode is None else None
            manifest = CapabilityManifest(
                status="timeout",
                module_path=str(module),
                requested_interface=interface,
                interface_version=None,
                slot_index=slot,
                slot_count=None,
                mechanisms=[],
                reason=timeout_reason,
                error=(
                    f"preflight timed out after {timeout}s; {slow_module_advice()}"
                    if complete is None
                    else f"the preflight process did not end within {timeout}s, after the module "
                    f"had answered everything; {slow_module_advice()}"
                ),
                process_observation=build_process_observation(
                    str(module), "preflight", 0, returncode, timed_out=True
                ),
            )
            _retain("timeout", timeout_reason, returncode=returncode, timed_out=True)
            return manifest
    except BaseException:
        try:
            process.kill()
        except BaseException:
            pass
        else:
            try:
                process.wait(timeout=stretched(_CLEANUP_WAIT_SECONDS))
                observed_exit = True
            except BaseException:
                pass
        module_end.take_end(output_path, None, timeout)
        _retain("aborted", None, returncode=None, timed_out=False)
        raise

    end = module_end.take_end(output_path, returncode, timeout)
    complete = _complete_manifest(output_path, saved=end.step is not None)
    if complete is not None and end.text is not None:
        return _ended(complete, end.text, returncode, timed_out=False)

    if not is_crash_returncode(returncode) and _module_ended_process(output_path, returncode):
        manifest = CapabilityManifest(
            status="crashed",
            module_path=str(module),
            requested_interface=interface,
            interface_version=None,
            slot_index=slot,
            slot_count=None,
            mechanisms=[],
            error=f"preflight: the module ended the process (exit code {returncode}) while in use",
            process_observation=build_process_observation(
                str(module), "preflight", 0, returncode, stderr=SUBPROCESS_ABRUPT_EXIT_MARKER
            ),
        )
        _retain("crashed", None, returncode=returncode, timed_out=False)
        return manifest

    if returncode == 0 and output_path.exists():
        try:
            manifest = load_manifest(output_path)
            if manifest.target_identity is not None:
                save_manifest(output_path, replace(manifest, target_identity=None))
        except BaseException:
            # An unreadable manifest keeps today's propagation (recovery
            # treats it as dead), but the child's evidence is still retained:
            # exit-0 collection cannot prove never-entered, so it stays loud.
            _retain("error", None, returncode=returncode, timed_out=False)
            raise
        _retain(manifest.status, manifest.reason, returncode=returncode, timed_out=False)
        return manifest

    if is_crash_returncode(returncode):
        manifest = CapabilityManifest(
            status="crashed",
            module_path=str(module),
            requested_interface=interface,
            interface_version=None,
            slot_index=slot,
            slot_count=None,
            mechanisms=[],
            error=f"preflight {death_text(returncode)}",
            process_observation=build_process_observation(str(module), "preflight", 0, returncode),
        )
        _retain("crashed", None, returncode=returncode, timed_out=False)
        return manifest

    manifest = CapabilityManifest(
        status="error",
        module_path=str(module),
        requested_interface=interface,
        interface_version=None,
        slot_index=slot,
        slot_count=None,
        mechanisms=[],
        error=f"preflight exited with code {returncode}",
    )
    _retain("error", None, returncode=returncode, timed_out=False)
    return manifest


def _complete_manifest(output_path: Path, *, saved: bool) -> CapabilityManifest | None:
    """The manifest of a child that had asked everything, however it ended after that.

    ``saved``: the child had already begun to end the module, so an error in it is its answer.
    """
    try:
        manifest = load_manifest(output_path)
    except (OSError, ValueError, TypeError):
        return None
    return manifest if saved or manifest.status == "ok" else None


def _module_ended_process(output_path: Path, returncode: int | None) -> bool:
    """Whether the module, not the preflight itself, ended the child.

    ``main`` marks the manifest unfinished before any module code runs and removes
    it on a fault of its own. A mark that is still there, or a manifest with an error
    followed by a non-zero exit code, is the module ending the process.
    """
    try:
        status = load_manifest(output_path).status
    except (OSError, ValueError, TypeError):
        return False
    return status == _UNFINISHED_STATUS or returncode != 0


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Write a PKCS#11 capability manifest")
    parser.add_argument("--module", required=True)
    parser.add_argument("--interface", default="auto")
    parser.add_argument("--slot", type=int, default=0)
    parser.add_argument("--output", required=True)
    return parser.parse_args()


def main() -> None:
    """CLI entry point for the helper subprocess."""
    args = _parse_args()
    # Fixed before module code runs: a module may change the working directory.
    output = Path(args.output).absolute()
    unfinished = CapabilityManifest(
        status=_UNFINISHED_STATUS,
        module_path=str(args.module),
        requested_interface=args.interface,
        interface_version=None,
        slot_index=args.slot,
        slot_count=None,
        mechanisms=[],
    )
    save_manifest(output, unfinished)
    module_end.begin()
    try:
        manifest = probe_capabilities(
            Path(args.module),
            interface=args.interface,
            slot=args.slot,
            target_uri=os.environ.pop(TARGET_REQUEST_ENV, None),
            identify=os.environ.pop(TARGET_IDENTIFY_ENV, None) is not None,
            token_flags=os.environ.pop(TOKEN_FLAGS_ENV, None) is not None,
        )
        try:
            flush_counters()
        except CounterPersistenceError as exc:
            # The census ran but its tail cannot be accounted: fail the manifest
            # loud (harness reason) rather than certify an undercounted census.
            manifest = replace(
                unfinished,
                status="error",
                error=f"call-counter persistence failed: {exc}",
                reason=COUNTER_PERSISTENCE_REASON,
            )
        save_manifest(output, manifest)
    except BaseException:
        # A fault of the preflight itself must not be laid on the module.
        output.unlink(missing_ok=True)
        raise
    module_end.close()


if __name__ == "__main__":
    main()
