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
import hmac
import json
import os
import subprocess
import sys
import warnings
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path
from typing import Any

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
    is_crash_returncode,
)
from pkcs11_check.core.loader import P11Module, RawSlot, load_module, positioned_slots
from pkcs11_check.core.process_observation import build_process_observation
from pkcs11_check.core.target_runtime import (
    TARGET_ATTEST_NONCE_ENV,
    TARGET_ATTEST_PATH_ENV,
    TARGET_PROOF_ENV,
    TARGET_REQUEST_ENV,
    PrivateTargetProof,
    PrivateTargetRequest,
    decode_target_proof,
    decode_target_request,
    encode_target_proof,
    encode_target_request,
    observe_inventory_for_selector,
    observed_present_positions,
    require_request_module,
    seal_target,
)
from pkcs11_check.core.target_selection import resolve_target
from pkcs11_check.core.worker_observations import public_metadata_text, public_metadata_version
from pkcs11_check.raw.bootstrap import resolve_slot_id
from pkcs11_check.raw.metadata_std import MECHANISM_NAMES
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import CKR_OK

#: Env key carrying the retained preflight evidence path (parent-side only;
#: never forwarded to the child). Set by the ``test`` CLI; recovery probes
#: resolve it from the environment.
PREFLIGHT_EVIDENCE_ENV = "PKCS11_CHECK_PREFLIGHT_EVIDENCE"

#: Registry/sidecar unit key for the CLI census probe.
PREFLIGHT_UNIT = "preflight"
_LOCAL_ALIAS_KEY_ENV = "PKCS11_CHECK_PRIVATE_PREFLIGHT_ALIAS_KEY"

#: Reason carried by error manifests caused by counter persistence (never the
#: load-failure reason: the module may be fine while counting is broken).
COUNTER_PERSISTENCE_REASON = "counter_persistence"

#: Child-env keys scrubbed from every preflight child. Disengaged children
#: (doctor, plugin re-probe) inherit none of them, so they can neither
#: register nor flush; engaged children get the overlay below instead.
_SCRUBBED_CHILD_ENV_KEYS = frozenset(
    {
        COUNTERS_DIR_ENV,
        COUNTERS_UNIT_ENV,
        COUNTERS_ATTEMPT_ENV,
        COUNTERS_ROLE_ENV,
        RUN_ID_ENV,
        PREFLIGHT_EVIDENCE_ENV,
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


def preflight_child_env(
    counters: PreflightCounters | None, *, base: Mapping[str, str] | None = None
) -> dict[str, str]:
    """Build the preflight child's environment (scrubbed, then overlaid).

    The scrub always applies: even a disengaged child must not inherit a
    stale caller identity. The overlay (dir + run id + preflight role)
    applies only when engaged.
    """
    reserved = _SCRUBBED_CHILD_ENV_KEYS | {
        TARGET_REQUEST_ENV,
        TARGET_PROOF_ENV,
        TARGET_ATTEST_PATH_ENV,
        TARGET_ATTEST_NONCE_ENV,
        _LOCAL_ALIAS_KEY_ENV,
    }
    env = {
        k: v for k, v in (os.environ if base is None else base).items() if k.upper() not in reserved
    }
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


def append_preflight_evidence(evidence_path: Path, records: list[dict[str, Any]]) -> int:
    """Append one bookended evidence scope; return the records appended.

    A no-op (the file untouched) when there is nothing to retain. Raises
    ``OSError`` on I/O failure -- the caller warns, never fails the run.
    """
    if not records:
        return 0
    evidence_path.parent.mkdir(parents=True, exist_ok=True)
    # LF-exact bytes on every platform (machine artifact, like report.jsonl).
    with evidence_path.open("a", encoding="utf-8", newline="\n") as handle:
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
    target_proof: PrivateTargetProof | None = field(default=None, repr=False)
    local_alias_hint: str | None = field(default=None, repr=False)
    local_target_cleanup_rv: int | None = None
    local_token_model: str | None = field(default=None, repr=False)
    local_token_firmware: tuple[int, int] | None = None


def _mechanism_name(value: object) -> str:
    name = getattr(value, "name", None)
    if isinstance(name, str):
        return name
    if name is not None:
        return str(name)
    if isinstance(value, int):
        return f"0x{value:08x}"
    return str(value)


def probe_capabilities(
    module: Path,
    interface: str,
    slot: int,
    *,
    target_request: PrivateTargetRequest | None = None,
    alias_key: bytes | None = None,
) -> CapabilityManifest:
    """A worker's private capability check also requires proven owned cleanup."""
    if alias_key is None:
        return _probe_capabilities(module, interface, slot, target_request=target_request)
    if target_request is None or len(alias_key) != 32:
        raise ValueError("Invalid private worker discovery authority")
    loaded: list[P11Module] = []
    try:
        manifest = _probe_capabilities(
            module,
            interface,
            slot,
            target_request=target_request,
            alias_key=alias_key,
            loaded=loaded,
        )
    finally:
        cleanup = None
        if loaded and loaded[0].owns_initialization is True:
            p11 = loaded[0]
            p11.owns_initialization = False
            try:
                cleanup = int(p11.raw.C_Finalize(None))
            except Exception:
                cleanup = None
    if manifest.status == "ok" and cleanup != int(CKR_OK):
        return replace(
            manifest,
            status="error",
            reason="target_preflight_cleanup",
            error="Private worker discovery cleanup was not confirmed",
            local_target_cleanup_rv=cleanup,
        )
    return replace(manifest, local_target_cleanup_rv=cleanup)


def _probe_capabilities(
    module: Path,
    interface: str,
    slot: int,
    *,
    target_request: PrivateTargetRequest | None,
    alias_key: bytes | None = None,
    loaded: list[P11Module] | None = None,
) -> CapabilityManifest:
    load_failure = False
    selection_blocked = False
    established_slot: int | None = None
    target_proof = None
    alias_hint = None
    token_model = token_firmware = None
    try:
        if target_request is not None:
            require_request_module(target_request, module, interface)
        try:
            p11 = load_module(module, interface=interface)
        except Exception:
            load_failure = True
            raise
        if loaded is not None:
            loaded.append(p11)
        try:
            if target_request is None:
                slots = positioned_slots(p11, token_present=True)
            else:
                slots, complete = observed_present_positions(p11)
                inventory = observe_inventory_for_selector(
                    p11.raw,
                    [row.slot_id if row is not None else None for row in slots],
                    target_request.selector,
                    complete=complete,
                    include_firmware=alias_key is not None,
                )
                selected = resolve_target(target_request.selector, inventory)
                target_proof = seal_target(target_request, selected)
                actual = selected.observation
                if alias_key is not None:
                    token_model = public_metadata_text(actual.model, max_bytes=16)
                    token_firmware = actual.token_firmware
                if alias_key is not None and actual.serial and actual.manufacturer:
                    identity_material = json.dumps(
                        [actual.manufacturer, actual.serial],
                        ensure_ascii=False,
                        separators=(",", ":"),
                    ).encode("utf-8")
                    alias_hint = hmac.digest(alias_key, identity_material, "sha256").hex()
                slot = selected.slot_index
            # Single slot resolver (H-9): the old `slot >= len(slots)` guard let a
            # negative index wrap to the last slot. Out-of-range now raises
            # IndexError, caught below as an error manifest -- never a wrong slot.
            slot_obj = resolve_slot_id(slots, slot)
            assert slot_obj is not None  # The positional resolver rejects holes.
            candidate_slot = getattr(slot_obj, "slot_id", None)
            established_slot = candidate_slot if type(candidate_slot) is int else None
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
            target_proof=target_proof,
            local_alias_hint=alias_hint,
            local_token_model=token_model,
            local_token_firmware=token_firmware,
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
            profile_discovery_blocked=(
                selection_blocked and windows_status is None and target_request is None
            ),
            selected_slot_id=established_slot,
        )


def load_manifest(path: Path) -> CapabilityManifest:
    """Load a capability manifest from disk."""
    raw = json.loads(path.read_text(encoding="utf-8"))
    if "target_proof" in raw:
        raw["target_proof"] = decode_target_proof(raw["target_proof"])
    if "local_token_firmware" in raw:
        raw["local_token_firmware"] = public_metadata_version(raw["local_token_firmware"])
    return CapabilityManifest(**raw)


def save_manifest(path: Path, manifest: CapabilityManifest) -> None:
    """Persist a capability manifest as JSON."""
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = asdict(manifest)
    payload.pop("target_proof")
    if manifest.target_proof is not None:
        payload["target_proof"] = encode_target_proof(manifest.target_proof)
    for key in (
        "local_alias_hint",
        "local_target_cleanup_rv",
        "local_token_model",
        "local_token_firmware",
    ):
        if payload[key] is None:
            del payload[key]
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _build_mechanism_name_to_id() -> dict[str, int]:
    """Reverse mechanism map, mirroring MechanismCatalog.from_manifest exactly.

    Both the full ``CKM_`` spelling and the short spelling resolve, in the
    same iteration order, so an unknown name here is exactly the name the
    catalog drops there. Kept in sync manually: core must not import
    testcases (import cycle), so the tiny rule is duplicated, not shared.
    """
    name_to_id: dict[str, int] = {}
    for mech_id, mech_name in MECHANISM_NAMES.items():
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
                flags=_identity_entry_int(info, "flags", name),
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


def run_preflight_subprocess(
    module: Path,
    *,
    interface: str,
    slot: int,
    timeout: int,
    output_path: Path,
    counters: PreflightCounters | None = None,
    target_request: PrivateTargetRequest | None = None,
    provider_environment: Mapping[str, str] | None = None,
    alias_key: bytes | None = None,
) -> CapabilityManifest:
    """Probe capabilities in a fresh Python subprocess and load the manifest.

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

    if alias_key is not None and (
        len(alias_key) != 32 or target_request is None or provider_environment is None
    ):
        raise ValueError("Invalid private worker discovery authority")
    env = (
        preflight_child_env(counters)
        if provider_environment is None
        else preflight_child_env(counters, base=provider_environment)
    )
    if target_request is not None or provider_environment is not None or discovery_request_args():
        env = {k: v for k, v in env.items() if k.upper() not in ("P11TEST_PIN", "P11TEST_SO_PIN")}
    if target_request is not None:
        env[TARGET_REQUEST_ENV] = encode_target_request(target_request)
    if alias_key is not None:
        env[_LOCAL_ALIAS_KEY_ENV] = alias_key.hex()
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

    try:
        try:
            returncode = process.wait(timeout=timeout)
            observed_exit = True
        except subprocess.TimeoutExpired:
            process.kill()
            try:
                returncode = process.wait(timeout=_CLEANUP_WAIT_SECONDS)
                observed_exit = True
            except subprocess.TimeoutExpired:
                returncode = None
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
                error=f"preflight timed out after {timeout}s",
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
                process.wait(timeout=_CLEANUP_WAIT_SECONDS)
                observed_exit = True
            except BaseException:
                pass
        _retain("aborted", None, returncode=None, timed_out=False)
        raise

    if returncode == 0 and output_path.exists():
        try:
            manifest = load_manifest(output_path)
        except BaseException:
            # An unreadable manifest keeps today's propagation (recovery
            # treats it as dead), but the child's evidence is still retained:
            # exit-0 collection cannot prove never-entered, so it stays loud.
            _retain("error", None, returncode=returncode, timed_out=False)
            raise
        if (
            target_request is not None
            and manifest.status == "ok"
            and (
                manifest.target_proof is None
                or manifest.slot_index != manifest.target_proof.slot_index
                or manifest.selected_slot_id != manifest.target_proof.raw_id
                or manifest.module_path != str(module)
                or manifest.requested_interface != interface
                or (alias_key is not None and manifest.local_target_cleanup_rv != 0)
            )
        ):
            manifest = CapabilityManifest(
                status="error",
                module_path=str(module),
                requested_interface=interface,
                interface_version=None,
                slot_index=slot,
                slot_count=None,
                mechanisms=[],
                reason="target_unconfirmed",
                error="Preflight did not return a confirmed bound target",
            )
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
            error=f"preflight crashed ({crash_detail_name(returncode)})",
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
    transferred = os.environ.pop(TARGET_REQUEST_ENV, None)
    alias_stamp = os.environ.pop(_LOCAL_ALIAS_KEY_ENV, None)
    if transferred is None and alias_stamp is None:
        manifest = probe_capabilities(Path(args.module), interface=args.interface, slot=args.slot)
    else:
        try:
            if transferred is None:
                raise ValueError
            request = decode_target_request(transferred)
            alias_key = None if alias_stamp is None else bytes.fromhex(alias_stamp)
            if alias_key is not None and len(alias_key) != 32:
                raise ValueError
        except ValueError:
            manifest = CapabilityManifest(
                status="error",
                module_path=str(args.module),
                requested_interface=args.interface,
                interface_version=None,
                slot_index=args.slot,
                slot_count=None,
                mechanisms=[],
                reason="target_unconfirmed",
                error="Private target request is invalid",
            )
        else:
            manifest = probe_capabilities(
                Path(args.module),
                interface=args.interface,
                slot=args.slot,
                target_request=request,
                alias_key=alias_key,
            )
    try:
        flush_counters()
    except CounterPersistenceError as exc:
        # The census ran but its tail cannot be accounted: fail the manifest
        # loud (harness reason) rather than certify an undercounted census.
        manifest = CapabilityManifest(
            status="error",
            module_path=str(args.module),
            requested_interface=args.interface,
            interface_version=None,
            slot_index=args.slot,
            slot_count=None,
            mechanisms=[],
            error=f"call-counter persistence failed: {exc}",
            reason=COUNTER_PERSISTENCE_REASON,
        )
    save_manifest(Path(args.output), manifest)


if __name__ == "__main__":
    main()
