"""Durability IO/registry/sidecar leaf (unit c of the durability split).

Filesystem and registry primitives: counters-dir resolution, registry files,
sidecar/supplement/recovery writes, tmp-file handling, and the fsync-free
crash-consistency helpers. Downward-closed: imports only stdlib plus
``counters_schema`` and ``report_log``; never the facade.

Private module: external importers use ``_counters_durability`` (the facade),
which re-exports every name below with is-identity except the two state
globals (``_dir_cache``, ``_replace_fallback_warned``), owned solely here.
"""

from __future__ import annotations

import errno
import hashlib
import json
import os
import signal
import stat
import sys
import time
import warnings
from collections.abc import Callable, Collection, Container, Iterable, Iterator, Mapping
from pathlib import Path
from typing import Any, Literal, NamedTuple

from pkcs11_check.core.counters_schema import (
    MAX_MECH_ID,
    PARTIAL_REPORT_TYPE,
    REGISTRY_DIRNAME,
    SESSION_REPORT_TYPE,
    TEST_ENTRY_PROPERTY,
    UNKNOWN_MODULE,
    is_birth_token,
    is_legacy_buckets_block,
    is_lost_key,
    is_module_first_block,
    is_probe_seq,
    is_registry_content,
    is_role,
    is_session_record,
    is_test_entry,
    is_worker_uuid,
    mint_filename_nonce,
    parse_registry_filename,
)
from pkcs11_check.core.report_log import (
    _ISOLATED_UNIT_REPORT_TYPE,
    REPORT_TYPE_KEY,
    TEST_REPORT_TYPE,
    iter_report_log_records,
    parse_report_log_line,
    user_property,
)

COUNTERS_DIR_ENV = "PKCS11_CHECK_COUNTERS_DIR"


#: Round stamp for corrupt sidecar runs: present-but-unusable (null,
#: mistyped) reads this sentinel, never the implicit round, so
#: explicitly corrupt rounds stay distinguishable from absent ones.
#: Reserved: a manual PKCS11_CHECK_RUN_ID=unknown would merge with
#: corrupt evidence (the CLI seeds structured run ids, never this).
_UNKNOWN_RUN = "unknown"


SIDECAR_SUFFIX = ".partial.json"


JOURNAL_SUFFIX = ".windows.jsonl"


RECOVERY_SUPPLEMENTS_SUFFIX = ".recovery-counters.jsonl"


#: Retained probe sidecars (``probe-<parent-uuid8>-<seq>-<nonce>.json``).
PROBE_FILE_PREFIX = "probe-"


PROBE_FILE_SUFFIX = ".json"


#: Consumed markers: a committed probe sidecar whose delete failed, renamed
#: to ``probe-consumed-<parent-uuid8>-<seq>-<nonce>.json`` (same content) so
#: orphan adoption suppresses it instead of folding it a second time.
PROBE_CONSUMED_PREFIX = "probe-consumed-"


#: Child-side spawn records (``spawn-<parent-uuid8>-<seq>-<nonce>.json``):
#: the probe child announces its own launch first, so a supervisor that
#: dies before its parent-side note flushes still leaves the launch
#: attributable (#88R23-1). Matches no other collector/sweep glob.
SPAWN_FILE_PREFIX = "spawn-"


class CounterPersistenceError(Exception):
    """Counter evidence could not be registered, flushed, or published.

    Raised child-side (registration/flush/publish paths in
    ``call_counters``), where it blocks the provider call: unregistered
    evidence would silently undercount. Parent-side collection never raises
    this (it warns and retains the files for a later pass instead), so a
    counter I/O failure can never fail a run's verdicts. Routing (CLI exit
    codes, pytest errors, preflight manifests) is Task 4's scope.
    """


_dir_cache: tuple[str | None, Path | None] = (None, None)


def durability_dir() -> Path | None:
    """Return the engaged counters dir, or None when durability is off.

    The parse (strip + ``Path``) is cached keyed on the exact env value,
    so the per-record callers pay one dict read plus a string compare;
    any env flip recomputes, so the cache can never go stale (and the
    returned ``Path`` is immutable, safe to share). The single-tuple
    store keeps concurrent readers tear-free.
    """
    global _dir_cache
    raw = os.environ.get(COUNTERS_DIR_ENV, "")
    cached_env, cached_dir = _dir_cache
    if raw == cached_env:
        return cached_dir
    stripped = raw.strip()
    fresh = Path(stripped) if stripped else None
    _dir_cache = (raw, fresh)
    return fresh


def counters_dir_for_state(state_file: Path | str) -> Path:
    """Return the legacy canonical counters dir for one isolated run series.

    Kept for retiring pre-N-C3 runs (fresh reset removes it); new series
    allocate :func:`counters_run_dir_for_state` instead, so a fresh run
    can never absorb a dead series' evidence through a reused directory.
    """
    state_path = Path(state_file).absolute()
    return state_path.with_name(f"{state_path.name}.counters")


def counters_run_dir_for_state(state_file: Path | str, nonce: str) -> Path:
    """Return a fresh-series counters dir: ``{state}.counters.{nonce}``.

    A pure function of the state path plus a per-invocation nonce, so the
    F-038 state guard still covers it (same-state runs are serialized;
    different-state runs use different names) with no separate guard
    entry. Resume reuses the state's recorded dir; fresh runs allocate a
    new one and retire the previous series' dir with its state.
    """
    # Absolute: the children get this path, and a module may change their
    # working directory.
    state_path = Path(state_file).absolute()
    return state_path.with_name(f"{state_path.name}.counters.{nonce}")


def _is_nonneg_int(value: object) -> bool:
    """Whether ``value`` is a non-negative int (bools rejected)."""
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _json_loads_evidence(raw: str) -> Any:
    """Decode evidence JSON; decoder-limit nesting reads as torn (#88R4).

    ``json.loads`` raises ``RecursionError`` (not ``ValueError``) past
    the decoder depth limit; every evidence caller treats it exactly
    like undecodable content. Never raises ``RecursionError``.
    """
    try:
        return json.loads(raw)
    except RecursionError as exc:
        raise ValueError(f"JSON exceeds decoder depth: {exc}") from exc


def _parse_registry_content(name: str, raw: str) -> dict[str, Any] | None:
    """Parse registry file content; None unless filename/shape/uuid all check out."""
    if parse_registry_filename(name) is None:
        return None
    try:
        content = _json_loads_evidence(raw)
    except ValueError:
        return None
    if not is_registry_content(content):
        return None
    if content["worker_uuid"] != parse_registry_filename(name):
        return None
    return dict(content)


def read_registry_file(path: Path | str) -> dict[str, Any] | None:
    """Read one registry file; torn/invalid/mismatched reads as absent (None)."""
    resolved = Path(path)
    try:
        raw = resolved.read_text(encoding="utf-8")
    except (OSError, ValueError):
        return None
    return _parse_registry_content(resolved.name, raw)


def _read_registry_file_strict(path: Path) -> tuple[str, dict[str, Any] | None, str | None]:
    """Read one registry file with failure classification (#88R31-4).

    Returns ``(status, content, digest)`` with status ``"ok"``,
    ``"unreadable"`` (an I/O fault that persisted across retries and
    must never authorize deletion or silent skipping),
    ``"torn"`` (undecodable or invalid content: deterministic, never
    retried), or ``"gone"`` (missing mid-pass: nothing to decide).
    The digest binds the bytes actually parsed, so held parent files
    stage as retryable cleanup targets (#88R27-3). Reads bytes
    (never text mode: newline translation would bind different bytes
    than the retry re-verifies). Never raises.
    """
    try:
        data = _read_bytes_with_retry(path)
    except FileNotFoundError:
        return ("gone", None, None)
    except OSError:
        return ("unreadable", None, None)
    except ValueError:
        return ("torn", None, None)
    try:
        raw = data.decode("utf-8")
    except ValueError:
        return ("torn", None, None)
    content = _parse_registry_content(path.name, raw)
    if content is None:
        return ("torn", None, None)
    return ("ok", content, hashlib.sha256(data).hexdigest())


def _read_registry_file_digested(path: Path) -> tuple[dict[str, Any] | None, str | None]:
    """Read one registry file plus the digest of its exact bytes (#88R27-3).

    Same validation as :func:`read_registry_file`, but the digest binds
    the bytes actually parsed (single read: no adjudication-vs-hash
    race), so held parent files stage as retryable cleanup targets.
    Delegates to the strict reader: transient faults retry, while a
    persistent fault still reads as absent (the collection path keeps
    its R2 skip contract for healed registries).
    """
    _status, content, digest = _read_registry_file_strict(path)
    return content, digest


def read_json_file(path: Path | str) -> Any | None:
    """Read one JSON file; missing/torn reads as absent (None, never raises)."""
    try:
        raw = Path(path).read_text(encoding="utf-8")
    except (OSError, ValueError):
        return None
    try:
        return _json_loads_evidence(raw)
    except ValueError:
        return None


def _read_json_evidence(path: Path) -> tuple[str, Any | None]:
    """Read a JSON evidence file, classifying the failure (#88R3-F5).

    Returns ``("ok", payload)``, ``("unreadable", None)`` (an I/O fault
    that must never authorize deletion), ``("torn", None)``
    (undecodable or invalid content: provably unusable evidence), or
    ``("gone", None)`` (a mid-pass race deleted the file: nothing to
    decide). Transient faults retry first, so "unreadable" means
    persistently unreadable. Never raises.
    """
    try:
        raw = _read_text_with_retry(path)
    except FileNotFoundError:
        return ("gone", None)
    except OSError:
        return ("unreadable", None)
    except ValueError:
        return ("torn", None)
    try:
        return ("ok", _json_loads_evidence(raw))
    except ValueError:
        return ("torn", None)


def _read_json_evidence_digested(path: Path) -> tuple[str, Any | None, str | None]:
    """Read JSON evidence plus the digest of the exact bytes parsed (#88R13-2).

    Same classification as ``_read_json_evidence``, but the digest binds
    the adjudicated bytes: decisions made from the payload carry it, so
    a later retry proves the file byte-identical (not merely
    re-readable) before acting on the old decision. Gone/unreadable
    yield None (no bytes to bind); torn yields the torn bytes' digest
    (stable debris identity). Never raises.
    """
    try:
        data = _read_bytes_with_retry(path)
    except FileNotFoundError:
        return ("gone", None, None)
    except OSError:
        return ("unreadable", None, None)
    digest = hashlib.sha256(data).hexdigest()
    try:
        return ("ok", _json_loads_evidence(data.decode("utf-8")), digest)
    except ValueError:
        return ("torn", None, digest)


#: OSError errnos worth a bounded retry inside a persistence write.
_TRANSIENT_WRITE_ERRNOS = frozenset({errno.EAGAIN, errno.EWOULDBLOCK, errno.EINTR})


#: Extra transient errnos on Windows (AV scanners/indexers briefly hold files).
_WIN32_TRANSIENT_WRITE_ERRNOS = frozenset({errno.EACCES, errno.EPERM})


#: Total write attempts per persistence call (initial + retries); the 1ms
#: backoff costs nothing on the healthy path (no failure, no sleep) and at
#: most ~2ms on a failing one.
_WRITE_RETRY_ATTEMPTS = 3


_WRITE_RETRY_BACKOFF_S = 0.001


def _is_transient_write_error(exc: OSError) -> bool:
    """Whether a failed persistence write is worth retrying (bounded, rare)."""
    if exc.errno in _TRANSIENT_WRITE_ERRNOS:
        return True
    return sys.platform == "win32" and exc.errno in _WIN32_TRANSIENT_WRITE_ERRNOS


#: Errnos that trigger the rename-over-existing fallback (M7): vboxsf-class
#: filesystems refuse atomic replace with EPERM/EACCES instead of renaming.
_REPLACE_FALLBACK_ERRNOS = frozenset({errno.EPERM, errno.EACCES})


_replace_fallback_warned = False


def _warn_replace_fallback_once(path: Path | str) -> None:
    """Warn once per process that atomic replace fell back (nonstandard FS)."""
    global _replace_fallback_warned
    if _replace_fallback_warned:
        return
    _replace_fallback_warned = True
    warnings.warn(
        f"counters persistence {path}: atomic replace refused; "
        "using fallback writes; prefer a native filesystem for counter durability",
        UserWarning,
        stacklevel=3,
    )


def _replace_with_fallback(tmp: Path | str, resolved: Path | str, text: str) -> bool:
    """Land tmp onto resolved despite rename-over-existing refusal (M7).

    Tries unlink+replace (atomicity preserved: a crash leaves resolved
    missing, which readers treat as absent), then a direct plain write
    (torn-on-crash, likewise fail-visible). The committed bytes are
    stashed first and restored best-effort when nothing lands, so total
    failure preserves the old snapshot instead of deleting it. A present
    but unstashable destination refuses the destructive path outright.
    Returns True when the payload landed; False leaves tmp for the
    caller to clean and the original error to raise. Callers warn on
    success.
    """
    tmp_path = Path(tmp)
    resolved_path = Path(resolved)
    try:
        old = resolved_path.read_bytes()
    except FileNotFoundError:
        old = None
    except OSError:
        # Present but unstashable (or unreadable): refuse the destructive
        # path rather than risk an unrestorable delete (F2b). Only
        # FileNotFoundError counts as absence; any other read error --
        # including a stat this probe never performs -- refuses, so the
        # caller raises CounterPersistenceError and cleans the tmp.
        return False
    try:
        resolved_path.unlink()
    except OSError:
        pass
    else:
        try:
            os.replace(tmp_path, resolved_path)
        except OSError:
            pass
        else:
            return True
    try:
        with open(resolved_path, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
    except OSError:
        if old is not None:
            try:
                resolved_path.write_bytes(old)
            except OSError:
                pass
        return False
    try:
        tmp_path.unlink(missing_ok=True)
    except OSError:
        pass
    return True


def write_sidecar_atomic(path: Path | str, payload: dict[str, Any]) -> None:
    """Write one sidecar atomically (tmp + replace; tmp cleaned on failure).

    A crash lands the old or the new content, never a mix; readers treat a
    torn file as absent. Transient write errors retry boundedly (each attempt
    cleans its tmp first), then raise. Rename-over-existing refusal (EPERM /
    EACCES, vboxsf-class filesystems) falls back to unlink+replace, then a
    direct plain write, warning once per process.

    Raises:
        CounterPersistenceError: When the payload cannot be encoded or written.
    """
    resolved = Path(path)
    try:
        text = json.dumps(payload)
    except (TypeError, ValueError) as exc:
        raise CounterPersistenceError(f"cannot encode sidecar {resolved}: {exc}") from exc
    tmp = resolved.with_name(f"{resolved.name}.tmp-{os.getpid()}-{mint_filename_nonce()}")
    for attempt in range(_WRITE_RETRY_ATTEMPTS):
        try:
            with open(tmp, "w", encoding="utf-8") as fh:
                fh.write(text)
                fh.flush()
        except OSError as exc:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass
            if attempt + 1 >= _WRITE_RETRY_ATTEMPTS or not _is_transient_write_error(exc):
                raise CounterPersistenceError(f"cannot write sidecar {resolved}: {exc}") from exc
            time.sleep(_WRITE_RETRY_BACKOFF_S)
            continue
        try:
            os.replace(tmp, resolved)
            return
        except OSError as exc:
            if exc.errno in _REPLACE_FALLBACK_ERRNOS and (
                attempt + 1 >= _WRITE_RETRY_ATTEMPTS or not _is_transient_write_error(exc)
            ):
                if _replace_with_fallback(tmp, resolved, text):
                    _warn_replace_fallback_once(resolved)
                    return
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass
            if attempt + 1 >= _WRITE_RETRY_ATTEMPTS or not _is_transient_write_error(exc):
                raise CounterPersistenceError(f"cannot write sidecar {resolved}: {exc}") from exc
            time.sleep(_WRITE_RETRY_BACKOFF_S)
            continue


def _pinning_backend() -> str | None:
    """Incarnation-pinning backend for this platform (#88R31-RF1).

    ``"pidfd"`` on Linux, ``"handle"`` on win32, None elsewhere
    (macOS, and a Python without it). A single dispatch point so tests can simulate backends
    by patching this one module attribute instead of process-global
    state (``sys.platform``/``os``).
    """
    if sys.platform.startswith("linux"):
        # Python has these only if it was built with the headers of Linux 5.3 or newer.
        both = hasattr(os, "pidfd_open") and hasattr(signal, "pidfd_send_signal")
        return "pidfd" if both else None
    if sys.platform == "win32":
        return "handle"
    return None


def _read_jsonl_lines(path: Path) -> list[bytes] | None:
    """Read one JSONL file as raw lines; None when unreadable (never raises)."""
    try:
        with path.open("rb") as fh:
            return fh.read().split(b"\n")
    except OSError:
        return None


def _iter_jsonl_line_records(lines: Iterable[bytes]) -> Iterator[dict[str, Any]]:
    """Yield parsed dict records from raw JSONL lines (bad lines skipped).

    Parses through the shared ``report_log`` line parser (never a local
    reimplementation): collection and extraction agree on record
    existence by construction, since a framing or decoding split
    between them silently breaks reconciliation (codex R3/R4).
    """
    for raw in lines:
        record = parse_report_log_line(raw)
        if record is not None:
            yield record


def _iter_valid_test_entries(
    snap: list[bytes],
) -> Iterator[tuple[str, str, dict[str, Any]]]:
    """Yield ``(uuid, nodeid, entry)`` for valid per-test entries.

    Shared 5-gate filter preamble (report type, nodeid shape,
    user-properties shape, test-entry match, worker-uuid match) for
    the committed-sets and folded-claims derivations, so the two
    filters cannot drift apart. ``uuid`` is narrowed to ``str``
    inside (``is_worker_uuid`` returns plain ``bool``).
    """
    for record in _iter_jsonl_line_records(snap):
        if record.get(REPORT_TYPE_KEY, TEST_REPORT_TYPE) != TEST_REPORT_TYPE:
            continue
        nodeid = record.get("nodeid")
        if not isinstance(nodeid, str) or not nodeid:
            continue
        if not isinstance(record.get("user_properties"), (list, tuple)):
            continue
        entry = user_property(record, TEST_ENTRY_PROPERTY)
        if not is_test_entry(entry):
            continue
        uuid = entry.get("worker_uuid")
        if not is_worker_uuid(uuid):
            continue
        assert isinstance(uuid, str)
        yield uuid, nodeid, entry


def _committed_from_jsonl_lines(
    lines: Iterable[bytes],
) -> tuple[set[tuple[str, str]], set[tuple[str, str]], set[tuple[str, str]]]:
    """Derive committed sets from already-read JSONL lines (#88R26-1).

    Sessions are authoritative for their whole producer; entries are
    authoritative per test window. Used to compute the sidecar gap (full
    entry supersedes same-(uuid, test) partial) and delete-after-commit.
    Session sets key on ``(run, uuid)`` exactly like the extractor's
    authority staging (absent run reads ``""``, malformed run skips the
    record): uuid-only matching would let a cross-round session divert
    a foreign checkpoint into the committed path and delete its gap
    (codex R5).

    Authority equals extractor acceptance: sessions gate on
    ``is_session_record`` and entries on the extractor's own first-match
    ``user_property`` gated by ``is_test_entry`` (``_parse_*`` reuse would
    cycle through ``call_counters``). Every gate-admitted record is one
    the extractor folds (identical pid/total/counters/uuid/role/round
    checks); the gate is only stricter (unknown keys, non-string
    isolation, partly-malformed receipts). That denied direction is
    writer-unreachable for entries (fixed keys, valid receipts,
    string isolation); for path choice and deletion the denied
    records void the staged proofs they supersede instead (#88R41-2:
    a fresh gap converges only inside the winner's cover, and
    voided staged proofs hold their sources until a new covering
    prior arrives or the operator adjudicates).
    The denied direction is NOT benign for orphan healing either (a
    gap-path heal would pierce the supersede the extractor applies),
    so healing consults the lenient set instead: every ``(run,
    uuid)`` with a first-accepted record, whatever the strict schema
    says (#88R40-3: a winner exists exactly where extraction stages
    authority). Overshoot there only ever yields spurious-incomplete,
    never silent-complete.

    Callers that need sessions and claims from the same file read once
    and derive both, so a fault between two reads can never split
    authority from claims. Session pairs derive from the shared
    first-accepted selection (#88R40-3): the strict pair is claimed
    iff the winning record passes the strict gate, and the lenient
    pair iff a winner exists at all (a winner exists exactly where
    extraction stages authority, which is what the healing guard
    must respect).
    """
    snap = list(lines)
    sessions: set[tuple[str, str]] = set()
    entries: set[tuple[str, str]] = set()
    lenient: set[tuple[str, str]] = set()
    for key, (record, _scope) in _first_accepted_sessions(snap).items():
        lenient.add(key)
        if is_session_record(record):
            sessions.add(key)
    for uuid, nodeid, _entry in _iter_valid_test_entries(snap):
        entries.add((uuid, nodeid))
    return sessions, entries, lenient


class _InvalidMarkerScope:
    """Sentinel scope: a marker line parsed but failed validity (#88R40-2)."""

    __slots__ = ()

    def __repr__(self) -> str:
        return "INVALID"


#: Session scope states: a valid ``(unit, attempt)``, ABSENT (None, no
#: marker line before the session), or INVALID (the singleton below, a
#: marker line parsed but failed validity).
_SessionScope = tuple[str, int] | None | _InvalidMarkerScope


_INVALID_SCOPE = _InvalidMarkerScope()


def _extractor_accepted_key(record: dict[str, Any]) -> tuple[str, str] | None:
    """Return ``(run, uuid)`` when the extractor folds this session record (#88R40-3).

    An exact mirror of the extractor's session acceptance
    (``_parse_session_counters`` plus the ``(run, uuid)`` authority key;
    a ``_parse_*`` import would cycle through ``call_counters``, so each
    check is restated): non-negative int pid/total/probes_lost (bools
    rejected), a well-formed round (absent reads implicit, present must
    be a non-empty string), exactly one valid counters shape (legacy
    buckets and module-first both through the frozen Task-1
    predicates), and a valid uuid/role when present-but-not-None. Like
    the extractor, isolation, receipts, lost keys, persistence
    markers, unknown keys, and present-None uuid/role never reject --
    the strict schema gate (:func:`is_session_record`) stays the
    separate AUTHORIZATION step each reader applies to the selected
    record. Uuid-less records return None: the extractor folds them
    but stages no ``(run, uuid)`` authority, so they select nothing.
    """
    if not _is_nonneg_int(record.get("pid")):
        return None
    total = record.get("total_calls")
    if not _is_nonneg_int(total):
        return None
    if not _is_nonneg_int(record.get("probes_lost")):
        return None
    run = record.get("run_id", "")
    if not isinstance(run, str) or not (run or "run_id" not in record):
        return None
    has_buckets = "buckets" in record
    has_modules = "by_module" in record
    if has_buckets == has_modules:
        return None
    if has_buckets:
        legacy = {"total_calls": total, "buckets": record["buckets"]}
        if not is_legacy_buckets_block(legacy):
            return None
    elif not is_module_first_block({"total_calls": total, "by_module": record["by_module"]}):
        return None
    uuid = record.get("worker_uuid")
    if uuid is not None and not is_worker_uuid(uuid):
        return None
    role = record.get("role")
    if role is not None and not is_role(role):
        return None
    if uuid is None:
        return None
    assert isinstance(run, str) and isinstance(uuid, str)
    return (run, uuid)


def _extractor_accepted_partial_key(record: Any) -> tuple[str, str] | None:
    """Return ``(run, uuid)`` when the extractor folds this partial (#88R41-5).

    An exact mirror of the extractor's partial acceptance
    (``_validate_staged_partial`` in ``_jsonl_extract``; a ``_parse_*``
    import would cycle, so each check is restated like
    :func:`_extractor_accepted_key`): exact ``truncated``, a valid
    uuid, a usable total, a well-formed round (absent reads implicit,
    present must be a non-empty string), exactly one valid counters
    shape (legacy buckets and module-first both through the frozen
    Task-1 predicates), and valid pid/role/probes_lost when present.
    Unknown keys never reject -- the strict schema gate stays the
    separate AUTHORIZATION step, never selection: a stricter cleanup
    validator must not promote a later partial the extractor skips.
    Lost records (and anything not a partial) return None: they never
    take the partial slot. Never raises.
    """
    if not isinstance(record, dict):
        return None
    if record.get(REPORT_TYPE_KEY) != PARTIAL_REPORT_TYPE:
        return None
    if record.get("truncated") is not True:
        return None
    uuid = record.get("worker_uuid")
    if not is_worker_uuid(uuid):
        return None
    total = record.get("total_calls")
    if not _is_nonneg_int(total):
        return None
    if "run_id" in record:
        run_id = record.get("run_id")
        if not isinstance(run_id, str) or not run_id:
            return None
        run = run_id
    else:
        run = ""
    has_buckets = "buckets" in record
    has_modules = "by_module" in record
    if has_buckets == has_modules:
        return None
    assert isinstance(total, int)
    if has_buckets:
        legacy = {"total_calls": total, "buckets": record["buckets"]}
        if not is_legacy_buckets_block(legacy):
            return None
    elif not is_module_first_block({"total_calls": total, "by_module": record["by_module"]}):
        return None
    if "pid" in record and not _is_nonneg_int(record.get("pid")):
        return None
    role = record.get("role")
    if role is not None and not is_role(role):
        return None
    if not _is_nonneg_int(record.get("probes_lost", 0)):
        return None
    assert isinstance(uuid, str)
    return (run, uuid)


def _staged_records_in_publication_order(
    staged_records: Any,
) -> Iterator[tuple[Any, dict[str, Any]]]:
    """Yield ``(unit, record)`` pairs in publication order (#88R41-FIX F4-3).

    The canonical emission order every staged harvest shares (the
    R41-5 selection): sorted units -- string units first, then
    non-string units by repr (the merged writer's order) -- and
    list order within each unit. Non-list unit payloads and
    non-dict records skip without deciding. Never raises.
    """
    if not isinstance(staged_records, dict):
        return
    units = sorted(unit for unit in staged_records if isinstance(unit, str))
    units.extend(sorted((unit for unit in staged_records if not isinstance(unit, str)), key=repr))
    for unit in units:
        per_unit = staged_records[unit]
        if not isinstance(per_unit, list):
            continue
        for record in per_unit:
            if not isinstance(record, dict):
                continue
            yield unit, record


def _first_accepted_sessions(
    lines: Iterable[bytes],
) -> dict[tuple[str, str], tuple[dict[str, Any], _SessionScope]]:
    """Select the extractor's first-accepted session per ``(run, uuid)`` (#88R40-3).

    SELECTION (which record the extractor folds) is shared by every
    session-derived durability reader; AUTHORIZATION (whether cleanup
    may act on it) stays the existing strict gate each reader applies
    to that SAME record. The extractor folds the first record per
    ``(run, uuid)`` that passes its acceptance predicate and skips
    later duplicates -- and skips malformed records, so a malformed
    first session cedes to an accepted second. Deriving from any other
    record lets a duplicate authorize deletion of evidence extraction
    ignores (loss keys), or publish under a scope extraction never
    saw. Each winner carries the marker state at its own position
    (the R40-2 tri-state machine, unchanged).

    A winner that fails the strict gate grants NO authority -- not
    even when a later duplicate would pass strict (an integer
    ``isolation`` wins extraction, which reads isolation as
    informational, but fails strict, which demands a string). That
    split is deliberate: no cleanup decision may rest on a record
    extraction ignores. What the uncommitted path then does with the
    evidence is decided downstream of this selection (#88R41-2):
    the republish still rides ``orphan_keys`` (union-always honored,
    #88R40-3b) alongside ``lost_keys``, so the loss survives exactly
    once whether or not the winner covers it (the staged authority
    supersedes the gap partial; the ledger dedups identical
    identities) -- but the sources hold unless the winner's counts
    AND unkeyed remainder cover the merged gap (#88R42-3), since the
    skipped partial authorizes no deletion. The remainder has no
    honored field, so an uncovered merged remainder holds the family
    (warned loudly, never silent); a covered remainder rides the
    winner's own remainder volume.
    """
    winners: dict[tuple[str, str], tuple[dict[str, Any], _SessionScope]] = {}
    current: _SessionScope = None
    for record in _iter_jsonl_line_records(lines):
        report_type = record.get(REPORT_TYPE_KEY, TEST_REPORT_TYPE)
        if report_type in ("SessionStart", "SessionFinish"):
            current = None
            continue
        if report_type == _ISOLATED_UNIT_REPORT_TYPE:
            target = record.get("target")
            attempt = record.get("attempt")
            if (
                isinstance(target, str)
                and target
                and isinstance(attempt, int)
                and not isinstance(attempt, bool)
            ):
                current = (target, attempt)
            else:
                current = _INVALID_SCOPE
            continue
        if report_type != SESSION_REPORT_TYPE:
            continue
        key = _extractor_accepted_key(record)
        if key is None or key in winners:
            continue
        winners[key] = (record, current)
    return winners


def _record_valid_loss_keys(record: dict[str, Any]) -> frozenset[tuple[str, int]]:
    """Valid lost-key set of a session/staged record, extractor-faithful (#88R41-3).

    Mirrors the extractor's ``_parse_lost_keys_list`` exactly (a
    ``_parse_*`` import would cycle through ``call_counters``, so the
    check is restated): item-tolerant :func:`is_lost_key` validation
    plus set dedup. A duplicated or malformed entry never inflates
    the keyed volume -- skipped pairs conserve into the unkeyed
    remainder instead of dropping. ``orphan_keys`` and
    ``recovered_keys`` stay outside (different facts). Never raises.
    """
    keys = record.get("lost_keys")
    if not isinstance(keys, list):
        return frozenset()
    return frozenset(
        (entry["parent_uuid"], entry["probe_seq"]) for entry in keys if is_lost_key(entry)
    )


class _OwnerCensus(NamedTuple):
    """Producer-identity scan with fault scope (#88R44-[A]r16).

    ``degraded`` maps each probe prefix to ``(key, claimed, kind)``
    fault causes, where ``key`` is the faulting file's root-relative
    path (basenames collide across directories, #88R44-[A]r18) and
    ``kind`` is ``"torn"`` (bytes prove non-evidence) or ``"opaque"``
    (bytes unknown or unusable). ``trusted`` lists uuids with clean
    evidence (name-matched registries, consistent sidecars):
    contradictory bodies count for completeness but never authorize
    deletion (#88R44-[A]r19). ``trusted_by`` records which
    root-relative path attested each trusted uuid, so deletion
    can re-verify the basis instead of trusting the scan
    (#88R44-[A]r21). ``unbound`` names the root-relative paths
    whose evidence raised global attribution uncertainty, so
    stall voices can name the blocking file (#88R44-[A]r18).
    """

    uuids: frozenset[str]
    degraded: dict[str, frozenset[tuple[str, str, str]]]
    inventory_failed: bool
    identity_unbound: bool = False
    unbound: frozenset[str] = frozenset()
    trusted: frozenset[str] = frozenset()
    trusted_by: frozenset[tuple[str, str]] = frozenset()

    @property
    def complete(self) -> bool:
        """No fault of any scope (legacy global-completeness bit)."""
        return not self.degraded and not self.inventory_failed and not self.identity_unbound

    def prefix_blind(self, root: Path, prefix: str) -> bool:
        """Whether one prefix cannot prove non-collision.

        Unbound evidence blinds every prefix
        (#88R44-[A]r17): an unreadable sidecar's true owner -- and a
        readable filename/body contradiction's honest reading --
        could sit under any prefix. Per-prefix causes filter by existence
        (#88R44-[A]r19): the filesystem is the shared truth, so a
        same-pass reap clears its own cause without bookkeeping.
        """
        if self.inventory_failed or self.identity_unbound:
            return True
        return any(
            _path_state(root / key) != "missing" for key, _, _ in self.degraded.get(prefix, ())
        )

    def blind_except(self, root: Path, prefix: str, uuid: str) -> bool:
        """Whether non-collision is unprovable apart from one owner itself.

        For torn-evidence decisions about that owner's file: the
        owner's own unreadability must not veto its own disposition
        (else mutual debris stalls on itself -- a torn registry's
        true uuid, if it names a real producer at all, equals its
        filename, so same-owner faults cannot hide a rival), but
        opaque faults naming anyone else must hold. Torn causes
        never hold (#88R44-[A]r19, Claude-5): garbage validates for
        nobody, so a torn file cannot surface a rival -- and it
        cannot satisfy the witness either (unknown owners never
        collide), making the hold vacuous. Only opaque causes
        (unreadable, ownerless, contradictory) can heal into a
        rival. Causes filter by existence: a reaped file holds
        nothing. Deliberately ignores ``identity_unbound``: the
        unbound-hold gate covers flag-plus-floating-probe at the
        call sites (#88R44-[A]r18), so this predicate answers only
        the scoped question. Note every opaque cause also raises
        the flag, so in production the opaque scan below is
        subsumed by that gate whenever a probe floats -- it stands
        as the documented scoped rule, as a backstop for direct
        callers, and for the inventory-failure arm, which has no
        flag and stays live.
        """
        if self.inventory_failed:
            return True
        for key, claimed, kind in self.degraded.get(prefix, ()):
            if kind != "opaque" or claimed == uuid:
                continue
            if _path_state(root / key) != "missing":
                return True
        return False


def _evidence_relkey(root: Path, path: Path) -> str:
    """Root-relative key for a census fault entry (#88R44-[A]r18).

    Basenames collide across directories (junk in registrations/
    can share a root sidecar's name), so fault entries key by
    path (#88R44-[A]r19 replaced subtraction with existence
    filtering; the keys still disambiguate). Falls back to the
    bare name when unrelatable (outside-root linked paths, which
    are retained-never-reaped, so the fallback never wrongly
    matches). Never raises.
    """
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return path.name


def _warn_sidecar_contradiction(name: str, claimed: str, body: object) -> None:
    """Voice a sidecar filename/body contradiction (#88R44-[A]r22).

    Shared by the committed and run-credit arms: both used to
    retain with no exit at all (Codex R21 test note). The exit
    is verify-first like every registry mismatch -- a blind
    rename trusts the body, but the body may be the lie.
    Ownerless bodies (readable dicts with no owner identity)
    take a body-repair-or-archival exit instead (#88R44-[A]r23,
    Codex R22-4; reworked #88R44-[A]r24, Codex R23-2; dual
    binding #88R44-[A]r25, Codex R24-3): the census files them
    as opaque/global, so a scoped contradiction voice would
    misdirect archival -- and a rename cannot clear the hold
    (the body stays ownerless), so rename advice is reserved
    for readable mismatches whose body can attest the verified
    destination.
    """
    if not is_worker_uuid(body):
        warnings.warn(
            f"sidecar {name} carries no owner identity and could belong "
            "to anyone; retained as ambiguity evidence; exit: establish "
            "the owner against independent evidence (provider records, "
            "sibling files, operator log) without overwriting any "
            "identity, then either repair the body to name the verified "
            "owner and bind the filename to match it (rename without "
            "overwriting; either half alone still holds) or archive "
            "the file outside the counters directory together with any "
            "probe/marker evidence that cannot be tied to a single "
            "other owner, then rerun",
            UserWarning,
            stacklevel=3,
        )
        return
    assert isinstance(body, str)
    prefixes = sorted({claimed[:8], body[:8]})
    warnings.warn(
        f"sidecar {name} body contradicts its filename; retained as "
        "contradiction evidence; exit: verify against independent "
        "evidence which side is authoritative without overwriting "
        "any identity, then either rename to the verified binding "
        "(establish the destination producer family first -- it "
        "must already be live under that uuid) or archive it "
        "outside the counters directory together "
        f"with any probe/marker evidence under prefixes {', '.join(prefixes)}, "
        "then rerun",
        UserWarning,
        stacklevel=3,
    )


def _contradictory_registry_owner(name: str, raw: str | None) -> str | None:
    """Body uuid when readable bytes contradict the filename, else None (#88R44-[A]r20).

    A readable registry body naming a different owner than its
    filename -- or naming one under an unparseable filename -- is
    contradiction evidence, never debris. Shared by the reap
    triage and its recheck so both reads classify identically.
    Never raises.
    """
    if raw is None:
        return None
    try:
        body = _json_loads_evidence(raw)
    except ValueError:
        return None
    owner = body.get("worker_uuid") if isinstance(body, dict) else None
    if not is_worker_uuid(owner):
        return None
    if owner == parse_registry_filename(name):
        return None
    assert isinstance(owner, str)
    return owner


def _parse_probe_filename(name: str) -> tuple[str, int] | None:
    """Return ``(parent prefix, seq)`` bound by a probe sidecar filename, else None."""
    if not name.startswith(PROBE_FILE_PREFIX) or not name.endswith(PROBE_FILE_SUFFIX):
        return None
    stem = name[len(PROBE_FILE_PREFIX) : -len(PROBE_FILE_SUFFIX)]
    parts = stem.split("-")
    if len(parts) != 3:
        return None
    parent8, seq, nonce = parts
    if len(parent8) != 8 or any(char not in "0123456789abcdef" for char in parent8):
        return None
    if not nonce or not seq.isascii() or not seq.isdigit():
        return None
    return (parent8, int(seq))


def _parse_consumed_probe_filename(name: str) -> tuple[str, int] | None:
    """Return ``(owner claim, seq)`` bound by a consumed-marker name, else None.

    The owner claim is the full 32-hex parent uuid for new markers
    (#88R5-4: routable by owner even when unreadable) or the legacy
    8-hex parent prefix.
    """
    if not name.startswith(PROBE_CONSUMED_PREFIX) or not name.endswith(PROBE_FILE_SUFFIX):
        return None
    stem = name[len(PROBE_CONSUMED_PREFIX) : -len(PROBE_FILE_SUFFIX)]
    parts = stem.split("-")
    if len(parts) != 3:
        return None
    owner, seq, nonce = parts
    if len(owner) not in (8, 32) or any(char not in "0123456789abcdef" for char in owner):
        return None
    if not nonce or not seq.isascii() or not seq.isdigit():
        return None
    return (owner, int(seq))


def _parse_probe_orphan_payload(
    data: Any,
) -> (
    tuple[
        str,
        int,
        list[Any],
        frozenset[tuple[str, int]],
        dict[str, Any],
        bool,
        int,
        bool,
        int | None,
        int | None,
    ]
    | None
):
    """Parse one decoded probe sidecar/marker payload (#88R5).

    Returns ``(child_uuid, seq, counters, keys, identity, finalized,
    adopted, vacuous_ok)`` plus the trailing writer incarnation
    ``(pid, birth_token)`` (#88R3, each None unless well-typed):
    quiescence binds the slot to a dead or recycled writer, never a
    live one. Pure: callers own the (single, retrying) read, so a
    transient fault heals inside that read and the healed payload is
    parsed -- never discarded (#88R5-1).

    ``identity`` is the F2 self-describing block (parent_uuid/run_id/unit/
    attempt/role/isolation, each present only when well-typed); legacy
    sidecars yield ``{}``. ``finalized`` is False for explicit
    mid-run snapshots (absent or explicit ``true`` reads finalized:
    legacy and exit writes; any other present value reads
    non-finalized, failing closed toward a named loss). ``adopted`` is
    the unkeyed remainder this orphan contributes: a valid scalar is
    the child's TOTAL (keyed + unkeyed), so adoption forwards the
    remainder over the surviving valid keys; without a usable total
    (absent, zero, or malformed scalar) each malformed item floors one
    unkeyed loss on its own and valid keys are never subtracted (they
    were never inside any total). ``vacuous_ok`` is True only beside
    an absent-or-zero scalar with clean keys (a malformed scalar is
    unknown, never zero-evidence). Counts still fold in every case.
    Returns None unless the core shape parses.
    """
    if not isinstance(data, dict):
        return None
    uuid = data.get("worker_uuid")
    seq = data.get("probe_seq")
    counters = data.get("counters")
    if not is_worker_uuid(uuid):
        return None
    if not _is_nonneg_int(seq):
        return None
    if not isinstance(counters, (list, tuple)):
        return None
    assert isinstance(uuid, str) and isinstance(seq, int)
    raw_keys = data.get("lost_keys", ())
    keys: set[tuple[str, int]] = set()
    # Malformed key items degrade to unkeyed losses instead of
    # vanishing: each proves a loss occurred without naming it, which
    # is exactly what the unkeyed remainder means. A non-list field
    # counts one corrupt blob; explicit null reads absent (matches the
    # ingest parser's tolerance). Without this, malformed keys would
    # drop silently AND read vacuous (codex R5).
    malformed_keys = 0
    if raw_keys is None:
        pass
    elif isinstance(raw_keys, (list, tuple)):
        for entry in raw_keys:
            if is_lost_key(entry):
                keys.add((entry["parent_uuid"], entry["probe_seq"]))
            else:
                malformed_keys += 1
    else:
        malformed_keys = 1
    identity: dict[str, Any] = {}
    parent = data.get("parent_uuid")
    if is_worker_uuid(parent):
        identity["parent_uuid"] = parent
    for field in ("run_id", "unit", "role", "isolation"):
        value = data.get(field)
        if isinstance(value, str) and value:
            identity[field] = value
    attempt = data.get("attempt")
    if _is_nonneg_int(attempt):
        # Parsed for evidence completeness; the reunion matches run/unit
        # only (an exact parent_uuid implies the registration and hence
        # the attempt, so matching it would be vacuous).
        identity["attempt"] = attempt
    finalized = data.get("finalized", True) is True
    # The remainder is computed here (the reader holds every fact: the
    # fold cannot tell a total from a floor). A positive total
    # provably counted something -- in-memory keys are always
    # valid-shaped when counted, so malformed items were inside it and
    # the remainder already carries them. A zero total counted
    # nothing, so malformed items beside it bump loud rather than
    # trust the zero (codex R7-F3).
    if "probes_lost" not in data:
        adopted = malformed_keys
        vacuous_ok = malformed_keys == 0
    elif _is_nonneg_int(data["probes_lost"]):
        assert isinstance(data["probes_lost"], int)
        total = data["probes_lost"]
        adopted = max(0, total - len(keys)) + (malformed_keys if total == 0 else 0)
        vacuous_ok = total == 0 and malformed_keys == 0
    elif malformed_keys:
        adopted = malformed_keys
        vacuous_ok = False
    else:
        adopted = 0
        vacuous_ok = False
    pid = data.get("pid")
    birth = data.get("birth_token")
    return (
        uuid,
        seq,
        list(counters),
        frozenset(keys),
        identity,
        finalized,
        adopted,
        vacuous_ok,
        pid if _is_nonneg_int(pid) else None,
        birth if is_birth_token(birth) else None,
    )


def _parse_probe_flat_row(row: Any) -> tuple[str, str, int | None, int, int | None] | None:
    """Validate one flat counter row (mirrors the live ingest parser)."""
    if not isinstance(row, (list, tuple)):
        return None
    mech: Any = None
    if len(row) == 3:
        module: Any = UNKNOWN_MODULE
        fn, rv, count = row[0], row[1], row[2]
    elif len(row) == 4:
        module, fn, rv, count = row[0], row[1], row[2], row[3]
    elif len(row) == 5:
        module, fn, rv, count, mech = row[0], row[1], row[2], row[3], row[4]
    else:
        return None
    if not isinstance(module, str):
        return None
    if not isinstance(fn, str) or not fn:
        return None
    if rv is not None and (not isinstance(rv, int) or isinstance(rv, bool) or rv < 0):
        return None
    if not isinstance(count, int) or isinstance(count, bool) or count <= 0:
        return None
    if mech is not None and (
        not isinstance(mech, int) or isinstance(mech, bool) or mech < 0 or mech > MAX_MECH_ID
    ):
        return None
    return (module, fn, rv, count, mech)


def _probe_rows_garbage_count(rows: list[Any]) -> int:
    """Count rows no valid parse accepts (garbage identity for coherence).

    Grouping drops garbage silently, so two row sets can group
    identically while proving different things (one malformed row vs
    none). The count travels beside the groups: coherence requires
    equal garbage, and heals require none (#88R21-6).
    """
    return sum(1 for row in rows if _parse_probe_flat_row(row) is None)


def _int_stamp_clash(mine: Any, theirs: Any) -> bool:
    """Whether two stated int stamps contradict (bools never match)."""
    if mine is None or theirs is None:
        return False
    return type(mine) is not int or type(theirs) is not int or mine != theirs


def _str_stamp_clash(mine: Any, theirs: Any) -> bool:
    """Whether two stated string stamps contradict."""
    if mine is None or theirs is None:
        return False
    return not isinstance(mine, str) or not isinstance(theirs, str) or mine != theirs


def _tmp_stamp_clash(
    payload: dict[str, Any],
    identity: dict[str, Any],
    producer_run: str | None,
    producer_unit: str | None,
    orphan_pid: int | None = None,
    orphan_birth: int | None = None,
    producer_uuid: str | None = None,
) -> bool:
    """Whether a probe tmp's stamps contradict its orphan or producer (#88R3).

    Each F2 stamp (parent, run, unit, attempt) disqualifies only on an
    explicit contradiction with the orphan's -- a side that does not
    state a stamp cannot contradict on it (legacy orphans state
    nothing). The producer's identity (uuid, run, unit) additionally
    disqualifies a tmp that contradicts the collecting pass, so a
    legacy orphan cannot launder a cross-producer tmp past the reunion
    checks. The writer incarnation (pid, birth) disqualifies on
    contradiction the same way: a tmp from another incarnation never
    replays. Integer stamps compare type-strictly (a JSON ``true``
    never equals sequence ``1``).
    """
    for key in ("parent_uuid", "run_id", "unit"):
        if _str_stamp_clash(payload.get(key), identity.get(key)):
            return True
    if _int_stamp_clash(payload.get("attempt"), identity.get("attempt")):
        return True
    if _str_stamp_clash(payload.get("run_id"), producer_run):
        return True
    if _str_stamp_clash(payload.get("unit"), producer_unit):
        return True
    if _str_stamp_clash(payload.get("parent_uuid"), producer_uuid):
        return True
    tmp_pid = payload.get("pid")
    if orphan_pid is not None and tmp_pid is not None:
        if type(tmp_pid) is not int or tmp_pid != orphan_pid:
            return True
    tmp_birth = payload.get("birth_token")
    if orphan_birth is not None and tmp_birth is not None:
        if type(tmp_birth) is not int or tmp_birth != orphan_birth:
            return True
    return False


def _sidecar_loss_keys(sidecar: Any | None) -> set[tuple[str, int]]:
    """Return the sidecar's keyed-loss set (tolerantly parsed, never raises).

    Keys are read from the sidecar only, never the journal: with K=1
    every loss mutation flushes the sidecar immediately, so its key set
    is always at least as current as any journal window (a union there
    would be set-idempotent but pointless).
    """
    if not isinstance(sidecar, dict):
        return set()
    raw = sidecar.get("lost_keys", ())
    if not isinstance(raw, (list, tuple)):
        return set()
    return {(entry["parent_uuid"], entry["probe_seq"]) for entry in raw if is_lost_key(entry)}


def _journal_for_sidecar(sidecar_path: Path) -> Path:
    """Return the journal path derived from a sidecar path (same stem)."""
    if sidecar_path.name.endswith(SIDECAR_SUFFIX):
        stem = sidecar_path.name[: -len(SIDECAR_SUFFIX)]
    else:
        stem = sidecar_path.name
    return sidecar_path.with_name(stem + JOURNAL_SUFFIX)


def _usable_sidecar_field(raw: str) -> Path | None:
    """A registry sidecar field as a path, else None (Claude Q3 M2).

    Registry fields are untrusted bytes: ``"/"`` and ``"."`` carry an
    empty basename (journal derivation raises) and null bytes break
    :class:`Path` construction itself. Only those crash shapes read
    as None -- every other field keeps its pre-existing handling
    (in particular M8's outside-path loudness: an outside field
    still reaches consume and warns). Callers on deletion paths
    read None as absent for the veto (so the consult still runs
    and voices) but gate removal on usability -- absent must
    never authorize deletion (Codex R44-1); preview voices on
    None; retained counting counts the registry alone. Content
    adjudication keeps its own reads and null-guards only. Never
    raises.
    """
    if not raw or "\0" in raw:
        return None
    try:
        candidate = Path(raw)
    except ValueError:
        return None
    if not candidate.name:
        return None
    return candidate


def _normdot(path: str) -> str:
    """Collapse ``.`` components but never ``..`` (Codex R50-minor).

    Dots name self, so dropping them is exact; ``..`` across a
    symlink depends on live resolution, so it stays for the
    resolver (or stays textual in the fallback, where merging
    nothing beats merging wrongly). Both separators split on
    Windows (Codex R51-minor): fields may use forward slashes
    where the native separator is the backslash. Total (never
    raises).
    """
    if os.path.altsep is not None:
        path = path.replace(os.path.altsep, os.sep)
    drive, rest = os.path.splitdrive(path)
    leading = rest.startswith(os.sep)
    parts = [part for part in rest.split(os.sep) if part not in ("", ".")]
    rebuilt = os.sep.join(parts)
    if leading:
        rebuilt = os.sep + rebuilt
    return drive + rebuilt if rebuilt else drive or "."


def _identity_key(path: str) -> str:
    """Canonical file-identity key for one lexical path (Codex R49-1).

    The resolved parent plus the normcased basename: two
    spellings name one file exactly when these agree --
    relative vs absolute under a stable working directory, and
    ``..`` across symlinks, which pure-textual normalization
    mis-collapses (it would merge ``root/hop/../x`` with
    ``root/x`` when ``hop`` points elsewhere). Total (never
    raises): the parent resolves strictly, so an unresolvable
    parent (missing, looping, unreadable) falls back to the
    un-collapsed spelling instead of merging onto a valid entry
    (Codex R50-minor); a dead working directory falls back to
    the raw spelling. NUL bytes survive opaquely in the key
    (keys are compared, never opened; registry fields guard NUL
    upstream). Case follows the platform convention, not the
    volume's (residual: case-insensitive POSIX volumes and
    case-sensitive Windows directories with adversarial case
    twins -- strictly narrower than the accepted classes, and
    moot against adversaries who can plant files anyway).
    Comparison only -- records keep original spellings so
    re-verification re-resolves them. Used for conflict
    detection only; rendering matches exact spellings (Codex
    R50-1: a live scan at render time could substitute another
    base's target under a transient redirect).
    """
    parent, name = os.path.split(os.fspath(path))
    try:
        resolved_parent = os.path.realpath(parent or ".", strict=True)
    except (OSError, RuntimeError, ValueError):
        try:
            anchor = os.getcwd()
        except OSError:
            return os.fspath(path)
        if os.path.isabs(parent):
            resolved_parent = _normdot(parent)
        else:
            resolved_parent = _normdot(os.path.join(anchor, parent or "."))
    return os.path.join(resolved_parent, os.path.normcase(name))


def _match_identity(records: Mapping[str, Any], path: str) -> tuple[bool, Any]:
    """First same-file record for a spelling, else (False, None).

    Compares :func:`_identity_key` values, so equivalent
    spellings (relative vs absolute, ``..`` across links) meet
    as one record (Codex R49-1). Linear scan: record sets stay
    tiny (bounded by family size), and sweeps are I/O-bound
    anyway. Never raises.
    """
    want = _identity_key(path)
    for lexical, recorded in records.items():
        if _identity_key(lexical) == want:
            return True, recorded
    return False, None


def _tmp_has_return_rows(payload: Any) -> bool:
    """Whether a parsed tmp payload carries any return rows (#88R3).

    Unions BOTH count forms (#88R39-6): a tmp with an empty
    ``in_progress`` block plus return-bearing ``counters`` rows is
    return-bearing (the old early return on the first form read such
    tmps as returnless and lost their returns). Dual-form bodies stay
    ambiguous (see the parentless malformed flag), but their returns
    still count here.
    """
    if not isinstance(payload, dict):
        return False
    in_progress = payload.get("in_progress")
    if isinstance(in_progress, dict):
        by_module = in_progress.get("by_module")
        if isinstance(by_module, dict):
            for module_block in by_module.values():
                if not isinstance(module_block, dict):
                    continue
                buckets = module_block.get("buckets")
                if not isinstance(buckets, dict):
                    continue
                for bucket_block in buckets.values():
                    if not isinstance(bucket_block, dict):
                        continue
                    by_fn = bucket_block.get("by_fn")
                    if not isinstance(by_fn, dict):
                        continue
                    for leaf in by_fn.values():
                        if isinstance(leaf, dict) and leaf.get("by_rv"):
                            return True
    # No early return: both forms union (a dict in_progress without
    # returns must not mask return-bearing counters rows, #88R39-6).
    counters = payload.get("counters")
    if isinstance(counters, list):
        for row in counters:
            parsed = _parse_probe_flat_row(row)
            if parsed is not None and parsed[2] is not None:
                return True
    return False


def _tmp_body_proves_empty(payload: Any) -> bool:
    """Whether a returnless tmp body proves its own emptiness (#88R39-6).

    Validity half of debris classification (the caller establishes
    returnlessness first): exactly one valid count shape proves
    emptiness -- a module-first ``in_progress`` block or an
    all-parsing ``counters`` row list. A malformed block proves no
    emptiness (invalid block, non-list or garbage-bearing rows), and
    dual-form bodies are ambiguous (honest writers emit exactly one
    count shape, so no false positives): both hold instead of
    recording debris. Bodies with neither shape carry no counts in
    any known channel and read debris as before. Never raises.
    """
    if not isinstance(payload, dict):
        return False
    # Presence (not value) classifies (#88R40-1): honest writers omit
    # an arm they do not emit and never write null -- the producer
    # flush always sets a dict block (call_counters.py:303) and never
    # a counters key, while the probe writer always sets a row list
    # (see write_probe_sidecar :2044) and never an in_progress key --
    # so a present-but-null arm is malformed and both keys present
    # (any values) is dual-form.
    in_progress = payload.get("in_progress")
    counters = payload.get("counters")
    has_in_progress = "in_progress" in payload
    has_counters = "counters" in payload
    if has_in_progress and has_counters:
        return False
    if has_in_progress:
        return is_module_first_block(in_progress)
    if has_counters:
        return isinstance(counters, list) and _probe_rows_garbage_count(counters) == 0
    return True


def _tmp_has_unresolved_content(payload: Any) -> bool:
    """Whether a parsed tmp payload carries unaccounted evidence (#88R34-1).

    Returns, loss metadata, or suppression-bearing coverage all need
    final-accounting authority before deletion: a loss-only checkpoint
    with a failed replay gate is evidence, not debris. Only proved
    debris (torn, or complete with no returns, no loss, and no
    coverage) prunes content-only. Present-but-zero loss scalars and
    empty key lists are clean; mistyped scalars (including explicit
    null, #88R43-F3b) hold (fail closed). Never raises.
    """
    if _tmp_has_return_rows(payload):
        return True
    if not isinstance(payload, dict):
        return False
    if "probes_lost" in payload and payload["probes_lost"] != 0:
        return True
    for field in ("lost_keys", "receipts", "consumed_probes"):
        items = payload.get(field)
        if isinstance(items, list) and items:
            return True
    return False


def _sha256_file_hex(path: Path) -> str | None:
    """Hex digest of a file's bytes, else None (missing/unreadable). Never raises."""
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return None


def _marker_slot_name(marker_name: str) -> str | None:
    """Original slot name for a consumed marker, else None (#88R10-2)."""
    if not marker_name.startswith(PROBE_CONSUMED_PREFIX):
        return None
    if not marker_name.endswith(PROBE_FILE_SUFFIX):
        return None
    stem = marker_name[len(PROBE_CONSUMED_PREFIX) : -len(PROBE_FILE_SUFFIX)]
    parts = stem.split("-")
    if len(parts) != 3:
        return None
    owner, seq, nonce = parts
    return f"{PROBE_FILE_PREFIX}{owner[:8]}-{seq}-{nonce}{PROBE_FILE_SUFFIX}"


def _slot_tmp_presence(
    root: Path,
    slot_name: str,
    digests: dict[str, str] | None = None,
    bound_out: set[str] | None = None,
) -> tuple[set[str], set[str]] | None:
    """Present and return-carrying rewrite tmp names at a slot (#88R22-3).

    Returns ``(present, with_returns)`` file-name sets, or None when
    enumeration itself faults. Debris digests record exactly as the
    unresolved check below (torn or validity-proven returnless reads
    only -- a malformed or dual-form block proves no emptiness, so it
    records nothing and holds through set-atomic authority, #88R39-6);
    a tmp carrying returns never inherits cleanup authorization from
    this informational scan (#88R17-3). Debris paths record in
    ``bound_out`` when given (#88R38-2). Never raises.
    """
    tmps = _list_tmp_paths(root, f"{slot_name}.tmp-")
    if tmps is None:
        return None
    present: set[str] = set()
    with_returns: set[str] = set()
    for tmp in tmps:
        status, payload, digest = _read_json_evidence_digested(tmp)
        if status == "gone":
            continue
        present.add(tmp.name)
        if status == "torn":
            if digest is not None and digests is not None:
                digests.setdefault(str(tmp), digest)
                if bound_out is not None:
                    bound_out.add(str(tmp))
            continue
        if status != "ok":
            return None
        if _tmp_has_return_rows(payload):
            with_returns.add(tmp.name)
            continue
        if not _tmp_body_proves_empty(payload):
            continue
        if digest is not None and digests is not None:
            digests.setdefault(str(tmp), digest)
            if bound_out is not None:
                bound_out.add(str(tmp))
    return (present, with_returns)


def _slot_rewrite_unresolved(
    root: Path,
    slot_name: str,
    digests: dict[str, str] | None = None,
    bound_out: set[str] | None = None,
) -> bool:
    """Whether a slot keeps an undecided rewrite tmp (#88R10-2).

    A tmp survives "undecided" only when it decodes and carries return
    rows: torn or returnless tmps are debris that converge through the
    normal replay/prune paths. Unreadable state (tmp listing refused,
    payload unreadable) fails closed: the caller must withhold recovery
    until the slot's latest word is provable. ``digests`` records
    debris only (torn or validity-proven returnless reads, #88R39-6):
    a tmp carrying returns the replay gate refused must never inherit
    cleanup authorization from this informational scan (#88R17-3).
    Debris paths record in ``bound_out`` when given (#88R38-2).
    None discards.
    """
    presence = _slot_tmp_presence(root, slot_name, digests, bound_out)
    return presence is None or len(presence[1]) > 0


def _slot_tmps_adjudicated(
    root: Path,
    slot_name: str,
    digests: dict[str, str] | None,
    observed: Collection[str] = (),
) -> bool:
    """Whether every surviving rewrite tmp at a slot was adjudicated stable (#88R19-1).

    A withheld marker reconciles only when the slot's latest word is
    fully accounted: each surviving tmp must be digest-listed (replayed
    or debris-ruled this pass -- a refused replacement is never listed)
    and byte-identical to its adjudication. Vanished tmps, listing
    faults, and untracked passes (no digest map) fail closed. Never raises.
    ``observed`` carries tmp names seen earlier this pass: a previously
    observed return tmp that no longer lists proves nothing landed --
    the writer may have unlinked it on failure -- so the hold stays
    instead of clearing on the empty listing (#88R22-3).
    """
    if digests is None:
        return False
    tmps = _list_tmp_paths(root, f"{slot_name}.tmp-")
    if tmps is None:
        return False
    if observed:
        present = {tmp.name for tmp in tmps}
        if any(name not in present for name in observed):
            return False
    for tmp in tmps:
        listed = digests.get(str(tmp))
        if listed is None:
            return False
        if _sha256_file_hex(tmp) != listed:
            return False
    return True


def _replay_baseline_usable(path: Path) -> bool:
    """Whether a sidecar file could anchor tmp replay (#88R3).

    The read is descriptor-verified nonblocking (#88R44-[A]r29,
    Codex R28-2): a FIFO baseline reads None instead of hanging
    the prune. Missing, torn, and nonregular baselines all read
    unusable, exactly as before.
    """
    raw = _read_regular_file_bytes(path)
    if raw is None:
        return False
    try:
        payload = _json_loads_evidence(raw.decode("utf-8"))
    except ValueError:
        return False
    if not isinstance(payload, dict):
        return False
    in_progress = payload.get("in_progress")
    if isinstance(in_progress, dict):
        return is_module_first_block(in_progress) and _is_nonneg_int(payload.get("journal_seq"))
    if isinstance(payload.get("counters"), list):
        # Single byte generation (#88R44-[A]r30, Codex R29-1):
        # the orphan parse runs on the already-read payload,
        # never a second read -- a FIFO swapped in after the
        # safe read must not hang the decision.
        return _parse_probe_orphan_payload(payload) is not None
    return False


def _read_bytes_with_retry(path: Path) -> bytes:
    """Read a file's bytes, retrying transient faults (AV locks); raises persistently."""
    attempts = 0
    while True:
        try:
            return path.read_bytes()
        except FileNotFoundError:
            raise
        except OSError:
            attempts += 1
            if attempts >= 3:
                raise
            time.sleep(0.001)


def _read_text_with_retry(path: Path) -> str:
    """Read a text file, retrying transient faults (AV locks); raises persistently."""
    attempts = 0
    while True:
        try:
            return path.read_text(encoding="utf-8")
        except FileNotFoundError:
            raise
        except ValueError:
            raise
        except OSError:
            attempts += 1
            if attempts >= 3:
                raise
            time.sleep(0.001)


def _unlink_quietly(path: Path) -> None:
    """Unlink one path; missing or failed unlinks never raise."""
    try:
        path.unlink(missing_ok=True)
    except OSError:
        pass


def _unlink_counted(path: Path) -> bool:
    """Unlink one path; True only when it is provably gone (#88R3-F5)."""
    _unlink_quietly(path)
    try:
        return not path.exists()
    except OSError:
        return False


#: Errnos proving absence (mirrors pathlib's own ignore set): anything
#: else from stat (EACCES, EPERM, EIO, ...) proves nothing and reads
#: unreadable instead of missing (#88R24-1).
_MISSING_ERRNOS = frozenset({errno.ENOENT, errno.ENOTDIR, errno.EBADF, errno.ELOOP})


PathState = Literal["present", "missing", "unreadable"]


def _path_state(path: Path | str) -> PathState:
    """Classify a path without misreading faults (#88R24-1).

    ``pathlib`` stat predicates disagree across versions (3.12/3.13
    re-raise EACCES; 3.14 swallows it as missing), and both shapes are
    wrong somewhere (a raw escape breaks the never-raises collectors;
    a silent misread lets cleanup publish through unreadable
    evidence). This lookup distinguishes all three outcomes uniformly:
    lstat success reads present (symlinks count: evidence paths are
    never links, so a link is suspicious-never-absent); missing errnos
    (plus unencodable paths) read missing; every other OSError reads
    unreadable. Callers fail closed on unreadable (defer/retain/hold),
    never as missing. Never raises.
    """
    try:
        os.stat(path, follow_symlinks=False)
    except OSError as exc:
        if exc.errno in _MISSING_ERRNOS:
            return "missing"
        return "unreadable"
    except ValueError:
        return "missing"
    return "present"


def _list_evidence_files(directory: Path, prefix: str, suffix: str) -> list[Path] | None:
    """List ``prefix*`` + ``suffix`` entries; None when enumeration faults (#88R24-1).

    Same contract as :func:`_list_tmp_paths` (a missing directory reads
    empty; any other OSError reads None): ``pathlib`` globbing swallows
    listing errors, which would silently strand evidence behind a
    missed file. Callers defer or hold on None, never proceed blind.
    ``os.scandir`` surfaces faults; matching is an exact literal
    prefix+suffix (equivalent to the glob for patterns without
    character classes). Never raises.
    """
    try:
        with os.scandir(directory) as entries:
            return sorted(
                directory / entry.name
                for entry in entries
                if entry.name.startswith(prefix) and entry.name.endswith(suffix)
            )
    except FileNotFoundError:
        return []
    except OSError:
        return None


def _list_tmp_paths(directory: Path, prefix: str | tuple[str, ...]) -> list[Path] | None:
    """List ``prefix*`` entries; None when enumeration itself faults (#88R7-4).

    ``pathlib`` globbing swallows listing errors (an EACCES reads as
    empty), which would silently strand tmps behind a deleted
    baseline. ``os.scandir`` surfaces them instead: a missing
    directory reads as empty (no tmps possible), any other OSError
    reads as None (callers hold or defer for retry). Never raises.
    """
    try:
        with os.scandir(directory) as entries:
            return sorted(
                directory / entry.name for entry in entries if entry.name.startswith(prefix)
            )
    except FileNotFoundError:
        return []
    except OSError:
        return None


def _sidecar_has_unadjudicated_tmps(
    sidecar_path: Path | None, staged_digests: Mapping[str, str]
) -> bool:
    """Whether a sidecar carries tmps no pass adjudicated (#88R41-FIX F5-1).

    True when any ``.tmp-*`` or ``.quarantined-*`` rewrite beside
    ``sidecar_path`` is present but not cleanup-authorized (absent
    from ``staged_digests`` or digest-mismatched -- a held, fresh,
    or rewritten tmp), or when the listing itself faults. A retry
    punches such baselines back through reunion instead of the
    reunion-free shortcut, so the binder re-adjudicates the tmp
    instead of stranding it behind an unverified consume (a held
    loss-only tmp would otherwise hold its baseline loudly
    forever). Authorized-and-identical tmps keep the shortcut: a
    prior pass adjudicated them and only the unlink faulted. None
    (no sidecar) reads False. Never raises.
    """
    if sidecar_path is None:
        return False
    for prefix in (f"{sidecar_path.name}.tmp-", f"{sidecar_path.name}.quarantined-"):
        listed = _list_tmp_paths(sidecar_path.parent, prefix)
        if listed is None:
            return True
        for tmp in listed:
            if _sha256_regular_file_hex(tmp) != staged_digests.get(str(tmp)):
                return True
    return False


def _tmp_base_str(path_str: str) -> str:
    """Strip the ``.tmp-<nonce>`` suffix from a rewrite-tmp path string.

    Splits on the filename only: a directory component may itself
    contain ``.tmp-`` (#88R15-4).
    """
    parent, name = str(Path(path_str).parent), Path(path_str).name
    return str(Path(parent) / name.split(".tmp-", 1)[0])


def _tmp_bytes_evolved(tmp: Path, bound: str) -> bool | None:
    """Whether a classified tmp's bytes changed since classification (#88R44-[A]r24).

    Re-reads via the nonblocking descriptor-verified digest and
    compares against the classified bytes: a replacement between
    classification and unlink must never inherit the debris
    verdict (Codex R23-1). None on verified absence (skip
    silently -- another pass owns the outcome); unreadable or
    nonregular reads as evolved (fail closed -- a FIFO swapped
    in reads None instead of hanging the recheck, Codex R24-2).
    Never raises.
    """
    current = _sha256_regular_file_hex(tmp)
    if current is not None:
        return current != bound
    if _path_state(tmp) == "missing":
        return None
    return True


def _prune_sidecar_tmps(
    path: Path,
    listed: Mapping[str, str] | None = None,
    *,
    root: Path | str,
    baseline_missing_observed: bool = False,
    held_tmps: Container[str] | None = None,
    preserved_out: set[str] | None = None,
    vetoed_baseline: bool = False,
) -> tuple[int, int, bool]:
    """Delete a sidecar's rewrite tmps except unadjudicable ones (#88R3).

    M8: tmps resolving outside root retain loudly with the held family,
    never prune (a planted baseline must never delete outside the
    counters dir).

    A tmp deletes when it proves debris (torn/unparseable, or
    validity-proven returnless -- a malformed or dual-form body proves
    no emptiness and holds instead, #88R39-6b) or when a usable
    baseline exists (its returns were replayed or ruled out upstream).
    Unreadable tmps (after retry) and complete-with-returns tmps
    without a usable baseline retain for a later pass or forensic
    review, named loudly (never silently). Every unlink re-verifies
    the classified bytes first (#88R44-[A]r24): an evolved tmp
    retains loudly with the held baseline instead of inheriting
    the debris verdict. The tmp inventory re-lists before return,
    and present names that were neither pruned nor deliberately
    retained hold the baseline (#88R44-[A]r27): recreated,
    repruned, or newly arrived evidence is unclassified until a
    fresh pass looks at it.
    ``listed`` maps adjudicated tmp paths to their byte digests (None
    keeps the legacy content-only rules): an unlisted or evolved tmp
    retains and holds its baseline instead of deleting unread
    (#88R13-2). Markers also cover their original slot's tmps (a
    marker rename orphans the slot glob otherwise).
    When the baseline was observed missing (``baseline_missing_observed``),
    a reappearing baseline must not authorize deletion: complete
    returns tmps without a digest match retain and hold the baseline,
    preserving the unadjudicated rewrite with the held family for
    operator adjudication (#88R33-1). Torn and validity-proven
    return-less tmps still prune as proved debris, and digest-matched
    tmps prune normally (their own bytes bind the authorization,
    independent of the blink).
    ``held_tmps`` carries staged preservation holds across passes: a
    listed tmp holds the same way (its returns were preserved
    unadjudicated by an earlier pass), and every tmp preserved this
    pass is reported via ``preserved_out`` for staging. Held tmp names
    carry the family uuid, so the barrier sweep-excludes their owners.
    Producer sidecars prune under a narrower listed rule (#88R34-1):
    an unlisted-or-evolved tmp carrying returns, loss, or coverage
    retains and holds (its reunion never ran or never accounted it),
    while proved debris (torn, or complete with none of those) still
    prunes content-only. Listed-and-matched producer tmps prune under
    the normal usable-gate, consistent with probes.
    Returns ``(removed, retained, hold_baseline)``: authoritative
    callers (the sweep) hold the baseline while any tmp unlink failed
    or any tmp stayed unreadable (#88R5-6/#88R6-3: a baseline removed
    around either would strand the tmp beyond re-discovery). Forensic
    retention of a classified-complete tmp never holds. A vetoed
    baseline retains everything (#88R44-F6e): pruning a held
    baseline's listed tmps would destroy the evidence the hold
    preserves -- detection still warns specifically, deletion waits
    for the retry. Never raises.
    """
    maybe_tmps = _list_tmp_paths(path.parent, f"{path.name}.tmp-")
    if maybe_tmps is None:
        warnings.warn(
            f"cannot enumerate tmps under {path.name} (I/O fault); baseline held for retry",
            UserWarning,
            stacklevel=3,
        )
        return (0, 0, True)
    tmps = list(maybe_tmps)
    slot_name = _marker_slot_name(path.name)
    if slot_name is not None:
        slot_tmps = _list_tmp_paths(path.parent, f"{slot_name}.tmp-")
        if slot_tmps is None:
            warnings.warn(
                f"cannot enumerate tmps under {slot_name} (I/O fault); baseline held",
                UserWarning,
                stacklevel=3,
            )
            return (0, 0, True)
        tmps.extend(slot_tmps)
    # No early return on empty inventory (#88R44-[A]r28, Codex
    # R27-1): an arrival straddling the initial listings would
    # otherwise skip revalidation entirely. The loop no-ops on
    # empty and the end check below still runs.
    # Usability resolves lazily at the forensics arm below
    # (#88R44-[A]r29, Codex R28-2): nothing else needs it, and an
    # eager read would hang the empty pass on a FIFO baseline.
    baseline_usable: bool | None = None
    retained: list[str] = []
    removed = 0
    hold_baseline = False
    forensics_digests: dict[str, str] = {}
    producer_baseline = path.name.endswith(SIDECAR_SUFFIX)
    producer_listed = listed is not None and producer_baseline
    for tmp in tmps:
        payload: Any = None
        torn = False
        listed_match = False
        bound_digest = ""
        if listed is not None and not producer_listed:
            # Verify and classify the same bytes (#88R13-2c): one
            # atomic read feeds both the digest check and the content
            # rules, so a replacement between two reads can never
            # inherit the verified file's authorization. The read is
            # descriptor-verified regular (#88R44-[A]r26): a FIFO
            # reads None instead of hanging classification.
            data = _read_regular_file_bytes(tmp)
            if data is None:
                if _path_state(tmp) == "missing":
                    continue
                retained.append(tmp.name)
                hold_baseline = True
                continue
            bound_digest = hashlib.sha256(data).hexdigest()
            if bound_digest != listed.get(str(tmp)):
                retained.append(tmp.name)
                hold_baseline = True
                continue
            try:
                payload = _json_loads_evidence(data.decode("utf-8"))
            except ValueError:
                torn = True
        elif producer_listed:
            # Producer listed rule (#88R34-1): the same single read
            # feeds the digest check and the content rules, but the
            # verdict lands below — debris still prunes content-only
            # while unlisted-or-evolved evidence holds.
            assert listed is not None
            data = _read_regular_file_bytes(tmp)
            if data is None:
                if _path_state(tmp) == "missing":
                    continue
                retained.append(tmp.name)
                hold_baseline = True
                continue
            bound_digest = hashlib.sha256(data).hexdigest()
            listed_match = bound_digest == listed.get(str(tmp))
            try:
                payload = _json_loads_evidence(data.decode("utf-8"))
            except ValueError:
                torn = True
        else:
            # Legacy content-only rules, but the single read is
            # bytes-first (#88R44-[A]r24): the classified bytes'
            # digest binds the later unlink, so a replacement
            # between classification and unlink retains loudly
            # instead of inheriting the debris verdict. The read is
            # descriptor-verified regular (#88R44-[A]r26, Codex
            # R25-2): nonregular evidence holds instead of hanging.
            data = _read_regular_file_bytes(tmp)
            if data is None:
                if _path_state(tmp) == "missing":
                    continue
                retained.append(tmp.name)
                hold_baseline = True
                continue
            bound_digest = hashlib.sha256(data).hexdigest()
            try:
                payload = _json_loads_evidence(data.decode("utf-8"))
            except ValueError:
                torn = True
        if torn:
            if _deletion_refused(root, tmp, verb="prune"):
                retained.append(tmp.name)
                hold_baseline = True
                continue
            if vetoed_baseline:
                retained.append(tmp.name)
                hold_baseline = True
                continue
            # Final byte proof, closest to the unlink (#88R44-[A]r25,
            # Codex R24-1): containment and veto verdicts do not
            # depend on file content, so the digest comparison runs
            # last, leaving only the accepted post-match race window.
            evolved = _tmp_bytes_evolved(tmp, bound_digest)
            if evolved is None:
                continue
            if evolved:
                retained.append(tmp.name)
                hold_baseline = True
                continue
            if _unlink_counted(tmp):
                removed += 1
            else:
                retained.append(tmp.name)
                hold_baseline = True
            continue
        has_content = (
            _tmp_has_unresolved_content(payload)
            if producer_baseline
            else _tmp_has_return_rows(payload)
        )
        if has_content:
            if producer_listed and not listed_match:
                # No reunion accounted this tmp (or its bytes evolved
                # since): preserve it with the held family and report
                # it for staging instead of deleting unread (#88R34-1).
                retained.append(tmp.name)
                hold_baseline = True
                if preserved_out is not None:
                    preserved_out.add(str(tmp))
                continue
            if listed is None and (
                baseline_missing_observed or (held_tmps is not None and str(tmp) in held_tmps)
            ):
                # The baseline blinked, or an earlier pass preserved
                # this tmp, and no digest binds it: its returns are
                # unadjudicated, so preserve it with the held family
                # instead of deleting unread, and report it for
                # staging (#88R33-1). (Reaching here with ``listed``
                # means the tmp matched its staged digest above,
                # authorizing normal pruning.)
                retained.append(tmp.name)
                hold_baseline = True
                if preserved_out is not None:
                    preserved_out.add(str(tmp))
                continue
            if baseline_usable is None:
                baseline_usable = _replay_baseline_usable(path)
            if not baseline_usable:
                forensics_digests[tmp.name] = bound_digest
                retained.append(tmp.name)
                continue
        if not _tmp_body_proves_empty(payload):
            # Returnless but unproven (#88R39-6b): a malformed or
            # dual-form block proves no emptiness, so it holds with
            # the family for adjudication instead of deleting as
            # debris, and reports for staging like other preserved
            # tmps. The retained summary below warns loudly.
            retained.append(tmp.name)
            hold_baseline = True
            if preserved_out is not None:
                preserved_out.add(str(tmp))
            continue
        if _deletion_refused(root, tmp, verb="prune"):
            retained.append(tmp.name)
            hold_baseline = True
            continue
        if vetoed_baseline:
            retained.append(tmp.name)
            hold_baseline = True
            continue
        # Final byte proof, closest to the unlink (same rule as the
        # torn arm above, #88R44-[A]r25).
        evolved = _tmp_bytes_evolved(tmp, bound_digest)
        if evolved is None:
            continue
        if evolved:
            retained.append(tmp.name)
            hold_baseline = True
            continue
        if _unlink_counted(tmp):
            removed += 1
        else:
            retained.append(tmp.name)
            hold_baseline = True
    # Revalidate the tmp inventory before the baseline goes
    # (#88R44-[A]r27, Codex R26-1): any present name that was not
    # deliberately retained is unclassified evidence -- recreated
    # after absence, repruned, or newly arrived mid-prune -- and
    # holds the baseline for a fresh pass instead of orphaning
    # it. Deliberately retained tmps (forensics, holds) subtract
    # out, so the F1 exception survives; stable absence (nothing
    # present, nothing retained) converges silently. The pair is
    # bracketed as one observation with one retry (#88R44-[A]r28,
    # Codex R27-1): an arrival between the two listings must not
    # read as a coherent empty view. The forensics digest checks
    # ride inside the same bracket (#88R44-[A]r29, Codex R28-1):
    # hashing is slow enough to admit arrivals, so a mid-hash
    # arrival retries like a mid-listing one. The bracket narrows
    # the race to the accepted post-match window (Claude Q3): an
    # arrival after the final after-sample misses this pass, and a
    # late arrival may require manual recovery (Codex R30-3/R31-2:
    # the next collect does not rediscover baseline-less rewrites,
    # and the ghost diagnostic only covers cleanup paths that still
    # track the baseline -- a baseline removed around a late arrival
    # leaves no warning on the sweep path. The accepted post-check
    # race itself remains unchanged.)
    prefixes = [f"{path.name}.tmp-"]
    if slot_name is not None:
        prefixes.append(f"{slot_name}.tmp-")

    def _relist_once() -> set[str] | None:
        # One scan for all prefixes: the directory is shared and can be large.
        relisted = _list_tmp_paths(path.parent, tuple(prefixes))
        return None if relisted is None else {entry.name for entry in relisted}

    primaries = [path] if slot_name is None else [path, path.parent / slot_name]

    def _identities() -> list[tuple[int, int, int] | None] | None:
        found: list[tuple[int, int, int] | None] = []
        for primary in primaries:
            try:
                info = os.lstat(primary)
            except FileNotFoundError:
                found.append(None)
            except OSError:
                return None
            else:
                found.append((info.st_ino, info.st_mtime_ns, info.st_size))
        return found

    current: set[str] | None = None
    forensics_swapped = False
    faulted = False
    # A tmp renamed onto a primary leaves no tmp name: compare the files too.
    primaries_before = _identities()
    for _attempt in range(2):
        names = _relist_once()
        if names is None or primaries_before is None:
            faulted = True
            break
        # Forensics names re-verify by content inside the bracket:
        # a retained-for-forensics tmp replaced under its own
        # name holds like a new arrival, and an arrival landing
        # mid-hash breaks the after-sample so the pass retries
        # instead of reading a coherent view. A name absent from
        # this listing is skipped (vanished: nothing left to
        # adjudicate); a disappearance during hashing reads None,
        # mismatches, and holds. Only the coherent attempt's
        # comparison counts -- a raced attempt's digests prove
        # nothing and are recomputed on the retry.
        forensics_swapped = any(
            name in names and _sha256_regular_file_hex(path.parent / name) != digest
            for name, digest in forensics_digests.items()
        )
        # Only this sidecar's names are compared: the directory is shared,
        # and other producers write to it all the time.
        after = _relist_once()
        primaries_after = _identities()
        if after is None or primaries_after is None:
            faulted = True
            break
        if names == after and primaries_before == primaries_after:
            current = names
            break
    if current is None:
        if faulted:
            warnings.warn(
                f"cannot re-enumerate tmps under {path.name} (I/O fault); baseline held",
                UserWarning,
                stacklevel=3,
            )
        else:
            warnings.warn(
                f"tmp inventory under {path.name} changed during the final check (race); "
                "baseline held for retry",
                UserWarning,
                stacklevel=3,
            )
        hold_baseline = True
    else:
        kept = set(retained)
        unexpected = sorted(name for name in current if name not in kept)
        if unexpected:
            # Unexpected names ride retained (loud summary voice)
            # but intentionally skip preserved_out (Claude Q3): the
            # hold keeps the family this pass, the next pass
            # classifies them fresh, and _remove_with_tmps's final
            # empty-inventory check holds the primaries anyway.
            retained.extend(unexpected)
            hold_baseline = True
        if forensics_swapped:
            # The coherent pass re-hashed a forensics name to
            # different bytes (or the bytes vanished mid-hash):
            # the classified evidence is gone either way, so the
            # baseline holds for a fresh pass.
            hold_baseline = True
    if retained:
        shown = ", ".join(retained[:3])
        if len(retained) > 3:
            shown += f", +{len(retained) - 3} more"
        warnings.warn(
            f"retained {len(retained)} unadjudicated tmp(s) under {path.name}: {shown}",
            UserWarning,
            stacklevel=3,
        )
    return (removed, len(retained), hold_baseline)


def _report_unvisited_baseline_tmps(path: Path, preserved_out: set[str] | None) -> None:
    """Report rewrite tmps a cleanup skip never visits (#88R34-2).

    Proved-absent and ghost baselines skip pruning by design (R28-3,
    R30-4, R31-I2), but a tmp carrying returns, loss, or coverage
    under one must not sit silently: it reports loudly (prune's
    voice) and rides ``preserved_out`` so the barrier stages it as a
    hold. Torn and content-free tmps are proved debris and stay
    silent; unreadable tmps and listing faults report (fail closed).
    Never raises.
    """
    globs = [f"{path.name}.tmp-"]
    slot_name = _marker_slot_name(path.name)
    if slot_name is not None:
        globs.append(f"{slot_name}.tmp-")
    unvisited: list[str] = []
    for glob in globs:
        tmps = _list_tmp_paths(path.parent, glob)
        if tmps is None:
            warnings.warn(
                f"cannot enumerate tmps under {path.name} (I/O fault); baseline held",
                UserWarning,
                stacklevel=3,
            )
            return
        for tmp in tmps:
            status, payload = _read_json_evidence(tmp)
            if status in ("gone", "torn"):
                continue
            if status != "ok" or _tmp_has_unresolved_content(payload):
                unvisited.append(tmp.name)
                if preserved_out is not None:
                    preserved_out.add(str(tmp))
    if unvisited:
        shown = ", ".join(sorted(unvisited)[:3])
        if len(unvisited) > 3:
            shown += f", +{len(unvisited) - 3} more"
        warnings.warn(
            f"retained {len(unvisited)} unadjudicated tmp(s) under {path.name}: {shown}",
            UserWarning,
            stacklevel=3,
        )


def _deletion_refused(root: Path | str | None, path: Path | str, *, verb: str) -> bool:
    """Whether deleting path is refused: not inside the counters root (M8).

    The parent chain resolves (a lexical check misses intermediate links);
    the final component stays unresolved so inside symlinks unlink safely
    as links. A missing root refuses outright (no authoritative dir, no
    deletion -- #88R44-F1r2). Refusals warn loudly and retain the evidence;
    extractor dedup keeps retention exact. Never raises.
    """
    if root is None:
        warnings.warn(
            f"refused to {verb} {path}: no counters root engaged; evidence retained",
            UserWarning,
            stacklevel=3,
        )
        return True
    try:
        root_resolved = Path(root).resolve()
        parent_resolved = Path(path).parent.resolve()
    except OSError:
        refused = True
    else:
        refused = not (parent_resolved == root_resolved or root_resolved in parent_resolved.parents)
    if refused:
        warnings.warn(
            f"refused to {verb} {path}: not inside the counters root; evidence retained",
            UserWarning,
            stacklevel=3,
        )
    return refused


def _torn_registry_shields_live(root: Path, uuid: str) -> bool:
    """Whether a torn registry guards a live-possible sidecar (#88R4-F5a).

    True when at least one matching sidecar is readable (a dict) or
    unreadable (an I/O fault that must retry): either may still belong
    to a live producer. Proved mutual debris (every match torn, gone,
    or invalid) reads False so the sweep converges it. Never raises.
    """
    try:
        matches = sorted(root.glob(f"{uuid}-*{SIDECAR_SUFFIX}"))
    except OSError:
        return False
    for match in matches:
        status, payload = _read_json_evidence(match)
        if status == "unreadable" or (status == "ok" and isinstance(payload, dict)):
            return True
    return False


def _sidecar_stamp(sidecar: dict[str, Any]) -> tuple[str, str]:
    """Return the (role, isolation) stamp from sidecar content (tolerant).

    Sidecars are unvalidated evidence (unlike registries), so a mistyped
    stamp falls back to the defaults instead of failing the adoption.
    """
    role = sidecar.get("role")
    isolation = sidecar.get("isolation")
    # isinstance narrows for mypy (is_role returns plain bool).
    stamped_role = role if isinstance(role, str) and is_role(role) else "unit"
    stamped_isolation = isolation if isinstance(isolation, str) else "unknown"
    return (stamped_role, stamped_isolation)


def _sidecar_run(sidecar: dict[str, Any]) -> str:
    """Return the sidecar's run stamp (tolerant).

    Sidecars are unvalidated evidence (unlike registries). An absent
    run reads implicit (legacy omits the key; live no-run-id sidecars
    stamp ``""``). A present string stamps itself. Anything else
    (null, mistyped) stamps the ``"unknown"`` sentinel, never
    ``str(value)`` and never implicit: stringifying ``None`` would
    mint a fake ``"None"`` round colliding with session authority
    (codex R7-F1), and implicit would merge corrupt evidence into a
    genuine implicit-round session's authority, dropping the
    checkpoint silently (codex R8-F1).
    """
    if "run_id" not in sidecar:
        return ""
    run = sidecar["run_id"]
    if isinstance(run, str):
        return run
    return _UNKNOWN_RUN


def _is_sha256_hex(value: Any) -> bool:
    """Whether ``value`` is a lowercase sha256 hex digest (#88R42-4)."""
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(char in "0123456789abcdef" for char in value)
    )


def _publication_digest(record: Any) -> str | None:
    """Canonical identity of one staged publication, else None (#88R42-4).

    The sha256 over the record's canonical JSON (sorted keys, compact
    separators) EXCLUDING ``probe_snapshots``: snapshots are proof
    artifacts, not publication content, so a snapshot-stripped retry
    twin (the B7-2 legacy shape) binds the same witness as the
    as-emitted record — stripping never changes what the publication
    folded. Every other field binds: a skipped duplicate with
    different counts, receipts, or loss accounting digests
    differently and its witness can never authorize against the
    first-accepted winner. Publication occurrence identities
    (``publication_occurrence``, #88R43-F5) are likewise excluded:
    the identity travels WITH the record through strips, splices,
    and carries, while the digest binds CONTENT — so a stripped
    twin still digests equal (B7-2 preserved), the occurrence binds
    the PROOF to the occurrence (a skipped duplicate's witness never
    authorizes the winner), and mint-time (unstamped) and lookup-time
    (stamped) digests stay identical. JSON round-trips preserve the
    object, so the digest recomputed at retry matches the digest
    staged with the publication. Non-dict or unserializable input
    reads None (fail closed). Never raises.
    """
    if not isinstance(record, dict):
        return None
    try:
        canonical = json.dumps(
            {
                key: value
                for key, value in record.items()
                if key not in ("probe_snapshots", "publication_occurrence")
            },
            sort_keys=True,
            separators=(",", ":"),
        )
    except (TypeError, ValueError):
        return None
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _fresh_volumes_vacuous(vols: Any) -> bool:
    """Whether fresh probe volumes carry no countable leaf (#88R43-F4).

    True only for the well-formed empty shape (a dict whose returns
    and entries halves are dicts with no positive leaf): vacuous
    probes lose nothing on deletion, so the version gate skips them
    silently. Any other shape (malformed halves, mistyped or
    negative counts) reads count-bearing: the shared verdict
    fail-closes it to unproved. Never raises.
    """
    if not isinstance(vols, dict):
        return False
    for half in ("returns", "entries"):
        arm = vols.get(half, {})
        if not isinstance(arm, dict):
            return False
        for count in arm.values():
            if not _is_nonneg_int(count):
                return False
            assert isinstance(count, int)
            if count > 0:
                return False
    return True


def _fresh_count_bearing_keys(
    fresh_volumes: Mapping[Any, Any],
) -> tuple[dict[tuple[str, int], Any], set[Any]]:
    """Split fresh probe volumes into provable keys + malformed keys (#88R43-F4).

    Returns ``(provable, malformed)``: well-formed ``(child, seq)``
    keys (shared uuid/seq validators) carrying any count-bearing
    volume route to the shared verdict; vacuous volumes stay out
    silently (nothing to lose); anything else holds fail-closed
    without consulting the verdict (which skips malformed keys
    silently -- fail-open here). Never raises.
    """
    provable: dict[tuple[str, int], Any] = {}
    malformed: set[Any] = set()
    for key, vols in fresh_volumes.items():
        if not (
            isinstance(key, tuple)
            and len(key) == 2
            and is_worker_uuid(key[0])
            and is_probe_seq(key[1])
        ):
            malformed.add(key)
            continue
        if _fresh_volumes_vacuous(vols):
            continue
        provable[key] = vols
    return provable, malformed


def _tmp_delta_eligible(report: dict[str, Any]) -> bool:
    """Whether a candidate tmp refused no return-bearing leaf (#88R39-2).

    Vacuously true when the tmp bears no returns (loss-only
    convergence). A missing judgment reads eligible: production
    candidates always carry one (single builder), and this gate fires
    only on a proven refusal (the dropped, vector, proof, and cover
    gates judge the rest).
    """
    judged = report.get("leaf_eligibility")
    if not isinstance(judged, dict):
        return True
    return all(value is True for value in judged.values())


def _delta_tmp_refused(
    reports: list[dict[str, Any]],
    staged_targets: Mapping[str, str],
    voided_owners: Collection[str] | None = None,
) -> bool:
    """Whether a delta must hold for replay-refused tmp returns (#88R39-2).

    A candidate tmp with any refused return-bearing leaf pins its whole
    route: the retry retains everything for a coherent pass instead of
    consuming evidence that diverges from the published checkpoint.
    Staged-authorized tmps (a prior full-branch pass bound this exact
    digest under admission semantics) do not pin: the first sight
    already adjudicated them, and re-holding would strand them forever.
    A staged authorization for a voided owner exempts nothing (#88R41-2:
    a lenient winner voids the staged proof the exemption rides, so
    the refused tmp pins its route again). Mirrors the binder's delta
    gate exactly (same predicate, same exception). Never raises.
    """
    for report in reports:
        if not isinstance(report, dict) or report.get("verdict") != "candidate":
            continue
        if _tmp_delta_eligible(report):
            continue
        path = report.get("path")
        digest = report.get("digest")
        if isinstance(path, str) and isinstance(digest, str) and staged_targets.get(path) == digest:
            if voided_owners is not None and _owner_hint_voided(path, voided_owners):
                return True
            continue
        return True
    return False


def _owner_hint_voided(path: str, voided_owners: Collection[str]) -> bool:
    """Whether a staged target's owner hint names a voided producer (#88R41-2).

    The hint is a full uuid or an 8-hex parent prefix: exact and
    prefix matches both void (a shared prefix over-voids loudly
    rather than authorizing a voided producer's cleanup). An
    unattributable path voids nothing (the downstream cover gates
    still hold it). Never raises.
    """
    hint = _staged_target_owner_hint(path)
    if hint is None:
        return False
    return any(owner == hint or owner.startswith(hint) for owner in voided_owners)


def _wire_loss_key(entry: Any) -> tuple[str, int] | None:
    """One wire key entry as a ``(parent_uuid, probe_seq)`` pair, else None.

    Exactly the extractor's own key validator (:func:`is_lost_key`,
    #88R42-6): a malformed entry yields nothing, so one hostile pair
    never discards the record -- and, crucially, never mints a pair
    the extractor would reject. Every harvest site (veto, session +
    staged cover, both binders, delta dedup, replay) funnels through
    here, so raw keys validate BEFORE replay and normalization and
    invalid-in can never launder into valid-out. Never raises.
    """
    if not is_lost_key(entry):
        return None
    return (entry["parent_uuid"], entry["probe_seq"])


class _HonoredRecoveries(NamedTuple):
    """Extractor-honored recoveries cancelling one run's loss (#88R42-5, #88R43-F6a).

    ``labeled`` maps each honored key to its cancelling-recovery label
    (source plus run, plus the owning producer when foreign, for hold
    warnings); ``staged`` is the same-run staged subset the tightened
    live-claimant premise consults. Run-wide like extraction's own
    cancellation: a key honors wherever it rides in the run, never
    only under the tmp's producer. One shared decision: both binders
    subtract the same map, so emission and cleanup can never disagree
    about honored cover.
    """

    labeled: dict[tuple[str, int], str]
    staged: set[tuple[str, int]]


def _honored_recoveries_for_run(
    prior: Mapping[tuple[str, str], Mapping[tuple[str, int], str]] | None,
    staged_records: dict[str, Any] | None,
    uuid: str,
    run_id: str,
) -> _HonoredRecoveries:
    """One run's honored recoveries: prior plus staging, every producer (#88R42-5, #88R43-F6a).

    The single honored-cover decision both binders consult (this
    pass's own recoveries ride the emission halves the binders
    already subtract; other producers' same-pass recoveries finalize
    through the run-wide reconciliation before anything consumes).
    Selection is run-wide, mirroring extraction's cancellation scope
    exactly: accepted recoveries from every producer in the run
    honor, matched to keys anywhere in the run -- never filtered by
    the tmp's producer (#88R43-F6a). The per-record self-owner gate
    is unchanged (a key naming another producer than its record's
    own uuid is forged, never a heal). The staged walk reuses the
    shared R41-5 publication order, selector, and self-owner rule;
    staged entries stay silent here (the shared staged view already
    voiced malformed and foreign entries). Own-producer labels keep
    their exact R42-5 text; foreign labels additionally name the
    owning producer. A key honored by both sources names both. Never
    raises.
    """
    labeled: dict[tuple[str, int], str] = {}
    staged: set[tuple[str, int]] = set()
    if isinstance(prior, Mapping):
        for slot_scope, slot in prior.items():
            if (
                not isinstance(slot_scope, tuple)
                or len(slot_scope) != 2
                or slot_scope[0] != run_id
                or not isinstance(slot, Mapping)
            ):
                continue
            owner = slot_scope[1]
            for key, label in slot.items():
                if (
                    isinstance(key, tuple)
                    and len(key) == 2
                    and isinstance(key[0], str)
                    and type(key[1]) is int
                    and isinstance(label, str)
                ):
                    if isinstance(owner, str) and owner != uuid:
                        label = f"{label} (producer {owner})"
                    if key in labeled:
                        labeled[key] = f"{labeled[key]}; {label}"
                    else:
                        labeled[key] = label
    if isinstance(staged_records, dict) and isinstance(uuid, str) and isinstance(run_id, str):
        for _unit, record in _staged_records_in_publication_order(staged_records):
            selected = _extractor_accepted_partial_key(record)
            if selected is None or selected[0] != run_id:
                continue
            owner = selected[1]
            for key in _recovery_keyset(record, owner=owner):
                staged.add(key)
                label = f"staged recovery in run {run_id!r}"
                if owner != uuid:
                    label = f"{label} (producer {owner})"
                if key in labeled:
                    labeled[key] = f"{labeled[key]}; {label}"
                else:
                    labeled[key] = label
    return _HonoredRecoveries(labeled=labeled, staged=staged)


def _revoke_path_if_recovery_cancelled(
    path_str: str,
    read_digests: dict[str, str],
    fresh: Mapping[tuple[str, str], set[tuple[str, int]]],
    prior: Mapping[tuple[str, str], Mapping[tuple[str, int], str]] | None,
    staged_records: dict[str, Any] | None,
    inline_memo: dict[str, set[tuple[str, int]]],
    probe_runs: Mapping[str, str] | None = None,
) -> bool:
    """Withdraw one evidence file's bind when a fresh cross-producer recovery cancels it.

    Carried-loss scope (#88R44-G6): every JSON evidence file whose
    own bytes carry loss keys re-adjudicates -- tmp copies, live
    sidecars with carried keys, and retained probes alike -- not
    just tmps (#88R43-F6a covered only tmps). Returns True when the
    bind was revoked (digest popped from ``read_digests``; the
    caller additionally discards staging membership). Only keys a
    same-pass recovery from ANOTHER producer newly cancels revoke:
    own-producer recoveries rode the emission halves the binder
    already subtracted (or genuinely prove the file redundant), and
    keys the inline run-wide honored set (memoized per run in
    ``inline_memo`` via the shared R42-5 selector) already
    cancelled were already adjudicated inline (held, or released
    through a proved arm). The file's run reads from the adjudicated
    ``probe_runs`` map when present (reunion's same-pass attribution
    or the persisted staged run -- an unstamped probe publishes in
    its routing parent's named run, #88R44-F4), else from its own
    bytes; loss always re-reads from its own bytes in one read,
    gated on byte-identity with the bound digest: evolved bytes
    re-adjudicate next pass (prune retains them meanwhile), and
    binder-seen debris or unreadable bytes keep the binder's
    decision (prune re-verifies anyway). Markers and journals carry
    no loss keys and never revoke. Never raises.
    """
    status, payload, digest = _read_json_evidence_digested(Path(path_str))
    if status != "ok" or not isinstance(payload, dict):
        return False
    bound = read_digests.get(path_str)
    if not isinstance(bound, str) or digest != bound:
        return False
    keys = _loss_keyset(payload)
    if not keys:
        return False
    adjudicated = probe_runs.get(path_str) if isinstance(probe_runs, Mapping) else None
    run = adjudicated if isinstance(adjudicated, str) else _sidecar_run(payload)
    if (not isinstance(adjudicated, str) or not adjudicated) and run == "":
        # Unattributed keyed evidence (#88R44-F4r3): no run anywhere
        # (unstamped carrier, no same-pass reunion, no staged run).
        # Cancelling against run "" would miss and delete silently
        # past a same-pass recovery, so it revokes with the
        # verified-publication-or-archive exit instead.
        read_digests.pop(path_str, None)
        warnings.warn(
            f"evidence file {Path(path_str).name} carries loss keys but no run "
            "attribution (unstamped carrier, no same-pass reunion, no staged run); "
            "spending it would cancel against the wrong run, so evidence retained; "
            "exit: restore a verified publication accounting for the held evidence, "
            "or archive the resolved conflict outside the counters directory",
            UserWarning,
            stacklevel=2,
        )
        return True
    if run not in inline_memo:
        inline_memo[run] = set(_honored_recoveries_for_run(prior, staged_records, "", run).labeled)
    inline_honored = inline_memo[run]
    # Owner = the adoption stakeholder, not the content writer: a probe
    # file stamps the child's worker_uuid, but the adoption (and the
    # cleanup at stake) belongs to the routing parent, named by the
    # F2 parent_uuid (stamped top-level on probe files). Own-producer
    # scoping against the child would treat the parent's own
    # co-staged recovery as foreign and wrongly revoke. Sidecars and
    # tmps carry no parent_uuid, so their worker_uuid (the parent
    # itself) still wins; legacy probes fall back to the child uuid,
    # which can only over-revoke by one pass (fail-closed, and the
    # next correction pass rebinds -- the Rev-2 convergence shape).
    owner: str | None = None
    for ident_key in ("parent_uuid", "worker_uuid"):
        raw_owner = payload.get(ident_key)
        if isinstance(raw_owner, str) and is_worker_uuid(raw_owner):
            owner = raw_owner
            break
    if owner is None:
        owner = _held_owner_uuid(path_str)
    cross: set[tuple[str, int]] = set()
    cancellers: dict[tuple[str, int], str] = {}
    for scope, healed in fresh.items():
        if not isinstance(scope, tuple) or len(scope) != 2:
            continue
        fresh_run, fresh_owner = scope
        if fresh_run != run or not isinstance(healed, set):
            continue
        if owner is not None and fresh_owner == owner:
            continue
        for key in healed:
            if isinstance(key, tuple) and len(key) == 2:
                cross.add(key)
                if isinstance(fresh_owner, str):
                    cancellers.setdefault(key, fresh_owner)
    hit = keys & (cross - inline_honored)
    if not hit:
        return False
    read_digests.pop(path_str, None)
    labels = {
        key: f"this-pass recovery in run {run!r} (producer {cancellers.get(key, '?')})"
        for key in hit
    }
    _warn_honored_cover_conflict(path_str, hit, labels)
    return True


def _revoke_recovery_cancelled_binds(
    read_digests: dict[str, str],
    bound_now: set[str] | None,
    fresh: Mapping[tuple[str, str], set[tuple[str, int]]],
    prior: Mapping[tuple[str, str], Mapping[tuple[str, int], str]] | None,
    staged_records: dict[str, Any] | None,
    probe_runs: Mapping[str, str] | None = None,
) -> set[str]:
    """Withdraw cleanup authority cancelled by same-pass recoveries (#88R43-F6a, #88R44-G6).

    Finalizes the run-wide recovery set -- prior report records plus
    staging (via the shared R42-5 honored selector) plus this pass's
    final emitted recoveries -- before any evidence file becomes
    consumable, so a later producer's recovery always reaches an
    earlier producer's file decision regardless of route order. Every
    digest-map JSON entry with loss keys re-adjudicates against the
    fresh cross-producer delta (own and already-inline-honored keys
    excluded, so proved releases never revoke); revoked binds pop
    from ``read_digests`` and
    discard from ``bound_now`` (when given), which keeps them out of
    staged cleanup targets. The returned revoked set is the other
    half of the hold: every caller unions it into the consume veto,
    which retains the files (a popped digest alone would strand a
    sidecar/probe as an unlisted producer file, which deletes as
    before) -- exactly the inline-hold outcome, voiced. Sidecar and
    tmp holds keep their baseline family via the generic held-owner
    rule; revoked probes need no parent retention (their retry rides
    staged-target adoption, which is parent-independent, and the
    sweep retains valid probe orphans unconditionally), so the
    parent family converges normally (the F6b shape).
    with the same recovery-naming warning. Sorted for deterministic
    warning order. ``probe_runs`` carries each carrier's adjudicated
    run (same-pass reunion attribution over the persisted staged run,
    #88R44-F4); carriers without one revoke under their byte-stamped
    run as before -- except keyed carriers with no run anywhere
    (unstamped bytes too), which revoke unconditionally with the
    verified-publication-or-archive exit (#88R44-F4r3). One rogue path
    can never break the pass: it revokes fail-closed with an honest
    warning instead. Never raises.
    """
    revoked: set[str] = set()
    if not isinstance(read_digests, dict) or not isinstance(fresh, Mapping) or not fresh:
        return revoked
    inline_memo: dict[str, set[tuple[str, int]]] = {}
    for path_str in sorted(read_digests, key=repr):
        if not isinstance(path_str, str):
            continue
        try:
            done = _revoke_path_if_recovery_cancelled(
                path_str, read_digests, fresh, prior, staged_records, inline_memo, probe_runs
            )
        except Exception:  # noqa: BLE001 -- fail closed, never break the pass.
            read_digests.pop(path_str, None)
            if bound_now is not None:
                bound_now.discard(path_str)
            revoked.add(path_str)
            warnings.warn(
                f"evidence file {Path(path_str).name} failed verification; evidence retained",
                UserWarning,
                stacklevel=2,
            )
            continue
        if done:
            if bound_now is not None:
                bound_now.discard(path_str)
            revoked.add(path_str)
    return revoked


def _honored_conflict_text(
    keys: set[tuple[str, int]], labeled: Mapping[tuple[str, int], str]
) -> str:
    """Bounded ``key via label`` listing for a hold warning (#88R42-5)."""
    shown = []
    for key in sorted(keys, key=repr):
        shown.append(f"({key[0]}, {key[1]}) via {labeled.get(key, 'recovery')}")
    if len(shown) > 3:
        shown = [*shown[:3], f"+{len(shown) - 3} more"]
    return "; ".join(shown)


def _warn_honored_cover_conflict(
    path: str, keys: set[tuple[str, int]], labeled: Mapping[tuple[str, int], str]
) -> None:
    """Warn loudly for loss a honored recovery cancels (#88R42-5).

    Names the keys plus each cancelling recovery (source and run),
    and the operator exit (#88R43-H5b): correct the authoritative
    report and the active recoveries from the preserved evidence,
    then rerun. Silent when clean. Never raises.
    """
    if not keys:
        return
    warnings.warn(
        f"cleanup target {Path(path).name} holds {len(keys)} loss key(s) cancelled by "
        f"{_honored_conflict_text(keys, labeled)}; evidence retained; to resolve, "
        "correct the authoritative report and the active recoveries from the "
        "preserved evidence, then rerun",
        UserWarning,
        stacklevel=3,
    )


def _loss_keyset(payload: dict[str, Any]) -> set[tuple[str, int]]:
    """Keyed-loss set a sidecar claims (never suppresses folds).

    The shared extractor-faithful selector (#88R42-6): raw keys
    validate with :func:`is_lost_key` before anything replays or
    normalizes them, so a malformed entry can never launder into a
    valid pair downstream. Never raises.
    """
    return set(_record_valid_loss_keys(payload))


def _recovery_keyset(payload: dict[str, Any], *, owner: str | None = None) -> set[tuple[str, int]]:
    """Healed-loss set a record claims (a heal, never loss cover, #88R41-5).

    Raw keys validate with :func:`is_lost_key`, and -- exactly like
    the extractor's stage-time harvest -- only self-owned keys honor:
    when ``owner`` names the record's own uuid, a key naming another
    producer drops (adoption only ever heals its own uuid, #88R42-6).
    ``owner=None`` skips the ownership check (unowned payloads). Never
    raises.
    """
    keys: set[tuple[str, int]] = set()
    items = payload.get("recovered_keys")
    if not isinstance(items, list):
        return keys
    for item in items:
        parsed = _wire_loss_key(item)
        if parsed is None:
            continue
        if owner is not None and parsed[0] != owner:
            continue
        keys.add(parsed)
    return keys


def _return_bearing_leaf(leaf: Any) -> bool:
    """Whether a tmp leaf bears returns (a non-empty ``by_rv`` map)."""
    return isinstance(leaf, dict) and isinstance(leaf.get("by_rv"), dict) and bool(leaf["by_rv"])


def _refuse_novel_module(
    tmp_module: Any, module: Any, out: dict[tuple[str, str, str], bool]
) -> None:
    """Mark a counterpart-less tmp module's return-bearing leaves refused."""
    if not isinstance(module, str) or not isinstance(tmp_module, dict):
        return
    buckets = tmp_module.get("buckets")
    if not isinstance(buckets, dict):
        return
    for bucket, tmp_bucket in buckets.items():
        _refuse_novel_bucket(tmp_bucket, module, bucket, out)


def _refuse_novel_bucket(
    tmp_bucket: Any, module: str, bucket: Any, out: dict[tuple[str, str, str], bool]
) -> None:
    """Mark a counterpart-less tmp bucket's return-bearing leaves refused."""
    if not isinstance(bucket, str) or not isinstance(tmp_bucket, dict):
        return
    by_fn = tmp_bucket.get("by_fn")
    if not isinstance(by_fn, dict):
        return
    for fn, tmp_leaf in by_fn.items():
        if isinstance(fn, str) and _return_bearing_leaf(tmp_leaf):
            out[(module, bucket, fn)] = False


def _refused_tmp_leaves(tmp: dict[str, Any]) -> dict[tuple[str, str, str], bool]:
    """Every return-bearing tmp leaf as refused (the replay took nothing)."""
    out: dict[tuple[str, str, str], bool] = {}
    progress = tmp.get("in_progress")
    if not isinstance(progress, dict):
        return out
    modules = progress.get("by_module")
    if not isinstance(modules, dict):
        return out
    for module, tmp_module in modules.items():
        _refuse_novel_module(tmp_module, module, out)
    return out


def _unreadable_registry_uuid(registry_path: Path) -> str | None:
    """Return the filename uuid when a registry read fails I/O-side (#88R2).

    Permission and other OS read errors are unreadable, never torn: the
    caller reserves the uuid so the torn-sidecar sweep cannot adopt a
    live producer's evidence this pass. Missing files, undecodable
    bytes, and readable content all return None (gone, torn, or owned
    -- none of which reserve).
    """
    try:
        Path(registry_path).read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
    except ValueError:
        return None
    except OSError:
        return parse_registry_filename(Path(registry_path).name)
    return None


def _deferred_unit_from_registry(reg_dir: Path, uuid: str) -> str | None:
    """Recover a deferred orphan's unit from its registry (#88R30-5).

    Trusted evidence only: the registry must be present and parsing
    (the same bar as :func:`_registry_claims_orphan`) and carry a
    non-empty string unit. Anything else reads None: the deferral
    cannot narrow to a rerun, so the barrier refuses admission
    instead of leaving a live producer's unit eligible. Never raises.
    """
    content = read_registry_file(reg_dir / f"{uuid}.json")
    if not isinstance(content, dict):
        return None
    unit = content.get("unit")
    if not isinstance(unit, str) or not unit:
        return None
    return unit


def _tmp_session_bound(
    payload: dict[str, Any],
    producer_run: str | None,
    producer_unit: str | None,
    producer_attempt: int | None,
) -> bool:
    """Whether a tmp body binds to the producer's session (#88R38-6).

    Filename prefix plus body uuid alone misattribute stale rewrites
    from another run, unit, or attempt of the same producer: the body
    must carry the same run, unit, and attempt stamps. Unknown
    producer stamps bind nothing (fail closed). Never raises.
    """
    if not isinstance(producer_run, str) or payload.get("run_id") != producer_run:
        return False
    if not isinstance(producer_unit, str) or payload.get("unit") != producer_unit:
        return False
    body_attempt = payload.get("attempt")
    return (
        _is_nonneg_int(producer_attempt)
        and type(body_attempt) is int
        and body_attempt == producer_attempt
    )


def _is_registry_path(path: Path) -> bool:
    """Whether a sweep path is a producer registry (removal goes last, #88R39-4)."""
    return path.parent.name == REGISTRY_DIRNAME and parse_registry_filename(path.name) is not None


def _bound_primary_digest(path: Path, digest: str | None) -> dict[str, str]:
    """One primary's expected digest, empty when no bytes bound (#88R39-4)."""
    return {str(path): digest} if digest is not None else {}


#: Veto-time absence binding (#88R39-F1): a primary missing at the veto
#: read binds this sentinel instead of no digest, so a mid-sweep
#: appearance holds the family instead of deleting unvetted bytes.
#: Never a sha256 hex digest (non-hex characters), so it cannot collide.
_ABSENT_AT_VETO = "absent-at-veto"


def _family_primary_digests(
    registry_path: Path,
    registry_digest: str,
    sidecar_path: Path | None,
    sidecar_digest: str | None,
    *,
    journal_path: Path | None = None,
    journal_absent: bool = False,
) -> dict[str, str]:
    """Expected primary digests for one registry-anchored sweep family (#88R39-4).

    Journals deliberately ride no content digest: the journal verdict
    is existence-based (a journal with no sidecar and no registry is
    debris whatever its bytes hold), so content drift still converges
    -- but existence drift does not (#88R39-F1): a journal missing at
    the veto read binds absence, and a mid-sweep appearance holds the
    family. A missing sidecar digest (gone body at veto time) binds
    absence the same way: nothing may delete bytes the veto never saw.
    """
    primaries = {str(registry_path): registry_digest}
    if sidecar_path is not None:
        if sidecar_digest is not None:
            primaries[str(sidecar_path)] = sidecar_digest
        else:
            primaries[str(sidecar_path)] = _ABSENT_AT_VETO
    if journal_path is not None and journal_absent:
        primaries[str(journal_path)] = _ABSENT_AT_VETO
    return primaries


def _inspect_sidecar_rewrites(sidecar_path: Path) -> tuple[bool, dict[str, str]]:
    """Classify a sidecar's rewrite tmps with their digests (#88R34-2/#88R35-3).

    Returns ``(veto, inspected)``: veto when a tmp carries unaccounted
    content, proves no emptiness, is unreadable, or the listing
    faults; inspected maps every debris tmp path to the digest of the
    exact bytes classified (torn and validity-proven content-free
    tmps only, #88R39-6b). Classification and hashing read the
    same bytes once, so removal re-verifies against this proof instead
    of re-listing fresh targets. Never raises.
    """
    tmps = _list_tmp_paths(sidecar_path.parent, f"{sidecar_path.name}.tmp-")
    if tmps is None:
        return True, {}
    inspected: dict[str, str] = {}
    for tmp in tmps:
        status, payload, digest = _read_json_evidence_digested(tmp)
        if status == "gone":
            continue
        if status == "torn":
            if digest is not None:
                inspected[str(tmp)] = digest
            continue
        if status != "ok" or digest is None:
            return True, inspected
        if _tmp_has_unresolved_content(payload):
            return True, inspected
        if not _tmp_body_proves_empty(payload):
            # Returnless but unproven (#88R39-6b): a malformed or
            # dual-form block proves no emptiness, so it vetoes like
            # unaccounted content instead of vetting as debris.
            return True, inspected
        inspected[str(tmp)] = digest
    return False, inspected


def _sweep_verified_debris(sidecar_path: Path) -> dict[str, str] | None:
    """Inspected debris tmps a sweep removal may consume, else None (#88R35-3).

    Returns the veto proof as ``{tmp path: digest}`` for the removal
    loop, which re-verifies each entry at its own unlink boundary and
    requires a final empty inventory before primaries go (#88R36-3).
    None (plus a loud warning) vetoes the whole family. Never raises.
    """
    veto, inspected = _inspect_sidecar_rewrites(sidecar_path)
    if veto:
        warnings.warn(
            f"sidecar {sidecar_path.name} keeps an unadjudicated rewrite; retained",
            UserWarning,
            stacklevel=2,
        )
        return None
    return inspected


def _sweep_prefix_collision(
    uuid: str, prefix_counts: Mapping[str, int], probe_prefixes: Container[str]
) -> bool:
    """Whether a registry sits in a live probe-prefix collision (#88R44-[A]r6).

    True when another listed registry shares the uuid's 8-char probe
    prefix AND probe or marker evidence exists under it: that
    evidence could belong to either producer, so the registry is
    ambiguity evidence whose
    removal would dissolve the collision the pins preserve (the next
    collect would fold the orphan into the survivor). The rule
    releases when the probe or the rival goes (attribution or
    archival). Bare prefix sharing without a probe proves no live
    ambiguity. Never raises.
    """
    prefix = uuid[:8]
    return prefix_counts.get(prefix, 0) > 1 and prefix in probe_prefixes


class _AmbiguitySnapshot(NamedTuple):
    """One ambiguity-census snapshot (#88R44-[A]r7, pieces #88R44-[A]r15, census #88R44-[A]r16)."""

    blind_reason: str | None
    collision_held: frozenset[str]
    census: _OwnerCensus
    probe_prefixes: frozenset[str]
    probes_readable: bool
    inventory_raced: bool
    probe_names: frozenset[str] | None
    marker_names: frozenset[str] | None
    probe_dir_mtime_ns: int | None
    pinned_by: dict[str, frozenset[str]]
    generations: dict[str, tuple[int, int, int]]
    names_by_prefix: dict[str, frozenset[str]]
    attributed_by: dict[str, frozenset[str]]


def _dir_mtime_ns(path: Path) -> int | None:
    """Nanosecond dir mtime, or None when unstatable (#88R44-[A]r19).

    The probe-inventory generation clock: every probe/marker
    arrival, departure, or atomic replacement links/unlinks in
    this directory and bumps it. Never raises.
    """
    try:
        return os.stat(path).st_mtime_ns
    except OSError:
        return None


def _dir_change_ns(path: Path) -> tuple[int, int] | None:
    """``(mtime_ns, ctime_ns)`` for bracket clocks, else None (#88R44-[A]r59).

    The archival bracket compares change clocks, not mtimes
    alone (Claude Q3 L1): mtime is owner-rewritable (freeze,
    churn, set back), while ctime moves on every change --
    the cover-up utime itself bumps it -- and cannot be set
    back. On Windows ctime is birth time and renames preserve
    it, so the pair adds no rewind resistance there (same as
    mtime-only); POSIX change-time carries the fix. Never
    raises.
    """
    try:
        dir_stat = os.stat(path)
    except OSError:
        return None
    return (dir_stat.st_mtime_ns, dir_stat.st_ctime_ns)


def _file_generation(path: Path) -> tuple[int, int, int] | None:
    """``(inode, mtime_ns, size)`` for one evidence file, else None (#88R44-[A]r20).

    Detects same-name content flips (including the supported
    in-place probe fallback) that no directory listing can see.
    Never raises.
    """
    try:
        stat = os.stat(path)
    except OSError:
        return None
    return (stat.st_ino, stat.st_mtime_ns, stat.st_size)


def _inventory_names(root: Path) -> tuple[frozenset[str] | None, frozenset[str] | None]:
    """Current probe/marker name sets, names only (#88R44-[A]r20).

    Cheaper than a scan (no bodies): drives departure detection
    and listing-heal checks. Never raises.
    """
    probe_files = _list_evidence_files(root, PROBE_FILE_PREFIX, PROBE_FILE_SUFFIX)
    marker_files = _list_evidence_files(root, PROBE_CONSUMED_PREFIX, PROBE_FILE_SUFFIX)
    current_probes = None if probe_files is None else frozenset(path.name for path in probe_files)
    current_markers = (
        None if marker_files is None else frozenset(path.name for path in marker_files)
    )
    return current_probes, current_markers


def _subtract_departures(
    snap: _AmbiguitySnapshot,
    current_probes: frozenset[str] | None,
    current_markers: frozenset[str] | None,
    mtime: int | None,
) -> _AmbiguitySnapshot:
    """Snapshot minus departed probe/marker names, no body reads (#88R44-[A]r20).

    Gone is gone (ground truth needs no provenance tracking):
    departed names drop from the pin map, empty prefixes unpin,
    and the clock resets to the current mtime. The collision map
    recomputes only when the prefix set changes (#88R44-[A]r22,
    Claude Q3): it derives from the census (fixed here) plus the
    pin keys, so a surviving prefix set reuses the map instead of
    rescanning every uuid per removal. Same-name content flips
    are invisible here -- the reap-path generation gate covers
    those. Never raises.
    """
    departed: set[str] = set()
    if snap.probe_names is not None and current_probes is not None:
        departed |= set(snap.probe_names) - set(current_probes)
    if snap.marker_names is not None and current_markers is not None:
        departed |= set(snap.marker_names) - set(current_markers)
    pinned_by = {prefix: names - departed for prefix, names in snap.pinned_by.items()}
    pinned_by = {prefix: names for prefix, names in pinned_by.items() if names}
    generations = {name: gen for name, gen in snap.generations.items() if name not in departed}
    names_by_prefix = {prefix: names - departed for prefix, names in snap.names_by_prefix.items()}
    names_by_prefix = {prefix: names for prefix, names in names_by_prefix.items() if names}
    attributed_by = {uuid: names - departed for uuid, names in snap.attributed_by.items()}
    attributed_by = {uuid: names for uuid, names in attributed_by.items() if names}
    probe_names = snap.probe_names if current_probes is None else current_probes
    marker_names = snap.marker_names if current_markers is None else current_markers
    prefixes = frozenset(pinned_by)
    if prefixes == frozenset(snap.pinned_by):
        held = snap.collision_held
    else:
        prefix_counts: dict[str, int] = {}
        for known in snap.census.uuids:
            prefix_counts[known[:8]] = prefix_counts.get(known[:8], 0) + 1
        held = frozenset(
            uuid
            for uuid in snap.census.uuids
            if _sweep_prefix_collision(uuid, prefix_counts, prefixes)
        )
    return snap._replace(
        probe_prefixes=prefixes,
        probe_names=probe_names,
        marker_names=marker_names,
        probe_dir_mtime_ns=mtime,
        pinned_by=pinned_by,
        generations=generations,
        names_by_prefix=names_by_prefix,
        attributed_by=attributed_by,
        collision_held=held,
    )


def _refresh_memo(
    root: Path,
    holder: list[_AmbiguitySnapshot | None],
    build: Callable[[], _AmbiguitySnapshot],
) -> _AmbiguitySnapshot:
    """Fresh-or-rebuilt snapshot for one memo holder (#88R44-[A]r20).

    Steady state costs one stat: an unchanged mtime on a readable
    memo proves an unchanged inventory (probe/marker writes
    link/unlink except the supported in-place probe fallback,
    whose same-name flips the reap-path generation gate covers,
    #88R44-[A]r22; sub-tick double writes are impossible on
    nanosecond-class filesystems). Pure departures subtract
    precisely without body reads; arrivals, heals, and races
    rescan fully. A failed memo reuses itself while its listings
    still fail (heal-checked by names, never by bodies). Note the
    steady state is per quiescent window, not per sweep: a sweep
    that removes anything relists per removal (each unlink bumps
    the clock), though the pin-map recompute is skipped while the
    prefix set survives (#88R44-[A]r22, Claude Q3).
    """
    memo = holder[0]
    if memo is not None:
        mtime = _dir_mtime_ns(root)
        if mtime is not None and mtime == memo.probe_dir_mtime_ns and memo.probes_readable:
            return memo
        current_probes, current_markers = _inventory_names(root)
        # Bracket the relist (#88R44-[A]r22, Codex R21-1): the two
        # listings can straddle a change (a marker moved to a
        # probe, a departure swapped for an arrival), and the
        # mixed view would subtract phantoms or miss arrivals --
        # rebuild from a bracketed scan instead of trusting it.
        if mtime is None or _dir_mtime_ns(root) != mtime:
            memo = build()
            holder[0] = memo
            return memo
        memo_probes: frozenset[str] | None = memo.probe_names
        memo_markers: frozenset[str] | None = memo.marker_names
        probes_subset = memo_probes is not None and (
            current_probes is not None and current_probes <= memo_probes
        )
        markers_subset = memo_markers is not None and (
            current_markers is not None and current_markers <= memo_markers
        )
        failed_same = (
            not memo.probes_readable
            and current_probes == memo_probes
            and current_markers == memo_markers
        )
        if failed_same:
            return memo
        if memo.probes_readable and probes_subset and markers_subset:
            memo = _subtract_departures(memo, current_probes, current_markers, mtime)
            holder[0] = memo
            return memo
    memo = build()
    holder[0] = memo
    return memo


def _prefix_generations_fresh(root: Path, snap: _AmbiguitySnapshot, prefix: str) -> bool:
    """Whether a prefix's probe/marker files match scan-time generations (#88R44-[A]r20).

    Final backstop on the reap path: catches same-name content
    flips (including the supported in-place probe fallback) that
    no directory listing can see, plus arrivals in the
    supplier-to-gate window (one dir stat narrows, never closes,
    the lock-free race: a change landing between this check and
    the unlink is the accepted verify-to-unlink window). Only the
    indexed names under the prefix are statted (prefix-scoped via
    the build-time index -- never a re-scan (#88R44-[A]r21);
    bodies never read); a file the memo never saw, or whose
    generation changed, reads stale. Never raises.
    """
    mtime = _dir_mtime_ns(root)
    if mtime is None or mtime != snap.probe_dir_mtime_ns:
        return False
    for name in snap.names_by_prefix.get(prefix, ()):
        generation = _file_generation(root / name)
        if generation is None or snap.generations.get(name) != generation:
            return False
    return True


def _unverifiable_prefix_path(root: Path, snap: _AmbiguitySnapshot, prefix: str) -> str | None:
    """First prefix path that stat cannot verify, else None (#88R44-[A]r21, Codex R20-5).

    Distinguishes an unverifiable path (dangling link, EPERM --
    lstat succeeds but content stat fails, or neither read works
    for a non-absence reason: persistent, repair or archive exit)
    from an observed generation change (transient, rerun exit).
    Only absence errors (the file truly went away) read as
    disappearance (#88R44-[A]r22, Codex R21-4). Only the indexed
    names are statted. Never raises.
    """
    for name in snap.names_by_prefix.get(prefix, ()):
        path = root / name
        try:
            os.stat(path)
        except OSError:
            try:
                os.lstat(path)
            except OSError as lstat_fault:
                if lstat_fault.errno in (errno.ENOENT, errno.ENOTDIR):
                    continue
            return name
    return None


def _prefix_of_evidence_name(name: str) -> str | None:
    """Probe prefix bound by one probe/marker filename, else None."""
    parsed = _parse_probe_filename(name)
    if parsed is not None:
        return parsed[0]
    marker = _parse_consumed_probe_filename(name)
    if marker is not None and len(marker[0]) == 8:
        return marker[0]
    return None


def _held_owner_uuid(path_str: str) -> str | None:
    """Exact owner uuid of a held parent file, else None (#88R29-3).

    Registry, sidecar, and journal names carry the full uuid;
    anything else (orphans, markers, spawns, tmps of those) has no
    exact name binding -- the sweep already retains valid ones, and
    torn ones are unrecoverable debris by policy, so only exact
    parent owners ride the family exclusion.
    """
    name = Path(path_str).name.split(".tmp-", 1)[0]
    head = name.split("-", 1)[0].split(".", 1)[0]
    return head if is_worker_uuid(head) else None


def _staged_target_owner_hint(path_str: str) -> str | None:
    """Parent identity hint embedded in a staged target path (#88R26-7).

    Registries, sidecars, journals, and full-uuid consumed markers
    carry the full uuid (never shortened: a prefix shared with another
    staged uuid must not validate it); probe and spawn orphans carry
    the parent prefix, as do short-owned markers through their slot
    name; rewrite tmps resolve through their base. None when the name
    parses to nothing usable (the target then validates no uuid).
    Pure filename reading: never opens anything.
    """
    name = Path(path_str).name.split(".tmp-", 1)[0]
    if name.startswith(PROBE_CONSUMED_PREFIX):
        stem = name[len(PROBE_CONSUMED_PREFIX) :]
        if stem.endswith(PROBE_FILE_SUFFIX):
            stem = stem[: -len(PROBE_FILE_SUFFIX)]
        owner = stem.split("-", 1)[0]
        if is_worker_uuid(owner):
            return owner
        slot = _marker_slot_name(name)
        if slot is None:
            return None
        name = slot
    head = name.split("-", 1)[0].split(".", 1)[0]
    if is_worker_uuid(head):
        return head
    if name.startswith((PROBE_FILE_PREFIX, SPAWN_FILE_PREFIX)):
        parts = name.split("-")
        if len(parts) >= 2 and parts[1]:
            return parts[1]
    return None


def _cleanup_retry_proved(
    uuid: str,
    files: list[Path],
    staged_digests: dict[str, str],
    validated_cleanup: frozenset[str],
) -> tuple[bool, dict[str, str], set[str]]:
    """Prove a targeted uuid's parents for reunion-free retry (#88R27-3).

    Returns ``(proved, seed_digests, seed_absent)``. Direct consume
    without reunion needs byte-proof nothing changed since
    adjudication: every file either matches its staged digest,
    resolved since (missing), or never existed here (no staged digest
    and missing now -- a ghost would be present and fail the check).
    Anything else reunites instead, so post-stage evidence always
    re-adjudicates rather than deleting blind. The seeds carry the
    proof into consume: digests re-verify before unlink (a swap after
    proof holds instead of deleting), and proved-absent paths hold if
    anything appears under them (#88R28-3). Never raises.
    """
    seed_digests: dict[str, str] = {}
    seed_absent: set[str] = set()
    if uuid not in validated_cleanup:
        return False, seed_digests, seed_absent
    for path in files:
        expected = staged_digests.get(str(path))
        state = _path_state(path)
        if expected is None:
            if state != "missing":
                return False, {}, set()
            seed_absent.add(str(path))
        elif state == "missing":
            seed_absent.add(str(path))
        elif state == "unreadable":
            return False, {}, set()
        elif _sha256_regular_file_hex(path) != expected:
            return False, {}, set()
        else:
            seed_digests[str(path)] = expected
    return True, seed_digests, seed_absent


def _read_regular_file_once(path: Path) -> bytes | None:
    """File bytes when ``path`` opens to a regular file, else None (#88R44-[A]r26).

    Opens first (nonblocking where the platform has it), then verifies
    the DESCRIPTOR is regular before reading a byte: a FIFO reads None
    instead of hanging the caller. Unreadable or vanished paths read
    None. Single attempt -- callers that retry use
    :func:`_read_regular_file_bytes`. Never raises.
    """
    # O_BINARY (#88R31-WIN3): on Windows os.open defaults to text mode,
    # which translates CRLF and breaks every digest comparison against
    # read_bytes. No-op elsewhere.
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return None
    try:
        try:
            file_stat = os.fstat(fd)
        except OSError:
            # A descriptor that cannot be statted is unverifiable
            # (never a proved regular file): retention, not escape
            # (#88R28-4).
            return None
        if not stat.S_ISREG(file_stat.st_mode):
            return None
        chunks: list[bytes] = []
        while True:
            try:
                block = os.read(fd, 65536)
            except OSError:
                return None
            if not block:
                break
            chunks.append(block)
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
    return b"".join(chunks)


def _read_regular_file_bytes(path: Path) -> bytes | None:
    """File bytes when ``path`` opens to a regular file, else None (#88R44-[A]r26).

    Opens first (nonblocking where the platform has it), then verifies
    the DESCRIPTOR is regular before reading a byte: a FIFO reads None
    instead of hanging the caller (Codex R25-2 -- prune
    classification must never block on nonregular evidence).
    Unreadable or vanished paths read None; callers distinguish
    absence via ``_path_state``. Retries transient faults (AV
    locks) like :func:`_read_bytes_with_retry`. Never raises.
    """
    attempts = 0
    while True:
        # Proved absence never retries; anything else unreadable
        # retries like _read_bytes_with_retry (AV locks). A FIFO
        # costs three fast opens here, never a hang (no blocking
        # open anywhere on this path).
        if _path_state(path) == "missing":
            return None
        data = _read_regular_file_once(path)
        if data is not None:
            return data
        if _path_state(path) == "missing":
            return None
        attempts += 1
        if attempts >= 3:
            return None
        time.sleep(0.001)


def _sha256_regular_file_hex(path: Path) -> str | None:
    """Hex digest when ``path`` opens to a regular file, else None (#88R27-4).

    Opens first (nonblocking where the platform has it), then verifies
    the DESCRIPTOR: a swap between stat and open affects the pathname,
    never our fd, so a FIFO switched in mid-check reads None instead
    of blocking the barrier. FIFOs, sockets, dirs, devices, and
    unreadable or vanished paths all read None. Single attempt by
    contract (#88R44-[A]r27, Codex R26-3): retries live in
    :func:`_read_regular_file_bytes` (classification) only, so
    staging, barrier seeds, and deletion checks keep the
    one-shot proof they were reviewed against. Never raises.
    """
    data = _read_regular_file_once(path)
    if data is None:
        return None
    return hashlib.sha256(data).hexdigest()


def _verify_strict_retry_files(
    files: list[Path],
    staged_digests: dict[str, str],
) -> tuple[list[Path], dict[str, str], set[str], list[Path], set[str]]:
    """Split strict-retry files into verified / held / ghosts (#88R30-4).

    Returns ``(verified, seeds, absent, held, ghosts)``. Every path with a
    staged digest must still match it (evolved or faulted files hold
    for operator adjudication: dead-verified producers cannot
    legitimately rewrite their evidence, so evolution means tamper or
    corruption, and reunion is forbidden (a ghost would fold and
    discard under the gate (R13-2))). Missing files seed the
    absent set (a ghost appearing later holds instead of deleting).
    A file that is present (or unreadable) with no staged digest under
    otherwise-digested staging is a ghost (#88R31-I2): it appeared
    after adjudication and holds, mirroring ``_cleanup_retry_proved``
    (present-unlisted fails the proof there). Ghosts re-derive every
    pass: they carry no adjudicated identity to re-stage. Pure-legacy
    retries (no staged digest for any member) still converge with
    0.3.0 semantics. Never raises.
    """
    verified: list[Path] = []
    seeds: dict[str, str] = {}
    absent: set[str] = set()
    held: list[Path] = []
    ghosts: set[str] = set()
    digested = any(str(path) in staged_digests for path in files)
    for path in files:
        key = str(path)
        expected = staged_digests.get(key)
        state = _path_state(path)
        if expected is None:
            if state == "missing":
                absent.add(key)
                verified.append(path)
            elif digested:
                ghosts.add(key)
            else:
                verified.append(path)
        elif state == "missing":
            absent.add(key)
            verified.append(path)
        elif state == "unreadable":
            held.append(path)
        else:
            actual = _sha256_regular_file_hex(path)
            if actual is not None and actual == expected:
                seeds[key] = expected
                verified.append(path)
            else:
                held.append(path)
    return verified, seeds, absent, held, ghosts


def supplements_path(state_file: Path | str, unit: str) -> Path:
    """Return the per-unit recovery-supplements path next to a state file."""
    state_path = Path(state_file)
    digest = hashlib.sha256(unit.encode("utf-8")).hexdigest()
    return state_path.with_name(f"{state_path.name}.{digest}{RECOVERY_SUPPLEMENTS_SUFFIX}")


def _record_identity_hex(record: Any) -> str | None:
    """Stable identity hash for barrier-application dedup, else None (#88R11-7).

    Canonical JSON (sorted keys, tight separators) hashed with sha256.
    None when the record is not JSON-stable (fail-open to append: the
    record lands, exactly as before dedup).
    """
    try:
        canonical = json.dumps(record, sort_keys=True, separators=(",", ":"))
    except (TypeError, ValueError):
        return None
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def append_supplement_records(
    state_file: Path | str, unit: str, records: list[dict[str, Any]]
) -> bool:
    """Append verbatim records to one unit's recovery supplements (never raises).

    Used for resume-barrier recovery records (partials + losses) aimed at
    units that will rerun: the rerun's cache prepends the supplements, so
    the recovered evidence folds in its own scope. Idempotent: records
    already present (a cleanup retry re-applying an applied batch) are
    skipped by identity hash, so the supplements never republish
    (#88R11-7). Returns False (with a warning) on I/O failure.
    """
    if not records:
        return True
    path = supplements_path(state_file, unit)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        # Production-reader parity (#88R13-5): applied-ness is what
        # the production JSONL reader yields (binary b"\n" split,
        # per-line decode, dict-or-skip) -- never str.splitlines,
        # which splits unicode boundaries like \x1e that production
        # treats as line content.
        applied: set[str] = set()
        for record in iter_report_log_records(path):
            identity = _record_identity_hex(record)
            if identity is not None:
                applied.add(identity)
        if path.exists():
            tail = path.read_bytes()
            if tail and not tail.endswith(b"\n"):
                # Torn tail (a crash mid-append left an unterminated
                # fragment): isolate it on its own line so the records
                # below land readable. The fragment itself stays for
                # forensics; only the boundary is repaired (#88R12-5).
                warnings.warn(
                    f"counter supplements for {unit} end in a torn record; "
                    "the tail is isolated before appending",
                    UserWarning,
                    stacklevel=2,
                )
                with open(path, "ab") as fh:
                    fh.write(b"\n")
        fresh: list[dict[str, Any]] = []
        for record in records:
            identity = _record_identity_hex(record)
            if identity is None or identity not in applied:
                if identity is not None:
                    applied.add(identity)
                fresh.append(record)
        if not fresh:
            return True
        with open(path, "a", encoding="utf-8") as fh:
            for record in fresh:
                fh.write(json.dumps(record) + "\n")
    except OSError as exc:
        warnings.warn(
            f"counter supplements for {unit} failed ({exc}); recovery evidence dropped",
            UserWarning,
            stacklevel=2,
        )
        return False
    return True


def write_recovery_supplements(
    state_file: Path | str,
    unit: str,
    records: list[dict[str, Any]],
    *,
    engaged: bool | None = None,
) -> Path | None:
    """Archive one requeued attempt's session records for its rerun's cache.

    Only ``CallCountersReport`` session records are kept (authoritative per
    producer; per-test entries would duplicate test detail downstream). Each
    archived batch opens with a ``SessionStart`` bookend so the supplements
    source is standard-shaped: the cache writer frames it with its own
    marker and the archived attempt folds as its own scope. Returns
    the supplements path, or None when disengaged or when no session
    records were archived. Never raises. ``engaged`` overrides the
    environment check (the runner passes its run-resolved engagement).
    """
    if engaged is None:
        engaged = durability_dir() is not None
    if not engaged:
        return None
    sessions = [rec for rec in records if rec.get(REPORT_TYPE_KEY) == SESSION_REPORT_TYPE]
    if not sessions:
        return None
    path = supplements_path(state_file, unit)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps({REPORT_TYPE_KEY: "SessionStart"}) + "\n")
            for record in sessions:
                fh.write(json.dumps(record) + "\n")
    except OSError as exc:
        warnings.warn(
            f"counter recovery supplements for {unit} failed ({exc}); "
            "the archived attempt stays dropped",
            UserWarning,
            stacklevel=2,
        )
        return None
    return path
