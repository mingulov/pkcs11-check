"""pkcs11-check test command - run PKCS#11 test suite."""

from __future__ import annotations

import errno
import json
import logging
import os
import shutil
import stat
import tempfile
import time
import tomllib
import uuid
from collections.abc import Callable, Mapping, Sequence
from contextlib import ExitStack, suppress
from dataclasses import replace as _dataclass_replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal, cast

import pytest
import typer
from pydantic import SecretStr
from rich.console import Console
from rich.markup import escape
from rich.table import Table

from pkcs11_check import provenance as provenance_mod
from pkcs11_check.cli._choices import InterfaceChoice
from pkcs11_check.config import P11TestConfig
from pkcs11_check.config_layers import (
    find_ignored_settings,
    is_dead_config_key,
    read_toml_settings,
    resolve_config_rows,
)
from pkcs11_check.core import metadata_probe
from pkcs11_check.core._counters_durability import (
    COUNTERS_DIR_ENV,
    CountersBarrierPlan,
    counters_run_dir_for_state,
    ensure_layout,
    prepare_resume,
    sweep_orphans,
    unseal,
)
from pkcs11_check.core._jsonl_extract import (
    _assemble_none_units,
    _scan_none_report_records,
)
from pkcs11_check.core._report_records import (
    _build_per_unit_details_from_record_sources,
    _seed_missing_report_record_caches_from_jsonl,
    _write_report_jsonl_from_record_sources,
)
from pkcs11_check.core._run_guard import RunArtifactsLockedError, run_artifact_guard
from pkcs11_check.core._run_state import state_derived_sibling_paths
from pkcs11_check.core.call_counters import (
    ISOLATION_ENV,
    RUN_ID_ENV,
    CounterPersistenceError,
)
from pkcs11_check.core.collection import (
    CollectedPytestItem,
    CollectedSkip,
    collect_pytest_items_with_skips,
)
from pkcs11_check.core.collection_errors import (
    _stream_excerpt,
    collection_failure_sidecar_path,
    ensure_failed_collection_report,
)
from pkcs11_check.core.counters_schema import (
    LOST_REPORT_TYPE,
    mint_filename_nonce,
)
from pkcs11_check.core.disabled_baseline import (
    build_disabled_baseline_block,
    format_disabled_baseline_banner,
    format_disabled_baseline_zero_match_warning,
    resolve_disabled_nodeids,
)
from pkcs11_check.core.doctor_probe import run_login_probe_subprocess
from pkcs11_check.core.file_runner import (
    _OUTPUT_SIDECAR_NAMES,
    FileRunResult,
    FileRunState,
    IsolatedReportConfig,
    StateFingerprintMismatchError,
    _collection_failure_reporting_copy,
    _emit_external_provision_banner,
    _is_foreign_state,
    _is_owned_counters_dir,
    _reset_fresh_run_artifacts,
    _resume_exit_code,
    _run_artifact_guard_paths,
    discover_auto_isolation_units,
    discover_pytest_units,
    extract_call_counters_from_jsonl,
    extract_coverage_from_jsonl,
    extract_provisioning_from_jsonl,
    extract_quality_report_evidence_from_jsonl,
    extract_quality_report_records_from_jsonl,
    load_run_state,
    postprocess_jsonl_to_unified,
    run_isolated_pytest_units,
    save_run_state,
    validate_subprocess_per_test_expansion,
    write_isolated_json_report,
    write_isolated_junit_report,
    write_isolated_report,
    write_junit_from_results_payload,
    write_quality_json_report,
)
from pkcs11_check.core.nodeids import literal_pytest_target, normalize_nodeid
from pkcs11_check.core.preflight import (
    PREFLIGHT_EVIDENCE_ENV,
    PREFLIGHT_UNIT,
    PreflightCounters,
    preflight_evidence_path_for_state,
    run_preflight_subprocess,
)
from pkcs11_check.core.recovery import build_recovery_config
from pkcs11_check.core.report_log import (
    REPORT_TYPE_KEY,
    SessionCompletionTracker,
    iter_report_log_records,
)
from pkcs11_check.core.test_selection import (
    CaseSelection,
    DisabledSelectionPlan,
    _resolve_candidate_file,
    all_matched_items_disabled,
    build_disabled_selection_plan,
    get_testcases_root,
    load_case_selection,
    write_deselect_file,
)
from pkcs11_check.testcases.data import SOURCES_TOML, resolve_data_dir

console = Console(stderr=True)

_TESTCASES_DIR = str(Path(__file__).parent.parent / "testcases")

# H-12: mirrors P11TestConfig.key_inject's Literal. Provisioning treats any
# other value as unwrap, so the CLI rejects typos before anything runs.
_KEY_INJECT_MODES = frozenset({"off", "unwrap", "force-unwrap"})


def _preflight_timeout_seconds(test_timeout: int) -> int:
    return max(10, min(test_timeout, 60))


def _print_show_config(cli_values: dict[str, Any]) -> None:
    """Print effective value + source per config key (H-10, ``--show-config``).

    Goes to stdout (the deliverable), unlike the stderr diagnostics console.
    Secrets render as set/unset, never values.
    """
    rows = resolve_config_rows(
        cli_values=cli_values,
        env=os.environ,
        toml=read_toml_settings(),
    )
    table = Table(show_header=True)
    table.add_column("Setting", style="cyan")
    table.add_column("Effective value")
    table.add_column("Source")
    for row in rows:
        # U13: dead keys live in docs/configuration.md, not in this table.
        # N3: keyed on deadness, never on the value text.
        if is_dead_config_key(row.key):
            continue
        # R18-4: rows are data, never markup -- a hostile value like
        # "[/red]" must render literally, never crash the table.
        table.add_row(escape(row.key), escape(row.effective), escape(row.source))
    Console().print(table)


def _unit_display_quiet(verbose: bool) -> bool:
    """U6: hide per-unit chatter unless verbose or DEBUG logging."""
    if verbose:
        return False
    return logging.getLogger().getEffectiveLevel() > logging.DEBUG


def _warn_ignored_sessions(sessions: int, isolation: str) -> None:
    """U13/N5: --sessions is dead in every mode; warn wherever passed."""
    if sessions != 1:
        console.print(
            f"[yellow]Warning:[/yellow] --sessions is ignored in --isolation {isolation} mode"
        )


def _print_run_totals(state_file: Path) -> None:
    """U5: end a text-mode run with unit totals (README 'Saving a report').

    Best-effort console line only: any state problem (missing, unreadable,
    or malformed) skips silently rather than disturbing the run verdict or
    exit path.
    """
    try:
        state = load_run_state(state_file)
        if state is None or not state.results:
            return
        counts: dict[str, int] = {}
        for result in state.results:
            counts[result.status] = counts.get(result.status, 0) + 1
        parts = ", ".join(f"{n} {status}" for status, n in sorted(counts.items()))
        console.print(f"Totals: {parts} ({len(state.results)} total)", markup=False)
    except Exception:  # noqa: BLE001  # M2: best-effort line must never mask the run exit
        return


# Metadata-child error reasons the census already characterizes: the CLI
# stays silent on these and warns on every other error reason (CX7a).
# Only load failures qualify: the census enumerates slots + mechanisms
# but never calls C_GetInfo, so c_get_info_failed warns (DX5).
_CENSUS_OWNED_METADATA_REASONS = frozenset({"module_unloadable"})


def _collect_module_reported_info(
    manifest: Any,
    *,
    on_warning: Callable[[str], None],
    module_usable: bool | None = None,
) -> dict[str, Any] | None:
    """Run the bounded metadata child; return its raw payload or None (best-effort).

    Skipped (no spawn) when the module path is unknown, when the census
    already proved the module dead (crashed/timed out: probing again would
    duplicate the crash evidence or double a hang), or when the module file
    itself is unusable (the file block already records that absence). Never
    raises: a failure warns (clean refusals + process anomalies) or stays
    silent (load failures the census already characterizes) and the
    run proceeds without module-reported keys. ``KeyboardInterrupt``
    propagates. ``module_usable`` is the hoisted file-gate verdict (None
    hashes here, as before); the CLI passes the verdict it already computed
    so the module is hashed once per run (CX5).
    """
    module_path = getattr(manifest, "module_path", None)
    if not module_path:
        return None
    try:
        if getattr(manifest, "status", "ok") in {"crashed", "timeout"}:
            return None
        if module_usable is None:
            module_usable = provenance_mod.module_file_identity(module_path) is not None
        if not module_usable:
            return None
        interface = (
            getattr(manifest, "interface_version", None)
            or getattr(manifest, "requested_interface", None)
            or "auto"
        )
        if not isinstance(interface, str):
            interface = "auto"
        counters = metadata_probe.engaged_metadata_counters()
        try:
            with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as handle:
                output_path = Path(handle.name)
        except OSError as exc:
            on_warning(
                f"module metadata output unavailable ({exc}); "
                "continuing without module-reported provenance"
            )
            return None
        try:
            result = metadata_probe.run_metadata_child(
                Path(module_path),
                interface=interface,
                timeout=metadata_probe.METADATA_CHILD_TIMEOUT_SECONDS,
                output_path=output_path,
                counters=counters,
            )
        finally:
            try:
                output_path.unlink(missing_ok=True)
            except OSError:
                pass
    except OSError as exc:
        on_warning(
            f"module metadata child failed to launch ({exc}); "
            "continuing without module-reported provenance"
        )
        return None
    except Exception as exc:  # noqa: BLE001 -- best-effort: metadata never aborts the run
        on_warning(
            f"module metadata unavailable ({exc.__class__.__name__}); "
            "continuing without module-reported provenance"
        )
        return None
    if result.status == "ok" and result.info is not None:
        return result.info
    if result.status == "non_ok":
        rv = f"0x{result.rv:08x}" if isinstance(result.rv, int) else "unknown"
        on_warning(f"C_GetInfo refused with {rv}; module-reported provenance omitted")
    elif result.status == "timeout":
        tail = " (abandoned after kill: still alive)" if result.abandoned else ""
        on_warning(f"module metadata child timed out{tail}; module-reported provenance omitted")
    elif result.status == "crashed":
        on_warning(
            f"{result.error or 'module metadata child crashed'}; module-reported provenance omitted"
        )
    elif result.status == "error" and result.reason not in _CENSUS_OWNED_METADATA_REASONS:
        # Harness-integrity errors (traceback exit, exit without output,
        # unusable output, counter-persistence failure): no other component
        # reports them, so silence would lose the diagnostic (CX7a).
        on_warning(
            f"{result.error or 'module metadata child failed'}; module-reported provenance omitted"
        )
    # Census-owned load failures stay silent: the census already
    # characterizes module health; a second report would double-count it.
    return None


def _build_run_provenance(
    manifest: Any,
    data_dir: Path,
    *,
    build_file: Path | None = None,
    build_file_explicit: bool = False,
    on_warning: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Assemble the provenance block for this run (best-effort; never raises)."""
    if on_warning is None:

        def _console_warn(message: str) -> None:
            console.print(f"[yellow]Warning:[/yellow] {message}")

        on_warning = _console_warn
    try:
        environment: dict[str, Any] | None = None
        if getattr(manifest, "interface_version", None) is not None:
            environment = {
                "interface": manifest.interface_version,
                "slots": manifest.slot_count,
                "mechanisms": len(manifest.mechanisms),
            }
        try:
            with open(SOURCES_TOML, "rb") as fh:
                data_manifest: dict[str, Any] = tomllib.load(fh)
        except (OSError, tomllib.TOMLDecodeError):
            data_manifest = {}
        resolved_build_file = build_file
        resolved_explicit = build_file_explicit
        if resolved_build_file is None:
            resolved_build_file, resolved_explicit = provenance_mod.resolve_build_file(os.environ)
        # One hash per run (CX5): the gate verdict and the file block share
        # this hoisted identity; module_path stays None so assemble never
        # re-reads (a hoisted None means unusable, not "not provided").
        module_path_value = getattr(manifest, "module_path", None)
        module_identity = (
            provenance_mod.module_file_identity(module_path_value) if module_path_value else None
        )
        return provenance_mod.assemble(
            env=os.environ,
            repo_root=Path(__file__).resolve().parents[3],
            build_file=resolved_build_file,
            build_file_explicit=resolved_explicit,
            on_warning=on_warning,
            data_manifest=data_manifest,
            data_dir=data_dir,
            environment=environment,
            module_path=None,
            module_identity=module_identity,
            module_reported=_collect_module_reported_info(
                manifest,
                on_warning=on_warning,
                module_usable=module_identity is not None,
            ),
        )
    except Exception as exc:  # noqa: BLE001  # best-effort: provenance must never abort the run
        # Never abort the run, but do not lose the error class either (house rule).
        console.print(
            f"[dim]run provenance unavailable ({exc.__class__.__name__}); "
            "report will show build info absent[/dim]"
        )
        return {}


def _new_run_id() -> str:
    """Return a fresh per-invocation run id (timestamp + pid + nonce).

    Format ``{UTC-microseconds}Z-p{pid}-{uuid4hex8}``. The timestamp+pid
    prefix stays readable and sortable (zero-padded fixed width, so
    lexicographic order matches creation order); the random nonce carries
    uniqueness, so a frozen clock or wall-clock rollback can never fuse two
    invocations. Timestamp+pid+random only, so no secret or
    machine-identifying material ever lands in the id.
    """
    nonce = uuid.uuid4().hex[:8]
    return f"{datetime.now(UTC):%Y%m%dT%H%M%S%fZ}-p{os.getpid()}-{nonce}"


def splice_preflight_evidence(jsonl_path: Path, evidence_path: Path) -> int:
    """Append retained preflight scopes to a run JSONL; return scopes appended.

    A no-op returning 0 when either file is missing or the evidence is
    blank (no report was written, or the census never engaged). Raises
    ``OSError`` on I/O failure -- the caller warns, never fails the run.
    """
    if not jsonl_path.exists():
        return 0
    try:
        blob = evidence_path.read_bytes()
    except OSError:
        return 0
    if not blob.strip():
        return 0
    if not blob.endswith(b"\n"):
        blob += b"\n"
    with jsonl_path.open("rb+") as handle:
        handle.seek(0, 2)
        if handle.tell() > 0:
            handle.seek(-1, 2)
            if handle.read(1) != b"\n":
                handle.seek(0, 2)
                handle.write(b"\n")
        handle.seek(0, 2)
        handle.write(blob)
    return blob.count(b"SessionStart")


def refresh_results_call_counters(results_path: Path, jsonl_path: Path) -> bool:
    """Re-extract counters from a JSONL and patch ``results.json``; True when patched.

    Returns False when the JSONL holds no counter evidence (nothing to
    patch). Raises ``OSError``/``ValueError`` on unreadable/corrupt inputs --
    the caller warns, never fails the run.
    """
    payload = extract_call_counters_from_jsonl(jsonl_path)
    if payload is None:
        return False
    results = json.loads(results_path.read_text(encoding="utf-8"))
    if not isinstance(results, dict):
        raise ValueError(f"results file {results_path} is not a JSON object")
    results["call_counters"] = payload
    results_path.write_text(
        json.dumps(results, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    return True


def _evidence_counters(evidence_path: Path | None) -> dict[str, Any] | None:
    """Extract counters from a retained evidence file, else None (never raises)."""
    if evidence_path is None:
        return None
    try:
        if not evidence_path.exists() or not evidence_path.read_bytes().strip():
            return None
    except OSError:
        return None
    return extract_call_counters_from_jsonl(evidence_path)


def _early_jsonl_path(output_file: str | None) -> Path:
    """Report JSONL path shared by the early-failure writers (B1: one rule)."""
    return Path(output_file or "pkcs11-check-results.json").parent / "report.jsonl"


def _same_file(first: Path, second: Path) -> bool:
    """True when two paths name the same file (aliases and hard links included)."""
    if first.resolve() == second.resolve():
        return True
    try:
        return first.exists() and second.exists() and os.path.samefile(first, second)
    except OSError:
        return False


def _path_is_linked(path: Path) -> bool:
    """True when a write to ``path`` lands through a link (MX1).

    The run's summary/sibling writers (``write_text``/``write_bytes``)
    follow symlinks and share hardlinked inodes, so rollback must use
    the same write-through semantics there: a temp-file + rename would
    restore the directory entry while the linked bytes keep this run's
    file. A vanished path compares as plain (the rename arm then
    recreates the entry). QX1: the predicate still reports a symlink
    as linked, but the restore routes a link by SNAPSHOT kind -- a
    link where the snapshot saw a plain file is a file->link flip
    and is dropped, not written through.
    """
    try:
        return path.is_symlink() or path.stat().st_nlink > 1
    except OSError:
        return False


def _chain_contains_entry(configured: Path, derived: Path) -> bool:
    """True when the derived entry is any hop of the configured path's chain (RX2).

    Walks the configured path's final-component symlink chain hop by
    hop, comparing per-hop directory-ENTRY identity (never following
    the final component for the compare itself): the configured path
    depends on the derived ENTRY itself when any hop shares its
    (resolved parent, final name) -- directly (--policy-file
    selection.json, QX2) or behind other hops (--policy-file
    alias.json with alias.json -> selection.json). Either way the
    run's entry unlink would destroy the operator's configured path,
    so the PX2 exemption must not apply; spelling variants
    (relative, symlinked parents) still detect since the parent
    stat resolves parents. SX2: the compare is parent + name, not
    bare samestat -- two entries hardlinked to one symlink inode
    share (st_ino, st_dev) but only the derived NAME unlinks, so an
    independent path through its own alias still exempts. A hop
    that is merely the derived TARGET (behind the link) shares no
    entry identity and still exempts. Any stat fault (including a
    dangling hop or a loop past the limit) reads as contained: the
    refusal is the safe direction (QX2 precedent). TX1: the name
    compares EXACTLY, plus a case-variant arm that works on EVERY
    volume -- a hop whose name differs from the derived name only
    by case fold is the same entry iff samestat agrees (on a
    case-insensitive volume lstat resolves case, so samestat
    proves one entry; on a case-sensitive volume the arm can only
    misfire for pathological hardlinked case-variant siblings, a
    safe-direction refusal). Independent case-variant symlinks
    carry distinct inodes and still exempt, on folding and
    non-folding platforms alike. WX1: zero-ino pairs refuse too --
    same-entry (case-insensitive zero-ino volume) and
    distinct-files (case-sensitive zero-ino volume) both present
    as ((dev, 0), (dev, 0)) with casefold-equal names, and no
    per-path stat/lexical test separates them (a parent directory
    listing would -- one vs two casefold-equal names -- but that is
    a TOCTOU-prone second probe for an absurd corner, so it stays
    unimplemented), so unprovable refuses (fail closed): a false
    refusal is loud exit 2 with a rename/use_ino workaround, while
    a missed same-entry silently deletes the operator's configured
    path.
    """

    def _entry_key(path: Path) -> tuple[tuple[int, int], str] | None:
        # SX2: the resolved parent directory's identity plus the
        # final entry name -- os.stat follows the parent chain
        # (kernel resolution, never the final component), so two
        # spellings of one entry key alike while two entries to
        # one inode key apart. The name compares exactly (TX1):
        # case-variant spellings consult samestat below instead
        # of normcase (which misses case-insensitive POSIX
        # volumes and over-fires on case-sensitive NTFS). None on
        # any fault: contained, the safe direction.
        try:
            parent = os.stat(path.parent)
        except OSError:
            return None
        return ((parent.st_dev, parent.st_ino), path.name)

    derived_key = _entry_key(derived)
    if derived_key is None:
        return True
    try:
        derived_stat = os.lstat(derived)
    except OSError:
        return True
    derived_name = derived.name
    current = configured
    for _ in range(41):
        hop_key = _entry_key(current)
        if hop_key is None or hop_key == derived_key:
            return True
        try:
            hop_stat = os.lstat(current)
        except OSError:
            return True
        if (
            current.name != derived_name
            # Casefold is the full case-insensitive fold (UX1:
            # U+017F long-s folds to `s`, which lower() misses, so
            # ext4-casefold/APFS long-s aliases slip past lower).
            and current.name.casefold() == derived_name.casefold()
            and os.path.samestat(hop_stat, derived_stat)
        ):
            # TX1: one entry through case-insensitive resolution
            # (macOS APFS, ext4 casefold, Windows) -- lstat
            # resolved both spellings to one inode. Distinct
            # inodes (independent case-variant symlinks) fall
            # through to the chain walk below. WX1: zero-ino
            # pairs refuse here too -- same-entry and
            # distinct-files are indistinguishable at ino 0, so
            # unprovable refuses (fail closed).
            return True
        if not stat.S_ISLNK(hop_stat.st_mode):
            return False
        try:
            target = os.readlink(current)
        except OSError:
            return True
        resolved = Path(target)
        current = resolved if resolved.is_absolute() else current.parent / resolved
    return True


def _strict_created_target(link_path: Path) -> Path | None:
    """Resolve a dangling symlink to the exact target a write would create (PX1).

    Hop-by-hop strict resolution: every component but the FINAL one
    must exist, with symlinks expanded eagerly (kernel-style, so a
    ``..`` after a link pops the resolved target, not the spelling).
    Returns the absolute resolved final path when all parents are
    present (the writer's write lands there); None when any parent
    is missing or not a directory (POSIX open then fails ENOENT /
    ENOTDIR, so the writer can never create anything and rollback
    must unlink nothing). Raises OSError on resolution faults (a
    vanished cwd, races, loops past SYMLOOP_MAX): the caller keeps
    the NX1 lexical fallback there.
    """
    base = link_path if link_path.is_absolute() else Path(os.getcwd()) / link_path
    anchor = base.anchor
    rest: list[str] = list(base.parts[1:])
    resolved: list[str] = []
    followed = 0
    index = 0
    while index < len(rest):
        component = rest[index]
        if component in ("", "."):
            index += 1
            continue
        if component == "..":
            if resolved:
                resolved.pop()
            index += 1
            continue
        probe = Path(anchor, *resolved, component)
        try:
            mode = os.lstat(probe).st_mode
        except FileNotFoundError:
            if index == len(rest) - 1:
                return probe
            return None
        except NotADirectoryError:
            # An ancestor is a file, not a dir: open fails ENOTDIR
            # whatever follows, so this is unreachable too.
            return None
        if stat.S_ISLNK(mode):
            followed += 1
            if followed > 40:
                raise OSError(errno.ELOOP, f"too many links resolving {link_path}")
            target = Path(os.readlink(probe))
            if target.is_absolute():
                anchor = target.anchor
                resolved = []
                rest = list(target.parts[1:]) + rest[index + 1 :]
            else:
                rest = list(target.parts) + rest[index + 1 :]
            index = 0
            continue
        # 039 S1: a traversed non-final component must be a directory
        # AFTER symlink expansion -- a regular-file ancestor followed
        # by ".." resolved here where the kernel returns ENOTDIR, so
        # the fallback would authorize a replace the write could never
        # reach (the final component may still be the missing target).
        if index != len(rest) - 1 and not stat.S_ISDIR(mode):
            return None
        resolved.append(component)
        index += 1
    return Path(anchor, *resolved)


def _protected_run_artifacts(
    results_path: Path, state_file: Path, policy_file: Path
) -> list[tuple[Path, str]]:
    """Evidence paths a JUnit-family writer must never alias (CX1/DX1/EX1/NX2).

    The summary's sidecar siblings, the isolation state file, the
    adaptive isolation policy file (NX2: ``load_isolation_policy``
    reads a clobbered policy as empty -- learned promotions silently
    lost), every state-derived journal (from the owning helpers,
    never hardcoded suffixes), and the canonical batch-selection
    manifest the run writes beside the summary (which the merge reads
    back as JSON). The primary outputs are NOT in this list; callers
    add the summary and JUnit paths explicitly with their own labels.
    """
    others = [(results_path.parent / name, name) for name in _OUTPUT_SIDECAR_NAMES]
    others.append((state_file, "isolation state file"))
    others.append((policy_file, "isolation policy file"))
    others.extend(state_derived_sibling_paths(state_file))
    # No owning helper exists: test_cmd writes this beside the summary
    # and merge reads it beside results.json, both inline, so the name
    # is pinned here with the writers cited (EX1).
    others.append((results_path.parent / "selection.json", "batch-selection manifest"))
    return others


def _refuse_junit_artifact_collision(
    junit_file: str, output_file: str | None, state_file: Path, policy_file: Path
) -> None:
    """Refuse a --junit-file aliasing any artifact the run itself writes (CX1).

    The sidecar renders after the evidence, so aliasing the summary, a
    sibling evidence file, the isolation state, the isolation policy
    file (NX2), a state-derived journal, or the batch-selection
    manifest would silently clobber it. A refused cross-provider run
    relocates the JUnit writer to its
    ``*.refused`` derivative while the requested paths still hold the
    prior run's artifacts, so the derivative is checked against the
    FULL protected set too: a refused JUnit landing on the state file
    would destroy resume state just as surely as one landing on the
    requested summary (DX1, EX1). The summary's own refused derivative
    is checked separately by :func:`_refuse_output_refused_collision`,
    which runs even without JUnit (FX1). Raises typer.Exit(2) naming
    the artifact.
    """
    junit_path = Path(junit_file)
    results_path = Path(output_file or "pkcs11-check-results.json")
    if _same_file(junit_path, results_path):
        console.print(
            "[red]Error:[/red] --junit-file must differ from the JSON output path "
            "(both name the same file)"
        )
        raise typer.Exit(code=2)
    protected = _protected_run_artifacts(results_path, state_file, policy_file)
    for candidate, label in protected:
        if _same_file(junit_path, candidate):
            console.print(
                f"[red]Error:[/red] --junit-file must not overwrite the run's {label} "
                f"({candidate}: both name the same file)"
            )
            raise typer.Exit(code=2)
    refuse_targets = [
        (results_path, "JSON output path"),
        (junit_path, "JUnit path"),
        *protected,
    ]
    refused_junit = _refused_results_path(junit_file)
    for candidate, label in refuse_targets:
        if _same_file(refused_junit, candidate):
            console.print(
                "[red]Error:[/red] --junit-file's refused-run path "
                f"({refused_junit}) must not overwrite the run's {label} "
                f"({candidate}: both name the same file; a refused run "
                "would overwrite it)"
            )
            raise typer.Exit(code=2)


def _refuse_output_refused_collision(
    output: str,
    output_file: str | None,
    state_file: Path,
    isolation: str,
    junit_file: str | None = None,
    *,
    policy_file: Path,
) -> None:
    """Refuse an --output-file whose refused derivative aliases a run artifact (FX1).

    A refused cross-provider run relocates the summary writer to its
    ``*.refused`` derivative while the requested paths still hold the
    prior run's artifacts -- without JUnit too (the early-failure and
    collection-failure writers derive from --output-file alone), so
    this check runs whenever a refused summary can exist, not only
    with --junit-file. Raises typer.Exit(2) naming the artifact.

    GX1: the base path comes from the ACTUAL report config, not the
    JSON default. Default JUnit runs derive from
    ``pkcs11-check-results.xml`` (deriving from the JSON name missed
    the real refused path and let a refused run overwrite the state
    file with XML); modes with no report writer at all (rich, and
    JUnit under --isolation none) have no refused summary and skip
    the check instead of false-rejecting.
    """
    if output == "json":
        results_path = Path(output_file or "pkcs11-check-results.json")
        summary_label = "JSON output path"
    elif output == "junit" and isolation != "none":
        results_path = Path(output_file or "pkcs11-check-results.xml")
        summary_label = "JUnit output path"
    else:
        return
    protected = _protected_run_artifacts(results_path, state_file, policy_file)
    refuse_targets = [(results_path, summary_label)]
    if junit_file is not None:
        refuse_targets.append((Path(junit_file), "JUnit path"))
    refuse_targets.extend(protected)
    refused_results = _refused_results_path(results_path)
    for candidate, label in refuse_targets:
        if _same_file(refused_results, candidate):
            console.print(
                "[red]Error:[/red] --output-file's refused-run path "
                f"({refused_results}) must not overwrite the run's {label} "
                f"({candidate}: both name the same file; a refused run "
                "would overwrite it)"
            )
            raise typer.Exit(code=2)


def _refuse_output_sibling_collision(
    output: str, output_file: str | None, state_file: Path, policy_file: Path
) -> None:
    """Refuse an --output-file aliasing a sibling the run overwrites past the summary (MX2/NX2).

    ``quality.json`` renders AFTER the summary in every JSON path (the
    none assembly, both isolated merge legs, the collection-failure
    writer), so requesting the summary AT the quality path exits 0 with
    the quality audit where the results belonged -- pre-existing silent
    results loss with nothing good to restore, hence refusal, not a
    skip. The state file and the state-derived journals (DX1 family)
    are likewise clobbered by the summary write itself, as is the
    adaptive isolation policy file (a summary over it reads back as
    ``backends = {}``: the learned promotions silently gone). The
    remaining output-dir aliases stay legal: report.jsonl keeps its
    LX1 skip and coverage/provisioning/selection keep their
    summary-wins write order (KX2), all pinned. Only a PROVEN alias
    refuses (KX2/IX1 precedent): an unresolvable compare is not
    same-path, and the writer then faults loudly itself.

    NX2: JUnit runs collide too -- the JUnit writer uses
    --output-file as well (isolated and none), so the state side
    (state file, journals, policy) refuses there under the XML
    default name. No quality writer exists in JUnit mode, so
    quality.json stays legal there (keep-pinned). Rich has no
    report writer and skips. Raises typer.Exit(2) naming the
    artifact.

    OX2: the reverse alias refuses too -- a state or policy file
    sitting AT the run's derived quality path (e.g. --output-file
    results.json with --state-file quality.json) is clobbered by
    the quality writer on a completed run (exit 0, saved units or
    learned promotions silently gone). JSON-only like the quality
    arm itself (keep-pinned under JUnit).

    OX3: the same reverse alias through the OTHER derived
    siblings -- coverage.json and provisioning.json are written
    beside the summary in every JSON path (fresh assembly and
    completed resume alike, and UNLINKED when their data is
    absent), so a state or policy file at either derived path is
    destroyed just the same. Same loop, same message, same
    proven-alias rule.

    OX4: the same reverse alias through selection.json and the
    report.jsonl stream. A state or policy file AT selection.json
    is unlinked by the none+JSON post-assembly drop and the
    isolated pre-reset unlink on manifest-less runs, and replaced
    by the atomic stage on selection runs; a state or policy file
    AT report.jsonl is unlinked by the isolated fresh reset and
    overwritten by the stream writers on none runs. No
    mode-awareness is needed: the unlink arms fire on normal
    runs, and the reverse arm compares the derived path against
    the state/policy files only, so the IX1 same-path input
    manifest and the KX2/LX1 output-there layouts (state and
    policy live elsewhere there) never fire it -- all pinned.
    JSON-only like the other reverse arms (keep-pinned under
    JUnit).

    PX2: the selection.json arm exempts SYMLINKS (lstat-based: the
    derived path itself is a link). Every selection writer only
    swaps the directory entry -- the atomic stage (tmp +
    os.replace), the isolated pre-reset unlink, the none
    post-assembly drop, and the refused-reset restore (unlink or
    tmp + replace) -- so a stale link there never exposes its
    target bytes (only reads go through the link, and reads
    destroy nothing). QX2: the exemption holds ONLY behind the
    link (the configured path names the target): a same-entry
    configured path (--policy-file selection.json) would have
    its entry unlinked by the run and later runs would load an
    empty policy, so it refuses like every other arm (lstat
    identity, never the spelling). The other arms keep refusing
    links: quality.json (write_text), coverage/provisioning.json
    (write_text when their data is present), and the report.jsonl
    stream -- whose reset/replace arms are entry-only too, but
    whose retain (fresh write_bytes, rb+ append) and preflight
    splice (rb+) write THROUGH the link and would clobber the
    target bytes. A hardlink at a derived path still refuses
    everywhere (proven-alias rule; only the lstat-proven symlink
    is exempt).
    """
    if output == "json":
        results_path = Path(output_file or "pkcs11-check-results.json")
        # No owning helper exists for the quality path (four inline
        # writers), so the name is pinned here with the writers cited
        # (EX1 precedent); the journals come from their owning helper.
        quality: list[tuple[Path, str]] = [(results_path.parent / "quality.json", "quality.json")]
    elif output == "junit":
        # GX1 precedent: the JUnit default name, not the JSON one.
        results_path = Path(output_file or "pkcs11-check-results.xml")
        quality = []
    else:
        return
    targets: list[tuple[Path, str]] = [
        *quality,
        (state_file, "isolation state file"),
        (policy_file, "isolation policy file"),
        *state_derived_sibling_paths(state_file),
    ]
    for candidate, label in targets:
        try:
            collides = _same_file(results_path, candidate)
        except (OSError, RuntimeError):
            collides = False
        if collides:
            console.print(
                "[red]Error:[/red] --output-file "
                f"must not overwrite the run's {label} "
                f"({candidate}: both name the same file)"
            )
            raise typer.Exit(code=2)
    if output == "json":
        # OX2/OX3/OX4: the run's own sibling writers land beside
        # the summary (quality AFTER it, coverage/provisioning
        # BEFORE it -- and unlinked when their data is absent --
        # selection.json staged on selection runs and unlinked by
        # the none drop and the isolated pre-reset unlink
        # otherwise, report.jsonl reset and streamed), so a state
        # or policy file at any of those derived paths is destroyed
        # on success. Same proven-alias rule as above. The names
        # are pinned here like the quality arm (inline writers, no
        # owning helper -- EX1 precedent).
        for derived_name in (
            "quality.json",
            "coverage.json",
            "provisioning.json",
            "selection.json",
            "report.jsonl",
        ):
            derived = results_path.parent / derived_name
            for protected, label in (
                (state_file, "isolation state file"),
                (policy_file, "isolation policy file"),
            ):
                try:
                    derived_collides = _same_file(derived, protected)
                except (OSError, RuntimeError):
                    derived_collides = False
                if derived_collides:
                    if (
                        derived_name == "selection.json"
                        and derived.is_symlink()
                        and not _chain_contains_entry(protected, derived)
                    ):
                        # PX2: every selection writer only swaps the
                        # directory entry (atomic stage, pre-reset
                        # unlink, none drop, refused-reset restore),
                        # so a link at the derived path never exposes
                        # its target bytes -- the stale-link layout
                        # proceeds (keep-pinned). is_symlink is
                        # lstat-based (never follows) and False on
                        # error, so a fault still refuses -- the safe
                        # direction. QX2: the exemption holds ONLY
                        # behind the link (the configured path names
                        # the target): a same-entry configured path
                        # (--policy-file selection.json) would have
                        # its entry unlinked by the run, so it falls
                        # through to the refusal below. RX2: same-entry
                        # is chain-aware -- the configured path's link
                        # chain must contain NO hop that IS the derived
                        # entry (an alias in front of it dangles the
                        # same way when the entry is unlinked).
                        continue
                    console.print(
                        f"[red]Error:[/red] --output-file's derived {derived_name} "
                        f"must not overwrite the run's {label} "
                        f"({protected}: both name the same file)"
                    )
                    raise typer.Exit(code=2)


def _early_jsonl_collides(output_file: str | None) -> bool:
    """True when the retained JSONL and the results file are the same file.

    B1/R2-F5: with e.g. ``--output-file report.jsonl`` the append would land
    in the file the summary then overwrites, destroying the prior raw
    records B1 exists to preserve. Both writers skip the JSONL side under a
    collision instead: the summary still wins (valid JSON), counters fall
    back to the preflight sidecar, and nothing is silently eaten.
    """
    results_path = Path(output_file or "pkcs11-check-results.json")
    return _same_file(_early_jsonl_path(output_file), results_path)


def _extract_counters_from_blob(blob: bytes, *, dir: Path) -> tuple[dict[str, Any] | None, bool]:
    """Fold counter records from in-memory bytes via the stock extractor.

    B1/R3: both the refused-run tail and the failed-append union need exact
    extractor semantics (first-wins, torn-tail tolerance) without a durable
    file. The bytes ride a temp file in ``dir`` (created as needed) so the
    path-based extractor runs unmodified. Returns (payload, folded):
    folded is False only when IO prevented the fold (the caller warns and
    falls back); blank input or input without counter records is not a
    failure.
    """
    if not blob.strip():
        return None, True
    try:
        dir.mkdir(parents=True, exist_ok=True)
    except OSError:
        return None, False
    tmp_path = dir / f".report-counters-{os.getpid()}.tmp"
    try:
        tmp_path.write_bytes(blob)
    except OSError:
        return None, False
    try:
        return extract_call_counters_from_jsonl(tmp_path), True
    finally:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass


# B1/R4-1: the pre-run evidence snapshot failed for a reason other than
# absence (permissions, IO error): the boundary is UNKNOWN, not zero. The
# quarantine must leave the file alone rather than risk deleting prior
# evidence it cannot delimit.
_PRE_SIZE_UNKNOWN = -1


def _quarantine_refused_evidence(
    evidence_path: Path | None,
    pre_size: int | None,
    pre_identity: tuple[int, int] | None,
    console: Console,
) -> bytes:
    """Remove the refused run's appended scope; return it for the separate report.

    B1/R3-1: the preflight evidence file is append-mode and shared by state
    path, so a refused provider B's scope would otherwise linger beside
    provider A's scopes and fold into A's later valid resume. ``pre_size``
    is the file size snapshotted before this run's preflight (None = absent
    pre-run, wholly ours; _PRE_SIZE_UNKNOWN = snapshot failed, boundary
    unprovable) and ``pre_identity`` its (st_ino, st_dev): the tail past a
    known size on the same file is exactly this run's append. The read and
    the truncate share one open file description, so a shrink or swap
    between two separate opens cannot misdelimit the cut. Every ambiguity
    warns loudly (leftover bytes are a future contamination vector) and
    yields the tail read, possibly empty; a legitimately absent file is
    silent (C9: nothing to fold, nothing to warn about).
    """
    if evidence_path is None:
        return b""
    if pre_size == _PRE_SIZE_UNKNOWN:
        console.print(
            "[yellow]Warning:[/yellow] refused-run evidence boundary unknown "
            f"({evidence_path}); leaving it in place, a later resume may fold "
            "the refused counters"
        )
        return b""
    try:
        handle = open(evidence_path, "r+b")
    except FileNotFoundError:
        return b""  # Legitimately absent: preflight wrote nothing.
    except OSError as exc:
        console.print(
            "[yellow]Warning:[/yellow] refused-run evidence could not be read "
            f"({evidence_path}: {exc}); a later resume may fold its counters"
        )
        return b""
    with handle:
        try:
            live = os.fstat(handle.fileno())
        except OSError as exc:
            console.print(
                "[yellow]Warning:[/yellow] refused-run evidence could not be "
                f"stated ({evidence_path}: {exc}); a later resume may fold "
                "its counters"
            )
            return b""
        if pre_identity is not None and (live.st_ino, live.st_dev) != pre_identity:
            console.print(
                "[yellow]Warning:[/yellow] refused-run evidence was replaced "
                f"under the run ({evidence_path}); leaving it in place, "
                "current counters unknown"
            )
            return b""
        try:
            data = handle.read()
        except OSError as exc:
            console.print(
                "[yellow]Warning:[/yellow] refused-run evidence could not be read "
                f"({evidence_path}: {exc}); a later resume may fold its counters"
            )
            return b""
        if pre_size is None:
            tail = data
        else:
            if pre_size > len(data):
                console.print(
                    "[yellow]Warning:[/yellow] refused-run evidence changed under "
                    f"the run ({evidence_path}); leaving it in place, current "
                    "counters unknown"
                )
                return b""
            tail = data[pre_size:]
        try:
            if pre_size is None:
                # Wholly ours (absent pre-run): remove it. Windows refuses
                # the unlink of an open file, so truncate to empty instead
                # there (equivalent: no scopes survive for a later fold).
                try:
                    evidence_path.unlink(missing_ok=True)
                except OSError:
                    handle.truncate(0)
            else:
                handle.truncate(pre_size)
        except OSError as exc:
            console.print(
                "[yellow]Warning:[/yellow] refused-run evidence could not be "
                f"quarantined ({evidence_path}: {exc}); a later resume may "
                "fold its counters"
            )
        return tail


def _extract_union_counters(
    jsonl_path: Path, blob: bytes, console: Console
) -> tuple[dict[str, Any] | None, bool]:
    """Fold surviving JSONL bytes plus an unretained blob as one stream (R3-3).

    Returns (counters, history_ok): history_ok is False exactly when
    surviving history existed but could not be fused, and the caller must
    then force the completeness claim down (R4-4) -- a subset presented as
    complete is worse than an honest partial. A missing history file is not
    a failure (nothing to fuse); every real fusion failure warns loudly
    with the cause.
    """
    try:
        old = jsonl_path.read_bytes()
    except FileNotFoundError:
        old = b""
    except OSError as exc:
        console.print(
            "[yellow]Warning:[/yellow] retained report history unreadable "
            f"({jsonl_path}: {exc}); folding the current round only, counters "
            "marked incomplete"
        )
        return _blob_only_incomplete(blob, jsonl_path.parent, console)
    if old and not old.endswith(b"\n"):
        old += b"\n"
    counters, folded = _extract_counters_from_blob(old + blob, dir=jsonl_path.parent)
    if folded:
        return counters, True
    if not old.strip():
        # Nothing was lost: the blob rides the preflight sidecar the caller
        # falls back to, which folds the same bytes.
        return None, True
    console.print(
        "[yellow]Warning:[/yellow] retained report history could not be fused "
        f"({jsonl_path}); falling back to the preflight sidecar, counters "
        "marked incomplete"
    )
    return None, False


def _blob_only_incomplete(
    blob: bytes, dir: Path, console: Console
) -> tuple[dict[str, Any] | None, bool]:
    """Fold the current round alone, forcing the completeness claim down."""
    counters, folded = _extract_counters_from_blob(blob, dir=dir)
    if not folded:
        console.print(
            "[yellow]Warning:[/yellow] counter evidence could not be folded; "
            "falling back to the preflight sidecar, counters marked incomplete"
        )
        return None, False
    if counters is not None:
        counters["complete"] = False
    return counters, False


# Record types safe to re-carry without a uuid (R5-R6 minor): session
# bookends create no groups, and loss records merge by identity -- neither
# can double-sum, while dropping them would lose segments and losses.
_ALWAYS_REPEATABLE_TYPES = frozenset({"SessionStart", "SessionFinish", LOST_REPORT_TYPE})


def _repeatable_earlier_scopes(earlier: bytes) -> bytes:
    """Re-emit earlier evidence lines that are safe to repeat (R5-F1).

    Earlier scopes are not guaranteed to be in the report JSONL already
    (several exits never splice), so the append re-carries the ones whose
    repetition cannot corrupt the fold: records with a worker_uuid fold
    first-wins, and bookends/losses cannot double-sum. Parsed records
    WITHOUT a uuid that DO sum (session counters, partials, TestReport)
    are skipped (re-appending would double-sum the retained ones);
    unparseable lines are kept (a dup cannot be proven, and the extractor
    tolerates malformed lines).
    """
    out: list[bytes] = []
    for line in earlier.splitlines():
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except ValueError:
            out.append(line)
            continue
        if not isinstance(record, dict):
            continue
        if record.get("worker_uuid"):
            out.append(line)
        elif record.get(REPORT_TYPE_KEY) in _ALWAYS_REPEATABLE_TYPES:
            out.append(line)
    return b"".join(line + b"\n" for line in out)


def _restore_prior_canonical_selection(
    canonical_path: Path, prior_bytes: bytes | None, console: Console
) -> None:
    """Best-effort restore of the prior batch-selection manifest (HX1).

    ``prior_bytes`` None means the manifest was absent before this run
    wrote it (delete what we wrote); otherwise rewrite the prior bytes
    via temp-file + rename (a direct rewrite dying mid-write would
    truncate the prior shard's manifest). Never raises: a failed
    restore warns loudly (the merge may report a selection mismatch)
    and never masks the exit it runs under.
    """
    try:
        if prior_bytes is None:
            canonical_path.unlink(missing_ok=True)
        else:
            tmp_path = canonical_path.with_name(
                f"{canonical_path.name}.tmp-{os.getpid()}-{mint_filename_nonce()}"
            )
            try:
                tmp_path.write_bytes(prior_bytes)
                os.replace(tmp_path, canonical_path)
            except OSError:
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass
                raise
    except OSError as restore_exc:
        console.print(
            "[yellow]Warning:[/yellow] prior selection manifest "
            "could not be restored "
            f"({canonical_path}: {restore_exc}); "
            "the shard keeps this run's manifest and the "
            "merge may report a selection mismatch"
        )


def _write_canonical_selection(canonical_path: Path, text: str) -> None:
    """Stage this run's batch-selection manifest atomically (IX1).

    Temp-file + rename (as in the restore helper): a death mid-write
    leaves the prior bytes (or absence), never a torn file -- and for
    a same-path input manifest, never a missing one. Propagates
    OSError: a failed stage is a loud run error, as before.
    newline="\\n": the manifest is a machine artifact with LF-exact
    bytes on every platform (W1: bare write_text translates to CRLF
    on Windows, breaking byte-identity with the parsed canonical
    form); JSON consumers stay whitespace-insensitive either way.
    """
    tmp_path = canonical_path.with_name(
        f"{canonical_path.name}.tmp-{os.getpid()}-{mint_filename_nonce()}"
    )
    try:
        tmp_path.write_text(text, encoding="utf-8", newline="\n")
        os.replace(tmp_path, canonical_path)
    except OSError:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _drop_none_stale_sidecar(
    output_file: str | None,
    *,
    isolation: str,
    output: str,
    canonical_selection_path: Path | None,
    console: Console,
) -> None:
    """Drop the stale sidecar at a fresh none+JSON commit point (JX1).

    The none path has no fresh reset, so a pre-run unlink would delete
    the membership record while the prior summary survives an early
    exit -- the drop therefore happens only once the replacement
    summary is durable (early-failure writes, normal assembly). Scoped
    to fresh manifest-less JSON runs: none+resume is refused as a usage
    error (no resume operand remains), and selection runs keep their
    staged one. Never unlinks the run's OWN output file (KX2): with
    ``--output-file <dir>/selection.json`` the sidecar path and the
    just-written summary are the same file. Warns (never raises) when
    the drop fails: the summary is already saved, so a stuck sidecar
    warns loudly like the restore helper instead of masking the exit.
    """
    if isolation != "none" or output != "json":
        return
    if canonical_selection_path is not None:
        return
    summary_path = Path(output_file or "pkcs11-check-results.json")
    stale_manifest = summary_path.parent / "selection.json"
    try:
        own_output = _same_file(stale_manifest, summary_path)
    except (OSError, RuntimeError):
        # Unresolvable is not same-path (IX1 precedent): the drop
        # still applies; only a PROVEN alias is kept.
        own_output = False
    if own_output:
        return
    try:
        stale_manifest.unlink(missing_ok=True)
    except OSError as exc:
        console.print(
            "[yellow]Warning:[/yellow] stale selection manifest could not be cleared "
            f"({stale_manifest}: {exc}); the merge may report a selection mismatch"
        )


def _refused_results_path(output_file: str | Path | None) -> Path:
    """Separate summary path for a refused cross-provider run (R4-3).

    The refused report must not replace the prior run's summary at the
    requested path (that file is the other provider's artifact): it lands
    beside it as ``<stem>.refused<suffix>``, deterministically, so
    automation can find it. Repeated refusals overwrite their own file.
    """
    requested = Path(output_file or "pkcs11-check-results.json")
    return requested.with_name(f"{requested.stem}.refused{requested.suffix}")


def _prior_state_for_early_failure(
    *,
    prior_state: FileRunState | None,
    module: Path,
    state_file: Path,
    console: Console,
) -> tuple[FileRunState | None, bool]:
    """Admit a prior state to an early-failure merge; refuse cross-module ones.

    B1/R2-F2: the full fingerprint gate needs collected units, unavailable
    when the run dies in preflight — but the state's stored module snapshot
    still catches the cross-provider accident (provider B pointed at
    provider A's state). Returns (admitted state, refused): on a proven
    mismatch the state is refused, the prior artifacts are left untouched
    (callers must skip the retain — a fresh-shape overwrite would eat them —
    and quarantine the refused scope out of the shared evidence file), and
    the current failure reports separately, so a later valid resume of
    A never folds B's counts. Legacy states without a snapshot, and runs
    whose own module file is MISSING, stay unverifiable and merge as
    before. An existing-but-unreadable module fails closed (refuse),
    matching the fingerprint gate, which likewise invalidates a resume on
    unreadable bytes; a same-path rebuild (new mtime/size/digest) refuses
    for the same reason, exactly as a resumed run would downstream. The
    gate fires only on a proven difference.
    """
    if not _is_foreign_state(prior_state, module):
        return prior_state, False
    assert prior_state is not None and prior_state.module_snapshot is not None
    stored_path = str(prior_state.module_snapshot.get("path", "<unknown>"))
    console.print(
        "[yellow]Warning:[/yellow] "
        f"state file {state_file} belongs to a different module run "
        f"(state: {stored_path}, current: {module}); "
        "prior results left in place, reporting the current failure separately"
    )
    return None, True


def _write_early_failure_results(
    *,
    output: str,
    output_file: str | None,
    module: Path,
    status: str,
    legacy_returncode: int,
    observation: dict[str, Any] | None,
    case_selection: CaseSelection | None,
    preflight_evidence_path: Path | None,
    state_file: Path,
    prior_state: FileRunState | None,
    provenance: dict[str, Any] | None,
    retain: tuple[bool, bytes],
    refused_tail: bytes | None,
    resume: bool,
    console: Console,
    run_clock: provenance_mod.RunClock | None = None,
    run_finished_at: str | None = None,
    run_mono_end: float | None = None,
    junit_file: str | None = None,
    on_summary_saved: Callable[[], None] | None = None,
) -> Path | None:
    """Write results.json for a JSON run dead on arrival (exit 1), else nothing.

    Shared by the manifest-preflight and login-probe crash/timeout exits:
    exit 1 claims something happened, so the requested report must exist,
    marked incomplete, with the retained counter evidence folded in. Text
    mode and usage errors (exit 2) write nothing, as before. Returns the
    path written, else None.

    B1: with a prior state, the failure is APPENDED to the prior results
    (units, results, observations merge; every other state field rides
    along untouched) instead of overwriting them, a saved collection row
    rejoins via the reporting copy, per-unit details rebuild from the prior
    record caches (so test counts survive), and counters fold from the
    report JSONL -- which is why both call sites retain evidence BEFORE
    writing. Without a prior state the exact old shape is kept, except on
    a resume a state-adjacent collection row still rejoins (R3-4: a
    collection failure on a stateless run leaves a durable sidecar the next
    attempt must not drop; a fresh run never inherits history, R4-5).
    Trust rule (R2-F2): the admitted prior state already passed the
    module-identity gate at the call sites; a proven cross-provider
    mismatch reports separately at a ``.refused``-suffixed path (R4-3) and
    never reaches the merge; legacy states without a module snapshot stay
    unverifiable and merge as before, the crash row carries the current
    module target so a mixed report still self-attributes, and unit
    execution stays fingerprint-gated downstream.
    ``retain`` is the retain outcome (ok, blob): on ok=False the counters
    fold the union of the surviving JSONL and the unretained blob (R3-3),
    with the completeness claim forced down when history stayed unfused
    (R4-4). ``refused_tail`` is not None exactly on the refused path, and
    then the counters come from those quarantined bytes alone -- never from
    the shared evidence file, which holds the other provider's scopes again.
    ``on_summary_saved`` fires once the canonical summary is durable,
    before the JUnit secondary below (JX3): a failing sidecar must not
    roll the new manifest back. The caller hook also drops the none-path
    stale sidecar there (KX1). Never fired for the separate refused
    report.
    """
    if output != "json":
        return None
    results_path = Path(output_file or "pkcs11-check-results.json")
    if refused_tail is not None:
        # Refused (R4-3): the requested path holds the other provider's
        # summary; the separate report lands beside it, never over it.
        results_path = _refused_results_path(output_file)
    result = FileRunResult(
        target=str(module),
        status=status,
        returncode=legacy_returncode,
        duration_s=0.0,
    )
    if prior_state is None:
        state = FileRunState(
            units=[str(module)],
            fingerprint="",
            results=[result],
            process_observations=[observation] if isinstance(observation, dict) else [],
        )
        if refused_tail is not None:
            # Refused (R2-F2/R3-1): no collection rejoin (that row would be
            # the other provider's), counters from the quarantined tail.
            report_state = state
            details: dict[str, dict[str, Any]] | None = None
            counters, folded = _extract_counters_from_blob(refused_tail, dir=results_path.parent)
            if not folded:
                console.print(
                    "[yellow]Warning:[/yellow] refused-run counters could not "
                    "be folded; reporting the failure without counters"
                )
                counters = None
            report_provenance = None
        elif resume:
            report_state, collection_inline = _collection_failure_reporting_copy(
                state_file, state, {}
            )
            if collection_inline:
                details = _build_per_unit_details_from_record_sources(
                    state_file,
                    units=list(report_state.units),
                    inline_records_by_unit=collection_inline,
                )
            else:
                details = None
            counters = _evidence_counters(preflight_evidence_path)
            report_provenance = None
        else:
            # Fresh run (R4-5): no history is inherited, not even a stale
            # state-adjacent sidecar (isolated fresh runs reset it away;
            # other modes never had a state lifecycle). Exact old shape.
            report_state = state
            details = None
            counters = _evidence_counters(preflight_evidence_path)
            report_provenance = None
    else:
        units = list(prior_state.units)
        if str(module) not in units:
            units.append(str(module))
        observations = list(prior_state.process_observations)
        if isinstance(observation, dict):
            observations.append(observation)
        merged = _dataclass_replace(
            prior_state,
            units=units,
            results=[*prior_state.results, result],
            process_observations=observations,
        )
        inline_records_by_unit: dict[str, Sequence[Mapping[str, Any]]] = dict(
            merged.report_records_by_unit
        )
        report_state, inline_records_by_unit = _collection_failure_reporting_copy(
            state_file, merged, inline_records_by_unit
        )
        # Details rebuild from the prior record caches, seeded from the
        # JSONL exactly like the collection-failure path: state.json never
        # carries inline records (shards + JSONL are the durable homes), so
        # without this step the merged units would lose their test counts.
        jsonl_path = _early_jsonl_path(output_file)
        if jsonl_path.exists():
            candidate_targets = {unit for unit in report_state.units} | {
                result.target for result in report_state.results
            }
            try:
                _seed_missing_report_record_caches_from_jsonl(
                    state_file,
                    jsonl_path,
                    candidate_targets=candidate_targets,
                    skip_units=set(inline_records_by_unit),
                )
            except (OSError, ValueError):
                # Details are best-effort enrichment: a JSONL the seeder
                # cannot attribute (counter-only rounds, foreign shapes,
                # ownership rejection, torn reads) must not kill the failure
                # report itself.
                pass
        details = _build_per_unit_details_from_record_sources(
            state_file,
            units=list(report_state.units),
            inline_records_by_unit=inline_records_by_unit,
        )
        retain_ok, retain_blob = retain
        history_ok = True
        if _early_jsonl_collides(output_file):
            # R2-F5: the summary owns this file; a same-path read would fold
            # whatever stale bytes it holds. Counters come from the current
            # preflight sidecar only.
            counters = None
        elif not retain_ok:
            # R3-3: the append failed but the old JSONL survived: fold the
            # union (surviving bytes + unretained blob) exactly as a
            # successful append would have landed, so the current round
            # never hides behind a complete-looking history.
            counters, history_ok = _extract_union_counters(
                _early_jsonl_path(output_file), retain_blob, console
            )
        else:
            counters = extract_call_counters_from_jsonl(_early_jsonl_path(output_file))
        if counters is None:
            counters = _evidence_counters(preflight_evidence_path)
        if not history_ok and counters is not None:
            # R4-4: surviving history existed but stayed unfused: the
            # fallback's claim covers its own bytes, not the report.
            counters["complete"] = False
        report_provenance = provenance
    payload = write_isolated_json_report(
        results_path,
        report_state,
        selection=case_selection,
        call_counters=counters,
        per_unit_details=details,
        provenance=report_provenance,
        run=_run_block_or_warn(run_clock, run_finished_at, run_mono_end),
    )
    payload["summary"]["incomplete"] = True
    results_path.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    if on_summary_saved is not None and refused_tail is None:
        # JX3: the canonical summary is durable -- commit now, before
        # the JUnit secondary below can fail (the separate refused
        # report never commits).
        on_summary_saved()
    if junit_file is not None:
        # Refused (R4-3, same rule as the summary): the requested sidecar
        # path holds the other provider's JUnit; report separately beside it.
        junit_path = (
            _refused_results_path(junit_file) if refused_tail is not None else Path(junit_file)
        )
        write_junit_from_results_payload(junit_path, payload)
    return results_path


def _retain_early_failure_evidence(
    *,
    output: str,
    output_file: str | None,
    preflight_evidence_path: Path | None,
    console: Console,
    prior_state: FileRunState | None,
    pre_size: int | None,
) -> tuple[bool, bytes]:
    """Retain counter-only JSONL evidence next to the results; report (ok, kept).

    A dead-on-arrival JSON run keeps its counts-or-loss evidence even when
    no results file is written (plain error manifests); text mode and usage
    errors write nothing, as before. B1: with a prior state the blob is
    APPENDED with record-boundary care (the splice pattern) so prior rounds
    survive; without one the overwriting write is kept. Under a results/JSONL
    path collision nothing is retained (R2-F5): the summary owns that file.
    B1/R3-3: a failed write reports ok=False with the attempted bytes, so
    the report can still fold the union of the surviving JSONL and the
    unretained round instead of silently dropping the current counts; a torn
    partial tail is truncated back best-effort (a failed rollback warns, it
    is not silent) so the next resume appends to clean bytes.
    Appends carry this run's tail past ``pre_size`` plus any earlier
    uuid-bearing records (C10/R5-F1): the evidence file accumulates every
    round, and earlier scopes are NOT guaranteed to be in the JSONL already
    (collection-failure, interrupt, runner-error, failed-splice, and
    failed-retain exits never splice). Re-appending uuid-bearing earlier
    records is first-wins-safe, so unspliced middle rounds still fold;
    only uuid-less earlier records are skipped (re-appending those would
    double-sum the retained ones; a never-retained legacy scope waits for
    the next full splice, as before). The overwriting create keeps the
    whole blob (there is no history file to duplicate into). Re-appends of
    the same tail stay safe: the extractor folds uuid-bearing repeats
    first-wins, so a retried round never double-counts.
    """
    if output != "json" or preflight_evidence_path is None:
        return True, b""
    if _early_jsonl_collides(output_file):
        console.print(
            "[yellow]Warning:[/yellow] output file collides with the retained "
            "report JSONL path; preflight counter evidence not retained"
        )
        return True, b""
    try:
        blob = preflight_evidence_path.read_bytes()
    except OSError:
        blob = b""
    if not blob.strip():
        return True, b""
    jsonl_path = _early_jsonl_path(output_file)
    appending = prior_state is not None and jsonl_path.exists()
    if appending:
        if pre_size is not None and pre_size != _PRE_SIZE_UNKNOWN and pre_size > len(blob):
            # The evidence shrank under the run (concurrent mutation -- the
            # artifact guards forbid it for cooperating runs): the tail
            # boundary is unprovable, so nothing is appended and the report
            # folds the whole blob as the union instead of hiding the round.
            console.print(
                "[yellow]Warning:[/yellow] preflight evidence changed under "
                "the run; folding the whole evidence blob instead of the "
                "current tail"
            )
            return False, blob
        start = 0 if pre_size is None or pre_size == _PRE_SIZE_UNKNOWN else pre_size
        kept = _repeatable_earlier_scopes(blob[:start]) + blob[start:]
        if not kept.strip():
            return True, b""
    else:
        kept = blob
    jsonl_pre_size = -1
    try:
        jsonl_path.parent.mkdir(parents=True, exist_ok=True)
        if appending:
            with open(jsonl_path, "rb+") as handle:
                handle.seek(0, 2)
                jsonl_pre_size = handle.tell()
                if jsonl_pre_size > 0:
                    handle.seek(-1, 2)
                    if handle.read(1) != b"\n":
                        handle.seek(0, 2)
                        handle.write(b"\n")
                handle.seek(0, 2)
                handle.write(kept if kept.endswith(b"\n") else kept + b"\n")
        else:
            jsonl_path.write_bytes(kept)
    except OSError as exc:
        console.print(f"[yellow]Warning:[/yellow] preflight counter evidence not retained: {exc}")
        if jsonl_pre_size >= 0:
            try:
                with open(jsonl_path, "r+b") as handle:
                    handle.truncate(jsonl_pre_size)
            except OSError as rollback_exc:
                console.print(
                    "[yellow]Warning:[/yellow] retained report history could not "
                    f"be restored after the failed append ({jsonl_path}: "
                    f"{rollback_exc}); the next resume appends to a torn tail"
                )
        return False, kept
    return True, kept


def _fold_preflight_evidence(
    report_config: IsolatedReportConfig | None,
    evidence_path: Path | None,
    output: str,
    console: Console,
) -> None:
    """Splice retained preflight scopes into the merged report (isolated path).

    Appends every accumulated round's evidence to the merged ``report.jsonl``
    and, for JSON output, refreshes the ``call_counters`` block the runner
    extracted before the splice. Warns and continues on any failure: counter
    plumbing never fails a run. Under a results/JSONL path collision the
    splice is skipped (R3-5): appending raw records to the summary file
    would corrupt its JSON; the runner-extracted counters stand.
    """
    if report_config is None or report_config.jsonl_path is None or evidence_path is None:
        return
    if _same_file(report_config.jsonl_path, report_config.output_path):
        console.print(
            "[yellow]Warning:[/yellow] output file collides with the report "
            "JSONL path; preflight counter evidence not folded"
        )
        return
    try:
        spliced = splice_preflight_evidence(report_config.jsonl_path, evidence_path)
    except OSError as exc:
        console.print(f"[yellow]Warning:[/yellow] preflight counter evidence not folded: {exc}")
        return
    if spliced == 0 or output != "json":
        return
    try:
        refresh_results_call_counters(report_config.output_path, report_config.jsonl_path)
    except (OSError, ValueError) as exc:
        console.print(f"[yellow]Warning:[/yellow] preflight counters not refreshed: {exc}")


def _combine_marker(marker: str | None, *, skip_slow: bool, only_slow: bool) -> str | None:
    """Combine an explicit --marker expression with the --skip-slow/--only-slow flags."""
    slow_expr: str | None = None
    if only_slow:
        slow_expr = "slow"
    elif skip_slow:
        slow_expr = "not slow"
    if slow_expr is None:
        return marker
    if marker:
        return f"({marker}) and ({slow_expr})"
    return slow_expr


def _effective_run_selection(
    *,
    marker: str | None,
    skip_slow: bool,
    only_slow: bool,
    match: str | None,
    category: str | None,
    targets: list[str] | tuple[str, ...] | None,
    slot: int,
) -> dict[str, Any]:
    """Effective test-selection facts for the run block (slow-expansion applied).

    ``keyword`` mirrors the ``-k`` precedence in _build_pytest_args (match wins
    over category); ``targets`` records only explicitly passed targets (an
    omitted key means the default suite); ``slot_index`` is the effective
    ``--slot`` value, already a zero-based token-present ordinal (never a raw
    slot ID). Call with the RAW marker (test_command rebinds it combined).
    """
    selection: dict[str, Any] = {}
    effective_marker = _combine_marker(marker, skip_slow=skip_slow, only_slow=only_slow)
    if effective_marker:
        selection["marker"] = effective_marker
    keyword = match or category
    if keyword:
        selection["keyword"] = keyword
    if targets:
        selection["targets"] = list(targets)
    selection["slot_index"] = slot
    return selection


def _run_block_or_warn(
    run_clock: provenance_mod.RunClock | None,
    run_finished_at: str | None,
    run_mono_end: float | None,
) -> dict[str, Any] | None:
    """Finalize a run block for a reporting site; None when not requested.

    A present-but-unfinalizable clock warns loudly and yields None: run
    timing must never break reporting.
    """
    if run_clock is None or run_finished_at is None or run_mono_end is None:
        return None
    try:
        return provenance_mod.finalize_run_block(
            run_clock, finished_at=run_finished_at, mono_end=run_mono_end
        )
    except Exception as exc:  # noqa: BLE001  # reporting beats timing
        console.print(
            f"[yellow]Warning:[/yellow] run block unavailable ({exc.__class__.__name__}); "
            "report will show run timing absent"
        )
        return None


def _stamp_completed_run(
    *,
    results_path: Path,
    state_file: Path,
    clock: provenance_mod.RunClock,
    finished_at: str,
    mono_end: float,
    on_warning: Callable[[str], None] | None = None,
) -> dict[str, Any] | None:
    """Stamp the run block onto a completed results.json + extend the state chain.

    Best-effort: any failure warns loudly and returns None, never disturbing
    the runner's verdict or exit path. A missing results file is a silent
    skip (the runner wrote no report); a corrupt state file warns and the
    timing chain restarts at this invocation.
    """
    if on_warning is None:

        def _console_warn(message: str) -> None:
            console.print(f"[yellow]Warning:[/yellow] {message}")

        on_warning = _console_warn
    if not results_path.is_file():
        return None
    stamped = False
    try:
        payload = json.loads(results_path.read_text(encoding="utf-8"))
        if not isinstance(payload, dict):
            raise ValueError(f"results file {results_path} is not a JSON object")
        prior = None
        if state_file.exists():
            try:
                prior = load_run_state(state_file)
            except Exception as exc:  # noqa: BLE001  # corrupt state restarts the chain
                on_warning(
                    f"run state unreadable ({exc.__class__.__name__}); run timing starts fresh"
                )
                prior = None
        full_clock = clock
        if prior is not None and (prior.run_started_at or prior.run_segments):
            full_clock = _dataclass_replace(
                clock,
                prior_started_at=prior.run_started_at,
                prior_segments=tuple(prior.run_segments),
            )
        block = provenance_mod.finalize_run_block(
            full_clock, finished_at=finished_at, mono_end=mono_end
        )
        payload["run"] = block
        # Temp-file + rename (CM6): a direct rewrite that dies mid-write
        # would truncate the finished evidence; a failed rename leaves the
        # original intact and the tmp beside it is cleaned below.
        text = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
        tmp_path = results_path.with_name(
            f"{results_path.name}.tmp-{os.getpid()}-{mint_filename_nonce()}"
        )
        try:
            report_mode: int | None = stat.S_IMODE(results_path.stat().st_mode)
        except OSError:
            # Raced deletion: the rename will create the report fresh.
            # Keep the restrictive staging mode (tighter than umask).
            report_mode = None
        try:
            # Created restrictive BEFORE any byte lands: write_text would
            # stage the full report under the process umask (0644 with
            # umask 022), readable to other local users until the chmod
            # below -- the exposure DX4 set out to prevent (EX3).
            # Path chmod after close, not fchmod: the staged file is
            # 0600-or-tighter from creation, so no wider instant exists,
            # and os.chmod is the win32-safe spelling already in use.
            fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                handle = os.fdopen(fd, "w", encoding="utf-8")
            except BaseException:
                os.close(fd)
                raise
            with handle:
                handle.write(text)
            if report_mode is not None:
                # The rename swaps the file for a new one: carry the
                # existing report's mode over first so stamping a 0600
                # report under a permissive umask cannot widen it (DX4).
                # A chmod failure ABORTS the stamp (the except below
                # unlinks the staging file and the outer handler warns):
                # the original is preserved, never published at the
                # wider mode (EX3).
                os.chmod(tmp_path, report_mode)
            os.replace(tmp_path, results_path)
            stamped = True
        except Exception:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise
        if prior is not None:
            this_segment = {
                "started_at": clock.started_at,
                "finished_at": finished_at,
                "wall_seconds": round(mono_end - clock.mono_start, 3),
            }
            prior.run_started_at = block["started_at"]
            prior.run_segments = [*prior.run_segments, this_segment]
            save_run_state(state_file, prior)
        return block
    except Exception as exc:  # noqa: BLE001  # stamping must never break the exit path
        if stamped:
            # The results carry the run block; only the state chain
            # update failed. Say so: "lack run timing" would be wrong (DX9).
            on_warning(
                f"run state update failed ({exc.__class__.__name__}): {exc}; results were stamped"
            )
        else:
            on_warning(
                f"run block unavailable ({exc.__class__.__name__}): {exc}; results lack run timing"
            )
        return None


def _opt_arg(option: str, value: object) -> list[str]:
    """Render one option+value pair for a pytest child argv.

    Values starting with ``-`` or ``@`` ride ATTACHED (``--opt=value``,
    valid for short options too: argparse strips the ``=``) because a
    separate option-looking value either errors (``--opt`` expects one
    argument) or, for ``@``, expands as a response file. All other
    values ride separate, byte-identical to before.
    """
    text = str(value)
    if text.startswith(("-", "@")):
        return [f"{option}={text}"]
    return [option, text]


def _build_pytest_args(
    *,
    module: Path,
    interface: str,
    timeout: int,
    category: str | None,
    match: str | None,
    marker: str | None,
    include_pin_arg: bool,
    pin: str | None,
    so_pin: str | None,
    slot: int,
    destructive: bool,
    ckr_strict: bool,
    rv_trace: bool,
    rv_trace_compact: int | None,
    output: str,
    output_file: str | None,
    include_machine_report_args: bool,
    verbose: bool,
    key_inject: str,
    wrap_key_source: str,
    wrap_key_label: str | None,
    wrap_key_handle: int | None,
    # NOTE: no wrap_key_value — KEK transport is env-only (P11TEST_WRAP_KEY_VALUE,
    # F-002). It must never appear on a child command line.
    wrap_mech: str | None,
    wrap_rsa_bits: int,
    wrap_oaep_hash: str,
    allow_external_provision: bool,
    external_provision_cmd: str | None,
    vendor_mechanism: list[str] | None,
) -> list[str]:
    args: list[str] = []
    args.extend(_opt_arg("--p11-module", str(module)))
    args.extend(_opt_arg("--p11-interface", interface))
    args.extend(_opt_arg("--p11-slot", str(slot)))
    args.extend(_opt_arg("--timeout", str(timeout)))

    if include_pin_arg and pin:
        args.extend(_opt_arg("--p11-pin", pin))

    if include_pin_arg and so_pin:
        args.extend(_opt_arg("--p11-so-pin", so_pin))

    if destructive:
        args.append("--p11-destructive")

    if ckr_strict:
        args.append("--ckr-strict")

    # CK_RV trace: a stable option, so it flows via pytest_args to both the
    # in-process pytest.main and each isolated subprocess unit (no env bridge
    # needed). --rv-trace-compact implies tracing. See docs/rv-trace-design.md.
    if rv_trace_compact is not None:
        args.append(f"--p11-rv-trace-compact={rv_trace_compact}")
    elif rv_trace:
        args.append("--p11-rv-trace")

    if key_inject != "off":
        args.extend(_opt_arg("--p11-key-inject", key_inject))
    for spec in vendor_mechanism or []:
        args.extend(_opt_arg("--p11-vendor-mechanism", spec))
    if wrap_key_source != "bootstrap":
        args.extend(_opt_arg("--p11-wrap-key-source", wrap_key_source))
    if wrap_key_label is not None:
        args.extend(_opt_arg("--p11-wrap-key-label", wrap_key_label))
    if wrap_key_handle is not None:
        args.extend(_opt_arg("--p11-wrap-key-handle", str(wrap_key_handle)))
    # F-002: --p11-wrap-key-value is never emitted; children read P11TEST_WRAP_KEY_VALUE.
    if wrap_mech is not None:
        args.extend(_opt_arg("--p11-wrap-mech", wrap_mech))
    if wrap_rsa_bits != 2048:
        args.extend(_opt_arg("--p11-wrap-rsa-bits", str(wrap_rsa_bits)))
    if wrap_oaep_hash != "auto":
        args.extend(_opt_arg("--p11-wrap-oaep-hash", wrap_oaep_hash))
    if allow_external_provision:
        args.append("--p11-allow-external-provision")
    if external_provision_cmd is not None:
        args.extend(_opt_arg("--p11-external-provision-cmd", external_provision_cmd))

    if marker:
        args.extend(_opt_arg("-m", marker))

    if match:
        args.extend(_opt_arg("-k", match))
    elif category:
        args.extend(_opt_arg("-k", category))

    if verbose:
        args.append("-v")
    else:
        args.append("-q")

    if include_machine_report_args and output == "junit":
        args.extend(_opt_arg("--junit-xml", output_file or "pkcs11-check-results.xml"))

    args.append("--tb=short")
    args.append("--no-header")
    # pkcs11-check tracks its own run state / resume, so pytest's cache is unused.
    # Disabling it also avoids a "could not create cache path /.pytest_cache"
    # warning when pytest's rootdir resolves to '/' (installed package, no config
    # file above it — see the rootdir handling in core/file_runner.py).
    args.extend(["-p", "no:cacheprovider"])
    return args


def _isolated_report_config(
    output: str,
    output_file: str | None,
    selection: CaseSelection | None = None,
    junit_file: str | None = None,
) -> IsolatedReportConfig | None:
    if output not in {"json", "junit"}:
        return None
    if output == "json":
        results_path = Path(output_file or "pkcs11-check-results.json")
        jsonl_path = results_path.parent / "report.jsonl"
        return IsolatedReportConfig(
            "json",
            results_path,
            jsonl_path=jsonl_path,
            selection=selection,
            junit_path=Path(junit_file) if junit_file is not None else None,
        )
    return IsolatedReportConfig(
        "junit", Path(output_file or "pkcs11-check-results.xml"), selection=selection
    )


def _ensure_nonisolated_completion_record(
    report_path: Path,
    *,
    returncode: int,
    stdout: str,
    stderr: str,
) -> bool:
    """Append one typed harness record when the captured pytest session is incomplete."""
    completion = SessionCompletionTracker()
    first_target: str | None = None
    has_harness_error = False
    for record in iter_report_log_records(report_path, on_invalid=completion.invalidate):
        completion.observe(record)
        report_type = record.get("$report_type")
        if report_type == "HarnessError":
            has_harness_error = True
        elif first_target is None and report_type in {"TestReport", "CollectReport"}:
            nodeid = record.get("nodeid")
            if isinstance(nodeid, str) and nodeid:
                first_target = nodeid.split("::", 1)[0]
    verified = (
        returncode in {0, 1, 5}
        and completion.complete
        and completion.starts == 1
        and completion.finishes == 1
        and completion.single_exitstatus == returncode
    )
    if verified:
        return True

    if not has_harness_error:
        target = first_target or "<harness>"
        diagnostic = (
            stderr.strip()
            or stdout.strip()
            or (
                f"pytest exited with code {returncode} without a complete SessionFinish "
                f"matching the raw exit code"
            )
        )
        with report_path.open("a", encoding="utf-8") as report_fh:
            report_fh.write(
                json.dumps(
                    {
                        "$report_type": "HarnessError",
                        "nodeid": target,
                        "outcome": "error",
                        "returncode": returncode,
                        "completion_verified": False,
                        "longrepr": diagnostic,
                    }
                )
                + "\n"
            )
    return False


def _persist_collection_failure(
    *,
    diagnostic: str,
    state_file: Path,
    report_config: IsolatedReportConfig | None,
    resume: bool,
    provenance: dict[str, Any],
    module: Path,
    console: Console,
    run_clock: provenance_mod.RunClock | None = None,
    run_finished_at: str | None = None,
    run_mono_end: float | None = None,
    on_summary_saved: Callable[[], None] | None = None,
) -> bool:
    """Persist collection failure evidence before the isolated runner can start.

    Returns True when the prior state was refused as cross-provider (C3):
    the failure then reports separately (no sidecar/JSONL persists, summary
    at a ``.refused``-suffixed path, no quality.json) and the caller must
    quarantine the refused evidence scope and skip the exit-code consult.
    ``on_summary_saved`` fires once the canonical JSON summary is durable,
    before the quality.json/JUnit secondaries (JX3): a failing secondary
    must not roll the new manifest back. Never fired for non-JSON
    reports or the separate refused report.
    """
    target = "<collection>"
    if not resume:
        if not _reset_fresh_run_artifacts(state_file, report_config):
            # Reset refused: persist nothing, so the old run's retry
            # inputs survive (#88R44-[C]r6). The helper already
            # voiced the refusal; the caller still prints the
            # collection diagnostic and exits 2.
            return False
        prior_state = None
    else:
        prior_state = load_run_state(state_file)
    prior_refused = False
    if prior_state is not None:
        # C3: the collection path merges into the prior state exactly like
        # the early-failure paths, so it takes the same module gate -- a
        # foreign CollectReport must never land in the durable sidecar.
        prior_state, prior_refused = _prior_state_for_early_failure(
            prior_state=prior_state,
            module=module,
            state_file=state_file,
            console=console,
        )

    jsonl_path = report_config.jsonl_path if report_config is not None else None
    collection_sidecar = collection_failure_sidecar_path(state_file)
    if not prior_refused:
        for path in (collection_sidecar, jsonl_path):
            if path is not None:
                ensure_failed_collection_report(
                    path,
                    target=target,
                    status="failed",
                    returncode=2,
                    stdout="",
                    stderr=diagnostic,
                )

    base_state = prior_state or FileRunState(units=[], fingerprint="", results=[])
    inline_records_by_unit: dict[str, Sequence[Mapping[str, Any]]] = dict(
        base_state.report_records_by_unit
    )
    if prior_refused:
        # No reporting copy (that row would be the other provider's) and no
        # seeding/rewriting of the other run's JSONL: this run's own
        # CollectReport rides the separate report inline, shaped exactly
        # like the persisted record.
        inline_records_by_unit[target] = [
            {
                "$report_type": "CollectReport",
                "nodeid": target,
                "when": "collect",
                "outcome": "failed",
                "longrepr": "\n".join(
                    [
                        *_stream_excerpt("stderr", diagnostic),
                        *_stream_excerpt("stdout", ""),
                    ]
                ),
                "source": "runner-fallback",
            }
        ]
        reporting_state = _dataclass_replace(
            base_state,
            units=[target],
            results=[
                FileRunResult(
                    target=target,
                    status="failed",
                    returncode=2,
                    duration_s=0.0,
                    completion_verified=False,
                )
            ],
        )
    else:
        reporting_state, inline_records_by_unit = _collection_failure_reporting_copy(
            state_file,
            base_state,
            inline_records_by_unit,
        )

    if report_config is None:
        return prior_refused
    output_path = report_config.output_path
    if prior_refused:
        # R4-3, same rule as the early paths: the requested summary path
        # holds the other provider's artifact.
        output_path = _refused_results_path(report_config.output_path)
    if jsonl_path is not None and jsonl_path.exists() and not prior_refused:
        candidate_targets = set(reporting_state.units) | {
            result.target for result in reporting_state.results
        }
        _seed_missing_report_record_caches_from_jsonl(
            state_file,
            jsonl_path,
            candidate_targets=candidate_targets,
            skip_units=set(inline_records_by_unit),
        )
        _write_report_jsonl_from_record_sources(
            state_file,
            units=reporting_state.units,
            inline_records_by_unit=inline_records_by_unit,
            output_path=jsonl_path,
            collection_failure_path=collection_sidecar,
        )
    details = _build_per_unit_details_from_record_sources(
        state_file,
        units=list(reporting_state.units),
        inline_records_by_unit=inline_records_by_unit,
        # Refused (R5-F5): the foreign cache shards are not ours to read
        # (nor to delete); the separate report renders inline records only.
        consult_cache=not prior_refused,
    )
    if report_config.output_format == "json":
        payload = write_isolated_json_report(
            output_path,
            reporting_state,
            per_unit_details=details,
            provenance=provenance,
            selection=report_config.selection,
            disabled_baseline=report_config.disabled_baseline,
            run=_run_block_or_warn(run_clock, run_finished_at, run_mono_end),
        )
        if on_summary_saved is not None and not prior_refused:
            # JX3: the canonical summary is durable -- commit now,
            # before the quality.json/JUnit secondaries below can fail
            # (the separate refused report never commits).
            on_summary_saved()
        if not prior_refused:
            # The separate report is the whole record; no derived
            # quality.json beside a file that is not the run's summary.
            write_quality_json_report(
                output_path.parent / "quality.json",
                payload,
                report_log_records=(
                    extract_quality_report_records_from_jsonl(jsonl_path)
                    if jsonl_path is not None
                    else []
                ),
                quality_report_evidence=extract_quality_report_evidence_from_jsonl(
                    [jsonl_path] if jsonl_path is not None else []
                ),
            )
        if report_config.junit_path is not None:
            # Refused (R4-3, same rule as the summary): the requested
            # sidecar path holds the other provider's JUnit; the separate
            # report lands beside it, never over it.
            junit_output = (
                _refused_results_path(report_config.junit_path)
                if prior_refused
                else report_config.junit_path
            )
            write_junit_from_results_payload(junit_output, payload)
    else:
        write_isolated_report(
            _dataclass_replace(report_config, output_path=output_path)
            if prior_refused
            else report_config,
            reporting_state,
            per_unit_details=details,
        )
    return prior_refused


def _assemble_json_artifacts_from_jsonl(
    jsonl_p: Path,
    output_file: str | None,
    run_provenance: dict[str, Any],
    *,
    returncode: int = 0,
    completion_verified: bool | None = None,
    run_clock: provenance_mod.RunClock | None = None,
    run_finished_at: str | None = None,
    run_mono_end: float | None = None,
    junit_path: Path | None = None,
    on_summary_saved: Callable[[], None] | None = None,
) -> dict[str, Any]:
    """Build the results/coverage/quality/provisioning JSON artifacts from a raw report JSONL.

    Used by the non-isolated (``--isolation none``) path; the isolated path produces the same
    artifacts inside ``run_isolated_pytest_units``. Moves the raw JSONL to the documented
    ``report.jsonl`` artifact once the replacement summary is durable (KX3), not before.
    ``on_summary_saved`` fires once the replacement summary is durable, before the
    quality.json/JUnit secondaries (KX1): a failing secondary must not skip the
    stale-sidecar drop. A failed summary write (MX3) or stream replace
    rolls the summary, coverage, and provisioning files back to their
    pre-run bytes -- dangling pre-run links recreated with the created
    target removed (NX1) -- and re-raises (LX2): the hook fires only
    after the stream commits, so the sidecar is never dropped on that
    path.
    """
    unified_path = Path(output_file or "pkcs11-check-results.json")
    unified_path.parent.mkdir(parents=True, exist_ok=True)
    report_path = unified_path.parent / "report.jsonl"
    # KX3: the raw JSONL replaces report.jsonl only AFTER the replacement
    # summary below is durable (same commit rule as the sidecar drop): a
    # failed summary write leaves the prior loader-visible triple
    # (summary+stream+sidecar) intact instead of a new stream beside the
    # old summary+sidecar (which the loader would salvage as the old
    # batch). Until the replace, every read below targets the staged
    # temp file.
    if returncode in {2, 3, 4} or (returncode == 1 and completion_verified is not False):
        ensure_failed_collection_report(
            jsonl_p,
            # Non-isolated output contains one session for all selected targets;
            # any native collection report in it is sufficient evidence for the run.
            target=None,
            status="failed",
            returncode=returncode,
            stdout="",
            stderr="",
        )
    coverage_data = extract_coverage_from_jsonl(jsonl_p)
    quality_records = extract_quality_report_records_from_jsonl(jsonl_p)
    # The single-run raw report.jsonl IS the declared authoritative source for this run's
    # classification observability.
    quality_report_evidence = extract_quality_report_evidence_from_jsonl([jsonl_p])
    coverage_path = unified_path.parent / "coverage.json"
    provisioning_path = unified_path.parent / "provisioning.json"
    # LX2: snapshot every output-dir artifact below BEFORE the first
    # write, so a failed summary write (MX3) or stream replace can
    # roll the shard back to its exact pre-run bytes. Only
    # FileNotFoundError means absent; any other read fault propagates
    # -- clobbering bytes we cannot restore is refused
    # (HX1-manifest precedent), with nothing clobbered yet.
    _prior_bytes: dict[Path, bytes | None] = {}
    # NX1: a DANGLING symlink reads as FileNotFoundError but is NOT
    # plain "absent" -- the run's write through it CREATES the
    # target. Record the raw link target alongside the bytes (None
    # when the path is no link) so rollback can remove the created
    # target and recreate the link exactly. QX1: a LIVE link reads
    # its target's bytes without error, so its raw target is recorded
    # in the read-ok arm too -- rollback compares full entry identity
    # (link-ness + target) either way, never mere existence.
    # OX1: chains (A->B->C) need the FULLY-RESOLVED final target
    # too: the run's write lands there, so unlinking the recorded
    # first hop would delete the operator's middle link and strand
    # the new bytes. Recorded at snapshot time (never re-resolved
    # at rollback -- a planted link must not divert the unlink).
    # PX1: the resolution is STRICT hop-by-hop (never the non-strict
    # realpath: it collapses missing parents lexically, so a link
    # like missing/../notes.json resolved to the live notes.json and
    # rollback deleted bytes the writer could never reach). A missing
    # parent means the writer's open faults: nothing can be created
    # there, so no created target is recorded (the rollback then
    # unlinks nothing -- link state is already as-was). Only a
    # dangling FINAL link (all parents present) records a
    # created-target unlink.
    _prior_links: dict[Path, str | None] = {}
    _prior_targets: dict[Path, str | None] = {}
    _prior_unreachable: set[Path] = set()
    # NX3: record the permission bits beside the bytes so the
    # plain-file restore can chmod back to the prior mode before
    # the replace (DX4 stamper precedent) instead of publishing
    # prior bytes at the process umask. None when the path was
    # absent (the unlink arm creates no file, so no mode question
    # arises) or the stat raced (the restore then keeps the
    # restrictive staging mode -- the safe direction).
    _prior_modes: dict[Path, int | None] = {}
    for _snap_path in (unified_path, coverage_path, provisioning_path):
        _prior_links[_snap_path] = None
        _prior_targets[_snap_path] = None
        _prior_modes[_snap_path] = None
        try:
            _prior_bytes[_snap_path] = _snap_path.read_bytes()
        except FileNotFoundError:
            _prior_bytes[_snap_path] = None
            if _snap_path.is_symlink():
                try:
                    _prior_links[_snap_path] = os.readlink(_snap_path)
                except OSError:
                    # Raced away between the read and the readlink:
                    # the entry is effectively absent now (plain
                    # unlink arm).
                    pass
                else:
                    try:
                        _strict_target = _strict_created_target(_snap_path)
                    except OSError:
                        # Unresolvable (a vanished cwd under a
                        # relative path): the rollback falls back
                        # to the lexical first hop (NX1 shape).
                        pass
                    else:
                        if _strict_target is None:
                            _prior_unreachable.add(_snap_path)
                        else:
                            _prior_targets[_snap_path] = str(_strict_target)
        else:
            # QX1: the bytes above may have been read THROUGH a live
            # link, so record the link-ness beside them -- rollback
            # recreates a flipped or dropped link instead of restoring
            # a bare regular file.
            if _snap_path.is_symlink():
                try:
                    _prior_links[_snap_path] = os.readlink(_snap_path)
                except OSError:
                    # Raced away between the read and the readlink:
                    # fall back to the plain-file restore (a link
                    # reappearing there is then dropped as a
                    # file->link flip).
                    pass
            try:
                _prior_modes[_snap_path] = stat.S_IMODE(_snap_path.stat().st_mode)
            except OSError:
                # Raced away after a successful read: keep the
                # staged restore restrictive (0600) rather than
                # guessing the lost mode.
                pass

    def _restore_prior_entry(path: Path, label: str) -> None:
        # RX1 phase 1: entry surgery ONLY -- recreate recorded links,
        # drop created/flipped entries, remove run-created targets.
        # NO content writes of any kind (not even the plain
        # temp+replace): every write-through in phase 2 must find its
        # full chain already complete, so no write can ever create an
        # interim regular file at the process umask holding prior
        # bytes (a coverage link restored and written while its
        # provisioning middle link was still absent published the
        # 0600 target bytes at 0644 until the next restore removed
        # the copy). Arm semantics from the snapshots above: None
        # bytes with no recorded link means absent (delete what we
        # wrote); None bytes WITH a recorded link is a dangling
        # pre-run link (NX1: remove the target the run's write
        # created, then recreate the link exactly -- OX1: the removed
        # target is the FULLY-RESOLVED one, so chains restore exactly
        # with the middle links untouched; PX1: a missing-parent link
        # records no target, so rollback unlinks nothing past the
        # entry itself); a recorded LIVE link recreates its entry
        # here and takes its bytes in phase 2b. QX1: a kind flip in
        # either direction restores the recorded KIND -- a created
        # regular file (or a dropped entry, or a different link)
        # where the snapshot saw a link is removed and the link
        # recreated; a link where the snapshot saw a plain file is
        # dropped by the phase-2a file arm beside its replace.
        # Never raises: a failed restore warns loudly and never masks
        # the error it runs under.
        prior = _prior_bytes[path]
        prior_link = _prior_links[path]
        prior_target = _prior_targets[path]
        # QX1: the CURRENT entry identity, read once -- every
        # link-recorded arm below compares full identity (link-ness +
        # target), never mere existence. None covers missing,
        # non-link, and read faults alike: all differ from any
        # recorded link.
        try:
            _current_link: str | None = os.readlink(path)
        except OSError:
            _current_link = None
        try:
            if prior is None and prior_link is not None and path in _prior_unreachable:
                # PX1: strict resolution proved a missing parent at
                # snapshot, so the writer's write faulted without
                # creating anything THROUGH this link (and the unlink
                # arm, if it ran, only dropped the entry): rollback
                # unlinks NOTHING past the entry itself. QX1: the
                # entry itself is still compared by FULL identity -- a
                # sibling writer can create a regular file AT this
                # path (write-through via another link), and existence
                # alone would then skip the restore and leave the new
                # file beside the old stream. Whenever the current
                # entry is not the recorded link, it is removed (entry
                # removal never follows) and the link recreated.
                if _current_link != prior_link:
                    path.unlink(missing_ok=True)
                    os.symlink(prior_link, path)
            elif prior is None and prior_link is not None:
                # OX1: remove what the run's write created (the
                # resolved final target -- dangling at snapshot, so
                # anything there now is ours; the middle links are
                # the operator's and stay untouched), then recreate
                # the recorded first hop exactly. os.unlink never
                # follows the final component, and the target was
                # resolved at snapshot (never re-resolved here), so
                # a planted link cannot divert this off the shard.
                created = (
                    Path(prior_target) if prior_target is not None else (path.parent / prior_link)
                )
                created.unlink(missing_ok=True)
                path.unlink(missing_ok=True)
                os.symlink(prior_link, path)
            elif prior is None:
                path.unlink(missing_ok=True)
            elif prior_link is not None:
                # QX1: the snapshot saw a LIVE link (its target's bytes
                # were read through it). A flipped entry (created
                # regular file, dropped entry, different link) is
                # removed and the recorded link recreated; the prior
                # target bytes go through in phase 2b, after every
                # middle link is back. Entry removal never follows
                # the final component, so a stranger target is never
                # touched.
                if _current_link != prior_link:
                    path.unlink(missing_ok=True)
                    os.symlink(prior_link, path)
            elif _path_is_linked(path) and not path.is_symlink():
                # Hardlinked only (MX1 write-through) -- deferred to
                # phase 2b. A symlink here is a file->link flip (QX1)
                # and falls to the phase-2a file arm, which drops the
                # link entry instead of writing through it.
                pass
            else:
                # Snapshot-plain regular restore -- deferred to the
                # phase-2a file arm (a plain entry can be another
                # link's middle hop, so it lands after ALL entries
                # and before ANY write-through).
                pass
        except OSError as restore_exc:
            if prior is None and prior_link is None:
                # Removal-only arm: a failed unlink leaves the run's
                # file in place -- nothing was removed, so absence is
                # impossible and the old text stays accurate.
                console.print(
                    "[yellow]Warning:[/yellow] prior "
                    f"{label} could not be restored "
                    f"({path}: {restore_exc}); the shard keeps this run's "
                    "file beside the prior stream"
                )
            else:
                # RX3: entry surgery unlinks before it relinks, so a
                # failed relink leaves the entry ABSENT -- "keeps
                # this run's file" would be false.
                console.print(
                    "[yellow]Warning:[/yellow] prior "
                    f"{label} entry could not be restored "
                    f"({path}: {restore_exc}); the entry may be absent "
                    "beside the prior stream"
                )

    # SX1: identities AND realpaths phase 2a already restored --
    # phase 2b skips a write-through to any of them (the same
    # snapshot bytes 2a just wrote, so rewriting the target could
    # only mix them on a fault after the first byte). Populated on
    # success only: a failed 2a restore
    # leaves no record, so 2b still repairs through the link.
    # Keyed on file identity (st_dev, st_ino) -- TX2: bind mounts
    # alias one file under two strings, so a string-only set misses
    # and the original fault-after-truncation destroys the prior
    # bytes again -- PLUS the realpath strings: UX2 -- zero-inode
    # filesystems (SSHFS without use_ino, some FUSE) alias
    # DISTINCT files under (st_dev, 0), so an identity-only set
    # over-skips a required write. Skip iff a NONZERO identity
    # matches or the realpath string matches.
    _restored_identities: set[tuple[int, int]] = set()
    _restored_realpaths: set[str] = set()

    def _restore_prior_file(path: Path, label: str) -> None:
        # RX1 phase 2a: plain-file contents via temp-file + rename for
        # snapshot-plain paths (a QX1 file->link flip drops the link
        # entry first -- unlink never follows, so the stranger target
        # is never touched). Runs after ALL entries are recreated and
        # before ANY write-through: a plain entry can be another
        # link's middle hop, so it must exist first. Staged
        # restrictive with the recorded prior mode carried over before
        # the replace (NX3: DX4 stamper precedent -- restoring 0600
        # bytes at the process umask would widen evidence the
        # operator kept private). No-op for link/absent snapshots and
        # for hardlinked entries (phase 2b). Never raises: a failed
        # restore warns loudly and never masks the error it runs
        # under.
        prior = _prior_bytes[path]
        prior_link = _prior_links[path]
        prior_mode = _prior_modes[path]
        if prior is None or prior_link is not None:
            return
        if _path_is_linked(path) and not path.is_symlink():
            return
        try:
            if path.is_symlink():
                path.unlink(missing_ok=True)
            tmp_path = path.with_name(f"{path.name}.tmp-{os.getpid()}-{mint_filename_nonce()}")
            try:
                # Created restrictive BEFORE any byte lands (NX3):
                # write_bytes would stage the prior report under
                # the process umask (0644 with umask 022),
                # readable to other local users -- and the
                # replace would then publish it at that wider
                # mode. os.chmod is the win32-safe spelling
                # already in use.
                fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                try:
                    handle = os.fdopen(fd, "wb")
                except BaseException:
                    os.close(fd)
                    raise
                with handle:
                    handle.write(prior)
                if prior_mode is not None:
                    # The rename swaps the file for a new one:
                    # carry the recorded prior mode over first so
                    # the restored file keeps it (a chmod failure
                    # ABORTS the restore -- the except below
                    # unlinks the staging file and the outer
                    # handler warns (RX3 text): never prior bytes
                    # at the wrong mode.
                    os.chmod(tmp_path, prior_mode)
                os.replace(tmp_path, path)
                # SX1: record the restored target identity AND its
                # realpath string (never raises: a stat/resolve
                # fault simply leaves no record, so 2b writes
                # through as before). UX2: zero-inode filesystems
                # report st_ino == 0 for EVERY file, so the
                # identity alone cannot tell restored targets from
                # strangers there -- the string arm below keeps
                # those distinct paths separate.
                try:
                    _restored_stat = os.stat(path)
                except OSError:
                    pass
                else:
                    _restored_identities.add((_restored_stat.st_dev, _restored_stat.st_ino))
                try:
                    _restored_realpaths.add(os.path.realpath(path))
                except OSError:
                    pass
            except OSError:
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass
                raise
        except OSError as restore_exc:
            # RX3: a missing or flip-dropped entry stays absent when
            # the replace fails, so "keeps this run's file" would be
            # false -- the entry may be absent.
            console.print(
                "[yellow]Warning:[/yellow] prior "
                f"{label} could not be restored "
                f"({path}: {restore_exc}); the entry may be absent "
                "beside the prior stream"
            )

    def _write_back_prior(
        path: Path, prior: bytes, prior_mode: int | None, resolve_from: Path
    ) -> None:
        # 039 S1: size-preserving write-back for link/hardlink
        # restores. The truncating write opened then wrote, so a fault
        # between the open and the completed write left a torn target;
        # the r+b write-back never truncates, so a before-first-byte
        # fault leaves the on-disk bytes intact and a partial fault
        # preserves the size (prior[:k] + disk[k:]). The guarantee is
        # intact-before-first-byte + preserved size + link survival --
        # not torn-free restoration in general. A FileNotFoundError
        # from the r+b open is today's TX2-create shape: resolve the
        # recorded spelling STRICTLY first (never a through-link
        # open, never non-strict realpath -- both reintroduce the PX1
        # collapse class); a provable target takes the atomic-create
        # fallback (stage 0600 + chmod to the snapshot-recorded mode +
        # replace), while an unprovable target (None or a resolution
        # fault) re-raises the ORIGINAL open fault so the caller's
        # warn fires with nothing created and nothing touched. May
        # raise OSError (the caller warns); closes every handle
        # before raising (Windows handle rule).
        try:
            handle = path.open("r+b")
        except FileNotFoundError:
            try:
                strict_target = _strict_created_target(resolve_from)
            except OSError:
                strict_target = None
            if strict_target is None:
                raise
            staging = strict_target.with_name(
                f"{strict_target.name}.tmp-{os.getpid()}-{mint_filename_nonce()}"
            )
            try:
                fd = os.open(staging, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                try:
                    staging_handle = os.fdopen(fd, "wb")
                except BaseException:
                    os.close(fd)
                    raise
                with staging_handle:
                    staging_handle.write(prior)
                if prior_mode is not None:
                    os.chmod(staging, prior_mode)
                os.replace(staging, strict_target)
            except OSError:
                try:
                    staging.unlink(missing_ok=True)
                except OSError:
                    pass
                raise
            return
        with handle:
            handle.write(prior)
            handle.truncate(len(prior))
            handle.flush()
            os.fsync(handle.fileno())

    def _restore_prior_through(path: Path, label: str) -> None:
        # RX1 phase 2b: write-throughs ONLY, after every entry and
        # every plain file is back. A live link restores by writing
        # through (MX1: same write-through semantics as the run's
        # writers, so the link target/sibling holds the prior bytes
        # too -- atomicity not required on that arm) -- but ONLY when
        # the entry still is the recorded link resolving to a live
        # target: otherwise the write would CREATE a regular file at
        # the process umask (the RX1 hole) or clobber a stranger
        # entry, so the contents are skipped loudly instead. SX1: a
        # target phase 2a already restored is skipped silently (same
        # snapshot bytes -- a second write-back could only mix them
        # on a fault); the compare is file identity
        # (TX2: a nonzero (st_dev, st_ino) match) OR the realpath
        # string (UX2: a zero inode proves nothing on SSHFS/FUSE
        # mounts, so zero-ino targets match by string only).
        # Hardlinked entries (MX1) write through as before. No-op for
        # plain/absent snapshots. Never raises.
        prior = _prior_bytes[path]
        if prior is None:
            return
        prior_link = _prior_links[path]
        prior_mode = _prior_modes[path]
        try:
            if prior_link is not None:
                # The S1 fallback resolves the RECORDED link string
                # relative to the link's directory (NX1 spelling, not
                # the live entry -- phase 1 already restored it, but
                # the record is the stable input).
                _link_spelling = Path(prior_link)
                _resolve_input = (
                    _link_spelling if _link_spelling.is_absolute() else path.parent / _link_spelling
                )
                try:
                    _current_link: str | None = os.readlink(path)
                except OSError:
                    _current_link = None
                if _current_link != prior_link or not path.exists():
                    console.print(
                        "[yellow]Warning:[/yellow] prior "
                        f"{label} contents were not restored through the link "
                        f"({path} does not resolve to the recorded target); "
                        "the entry may be absent beside the prior stream"
                    )
                else:
                    try:
                        _through_stat = os.stat(path)
                    except OSError:
                        # TX2: unproven target -- write anyway (the
                        # link may have gone dangling since the
                        # exists check above, and NX1 says the write
                        # then CREATES the target with the prior
                        # bytes; the S1 write-back takes the
                        # strict-resolved atomic-create fallback on
                        # that shape).
                        _write_back_prior(path, prior, prior_mode, _resolve_input)
                    else:
                        # UX2: skip on a NONZERO identity match (TX2
                        # bind-mount alias) or a realpath-string
                        # match (the same path 2a restored). A zero
                        # inode proves nothing -- SSHFS/FUSE report
                        # 0 for every file -- so zero-ino targets
                        # with differing strings write through (as
                        # before the TX2 change); an empty string
                        # (resolve fault) never matches.
                        try:
                            _through_real = os.path.realpath(path)
                        except OSError:
                            _through_real = ""
                        _through_identity = (
                            _through_stat.st_dev,
                            _through_stat.st_ino,
                        )
                        if not (
                            (
                                _through_stat.st_ino != 0
                                and _through_identity in _restored_identities
                            )
                            or (_through_real != "" and _through_real in _restored_realpaths)
                        ):
                            _write_back_prior(path, prior, prior_mode, _resolve_input)
            elif _path_is_linked(path) and not path.is_symlink():
                # Hardlinked entries (MX1): the spelling resolves to
                # itself, so the fallback creates in place when the
                # name vanished (today's create intent, preserved).
                _write_back_prior(path, prior, prior_mode, path)
        except OSError as restore_exc:
            console.print(
                "[yellow]Warning:[/yellow] prior "
                f"{label} could not be restored "
                f"({path}: {restore_exc}); the shard keeps this run's "
                "file beside the prior stream"
            )

    def _rollback_prior_shard() -> None:
        # RX1: the three passes above run in order over the shard
        # triple (same per-pass order as the old sequential restore:
        # summary, coverage, provisioning) -- entries, then plain
        # files, then write-throughs -- so no write-through ever
        # lands on an incomplete chain.
        for _restore_pass in (
            _restore_prior_entry,
            _restore_prior_file,
            _restore_prior_through,
        ):
            _restore_pass(unified_path, "summary")
            _restore_pass(coverage_path, "coverage")
            _restore_pass(provisioning_path, "provisioning")

    if coverage_data:
        coverage_path.write_text(json.dumps(coverage_data, indent=2) + "\n", encoding="utf-8")
    else:
        coverage_path.unlink(missing_ok=True)
    provisioning_data = extract_provisioning_from_jsonl(jsonl_p)
    if provisioning_data is not None:
        provisioning_path.write_text(
            json.dumps(provisioning_data, indent=2) + "\n", encoding="utf-8"
        )
        if provisioning_data["totals"].get("ran_via_external", 0) > 0:
            _emit_external_provision_banner(provisioning_data["totals"]["ran_via_external"])
    else:
        provisioning_path.unlink(missing_ok=True)
    try:
        results_payload = postprocess_jsonl_to_unified(
            jsonl_p,
            unified_path,
            provenance=run_provenance,
            run=_run_block_or_warn(run_clock, run_finished_at, run_mono_end),
        )
        if completion_verified is False or (
            completion_verified is None and returncode in {2, 3, 4}
        ):
            for unit in results_payload.get("units", []):
                if isinstance(unit, dict):
                    unit["returncode"] = returncode
                    unit["completion_verified"] = False
                    unit["incomplete"] = True
            results_payload["summary"]["incomplete"] = True
            unified_path.write_text(
                json.dumps(results_payload, indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )
    except OSError:
        # MX3: the pre-summary siblings above already landed, so a
        # denied summary write rolls the output-dir artifacts back to
        # the same snapshot as a failed replace (same loud exit) --
        # not just the loader-visible triple.
        _rollback_prior_shard()
        raise

    # KX3: the summary is durable, so the new stream may replace the
    # prior report now -- before the secondaries (a failed secondary
    # must still leave the matching stream beside the new summary).
    # LX2: the hook fires only AFTER the stream commits (still before
    # the secondaries, KX1): a failed replace then rolls the
    # output-dir artifacts back to the snapshots above -- exact
    # pre-run state, sidecar never dropped -- instead of leaving a
    # mixed-run shard (new summary + old stream) that would merge
    # silent-complete. The error re-raises loudly (exit 1).
    try:
        _stream_collides = _early_jsonl_collides(output_file)
    except (OSError, RuntimeError):
        # Unresolvable is not same-path (KX2/IX1 precedent): only a
        # PROVEN alias skips; the replace then faults loudly itself.
        _stream_collides = False
    if _stream_collides:
        # LX1: the summary was requested AT the report stream path
        # (--output-file <dir>/report.jsonl), so the replace would
        # clobber the just-written summary with the raw stream (the
        # KX3 reorder regression: exit 0 + summary lost). The summary
        # wins (pre-reorder behavior, same rule as the
        # early-failure writers under a collision); the staged
        # stream is dropped.
        console.print(
            "[yellow]Warning:[/yellow] output file collides with the report "
            "JSONL path; the raw stream was not retained beside the summary"
        )
        jsonl_p.unlink(missing_ok=True)
    else:
        try:
            jsonl_p.replace(report_path)
        except OSError:
            _rollback_prior_shard()
            try:
                jsonl_p.unlink(missing_ok=True)
            except OSError:
                # The caller cleanup retries this unlink; never mask
                # the replace error.
                pass
            raise
    if on_summary_saved is not None:
        # KX1: the replacement summary AND its stream are durable --
        # drop the stale sidecar now, before the secondaries below
        # can fail.
        on_summary_saved()
    write_quality_json_report(
        unified_path.parent / "quality.json",
        results_payload,
        coverage=coverage_data,
        report_log_records=quality_records,
        quality_report_evidence=quality_report_evidence,
    )
    if junit_path is not None:
        write_junit_from_results_payload(junit_path, results_payload)
    return results_payload


def _validated_recorded_counters_dir(state_file: Path, recorded: str) -> Path:
    """Resolve a recorded counters dir, refusing non-allocated forms (M8).

    Resume reuses the state's recorded dir for evidence continuity, but a
    restored/planted state must never divert collection, sweep, and fence
    authority to an arbitrary directory: the recorded path must resolve to
    a sibling of the state file in an allocated counters-dir form
    (canonical or nonce-suffixed, same rule as fresh-run cleanup).
    """
    candidate = Path(recorded)
    try:
        resolved = candidate.resolve()
    except (OSError, RuntimeError) as exc:
        # Resolution faults refuse like hostile forms (#88R44-[C]r11):
        # a loop raises RuntimeError even non-strict on Python 3.12,
        # and exotic filesystem faults raise OSError -- both
        # normalize into the ValueError refusal, preserving the path
        # and the underlying error. (Non-strict resolution never
        # raises FileNotFoundError, so a missing-but-well-named dir
        # still accepts; see the residual note in the tests.)
        raise ValueError(f"recorded counters dir {recorded} cannot be resolved: {exc}") from exc
    try:
        state_parent = state_file.resolve().parent
    except (OSError, RuntimeError) as exc:
        raise ValueError(f"state file {state_file} cannot be resolved: {exc}") from exc
    if resolved.parent != state_parent or not _is_owned_counters_dir(
        state_file.name, resolved.name
    ):
        raise ValueError(
            f"recorded counters dir {recorded} is not an allocated counters dir "
            f"for state {state_file}"
        )
    return resolved


def test_command(
    module: Path = typer.Option(..., "--module", "-m", help="Path to PKCS#11 module"),
    interface: InterfaceChoice = typer.Option(
        "auto", "--interface", "-i", help="Interface version"
    ),
    sessions: int = typer.Option(
        1,
        "--sessions",
        "-s",
        help="Concurrent sessions (U13: dead knob, ignored; kept so old scripts still parse)",
        hidden=True,
    ),
    timeout: int = typer.Option(180, "--timeout", "-t", help="Per-test timeout (seconds)"),
    category: str | None = typer.Option(None, "--category", "-c", help="Test categories"),
    match: str | None = typer.Option(None, "--match", help="Test name pattern"),
    marker: str | None = typer.Option(None, "--marker", help="Pytest marker expression (-m)"),
    skip_slow: bool = typer.Option(
        False, "--skip-slow", help="Fast profile: skip long-running tests (-m 'not slow')"
    ),
    only_slow: bool = typer.Option(
        False, "--only-slow", help="Run only the long-running tests (-m 'slow')"
    ),
    pin: str | None = typer.Option(None, "--pin", help="PIN (prefer P11TEST_PIN env)"),
    so_pin: str | None = typer.Option(
        None, "--so-pin", help="SO PIN for CKU_SO tests (prefer P11TEST_SO_PIN env)"
    ),
    slot: int = typer.Option(0, "--slot", help="Slot index"),
    destructive: bool = typer.Option(
        False, "--destructive", help="Enable destructive tests", rich_help_panel="Advanced"
    ),
    ckr_strict: bool = typer.Option(
        False,
        "--ckr-strict",
        help="Strict CKR compliance: spec deviations are test failures, not notes",
        rich_help_panel="Advanced",
    ),
    output: str = typer.Option(
        "rich", "--output", "-o", "--format", help="Output: rich, json, junit"
    ),
    output_file: str | None = typer.Option(None, "--output-file", help="Output file path"),
    junit_file: str | None = typer.Option(
        None,
        "--junit-file",
        help="Also write JUnit XML to PATH (requires --output json)",
    ),
    verbose: bool = typer.Option(False, "--verbose", "-V", help="Verbose output"),
    ignore_disabled_tests: bool = typer.Option(
        False,
        "--ignore-disabled-tests",
        help="Do not load the configured disabled baseline for this run",
        rich_help_panel="Advanced",
    ),
    isolation: str = typer.Option(
        "auto",
        "--isolation",
        help="Isolation mode: auto, file, test, none (auto is default; none is fastest but unsafe)",
        rich_help_panel="Isolation",
    ),
    no_collection_cache: bool = typer.Option(
        False,
        "--no-collection-cache",
        help="Disable the cached collection metadata (always re-collect from scratch)",
        rich_help_panel="Advanced",
    ),
    resume: bool = typer.Option(
        False,
        "--resume",
        help="Continue a saved isolated run; skip targets already attempted",
        rich_help_panel="Isolation",
    ),
    stop_on_failure: bool = typer.Option(
        False,
        "--stop-on-failure",
        help="Stop isolated mode at the first failing/crashing unit",
        rich_help_panel="Isolation",
    ),
    state_file: Path = typer.Option(
        Path(".pkcs11-check-isolation-state.json"),
        "--state-file",
        help="State file for isolated runs",
        rich_help_panel="Isolation",
    ),
    policy_file: Path = typer.Option(
        Path(".pkcs11-check-isolation-policy.json"),
        "--policy-file",
        help="Adaptive isolation policy file for isolated runs",
        rich_help_panel="Isolation",
    ),
    max_crashes_per_file: int = typer.Option(
        10,
        "--max-crashes-per-file",
        min=0,
        help="In test/auto isolation, skip remaining tests from a file after this many crashes "
        "(0 = unlimited; default 10). Abandoned tests are reported as crash_limited.",
        rich_help_panel="Isolation",
    ),
    rv_trace: bool = typer.Option(
        False,
        "--rv-trace",
        help="Record each C_* call's raw CK_RV per test into report.jsonl user_properties",
        rich_help_panel="CK_RV tracing",
    ),
    rv_trace_compact: int | None = typer.Option(
        None,
        "--rv-trace-compact",
        metavar="N",
        help="Keep only the last N CK_RV trace entries per test (implies --rv-trace)",
        rich_help_panel="CK_RV tracing",
    ),
    key_inject: str = typer.Option(
        "off",
        "--key-inject",
        help="Key-provisioning injection mode: off, unwrap, force-unwrap",
        rich_help_panel="Key provisioning",
    ),
    wrap_key_source: str = typer.Option(
        "bootstrap",
        "--wrap-key-source",
        help="Wrapping KEK source: bootstrap (auto-generate) or configured",
        rich_help_panel="Key provisioning",
    ),
    wrap_key_label: str | None = typer.Option(
        None,
        "--wrap-key-label",
        help="Label of the configured wrapping key",
        rich_help_panel="Key provisioning",
    ),
    wrap_key_handle: int | None = typer.Option(
        None,
        "--wrap-key-handle",
        help="Handle of the configured wrapping key",
        rich_help_panel="Key provisioning",
    ),
    wrap_key_value: str | None = typer.Option(
        None,
        "--wrap-key-value",
        help="Hex value of a symmetric configured KEK (prefer P11TEST_WRAP_KEY_VALUE env)",
        rich_help_panel="Key provisioning",
    ),
    wrap_mech: str | None = typer.Option(
        None,
        "--wrap-mech",
        help="Override auto-selected unwrap mechanism (e.g. CKM_RSA_AES_KEY_WRAP)",
        rich_help_panel="Key provisioning",
    ),
    wrap_rsa_bits: int = typer.Option(
        2048,
        "--wrap-rsa-bits",
        help="RSA key size in bits for bootstrap wrapping key",
        rich_help_panel="Key provisioning",
    ),
    wrap_oaep_hash: str = typer.Option(
        "auto",
        "--wrap-oaep-hash",
        help="OAEP hash for wrapping: auto (probe; prefer sha256, fall back sha1), sha1, or sha256",
        rich_help_panel="Key provisioning",
    ),
    recover_mode: str = typer.Option(
        "off",
        "--recover-mode",
        help="Crashing-daemon recovery: off (default), wait (pause for an external supervisor to "
        "restart the daemon), or cmd (run --recover-cmd). Use wait if anything else restarts it.",
        rich_help_panel="Daemon recovery",
    ),
    recover_cmd: str | None = typer.Option(
        None,
        "--recover-cmd",
        envvar="P11TEST_RECOVER_CMD",
        help="No-shell argv (tokenized) run between tests when the provider is detected down; "
        "implies --recover-mode cmd. Only for daemons nothing else restarts.",
        rich_help_panel="Daemon recovery",
    ),
    allow_external_provision: bool = typer.Option(
        False,
        "--allow-external-provision",
        help=(
            "Strict acknowledgement enabling external-tool provisioning "
            "(requires --external-provision-cmd)"
        ),
        rich_help_panel="Key provisioning",
    ),
    external_provision_cmd: str | None = typer.Option(
        None,
        "--external-provision-cmd",
        help=(
            "Operator command template loading a key into the backend; "
            "placeholders {keyfile} {label} {key_type} {key_class}"
        ),
        rich_help_panel="Key provisioning",
    ),
    selection_manifest: Path | None = typer.Option(
        None,
        "--selection-manifest",
        help="Path to an exact case batch selection manifest",
        rich_help_panel="Selection",
    ),
    vendor_mechanism: list[str] | None = typer.Option(
        None,
        "--vendor-mechanism",
        metavar="NAME=0xID",
        help="Vendor mechanism code point, e.g. KMAC_128=0x80001234 (repeatable)",
        rich_help_panel="Selection",
    ),
    show_config: bool = typer.Option(
        False,
        "--show-config",
        help="Print effective config (value + source per key) and exit",
    ),
    targets: list[str] = typer.Argument(None, help="Optional pytest paths or nodeids"),
) -> None:
    """Run the PKCS#11 test suite against a module."""
    # Run timing (issue #138 provenance): captured at CLI start, finalized at
    # each reporting site. The selection spec is computed here too (raw
    # marker: the rebind below must not double-apply the slow expansion).
    run_wall_start = provenance_mod.utc_now_z()
    run_mono_start = time.monotonic()
    run_selection = _effective_run_selection(
        marker=marker,
        skip_slow=skip_slow,
        only_slow=only_slow,
        match=match,
        category=category,
        targets=targets,
        slot=slot,
    )
    if show_config:
        # H-10: report-only; exits before validation, module checks, preflight.
        # log_level belongs to the global callback, so read back its effective
        # value from the root logger the callback already configured.
        # S12: same dead-setting warnings as a real run (parity, not silence).
        for ignored in find_ignored_settings(env=os.environ, toml=read_toml_settings()):
            console.print(f"[yellow]Warning:[/yellow] {ignored}")
        _warn_ignored_sessions(sessions, isolation)
        _print_show_config(
            {
                "module": str(module),
                "slot": slot,
                "interface": interface,
                "pin": pin,
                "so_pin": so_pin,
                "destructive": destructive,
                "log_level": logging.getLevelName(logging.getLogger().getEffectiveLevel()),
                "output": output,
                "rv_trace": rv_trace,
                "rv_trace_compact": rv_trace_compact,
                "key_inject": key_inject,
                "wrap_key_source": wrap_key_source,
                "wrap_key_label": wrap_key_label,
                "wrap_key_handle": wrap_key_handle,
                "wrap_key_value": wrap_key_value,
                "wrap_mech": wrap_mech,
                "wrap_rsa_bits": wrap_rsa_bits,
                "wrap_oaep_hash": wrap_oaep_hash,
                "allow_external_provision": allow_external_provision,
                "external_provision_cmd": external_provision_cmd,
            }
        )
        raise typer.Exit(code=0)
    if isolation == "none" and resume:
        console.print(
            "[red]Error:[/red] --isolation none cannot be combined with "
            "--resume (resume is isolated-only)"
        )
        raise typer.Exit(code=2)
    if key_inject not in _KEY_INJECT_MODES:
        console.print(
            "[red]Error:[/red] invalid --key-inject "
            f"{key_inject!r}: expected off, unwrap, or force-unwrap"
        )
        raise typer.Exit(code=2)
    if junit_file is not None and output != "json":
        console.print("[red]Error:[/red] --junit-file requires --output json")
        raise typer.Exit(code=2)
    if junit_file is not None:
        _refuse_junit_artifact_collision(junit_file, output_file, state_file, policy_file)
    # GX1: the refused summary derives from the actual report config
    # (the early-failure writer on every JSON run, the
    # collection-failure writer on every isolated JSON/JUnit run), so
    # its admission runs unconditionally here; modes with no report
    # writer skip inside the check.
    _refuse_output_refused_collision(
        output, output_file, state_file, isolation, junit_file, policy_file=policy_file
    )
    # MX2/NX2: the primary summary must not alias a sibling the run
    # overwrites at or past the summary write (quality.json, the
    # state file, the policy file, the state-derived journals);
    # OX2/OX3/OX4: nor may the state/policy file sit at a
    # derived sibling path the run's own writers clobber (quality,
    # coverage, provisioning, selection, stream -- JSON-only);
    # JUnit runs refuse the state side only (no sibling writers
    # there); modes without a report writer skip inside the check
    # (GX1).
    _refuse_output_sibling_collision(output, output_file, state_file, policy_file)
    case_selection: CaseSelection | None = None
    if selection_manifest is not None:
        if output != "json":
            console.print("[red]Error:[/red] --selection-manifest requires --format json")
            raise typer.Exit(code=2)
        if isolation != "file":
            console.print("[red]Error:[/red] --selection-manifest requires --isolation file")
            raise typer.Exit(code=2)
        if not targets or len(targets) != 1 or "::" in targets[0]:
            console.print(
                "[red]Error:[/red] --selection-manifest requires exactly one bare file target"
            )
            raise typer.Exit(code=2)
        try:
            case_selection = load_case_selection(selection_manifest)
        except (ValueError, FileNotFoundError) as exc:
            console.print(f"[red]Error:[/red] invalid selection manifest: {exc}")
            raise typer.Exit(code=2) from exc

        target_str = targets[0]
        target_matches = False
        if target_str == case_selection.source or normalize_nodeid(target_str) == normalize_nodeid(
            case_selection.source
        ):
            target_matches = True
        else:
            try:
                root = get_testcases_root().resolve()
                expected_file = (root / case_selection.source).resolve()
                if _resolve_candidate_file(target_str, expected_file, root) == expected_file:
                    target_matches = True
            except (OSError, ValueError):
                pass
        if not target_matches:
            console.print(
                f"[red]Error:[/red] target {target_str!r} does not match manifest source "
                f"{case_selection.source!r}"
            )
            raise typer.Exit(code=2)

    if not module.exists():
        console.print(f"[red]Error:[/red] Module not found: {module}")
        raise typer.Exit(code=_resume_exit_code(state_file, 3) if resume else 3)

    if isolation not in {"none", "auto", "file", "test"}:
        console.print(f"[red]Error:[/red] Unsupported isolation mode: {isolation}")
        raise typer.Exit(code=_resume_exit_code(state_file, 2) if resume else 2)

    if skip_slow and only_slow:
        console.print("[red]Error:[/red] --skip-slow and --only-slow are mutually exclusive")
        raise typer.Exit(code=_resume_exit_code(state_file, 2) if resume else 2)
    marker = _combine_marker(marker, skip_slow=skip_slow, only_slow=only_slow)

    # H-10: a provided-but-dead setting (documented layer that never applies)
    # warns instead of silently mis-scoping the run.
    for ignored in find_ignored_settings(env=os.environ, toml=read_toml_settings()):
        console.print(f"[yellow]Warning:[/yellow] {ignored}")

    original_pin = os.environ.get("P11TEST_PIN")
    had_original_pin = "P11TEST_PIN" in os.environ
    original_so_pin = os.environ.get("P11TEST_SO_PIN")
    had_original_so_pin = "P11TEST_SO_PIN" in os.environ
    original_wrap_key = os.environ.get("P11TEST_WRAP_KEY_VALUE")
    had_original_wrap_key = "P11TEST_WRAP_KEY_VALUE" in os.environ

    original_no_collection_cache = os.environ.get("PKCS11_CHECK_NO_COLLECTION_CACHE")
    had_no_collection_cache = "PKCS11_CHECK_NO_COLLECTION_CACHE" in os.environ
    original_deselect_file = os.environ.get("PKCS11_CHECK_DESELECT_FILE")
    had_deselect_file = "PKCS11_CHECK_DESELECT_FILE" in os.environ
    original_selection_manifest = os.environ.get("PKCS11_CHECK_SELECTION_MANIFEST")
    had_selection_manifest = "PKCS11_CHECK_SELECTION_MANIFEST" in os.environ
    original_isolation = os.environ.get(ISOLATION_ENV)
    had_original_isolation = ISOLATION_ENV in os.environ
    original_run_id = os.environ.get(RUN_ID_ENV)
    had_original_run_id = RUN_ID_ENV in os.environ
    original_preflight_evidence = os.environ.get(PREFLIGHT_EVIDENCE_ENV)
    had_preflight_evidence = PREFLIGHT_EVIDENCE_ENV in os.environ
    original_counters_dir = os.environ.get(COUNTERS_DIR_ENV)
    had_counters_dir = COUNTERS_DIR_ENV in os.environ
    manifest_path: Path | None = None
    manifest_fd: int | None = None
    jsonl_path: Path | None = None
    jsonl_fd: int | None = None
    deselect_path: Path | None = None
    preflight_evidence_path: Path | None = None
    # C1: the --isolation none counters tempdir, owned by this run and
    # removed in cleanup_owned_resources. Isolated runs use a retained
    # state sibling instead (resume continuity), never a temp.
    owned_counters_dir: Path | None = None
    # C2: the resume-barrier plan, computed before preflight and threaded
    # to the runner (None on fresh runs and --isolation none).
    counters_barrier_plan: CountersBarrierPlan | None = None
    # F-038: holds the run-artifact guards from before the first reset to
    # run end; entered once at startup, released in cleanup_owned_resources.
    artifact_guard_stack = ExitStack()
    # HX1/HX4: canonical-manifest lifecycle. The path is set once the
    # prior manifest is snapshotted (HX4: before the fresh reset can
    # delete it); mutated once this run's manifest write is attempted;
    # committed once the canonical results.json is replaced -- only
    # then does the new manifest belong. The outer finally restores
    # the prior bytes (or absence, once a fresh reset discarded the
    # prior shard) on every mutated-but-uncommitted exit, so no exit
    # between the write and the commit leaves a replaced manifest
    # beside preserved results.
    # IX1: same_path marks a pool-layout input staged AT the canonical
    # path (never unlinked, never restore-to-absent); committed is set
    # by replacement (a finally around the runner call), not by clean
    # return, since the runner finalizes reports before re-raising.
    canonical_selection_path: Path | None = None
    prior_canonical_selection: bytes | None = None
    selection_manifest_mutated = False
    selection_manifest_committed = False
    selection_manifest_same_path = False

    def _commit_selection_manifest() -> None:
        # JX3: commit point for the early/collection writers, fired once
        # their canonical summary is durable (before secondaries).
        nonlocal selection_manifest_committed
        selection_manifest_committed = True

    def _on_summary_saved() -> None:
        # KX1: summary-saved hook for the early writers and the none
        # assembly (JX3 shape): selection runs commit the staged
        # manifest, fresh manifest-less none+JSON runs drop the stale
        # sidecar -- both scoped inside their helpers, so every other
        # mode no-ops. Fires once the canonical summary is durable,
        # before any secondary write can fail and skip the commit.
        if canonical_selection_path is not None:
            _commit_selection_manifest()
        _drop_none_stale_sidecar(
            output_file,
            isolation=isolation,
            output=output,
            canonical_selection_path=canonical_selection_path,
            console=console,
        )

    def restore_caller_environment() -> None:
        if had_original_pin:
            os.environ["P11TEST_PIN"] = original_pin or ""
        else:
            os.environ.pop("P11TEST_PIN", None)
        if had_original_so_pin:
            os.environ["P11TEST_SO_PIN"] = original_so_pin or ""
        else:
            os.environ.pop("P11TEST_SO_PIN", None)
        if had_original_wrap_key:
            os.environ["P11TEST_WRAP_KEY_VALUE"] = original_wrap_key or ""
        else:
            os.environ.pop("P11TEST_WRAP_KEY_VALUE", None)
        if had_no_collection_cache:
            os.environ["PKCS11_CHECK_NO_COLLECTION_CACHE"] = original_no_collection_cache or ""
        else:
            os.environ.pop("PKCS11_CHECK_NO_COLLECTION_CACHE", None)
        if had_deselect_file:
            os.environ["PKCS11_CHECK_DESELECT_FILE"] = original_deselect_file or ""
        else:
            os.environ.pop("PKCS11_CHECK_DESELECT_FILE", None)
        if had_selection_manifest:
            os.environ["PKCS11_CHECK_SELECTION_MANIFEST"] = original_selection_manifest or ""
        else:
            os.environ.pop("PKCS11_CHECK_SELECTION_MANIFEST", None)
        if had_original_isolation:
            os.environ[ISOLATION_ENV] = original_isolation or ""
        else:
            os.environ.pop(ISOLATION_ENV, None)
        if had_original_run_id:
            os.environ[RUN_ID_ENV] = original_run_id or ""
        else:
            os.environ.pop(RUN_ID_ENV, None)
        if had_preflight_evidence:
            os.environ[PREFLIGHT_EVIDENCE_ENV] = original_preflight_evidence or ""
        else:
            os.environ.pop(PREFLIGHT_EVIDENCE_ENV, None)
        if had_counters_dir:
            os.environ[COUNTERS_DIR_ENV] = original_counters_dir or ""
        else:
            os.environ.pop(COUNTERS_DIR_ENV, None)

    def close_manifest_fd() -> None:
        nonlocal manifest_fd
        if manifest_fd is None:
            return
        try:
            os.close(manifest_fd)
        except Exception:  # noqa: BLE001  # cleanup must not mask the original error
            try:
                os.close(manifest_fd)
            except Exception:  # noqa: BLE001  # cleanup must not mask the original error
                return
            manifest_fd = None
        else:
            manifest_fd = None

    def close_jsonl_fd() -> None:
        nonlocal jsonl_fd
        if jsonl_fd is None:
            return
        try:
            os.close(jsonl_fd)
        except Exception:  # noqa: BLE001  # cleanup must not mask the original error
            try:
                os.close(jsonl_fd)
            except Exception:  # noqa: BLE001  # cleanup must not mask the original error
                return
            jsonl_fd = None
        else:
            jsonl_fd = None

    def cleanup_owned_resources() -> None:
        # Restore caller-owned environment first; cleanup failures must not hide it.
        restore_caller_environment()
        close_manifest_fd()
        close_jsonl_fd()
        for path in (manifest_path, jsonl_path, deselect_path):
            if path is not None:
                with suppress(Exception):
                    path.unlink(missing_ok=True)
        # The none-path evidence temp is owned here; the isolated evidence
        # file is a retained state sibling and is never cleaned up.
        if isolation == "none" and preflight_evidence_path is not None:
            with suppress(Exception):
                preflight_evidence_path.unlink(missing_ok=True)
        # The none-path counters tempdir is likewise owned here (removed
        # whole); the isolated state sibling is retained for resume.
        if owned_counters_dir is not None:
            with suppress(Exception):
                shutil.rmtree(owned_counters_dir, ignore_errors=True)
        with suppress(Exception):
            artifact_guard_stack.close()

    try:
        # One run id per CLI invocation, seeded before preflight so the
        # census, recovery probes, and unit rounds all attribute to it. A
        # stale caller value is dropped first (saved above for restore), so
        # it can never be mistaken for this run's. Collection children
        # inherit the fresh id harmlessly: they have no report-log channel
        # and make no provider calls, so they emit nothing.
        os.environ.pop(RUN_ID_ENV, None)
        os.environ[RUN_ID_ENV] = _new_run_id()
        manifest_fd, manifest_raw_path = tempfile.mkstemp(
            prefix="pkcs11-check-manifest-",
            suffix=".json",
        )
        manifest_path = Path(manifest_raw_path)
        os.close(manifest_fd)
        manifest_fd = None

        if no_collection_cache:
            os.environ["PKCS11_CHECK_NO_COLLECTION_CACHE"] = "1"

        # Pass PIN via env so pytest fixtures pick it up. Explicit empty
        # overrides as absent (B7, same as bare-pytest --p11-pin ""): only
        # an omitted flag falls through to a pre-existing env value.
        if pin is not None:
            os.environ["P11TEST_PIN"] = pin
        if so_pin is not None:
            os.environ["P11TEST_SO_PIN"] = so_pin
        # F-002: KEK likewise travels by env only, never on a command line.
        if wrap_key_value:
            os.environ["P11TEST_WRAP_KEY_VALUE"] = wrap_key_value

        # C2: the report layout is known before any provider work, so the
        # full guard set is computable here (the disabled-baseline block is
        # attached to a replaced copy later; the guarded paths never change).
        report_config = (
            _isolated_report_config(
                output, output_file, selection=case_selection, junit_file=junit_file
            )
            if isolation != "none"
            else None
        )

        # C2: hold every artifact guard from before the first reset to run
        # end (released in cleanup_owned_resources via the outer finally). A
        # run sharing any artifact with a live run refuses here, before it
        # can reset, allocate, fence, or write anything. Acquired once for
        # both modes; never nested.
        if isolation in {"auto", "file", "test"}:
            guard_paths = _run_artifact_guard_paths(state_file, report_config)
        elif output == "json":
            # Same guard discipline as the isolated path: the json layout
            # matches it exactly, so enumerate via a synthetic config.
            _none_results_path = Path(output_file or "pkcs11-check-results.json")
            guard_paths = _run_artifact_guard_paths(
                None,
                IsolatedReportConfig(
                    "json",
                    _none_results_path,
                    jsonl_path=_none_results_path.parent / "report.jsonl",
                    junit_path=Path(junit_file) if junit_file is not None else None,
                ),
            )
        elif output == "junit":
            guard_paths = [Path(output_file or "pkcs11-check-results.xml")]
        else:
            guard_paths = []
        if guard_paths:
            try:
                artifact_guard_stack.enter_context(run_artifact_guard(*guard_paths))
            except RunArtifactsLockedError as exc:
                console.print(f"[red]Error:[/red] {exc}")
                raise typer.Exit(code=2) from exc

        # C1: the CLI allocates a run-owned counters dir on every
        # invocation, before preflight. Isolated runs use a state sibling
        # with a per-series nonce (covered by the state guard above);
        # --isolation none uses a fresh tempdir (owned, removed in
        # cleanup). Resume reuses the state's recorded dir for evidence
        # continuity (same precedence as the runner's: the recorded dir
        # wins). A stale caller export is dropped (saved above for
        # restore): the variable is child plumbing, not an opt-in, and
        # the census is always counted.
        if isolation == "none":
            counters_root = Path(tempfile.mkdtemp(prefix="pkcs11-check-counters-"))
            owned_counters_dir = counters_root
        else:
            recorded_counters_dir: str | None = None
            if resume:
                prior_counters_state = load_run_state(state_file)
                if prior_counters_state is not None:
                    stored = getattr(prior_counters_state, "counters_dir", None)
                    recorded_counters_dir = stored if isinstance(stored, str) else None
            if recorded_counters_dir:
                try:
                    counters_root = _validated_recorded_counters_dir(
                        state_file, recorded_counters_dir
                    )
                except ValueError as exc:
                    console.print(
                        f"[red]Error:[/red] refusing to resume: {exc}; re-run "
                        "without --resume for a fresh run (or restore the original directory)"
                    )
                    setup_exit_code = _resume_exit_code(state_file, 2)
                    raise typer.Exit(code=setup_exit_code) from exc
            else:
                # Fresh series (including resume-without-state): a new
                # run-specific dir, never a reused one (N-C3).
                counters_root = counters_run_dir_for_state(state_file, mint_filename_nonce())
        try:
            ensure_layout(counters_root)
        except CounterPersistenceError as exc:
            console.print(f"[red]Error:[/red] cannot create counters dir {counters_root}: {exc}")
            setup_exit_code = _resume_exit_code(state_file, 2) if resume else 2
            raise typer.Exit(code=setup_exit_code) from exc
        os.environ[COUNTERS_DIR_ENV] = str(counters_root)

        # C2: the durability barrier runs NOW, before any provider traffic.
        # Resume seals, collects, and fences old producers (the plan threads
        # to the runner, which applies it instead of re-running the barrier);
        # fresh runs lift a stale seal and sweep debris (the reset below then
        # clears the dir, so no dead series' evidence can fold into this one).
        # --isolation none skips it: its tempdir is born empty.
        if isolation != "none":
            if resume:
                prior_merged = report_config.jsonl_path if report_config is not None else None
                try:
                    counters_barrier_plan = prepare_resume(
                        counters_root, prior_merged_jsonl=prior_merged
                    )
                except KeyboardInterrupt:
                    # R5-4: the barrier seals/collects/fences old producers
                    # (blocking on quiescence); an interrupt here is an
                    # incomplete run like anywhere else -- 2, or 1 when
                    # durable findings already exist.
                    console.print("[yellow]Interrupted[/yellow] -- run incomplete.")
                    raise typer.Exit(code=_resume_exit_code(state_file, 2)) from None
                if not counters_barrier_plan.get("barrier_ok", False):
                    console.print(
                        "[red]Error:[/red] counter resume barrier failed; "
                        "refusing to run without proven quiescence "
                        "(re-run without --resume for a fresh series)"
                    )
                    setup_exit_code = _resume_exit_code(state_file, 2)
                    raise typer.Exit(code=setup_exit_code)
            else:
                try:
                    unseal(counters_root)
                except CounterPersistenceError:
                    pass
                swept = sweep_orphans(counters_root, current_run=os.environ[RUN_ID_ENV])
                if swept["retained"]:
                    console.print(
                        f"[dim]Counters dir holds {swept['retained']} unclaimed evidence "
                        f"file(s) from other runs (retained, not collected)[/dim]"
                    )

        if isolation in {"auto", "file", "test"}:
            preflight_evidence_path = preflight_evidence_path_for_state(state_file)
            if resume and not state_file.exists():
                # Resume-without-state only: stale rounds from an
                # unrelated run must not fold into this one. Fresh
                # runs delete after reset admission below
                # (#88R44-[C]r6), so a refused reset keeps its retry
                # inputs.
                preflight_evidence_path.unlink(missing_ok=True)
        else:
            evidence_fd, evidence_raw_path = tempfile.mkstemp(
                prefix="pkcs11-check-preflight-",
                suffix=".jsonl",
            )
            os.close(evidence_fd)
            preflight_evidence_path = Path(evidence_raw_path)
        # HX4: snapshot the prior manifest BEFORE the fresh reset
        # below can delete it. An unreadable manifest refuses here,
        # with state and results still in place -- never delete first
        # and refuse after. (GX2: the write itself still lands only
        # once the run is COMMITTED to replacing results.json: after
        # the artifact guard, the resume barrier, and the fresh-run
        # reset all admitted it -- and never on a foreign-state
        # resume, whose every downstream path refuses or reports
        # separately. A None path means this run stages nothing; None
        # bytes under a set path means the manifest was absent.)
        if case_selection is not None:
            prior_selection_state = load_run_state(state_file) if resume else None
            if not _is_foreign_state(prior_selection_state, module):
                results_path = Path(output_file or "pkcs11-check-results.json")
                canonical_selection_path = results_path.parent / "selection.json"
                try:
                    prior_canonical_selection = canonical_selection_path.read_bytes()
                except FileNotFoundError:
                    # No prior manifest: the restore deletes what we wrote.
                    prior_canonical_selection = None
                except OSError as exc:
                    # An unreadable prior manifest is not an absent
                    # one -- proceeding would clobber bytes we cannot
                    # restore. Fail stop (nothing is clobbered yet)
                    # with a clean exit-2 error.
                    console.print(
                        "[red]Error:[/red] prior selection manifest unreadable "
                        f"({canonical_selection_path}: {exc}); refusing to run "
                        "rather than risk clobbering it"
                    )
                    raise typer.Exit(code=2) from exc
                # IX1: a same-path input manifest (the pool stages it
                # AT the canonical path) is never unlinked and never
                # restore-to-absent: the snapshot above is the
                # operator's input, restored byte-identical on an
                # uncommitted exit. An unresolvable comparison is not
                # same-path (the normal unlink+restore still applies).
                if selection_manifest is not None:
                    try:
                        selection_manifest_same_path = _same_file(
                            selection_manifest, canonical_selection_path
                        )
                    except (OSError, RuntimeError):
                        selection_manifest_same_path = False
            else:
                # A refused resume exports nothing: drop a stale
                # caller value so preflight/collection children cannot
                # inherit it (restored for the caller in cleanup).
                os.environ.pop("PKCS11_CHECK_SELECTION_MANIFEST", None)

        # IX2/IX3: the stale-sidecar cleanup (HX3) follows JSON-output
        # OWNERSHIP, not isolation mode -- and runs BEFORE the fresh
        # reset below. Only a run that will (re)place results.json may
        # clear the sidecar (JUnit-only and text runs leave it for
        # salvaged-shard membership); a same-path input manifest is
        # never unlinked (the atomic stage below preserves
        # continuity). The unlink stays explicit, NOT part of the
        # shared reset tuple: the runner repeats the fresh reset (and
        # the collection-failure path runs it too) AFTER the incoming
        # manifest lands below, and tuple membership would strip
        # fresh shards of their own salvage sidecar mid-run. An
        # unlink failure refuses here with exit 2 and every
        # predecessor intact, instead of exit-1-with-traceback after
        # deletion.
        # JX1: isolated runs only. The none path has no fresh reset, so
        # a pre-run unlink there would delete the membership record
        # while the prior summary survives an early exit; none+JSON
        # drops the stale sidecar at its commit points instead
        # (_drop_none_stale_sidecar: early-failure writes, assembly).
        if isolation == "none":
            owns_json_output = output == "json"
        else:
            owns_json_output = report_config is not None and report_config.output_format == "json"
        # IX3: what the pre-reset unlink cleared, for the refused-reset
        # restore below (a refused reset keeps every retry input, GX2).
        stale_restore_path: Path | None = None
        stale_restore_bytes: bytes | None = None
        if (
            not resume
            and owns_json_output
            and not selection_manifest_same_path
            and isolation != "none"
        ):
            stale_manifest = (
                Path(output_file or "pkcs11-check-results.json").parent / "selection.json"
            )
            stale_restore_path = stale_manifest
            if case_selection is not None:
                # The HX4 snapshot above already holds these bytes (an
                # unreadable manifest refused there).
                stale_restore_bytes = prior_canonical_selection
            else:
                # Manifest-less runs carry no snapshot: read one so the
                # refused reset below can put the prior shard back (JX4:
                # an unreadable stale manifest refuses here, like the
                # HX4 snapshot for selection runs -- proceeding would
                # clobber bytes we cannot restore).
                try:
                    stale_restore_bytes = stale_manifest.read_bytes()
                except FileNotFoundError:
                    stale_restore_bytes = None
                except OSError as exc:
                    console.print(
                        "[red]Error:[/red] prior selection manifest unreadable "
                        f"({stale_manifest}: {exc}); refusing to run "
                        "rather than risk clobbering it"
                    )
                    raise typer.Exit(code=2) from exc
            try:
                stale_manifest.unlink(missing_ok=True)
            except OSError as exc:
                console.print(
                    "[red]Error:[/red] cannot clear the stale selection manifest "
                    f"({stale_manifest}: {exc}); refusing to run rather than "
                    "risk a torn shard"
                )
                raise typer.Exit(code=2) from exc
        if canonical_selection_path is not None:
            # IX3: the manifest parent must exist before the reset can
            # delete anything: a mkdir failure refuses here with
            # predecessors intact, like the unlink above.
            try:
                canonical_selection_path.parent.mkdir(parents=True, exist_ok=True)
            except OSError as exc:
                console.print(
                    "[red]Error:[/red] cannot create the selection manifest dir "
                    f"({canonical_selection_path.parent}: {exc}); refusing to run"
                )
                raise typer.Exit(code=2) from exc

        if isolation in {"auto", "file", "test"} and not resume:
            # Remove stale output/state before any metadata collection can
            # fail (now also the counters dir + supplements, so a fresh
            # series cannot absorb a dead one's evidence). The isolated
            # runner repeats this reset when execution starts; keeping it
            # here closes the pre-run collection gap. On refusal the
            # run stops here (#88R44-[C]r6): the stale preflight
            # evidence below deletes only after reset admission, so a
            # refused reset keeps every retry input.
            if not _reset_fresh_run_artifacts(state_file, report_config):
                if stale_restore_path is not None:
                    # IX3: the pre-reset unlink above already cleared
                    # the stale sidecar: put the prior shard back, so a
                    # refused reset keeps every retry input (GX2). An
                    # unreadable sidecar refused before the unlink (JX4),
                    # so the snapshot always restores here.
                    _restore_prior_canonical_selection(
                        stale_restore_path, stale_restore_bytes, console
                    )
                console.print(
                    "[red]Error:[/red] fresh-run reset refused (see the warning "
                    "above for the cause); state and reports left in place"
                )
                raise typer.Exit(code=2)
            # HX4: the reset discarded the prior shard, so the restore
            # baseline is absence from here on (a resume, which never
            # resets, keeps restoring the prior bytes). IX1: a
            # same-path run keeps its snapshot -- the "prior" bytes are
            # the operator's input manifest, which an uncommitted exit
            # must restore byte-identical, never unlink.
            if not selection_manifest_same_path:
                prior_canonical_selection = None
            preflight_evidence_path.unlink(missing_ok=True)

        if canonical_selection_path is not None:
            # The path stages only under a parsed selection (above).
            assert case_selection is not None
            # HX1: mutated is set before the write: even a write that
            # dies midway (after the reset above deleted the prior
            # manifest) restores the baseline rather than leaving a
            # torn file beside the (missing) summary.
            selection_manifest_mutated = True
            # IX1: atomic stage (tmp + replace): a death mid-write
            # leaves the prior bytes (or absence), never a torn file --
            # and for a same-path input, never a missing one.
            _write_canonical_selection(
                canonical_selection_path, case_selection.canonical_json() + "\n"
            )
            os.environ["PKCS11_CHECK_SELECTION_MANIFEST"] = str(canonical_selection_path)

        assert manifest_path is not None
        assert preflight_evidence_path is not None
        census_counters = PreflightCounters(
            counters_dir=counters_root,
            run_id=os.environ[RUN_ID_ENV],
            unit=PREFLIGHT_UNIT,
            attempt=0,
            evidence_path=preflight_evidence_path,
        )
        # Recovery probes resolve the same file from the environment.
        os.environ[PREFLIGHT_EVIDENCE_ENV] = str(preflight_evidence_path)
        # B1/R3-1: snapshot the evidence size before this run appends. On a
        # refused cross-provider merge the tail past this size is exactly
        # this run's scope: it is quarantined out of the shared file (so a
        # later valid resume never folds it) and reported separately.
        # R4-1: absence (None) and snapshot failure (_PRE_SIZE_UNKNOWN) are
        # distinct -- an unknown boundary must never delete; the (st_ino,
        # st_dev) identity catches a swap between snapshot and quarantine.
        preflight_evidence_pre_size: int | None = None
        preflight_evidence_pre_identity: tuple[int, int] | None = None
        if preflight_evidence_path is not None:
            try:
                pre_stat = preflight_evidence_path.stat()
            except FileNotFoundError:
                pass
            except OSError:
                preflight_evidence_pre_size = _PRE_SIZE_UNKNOWN
            else:
                preflight_evidence_pre_size = pre_stat.st_size
                preflight_evidence_pre_identity = (pre_stat.st_ino, pre_stat.st_dev)
        try:
            manifest = run_preflight_subprocess(
                module,
                interface=interface,
                slot=slot,
                timeout=_preflight_timeout_seconds(timeout),
                output_path=manifest_path,
                counters=census_counters,
            )
        except KeyboardInterrupt:
            # B6: an operator interrupt is an incomplete run, not a crash --
            # exit 2 (or 1 when durable findings already exist), never 130.
            console.print("[yellow]Interrupted[/yellow] -- run incomplete.")
            raise typer.Exit(code=_resume_exit_code(state_file, 2) if resume else 2) from None
        if manifest.status != "ok":
            console.print(
                f"[red]Error:[/red] PKCS#11 preflight {manifest.status}: {manifest.error}"
            )
            # B1: one prior-state load feeds both writers, so retain and
            # report always agree on merge-vs-fresh. The module gate refuses
            # a cross-provider merge (R2-F2): a proven mismatch reports the
            # current failure separately and leaves prior artifacts alone
            # (the retain is skipped — even the fresh-shape overwrite would
            # eat them — and the refused scope is quarantined out of the
            # shared evidence file, R3-1).
            prior_state, prior_refused = _prior_state_for_early_failure(
                prior_state=load_run_state(state_file) if resume else None,
                module=module,
                state_file=state_file,
                console=console,
            )
            refused_tail: bytes | None = None
            if prior_refused:
                refused_tail = _quarantine_refused_evidence(
                    preflight_evidence_path,
                    preflight_evidence_pre_size,
                    preflight_evidence_pre_identity,
                    console,
                )
            if manifest.status in {"crashed", "timeout"}:
                observation = manifest.process_observation
                raw_code = (
                    observation.get("termination", {}).get("raw_code")
                    if isinstance(observation, dict)
                    and isinstance(observation.get("termination"), dict)
                    else None
                )
                legacy_returncode = (
                    124
                    if manifest.status == "timeout"
                    else (int(raw_code) if isinstance(raw_code, int) else 1)
                )
                # B1: retain before writing: the merged report folds counters
                # from the appended JSONL.
                retain_outcome: tuple[bool, bytes] = (True, b"")
                if not prior_refused:
                    retain_outcome = _retain_early_failure_evidence(
                        output=output,
                        output_file=output_file,
                        preflight_evidence_path=preflight_evidence_path,
                        console=console,
                        prior_state=prior_state,
                        pre_size=preflight_evidence_pre_size,
                    )
                written = _write_early_failure_results(
                    output=output,
                    output_file=output_file,
                    module=module,
                    status=manifest.status,
                    legacy_returncode=legacy_returncode,
                    observation=observation if isinstance(observation, dict) else None,
                    case_selection=case_selection,
                    preflight_evidence_path=preflight_evidence_path,
                    state_file=state_file,
                    prior_state=prior_state,
                    provenance=_build_run_provenance(manifest, resolve_data_dir()),
                    retain=retain_outcome,
                    refused_tail=refused_tail,
                    resume=resume,
                    console=console,
                    junit_file=junit_file,
                    run_clock=provenance_mod.RunClock(
                        started_at=run_wall_start,
                        mono_start=run_mono_start,
                        mode="resume" if resume else "fresh",
                        isolation=isolation,
                        selection=run_selection,
                    ),
                    run_finished_at=provenance_mod.utc_now_z(),
                    run_mono_end=time.monotonic(),
                    # JX3/KX1: commit (and drop the none stale sidecar)
                    # at summary save, before secondaries.
                    on_summary_saved=_on_summary_saved,
                )
                if written is not None and not prior_refused:
                    # HX1: the canonical summary now carries the incoming
                    # selection -- the new manifest belongs. (A refused
                    # report lands separately; a None write means a
                    # non-JSON mode wrote nothing.)
                    selection_manifest_committed = True
                    # JX1: a fresh none+JSON summary just landed -- drop
                    # the stale sidecar now (scoped inside the helper;
                    # isolated runs cleared it pre-reset).
                    _drop_none_stale_sidecar(
                        output_file,
                        isolation=isolation,
                        output=output,
                        canonical_selection_path=canonical_selection_path,
                        console=console,
                    )
                if prior_refused and written is not None:
                    console.print(
                        "[yellow]Separate failure report:[/yellow] "
                        f"[bold]{written}[/bold] (the requested output path "
                        "holds the other run's summary and was left in place)"
                    )
            else:
                if not prior_refused:
                    _retain_early_failure_evidence(
                        output=output,
                        output_file=output_file,
                        preflight_evidence_path=preflight_evidence_path,
                        console=console,
                        prior_state=prior_state,
                        pre_size=preflight_evidence_pre_size,
                    )
            if manifest.status in {"crashed", "timeout"}:
                preflight_exit_code = 1
            elif manifest.reason == "module_unloadable":
                preflight_exit_code = 3
            else:
                preflight_exit_code = 2
            if resume and not prior_refused:
                # C7: a refused state is foreign evidence; it must not
                # upgrade this run's exit code.
                preflight_exit_code = _resume_exit_code(state_file, preflight_exit_code)
            raise typer.Exit(code=preflight_exit_code)

        # U1: fail fast on a wrong PIN (one login probe, one message) instead
        # of per-test login tracebacks. Only when a PIN was actually supplied
        # (CLI flag or env); other probe outcomes proceed to the run.
        effective_pin = pin if pin is not None else os.environ.get("P11TEST_PIN")
        if effective_pin:
            # Attempt 1 of the preflight unit: the same counters dir/run as
            # the manifest preflight (attempt 0), same evidence file, so the
            # probe's 8 calls join the session instead of vanishing.
            probe_counters = PreflightCounters(
                counters_dir=counters_root,
                run_id=os.environ[RUN_ID_ENV],
                unit=PREFLIGHT_UNIT,
                attempt=1,
                evidence_path=preflight_evidence_path,
            )
            try:
                login_probe = run_login_probe_subprocess(
                    module,
                    interface=interface,
                    slot=slot,
                    pin=effective_pin.encode("utf-8", "surrogateescape"),
                    timeout=max(10, min(timeout, 60)),
                    counters=probe_counters,
                )
            except KeyboardInterrupt:
                # B6: same incomplete-run contract as the preflight arm above.
                console.print("[yellow]Interrupted[/yellow] -- run incomplete.")
                raise typer.Exit(code=_resume_exit_code(state_file, 2) if resume else 2) from None
            if login_probe.status == "pin_incorrect":
                console.print(
                    f"[red]✗[/red] PIN incorrect for slot {slot} — run `pkcs11-check doctor`"
                )
                raise typer.Exit(code=_resume_exit_code(state_file, 2) if resume else 2)
            if login_probe.status in {"crashed", "timeout"}:
                # A provider that dies or hangs on a single login cannot
                # produce a meaningful suite result; refusing to run beats a
                # green public-only finish that hides the crash. Omit --pin
                # to run login-independent tests without this gate.
                console.print(
                    f"[red]✗[/red] login probe {login_probe.status} for slot {slot}"
                    f" ({escape(login_probe.detail)}) — refusing to run the suite"
                )
                # Exit 1 claims something happened: the requested JSON report
                # must exist (R19-1), mirroring the manifest-crash artifacts.
                probe_returncode = (
                    124
                    if login_probe.status == "timeout"
                    else (login_probe.returncode if isinstance(login_probe.returncode, int) else 1)
                )
                # B1: one prior-state load feeds both writers (same agreed
                # merge-vs-fresh rule as the manifest path above, including
                # the R2-F2 cross-provider refusal, which also skips the
                # retain and quarantines the refused scope (R3-1) so prior
                # artifacts stay untouched).
                prior_state, prior_refused = _prior_state_for_early_failure(
                    prior_state=load_run_state(state_file) if resume else None,
                    module=module,
                    state_file=state_file,
                    console=console,
                )
                login_refused_tail: bytes | None = None
                login_retain_outcome: tuple[bool, bytes] = (True, b"")
                if prior_refused:
                    login_refused_tail = _quarantine_refused_evidence(
                        preflight_evidence_path,
                        preflight_evidence_pre_size,
                        preflight_evidence_pre_identity,
                        console,
                    )
                else:
                    login_retain_outcome = _retain_early_failure_evidence(
                        output=output,
                        output_file=output_file,
                        preflight_evidence_path=preflight_evidence_path,
                        console=console,
                        prior_state=prior_state,
                        pre_size=preflight_evidence_pre_size,
                    )
                login_written = _write_early_failure_results(
                    output=output,
                    output_file=output_file,
                    module=module,
                    status=login_probe.status,
                    legacy_returncode=probe_returncode,
                    observation=None,
                    case_selection=case_selection,
                    preflight_evidence_path=preflight_evidence_path,
                    state_file=state_file,
                    prior_state=prior_state,
                    provenance=_build_run_provenance(manifest, resolve_data_dir()),
                    retain=login_retain_outcome,
                    refused_tail=login_refused_tail,
                    resume=resume,
                    console=console,
                    junit_file=junit_file,
                    run_clock=provenance_mod.RunClock(
                        started_at=run_wall_start,
                        mono_start=run_mono_start,
                        mode="resume" if resume else "fresh",
                        isolation=isolation,
                        selection=run_selection,
                    ),
                    run_finished_at=provenance_mod.utc_now_z(),
                    run_mono_end=time.monotonic(),
                    # JX3/KX1: commit (and drop the none stale sidecar)
                    # at summary save, before secondaries.
                    on_summary_saved=_on_summary_saved,
                )
                if login_written is not None and not prior_refused:
                    # HX1: committed, same rule as the manifest-crash path.
                    selection_manifest_committed = True
                    # JX1: a fresh none+JSON summary just landed -- drop
                    # the stale sidecar now (scoped inside the helper).
                    _drop_none_stale_sidecar(
                        output_file,
                        isolation=isolation,
                        output=output,
                        canonical_selection_path=canonical_selection_path,
                        console=console,
                    )
                if prior_refused and login_written is not None:
                    console.print(
                        "[yellow]Separate failure report:[/yellow] "
                        f"[bold]{login_written}[/bold] (the requested output path "
                        "holds the other run's summary and was left in place)"
                    )
                # C7: a refused state is foreign evidence; it must not
                # upgrade this run's exit code (base 1 stands on its own).
                raise typer.Exit(
                    code=_resume_exit_code(state_file, 1) if resume and not prior_refused else 1
                )
            if login_probe.status == "error":
                # The detail can carry child stderr (provider bytes): escape
                # it like every other hostile value (R18-4 class).
                console.print(
                    "[yellow]Warning:[/yellow] login probe inconclusive "
                    f"({escape(login_probe.detail)}) — proceeding anyway"
                )

        assert manifest_path is not None
        run_provenance = _build_run_provenance(manifest, resolve_data_dir())
        fw = run_provenance.get("framework") or {}
        fw_version = fw.get("version") or "?"
        if fw.get("source") == "git-describe":
            # U4: the describe suffix is truthful (computed live from this
            # checkout) but cryptic -- say once, in one clause, what it is.
            fw_version = f"{fw_version} (dev checkout)"
        prov_info = run_provenance.get("provider") or {}
        if prov_info.get("name"):
            commit_short = (prov_info.get("commit") or "")[:8]
            ref = prov_info.get("ref", "")
            prov_line = f"{prov_info['name']} {ref}@{commit_short}".strip()
        else:
            prov_line = ""
        console.print(
            f"[dim]provenance: pkcs11-check {fw_version}"
            f" | {prov_line or 'provider: build info absent'}[/dim]"
        )

        pytest_args = _build_pytest_args(
            module=module,
            interface=interface,
            timeout=timeout,
            category=category,
            match=match,
            marker=marker,
            include_pin_arg=isolation == "none",
            pin=pin,
            so_pin=so_pin,
            slot=slot,
            destructive=destructive,
            ckr_strict=ckr_strict,
            rv_trace=rv_trace,
            rv_trace_compact=rv_trace_compact,
            output=output,
            output_file=output_file,
            include_machine_report_args=isolation == "none",
            verbose=verbose,
            key_inject=key_inject,
            wrap_key_source=wrap_key_source,
            wrap_key_label=wrap_key_label,
            wrap_key_handle=wrap_key_handle,
            wrap_mech=wrap_mech,
            wrap_rsa_bits=wrap_rsa_bits,
            wrap_oaep_hash=wrap_oaep_hash,
            allow_external_provision=allow_external_provision,
            external_provision_cmd=external_provision_cmd,
            vendor_mechanism=vendor_mechanism,
        )
        pytest_args.extend(_opt_arg("--p11-manifest", str(manifest_path)))

        # C2: report_config, the artifact guard, the counters dir, the
        # barrier, and the fresh reset all ran before preflight above; the
        # runner repeats the reset when execution starts (and applies the
        # threaded barrier plan instead of re-running the barrier).
        target_args = targets or [_TESTCASES_DIR]
        try:
            runtime_config = P11TestConfig(
                module=module,
                interface=interface,
                slot=slot,
                destructive=destructive,
                pin=SecretStr(pin) if pin is not None else None,
                # Validated against _KEY_INJECT_MODES at command entry (H-12).
                key_inject=cast(Literal["off", "unwrap", "force-unwrap"], key_inject),
                wrap_key_source=cast(Literal["bootstrap", "configured"], wrap_key_source),
                wrap_key_label=wrap_key_label,
                wrap_key_handle=wrap_key_handle,
                wrap_key_value=SecretStr(wrap_key_value) if wrap_key_value is not None else None,
                wrap_mech=wrap_mech,
                wrap_rsa_bits=wrap_rsa_bits,
                wrap_oaep_hash=wrap_oaep_hash,
                allow_external_provision=allow_external_provision,
                external_provision_cmd=external_provision_cmd,
            )
            # Shared with list-tests so the two commands cannot disagree about which
            # node-ids are in play (GH #6). The auto-discovered path is recorded
            # (not just announced) so the zero-match warning can name the file.
            auto_discovered_baseline: list[Path] = []

            def _announce_auto_discovered_baseline(path: Path) -> None:
                auto_discovered_baseline.append(path)
                console.print(f"[dim]Using auto-discovered disabled baseline: {path}[/dim]")

            disabled_nodeids, baseline_fingerprint = resolve_disabled_nodeids(
                disabled_tests_file=runtime_config.disabled_tests_file,
                ignore=ignore_disabled_tests,
                on_auto_discover=_announce_auto_discovered_baseline,
            )
            baseline_source_path = runtime_config.disabled_tests_file or (
                auto_discovered_baseline[0] if auto_discovered_baseline else None
            )
        except FileNotFoundError as exc:
            console.print(f"[red]Error:[/red] {exc}")
            setup_exit_code = _resume_exit_code(state_file, 2) if resume else 2
            raise typer.Exit(code=setup_exit_code) from exc

        _warn_ignored_sessions(sessions, isolation)
        if isolation in {"auto", "file", "test"}:
            collection_phase = True

            try:
                collected_items = None
                collection_skips: list[CollectedSkip] | None = None
                auto_collected: list[CollectedPytestItem] | None = None
                if isolation == "auto":
                    prior_state = load_run_state(state_file) if resume else None
                    if prior_state is not None:
                        units = prior_state.units
                        collected_items, prior_skips = collect_pytest_items_with_skips(
                            target_args, pytest_args
                        )
                        collection_skips = prior_skips
                        auto_collected = collected_items
                        collection_phase = False
                        validate_subprocess_per_test_expansion(
                            units,
                            collected_items,
                        )
                        collection_phase = True
                    else:
                        # Capture the collection metadata produced during unit
                        # discovery so we don't run a second identical
                        # --collect-only pass below for the disabled plan.
                        auto_collected = []
                        auto_skips: list[CollectedSkip] = []
                        units = discover_auto_isolation_units(
                            target_args,
                            Path(_TESTCASES_DIR),
                            pytest_args=pytest_args,
                            policy_file=policy_file,
                            collected_out=auto_collected,
                            skips_out=auto_skips,
                        )
                        collected_items = auto_collected
                        collection_skips = auto_skips
                    runner_granularity: Literal["mixed"] | Literal["file", "test"] = "mixed"
                else:
                    isolated_mode = cast(Literal["file", "test"], isolation)
                    explicit_collected: list[CollectedPytestItem] | None = (
                        [] if isolated_mode == "test" and disabled_nodeids else None
                    )
                    explicit_skips: list[CollectedSkip] | None = (
                        [] if explicit_collected is not None else None
                    )
                    if explicit_collected is None:
                        units = discover_pytest_units(
                            target_args,
                            Path(_TESTCASES_DIR),
                            granularity=isolated_mode,
                            pytest_args=pytest_args,
                        )
                    else:
                        assert explicit_skips is not None
                        units = discover_pytest_units(
                            target_args,
                            Path(_TESTCASES_DIR),
                            granularity=isolated_mode,
                            pytest_args=pytest_args,
                            collected_out=explicit_collected,
                            skips_out=explicit_skips,
                        )
                    if explicit_collected is not None:
                        collected_items = explicit_collected
                        collection_skips = explicit_skips
                    runner_granularity = isolated_mode
                if disabled_nodeids:
                    if isolation == "auto":
                        if auto_collected is not None:
                            collected_items = auto_collected
                        else:
                            collected_items, plan_skips = collect_pytest_items_with_skips(
                                target_args, pytest_args
                            )
                            collection_skips = plan_skips
                    elif runner_granularity == "file":
                        collected_items, plan_skips = collect_pytest_items_with_skips(
                            target_args, pytest_args
                        )
                        collection_skips = plan_skips
                    collection_phase = False
                    selection_plan = build_disabled_selection_plan(
                        units=units,
                        disabled_nodeids=disabled_nodeids,
                        baseline_fingerprint=baseline_fingerprint,
                        collected_items=collected_items,
                    )
                else:
                    selection_plan = DisabledSelectionPlan(
                        units=units,
                        deselect_by_file={},
                        baseline_fingerprint=baseline_fingerprint,
                    )

                def _warn_baseline_zero_match() -> None:
                    # GH #128: a non-empty baseline that matched zero collected
                    # items is almost certainly a mistake (wrong layout or stale
                    # ids); say so loudly in preflight and again in the summary.
                    if disabled_nodeids and selection_plan.matched_items == 0:
                        console.print(
                            "[yellow]Warning:[/yellow] "
                            + escape(
                                format_disabled_baseline_zero_match_warning(
                                    source=baseline_source_path,
                                    nodeid_count=len(disabled_nodeids),
                                )
                            )
                        )

                if disabled_nodeids:
                    # H-7 loud deselected-count reporting: excluded units never
                    # run and per-file deselections hide in child output, so
                    # print the banner and attach the machine-auditable block
                    # to results.json (via report_config; paths unchanged).
                    excluded_units = len(units) - len(selection_plan.units)
                    per_file_deselected = sum(
                        len(nodeids) for nodeids in selection_plan.deselect_by_file.values()
                    )
                    console.print(
                        "[yellow]"
                        + format_disabled_baseline_banner(
                            nodeid_count=len(disabled_nodeids),
                            excluded_units=excluded_units,
                            per_file_deselected=per_file_deselected,
                            fingerprint=selection_plan.baseline_fingerprint,
                        )
                        + "[/yellow]"
                    )
                    _warn_baseline_zero_match()
                    if report_config is not None:
                        report_config = _dataclass_replace(
                            report_config,
                            disabled_baseline=build_disabled_baseline_block(
                                fingerprint=selection_plan.baseline_fingerprint,
                                deselect_by_file=selection_plan.deselect_by_file,
                                excluded_units=excluded_units,
                            ),
                        )
                # U11: fail fast on an empty selection, before any unit runs.
                # Only when the user actually selected something (flags,
                # targets, or a selection manifest); full runs never probe.
                # Reuse already-collected metadata when the discovery path
                # produced it, else collect once here. M4: skip_slow /
                # only_slow count as selection (they can match nothing),
                # so filtered file/test runs pay one extra collection pass;
                # its only side effect is better unit timeouts (counts can
                # only raise the per-unit budget, never lower it).
                has_selection = bool(
                    match
                    or category
                    or marker
                    or skip_slow
                    or only_slow
                    or targets
                    or case_selection is not None
                )
                selected_count: int | None = None
                if has_selection:
                    if case_selection is not None:
                        selected_count = len(case_selection.nodeids)
                    elif collected_items is not None:
                        selected_count = len(collected_items)
                    else:
                        collected_items, gate_skips = collect_pytest_items_with_skips(
                            target_args, pytest_args
                        )
                        collection_skips = gate_skips
                        selected_count = len(collected_items)
                if (
                    selected_count == 0
                    or (not selection_plan.units and has_selection)
                    or (
                        bool(selected_count)
                        and bool(selection_plan.units)
                        and all_matched_items_disabled(
                            collected_items, disabled_nodeids, units=units
                        )
                    )
                ):
                    if selected_count and not selection_plan.units:
                        # M3: tests matched but every unit was excluded
                        # (e.g. the disabled baseline) -- say so exactly.
                        console.print(
                            "[red]Error:[/red] "
                            f"{selected_count} tests matched but all units were "
                            "excluded (nothing to run)"
                        )
                    elif selected_count and selection_plan.units:
                        # M3b: tests matched but the baseline excluded every
                        # matched node while a zero-match target file stayed
                        # scheduled -- running on would be vacuous.
                        console.print(
                            "[red]Error:[/red] "
                            f"{selected_count} tests matched but every matched test "
                            "was excluded (nothing to run)"
                        )
                    else:
                        console.print(
                            "[red]Error:[/red] 0 tests matched the selection (nothing to run)"
                        )
                        if collection_skips:
                            for skip in collection_skips[:10]:
                                console.print(
                                    f"  {escape(skip.nodeid)}: skipped at collection: "
                                    f"{escape(skip.reason)}"
                                )
                            if len(collection_skips) > 10:
                                console.print(
                                    f"  ...and {len(collection_skips) - 10} more "
                                    "skipped at collection"
                                )
                    empty_exit_code = _resume_exit_code(state_file, 2) if resume else 2
                    raise typer.Exit(code=empty_exit_code)
                collection_phase = False
                try:
                    recovery_config = build_recovery_config(
                        mode=recover_mode, recover_cmd=recover_cmd
                    )
                except ValueError as exc:
                    console.print(f"[red]Error:[/red] {exc}")
                    setup_exit_code = _resume_exit_code(state_file, 2) if resume else 2
                    raise typer.Exit(code=setup_exit_code) from exc
                runner_kwargs: dict[str, Any] = {}
                if collected_items:
                    runner_kwargs["collected_items"] = collected_items
                if case_selection is not None:
                    selected_count = len(case_selection.nodeids)
                    unit_key = selection_plan.units[0] if selection_plan.units else targets[0]
                    runner_kwargs["unit_test_counts"] = {
                        unit_key: selected_count,
                        case_selection.source: selected_count,
                    }
                    runner_kwargs["selection_batch_id"] = case_selection.batch_id
                    runner_kwargs["selection_digest"] = case_selection.source_collection_sha256
                # Isolated path (fw#73): unit children read the flag value from
                # here (run_isolated_pytest_units copies os.environ); seeded late
                # so preflight/collection subprocesses do not inherit it. Restored
                # with the other run-scoped keys in restore_caller_environment.
                # The run id was seeded once before preflight and rides the same
                # bridge, so resume rounds stay attributable.
                os.environ[ISOLATION_ENV] = isolation
                # IX1: committed-by-replacement, checked in the finally
                # around the runner call: the runner finalizes
                # results.json in its OWN finally and then re-raises,
                # so "the runner returned" is not the commit signal --
                # the replaced output is. Fresh runs check existence
                # (both resets guarantee prior absence); resumes
                # compare a pre-run (mtime_ns, ino) snapshot, so an
                # exception that left the prior summary untouched (a
                # pure refusal) still restores.
                results_pre_identity: tuple[int, int] | None = None
                results_pre_unknown = False
                if resume and report_config is not None and report_config.output_format == "json":
                    try:
                        pre_stat = report_config.output_path.stat()
                    except FileNotFoundError:
                        pass
                    except OSError:
                        # Unstatable is not unchanged: a replaced
                        # output below still commits (never delete on
                        # unknown).
                        results_pre_unknown = True
                    else:
                        results_pre_identity = (pre_stat.st_mtime_ns, pre_stat.st_ino)
                try:
                    exit_code = run_isolated_pytest_units(
                        selection_plan.units,
                        pytest_args,
                        quiet_unit_display=_unit_display_quiet(verbose),
                        deselect_by_file=selection_plan.deselect_by_file,
                        baseline_fingerprint=selection_plan.baseline_fingerprint,
                        timeout=timeout,
                        state_file=state_file,
                        policy_file=policy_file,
                        report_config=report_config,
                        resume=resume,
                        stop_on_failure=stop_on_failure,
                        console=console,
                        granularity=runner_granularity,
                        max_crashes_per_file=max_crashes_per_file,
                        provenance=run_provenance,
                        recovery_config=recovery_config,
                        counters_barrier_plan=counters_barrier_plan,
                        **runner_kwargs,
                    )
                finally:
                    if report_config is not None and report_config.output_format == "json":
                        if not resume:
                            # HX1: the runner replaced the canonical
                            # summary, so the new manifest belongs.
                            # Text/JUnit runs replace nothing
                            # (restore); a missing output means the
                            # runner returned without reporting (its
                            # own fresh reset refused: restore too).
                            if report_config.output_path.exists():
                                selection_manifest_committed = True
                        else:
                            try:
                                post_stat = report_config.output_path.stat()
                            except OSError:
                                pass
                            else:
                                post_identity = (
                                    post_stat.st_mtime_ns,
                                    post_stat.st_ino,
                                )
                                if (
                                    results_pre_unknown
                                    or results_pre_identity is None
                                    or post_identity != results_pre_identity
                                ):
                                    selection_manifest_committed = True
                _fold_preflight_evidence(report_config, preflight_evidence_path, output, console)
                if report_config is not None and report_config.output_format == "json":
                    _stamp_completed_run(
                        results_path=report_config.output_path,
                        state_file=state_file,
                        clock=provenance_mod.RunClock(
                            started_at=run_wall_start,
                            mono_start=run_mono_start,
                            mode="resume" if resume else "fresh",
                            isolation=runner_granularity,
                            selection=run_selection,
                        ),
                        finished_at=provenance_mod.utc_now_z(),
                        mono_end=time.monotonic(),
                    )
                if output != "json":
                    _print_run_totals(state_file)
            except KeyboardInterrupt:
                # B6: the runner already killed and reaped the in-flight child;
                # its OS kill status must not surface. This arm sits inside
                # the isolated-modes branch (Q2-M4), so the state consult is
                # unconditional: on a fresh run the file holds current-run
                # completed units (reset at start, saved per unit), on resume
                # it folds prior findings too -- either way a provider finding
                # upgrades 2 to 1, matching the non-isolated path's
                # report-evidence precedence. Residual (R1-F5, B1-owned): the
                # in-flight unit's own partial report dies with its temp
                # JSONL, so only completed-unit findings upgrade; preserving
                # in-flight evidence on abort paths is B1's failure-path
                # preservation work, not this arm.
                console.print("[yellow]Interrupted[/yellow] -- run incomplete.")
                raise typer.Exit(code=_resume_exit_code(state_file, 2)) from None
            except StateFingerprintMismatchError as exc:
                # R4-2: the runner refused a foreign state AFTER this run's
                # preflight appended its scope: quarantine the scope so a
                # later valid resume never folds it. Exit 2 plainly (C7: a
                # foreign state must not upgrade the code) with no summary --
                # a pure refusal carries no current-run findings.
                # HX1: the manifest restore lives in the outer finally
                # (mutated-but-uncommitted), which covers this refusal
                # like every other exit between the write and the
                # commit -- and warns without masking, as here before.
                _quarantine_refused_evidence(
                    preflight_evidence_path,
                    preflight_evidence_pre_size,
                    preflight_evidence_pre_identity,
                    console,
                )
                console.print(f"[red]Error:[/red] {exc}")
                raise typer.Exit(code=2) from exc
            except (FileNotFoundError, ValueError, CounterPersistenceError) as exc:
                collection_refused = False
                if collection_phase:
                    collection_refused = _persist_collection_failure(
                        diagnostic=str(exc) or type(exc).__name__,
                        state_file=state_file,
                        report_config=report_config,
                        resume=resume,
                        provenance=run_provenance,
                        module=module,
                        console=console,
                        run_clock=provenance_mod.RunClock(
                            started_at=run_wall_start,
                            mono_start=run_mono_start,
                            mode="resume" if resume else "fresh",
                            isolation=isolation,
                            selection=run_selection,
                        ),
                        run_finished_at=provenance_mod.utc_now_z(),
                        run_mono_end=time.monotonic(),
                        # JX3: commit at summary save, before secondaries.
                        on_summary_saved=(
                            _commit_selection_manifest
                            if canonical_selection_path is not None
                            else None
                        ),
                    )
                    if (
                        not collection_refused
                        and report_config is not None
                        and report_config.output_format == "json"
                        and report_config.output_path.exists()
                    ):
                        # HX1: the failure report replaced the canonical
                        # summary (same commit rule as the runner path;
                        # a refused report lands separately, and a
                        # fresh run whose persist-reset refused wrote
                        # nothing, so the missing output restores).
                        selection_manifest_committed = True
                    if collection_refused:
                        if report_config is not None:
                            separate = _refused_results_path(report_config.output_path)
                            console.print(
                                "[yellow]Separate failure report:[/yellow] "
                                f"[bold]{separate}[/bold] (the requested output path "
                                "holds the other run's summary and was left in place)"
                            )
                        _quarantine_refused_evidence(
                            preflight_evidence_path,
                            preflight_evidence_pre_size,
                            preflight_evidence_pre_identity,
                            console,
                        )
                console.print(f"[red]Error:[/red] {exc}")
                collection_exit_code = 2
                if resume and not collection_refused:
                    collection_exit_code = _resume_exit_code(state_file, collection_exit_code)
                raise typer.Exit(code=collection_exit_code) from exc
            _warn_baseline_zero_match()
            raise typer.Exit(code=exit_code)

        # Literal targets at the pytest boundary (tier-1 F1): a raw
        # `@file` would expand as a response file and a `--`-smuggled
        # `-k` would re-parse as a flag. Byte-identical for legitimate
        # spellings (same wrap as every other pytest boundary).
        args = [*(literal_pytest_target(target) for target in target_args), *pytest_args]
        # Keep report-log evidence for every output mode. JSON moves this temp
        # file to the documented report.jsonl artifact; other modes clean it.
        results_path = Path(output_file or "pkcs11-check-results.json")
        if output == "json":
            results_path.parent.mkdir(parents=True, exist_ok=True)
        # C2: the guard was acquired once at startup (same paths as the
        # isolated layout for json, the xml for junit, none for rich);
        # nothing to acquire here.
        jsonl_fd, jsonl_raw = tempfile.mkstemp(
            prefix="pkcs11-check-jsonl-",
            suffix=".jsonl",
            dir=str(results_path.parent) if output == "json" else None,
        )
        jsonl_path = Path(jsonl_raw)
        os.close(jsonl_fd)
        jsonl_fd = None
        # Explicit --report-log CLI arg (same two-arg spelling as the isolated
        # path): pytest-reportlog reads config.option.report_log eagerly in its
        # own pytest_configure, which on the observed/default installation runs
        # before ours (entry-point discovery order + pluggy LIFO hook
        # execution), so a late injection would miss the writer there.
        # Orthogonal to junit/rich modes.
        args.extend(["--report-log", str(jsonl_path)])
        # In-process none path (fw#73): the session record reads this directly.
        # Restored with the other run-scoped keys in restore_caller_environment.
        # The run id was seeded once before preflight (shared with the census).
        os.environ[ISOLATION_ENV] = "none"
        # C1: the in-process session runs disengaged (rc1 shape). Durability
        # sidecars would have no collecting parent -- a segfault kills the
        # CLI itself -- so the engagement keys go before pytest.main. The
        # census already ran engaged above; its evidence splices in below.
        # RUN_ID/ISOLATION stay for session attribution.
        os.environ.pop(COUNTERS_DIR_ENV, None)
        os.environ.pop(PREFLIGHT_EVIDENCE_ENV, None)
        if disabled_nodeids:
            deselect_path = write_deselect_file(disabled_nodeids)
            os.environ["PKCS11_CHECK_DESELECT_FILE"] = str(deselect_path)
            # H-7 loud deselected-count reporting (non-isolated path: every
            # baseline nodeid rides one deselect file; nothing pre-excluded).
            console.print(
                "[yellow]"
                + format_disabled_baseline_banner(
                    nodeid_count=len(disabled_nodeids),
                    excluded_units=0,
                    per_file_deselected=len(disabled_nodeids),
                    fingerprint=baseline_fingerprint,
                )
                + "[/yellow]"
            )
        exit_code = pytest.main(args)
        restore_caller_environment()
        if deselect_path is not None:
            with suppress(Exception):
                deselect_path.unlink(missing_ok=True)
        assert jsonl_path is not None
        if preflight_evidence_path is not None:
            try:
                splice_preflight_evidence(jsonl_path, preflight_evidence_path)
            except OSError as exc:
                console.print(
                    f"[yellow]Warning:[/yellow] preflight counter evidence not folded: {exc}"
                )
        completion_verified = _ensure_nonisolated_completion_record(
            jsonl_path,
            returncode=int(exit_code),
            stdout="",
            stderr="",
        )
        assembled_payload: dict[str, Any] | None = None
        # Bound with none_scan in the non-json arm below; the use sites guard
        # on none_scan/assembled_payload, and the assert pins the correlation
        # so a future branch edit fails loud instead of NameError.
        detail: dict[str, Any] | None = None
        none_scan: (
            tuple[
                dict[str, dict[str, int]],
                dict[str, list[dict[str, Any]]],
                SessionCompletionTracker,
            ]
            | None
        ) = None
        if output == "json" and jsonl_path is not None:
            assembled_payload = _assemble_json_artifacts_from_jsonl(
                jsonl_path,
                output_file,
                run_provenance,
                returncode=int(exit_code),
                completion_verified=completion_verified,
                run_clock=provenance_mod.RunClock(
                    started_at=run_wall_start,
                    mono_start=run_mono_start,
                    mode="fresh",
                    isolation="none",
                    selection=run_selection,
                ),
                run_finished_at=provenance_mod.utc_now_z(),
                run_mono_end=time.monotonic(),
                junit_path=Path(junit_file) if junit_file is not None else None,
                # KX1: drop the stale sidecar at summary save, before
                # the quality.json/JUnit secondaries can fail.
                on_summary_saved=_on_summary_saved,
            )
            # HX1: the assembly replaced the canonical summary -- the new
            # manifest belongs (non-JSON none-paths restore in the finally).
            selection_manifest_committed = True
            # JX1: the replacement summary is durable -- drop the stale
            # sidecar now (fresh manifest-less none+JSON only, inside).
            _drop_none_stale_sidecar(
                output_file,
                isolation=isolation,
                output=output,
                canonical_selection_path=canonical_selection_path,
                console=console,
            )
        elif jsonl_path is not None:
            detail, file_counts, markers_by_target, completion = _scan_none_report_records(
                jsonl_path
            )
            none_scan = (file_counts, markers_by_target, completion)
            jsonl_path.unlink(missing_ok=True)
            if not completion_verified and output == "rich":
                console.print(
                    f"[red]INCOMPLETE[/red] non-isolated pytest run: report log completion "
                    f"could not be verified for raw exit code {exit_code}"
                )
            if not completion_verified and output == "junit":
                report_target = "<non-isolated>"
                report_detail = detail or {"counts": {}, "tests": []}
                counts = report_detail.get("counts", {})
                if isinstance(counts, Mapping) and counts.get("timeout", 0) > 0:
                    report_status = "timeout"
                elif isinstance(counts, Mapping) and counts.get("crashed", 0) > 0:
                    report_status = "crashed"
                elif isinstance(counts, Mapping) and counts.get("failed", 0) > 0:
                    report_status = "failed"
                else:
                    report_status = "passed"
                report_state = FileRunState(
                    units=[report_target],
                    fingerprint="",
                    results=[
                        FileRunResult(
                            target=report_target,
                            status=report_status,
                            returncode=int(exit_code),
                            duration_s=0.0,
                            completion_verified=False,
                        )
                    ],
                )
                write_isolated_junit_report(
                    Path(output_file or "pkcs11-check-results.xml"),
                    report_state,
                    per_unit_details={report_target: report_detail},
                )
        raw_exit_code = int(exit_code)
        public_exit_code = raw_exit_code if raw_exit_code in {0, 1} else 1
        if raw_exit_code in {2, 3, 4, 5}:
            public_exit_code = 2
        if raw_exit_code in {0, 1, 5} and not completion_verified:
            public_exit_code = 1
        # Task 3: a run must not exit 0 while reporting incomplete. The JSON
        # branch reads its assembled summary; rich/junit assemble the same
        # units in memory (identical grouping, no write).
        none_incomplete = False
        if assembled_payload is not None:
            summary = assembled_payload.get("summary")
            none_incomplete = bool(
                isinstance(summary, Mapping) and summary.get("incomplete", False)
            )
        elif none_scan is not None and raw_exit_code in {0, 1, 2, 3, 4}:
            file_counts, markers_by_target, completion = none_scan
            assert detail is not None
            _, none_summary = _assemble_none_units(
                detail,
                file_counts=file_counts,
                markers_by_target=markers_by_target,
                completion=completion,
            )
            none_incomplete = bool(none_summary.get("incomplete", False))
        if public_exit_code == 0 and none_incomplete:
            public_exit_code = 1
            if output == "rich":
                console.print(
                    "[red]INCOMPLETE[/red] non-isolated pytest run: reported units are incomplete"
                )
        if raw_exit_code in {2, 3, 4}:
            summary = assembled_payload.get("summary") if assembled_payload is not None else None
            provider_finding = isinstance(summary, Mapping) and any(
                int(summary.get(key, 0) or 0) > 0 for key in ("failed", "crashed", "timeout")
            )
            if assembled_payload is None:
                counts = detail.get("counts") if isinstance(detail, Mapping) else None
                provider_finding = isinstance(counts, Mapping) and any(
                    int(counts.get(key, 0) or 0) > 0 for key in ("failed", "crashed", "timeout")
                )
            if provider_finding:
                public_exit_code = 1
        raise typer.Exit(code=public_exit_code)
    finally:
        if (
            canonical_selection_path is not None
            and selection_manifest_mutated
            and not selection_manifest_committed
        ):
            # HX1: every exit between the manifest write and the
            # results.json commit lands here -- preflight/login
            # interrupts and failures, collection errors, empty
            # selections, runner errors and refusals -- restoring the
            # prior bytes (or absence after a fresh reset) so a
            # replaced manifest never sits beside preserved results.
            _restore_prior_canonical_selection(
                canonical_selection_path, prior_canonical_selection, console
            )
        cleanup_owned_resources()
