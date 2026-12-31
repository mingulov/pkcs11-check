"""pkcs11-check test command - run PKCS#11 test suite."""

from __future__ import annotations

import itertools
import json
import logging
import os
import shlex
import shutil
import stat
import sys
import tempfile
import time
import tomllib
import uuid
from collections import Counter
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping, Sequence
from contextlib import ExitStack, contextmanager, suppress
from dataclasses import replace as _dataclass_replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Any, Literal, cast

import pytest
import typer
from pydantic import SecretStr
from rich.console import Console
from rich.markup import escape
from rich.table import Table

from pkcs11_check import provenance as provenance_mod
from pkcs11_check.cli import _second_token, _supervise
from pkcs11_check.cli._choices import (
    InterfaceChoice,
    ReportChoice,
    absolute_path,
    slow_selection_conflict,
)
from pkcs11_check.cli._expected import Review, request_review
from pkcs11_check.cli._first_failure import NoteTests, StopAtFirstFailure, stopped_text
from pkcs11_check.cli._resume import as_saved, choice_of_run, why_not_the_saved_run
from pkcs11_check.cli._second_token import SecondToken
from pkcs11_check.cli._selection import (
    _TESTCASES_DIR,
    _build_list_selection_args,
    _opt_arg,
    effective_keyword,
    follow_moved_targets,
    may_use_so_pin,
    mistake_in_the_choice,
    print_unresolved_moves,
    pytest_filter_args,
)
from pkcs11_check.cli._selection import (
    _combine_marker as _combine_marker,
)
from pkcs11_check.cli._target_options import URI_HELP, canonical_uri
from pkcs11_check.cli._worker_targets import (
    LOGIN_REFUSALS,
    PreparedTarget,
    Recheck,
    WorkerSet,
    open_worker_set,
)
from pkcs11_check.config import TOML_FILENAME, ConfigurationError, P11TestConfig
from pkcs11_check.config_layers import (
    TEST_LAYER_TRUTH,
    find_ignored_settings,
    find_unknown_variables,
    is_dead_config_key,
    load_config,
    read_toml_settings,
    resolve_config_rows,
)
from pkcs11_check.core import changed_pins, device_gone, metadata_probe, process_log
from pkcs11_check.core._counters_durability import (
    COUNTERS_DIR_ENV,
    CountersBarrierPlan,
    counters_run_dir_for_state,
    ensure_layout,
    prepare_resume,
    sweep_orphans,
    unseal,
)
from pkcs11_check.core._file_replace import UNENCODABLE, replace_when_free, write_whole_text
from pkcs11_check.core._jsonl_extract import (
    _assemble_none_units,
    _scan_none_report_records,
)
from pkcs11_check.core._report_records import (
    _build_per_unit_details_from_record_sources,
    _seed_missing_report_record_caches_from_jsonl,
    _write_report_jsonl_from_record_sources,
)
from pkcs11_check.core._report_rollback import (
    PriorShardRollback,
)
from pkcs11_check.core._report_rollback import (
    _strict_created_target as _strict_created_target,
)
from pkcs11_check.core._run_guard import (
    RunArtifactsLockedError,
    guard_path_for,
    run_artifact_guard,
)
from pkcs11_check.core._run_state import state_derived_sibling_paths
from pkcs11_check.core._run_units import (
    _counters_line,
    _failed_test_lines,
    _nodeid_spellings,
    _reports_line,
    time_limit_lines,
)
from pkcs11_check.core._secrets import Secret, hide_pins, secret_values
from pkcs11_check.core._unit_details import _LOGICAL_TEST_OUTCOMES, one_result_per_test
from pkcs11_check.core._unit_discovery import files_with_tests
from pkcs11_check.core._unit_tests import restore_deaths
from pkcs11_check.core.call_counters import (
    ISOLATION_ENV,
    RUN_ID_ENV,
    CounterPersistenceError,
)
from pkcs11_check.core.characterization.profile_auth import (
    native_profile_user,
    native_profile_user_args,
)
from pkcs11_check.core.characterization.profile_selection import native_profile_pytest_root_args
from pkcs11_check.core.child_progress import (
    PROGRESS_ENV,
    is_started_test,
    module_was_loaded,
    progress_file_for,
    running_test,
    settle,
    take_stderr,
    timeout_exit_was_due,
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
from pkcs11_check.core.crash_codes import (
    crash_detail_name,
    death_text,
    is_crash_returncode,
    is_external_kill,
    note_on_end,
)
from pkcs11_check.core.device_gone import DEVICE_GONE_ENV
from pkcs11_check.core.disabled_baseline import (
    build_disabled_baseline_block,
    disabled_content_digest,
    format_disabled_baseline_banner,
    format_disabled_baseline_zero_match_warning,
    resolve_disabled_nodeids,
)
from pkcs11_check.core.doctor_probe import (
    TOKEN_NOT_INITIALIZED,
    LoginProbe,
    run_login_probe_subprocess,
)
from pkcs11_check.core.file_runner import (
    _OUTPUT_SIDECAR_NAMES,
    _TIMEOUT_RETURN_CODE,
    FileRunResult,
    FileRunState,
    IsolatedReportConfig,
    PublicationError,
    StateFingerprintMismatchError,
    _collection_failure_reporting_copy,
    _empty_counts,
    _identify_crash_culprit,
    _is_foreign_state,
    _is_owned_counters_dir,
    _is_report_file,
    _merge_special_entries_into_detail,
    _module_terminated_process,
    _print_lines,
    _reset_fresh_run_artifacts,
    _resume_exit_code,
    _run_artifact_guard_paths,
    announce_provisioning,
    announce_run_limits,
    append_junit_error_case,
    append_junit_incomplete_case,
    append_junit_run_limits,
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
    units_remaining_for_resume,
    validate_subprocess_per_test_expansion,
    write_isolated_json_report,
    write_isolated_junit_report,
    write_isolated_report,
    write_junit_from_results_payload,
    write_quality_json_report,
)
from pkcs11_check.core.moved_tests import MovedTestsError
from pkcs11_check.core.never_called import announce_never_called, set_whole_suite
from pkcs11_check.core.nodeids import normalize_nodeid, pytest_target_args
from pkcs11_check.core.preflight import (
    FIRST_LOOK_SECONDS,
    PREFLIGHT_EVIDENCE_ENV,
    PREFLIGHT_UNIT,
    WORKER_CHECK_UNIT,
    CapabilityManifest,
    PreflightCounters,
    asking_for_token_flags,
    preflight_evidence_path_for_state,
    run_preflight_subprocess,
)
from pkcs11_check.core.process_observation import (
    SUBPROCESS_ABRUPT_EXIT_MARKER,
    build_process_observation,
)
from pkcs11_check.core.profile_budget import is_profile_run
from pkcs11_check.core.recovery import build_recovery_config
from pkcs11_check.core.report_log import (
    REPORT_TYPE_KEY,
    SessionCompletionTracker,
    iter_report_log_records,
)
from pkcs11_check.core.request_history import describe_changes, settle_log
from pkcs11_check.core.run_metrics import only_a_time_limit_is_open
from pkcs11_check.core.target_binding import encode_binding
from pkcs11_check.core.test_selection import (
    CaseSelection,
    DisabledSelectionPlan,
    _resolve_candidate_file,
    all_matched_items_disabled,
    build_disabled_selection_plan,
    get_testcases_root,
    load_case_selection,
    load_disabled_baseline,
    write_deselect_file,
)
from pkcs11_check.core.time_factor import IN_PLANNED_SHARDS, stretched, use_time_factor
from pkcs11_check.core.time_factor import MOST as MOST_TIME_FACTOR
from pkcs11_check.core.worker_config import WorkerConfigError, WorkerTarget, read_worker_config
from pkcs11_check.plugin import baseline_deselected_count, reset_baseline_deselect_stats
from pkcs11_check.raw import forbidden_pages, red_zones
from pkcs11_check.raw.bootstrap import TARGET_BINDING_ENV
from pkcs11_check.raw.types_std import (
    CKF_LOGIN_REQUIRED,
    CKF_PROTECTED_AUTHENTICATION_PATH,
    CKF_TOKEN_INITIALIZED,
)
from pkcs11_check.raw.without_login import AT_READER as NO_PIN_AT_READER
from pkcs11_check.raw.without_login import REASON as NO_PIN_REASON
from pkcs11_check.refused_cleanups import end_of_run_lines, saved_in
from pkcs11_check.testcases.data import SOURCES_TOML, resolve_data_dir

console = Console(stderr=True)
# A log keeps each name in one line, so that it can be searched and copied.
console.soft_wrap = not console.file.isatty()

_CI_RECEIPT_WRITE_ENV = "PKCS11_CHECK_CI_RECEIPT_WRITE"
_CI_RECEIPT_EXPECT_ENV = "PKCS11_CHECK_CI_RECEIPT"
_CI_MODE_ENV = "PKCS11_CHECK_CI_MODE"


def _ci_target_receipt(module: Path, manifest: CapabilityManifest, target_binding: str) -> None:
    """Write or verify the private target receipt used by a CI profile phase."""
    payload = {
        "module": str(module.resolve()),
        "slot": manifest.slot_index,
        "selected_slot_id": manifest.selected_slot_id,
        "target_identity": manifest.target_identity,
        "target_binding": target_binding,
    }
    expected_path = os.environ.get(_CI_RECEIPT_EXPECT_ENV)
    if expected_path:
        try:
            expected = json.loads(Path(expected_path).read_text(encoding="utf-8"))
        except (OSError, ValueError, TypeError) as exc:
            raise ValueError("CI target receipt is unavailable or invalid") from exc
        if not isinstance(expected, dict) or any(
            expected.get(key) != value for key, value in payload.items()
        ):
            raise ValueError("CI profile target differs from the target confirmed by the test run")
    write_path = os.environ.get(_CI_RECEIPT_WRITE_ENV)
    if write_path:
        destination = Path(write_path)
        destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        destination.write_text(json.dumps(payload, sort_keys=True) + "\n", encoding="utf-8")


def _preflight_timeout_seconds(test_timeout: int) -> int:
    """The first look asks about every mechanism, so a slow module needs a long limit here too."""
    return max(stretched(10), test_timeout)


def _login_timeout_seconds(test_timeout: int) -> int:
    return max(stretched(10), min(test_timeout, stretched(60)))


def _print_none_baseline_actual(fingerprint: str, disabled_nodeids: set[str]) -> None:
    """Publish the non-isolated run's actual baseline removals (S44).

    The hook's own observation: how many collected items it deselected for
    the baseline -- never global pytest deselections (-k, markers, other
    plugins), never input size. A stale baseline says zero matches; a run
    whose collection never completed says unknown, not zero.
    """
    actual = baseline_deselected_count()
    if actual is None:
        console.print(
            "[yellow]"
            f"Disabled baseline [{fingerprint[:12]}]: "
            f"{len(disabled_nodeids)} nodeids, removals unknown "
            "(collection did not complete)" + "[/yellow]"
        )
        return
    console.print(
        "[yellow]"
        + format_disabled_baseline_banner(
            nodeid_count=len(disabled_nodeids),
            excluded_units=0,
            per_file_deselected=actual,
            fingerprint=fingerprint,
        )
        + "[/yellow]"
    )


#: Settings of a run as a whole: only the option counts, or its value from another layer.
_RUN_SETTINGS = frozenset(
    {
        "isolation",
        "resume",
        "stop_on_failure",
        "state_file",
        "policy_file",
        "max_crashes_per_file",
        "time_factor",
    }
)


def _is_on_the_command_line(ctx: typer.Context | None, name: str) -> bool:
    source = None if ctx is None else ctx.get_parameter_source(name)
    return source is not None and source.name == "COMMANDLINE"


def _where_set(ctx: typer.Context | None, name: str) -> str:
    """How the user knows the setting ``name`` that is in the way: by the place it is set."""
    variable = f"P11TEST_{name.upper()}"
    if _is_on_the_command_line(ctx, name):
        return f"--{name.replace('_', '-')}"
    if any(each.upper() == variable for each in os.environ):
        return variable
    return f"{name} in {TOML_FILENAME}"


def _given_settings(ctx: typer.Context | None, **options: Any) -> dict[str, Any]:
    """The options that win over the environment and the TOML file.

    The test processes get an option only if it differs from its default, so for most
    of them an option with its default value counts as not given.
    """
    default = {truth.key: truth.cli_default for truth in TEST_LAYER_TRUTH}
    return {
        name: value
        for name, value in options.items()
        if name in ("slot", "interface")
        or (_is_on_the_command_line(ctx, name) if name in _RUN_SETTINGS else value != default[name])
    }


def _pytest_is_told_destructive() -> bool:
    """Whether each test process gets the option for destructive tests from the environment."""
    try:
        return "--p11-destructive" in shlex.split(os.environ.get("PYTEST_ADDOPTS", ""))
    except ValueError:
        return False  # pytest says what is wrong with it


def _recovery_command(ctx: typer.Context | None, mode: str, command: str | None) -> str | None:
    """Check both recovery options before the run; return the command that applies."""
    if mode == "off" and command and _is_on_the_command_line(ctx, "recover_mode"):
        if _is_on_the_command_line(ctx, "recover_cmd"):
            raise ConfigurationError("--recover-cmd cannot be used with --recover-mode off")
        return None  # switched off for this run; the command is from the environment
    try:
        shlex.split(command or "")
    except ValueError as exc:
        raise ConfigurationError(f"{_where_set(ctx, 'recover_cmd')}: {exc}") from None
    try:
        build_recovery_config(mode=mode, recover_cmd=command)
    except ValueError as exc:
        raise ConfigurationError(str(exc)) from None
    return command


#: What the run did not do, for its last lines.
_said_at_the_end: list[str] = []


def _check_disabled_file(path: Path | None) -> None:
    """Refuse a list of disabled tests that cannot be used before any module is loaded."""
    try:
        load_disabled_baseline(path)
    except OSError as exc:
        raise ConfigurationError(str(exc)) from None


def _check_report_files(
    ctx: typer.Context | None, output: str, output_file: str | None, junit_file: str | None
) -> None:
    """Refuse a report file that nothing can write: the run would end without a report."""
    kind = "xml" if output == "junit" else "json"
    results = output_file or f"pkcs11-check-results.{kind}"
    for option, name in (
        ("--output-file", results if output != "rich" else output_file),
        ("--junit-file", junit_file),
    ):
        if name and Path(name).is_dir():
            raise ConfigurationError(f"{option}: this is a folder, not a file: {name}")
    if output != "rich" or not output_file:
        return
    text = "--output-file needs a kind of report: add --output json or --output junit"
    set_elsewhere = "output" in read_toml_settings() or any(
        name.upper() == "P11TEST_OUTPUT" for name in os.environ
    )
    if set_elsewhere and not _is_on_the_command_line(ctx, "output"):
        text += f" ({_where_set(ctx, 'output')} has no effect)"
    raise ConfigurationError(text)


def _keep_inputs(
    outputs: Mapping[str, str | Path | None], inputs: Iterable[tuple[str, str | Path | None]]
) -> None:
    """Refuse an output with the name of a file that the run reads: that file would be lost."""
    read = [(name, Path(each)) for name, each in inputs if each]
    for option, output in outputs.items():
        for name, path in read:
            if output and _same_file(Path(output), path):
                raise ConfigurationError(f"{option} would overwrite {name}, which is {path}")


def _say_if_reads_are_not_seen(watch_memory: bool) -> dict[str, str]:
    """At the end of the run: this system cannot do what the setting asks for.

    The return value is for the results. It is empty if all of the memory was watched.
    """
    if not watch_memory:
        return {"memory_watch": "off"}
    if why := forbidden_pages.why_not():
        _said_at_the_end.append(f"{red_zones.NOT_WATCHED}: {why}. Writes next to an output were.")
        return {"memory_watch": "writes"}
    return {}


def _announce_missing_pin(token_flags: int | None) -> bool:
    """Say once, before the run, that the token needs a login and there is no PIN for one.

    ``token_flags`` are asked for only without a PIN. Returns whether they say that the
    token is not initialized, which a module may also forget to deny.
    """
    if token_flags is None:
        return False
    if not token_flags & CKF_TOKEN_INITIALIZED:
        return True
    if token_flags & CKF_LOGIN_REQUIRED and token_flags & CKF_PROTECTED_AUTHENTICATION_PATH:
        _said_at_the_end.append(f"{NO_PIN_AT_READER} The tests that need a login did not run.")
    elif token_flags & CKF_LOGIN_REQUIRED:
        console.print(
            f"[yellow]Note:[/yellow] {NO_PIN_REASON}. Tests that need a login are skipped; "
            "set P11TEST_PIN or give --pin to run them.",
            soft_wrap=True,
        )
    return False


def _so_pin_check(
    so_pin: str | None, targets: Iterable[str], *, destructive: bool
) -> dict[str, Any]:
    """The option for the login probe that tries the SO PIN once, if a test may log in with it.

    Otherwise each test file would try a wrong one, and a locked SO PIN is often final. Only
    destructive tests log in with it, so any other run goes on without a look at it.
    """
    if so_pin and destructive and may_use_so_pin(targets):
        return {"so_pin": so_pin.encode("utf-8", "surrogateescape")}
    return {}


def _files_to_run(targets: Sequence[str], state_file: Path, *, resume: bool) -> Sequence[str]:
    """The test files of a run, for a resumed one those that it did not finish.

    The state of another run does not matter here: it is refused before the first test.
    """
    state = load_run_state(state_file) if resume else None
    if state is not None and state.units:
        return units_remaining_for_resume(state.units, state)
    return targets or [_TESTCASES_DIR]


def _so_pin_check_of_worker(first: Mapping[str, Any]) -> dict[str, Any]:
    """The same option as for the ``first`` worker, with the SO PIN of the current one."""
    own = os.environ.get("P11TEST_SO_PIN", "").encode("utf-8", "surrogateescape")
    return {name: own for name in first}


def _say_how_it_ended(died: str | None) -> None:
    """Tell of a module that died when a process of ours closed it, before the tests run."""
    if died is not None:
        console.print(f"[yellow]Note:[/yellow] {escape(note_on_end(died))}.", soft_wrap=True)


def _say_how_workers_ended(workers: WorkerSet | None) -> None:
    for name, died in workers.endings() if workers is not None else ():
        text = f"worker {name}: {note_on_end(died)}."
        console.print(f"[yellow]Note:[/yellow] {escape(text)}", soft_wrap=True)


def _login_refusal(probe: LoginProbe, slot: int) -> str | None:
    """Why no test could log in, so that none of them has to try the PIN again."""
    of_so = probe.status.startswith("so_")
    what, status = "SO PIN" if of_so else "PIN", probe.status.removeprefix("so_")
    said = f" ({probe.detail})" if probe.detail else ""
    if status == "pin_incorrect":
        next_step = "check --so-pin or P11TEST_SO_PIN" if of_so else "run `pkcs11-check doctor`"
        return f"{what} incorrect for slot {slot}{said} — {next_step}"
    if status == "pin_locked":
        next_step = "unlock the token first"
        if of_so:
            next_step += ", or remove --so-pin or P11TEST_SO_PIN to run the tests without it"
        why = said or " (too many wrong tries)"
        return f"{what} locked for slot {slot}{why} — {next_step}"
    if status == "pin_unusable":
        return f"{what} for slot {slot}: {probe.detail}"
    if probe.status == "token_not_recognized":
        return f"token in slot {slot}: {TOKEN_NOT_INITIALIZED}"
    return None


def _merged(option: str | None, setting: SecretStr | None) -> str | None:
    """A PIN of a run: ``option`` may have been replaced since the settings were read."""
    if option is not None or setting is None:
        return option
    return setting.get_secret_value()


def _warn_unused_settings(worker_set: WorkerSet | None) -> None:
    """Say which settings have no effect, so that nobody relies on them (H-10)."""
    targets = () if worker_set is None else (*worker_set.targets, *worker_set.unused)
    of_workers = {name for target in targets for name in (*target.env, *target.pin_variables)}
    for text in (
        *find_ignored_settings(env=os.environ, toml=read_toml_settings()),
        *find_unknown_variables(os.environ, of_workers),
    ):
        console.print(f"[yellow]Warning:[/yellow] {escape(text)}", soft_wrap=True)


def _print_show_config(
    cli_values: dict[str, Any], explicit: Collection[str], *, hidden: Collection[str] = ()
) -> None:
    """Print effective value + source per config key (H-10, ``--show-config``).

    Goes to stdout (the deliverable), unlike the stderr diagnostics console.
    Secrets render as set/unset, never values. ``hidden`` are the keys that do not count here.
    """
    rows = resolve_config_rows(
        cli_values=cli_values,
        env=os.environ,
        toml=read_toml_settings(),
        explicit=explicit,
    )
    table = Table(show_header=True)
    table.add_column("Setting", style="cyan")
    table.add_column("Effective value")
    table.add_column("Source")
    for row in rows:
        # U13: dead keys live in docs/configuration.md, not in this table.
        # N3: keyed on deadness, never on the value text.
        if is_dead_config_key(row.key) or row.key in hidden:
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
        # Not the version that the module gave: some give a 3.x table and no C_GetInterface.
        interface = getattr(manifest, "requested_interface", None) or "auto"
        if not isinstance(interface, str):
            interface = "auto"
        slot = getattr(manifest, "slot_index", None)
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
                slot=slot if isinstance(slot, int) else None,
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
    if result.died_at_end is not None and getattr(manifest, "died_at_end", None) is None:
        on_warning(note_on_end(result.died_at_end))
    if result.died_later is not None:
        on_warning(f"module metadata child {result.died_later}; slot and token facts omitted")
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
    elif result.status == "error" and (
        result.reason not in _CENSUS_OWNED_METADATA_REASONS
        or getattr(manifest, "interface_version", None) is not None  # the census loaded it
    ):
        # Harness-integrity errors (traceback exit, exit without output,
        # unusable output, counter-persistence failure): no other component
        # reports them, so silence would lose the diagnostic (CX7a).
        on_warning(
            f"{result.error or 'module metadata child failed'}; module-reported provenance omitted"
        )
    # Census-owned load failures stay silent: the census already
    # characterizes module health; a second report would double-count it.
    return None


def _unusable_state_reason(state_file: Path) -> str | None:
    """Why ``--resume`` cannot use this state file, or None (also when there is none)."""
    if not state_file.exists():
        return None
    try:
        load_run_state(state_file, look_only=True)  # another run may be using it
        raw = json.loads(state_file.read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError, AttributeError, RecursionError) as exc:
        return f"cannot be read ({exc.__class__.__name__})"
    if "units" not in raw and "results" not in raw:
        return "holds no run"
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
            mechanism_info=getattr(manifest, "mechanism_info", None),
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
    blank (no report was written, or the census never engaged). Returns
    0 when the evidence cannot be read; raises ``OSError`` on JSONL
    write failure -- the caller warns, never fails the run.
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
    write_whole_text(results_path, json.dumps(results, indent=2, ensure_ascii=False) + "\n")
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
    ``backends = {}``: the learned promotions silently gone), and
    the report log, which the comparison and the profile are made
    from. The remaining output-dir aliases stay legal:
    coverage/provisioning/selection keep their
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
        quality: list[tuple[Path, str]] = [
            (results_path.parent / name, label)
            for name, label in (
                ("quality.json", "quality.json"),
                (process_log.FILE_NAME, process_log.FILE_NAME),
                ("report.jsonl", "report log"),
            )
        ]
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
            process_log.FILE_NAME,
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
                replace_when_free(tmp_path, canonical_path)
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
        replace_when_free(tmp_path, canonical_path)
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
    rollback: PriorShardRollback | None = None,
    reason: str | None = None,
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
    report. ``rollback`` is the caller's arm snapshot (stream +
    summary, taken before retention); a helper/second-write fault
    restores it and re-raises raw. Direct callers without a handle get
    a summary-only self-snapshot on the canonical path.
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
        stderr=reason or "",
        # A stated reason means no unit ran: the report shows it with the exit code.
        completion_verified=reason is None,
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
        restore_deaths(report_state, details)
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
    # 039: the manifest/login callers snapshot (stream + summary) before
    # retention and pass the handle; direct/unit callers get a
    # summary-only self-snapshot (no caller handle on the canonical
    # path -- the refused path never snapshots, ER1).
    _own_snapshot = (
        PriorShardRollback(
            [(results_path, "summary")],
            on_warning=lambda message: console.print(f"[yellow]Warning:[/yellow] {message}"),
        )
        if rollback is None and refused_tail is None
        else None
    )
    _rollback_handle = rollback if rollback is not None else _own_snapshot
    try:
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
        write_whole_text(results_path, json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
    except Exception:  # noqa: BLE001  # 039: ANY-fault transaction, rollback+reraise
        # MX3 parity: a helper/second-write fault restores the arm
        # snapshot, then the ORIGINAL fault re-raises (early keeps raw
        # raises -- no wrap here).
        if _rollback_handle is not None:
            _rollback_handle.rollback()
        raise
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
    keyword = effective_keyword(match=match, category=category)
    if keyword:
        selection["keyword"] = keyword
    if targets:
        selection["targets"] = list(targets)
    selection["slot_index"] = slot
    return selection


def _say_if_whole_suite(
    run_selection: Mapping[str, Any], case_selection: object, *, shard: bool = False
) -> None:
    """Only a run of every test case can say that no test called a mechanism."""
    chosen = {"marker", "keyword", "targets"} & run_selection.keys()
    set_whole_suite(not chosen and case_selection is None and not shard)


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
    review: Review | None = None,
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
        if review is not None:
            review.attach(payload, results_path.with_name("report.jsonl"))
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
                handle = os.fdopen(fd, "w", encoding="utf-8", errors=UNENCODABLE)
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
            replace_when_free(tmp_path, results_path)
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
        if review is not None and not stamped:
            review.block = None  # The proposed policy output was never published.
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
    profile_disposable_receipt: Path | None = None,
) -> list[str]:
    args: list[str] = []
    if profile_disposable_receipt is not None:
        args.extend(_opt_arg("--p11-profile-disposable-receipt", str(profile_disposable_receipt)))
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

    args.extend(pytest_filter_args(marker=marker, match=match, category=category))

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
    running: str | None = None
    has_harness_error = finalize_refused = False
    for record in iter_report_log_records(report_path, on_invalid=completion.invalidate):
        completion.observe(record)
        report_type = record.get("$report_type")
        running = running or running_test([record])
        if report_type == "HarnessError":
            has_harness_error = True
        elif report_type == "TeardownFinalize":
            finalize_refused = record.get("outcome") not in (None, "ok")
        elif first_target is None and report_type in {"TestReport", "CollectReport"}:
            nodeid = record.get("nodeid")
            if isinstance(nodeid, str) and nodeid:
                first_target = nodeid.split("::", 1)[0]
    verified = (
        returncode in {0, 1, 5}
        and completion.complete
        and completion.starts == 1
        and completion.finishes == 1
        # A refused final C_Finalize has its own record and changes the exit code to 1.
        and (
            completion.single_exitstatus == returncode
            or (finalize_refused and (returncode, completion.single_exitstatus) == (1, 0))
        )
    )
    if verified:
        return True

    if not has_harness_error:
        target = running or first_target or "<harness>"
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
    # 039: snapshot the publication set (stream + summary) BEFORE the
    # ensure loop touches the public stream. After the fresh reset +
    # foreign gate (above); none on the refused path (ER1/CR1/CR2 --
    # the separate report never overwrites canonical bytes).
    _collection_pairs: list[tuple[Path, str]] = []
    if not prior_refused and report_config is not None:
        if jsonl_path is not None:
            _collection_pairs.append((jsonl_path, "stream"))
        _collection_pairs.append((report_config.output_path, "summary"))
    _collection_prior = (
        PriorShardRollback(
            _collection_pairs,
            on_warning=lambda message: console.print(f"[yellow]Warning:[/yellow] {message}"),
        )
        if _collection_pairs
        else None
    )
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
            data_used={},  # none of the other run's data is in these results
            run_ids=[],
            versions_used=[],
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
    # Assigned in the JSON branch below; initialized for the
    # post-try secondary block (mypy definite-assignment).
    payload: dict[str, Any] = {}
    try:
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
                provenance_record=provenance_mod.provenance_report(
                    framework, reporting_state.versions_used, reporting_state.run_ids
                )
                if (framework := provenance.get("framework"))
                else None,
            )
        details = _build_per_unit_details_from_record_sources(
            state_file,
            units=list(reporting_state.units),
            inline_records_by_unit=inline_records_by_unit,
            # Refused (R5-F5): the foreign cache shards are not ours to read
            # (nor to delete); the separate report renders inline records only.
            consult_cache=not prior_refused,
        )
        if not prior_refused:
            restore_deaths(reporting_state, details)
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
                # Contract: callbacks must not raise -- a raising
                # callback would roll back an already-signaled commit
                # (today's callbacks are infallible flag-setters).
                on_summary_saved()
        else:
            write_isolated_report(
                _dataclass_replace(report_config, output_path=output_path)
                if prior_refused
                else report_config,
                reporting_state,
                per_unit_details=details,
            )
    except Exception:  # noqa: BLE001  # 039: ANY-fault transaction, rollback+reraise
        # MX3 parity: a publication fault (seed/rewrite/summary)
        # restores the pre-ensure bytes, then the ORIGINAL fault
        # re-raises (collection keeps raw raises -- no wrap here).
        if _collection_prior is not None:
            _collection_prior.rollback()
        raise
    if report_config.output_format == "json":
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
    return prior_refused


def _where_the_results_are(
    state_file: Path, report_config: IsolatedReportConfig | None, *, resumable: bool
) -> str:
    """What to tell a user whose run stopped at an error of the operating system."""
    from pkcs11_check.core._report_records import _report_record_cache_dir

    records = _report_record_cache_dir(state_file)
    reports = "" if report_config is None else f" ({report_config.output_path})"
    text = (
        f"The reports of this run{reports} are missing or not complete. The results of the "
        f"finished test files are in {state_file} and {records}."
    )
    if resumable:
        text += " When the cause is gone, the same command with --resume continues from there."
    return text


def _refused_end(units: Iterable[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
    """The errors after the last test, such as a refused last C_Finalize: pytest shows none."""
    return [test for unit in units for test in unit.get("tests", ()) if test.get("lifecycle")]


def _where_the_records_are(log: Path) -> str:
    """What to tell a user whose reports of a run without isolation could not be written."""
    return (
        f"The records of the tests are in {log}. When the cause is gone, "
        f"`pkcs11-check-report --provider module --report-log {log} --out report` makes a report "
        "of them."
    )


def _none_guard_paths(output: str, output_file: str | None, junit_file: str | None) -> list[Path]:
    """The files that a run without isolation writes; no other run may use them meanwhile."""
    if output == "json":
        # The same layout as with isolation.
        results_path = Path(output_file or "pkcs11-check-results.json")
        return _run_artifact_guard_paths(
            None,
            IsolatedReportConfig(
                "json",
                results_path,
                jsonl_path=results_path.parent / "report.jsonl",
                junit_path=Path(junit_file) if junit_file is not None else None,
            ),
        )
    return [Path(output_file or "pkcs11-check-results.xml")] if output == "junit" else []


def _name_old_reports(output: str, output_file: str | None, junit_file: str | None) -> None:
    """Say which reports a run that could not start has left as they were."""
    if output not in {"json", "junit"}:
        return
    default = "pkcs11-check-results.json" if output == "json" else "pkcs11-check-results.xml"
    old = [name for name in (output_file or default, junit_file) if name and Path(name).is_file()]
    if old:
        console.print(
            f"[yellow]Warning:[/yellow] the run did not start; still from an earlier run: "
            f"{escape(', '.join(old))}",
            soft_wrap=True,
        )


class _EarlierReports:
    """The JSON reports of an earlier run, out of the way while the tests run.

    Without isolation the process can end at any moment without a word. No old report may be
    there then, so ``results.json`` says "incomplete" while the tests run. The old files are only
    renamed, and get their names back before the new reports replace them: a report that cannot
    be written leaves them as they were.
    """

    def __init__(self, pairs: Iterable[tuple[str, str]] = ()) -> None:
        #: Name and temporary name of each file. The first name is of ``results.json``.
        self.pairs = [(Path(name), Path(aside)) for name, aside in pairs]
        self.placeholder: Path | None = None

    @classmethod
    def set_aside(
        cls, output_file: str | None, junit_file: str | None, provenance: dict[str, Any]
    ) -> _EarlierReports:
        """Rename the old reports and write the "incomplete" one."""
        results = Path(output_file or "pkcs11-check-results.json")
        names = [results, _early_jsonl_path(output_file)]
        names += [results.parent / f"{name}.json" for name in _RESULT_SIBLINGS]
        if junit_file is not None:
            names.append(Path(junit_file))
        earlier = cls()
        payload = {
            "tool": "pkcs11-check",
            "kind": "test-run",
            "contract_version": provenance_mod.RESULTS_CONTRACT_VERSION,
            "summary": {**_empty_counts(), "total": 0, "incomplete": True},
            "units": [],
            "provenance": provenance,
        }
        try:
            for name in names:
                if _is_report_file(name):
                    aside = name.with_name(f"pkcs11-check-previous-{mint_filename_nonce()}")
                    replace_when_free(name, aside)
                    earlier.pairs.append((name, aside))
            if not results.exists():  # else it is a device or a folder
                earlier.placeholder = results
                write_whole_text(results, json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
        except OSError:
            earlier.put_back()
            raise
        return earlier

    def put_back(self) -> None:
        """Give the old reports their names again."""
        if self.placeholder is not None:
            with suppress(OSError):
                self.placeholder.unlink(missing_ok=True)
            self.placeholder = None
        for name, aside in self.pairs:
            try:
                replace_when_free(aside, name)
            except OSError as exc:
                console.print(f"[yellow]Warning:[/yellow] the old {name} is now {aside}: {exc}")
        self.pairs = []

    def drop(self) -> None:
        """Give up the old reports for good, and keep the "incomplete" one in place.

        A report that cannot be written then leaves "incomplete" behind. A link or a file with
        a second name stays what it is; only its content goes.
        """
        for index, (name, aside) in enumerate(self.pairs):
            if not aside.is_symlink() and not (aside.exists() and aside.stat().st_nlink > 1):
                continue
            content = name.read_bytes() if index == 0 and name.exists() else b""
            replace_when_free(aside, name)
            if name.exists():
                name.write_bytes(content)
        self.discard()

    def discard(self) -> None:
        """Delete the old reports that are still aside: the run ended without its own."""
        for _name, aside in self.pairs:
            with suppress(OSError):
                aside.unlink(missing_ok=True)
        self.pairs = []


#: How a process ends that died. A kill from outside has the status of a crash.
_DIED_KINDS = frozenset({"signal", "external-kill", "exception", "abrupt_exit"})

# What a user is told when a planned shard is refused; the other reasons are told where
# they are found.
_WHY_NO_SHARD = {
    "module_missing": "there is no such file as the module",
    "module_mismatch": "the module is not the one that the plan was made with",
    "preflight_failed": "the check of the module before the tests failed",
    "capability_drift": "the module offers something else than when the plan was made",
    "drift": "the tests, settings or test vectors here are not those of the plan",
}

#: Reports beside ``results.json`` that a run without isolation writes, without their suffix.
_RESULT_SIBLINGS = ("coverage", "provisioning", "quality")


def _add_late_end(
    module: Path,
    returncode: int,
    what: str,
    output: str,
    output_file: str | None,
    junit_file: str | None,
    module_loaded: bool,
) -> bool:
    """Add to finished reports that the process then crashed or changed its exit code.

    pytest had ended normally, so only code that runs while the process ends can have done
    that: a crash of the module, also with an exit code, if the process had loaded it. Return
    whether the reports have a finding on the module.
    """
    crashed = module_loaded or is_crash_returncode(returncode)
    if output == "junit":
        append_junit_incomplete_case(
            Path(output_file or "pkcs11-check-results.xml"), f"the test process {what}"
        )
    if output != "json":
        return crashed
    results = Path(output_file or "pkcs11-check-results.json")
    payload = json.loads(results.read_text(encoding="utf-8"))
    summary = payload["summary"]
    log = _early_jsonl_path(output_file)
    has_log = not _early_jsonl_collides(output_file) and log.exists()
    if crashed:
        _add_death(payload, _death(str(module), "crashed", returncode, what))
    else:
        units = payload["units"]
        target = str(units[0]["target"]) if units else str(module)
        error = {
            "nodeid": target,
            "outcome": "error",
            "returncode": returncode,
            "completion_verified": False,
            "longrepr": f"The test process {what} after pytest had ended.",
        }
        _add_death(payload, {**error, "evidence_type": "harness"})
        summary["incomplete"] = True
        for unit in units:
            unit.update(returncode=returncode, incomplete=True, completion_verified=False)
        next(unit for unit in units if unit["target"] == target)["harness_error"] = True
        if has_log:
            with log.open("a", encoding="utf-8") as stream:
                stream.write(json.dumps({"$report_type": "HarnessError", **error}) + "\n")
    write_whole_text(results, json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
    if has_log:
        write_quality_json_report(
            results.parent / "quality.json",
            payload,
            coverage=extract_coverage_from_jsonl(log),
            report_log_records=extract_quality_report_records_from_jsonl(log),
            quality_report_evidence=extract_quality_report_evidence_from_jsonl([log]),
        )
    if junit_file is not None:
        write_junit_from_results_payload(Path(junit_file), payload)
        if summary.get("incomplete"):
            append_junit_incomplete_case(Path(junit_file), f"the test process {what}")
    return any(summary.get(key, 0) > 0 for key in ("failed", "crashed", "timeout"))


def _add_death(
    payload: dict[str, Any], death: Mapping[str, Any], outcomes: Mapping[str, str] | None = None
) -> None:
    """Add the crash, hang or other early end of a run's only process to its results.

    ``outcomes`` are the results in the report log: a test that had passed when the process died
    in its teardown has one result, the crash.
    """
    kind = death["outcome"]
    target = str(death["nodeid"]).split("::", 1)[0]
    unit = next((unit for unit in payload["units"] if unit.get("target") == target), None)
    if unit is None:
        unit = {"target": target, "duration_s": 0.0}
        payload["units"].append(unit)
    if kind == "error":
        if unit.get("status") in {None, "passed", "empty"}:
            unit["status"] = "failed"
    elif unit.get("status") != "timeout":
        unit.update(status=kind, returncode=abs(death["returncode"]))
        if kind == "crashed" and not is_crash_returncode(death["returncode"]):
            unit.setdefault("executions", []).append(_exit_of_the_module(unit, death))
    before = unit.setdefault("counts", _empty_counts())
    detail = one_result_per_test(
        {
            "counts": {**before, kind: before.get(kind, 0) + 1},
            "tests": [*unit.get("tests", ()), death],
            _LOGICAL_TEST_OUTCOMES: {
                nodeid: outcome
                for nodeid, outcome in (outcomes or {}).items()
                if nodeid == death["nodeid"]
            },
        }
    )
    unit.update(counts=detail["counts"], tests=detail["tests"])
    for key, count in detail["counts"].items():
        payload["summary"][key] = payload["summary"].get(key, 0) + count - before.get(key, 0)
        payload["summary"]["total"] = (
            payload["summary"].get("total", 0) + count - before.get(key, 0)
        )


def _exit_of_the_module(unit: Mapping[str, Any], death: Mapping[str, Any]) -> dict[str, object]:
    """The record of a process that the module ended with an exit code."""
    return build_process_observation(
        str(unit["target"]),
        "unit",
        0,
        death["returncode"],
        stderr=SUBPROCESS_ABRUPT_EXIT_MARKER,
    )


def _write_incomplete_none_junit(
    path: Path, detail: dict[str, Any] | None, returncode: int, not_run: Sequence[str] = ()
) -> None:
    """Write the JUnit report of a run without isolation that did not end normally.

    One error says that it is incomplete: with the names of the tests in ``not_run``, if known.
    """
    target = "<non-isolated>"
    report_detail = detail or {"counts": {}, "tests": []}
    counts = report_detail.get("counts")
    status = "passed"
    if isinstance(counts, Mapping):
        kinds = ("timeout", "crashed", "failed")
        status = next((kind for kind in kinds if counts.get(kind, 0) > 0), "passed")
    result = FileRunResult(
        target=target,
        status=status,
        returncode=returncode,
        duration_s=0.0,
        completion_verified=bool(not_run),
    )
    write_isolated_junit_report(
        path,
        FileRunState(units=[target], fingerprint="", results=[result]),
        per_unit_details={target: report_detail},
    )
    if not_run:
        append_junit_incomplete_case(path, _ended_early_text(not_run))


def _none_reports(output: str, output_file: str | None, junit_file: str | None) -> list[Path]:
    """The reports that a run without isolation has written, the main one first."""
    if output == "rich":
        return []
    reports = [Path(output_file or f"pkcs11-check-results.{'json' if output == 'json' else 'xml'}")]
    if output == "json":
        reports.append(_early_jsonl_path(output_file))
        reports += [Path(junit_file)] if junit_file is not None else []
    return [path for path in dict.fromkeys(reports) if path.exists()]


def _secrets_of_command(options: Mapping[str, Any], worker_config: Path | None) -> set[Secret]:
    """The PINs and keys in ``options``, and those in the variables that the file names."""
    found = secret_values({}, options)
    if worker_config is not None:
        with suppress(WorkerConfigError):
            for target in read_worker_config(worker_config):
                for name in target.pin_variables:
                    found |= secret_values({}, {"pin": os.environ.get(name)})
    return found


def _finish_cut_off_run(
    facts: dict[str, Any],
    returncode: int | None,
    *,
    module: Path,
    output: str,
    output_file: str | None,
    junit_file: str | None,
    secrets: set[Secret],
) -> int:
    """Report a run without isolation whose process ended early; return the exit code.

    ``returncode`` is of that process, or ``None`` if a signal or Ctrl-C stopped the run.
    ``secrets`` are the PINs and keys of the command line, see `_secrets_of_command`.
    """
    planned = facts.get("planned")
    raised = bool(facts.get("raised"))
    crashed = returncode is not None and is_crash_returncode(returncode)
    if returncode is None:
        what = "was stopped by a signal"
    elif crashed:
        killed = is_external_kill(returncode)
        what = death_text(returncode) if killed else f"crashed with {crash_detail_name(returncode)}"
    elif raised:
        what = "stopped because of an error in the test run itself"
    else:
        what = f"ended itself with exit code {returncode}"
    log = Path(facts["report_log"]) if "report_log" in facts else None
    if log is None or (planned is not None and not raised) or facts.get("reported"):
        console.print(f"[red]Error:[/red] the test process {what} outside of the tests")
        code = 2 if returncode in {None, 2, 3, 4} else 1
        if returncode is not None and facts.get("reported"):
            try:
                found = _add_late_end(
                    module,
                    returncode,
                    what,
                    output,
                    output_file,
                    junit_file,
                    facts.get("module_loaded") is True,
                )
            except (OSError, ValueError) as exc:
                console.print(f"[red]Error:[/red] the reports do not show this: {exc}")
                return 1
            if found:
                code = 1
        return planned if isinstance(planned, int) and planned else code

    # Where pytest-timeout cannot interrupt a test, it ends the process with code 1.
    hung = not raised and returncode == 1 and timeout_exit_was_due(log)
    last_words = take_stderr(progress_file_for(log)).rstrip()
    if last_words:
        secrets = secrets | secret_values(os.environ, read_toml_settings())
        last_words = hide_pins(f"{last_words}\n", secrets)
        with suppress(OSError, ValueError):  # our own output is closed or full
            sys.stderr.write(last_words)
    if raised:  # the process was not cut off in the test of the progress file
        with suppress(OSError):
            progress_file_for(log).unlink(missing_ok=True)
    else:
        settle(log)
    test = None if raised else _identify_crash_culprit(log)[0]
    death: dict[str, Any] | None = None
    if returncode is None:
        pass
    elif (
        crashed
        or hung
        or not raised
        and _module_terminated_process(
            returncode=returncode, session_exitstatus=None, stdout="", stderr="", jsonl_path=log
        )
    ):
        kind = "timeout" if hung else "crashed"
        code = _TIMEOUT_RETURN_CODE if hung else returncode
        death = _death(test or str(module), kind, code, what)
    if hung:
        what = "timed out"
    if death is not None:
        calls = process_log.calls_handed_off(facts.get("processes", {}))
        if notice := process_log.not_returned(calls):
            death["longrepr"] = f"{notice}{death['longrepr']}"
        if last_words:
            death["longrepr"] = f"{last_words}{death['longrepr']}"
        if notice:
            what += f" in {process_log.calls_text(calls)}"
    not_run = _tests_without_a_result(facts.get("tests") or (), log, None if death else test)
    end = f"the test process {what}{f' in {test}' if test else ''}; " + (
        f"{len(not_run)} test(s) have no final result"
        if not_run
        else "no other test was left"
        if facts.get("tests")
        else "the remaining tests did not run"
    )
    process_log.take_over(facts.get("processes", {}), returncode)
    if evidence := facts.get("preflight_evidence"):
        with suppress(OSError):
            splice_preflight_evidence(log, Path(evidence))
    code = 0 if death is not None or returncode is None else returncode
    counts: Mapping[str, Any] = {}
    payload: Mapping[str, Any] = {}
    written = False
    temporary = [log, *facts.get("temporary", ())]
    try:
        with run_artifact_guard(*_none_guard_paths(output, output_file, junit_file)):
            if returncode is not None and death is None:
                _ensure_nonisolated_completion_record(
                    log, returncode=returncode, stdout="", stderr=f"The test process {what}."
                )
            if output == "json":
                _EarlierReports(facts["earlier"]).drop()
                payload = _assemble_json_artifacts_from_jsonl(
                    log,
                    output_file,
                    facts["provenance"],
                    returncode=code,
                    completion_verified=False,
                    run_clock=provenance_mod.RunClock(**facts["clock"]),
                    run_finished_at=provenance_mod.utc_now_z(),
                    run_mono_end=time.monotonic(),
                    junit_path=Path(junit_file) if junit_file is not None else None,
                    death=death,
                    not_run=not_run,
                    not_run_text=_ended_early_text(not_run),
                )
                counts = payload["summary"]
                selection = facts.get("selection")
                _drop_none_stale_sidecar(
                    output_file,
                    isolation="none",
                    output=output,
                    canonical_selection_path=Path(selection) if selection else None,
                    console=console,
                )
            else:
                detail = _scan_none_report_records(log)[0]
                if death is not None:
                    detail = one_result_per_test(
                        _merge_special_entries_into_detail(detail, [death])
                    )
                counts = detail["counts"]
                payload = {"summary": counts, "units": [detail]}
                if output == "junit":
                    path = Path(output_file or "pkcs11-check-results.xml")
                    _write_incomplete_none_junit(path, detail, code, not_run)
            written = True
    except (RunArtifactsLockedError, OSError) as exc:
        console.print(f"[red]Error:[/red] the reports could not be written: {escape(str(exc))}")
        if log.exists():
            console.print(escape(_where_the_records_are(log)), soft_wrap=True)
            temporary = [path for path in temporary if Path(path) not in (log, log.parent)]
    finally:
        for raw in temporary:
            path = Path(raw)
            with suppress(OSError):
                shutil.rmtree(path) if path.is_dir() else path.unlink(missing_ok=True)
        reports = _none_reports(output, output_file, junit_file)
        lines = _failed_test_lines(payload, reports[0] if written and reports else None)
        if payload:
            lines.append(_counters_line(payload["summary"], partial=True))
        lines.append(f"INCOMPLETE {end}")
        lines += time_limit_lines(payload)
        if written:
            lines.append(_reports_line(*reports))
        _print_lines(console, lines)
    # The code of an interruption, unless the module already has a finding.
    found = any(counts.get(key, 0) > 0 for key in ("failed", "crashed", "timeout"))
    return 2 if returncode is None and not found else 1


def _ended_early_text(not_run: Iterable[str]) -> str:
    return f"no final result, because the test process ended early: {', '.join(not_run)}"


def _tests_without_a_result(tests: Iterable[str], log: Path, running: str | None) -> list[str]:
    """The tests of a run that did not start, and the one that was ``running`` at a stop."""
    started = {
        str(record.get("nodeid", ""))
        for record in iter_report_log_records(log)
        if is_started_test(record)
    }
    return [test for test in tests if test not in started or test == running]


def _death(nodeid: str, outcome: str, returncode: int, what: str) -> dict[str, Any]:
    return {
        "nodeid": nodeid,
        "outcome": outcome,
        "evidence_type": "provider",
        "returncode": returncode,
        "completion_verified": False,
        "longrepr": (
            f"The test process {'timed out' if outcome == 'timeout' else what}. Its output is on "
            "the terminal: a run without isolation does not keep it."
        ),
    }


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
    review: Review | None = None,
    death: Mapping[str, Any] | None = None,
    not_run: Sequence[str] = (),
    not_run_text: str = "",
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
    path. ``death`` is the entry of a test whose process crashed or hung, and ``not_run``
    names the tests without a result, for which ``not_run_text`` has the reason.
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

    # LX2/MX3: snapshot the output-dir triple BEFORE the first write
    # (039: mechanics in pkcs11_check.core._report_rollback; the donor
    # pair order summary/coverage/provisioning is preserved verbatim).
    def _none_warn(message: str) -> None:
        console.print(f"[yellow]Warning:[/yellow] {message}")

    _prior_shard = PriorShardRollback(
        [
            (unified_path, "summary"),
            (coverage_path, "coverage"),
            (provisioning_path, "provisioning"),
        ],
        on_warning=_none_warn,
    )

    # 039 non-admitted internals (SDD record + this comment; no contract
    # text, no tests left red): D1 -- a TORN pre-summary sibling write
    # here is NOT rolled back (MX3 wraps the summary + stream replace
    # only); repairing the donor's own guarantee is a follow-up tranche
    # (donor behavior change outside the Task 1 file scope + the
    # never-reworked MX3-semantics rule). D2 -- a DENIED sibling write
    # lands nothing (already satisfied). X1 -- gate refusals land no
    # siblings, so post-sibling faults cannot fire there (existing
    # refusal pins cover them). X2 -- staged-commit cells are
    # inapplicable on both revisions (staged-commit not admitted).
    if coverage_data:
        write_whole_text(coverage_path, json.dumps(coverage_data, indent=2) + "\n")
    else:
        coverage_path.unlink(missing_ok=True)
    provisioning_data = extract_provisioning_from_jsonl(jsonl_p)
    if provisioning_data is not None:
        write_whole_text(provisioning_path, json.dumps(provisioning_data, indent=2) + "\n")
        announce_provisioning(provisioning_data)
    else:
        provisioning_path.unlink(missing_ok=True)
    try:
        results_payload = postprocess_jsonl_to_unified(
            jsonl_p,
            unified_path,
            provenance=run_provenance,
            run=_run_block_or_warn(run_clock, run_finished_at, run_mono_end),
        )
        incomplete = completion_verified is False or (
            completion_verified is None and returncode in {2, 3, 4}
        )
        if incomplete:
            for unit in results_payload.get("units", []):
                if isinstance(unit, dict):
                    unit["returncode"] = returncode
                    unit["completion_verified"] = False
                    unit["incomplete"] = True
            results_payload["summary"]["incomplete"] = True
        if death is not None:
            outcomes = _scan_none_report_records(jsonl_p)[0].get(_LOGICAL_TEST_OUTCOMES)
            _add_death(results_payload, death, outcomes)
        if not_run:
            results_payload["summary"]["incomplete"] = True
            results_payload["unfinished_units"] = len(not_run)
            results_payload["unfinished_tests"] = list(not_run)
        if review is not None:
            review.attach(results_payload, jsonl_p)
        if incomplete or death is not None or not_run or review is not None:
            write_whole_text(
                unified_path, json.dumps(results_payload, indent=2, ensure_ascii=False) + "\n"
            )
    except OSError:
        # MX3: the pre-summary siblings above already landed, so a
        # denied summary write rolls the output-dir artifacts back to
        # the same snapshot as a failed replace (same loud exit) --
        # not just the loader-visible triple.
        _prior_shard.rollback()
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
            replace_when_free(jsonl_p, report_path)
        except OSError:
            _prior_shard.rollback()
            raise  # the caller keeps the records and says where they are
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
        write_junit_from_results_payload(junit_path, {**results_payload, "coverage": coverage_data})
        if not_run:
            append_junit_incomplete_case(junit_path, not_run_text)
        elif incomplete:
            append_junit_incomplete_case(junit_path, "the test process did not end normally")
    announce_run_limits(results_payload.get("units", ()), coverage_data)
    if not not_run and completion_verified is not False:
        announce_never_called(coverage_data, saved=bool(coverage_data))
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


def _worker_recheck(
    module: Path, interface: str, timeout: int, counters: PreflightCounters
) -> Recheck:
    """Confirm during a run that the target of a worker is still in its place.

    Every look has a number of its own under one name, so that its calls are counted next to
    those of the first look, which used ``counters``.
    """
    numbers = itertools.count(1)

    def recheck(
        ready: PreparedTarget,
        environment: Mapping[str, str | None],
        path: Path,
        on_start: Callable[[Any], None],
    ) -> CapabilityManifest:
        return run_preflight_subprocess(
            module,
            interface=interface,
            slot=ready.slot,
            timeout=timeout,
            output_path=path,
            target_uri=ready.target.uri,
            counters=_dataclass_replace(counters, unit=WORKER_CHECK_UNIT, attempt=next(numbers)),
            identify=True,
            environment=environment,
            on_start=on_start,
        )

    return recheck


def _cases_by_unit(
    root: Path, assigned: Iterable[str], forms: Mapping[str, tuple[str, str]]
) -> dict[str, set[str]]:
    """The planned cases behind each unit the runner can record: a file, or one test."""
    cases: dict[str, set[str]] = {}
    for portable in assigned:
        file_unit = str(root / portable.partition("::")[0])
        for unit in (file_unit, *_nodeid_spellings(file_unit, forms[portable][1])):
            cases.setdefault(unit, set()).add(portable)
    return cases


def _run_planned_shard(
    *,
    binding: Any,
    module: Path,
    pin: str | None,
    so_pin: str | None,
    output_file: str,
    resume: bool,
    ignore_disabled_tests: bool,
    started_at: str,
    mono_start: float,
    console: Console,
    public_profile: bool = False,
    worker_set: WorkerSet | None = None,
) -> int:
    """CI4 core lifecycle: guard -> admission -> started -> drift gates
    -> dispatch -> outcomes/diagnostics -> terminal receipt (last,
    under the same guard). Returns the worker exit code.

    Static refusals happen before the started row exists (exit 2, no
    receipt); a refused resume likewise preserves the started receipt
    untouched and retryable -- that covers the foreign-state refusal
    (StateFingerprintMismatchError), an unvalidated recorded counters
    dir, and a failed resume barrier. Every other post-started failure
    terminalizes incomplete in the funnel below (salvaging on-disk
    outcomes when they exist); kill-9 leaves the started row. The
    narrow window before arming (started-row publication or the
    pinned-ini write itself failing) exits 2 leaving prior attempt
    state for a retry.
    """
    from pkcs11_check.core._run_state import StateFingerprintMismatchError
    from pkcs11_check.core.characterization.shard_scope import PUBLIC_PROFILE_PYTEST_ARGS
    from pkcs11_check.core.collection_identity import (
        admission_exclusions,
        append_closed_policy_args,
        collect_portable_shard_items,
        collection_identity_v2,
        isolation_policy_sha256,
    )
    from pkcs11_check.core.shard_execution import (
        DIAGNOSTICS_FILENAME,
        OUTCOMES_FILENAME,
        PINNED_INI_FILENAME,
        PREFLIGHT_MANIFEST_FILENAME,
        RECEIPT_FILENAME,
        RESULTS_FILENAME,
        STATE_FILENAME,
        WORKER_OUTPUT_NAMES,
        admit_attempt_dir,
        build_started_receipt,
        build_terminal_receipt,
        publish_receipt_results,
        shard_file_sha256,
        state_output_names,
        write_shard_receipt,
        writer_temp_names,
    )
    from pkcs11_check.core.shard_plan import ShardPlanError, _node_digest

    plan = binding.plan
    selection = plan.selection
    assignment = binding.assignment
    assigned: tuple[str, ...] = tuple(assignment.nodeids)
    attempt_dir = Path(output_file).resolve().parent
    try:
        results_path = Path(output_file).resolve()
        receipt_results = attempt_dir / RESULTS_FILENAME
        if receipt_results.is_symlink():
            raise ValueError("the canonical shard results path cannot be a symlink")
        state_file = attempt_dir / STATE_FILENAME
        if resume and (reason := _unusable_state_reason(state_file)):
            raise ValueError(
                f"state file {state_file} {reason}; it is left in place. "
                "Use a new --shard-attempt-id to start over."
            )
        receipt_path = attempt_dir / RECEIPT_FILENAME
        outcomes_path = attempt_dir / OUTCOMES_FILENAME
        diagnostics_path = attempt_dir / DIAGNOSTICS_FILENAME
        manifest_path = attempt_dir / PREFLIGHT_MANIFEST_FILENAME
        pinned_ini = attempt_dir / PINNED_INI_FILENAME
        # Symlink alias defense (tier-2 R5 B5): the resolved results
        # path must not land on any RESERVED worker artifact path.
        # The reserved set is built independently of the requested
        # results name (never from artifact_names, which contains
        # the resolved results basename): an external symlink to an
        # ordinary results path inside the attempt dir stays legal,
        # while a link resolving onto a reserved artifact refuses.
        # The writer temp names are in it (tier-2 R13 F5): an
        # --output-file landing on one would be replaced or
        # unlinked by that writer.
        _reserved_basenames = (
            {RECEIPT_FILENAME, state_file.name}
            | WORKER_OUTPUT_NAMES
            | state_output_names(state_file)
            | writer_temp_names(state_file.name)
        )
        _owned_paths = {(attempt_dir / _name).resolve() for _name in _reserved_basenames}
        _owned_paths.add(state_file.resolve())
        # Guard files (tier-2 R6 I3): each owned artifact's
        # inter-process guard (`<name>.lock`, guard_path_for) is
        # itself owned -- an external symlink onto a guard file
        # must refuse like a link onto the artifact itself, since
        # publication replacing the guarded inode would break the
        # lock the run holds on the old inode.
        _owned_paths |= {guard_path_for(_owned) for _owned in list(_owned_paths)}
        _owned_paths.add(guard_path_for(receipt_results))
        if results_path in _owned_paths:
            raise ValueError("--output-file resolves to a shard attempt artifact")
        report_config = _isolated_report_config("json", str(results_path))
        _preflight_evidence_path: Path | None = None
        guard_paths = _run_artifact_guard_paths(state_file, report_config) + [
            receipt_path,
            receipt_results,
            outcomes_path,
            diagnostics_path,
            manifest_path,
            pinned_ini,
        ]
        guard_names = {
            guard_path_for(path).name
            for path in guard_paths
            if path.resolve().parent == attempt_dir
        }
        artifact_names = (
            {results_path.name, RESULTS_FILENAME}
            | WORKER_OUTPUT_NAMES
            | state_output_names(state_file)
        )
        attempt_dir.mkdir(parents=True, exist_ok=True)
    except Exception as exc:  # noqa: BLE001 - pre-guard setup refusal is static exit 2
        console.print(f"[red]Error:[/red] {exc}")
        return 2
    observed_module_sha256: str | None = None
    armed = False
    terminalize_failed = False
    terminal_written = False

    def _sha256_file(path: Path) -> str | None:
        try:
            return shard_file_sha256(path)
        except OSError:
            return None

    def _terminal(
        *,
        reason: str | None,
        code: int,
        exit_class: str,
        state: str,
        accounted: Any,
        unaccounted: tuple[str, ...],
        artifacts: Mapping[str, str | None],
        evidence: str,
        cleanup: str,
        observed_count: int | None,
        observed_digest: str | None,
    ) -> int:
        nonlocal terminalize_failed, terminal_written
        try:
            receipt = build_terminal_receipt(
                binding,
                state=state,
                observed_module_sha256=observed_module_sha256,
                observed_count=observed_count,
                observed_digest=observed_digest,
                accounted_nodeids=accounted,
                unaccounted_nodeids=unaccounted,
                artifact_sha256=artifacts,
                completion_evidence=evidence,
                cleanup_evidence=cleanup,
                terminal_reason=reason,
                public_exit_class=exit_class,
                worker_exit_code=code,
            )
            bound_results = artifacts.get("results")
            if bound_results is not None:
                publish_receipt_results(results_path, bound_results)
            write_shard_receipt(receipt_path, receipt)
            terminal_written = True
        except Exception as exc:  # noqa: BLE001 - publication failure is loud, never a pass
            terminalize_failed = True
            console.print(
                f"[red]Error:[/red] shard receipt publication failed ({exc.__class__.__name__})"
            )
            # Publication failure is a harness failure and overrides
            # any verdict code (the receipt on disk stays started).
            return 2
        return code

    def _funnel_terminal() -> int:
        """Post-started fault terminal that salvages on-disk evidence.

        Outcomes already materialized stay accounted (prefix evidence,
        hashed artifacts); with no outcomes file this is exactly the
        pre-dispatch shape. Cleanup stays unknown: aggregation state
        cannot be trusted after a fault.
        """
        salvaged: dict[str, str] = {}
        # Salvage hygiene (tier-2 R6 C2): only ledger-vocabulary
        # outcomes may become prefix evidence, and the first row per
        # node wins -- a torn or foreign outcomes file must not mint
        # arbitrary outcome strings or silently rewrite verdicts.
        _salvage_outcomes = {
            "passed",
            "failed",
            "skipped",
            "xfailed",
            "xpassed",
            "error",
            "crashed",
            "timeout",
            "crash_limited",
        }
        _assigned_set = set(assigned)
        _salvage_dropped = False
        try:
            for line in outcomes_path.read_text(encoding="utf-8").splitlines():
                if not line.strip():
                    _salvage_dropped = True
                    continue
                try:
                    row = json.loads(line)
                except ValueError:
                    _salvage_dropped = True
                    continue
                if (
                    isinstance(row, dict)
                    and isinstance(row.get("nodeid"), str)
                    and isinstance(row.get("outcome"), str)
                    and row["outcome"] in _salvage_outcomes
                    and row["nodeid"] in _assigned_set
                    and row["nodeid"] not in salvaged
                ):
                    salvaged[row["nodeid"]] = row["outcome"]
                else:
                    _salvage_dropped = True
        except (OSError, UnicodeDecodeError):
            salvaged = {}
            _salvage_dropped = True
        return _terminal(
            reason="harness_error",
            code=2,
            exit_class="harness_or_config",
            state="incomplete",
            accounted=salvaged,
            unaccounted=tuple(sorted(set(assigned) - set(salvaged))),
            artifacts={
                "report": _sha256_file(attempt_dir / "report.jsonl"),
                "results": _sha256_file(results_path),
                "outcomes": _sha256_file(outcomes_path),
                "diagnostics": _sha256_file(diagnostics_path),
            },
            # Trust decision (tier-2 R7 Imp3): the hashed outcomes
            # file may still contain dropped malformed/foreign/
            # duplicate rows, so a salvaged prefix is only advertised
            # when nothing was dropped; otherwise the receipt binds
            # the file hash for provenance but claims no evidence.
            evidence="prefix" if salvaged and not _salvage_dropped else "none",
            cleanup="unknown",
            observed_count=None,
            observed_digest=None,
        )

    def _pre_dispatch_terminal(
        reason: str, code: int, exit_class: str, detail: str | None = None
    ) -> int:
        if why := _WHY_NO_SHARD.get(reason):
            why = escape(f"{why}: {detail}" if detail else why)
            console.print(f"[red]Error:[/red] the shard did not run: {why}", soft_wrap=True)
        # Publish counted-preflight evidence best-effort before the
        # receipt (tier-2 R7 Imp2): splicing the census into the
        # report stream and refreshing results counters mirrors
        # legacy early-failure writers, so a refused-after-census
        # shard still publishes its census instead of stranding it
        # in the evidence file. Never fails the terminal itself.
        _pre_fold_size: int | None = None
        if _preflight_evidence_path is not None:
            try:
                if report_config is not None and report_config.jsonl_path is not None:
                    report_config.jsonl_path.parent.mkdir(parents=True, exist_ok=True)
                    report_config.jsonl_path.touch(exist_ok=True)
                    try:
                        _pre_fold_size = report_config.jsonl_path.stat().st_size
                    except OSError:
                        _pre_fold_size = None
                has_results = report_config is not None and report_config.output_path.exists()
                output = "json" if has_results else "none"
                _fold_preflight_evidence(report_config, _preflight_evidence_path, output, console)
            except Exception:  # noqa: BLE001 - publishing never blocks the terminal
                _pre_fold_size = None
        # Bind the report artifact when the fold actually published
        # census evidence into it (tier-2 R8 Important); absent or
        # empty report stays unbound. No minimal results file is
        # minted: receipt-only pre-dispatch shape is the planned-mode
        # failure surface (a missing results stream reads partial).
        # Bind only when THIS fold grew the report (tier-1 delta
        # F6): pre-existing resume bytes or a collision-skipped fold
        # must not be bound under the report key.
        _bound_report_sha: str | None = None
        if (
            _pre_fold_size is not None
            and report_config is not None
            and report_config.jsonl_path is not None
        ):
            try:
                if report_config.jsonl_path.stat().st_size > _pre_fold_size:
                    _bound_report_sha = _sha256_file(report_config.jsonl_path)
            except OSError:
                _bound_report_sha = None
        return _terminal(
            reason=reason,
            code=code,
            exit_class=exit_class,
            state="incomplete",
            accounted=(),
            unaccounted=tuple(sorted(assigned)),
            artifacts={
                "report": _bound_report_sha,
                "results": None,
                "outcomes": None,
                "diagnostics": None,
            },
            evidence="none",
            cleanup="unknown",
            observed_count=None,
            observed_digest=None,
        )

    saved_env: dict[str, str | None] = {}
    for _key in (
        "PKCS11_CHECK_ATTEMPT_ID",
        COUNTERS_DIR_ENV,
        "PYTEST_DISABLE_PLUGIN_AUTOLOAD",
        "PKCS11_CHECK_DATA_DIR",
        "P11TEST_PIN",
        "P11TEST_SO_PIN",
        RUN_ID_ENV,
        ISOLATION_ENV,
        PREFLIGHT_EVIDENCE_ENV,
    ):
        saved_env[_key] = os.environ.get(_key)
    try:
        try:
            # A result with a name of its own waits: these locks already keep other
            # workers out, and a refusal must not leave a lock file that the
            # corrected command would find as a foreign entry.
            guard_cm = run_artifact_guard(
                *(path for path in guard_paths if path == receipt_results or path != results_path)
            )
            guard_cm.__enter__()
        except RunArtifactsLockedError as exc:
            console.print(f"[red]Error:[/red] {exc}")
            return 2
        own_result_guard = ExitStack()
        try:
            try:
                # A resume may replace a result of its own, not another file.
                if resume and results_path != receipt_results and results_path.exists():
                    saved = load_run_state(state_file, look_only=True)
                    if saved is None or results_path.name not in saved.output_names:
                        artifact_names.discard(results_path.name)
                admit_mode = admit_attempt_dir(
                    attempt_dir,
                    binding=binding,
                    resume=resume,
                    guard_file_names=guard_names,
                    state_file_name=state_file.name,
                    artifact_file_names=artifact_names,
                    results_file_name=results_path.name,
                )
            except Exception as exc:  # noqa: BLE001 - pre-started admission refusal
                console.print(f"[red]Error:[/red] {exc}")
                return 2

            # Without a lock file nobody holds this lock, so a resume can take it
            # when the runner has accepted its state; it writes no result before that.
            def guard_own_result() -> None:
                if results_path != receipt_results:
                    own_result_guard.enter_context(run_artifact_guard(results_path))

            guard_result_late = admit_mode == "resume" and not guard_path_for(results_path).exists()
            if not guard_result_late:
                try:
                    guard_own_result()
                except RunArtifactsLockedError as exc:
                    console.print(f"[red]Error:[/red] {exc}")
                    return 2
            # Branch on admission mode, not the flag: --resume against a
            # fresh directory is a new attempt and needs its started row.
            if admit_mode == "new":
                write_shard_receipt(receipt_path, build_started_receipt(binding))
            # Pinned ini lands AFTER the started row: a kill between the
            # two leaves a resumable started attempt, never an orphaned
            # pre-started residue file that bricks the directory.
            pinned_ini.write_text("[pytest]\n", encoding="utf-8")
            armed = True
            os.environ["PKCS11_CHECK_ATTEMPT_ID"] = binding.attempt_id
            os.environ.pop(RUN_ID_ENV, None)
            os.environ[RUN_ID_ENV] = _new_run_id()
            # --- module measure (after started) ---
            module_path = Path(module)
            if not module_path.is_file():
                return _pre_dispatch_terminal("module_missing", 3, "module_unloadable")
            module_resolved = module_path.resolve()
            observed_module_sha256 = shard_file_sha256(module_resolved)
            if observed_module_sha256 != plan.module_sha256:
                return _pre_dispatch_terminal("module_mismatch", 2, "harness_or_config")
            if resume:
                # M3: proven cross-provider saved state refuses here,
                # before preflight can terminalize and close the attempt.
                from pkcs11_check.core.file_runner import _is_foreign_state

                prior_for_ownership = load_run_state(state_file)
                if _is_foreign_state(prior_for_ownership, str(module_resolved)):
                    console.print(
                        "[red]Error:[/red] state file belongs to a different module run; "
                        "refusing resume"
                    )
                    return 2
            # --- counters allocation (legacy mirror) + resume barrier ---
            # Moved before preflight (tier-2 R6 I2): the census child
            # must be counter-engaged exactly as in legacy CLI mode,
            # or planned-mode counters undercount by the whole
            # preflight census and p11scope parity breaks.
            from pkcs11_check.testcases.data import resolve_data_dir as _resolve_data_dir_alloc

            data_dir = _resolve_data_dir_alloc()
            counters_root: Path | None = None
            if resume:
                prior_state = load_run_state(state_file)
                if prior_state is not None:
                    stored = getattr(prior_state, "counters_dir", None)
                    if isinstance(stored, str) and stored:
                        try:
                            counters_root = _validated_recorded_counters_dir(state_file, stored)
                        except ValueError as exc:
                            console.print(f"[red]Error:[/red] refusing to resume: {exc}")
                            return 2
            if counters_root is None:
                counters_root = counters_run_dir_for_state(state_file, mint_filename_nonce())
            ensure_layout(counters_root)
            os.environ[COUNTERS_DIR_ENV] = str(counters_root)
            process_log.start_run(results_path.parent / process_log.FILE_NAME, resume=resume)
            os.environ["PYTEST_DISABLE_PLUGIN_AUTOLOAD"] = "1"
            os.environ["PKCS11_CHECK_DATA_DIR"] = str(data_dir)
            os.environ[ISOLATION_ENV] = selection.isolation
            if pin is not None:
                os.environ["P11TEST_PIN"] = pin
            if so_pin is not None:
                os.environ["P11TEST_SO_PIN"] = so_pin
            barrier_plan: Any = None
            if resume:
                barrier_plan = prepare_resume(
                    counters_root,
                    prior_merged_jsonl=report_config.jsonl_path if report_config else None,
                )
                if not barrier_plan.get("barrier_ok", False):
                    console.print(
                        "[red]Error:[/red] counter resume barrier failed; refusing resume"
                    )
                    return 2
            # --- preflight capability (consumed by collection children) ---
            from pkcs11_check.core.preflight import (
                PreflightCounters,
                capability_identity_v1,
                observed_mechanism_flags,
                preflight_evidence_path_for_state,
                run_preflight_subprocess,
            )

            # Counted preflight, mirroring legacy CLI (tier-2 R6 I2):
            # census calls land in the same counters dir under the
            # preflight unit and fold into the final artifacts.
            _preflight_evidence_path = preflight_evidence_path_for_state(state_file)
            os.environ[PREFLIGHT_EVIDENCE_ENV] = str(_preflight_evidence_path)
            census_counters = PreflightCounters(
                counters_dir=counters_root,
                run_id=os.environ[RUN_ID_ENV],
                unit=PREFLIGHT_UNIT,
                attempt=0,
                evidence_path=_preflight_evidence_path,
            )
            several_workers = worker_set is not None and worker_set.parallel
            identify: dict[str, Any] = {"identify": True} if several_workers else {}
            try:
                # Never load a previous attempt's manifest: remove any
                # stale file so a probe exiting 0 without writing cannot
                # dispatch on stale capability evidence (tier-2 B4).
                manifest_path.unlink(missing_ok=True)
                with asking_for_token_flags(not pin and not public_profile):
                    manifest = run_preflight_subprocess(
                        module_resolved,
                        interface=plan.requested_interface,
                        slot=plan.slot_selector_value,
                        timeout=stretched(FIRST_LOOK_SECONDS),
                        output_path=manifest_path,
                        counters=census_counters,
                        **identify,
                    )
                # Entries without a reliable answer are part of the identity compared below.
                preflight_ok = manifest.status == "ok" and not manifest.error
                failure = manifest.error or manifest.reason
            except Exception as exc:  # noqa: BLE001 - any probe fault is a refusal
                preflight_ok = False
                manifest = None
                failure = str(exc)
            if not preflight_ok:
                return _pre_dispatch_terminal("preflight_failed", 2, "harness_or_config", failure)
            assert manifest is not None
            if capability_identity_v1(manifest) != plan.capability_identity or (
                plan.vector_files
                and observed_mechanism_flags(plan.capability_identity, manifest.mechanism_info)
                != plan.observed_flags
            ):
                return _pre_dispatch_terminal("capability_drift", 2, "harness_or_config")
            _say_how_it_ended(manifest.died_at_end)
            uninitialized = _announce_missing_pin(manifest.token_flags)
            suite = get_testcases_root()
            so_check = _so_pin_check(
                so_pin,
                (str(suite / name) for name in assignment.files),
                destructive=selection.destructive,
            )
            if (pin or uninitialized or so_check) and not several_workers:
                # One try before the run, as without a plan: a wrong PIN would otherwise be
                # tried in every test. A module that breaks here is judged by the tests.
                login_probe = run_login_probe_subprocess(
                    module_resolved,
                    interface=plan.requested_interface,
                    slot=plan.slot_selector_value,
                    pin=(pin or "").encode("utf-8", "surrogateescape"),
                    timeout=stretched(60),
                    counters=_dataclass_replace(census_counters, attempt=1),
                    expected_slot_id=manifest.selected_slot_id,
                    **so_check,
                )
                refusal = _login_refusal(login_probe, plan.slot_selector_value)
                if refusal is not None:
                    console.print(f"[red]✗[/red] {escape(refusal)}", soft_wrap=True)
                    return _pre_dispatch_terminal(login_probe.status, 2, "harness_or_config")
                if manifest.died_at_end is None:
                    _say_how_it_ended(login_probe.died_at_end)
                if pin and login_probe.status == "ok":
                    os.environ[changed_pins.ACCEPTED_ENV] = "1"
            if worker_set is not None and worker_set.parallel:

                def probe(target: WorkerTarget, path: Path, position: int) -> CapabilityManifest:
                    return run_preflight_subprocess(
                        module_resolved,
                        interface=plan.requested_interface,
                        slot=target.slot or 0,
                        timeout=stretched(FIRST_LOOK_SECONDS),
                        output_path=path,
                        counters=_dataclass_replace(census_counters, attempt=position),
                        identify=True,
                    )

                try:
                    worker_set.preflight_others(module_resolved, manifest, manifest_path, probe)
                except WorkerConfigError as exc:
                    console.print(f"[red]Error:[/red] {escape(str(exc))}")
                    return _pre_dispatch_terminal("worker_targets", 2, "harness_or_config")
                except Exception:  # noqa: BLE001 - any probe fault is a refusal
                    return _pre_dispatch_terminal("preflight_failed", 2, "harness_or_config")
                if worker_set.failed is not None:
                    console.print(f"[red]✗[/red] worker {worker_set.failed}: preflight failed")
                    return _pre_dispatch_terminal("preflight_failed", 2, "harness_or_config")

                accepted: list[bool] = []

                def login(ready: PreparedTarget, own_pin: str, position: int) -> LoginProbe:
                    result = run_login_probe_subprocess(
                        module_resolved,
                        interface=plan.requested_interface,
                        slot=ready.slot,
                        pin=own_pin.encode("utf-8", "surrogateescape"),
                        timeout=stretched(60),
                        counters=_dataclass_replace(
                            census_counters, attempt=len(worker_set.targets) + position
                        ),
                        expected_slot_id=ready.manifest.selected_slot_id,
                        expected_identity=ready.manifest.target_identity,
                        **_so_pin_check_of_worker(so_check),
                    )
                    accepted.append(bool(own_pin) and result.status == "ok")
                    return result

                try:
                    refused = worker_set.check_logins(login, so_pin=bool(so_check))
                except WorkerConfigError as exc:
                    console.print(f"[red]Error:[/red] {escape(str(exc))}")
                    return _pre_dispatch_terminal("worker_targets", 2, "harness_or_config")
                if refused is not None:
                    failed = worker_set.failed or worker_set.first.id
                    slot = worker_set.slot_of(failed)
                    why = _login_refusal(refused, slot) or (
                        f"login probe {refused.status} for slot {slot} ({refused.detail})"
                    )
                    console.print(f"[red]✗[/red] {escape(f'worker {failed}: {why}')}")
                    return _pre_dispatch_terminal("worker_targets", 2, "harness_or_config")
                _say_how_workers_ended(worker_set)
                if accepted and all(accepted):
                    os.environ[changed_pins.ACCEPTED_ENV] = "1"
            # --- tree / policy / corpus drift gates ---
            from pkcs11_check.provenance import corpus_receipt_v1

            root = get_testcases_root().resolve()
            package_dir = Path(__file__).resolve().parent.parent
            identity = collection_identity_v2(package_dir, root)
            corpus = corpus_receipt_v1(data_dir)
            if (
                identity.payload_sha256() != plan.product_tree_sha256
                or isolation_policy_sha256(selection.isolation) != selection.isolation_policy_sha256
                or corpus.state != "present"
                or corpus.sha256 != plan.corpus_receipt_sha256
            ):
                return _pre_dispatch_terminal("drift", 2, "harness_or_config")
            # --- recollection (closed policy; roster must equal plan) ---
            _cfg = P11TestConfig(module=module_resolved)
            disabled_set, baseline_fingerprint = resolve_disabled_nodeids(
                disabled_tests_file=_cfg.disabled_tests_file,
                ignore=ignore_disabled_tests,
            )
            base_args = _build_list_selection_args(
                match=selection.match,
                marker=selection.marker,
                category=selection.category,
                skip_slow=selection.skip_slow,
                only_slow=selection.only_slow,
                module=module_resolved,
                interface=plan.requested_interface,
                slot=plan.slot_selector_value,
            )
            if selection.destructive:
                base_args.append("--p11-destructive")
            if public_profile:
                base_args.extend(PUBLIC_PROFILE_PYTEST_ARGS)
            recollection_args = append_closed_policy_args(
                base_args, pinned_ini=pinned_ini, root=root, manifest_path=manifest_path
            )
            collect_env = {
                **os.environ,
                "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1",
                "PKCS11_CHECK_DATA_DIR": str(data_dir),
            }
            collect_env.pop("PKCS11_CHECK_ATTEMPT_ID", None)
            collect_env.pop("PKCS11_CHECK_SHARD_ALLOWED_NODEIDS", None)
            # Counters identity scrub (tier-1 delta minor): since the
            # counters allocation moved before preflight, collection
            # children would otherwise inherit the run's counters dir /
            # run id / preflight evidence identity. Collection must not
            # write counter evidence under this run.
            collect_env.pop(COUNTERS_DIR_ENV, None)
            collect_env.pop(RUN_ID_ENV, None)
            collect_env.pop(PREFLIGHT_EVIDENCE_ENV, None)
            targets = [str(root / name) for name in assignment.files]
            try:
                forms = collect_portable_shard_items(
                    targets, recollection_args, root=root, env=collect_env
                )
            except ShardPlanError:
                return _pre_dispatch_terminal("drift", 2, "harness_or_config")
            unresolved_moves: list[tuple[str, str]] = []
            exclusions = admission_exclusions(
                forms,
                disabled=set(disabled_set),
                destructive_enabled=selection.destructive,
                root=root,
                unresolved_moves=unresolved_moves,
            )
            print_unresolved_moves(unresolved_moves, console=console)
            roster = sorted(p for p, _d, _c, _m in forms if p not in exclusions)
            parents: dict[str, list[str]] = {}
            split_files = {
                name: streams
                for name, streams in plan.stream_maps.items()
                if name in assignment.files
            }
            if plan.vector_files or plan.split_files:
                from pkcs11_check.core.vector_dispatch import (
                    split_declarations,
                    vector_declarations,
                )

                scoped_files = set(assignment.files)
                vector_files = set(plan.vector_files) & scoped_files
                try:
                    declarations = vector_declarations(forms)
                    split_declarations(forms)
                    streams_now = split_declarations([f for f in forms if f[0] not in exclusions])
                except ValueError:
                    return _pre_dispatch_terminal("drift", 2, "harness_or_config")
                expected = [n for n in plan.admitted if n.partition("::")[0] in scoped_files]
                if roster != expected or declarations != vector_files or streams_now != split_files:
                    return _pre_dispatch_terminal("drift", 2, "harness_or_config")
                for portable, display, _canonical, _marks in forms:
                    name = portable.partition("::")[0]
                    if name in vector_files | split_files.keys() and portable not in exclusions:
                        parents.setdefault(str(root / name), []).append(display)
                projected = set(assigned)
                roster = [n for n in roster if n in projected]
            if roster != sorted(assigned):
                return _pre_dispatch_terminal("drift", 2, "harness_or_config")
            observed_count = len(roster)
            observed_digest = _node_digest(tuple(roster))
            deselect_by_file: dict[str, set[str]] = {}
            assigned_set = set(assigned)
            for portable, display, _canonical, _markers in forms:
                name = portable.partition("::")[0]
                # A split-only file runs like an ordinary file from which the
                # other shards' cases were left out. Retries, crash limits and
                # static skips then account for this shard's cases only.
                if portable in exclusions or (name in split_files and portable not in assigned_set):
                    deselect_by_file.setdefault(str(root / name), set()).add(display)
            # --- units + dispatch binding ---
            forms_by_portable = {p: (d, c) for p, d, c, _m in forms}
            raw_pairs: tuple[tuple[str, tuple[str, ...]], ...]
            if selection.isolation == "test":
                units = sorted(forms_by_portable[p][1] for p in assigned_set)
                granularity = "test"
                raw_pairs = tuple(
                    sorted(
                        (forms_by_portable[p][1], (forms_by_portable[p][0],)) for p in assigned_set
                    )
                )
            elif selection.isolation == "auto":
                # Recorded narrowing (tier-1 delta review): the agreed
                # design expands thread_safe-marked files to per-node
                # units, but planner admission safety-excludes
                # thread_safe nodes, so no valid plan admits one (the
                # roster gate above enforces that). Auto therefore
                # dispatches whole files for the admitted roster, with
                # safety-excluded nodes deselected per file.
                units = sorted({str(root / name) for name in assignment.files})
                granularity = "mixed"
                auto_raw_map: dict[str, list[str]] = {}
                for portable in assigned_set:
                    display, _canonical = forms_by_portable[portable]
                    file_key = str(root / portable.partition("::")[0])
                    auto_raw_map.setdefault(file_key, []).append(display)
                raw_pairs = tuple(sorted((k, tuple(sorted(v))) for k, v in auto_raw_map.items()))
            else:
                # file: whole assigned files as units.
                units = sorted({str(root / name) for name in assignment.files})
                granularity = "file"
                raw_map: dict[str, list[str]] = {}
                for portable in assigned_set:
                    display, _canonical = forms_by_portable[portable]
                    file_key = str(root / portable.partition("::")[0])
                    raw_map.setdefault(file_key, []).append(display)
                raw_pairs = tuple(sorted((k, tuple(sorted(v))) for k, v in raw_map.items()))
            if resume:
                # Escalation may have expanded the saved unit list; resume
                # must reuse it verbatim or the saved fingerprint can
                # never match (tier-2 I2-Important). Units outside the
                # assigned universe fall through to the computed list and
                # the runner's fingerprint refusal preserves started.
                _prior_units_state = load_run_state(state_file)
                if _prior_units_state is not None and _prior_units_state.units:
                    _assigned_units = _cases_by_unit(root, assigned_set, forms_by_portable)
                    _candidate = [u for u in _prior_units_state.units if u in _assigned_units]
                    if _candidate and len(_candidate) == len(_prior_units_state.units):
                        units = _candidate
                        raw_pairs = tuple(
                            sorted(
                                (
                                    u,
                                    tuple(
                                        sorted(forms_by_portable[p][0] for p in _assigned_units[u])
                                    ),
                                )
                                for u in units
                            )
                        )
            binding2 = _dataclass_replace(
                binding,
                attempt_dir=attempt_dir,
                raw_nodeids_by_file=raw_pairs,
                vector_parents=tuple(
                    (f, tuple(sorted(n)))
                    for f, n in sorted(parents.items())
                    if f not in {str(root / name) for name in split_files}
                ),
                split_parents=tuple(
                    (str(root / name), tuple(sorted(parents[str(root / name)])), streams)
                    for name, streams in plan.split_files
                    if name in split_files
                ),
            )
            pytest_args = _build_pytest_args(
                module=module_resolved,
                interface=plan.requested_interface,
                timeout=180,
                category=selection.category,
                match=selection.match,
                marker=_combine_marker(
                    selection.marker,
                    skip_slow=selection.skip_slow,
                    only_slow=selection.only_slow,
                ),
                include_pin_arg=False,
                pin=pin,
                so_pin=so_pin,
                slot=plan.slot_selector_value,
                destructive=selection.destructive,
                ckr_strict=selection.ckr_strict,
                rv_trace=False,
                rv_trace_compact=None,
                output="json",
                output_file=str(results_path),
                include_machine_report_args=False,
                verbose=False,
                key_inject="off",
                wrap_key_source="bootstrap",
                wrap_key_label=None,
                wrap_key_handle=None,
                wrap_mech=None,
                wrap_rsa_bits=2048,
                wrap_oaep_hash="auto",
                allow_external_provision=False,
                external_provision_cmd=None,
                vendor_mechanism=None,
            )
            if public_profile:
                pytest_args.extend(PUBLIC_PROFILE_PYTEST_ARGS)
            pytest_args = append_closed_policy_args(
                pytest_args, pinned_ini=pinned_ini, root=root, manifest_path=manifest_path
            )
            runner_rc = run_isolated_pytest_units(
                units,
                pytest_args,
                deselect_by_file=deselect_by_file,
                baseline_fingerprint=baseline_fingerprint,
                timeout=180,
                unit_test_counts=Counter(str(root / n.partition("::")[0]) for n in assigned),
                state_file=state_file,
                policy_file=None,
                report_config=report_config,
                resume=resume,
                stop_on_failure=False,
                console=console,
                granularity=cast("Any", granularity),
                max_crashes_per_file=10,
                counters_barrier_plan=barrier_plan,
                shard_binding=binding2,
                on_state_accepted=guard_own_result if guard_result_late else None,
                **(
                    {
                        "workers": worker_set.run_workers(
                            pytest_args,
                            _worker_recheck(
                                module_resolved, plan.requested_interface, 120, census_counters
                            ),
                        )
                    }
                    if worker_set is not None and several_workers
                    else {}
                ),
            )
            # Fold counted-preflight evidence into the merged report and
            # refresh call_counters, exactly as legacy CLI does (tier-2
            # R6 I2): without this the census records sit only in the
            # evidence file and planned-mode counters undercount.
            _fold_preflight_evidence(report_config, _preflight_evidence_path, "json", console)
            run_selection = _effective_run_selection(
                marker=selection.marker,
                skip_slow=selection.skip_slow,
                only_slow=selection.only_slow,
                match=selection.match,
                category=selection.category,
                targets=None,
                slot=plan.slot_selector_value,
            )
            if worker_set is not None:
                worker_set.describe_selection(run_selection)
            _stamp_completed_run(
                results_path=results_path,
                state_file=state_file,
                clock=provenance_mod.RunClock(
                    started_at=started_at,
                    mono_start=mono_start,
                    mode="resume" if resume else "fresh",
                    isolation=granularity,
                    selection=run_selection,
                ),
                finished_at=provenance_mod.utc_now_z(),
                mono_end=time.monotonic(),
            )
            # --- outcomes / diagnostics materialization ---
            from pkcs11_check.core._report_records import (
                _DIAGNOSTIC_COUNTS,
                _ISOLATED_UNIT_REPORT_TYPE,
                _LOGICAL_TEST_OUTCOMES,
                _build_detail_from_report_records,
                _marker_is_wellformed,
                _report_record_cache_path,
                _segment_is_supplement,
                _split_report_segments,
            )
            from pkcs11_check.core._unit_details import (
                _effective_unit_status,
                _special_test_entry_from_result,
            )

            jsonl_path = report_config.jsonl_path if report_config else None
            detail: Any = None
            if jsonl_path is not None and jsonl_path.is_file():
                detail = _build_detail_from_report_records(iter_report_log_records(jsonl_path))
            if detail is None and results_path.is_file():
                # All-static-skip shards leave no report records at all;
                # the runner summary is the remaining durable evidence.
                try:
                    _summary = dict(
                        json.loads(results_path.read_text(encoding="utf-8")).get("summary") or {}
                    )
                    detail = {
                        "counts": {
                            k: int(_summary.get(k, 0))
                            for k in (
                                "passed",
                                "failed",
                                "skipped",
                                "xfailed",
                                "xpassed",
                                "error",
                                "crashed",
                                "timeout",
                            )
                        },
                        "tests": [],
                        _LOGICAL_TEST_OUTCOMES: {},
                        _DIAGNOSTIC_COUNTS: {},
                        "incomplete": bool(_summary.get("incomplete")),
                    }
                except (OSError, ValueError, TypeError):
                    detail = None
            try:
                final_state = load_run_state(state_file)
            except Exception:  # noqa: BLE001 - unreadable state: unknown cleanup, no overlays
                final_state = None
            accounted: dict[str, str] = {}
            invalid_evidence = detail is None
            diag_counts: dict[str, int] = {}
            detail_incomplete = True
            diag_rows: list[dict[str, Any]] = []
            counts_adj_extra: dict[str, int] = {}
            published_projection: dict[str, int] = {}
            node_counts: dict[str, int] = {}  # one for each test, and the other findings
            multi_segment_evidence = False
            skip_overlay_total = 0
            if detail is not None:
                detail_incomplete = bool(detail.get("incomplete"))
                diag_counts = {
                    str(k): int(v) for k, v in dict(detail.get(_DIAGNOSTIC_COUNTS) or {}).items()
                }
                logical = dict(detail.get(_LOGICAL_TEST_OUTCOMES) or {})
                display_to_portable = {d: p for p, d, _c, _m in forms}
                canonical_to_portable = {
                    spelling: p
                    for p, _d, c, _m in forms
                    for spelling in _nodeid_spellings(str(root / p.partition("::")[0]), c)
                }
                # Runner state statuses by unit (structured evidence for
                # synthetic detection and the crash overlay below).
                state_status_by_unit: dict[str, str] = {}
                _result_by_target: dict[str, Any] = {}
                if final_state is not None:
                    for _res in final_state.results or []:
                        _rt = getattr(_res, "target", None)
                        _rs = getattr(_res, "status", None)
                        if isinstance(_rt, str) and isinstance(_rs, str):
                            state_status_by_unit[_rt] = _rs
                            _result_by_target[_rt] = _res
                # Effective diagnostic counts (tier-2 R8 C2): the
                # summary builder sums per-unit _DIAGNOSTIC_COUNTS
                # additively, while the merged reducer keeps only
                # the strongest lifecycle event. Aggregate the
                # diagnostic component separately from logical node
                # outcomes: per-unit sums over worker-unit and
                # final-state result caches (max with merged for
                # merged-only supplemental records). diag_counts is
                # rebound so diag rows + the strict equation share
                # the builder-additive totals; the merged values are
                # kept in diag_counts_merged for the delta applied
                # to the equation/projection baselines.
                diag_counts_merged = dict(diag_counts)
                _diag_targets = set(units) | set(_result_by_target)
                _per_unit_diag_totals: dict[str, int] = {}
                _diag_cache_details: dict[str, list[tuple[Mapping[str, Any], int | None]]] = {}
                _cache_synthetic_nodeids: set[str] = set()
                for _dtarget in sorted(_diag_targets):
                    _dcache = _report_record_cache_path(state_file, _dtarget)
                    if not _dcache.is_file():
                        continue
                    _drecords = list(iter_report_log_records(_dcache))
                    for _drec in _drecords:
                        if _drec.get("$report_type") != "TestReport":
                            continue
                        _dnid = _drec.get("nodeid")
                        _dprops = _drec.get("user_properties")
                        if not isinstance(_dnid, str) or not isinstance(_dprops, list):
                            continue
                        for _dpair in _dprops:
                            if (
                                isinstance(_dpair, (list, tuple))
                                and len(_dpair) == 2
                                and _dpair[0] == "pkcs11_classification"
                                and isinstance(_dpair[1], list)
                                and any(
                                    isinstance(_dcls, dict)
                                    and isinstance(_dcls.get("detail"), dict)
                                    and _dcls["detail"].get("mode") == "abrupt-exit"
                                    for _dcls in _dpair[1]
                                )
                            ):
                                _cache_synthetic_nodeids.add(_dnid)
                    # Per-SEGMENT details (tier-1 delta F4): a
                    # multi-segment cache rebuilds lifecycle events
                    # strongest-per-cache in one builder call; the
                    # builder merges attempts additively, so sum
                    # _DIAGNOSTIC_COUNTS per SessionStart segment.
                    _dsegments: list[list[Mapping[str, Any]]] = []
                    _dcur: list[Mapping[str, Any]] = []
                    for _drec in _drecords:
                        if _drec.get("$report_type") == "SessionStart" and _dcur:
                            _dsegments.append(_dcur)
                            _dcur = []
                        _dcur.append(_drec)
                    if _dcur:
                        _dsegments.append(_dcur)
                    _seg_details: list[tuple[Mapping[str, Any], int | None]] = []
                    for _dseg in _dsegments:
                        _dseg_detail: Mapping[str, Any] | None = _build_detail_from_report_records(
                            _dseg
                        )
                        if not isinstance(_dseg_detail, Mapping):
                            continue
                        _datt: int | None = None
                        for _dseg_rec in _dseg:
                            if _dseg_rec.get("$report_type") == _ISOLATED_UNIT_REPORT_TYPE:
                                _aval = _dseg_rec.get("attempt")
                                if type(_aval) is int:
                                    _datt = _aval
                                    break
                        _seg_details.append((_dseg_detail, _datt))
                        for _dk, _dv in dict(_dseg_detail.get(_DIAGNOSTIC_COUNTS) or {}).items():
                            if type(_dv) is int and _dv:
                                _per_unit_diag_totals[str(_dk)] = (
                                    _per_unit_diag_totals.get(str(_dk), 0) + _dv
                                )
                    if _seg_details:
                        _diag_cache_details[_dtarget] = _seg_details
                for _dk, _dv in _per_unit_diag_totals.items():
                    if _dv > diag_counts.get(_dk, 0):
                        diag_counts[_dk] = _dv
                # Synthetic abrupt-exit records are identified by
                # STRUCTURED runner evidence in the raw report log: the
                # appended TestReport carries a pkcs11_classification
                # user property with detail.mode == "abrupt-exit"
                # (tier-2 R4 B2: free-text stamps in longrepr are
                # forgeable by ordinary assertion text, and builder
                # entries drop the structured property, so scan the raw
                # records directly).
                synthetic_by_nodeid: dict[str, str] = {}
                if jsonl_path is not None and jsonl_path.is_file():
                    for _rec in iter_report_log_records(jsonl_path):
                        if _rec.get("$report_type") != "TestReport":
                            continue
                        _rnid = _rec.get("nodeid")
                        _rout = _rec.get("outcome")
                        if not isinstance(_rnid, str) or not isinstance(_rout, str):
                            continue
                        _props = _rec.get("user_properties")
                        if not isinstance(_props, list):
                            continue
                        for _pair in _props:
                            if not (isinstance(_pair, (list, tuple)) and len(_pair) == 2):
                                continue
                            if _pair[0] != "pkcs11_classification" or not isinstance(
                                _pair[1], list
                            ):
                                continue
                            for _cls in _pair[1]:
                                if (
                                    isinstance(_cls, dict)
                                    and isinstance(_cls.get("detail"), dict)
                                    and _cls["detail"].get("mode") == "abrupt-exit"
                                ):
                                    synthetic_by_nodeid[_rnid] = _rout
                synthetic_counts: dict[str, int] = {}
                synthetic_portables: set[str] = set()
                for key, outcome in logical.items():
                    portable_id: str | None = display_to_portable.get(
                        key
                    ) or canonical_to_portable.get(key)
                    if portable_id is None:
                        if "::" in str(key):
                            invalid_evidence = True
                        continue
                    if portable_id not in assigned_set:
                        invalid_evidence = True
                        continue
                    if key in synthetic_by_nodeid:
                        # Abrupt-exit synthetic verdict for this node: the
                        # ledger outcome is crashed; counts normalize the
                        # synthetic failed row out below. The synthetic
                        # verdict supersedes the real call verdict for the
                        # same node (both logical keys may be present):
                        # decrement the replaced outcome (order-free).
                        _prev_outcome = accounted.get(portable_id)
                        if _prev_outcome is not None and _prev_outcome != "crashed":
                            counts_adj_extra[_prev_outcome] = (
                                counts_adj_extra.get(_prev_outcome, 0) - 1
                            )
                        accounted[portable_id] = "crashed"
                        synthetic_portables.add(portable_id)
                        counts_adj_extra["crashed"] = counts_adj_extra.get("crashed", 0) + 1
                        _syn_outcome = synthetic_by_nodeid[key]
                        synthetic_counts[_syn_outcome] = synthetic_counts.get(_syn_outcome, 0) + 1
                    elif portable_id in synthetic_portables:
                        # Real-verdict key arriving after the synthetic
                        # crash verdict for the same node: crash stands,
                        # and its counts row normalizes out.
                        counts_adj_extra[str(outcome)] = counts_adj_extra.get(str(outcome), 0) - 1
                    else:
                        accounted[portable_id] = str(outcome)
                # Unit membership for overlays (file unit and node unit keys).
                assigned_by_unit = _cases_by_unit(root, assigned_set, forms_by_portable)
                units_set = set(units)
                # File-keyed synthetics are unrepresented in accounted:
                # normalize their counts out here; the state overlay
                # re-accounts the unit's remaining nodes as crashed.
                # (Canonical synthetics were normalized in the logical
                # loop above.)
                synthetic_units: set[str] = set()
                for _nid, _eout in synthetic_by_nodeid.items():
                    if _nid in units_set:
                        synthetic_units.add(_nid)
                        if _nid not in canonical_to_portable and _nid not in display_to_portable:
                            synthetic_counts[_eout] = synthetic_counts.get(_eout, 0) + 1
                # Typed diagnostics: entries not represented in accounted,
                # plus per-outcome remainders vs diagnostic_counts.
                accounted_rows: dict[str, int] = {}
                # Diagnostic entry source (tier-2 R9 C2): per-unit
                # cache details preserve EVERY lifecycle diagnostic
                # (both C_Finalize errors); the merged reducer keeps
                # only the strongest. Caches partition the merged
                # log, so node entries appear exactly once. Fall back
                # to merged tests when no cache detail exists.
                _diag_entries: list[tuple[Any, str | None, int | None]] = []
                for _dtarget in sorted(_diag_cache_details):
                    for _seg_detail, _seg_attempt in _diag_cache_details[_dtarget]:
                        for _entry in _seg_detail.get("tests") or []:
                            _diag_entries.append((_entry, _dtarget, _seg_attempt))
                # Framing occurrences (tier-2 R11 Important):
                # merged-only entries inherit owner/attempt from
                # the IsolatedUnitReport framing (incl.
                # supplemental <collection> framing) preceding
                # their raw record in the merged stream.
                _occurrences: dict[tuple[Any, Any], list[tuple[str | None, int | None]]] = {}
                if jsonl_path is not None and jsonl_path.is_file():
                    _cur_target: str | None = None
                    _cur_attempt: int | None = None
                    for _orec in iter_report_log_records(jsonl_path):
                        _ort = _orec.get("$report_type")
                        if _ort == _ISOLATED_UNIT_REPORT_TYPE:
                            _ot = _orec.get("target")
                            _cur_target = _ot if isinstance(_ot, str) else None
                            _oa = _orec.get("attempt")
                            _cur_attempt = _oa if type(_oa) is int else None
                        elif _ort == "TestReport":
                            _ok = (_orec.get("nodeid"), _orec.get("outcome"))
                            _occurrences.setdefault(_ok, []).append((_cur_target, _cur_attempt))
                        elif _ort == "CollectReport" and _orec.get("outcome") == "failed":
                            _cnid = str(_orec.get("nodeid") or "")
                            _cfile = _cnid.split("::", 1)[0] or "<collection>"
                            _ok = (_cnid or _cfile, "error")
                            _occurrences.setdefault(_ok, []).append((_cur_target, _cur_attempt))
                        elif _ort == "TeardownFinalize":
                            _ok = ("C_Finalize::teardown", _orec.get("outcome"))
                            _occurrences.setdefault(_ok, []).append((_cur_target, _cur_attempt))

                def _entry_key(_e: Any) -> tuple[Any, Any]:
                    if isinstance(_e, Mapping):
                        return (_e.get("nodeid"), _e.get("outcome"))
                    return (None, None)

                if _diag_entries:
                    # Merged-only diagnostics preserved (tier-2 R10
                    # C2): entries present in the merged detail but
                    # in no unit cache (supplemental streams) join by
                    # multiplicity excess per (nodeid, outcome).

                    _per_unit_keys: dict[tuple[Any, Any], int] = {}
                    for _entry, _t, _a in _diag_entries:
                        _k = _entry_key(_entry)
                        _per_unit_keys[_k] = _per_unit_keys.get(_k, 0) + 1
                    for _entry in detail.get("tests") or []:
                        _k = _entry_key(_entry)
                        _have = _per_unit_keys.get(_k, 0)
                        if _have > 0:
                            _per_unit_keys[_k] = _have - 1
                            _occ = _occurrences.get(_k)
                            if _occ:
                                _occ.pop(0)
                        else:
                            _occ = _occurrences.get(_k)
                            _unit_hit, _att_hit = _occ.pop(0) if _occ else (None, None)
                            _diag_entries.append((_entry, _unit_hit, _att_hit))
                else:
                    _diag_entries = []
                    for _e in detail.get("tests") or []:
                        _occ = _occurrences.get(_entry_key(_e))
                        _u_hit, _a_hit = _occ.pop(0) if _occ else (None, None)
                        _diag_entries.append((_e, _u_hit, _a_hit))
                _union_diag_counts: dict[str, int] = {}
                for entry, _diag_unit, _diag_attempt in _diag_entries:
                    if not isinstance(entry, Mapping):
                        continue
                    nid = entry.get("nodeid")
                    outcome = entry.get("outcome")
                    if not isinstance(outcome, str):
                        continue
                    if isinstance(nid, str) and (
                        nid in synthetic_by_nodeid or nid in _cache_synthetic_nodeids
                    ):
                        continue  # synthetic abrupt-exit record, handled above
                    portable_id = (
                        display_to_portable.get(nid) or canonical_to_portable.get(nid)
                        if isinstance(nid, str)
                        else None
                    )
                    if portable_id is not None and portable_id in assigned_set:
                        # Phase record of an assigned logical test: the
                        # winner is already represented in outcomes; loser
                        # phases are never diagnostic_counts material.
                        continue
                    # Union floor counts diagnostic material only
                    # (post-assigned-skip): logical node entries are
                    # already in counts as outcomes, never diag increments.
                    _union_diag_counts[outcome] = _union_diag_counts.get(outcome, 0) + 1
                    if entry.get("evidence_type") == "collection":
                        kind = "collection"
                    elif isinstance(nid, str) and ("teardown" in nid or "finalize" in nid.lower()):
                        kind = "lifecycle"
                    else:
                        kind = "harness"
                    diag_rows.append(
                        {
                            "kind": kind,
                            "outcome": outcome,
                            "count": 1,
                            "nodeid": nid if isinstance(nid, str) else None,
                            "detail": {
                                "unit": _diag_unit,
                                "attempt": _diag_attempt,
                            },
                        }
                    )
                    accounted_rows[outcome] = accounted_rows.get(outcome, 0) + 1
                # Effective totals cover the union (tier-1 delta):
                # per-unit sums plus merged-only excess can exceed
                # max(merged, per-unit) when a strongest-collapse
                # coexists with a supplemental merged entry -- the
                # union count is the floor that keeps remainders
                # non-negative while preserving every emitted row.
                for _uk, _uv in _union_diag_counts.items():
                    if _uv > diag_counts.get(_uk, 0):
                        diag_counts[_uk] = _uv
                for outcome_name, total in sorted(diag_counts.items()):
                    remainder = total - accounted_rows.get(outcome_name, 0)
                    if remainder < 0:
                        invalid_evidence = True
                    elif remainder > 0:
                        diag_rows.append(
                            {
                                "kind": "harness",
                                "outcome": outcome_name,
                                "count": remainder,
                                "nodeid": None,
                                "detail": {"aggregated": True},
                            }
                        )
                # Static-skip overlay: cache markers expand to skipped
                # outcomes for the unit's remaining assigned nodes.
                # Reconciliation: the detail builder's static-marker
                # branch (all counts zero) already counts skipped for
                # all-skip shards, so only the uncounted remainder is
                # added below (tracked in skip_overlay_total).
                skip_overlay_total = 0
                for unit in units:
                    cache_path = _report_record_cache_path(state_file, unit)
                    if not cache_path.is_file():
                        continue
                    marker: Any = None
                    for rec in iter_report_log_records(cache_path):
                        if rec.get("$report_type") == _ISOLATED_UNIT_REPORT_TYPE and (
                            _marker_is_wellformed(rec)
                        ):
                            marker = rec
                    if marker is None:
                        continue
                    if str(marker["reason"]).startswith("unprovable-"):
                        continue
                    skipped_count = int(marker["skipped"])
                    remaining = sorted(
                        p for p in assigned_by_unit.get(unit, set()) if p not in accounted
                    )
                    if len(remaining) == skipped_count:
                        for portable_id in remaining:
                            accounted[portable_id] = "skipped"
                        skip_overlay_total += skipped_count
                    elif skipped_count or remaining:
                        invalid_evidence = True
                if skip_overlay_total:
                    _detail_counts = dict(detail.get("counts") or {})
                    _already_counted_skipped = 0
                    if not logical and not any(diag_counts.values()):
                        _already_counted_skipped = int(_detail_counts.get("skipped", 0) or 0)
                    _skip_extra = skip_overlay_total - _already_counted_skipped
                    if _skip_extra < 0:
                        invalid_evidence = True
                    elif _skip_extra:
                        counts_adj_extra["skipped"] = (
                            counts_adj_extra.get("skipped", 0) + _skip_extra
                        )
                # Crash attribution (tier-2 R4 B1, spec contract):
                # runner-control evidence supplies per-node outcomes only
                # where the runner identifies the node. The runner phase
                # tracker names the unfinished culprit (setup seen, no
                # teardown): that node's call verdict is superseded by
                # the death outcome. Other started-but-unreported nodes
                # (at most one mid-flight per sequential death) take the
                # death outcome. The never-started remainder stays
                # unaccounted behind ONE unit-death diagnostic (spec:
                # diagnostics never fill a missing node; the runner
                # summary likewise counts the death once). A death with
                # no identified node (e.g. destructor crash after
                # SessionFinish) still emits that diagnostic.
                # crash_limited abandons whole units: every abandoned
                # node carries the crash_limited outcome (spec), taken
                # directly from runner results (mixed mode records them
                # without adding targets to the unit list).
                from pkcs11_check.core._crash_classify import (
                    _identify_crash_culprit_from_records,
                )

                started_portables: set[str] = set()
                if jsonl_path is not None and jsonl_path.is_file():
                    for _rec in iter_report_log_records(jsonl_path):
                        # A receipt counts a node from its first phase record on. One that
                        # died in its setup stays unaccounted, with a unit-death diagnostic.
                        if _rec.get("$report_type") != "TestReport":
                            continue
                        _enid = _rec.get("nodeid")
                        if isinstance(_enid, str):
                            _mapped = display_to_portable.get(_enid) or canonical_to_portable.get(
                                _enid
                            )
                            if _mapped is not None:
                                started_portables.add(_mapped)
                unit_death_counts: dict[str, int] = {}

                def _unit_segment_deaths(
                    unit: str, default_kind: str
                ) -> tuple[dict[str, str], dict[str, int]]:
                    # Per-segment death attribution (tier-2 R6 I1 +
                    # R7 C1 + R9 C1): every SessionStart segment in
                    # the unit cache (fallback: merged log) is a
                    # death candidate with its OWN kind -- the final
                    # file status must not relabel a confirmation
                    # crash as timeout (or vice versa). Kind evidence:
                    # TimeoutExpired record -> timeout; CallCountersLost
                    # end_state timeout -> timeout, crashed/killed ->
                    # crashed (unknown falls through: clean exits
                    # included); no SessionFinish -> unit default kind
                    # (signal/exit abrupt end). A node's final outcome
                    # is its LAST death kind; deaths it supersedes
                    # (earlier kind, dropped timeout-confirmation
                    # passes, culprit-less segments) return as
                    # unrepresented diagnostics -- mirroring the
                    # runner (crash-confirmation retains
                    # outcome=crashed even when confirmation passes;
                    # timeout-confirmation passes in isolation and
                    # leaves an unattributed file timeout).
                    _unit_nodes = assigned_by_unit.get(unit, set())

                    def _segment_kind(
                        seg: list[Mapping[str, Any]], obs_kind: str | None
                    ) -> str | None:
                        _has_finish = False
                        for _r in seg:
                            _rt = _r.get("$report_type")
                            if _rt == "TimeoutExpired":
                                return "timeout"
                            if _rt == "SessionFinish":
                                _has_finish = True
                        # Outer process disposition (tier-2 R10 C1):
                        # a signal/kill/exception/abrupt-exit observation
                        # is a death even when the segment finished
                        # cleanly (destructor SIGSEGV after
                        # SessionFinish, counters already committed).
                        if obs_kind == "timeout":
                            return "timeout"
                        if obs_kind in _DIED_KINDS:
                            return "crashed"
                        for _r in seg:
                            if _r.get("$report_type") == "CallCountersLost":
                                _es = _r.get("end_state")
                                if _es == "timeout":
                                    return "timeout"
                                if _es in {"crashed", "killed"}:
                                    return "crashed"
                        return None if _has_finish else default_kind

                    def _deaths_from(
                        records: list[Mapping[str, Any]], *, require_touch: bool
                    ) -> tuple[dict[str, str], dict[str, int]]:
                        # Shared split rule (tier-2 R13 F1): break
                        # before SessionStart and before a second
                        # marker; supplement-tagged segments are
                        # skipped below without consuming an ordinal.
                        _segments = _split_report_segments(records)
                        _per_segment = [
                            _identify_crash_culprit_from_records(_seg) for _seg in _segments
                        ]

                        def _segment_touches(seg: list[Mapping[str, Any]]) -> bool:
                            # Merged-log fallback segments belonging to
                            # OTHER units must not become this unit's
                            # unrepresented deaths (tier-1 delta F3).
                            for _r in seg:
                                if (
                                    _r.get("$report_type") == _ISOLATED_UNIT_REPORT_TYPE
                                    and str(_r.get("target", "")) == unit
                                ):
                                    return True
                                _nid = _r.get("nodeid")
                                if isinstance(_nid, str) and (
                                    display_to_portable.get(_nid) in _unit_nodes
                                    or canonical_to_portable.get(_nid) in _unit_nodes
                                ):
                                    return True
                            return False

                        _node_outcomes: dict[str, str] = {}
                        _deaths: list[tuple[str | None, str]] = []
                        # Nodes with an attributed earlier death (tier-2
                        # R13 F3): a later culprit-less dying segment
                        # (confirmation completing its tests, then
                        # hanging/crashing at exit) attributes its kind
                        # to the exactly-one candidate that completed
                        # there -- for timeout culprits AND crash
                        # culprits alike (last death kind wins).
                        _dropped_timeout: set[str] = set()
                        _unit_seg_idx = 0
                        _seen_session = False
                        for _idx, _seg in enumerate(_segments):
                            # Recovery-supplement framing is not a
                            # launch (tier-2 R13 F1): neither dies nor
                            # consumes a process-observation ordinal.
                            # Untagged marker-only segments (genuine
                            # empty launches) still consume theirs.
                            if _segment_is_supplement(_seg):
                                continue
                            _seg_types = {_r.get("$report_type") for _r in _seg}
                            _has_start = "SessionStart" in _seg_types
                            _has_test = "TestReport" in _seg_types
                            # Framing prefix (tier-2 R11/R12): on the
                            # merged path, segments before the first
                            # SessionStart without tests are stream
                            # bookkeeping, not launches -- neither die
                            # nor consume an observation. On the cache
                            # path (require_touch=False) a marker-only
                            # head segment IS an empty first launch and
                            # consumes its ordinal. Mid-stream
                            # marker-only segments are launches (empty
                            # child streams): kind from the observation
                            # alone, death unattributed by node.
                            if (
                                require_touch
                                and not _seen_session
                                and not _has_start
                                and not _has_test
                            ):
                                continue
                            if _has_start:
                                _seen_session = True
                            _is_empty_segment = not _has_start and not _has_test
                            if require_touch and not _segment_touches(_seg):
                                continue
                            _obs_kind = (
                                _obs_kinds[_unit_seg_idx]
                                if _unit_seg_idx < len(_obs_kinds)
                                else None
                            )
                            _obs_role = (
                                _obs_roles[_unit_seg_idx]
                                if _unit_seg_idx < len(_obs_roles)
                                else None
                            )
                            _unit_seg_idx += 1
                            if _is_empty_segment:
                                _kind = (
                                    "timeout"
                                    if _obs_kind == "timeout"
                                    else "crashed"
                                    if _obs_kind in _DIED_KINDS
                                    else None
                                )
                            else:
                                _kind = _segment_kind(_seg, _obs_kind)
                            if _kind is None:
                                continue
                            _culprit, _completed = _per_segment[_idx]
                            _mapped = (
                                (
                                    display_to_portable.get(_culprit)
                                    or canonical_to_portable.get(_culprit)
                                )
                                if isinstance(_culprit, str)
                                else None
                            )
                            if _mapped is None or _mapped not in _unit_nodes:
                                # Confirmation-target attribution
                                # (tier-2 R11 C1): a crashed segment
                                # whose tests all COMPLETED (destructor
                                # death after SessionFinish) has no
                                # phase culprit, but the runner records
                                # the confirmation target -- the
                                # dropped timeout culprit completing
                                # here -- as crashed. Attribute when
                                # exactly one dropped candidate
                                # completed in this segment.
                                # Confirmation-role gate (tier-2 R14
                                # M2): only a confirmation launch may
                                # absorb its exactly-one candidate; a
                                # full relaunch dying at exit stays an
                                # unattributed unit death. Unknown
                                # (legacy) roles keep the attribution.
                                if (
                                    _kind in {"crashed", "timeout"}
                                    and _dropped_timeout
                                    and _obs_role in (None, "confirmation")
                                ):
                                    _completed_mapped: set[str] = set()
                                    for _done in _completed:
                                        _dm = display_to_portable.get(_done) or (
                                            canonical_to_portable.get(_done)
                                        )
                                        if _dm is not None:
                                            _completed_mapped.add(_dm)
                                    _candidates = _dropped_timeout & _completed_mapped
                                    if len(_candidates) == 1:
                                        _cand = next(iter(_candidates))
                                        _deaths.append((_cand, _kind))
                                        _node_outcomes[_cand] = _kind
                                        _dropped_timeout.add(_cand)
                                        continue
                                _deaths.append((None, _kind))
                                continue
                            if _kind == "timeout":
                                _completed_later: set[str] = set()
                                for _lc, _lcomp in _per_segment[_idx + 1 :]:
                                    for _done in _lcomp:
                                        _dm = display_to_portable.get(_done) or (
                                            canonical_to_portable.get(_done)
                                        )
                                        if _dm is not None:
                                            _completed_later.add(_dm)
                                if _mapped in _completed_later:
                                    _deaths.append((_mapped, _kind))
                                    _dropped_timeout.add(_mapped)
                                    continue
                            _deaths.append((_mapped, _kind))
                            _node_outcomes[_mapped] = _kind
                            # Crash culprits join the candidate set too
                            # (R13 F3): their confirmation may die
                            # culprit-less at exit with either kind.
                            _dropped_timeout.add(_mapped)
                        _unrepresented: dict[str, int] = {}
                        for _node, _kind in _deaths:
                            if _node is None or _node_outcomes.get(_node) != _kind:
                                _unrepresented[_kind] = _unrepresented.get(_kind, 0) + 1
                        # Leftover observations (tier-2 R11
                        # Important): launches whose child stream was
                        # empty produced an observation but no cache
                        # segment. Retain signal/timeout deaths as
                        # unknown-node unrepresented diagnostics;
                        # exit leftovers stay with the unit-status
                        # fallback diagnostic.
                        if _unit_seg_idx < len(_obs_kinds):
                            for _left_kind in _obs_kinds[_unit_seg_idx:]:
                                if _left_kind in _DIED_KINDS:
                                    _unrepresented["crashed"] = _unrepresented.get("crashed", 0) + 1
                                elif _left_kind == "timeout":
                                    _unrepresented["timeout"] = _unrepresented.get("timeout", 0) + 1
                        return _node_outcomes, _unrepresented

                    def _obs_field(_obs: Any, _name: str) -> Any:
                        if isinstance(_obs, Mapping):
                            return _obs.get(_name)
                        return getattr(_obs, _name, None)

                    # Ordinal binding (tier-1 delta): observation
                    # attempts count per (target, role) while cache
                    # markers count globally per cache -- values are
                    # NOT comparable. Bind by ordinal: nth
                    # target-matching observation in append order
                    # pairs with the nth segment for this unit.
                    _obs_kinds: list[str | None] = []
                    _obs_roles: list[str | None] = []
                    if final_state is not None:
                        for _obs in final_state.process_observations or []:
                            if _obs_field(_obs, "target") != unit:
                                continue
                            _term = _obs_field(_obs, "termination")
                            _tkind = (
                                _term.get("kind")
                                if isinstance(_term, Mapping)
                                else getattr(_term, "kind", None)
                            )
                            _obs_kinds.append(_tkind if isinstance(_tkind, str) else None)
                            _orole = _obs_field(_obs, "role")
                            _obs_roles.append(_orole if isinstance(_orole, str) else None)
                    _cache = _report_record_cache_path(state_file, unit)
                    if _cache.is_file():
                        _outcomes, _unrep = _deaths_from(
                            list(iter_report_log_records(_cache)), require_touch=False
                        )
                        if _outcomes or _unrep:
                            return _outcomes, _unrep
                    if jsonl_path is not None and jsonl_path.is_file():
                        return _deaths_from(
                            list(iter_report_log_records(jsonl_path)), require_touch=True
                        )
                    return {}, {}

                for _cl_target, _cl_status in sorted(state_status_by_unit.items()):
                    if _cl_status != "crash_limited":
                        continue
                    for _pid in sorted(assigned_by_unit.get(_cl_target, set())):
                        if _pid not in accounted:
                            accounted[_pid] = "crash_limited"
                            counts_adj_extra["crash_limited"] = (
                                counts_adj_extra.get("crash_limited", 0) + 1
                            )
                # Overlay units: worker units PLUS runner-inserted
                # per-test results (escalation children were never
                # worker units, but their deaths account their nodes
                # exactly like worker-unit deaths -- tier-1 delta).
                _overlay_units = list(units) + [
                    _t for _t in sorted(_result_by_target) if "::" in _t and _t not in set(units)
                ]
                for unit in _overlay_units:
                    ustatus = state_status_by_unit.get(unit)
                    if ustatus == "crash_limited":
                        continue  # accounted directly from runner results above
                    if ustatus not in {"crashed", "timeout", "escalated"} and (
                        unit not in synthetic_units
                    ):
                        continue
                    # Escalated units keep their trigger disposition
                    # (tier-2 R6 I1 + tier-1 delta): BOTH timeout and
                    # crash escalations record status "escalated";
                    # _effective_unit_status resolves by returncode
                    # (124 -> timeout, crash rc -> crashed), exactly
                    # as the summary builder does. Never relabel an
                    # escalated crash as timeout or vice versa.
                    if ustatus == "escalated":
                        _esc_result = _result_by_target.get(unit)
                        _eff = (
                            _effective_unit_status([_esc_result])
                            if _esc_result is not None
                            else "crashed"
                        )
                        overlay_outcome = _eff if _eff in {"crashed", "timeout"} else "crashed"
                    elif ustatus == "timeout":
                        overlay_outcome = "timeout"
                    else:
                        overlay_outcome = "crashed"
                    _superseded = False
                    _node_outcomes, _unrepresented = _unit_segment_deaths(unit, overlay_outcome)
                    for _culprit_portable, _culprit_outcome in _node_outcomes.items():
                        if _culprit_portable not in assigned_by_unit.get(unit, set()):
                            continue
                        _prev = accounted.get(_culprit_portable)
                        if _prev is not None and _prev == _culprit_outcome:
                            _superseded = True
                        elif _prev is not None and _prev != _culprit_outcome:
                            counts_adj_extra[_prev] = counts_adj_extra.get(_prev, 0) - 1
                            accounted[_culprit_portable] = _culprit_outcome
                            counts_adj_extra[_culprit_outcome] = (
                                counts_adj_extra.get(_culprit_outcome, 0) + 1
                            )
                            _superseded = True
                        elif _prev is None and _culprit_portable in started_portables:
                            accounted[_culprit_portable] = _culprit_outcome
                            counts_adj_extra[_culprit_outcome] = (
                                counts_adj_extra.get(_culprit_outcome, 0) + 1
                            )
                            _superseded = True
                    remaining_all = sorted(
                        pid for pid in assigned_by_unit.get(unit, set()) if pid not in accounted
                    )
                    started_remaining = [pid for pid in remaining_all if pid in started_portables]
                    for _pid in started_remaining:
                        accounted[_pid] = overlay_outcome
                    if started_remaining:
                        counts_adj_extra[overlay_outcome] = counts_adj_extra.get(
                            overlay_outcome, 0
                        ) + len(started_remaining)
                    _unstarted = [pid for pid in remaining_all if pid not in started_portables]
                    _emitted_diag = False
                    for _dkind, _dcount in sorted(_unrepresented.items()):
                        unit_death_counts[_dkind] = unit_death_counts.get(_dkind, 0) + _dcount
                        counts_adj_extra[_dkind] = counts_adj_extra.get(_dkind, 0) + _dcount
                        diag_rows.append(
                            {
                                "kind": "harness",
                                "outcome": _dkind,
                                "count": _dcount,
                                "nodeid": unit,
                                "detail": {"unit_death": True},
                            }
                        )
                        _emitted_diag = True
                    if not _emitted_diag and not (_superseded or started_remaining):
                        unit_death_counts[overlay_outcome] = (
                            unit_death_counts.get(overlay_outcome, 0) + 1
                        )
                        counts_adj_extra[overlay_outcome] = (
                            counts_adj_extra.get(overlay_outcome, 0) + 1
                        )
                        diag_rows.append(
                            {
                                "kind": "harness",
                                "outcome": overlay_outcome,
                                "count": 1,
                                "nodeid": unit,
                                "detail": {"unit_death": True},
                            }
                        )
                # Strict equation: counts (synthetics normalized out,
                # overlays added) == accounted + diagnostics.
                counts = dict(detail.get("counts") or {})
                # Record projection for published-summary reconcile
                # (tier-2 R6 C1): the legacy summary counts builder
                # RECORDS (a superseded real record and its synthetic
                # abrupt-exit record both count), so it must be checked
                # against these pre-normalization counts, not the node
                # ledger.
                published_projection = {
                    str(_pk): _pv for _pk, _pv in counts.items() if type(_pv) is int
                }
                # Multi-segment evidence (auto-retry): a unit cache
                # with >1 SessionStart segment means the runner
                # retried/deselected within the unit. The summary
                # builder counts per-attempt injections across
                # segments, which the single-segment projection below
                # cannot reproduce; mismatch then downgrades to
                # incomplete (never invalid, never completed -- the
                # counts gate still blocks completion).
                # Scan scope note (tier-1 nit): worker-unit caches
                # only. Escalation child caches are single-segment by
                # construction (retry accumulation happens on file
                # units); if that ever changes the failure direction
                # is false-invalid, never false-completed.
                for _unit in units:
                    _cache = _report_record_cache_path(state_file, _unit)
                    if not _cache.is_file():
                        continue
                    _starts = sum(
                        1
                        for _r in iter_report_log_records(_cache)
                        if _r.get("$report_type") == "SessionStart"
                    )
                    if _starts > 1:
                        multi_segment_evidence = True
                        break
                # Static-skip overlay: the summary builder counts
                # cache-marker skipped nodes even when the merged
                # detail omits them (mixed shards); the all-skip
                # merged branch already counts them. Mirror the
                # equation's remainder formula.
                _already_counted_skipped = (
                    int(counts.get("skipped", 0) or 0)
                    if not logical and not any(diag_counts.values())
                    else 0
                )
                _skip_proj = skip_overlay_total - _already_counted_skipped
                if _skip_proj > 0:
                    published_projection["skipped"] = (
                        published_projection.get("skipped", 0) + _skip_proj
                    )
                # Cache-only synthetics (tier-2 R6 C1 cont.): a signal
                # death's abrupt-exit record lands in the per-unit
                # report-record cache, not the merged log, yet the
                # legacy summary counts it. Add cache synthetics the
                # merged-log scan did not see (deduped by nodeid).
                for _unit in units:
                    _cache = _report_record_cache_path(state_file, _unit)
                    if not _cache.is_file():
                        continue
                    for _rec in iter_report_log_records(_cache):
                        if _rec.get("$report_type") != "TestReport":
                            continue
                        _rnid = _rec.get("nodeid")
                        _rout = _rec.get("outcome")
                        if not isinstance(_rnid, str) or not isinstance(_rout, str):
                            continue
                        if _rnid in synthetic_by_nodeid:
                            continue
                        _props = _rec.get("user_properties")
                        if not isinstance(_props, list):
                            continue
                        for _pair in _props:
                            if not (
                                isinstance(_pair, (list, tuple))
                                and len(_pair) == 2
                                and _pair[0] == "pkcs11_classification"
                                and isinstance(_pair[1], list)
                            ):
                                continue
                            if any(
                                isinstance(_cls, dict)
                                and isinstance(_cls.get("detail"), dict)
                                and _cls["detail"].get("mode") == "abrupt-exit"
                                for _cls in _pair[1]
                            ):
                                published_projection[_rout] = published_projection.get(_rout, 0) + 1
                                synthetic_by_nodeid[_rnid] = _rout
                # Per-unit status injection (tier-2 R6 C1 cont.): the
                # summary builder adds one matching-outcome count for a
                # crashed/timeout/failed unit whose own detail counts
                # carry no such evidence (_report_writers injection,
                # gated on every result completion_verified). A signal
                # death in teardown has no synthetic record at all --
                # this injection is where published crashed=1 comes
                # from -- so the projection must mirror it per unit.
                # Grouped over FINAL-STATE results (not worker units):
                # escalations insert per-test results that were never
                # worker units, and the builder groups by file.
                _grouped_results: dict[str, list[Any]] = {}
                if final_state is not None:
                    for _res in final_state.results or []:
                        _rt = getattr(_res, "target", None)
                        if isinstance(_rt, str):
                            _grouped_results.setdefault(_rt.partition("::")[0], []).append(_res)
                _merged_tests = [
                    _r for _r in (detail.get("tests") or []) if isinstance(_r, Mapping)
                ]
                for _file_key, _results in sorted(_grouped_results.items()):
                    _specials_added: dict[str, int] = {}
                    for _res in _results:
                        _entry = _special_test_entry_from_result(_res)
                        if _entry is None:
                            continue
                        _enid = str(_entry.get("nodeid", ""))
                        _eout = str(_entry.get("outcome", ""))
                        if any(
                            str(_r.get("nodeid", "")) == _enid
                            and str(_r.get("outcome", "")) == _eout
                            for _r in _merged_tests
                        ):
                            continue
                        if _eout in {"crashed", "timeout", "crash_limited", "failed", "error"}:
                            published_projection[_eout] = published_projection.get(_eout, 0) + 1
                            _specials_added[_eout] = _specials_added.get(_eout, 0) + 1
                    _group_counts: dict[str, int] = {}
                    for _res in _results:
                        _cache = _report_record_cache_path(state_file, str(_res.target))
                        if not _cache.is_file():
                            continue
                        _unit_detail = _build_detail_from_report_records(
                            iter_report_log_records(_cache)
                        )
                        if isinstance(_unit_detail, Mapping):
                            for _ck, _cv in dict(_unit_detail.get("counts") or {}).items():
                                if type(_cv) is int:
                                    _group_counts[str(_ck)] = _group_counts.get(str(_ck), 0) + _cv
                    _eff = _effective_unit_status(_results, _group_counts)
                    if _eff not in {"failed", "crashed", "timeout"}:
                        continue
                    if not all(bool(getattr(_r, "completion_verified", False)) for _r in _results):
                        continue
                    _has_evidence = (
                        _group_counts.get(_eff, 0) > 0
                        or _specials_added.get(_eff, 0) > 0
                        or (
                            _eff == "failed"
                            and (
                                _group_counts.get("error", 0) > 0
                                or _specials_added.get("error", 0) > 0
                            )
                        )
                    )
                    # The summary counts each test that crashed or hung, and not one for a file.
                    _file_nodes = {
                        node
                        for unit, nodes in assigned_by_unit.items()
                        if unit.partition("::")[0] == _file_key
                        for node in nodes
                    }
                    _named = 0
                    for _kind in ("crashed", "timeout"):
                        _lost = sum(accounted.get(node) == _kind for node in _file_nodes)
                        _lost -= _group_counts.get(_kind, 0) + _specials_added.get(_kind, 0)
                        if _lost > 0:
                            _named += _lost
                            published_projection[_kind] = published_projection.get(_kind, 0) + _lost
                    if not _has_evidence and not _named:
                        published_projection[_eff] = published_projection.get(_eff, 0) + 1
                # Diagnostic delta (tier-2 R7 C2 + R8 C2): diag_counts
                # now carries builder-additive per-unit sums (see
                # effective-diag computation). Apply the delta over
                # the merged reduction to BOTH baselines (projection
                # and equation counts) so logical outcomes and the
                # diagnostic component stay separately aggregated:
                # e.g. 1 node error + 2 lifecycle errors publishes 3,
                # where merged counts carry 2 and per-unit diag 2.
                for _dk in set(diag_counts) | set(diag_counts_merged):
                    _ddelta = diag_counts.get(_dk, 0) - diag_counts_merged.get(_dk, 0)
                    if _ddelta > 0:
                        published_projection[_dk] = published_projection.get(_dk, 0) + _ddelta
                        counts[_dk] = int(counts.get(_dk, 0)) + _ddelta
                for outcome_name, scount in synthetic_counts.items():
                    counts[outcome_name] = int(counts.get(outcome_name, 0)) - scount
                for outcome_name, ecount in counts_adj_extra.items():
                    counts[outcome_name] = int(counts.get(outcome_name, 0)) + ecount
                accounted_counts: dict[str, int] = {}
                for outcome in accounted.values():
                    accounted_counts[outcome] = accounted_counts.get(outcome, 0) + 1
                for part in (accounted_counts, diag_counts, unit_death_counts):
                    for outcome_name, number in part.items():
                        node_counts[outcome_name] = node_counts.get(outcome_name, 0) + number
                for outcome_name in (
                    set(counts) | set(diag_counts) | set(accounted_counts) | set(unit_death_counts)
                ):
                    if int(counts.get(outcome_name, 0)) != (
                        accounted_counts.get(outcome_name, 0)
                        + diag_counts.get(outcome_name, 0)
                        + unit_death_counts.get(outcome_name, 0)
                    ):
                        invalid_evidence = True
            unaccounted = tuple(sorted(assigned_set - set(accounted)))
            write_whole_text(
                outcomes_path,
                "".join(
                    json.dumps(
                        {"nodeid": nodeid, "outcome": accounted[nodeid]},
                        sort_keys=True,
                        separators=(",", ":"),
                    )
                    + "\n"
                    for nodeid in sorted(accounted)
                ),
            )
            write_whole_text(
                diagnostics_path,
                "".join(
                    json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n"
                    for row in diag_rows
                ),
            )
            # --- cleanup evidence aggregation (FW2 state labels) ---
            # Latest observation per target decides: a bad label fails; a
            # "complete" label verifies; no label verifies only on a
            # clean child exit (provider never loaded, so no finalize
            # evidence can exist -- the FW2 runner gate's own rule). A
            # death-terminated unlabeled attempt (timeout/signal) leaves
            # cleanup unknown, never verified.
            cleanup_evidence = "unknown"
            if final_state is not None:
                latest_by_target: dict[str, Mapping[str, Any]] = {}
                for obs in final_state.process_observations or []:
                    if isinstance(obs, Mapping) and isinstance(obs.get("target"), str):
                        latest_by_target[str(obs["target"])] = obs
                if latest_by_target:
                    # Severity precedence: failed dominates unknown regardless
                    # of target iteration order.
                    cleanup_evidence = "verified"
                    for latest_obs in latest_by_target.values():
                        label = latest_obs.get("cleanup_state")
                        if label in {"dangling", "failed", "contradictory"}:
                            cleanup_evidence = "failed"
                            break
                        termination = latest_obs.get("termination")
                        raw_code = (
                            termination.get("raw_code")
                            if isinstance(termination, Mapping)
                            else None
                        )
                        clean_exit = (
                            isinstance(termination, Mapping)
                            and termination.get("kind") == "exit"
                            and type(raw_code) is int
                            and raw_code in (0, 1)
                        )
                        if not clean_exit:
                            # Death after finalize (destructor crash) or a
                            # killed attempt: cleanup cannot verify.
                            cleanup_evidence = "unknown"
                            continue
                        if label is None or label == "complete":
                            continue
                        # Unknown label string: closed vocabulary,
                        # fail closed on corrupt state.
                        cleanup_evidence = "unknown"
                elif skip_overlay_total and skip_overlay_total == len(assigned):
                    # Every unit static-skipped: no child ever ran, so no
                    # cleanup evidence can exist -- vacuously verified.
                    cleanup_evidence = "verified"
            artifacts = {
                "report": _sha256_file(jsonl_path) if jsonl_path is not None else None,
                "results": _sha256_file(results_path),
                "outcomes": _sha256_file(outcomes_path),
                "diagnostics": _sha256_file(diagnostics_path),
            }
            # Published-summary validation (tier-2 R5 B3): whenever a
            # parseable summary exists, its numeric fields must be true
            # ints; malformed numerics are invalid evidence. The summary
            # counts each test once, as the node ledger above does, also
            # one that passed and then crashed in its teardown. What it
            # counts for a file or a class is not in the ledger: then it
            # is reconciled against the projection of the records
            # (captured above). A mismatch with both is invalid
            # evidence only for a summary claiming completeness
            # (incomplete is False); an already-incomplete summary
            # stays incomplete (exit 1). The node ledger itself is
            # bound to the same builder counts by the strict equation
            # above, so no complete receipt can bypass it. Completion
            # additionally requires incomplete to be explicitly False.
            _published_summary_incomplete = True
            _published_problems = False
            try:
                _published = json.loads(results_path.read_text(encoding="utf-8"))
                _pub_summary = _published.get("summary") if isinstance(_published, dict) else None
            except (OSError, ValueError):
                _published = None
                _pub_summary = None
            if isinstance(_pub_summary, dict):
                _pub_numerics_ok = True
                for _okey, _oval in _pub_summary.items():
                    # child_* are subset metrics excluded from count
                    # equality below, but honest producers always write
                    # true ints there too -- malformed child_* numerics
                    # are invalid evidence like any other field.
                    if _okey == "incomplete":
                        continue
                    if type(_oval) is not int or _oval < 0:
                        _pub_numerics_ok = False
                        break
                _adj_summary: dict[str, int] = {}
                for _okey, _oval in _pub_summary.items():
                    if _okey in {"incomplete", "total", "child_crash", "child_timeout"}:
                        continue
                    if type(_oval) is int:
                        _adj_summary[_okey] = _oval
                if _pub_numerics_ok and all(
                    _adj_summary.get(_okey, 0) == node_counts.get(_okey, 0)
                    for _okey in {*_adj_summary, *node_counts}
                ):
                    published_projection = node_counts
                _pub_projection_ok = _pub_numerics_ok and all(
                    _adj_summary.get(_okey, 0) == published_projection.get(_okey, 0)
                    for _okey in set(_adj_summary) | set(published_projection)
                )
                # Internal arithmetic (tier-2 R7 Important): total
                # presence + total == sum(outcome counts) is a schema
                # property of the summary itself, checked
                # unconditionally -- the multi-segment downgrade
                # below covers ONLY the projection difference, never
                # internal contradictions.
                _pub_internal_ok = _pub_numerics_ok and (
                    "total" in _pub_summary
                    and int(_pub_summary.get("total", -1)) == sum(_adj_summary.values())
                )
                _pub_counts_ok = _pub_projection_ok and _pub_internal_ok
                if _pub_numerics_ok and "total" in _pub_summary:
                    _pub_counts_ok = _pub_counts_ok and int(_pub_summary.get("total", -1)) == sum(
                        published_projection.values()
                    )
                if not _pub_numerics_ok:
                    invalid_evidence = True
                elif not _pub_internal_ok:
                    # Internal contradictions are schema-invalid
                    # regardless of the incomplete flag (tier-2 R8
                    # Important): the multi-segment downgrade covers
                    # only projection divergence of a well-formed
                    # summary, never total arithmetic.
                    invalid_evidence = True
                elif (
                    _pub_summary.get("incomplete") is False
                    and not _pub_counts_ok
                    and not multi_segment_evidence
                ):
                    # Complete claim contradicted by its own projection.
                    invalid_evidence = True
                _published_summary_incomplete = not (
                    _pub_counts_ok
                    and (
                        _pub_summary.get("incomplete") is False
                        or only_a_time_limit_is_open(_published)
                    )
                )
                _published_problems = any(
                    _adj_summary.get(_okey) for _okey in ("failed", "error", "crashed", "timeout")
                )
            # --- verdict ---
            if invalid_evidence:
                return _terminal(
                    reason="invalid_evidence",
                    code=2,
                    exit_class="harness_or_config",
                    state="incomplete",
                    accounted=accounted,
                    unaccounted=unaccounted,
                    artifacts=artifacts,
                    evidence="prefix" if accounted else "none",
                    cleanup=cleanup_evidence,
                    observed_count=observed_count,
                    observed_digest=observed_digest,
                )
            pin_changed = changed_pins.run_is_over(os.environ)
            if pin_changed or runner_rc not in (0, 1):
                return _terminal(
                    reason="pin_changed" if pin_changed else "harness_error",
                    code=2,
                    exit_class="harness_or_config",
                    state="incomplete",
                    accounted=accounted,
                    unaccounted=unaccounted,
                    artifacts=artifacts,
                    evidence="prefix" if accounted else "none",
                    cleanup=cleanup_evidence,
                    observed_count=observed_count,
                    observed_digest=observed_digest,
                )
            findings = any(
                outcome not in {"passed", "skipped", "xfailed", "xpassed"}
                for outcome in accounted.values()
            )
            results_complete = (
                not unaccounted
                and not detail_incomplete
                and all(v is not None for v in artifacts.values())
                and not _published_summary_incomplete
            )
            if (
                results_complete
                and cleanup_evidence == "verified"
                and not (runner_rc == 1 and not findings)
            ):
                code = 1 if findings else 0
                return _terminal(
                    reason=None,
                    code=code,
                    exit_class="finding_or_incomplete" if code == 1 else "clean",
                    state="completed",
                    accounted=accounted,
                    unaccounted=(),
                    artifacts=artifacts,
                    evidence="complete",
                    cleanup=cleanup_evidence,
                    observed_count=observed_count,
                    observed_digest=observed_digest,
                )
            reason = (
                "cleanup_failed"
                if cleanup_evidence == "failed" and not unaccounted and not detail_incomplete
                else "incomplete_evidence"
            )
            # An incomplete row claiming every completed-shape field
            # would contradict itself at the receipt constructor
            # (tier-2 B3). Prefix truthfully bounds salvageable evidence.
            evidence_name = "prefix" if accounted else "none"
            if (
                results_complete
                and cleanup_evidence != "verified"
                and (findings or _published_problems)
            ):
                # The last C_Finalize of a process failed, or the module ended the process, so
                # nobody saw its cleanup. Every test has its result all the same, and the merge
                # needs to know that.
                reason, evidence_name = f"cleanup_{cleanup_evidence}", "complete"
            code = 1
            return _terminal(
                reason=reason,
                code=code,
                exit_class="finding_or_incomplete",
                state="incomplete",
                accounted=accounted,
                unaccounted=unaccounted,
                artifacts=artifacts,
                evidence=evidence_name,
                cleanup=cleanup_evidence,
                observed_count=observed_count,
                observed_digest=observed_digest,
            )
        except (StateFingerprintMismatchError, RunArtifactsLockedError) as exc:
            # Refused resume: preserve the started receipt + evidence.
            console.print(f"[red]Error:[/red] {exc}")
            return 2
        except BaseException as exc:
            if isinstance(exc, typer.Exit) and not armed:
                raise
            code = 2
            if armed and not terminalize_failed and not terminal_written:
                if not isinstance(exc, typer.Exit):
                    console.print(f"[red]Error:[/red] {exc.__class__.__name__}: {exc}")
                _funnel_terminal()
            elif not isinstance(exc, typer.Exit):
                console.print(f"[red]Error:[/red] {exc.__class__.__name__}: {exc}")
            if isinstance(exc, typer.Exit):
                # Receipt truth wins: a post-started Exit(0/1) whose
                # terminal could not carry its class surfaces as the
                # harness exit the receipt records.
                raise typer.Exit(code=code) from exc
            if isinstance(exc, KeyboardInterrupt):
                console.print("[yellow]Interrupted[/yellow] -- run incomplete.")
            raise typer.Exit(code=code) from exc
        finally:
            own_result_guard.close()
            guard_cm.__exit__(None, None, None)
    finally:
        process_log.finish_run()
        for _key, _value in saved_env.items():
            if _value is None:
                os.environ.pop(_key, None)
            else:
                os.environ[_key] = _value
    return 2  # unreachable; chunk2 returns from inside the guard


def _tell_changed_pins() -> bool:
    """Say once which PIN a token has now if a test could not set the configured one back."""
    folder = Path(os.environ[changed_pins.FOLDER_ENV])
    texts = changed_pins.left(folder)
    for text in texts:
        console.print(f"[red]INCOMPLETE[/red] {escape(text)}", highlight=False, soft_wrap=True)
    _said_at_the_end.extend(changed_pins.remarks(folder))
    if folder.exists():
        shutil.rmtree(folder, ignore_errors=True)
    return bool(texts)


@contextmanager
def _end_of_the_run() -> Iterator[None]:
    """Whatever ends the run: say what it left out, and if a token has another PIN than before."""
    _said_at_the_end.clear()
    set_whole_suite(False)
    try:
        with _watch_changed_pins():
            yield
    finally:
        set_whole_suite(False)
        for text in _said_at_the_end:
            console.print(f"[yellow]Note:[/yellow] {escape(text)}", soft_wrap=True)


@contextmanager
def _watch_changed_pins() -> Iterator[None]:
    if changed_pins.FOLDER_ENV in os.environ:
        yield  # another process of this command waits for this one, and does it
        return
    os.environ[changed_pins.FOLDER_ENV] = str(changed_pins.new_folder())
    os.environ.pop(changed_pins.ACCEPTED_ENV, None)
    try:
        yield
    finally:
        changed = _tell_changed_pins()
        del os.environ[changed_pins.FOLDER_ENV]
        os.environ.pop(changed_pins.ACCEPTED_ENV, None)
        if changed:
            raise typer.Exit(2)


@_end_of_the_run()
def test_command(
    ctx: typer.Context,
    module: Path = typer.Option(
        ..., "--module", "-m", callback=absolute_path, help="Path to PKCS#11 module"
    ),
    interface: InterfaceChoice = typer.Option(
        "auto", "--interface", "-i", help="Interface version"
    ),
    sessions: int = typer.Option(
        1,
        "--sessions",
        "-s",
        help="No effect; kept so that old scripts still parse",
        hidden=True,
    ),
    timeout: int = typer.Option(180, "--timeout", "-t", min=1, help="Per-test timeout (seconds)"),
    time_factor: float = typer.Option(
        1.0,
        "--time-factor",
        min=1,
        max=MOST_TIME_FACTOR,
        help="Multiply every time limit, for a slow module such as a simulator",
    ),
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
    uri: Annotated[str | None, typer.Option("--uri", help=URI_HELP)] = None,
    other_slot: Annotated[
        str | None,
        typer.Option(_second_token.OPTION, metavar="INDEX|URI", help=_second_token.HELP),
    ] = None,
    worker_config: Annotated[
        Path | None,
        typer.Option(
            "--worker-config",
            help=(
                "TOML list of independent tokens that share this run; each worker may provide "
                "its own environment and PIN (see docs/commands.md)"
            ),
            rich_help_panel="Advanced",
        ),
    ] = None,
    workers: Annotated[
        int,
        typer.Option(
            "--workers",
            min=1,
            help=(
                "Use up to N independent processes from --worker-config; files are shared among "
                "them, and without TOML the run stays one worker"
            ),
            rich_help_panel="Advanced",
        ),
    ] = 1,
    destructive: bool = typer.Option(
        False, "--destructive", help="Enable destructive tests", rich_help_panel="Advanced"
    ),
    ckr_strict: bool = typer.Option(
        False,
        "--ckr-strict",
        help="Return codes that the CKR tables allow but do not prefer fail instead of xfail",
        rich_help_panel="Advanced",
    ),
    thread_safe: bool = typer.Option(
        False,
        "--thread-safe",
        help="Also let two threads use one session at the same time (may crash the module)",
        rich_help_panel="Advanced",
    ),
    output: ReportChoice = typer.Option(
        "rich", "--output", "-o", "--format", help="Output: rich, json, junit"
    ),
    output_file: str | None = typer.Option(
        None, "--output-file", help="Report file (requires --output json or junit)"
    ),
    junit_file: str | None = typer.Option(
        None,
        "--junit-file",
        help="Also write JUnit XML to PATH (requires --output json)",
    ),
    expected_failures: Path | None = typer.Option(
        None,
        "--expected-failures",
        help="Review observed findings against a TOML file (JSON output).",
    ),
    fail_on_now_passing: bool = typer.Option(
        False,
        "--fail-on-now-passing",
        help="Fail if a reviewed case now passes.",
    ),
    shard_plan: Path | None = typer.Option(
        None, "--shard-plan", help="Run one shard of a plan made by plan-shards"
    ),
    shard_index: int | None = typer.Option(
        None, "--shard-index", help="Shard index within the plan"
    ),
    shard_attempt_id: str | None = typer.Option(
        None, "--shard-attempt-id", help="Bounded attempt identifier (required with --shard-plan)"
    ),
    shard_resource_id: str | None = typer.Option(
        None, "--shard-resource-id", help="Bounded caller resource identifier"
    ),
    shard_runtime_equivalence_sha256: str | None = typer.Option(
        None,
        "--runtime-equivalence-sha256",
        help="SHA-256 of the runtime-equivalence evidence (must match the plan)",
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
        help="Stop at the first failing or crashing unit; without isolation at the first test",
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
        help="Try only this unwrap mechanism: CKM_RSA_AES_KEY_WRAP, CKM_RSA_PKCS_OAEP or "
        "CKM_AES_KEY_WRAP_KWP",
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
    profile_disposable_receipt: Annotated[
        Path | None,
        typer.Option("--profile-disposable-receipt", hidden=True),
    ] = None,
    targets: list[str] = typer.Argument(None, help="Optional pytest paths or nodeids"),
) -> None:
    """Run the PKCS#11 test suite against a module."""
    if not destructive and _pytest_is_told_destructive():
        destructive = True
        console.print(
            "[yellow]Warning:[/yellow] PYTEST_ADDOPTS has --p11-destructive, which counts as"
            " --destructive",
            soft_wrap=True,
        )
    options = _given_settings(
        ctx,
        slot=slot,
        interface=interface,
        pin=pin,
        so_pin=so_pin,
        other_slot=other_slot,
        time_factor=time_factor,
        destructive=destructive,
        rv_trace=rv_trace,
        rv_trace_compact=rv_trace_compact,
        key_inject=key_inject,
        wrap_key_source=wrap_key_source,
        wrap_key_label=wrap_key_label,
        wrap_key_handle=wrap_key_handle,
        wrap_key_value=wrap_key_value,
        wrap_mech=wrap_mech,
        wrap_rsa_bits=wrap_rsa_bits,
        wrap_oaep_hash=wrap_oaep_hash,
        allow_external_provision=allow_external_provision,
        external_provision_cmd=external_provision_cmd,
        isolation=isolation,
        resume=resume,
        stop_on_failure=stop_on_failure,
        state_file=state_file,
        policy_file=policy_file,
        max_crashes_per_file=max_crashes_per_file,
    )
    try:
        settings = load_config(module, **options)
        recover_cmd = _recovery_command(ctx, recover_mode, recover_cmd)
        _check_report_files(ctx, output, output_file, junit_file)
        _keep_inputs(
            {
                "--output-file": output_file,
                "--junit-file": junit_file,
                "--state-file": settings.state_file,
                "--policy-file": settings.policy_file,
            },
            (
                ("--module", module),
                ("the list of disabled tests", settings.disabled_tests_file),
                ("the settings", TOML_FILENAME),
                ("--worker-config", worker_config),
                ("--expected-failures", expected_failures),
                ("--selection-manifest", selection_manifest),
                ("--shard-plan", shard_plan),
                *(("a test file", target.partition("::")[0]) for target in targets or ()),
            ),
        )
        if not ignore_disabled_tests:
            _check_disabled_file(settings.disabled_tests_file)
    except ConfigurationError as exc:
        console.print(f"[red]Error:[/red] {escape(str(exc))}", soft_wrap=True)
        # As for every other early end: a finding of the resumed run stays a finding.
        raise typer.Exit(code=_resume_exit_code(state_file, 2) if resume else 2) from None
    isolation, resume, stop_on_failure = (
        settings.isolation,
        settings.resume,
        settings.stop_on_failure,
    )
    state_file, policy_file = settings.state_file, settings.policy_file
    max_crashes_per_file = settings.max_crashes_per_file
    if isolation == "none" and _supervise.can_supervise() and not show_config:

        def finish(facts: dict[str, Any], returncode: int | None) -> int:
            changed = _tell_changed_pins()  # a signal can end this process right after this
            code = _finish_cut_off_run(
                facts,
                returncode,
                module=module,
                output=output,
                output_file=output_file,
                junit_file=junit_file,
                secrets=_secrets_of_command(options, worker_config),
            )
            return 2 if changed else code

        raise typer.Exit(_supervise.supervise(finish))
    # Refused here, before any module is loaded or artifact touched.
    worker_set = open_worker_set(ctx, worker_config, workers, settings.other_slot)
    # `profile` has no --resume.
    resumable = (worker_set is None or not worker_set.parallel) and not is_profile_run()
    if worker_set is not None:
        # The first target takes the place of --slot or --uri.
        slot, target_uri = worker_set.first.slot or 0, worker_set.first.uri
    else:
        target_uri = canonical_uri(ctx, uri) if uri is not None else None
    try:
        targets = follow_moved_targets(list(targets or []), console=console)
    except MovedTestsError as exc:
        console.print(f"[red]Error:[/red] {escape(str(exc))}")
        raise typer.Exit(code=2) from exc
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
    if target_uri is not None:
        del run_selection["slot_index"]  # Known once preflight has resolved the URI.
    if worker_set is not None:
        worker_set.describe_selection(run_selection)
    if show_config:
        # H-10: report-only; exits before validation, module checks, preflight.
        # log_level belongs to the global callback, so read back its effective
        # value from the root logger the callback already configured.
        # S12: same dead-setting warnings as a real run (parity, not silence).
        _warn_unused_settings(worker_set)
        _warn_ignored_sessions(sessions, isolation)
        _print_show_config(
            {
                "module": str(module),
                "log_level": logging.getLevelName(logging.getLogger().getEffectiveLevel()),
                "output": output,
                **options,
            },
            explicit=options.keys() - {"slot", "interface"},
            hidden={"slot"} if worker_set is not None else (),
        )
        if worker_set is not None:
            console.print(worker_set.summary())
            console.print(worker_set.slots())
        elif target_uri is not None:
            console.print("Slot: the token selected by --uri, resolved when the run starts")
        raise typer.Exit(code=0)
    shard_binding = None
    _shard_requested = any(
        value is not None
        for value in (
            shard_plan,
            shard_index,
            shard_attempt_id,
            shard_resource_id,
            shard_runtime_equivalence_sha256,
        )
    )
    profile_user = native_profile_user()
    if (_shard_requested or profile_user or profile_disposable_receipt is not None) and (
        settings.other_slot is not None
        or (worker_set is not None and any(t.other_slot for t in worker_set.targets))
    ):
        typer.echo(
            f"Error: {_second_token.OPTION} is not available for planned shard or profile runs; "
            "remove it, P11TEST_OTHER_SLOT and other_slot",
            err=True,
        )
        raise typer.Exit(2)
    if isolation == "none" and settings.lost_connection_cmd is not None:
        typer.echo(
            "Error: lost_connection_cmd cannot be used with --isolation none: the other tests "
            "would lose the connection too",
            err=True,
        )
        raise typer.Exit(2)
    if worker_set is not None:
        if profile_user or profile_disposable_receipt is not None:
            typer.echo("Error: --worker-config is not available for profile runs", err=True)
            raise typer.Exit(2)
        if _shard_requested and any(target.uri is not None for target in worker_set.targets):
            typer.echo(
                "Error: planned shard runs select tokens by slot; uri is not available in "
                "--worker-config",
                err=True,
            )
            raise typer.Exit(2)
        if worker_set.parallel:
            for given, option in (
                (isolation == "none", "--isolation none"),
                (resume, _where_set(ctx, "resume")),
                (stop_on_failure, _where_set(ctx, "stop_on_failure")),
                (recover_mode != "off" or recover_cmd is not None, "--recover-mode"),
                (wrap_key_handle is not None, "--wrap-key-handle"),
                (settings.lost_connection_cmd is not None, "lost_connection_cmd"),
            ):
                if given:
                    typer.echo(f"Error: {option} cannot be used with several workers", err=True)
                    raise typer.Exit(2)
    if target_uri is not None and (_shard_requested or profile_disposable_receipt is not None):
        typer.echo(
            "Error: --uri is not available for planned shard or disposable profile runs; "
            "select with --slot.",
            err=True,
        )
        raise typer.Exit(2)
    if profile_disposable_receipt is not None:
        from pkcs11_check.core.characterization.disposable_admission import (
            AdmissionError,
            verify_disposable_receipt,
            verify_profile_targets,
        )

        try:
            if (
                _shard_requested
                or resume
                or selection_manifest is not None
                or destructive
                or allow_external_provision
                or external_provision_cmd is not None
                or recover_mode != "off"
                or recover_cmd is not None
                or key_inject != "off"
                or wrap_key_value is not None
                or wrap_key_source != "bootstrap"
                or wrap_key_label is not None
                or wrap_key_handle is not None
                or pin
                or so_pin
            ):
                raise AdmissionError(
                    "Disposable profiling only admits no-login, dedicated native cases."
                )
            verify_profile_targets(targets or [])
            if (
                settings.allow_external_provision
                or settings.external_provision_cmd
                or settings.wrap_key_value is not None
            ):
                raise AdmissionError(
                    "Disposable profile refuses ambient provisioning or wrapping keys."
                )
            accepted = verify_disposable_receipt(
                profile_disposable_receipt,
                module=module,
                slot=slot,
                interface=interface,
            )
            module = accepted.module
            profile_disposable_receipt = profile_disposable_receipt.absolute()
            if not profile_user:
                pin = ""  # No profile USER purpose: suppress ambient credentials.
            so_pin = ""
        except AdmissionError as exc:
            typer.echo(f"Disposable profile admission refused: {exc}", err=True)
            raise typer.Exit(code=2) from exc
        except (OSError, ValueError) as exc:
            typer.echo("Disposable profile admission refused by effective configuration.", err=True)
            raise typer.Exit(code=2) from exc
    if expected_failures is not None and (_shard_requested or output != "json"):
        typer.echo(
            "Error: --expected-failures requires --output json and no worker options; "
            "review planned runs at merge-shards --plan.",
            err=True,
        )
        raise typer.Exit(2)
    review = request_review(expected_failures, fail_on_now_passing=fail_on_now_passing)
    if expected_failures is not None:
        target = Path(output_file or "pkcs11-check-results.json")
        protected = [target, _refused_results_path(target)]
        protected.extend(p for p, _ in _protected_run_artifacts(target, state_file, policy_file))
        if junit_file is not None:
            protected.extend([Path(junit_file), _refused_results_path(junit_file)])
        if _early_jsonl_collides(output_file) or any(
            _same_file(expected_failures, p) for p in protected
        ):
            typer.echo("Error: --expected-failures and run artifacts must be separate", err=True)
            raise typer.Exit(2)
    from pkcs11_check.cli.fetch_cmd import missing_data_note, outdated_data_warning

    if outdated_data := outdated_data_warning(resolve_data_dir()):
        console.print(f"[yellow]Warning:[/yellow] {escape(outdated_data)}")
    if missing_data := missing_data_note(resolve_data_dir()):
        console.print(f"[dim]{escape(missing_data)}[/dim]", soft_wrap=True)
    if _shard_requested:
        from contextlib import closing, nullcontext

        from pkcs11_check.core.characterization.shard_scope import (
            is_public_profile_plan,
            public_profile_credentials,
        )
        from pkcs11_check.core.shard_execution import (
            ShardAdmissionError,
            admit_shard_binding,
        )
        from pkcs11_check.core.shard_plan import ShardPlanError

        def _shard_refuse(reason: str) -> None:
            console.print(f"[red]Error:[/red] {reason}")
            raise typer.Exit(code=2)

        if shard_plan is None:
            _shard_refuse("--shard-index/--shard-attempt-id require --shard-plan")
        if conflict := slow_selection_conflict(skip_slow=skip_slow, only_slow=only_slow):
            _shard_refuse(conflict)
        if stop_on_failure:
            _shard_refuse("--stop-on-failure is rejected in planned shard mode")
        if selection_manifest is not None:
            _shard_refuse("--selection-manifest is rejected in planned shard mode")
        if targets:
            _shard_refuse("positional targets are rejected in planned shard mode")
        if isolation == "none":
            _shard_refuse("--isolation none is rejected in planned shard mode")
        if output != "json" or output_file is None:
            _shard_refuse("planned shard mode requires --output json with --output-file")
        if vendor_mechanism:
            _shard_refuse("--vendor-mechanism is rejected in planned shard mode")
        if recover_mode != "off" or recover_cmd is not None:
            _shard_refuse("--recover-mode/--recover-cmd is rejected in planned shard mode")
        if timeout != 180:
            _shard_refuse(
                f"--timeout must hold its planned-mode default (180): {IN_PLANNED_SHARDS}"
            )
        if max_crashes_per_file != 10:
            _shard_refuse("--max-crashes-per-file must hold its planned-mode default (10)")
        if junit_file is not None:
            _shard_refuse("--junit-file is rejected in planned shard mode")
        if thread_safe:
            _shard_refuse("--thread-safe is rejected in planned shard mode")
        try:
            # Mirror the planner: digest of the resolved disabled set,
            # present only when the set is non-empty.
            _disabled_digest: str | None = None
            _disabled_set, _baseline_fp = resolve_disabled_nodeids(
                disabled_tests_file=settings.disabled_tests_file,
                ignore=ignore_disabled_tests,
            )
            if _disabled_set:
                _disabled_digest = disabled_content_digest(set(_disabled_set))
        except (ValueError, OSError) as _cfg_exc:
            _shard_refuse(f"effective configuration invalid: {_cfg_exc}")
            raise
        _effective = {
            "interface": str(interface),
            "slot": int(slot),
            "isolation": isolation,
            "destructive": bool(settings.destructive),
            "ckr_strict": ckr_strict,
            "match": match,
            "marker": marker,
            "category": category,
            "skip_slow": skip_slow,
            "only_slow": only_slow,
            "disabled_baseline_sha256": _disabled_digest,
            "max_sessions": int(settings.max_sessions),
            "watch_memory": bool(settings.watch_memory),
            "unload_module": bool(settings.unload_module),
            "time_factor": float(settings.time_factor),
            "stress_seconds": int(settings.stress_seconds),
            "idle_seconds": int(settings.idle_seconds),
            "lost_connection_cmd": settings.lost_connection_cmd,
            "restore_connection_cmd": settings.restore_connection_cmd,
            "skip_unsupported": bool(settings.skip_unsupported),
            "timeout_operation": int(settings.timeout_operation),
            "key_inject": settings.key_inject,
            "wrap_key_source": settings.wrap_key_source,
            "wrap_key_label": settings.wrap_key_label,
            "wrap_key_handle": settings.wrap_key_handle,
            "wrap_key_value_present": settings.wrap_key_value is not None,
            "wrap_mech": settings.wrap_mech,
            "wrap_rsa_bits": settings.wrap_rsa_bits,
            "wrap_oaep_hash": settings.wrap_oaep_hash,
            "allow_external_provision": bool(settings.allow_external_provision),
            "external_provision_cmd": settings.external_provision_cmd,
            "rv_trace": bool(settings.rv_trace),
            "rv_trace_compact": settings.rv_trace_compact,
        }
        try:
            shard_binding = admit_shard_binding(
                plan_path=shard_plan,  # type: ignore[arg-type]
                shard_index=shard_index,
                attempt_id=shard_attempt_id,
                resource_id=shard_resource_id,
                runtime_equivalence_sha256=shard_runtime_equivalence_sha256,
                effective=_effective,
                env=os.environ,
                testcases_root=get_testcases_root(),
            )
            public_profile = is_public_profile_plan(
                shard_binding.plan.eligible, get_testcases_root().resolve()
            )
            if public_profile and (
                pin or so_pin or shard_binding.plan.selection.destructive or ignore_disabled_tests
            ):
                raise ShardAdmissionError(
                    "Read-only profile shard plans forbid explicit PINs, destructive mode "
                    "or bypassing the disabled baseline."
                )
        except (ShardAdmissionError, ShardPlanError, ValueError, OSError) as _shard_exc:
            _shard_refuse(str(_shard_exc))
        # CI4 core: state/policy paths are derived inside the attempt
        # directory in planned mode; non-default explicit paths refuse
        # statically (before any receipt exists).
        if Path(state_file) != Path(".pkcs11-check-isolation-state.json"):
            _shard_refuse("--state-file is derived inside the attempt directory in planned mode")
        if Path(policy_file) != Path(".pkcs11-check-isolation-policy.json"):
            _shard_refuse("--policy-file is not used in planned mode (derived state only)")
        # The results path must not alias a worker-owned attempt artifact
        # (attempt dir is the results parent): refuse before any receipt.
        # The same groups as the lifecycle artifact_names, plus the
        # receipt, the state file and their guard-lock variants.
        from pkcs11_check.core.shard_execution import (
            RECEIPT_FILENAME,
            RESULTS_FILENAME,
            STATE_FILENAME,
            WORKER_OUTPUT_NAMES,
            state_output_names,
        )

        _alias_basenames = (
            {RECEIPT_FILENAME, STATE_FILENAME}
            | WORKER_OUTPUT_NAMES
            | state_output_names(Path(STATE_FILENAME))
        )
        _alias_basenames |= {f"{_name}.lock" for _name in list(_alias_basenames)}
        _alias_basenames.add(f"{RESULTS_FILENAME}.lock")
        if Path(output_file or "").name in _alias_basenames:
            _shard_refuse("--output-file must not name a shard attempt artifact")
        if public_profile and worker_set is not None:
            _shard_refuse("--worker-config is not available for profile runs")
        if worker_set is not None:
            try:
                pin, so_pin = worker_set.enter_environment(
                    _merged(pin, settings.pin), _merged(so_pin, settings.so_pin)
                )
            except WorkerConfigError as _worker_exc:
                worker_set.close()
                _shard_refuse(escape(str(_worker_exc)))
            console.print(worker_set.summary())
        elif not public_profile:
            pin, so_pin = _merged(pin, settings.pin), _merged(so_pin, settings.so_pin)
        with (
            public_profile_credentials() if public_profile else nullcontext(),
            closing(worker_set) if worker_set is not None else nullcontext(),
        ):
            _planned_code = _run_planned_shard(
                binding=shard_binding,
                module=module,
                pin=pin,
                so_pin=so_pin,
                output_file=str(output_file),
                resume=resume,
                ignore_disabled_tests=ignore_disabled_tests,
                started_at=run_wall_start,
                mono_start=run_mono_start,
                console=console,
                public_profile=public_profile,
                worker_set=worker_set,
            )
        raise typer.Exit(code=_planned_code)
    if isolation == "none" and resume:
        console.print(
            "[red]Error:[/red] --isolation none cannot be combined with "
            f"{_where_set(ctx, 'resume')} (resume is isolated-only)",
            soft_wrap=True,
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

    # Before anything else reads the state file, so that no path ends in a traceback.
    if resume and (reason := _unusable_state_reason(state_file)):
        console.print(
            f"[red]Error:[/red] state file {escape(str(state_file))} {reason}; it is left "
            "in place. Run again without --resume to start over."
        )
        raise typer.Exit(code=2)
    choice = choice_of_run(
        isolation=isolation,
        targets=targets,
        match=match,
        category=category,
        marker=marker,
        skip_slow=skip_slow,
        only_slow=only_slow,
    )
    saved_run = load_run_state(state_file, look_only=True) if resume else None
    if saved_run is not None and saved_run.units:
        if other := why_not_the_saved_run(saved_run, choice, tests=Path(_TESTCASES_DIR)):
            console.print(
                f"[red]Error:[/red] state file {escape(str(state_file))} {escape(other)}",
                soft_wrap=True,
            )
            raise typer.Exit(code=2)
        if saved_run.choice and not targets and (saved_files := saved_run.choice.get("files")):
            targets = list(saved_files)
            run_selection["targets"] = targets
    _say_if_whole_suite(run_selection, case_selection, shard=_shard_requested)
    run_selection |= _say_if_reads_are_not_seen(settings.watch_memory)

    if not module.exists():
        console.print(f"[red]Error:[/red] Module not found: {module}")
        if not resume:
            _name_old_reports(output, output_file, junit_file)
        raise typer.Exit(code=_resume_exit_code(state_file, 3) if resume else 3)

    if isolation not in {"none", "auto", "file", "test"}:
        console.print(f"[red]Error:[/red] Unsupported isolation mode: {isolation}")
        raise typer.Exit(code=_resume_exit_code(state_file, 2) if resume else 2)

    if conflict := slow_selection_conflict(skip_slow=skip_slow, only_slow=only_slow):
        console.print(f"[red]Error:[/red] {conflict}")
        raise typer.Exit(code=_resume_exit_code(state_file, 2) if resume else 2)
    if mistake := mistake_in_the_choice(
        targets or (),
        marker=marker,
        match=match,
        category=category,
        policy_file=policy_file if isolation == "auto" else None,
    ):
        console.print(f"[red]Error:[/red] {escape(mistake)}", soft_wrap=True)
        raise typer.Exit(code=_resume_exit_code(state_file, 2) if resume else 2)
    marker = _combine_marker(marker, skip_slow=skip_slow, only_slow=only_slow)

    # H-10: a provided-but-dead setting (documented layer that never applies)
    # warns instead of silently mis-scoping the run.
    _warn_unused_settings(worker_set)

    # The second token of the only target; several workers keep theirs in the set.
    second: SecondToken | None = None
    pins_of_second = _merged(None, settings.other_pin), _merged(None, settings.other_so_pin)
    if settings.other_slot is not None:
        second = SecondToken.beside(None, settings.other_slot, *pins_of_second)
    elif worker_set is None and any(pins_of_second):
        console.print(
            "[yellow]Warning:[/yellow] P11TEST_OTHER_PIN and P11TEST_OTHER_SO_PIN have no effect "
            f"without {_second_token.OPTION}",
            soft_wrap=True,
        )
    original_second = {name: os.environ.get(name) for name in _second_token.NONE}
    if worker_set is not None:
        # Before the values below are saved, so that they are restored to these.
        try:
            pin, so_pin = worker_set.enter_environment(
                _merged(pin, settings.pin), _merged(so_pin, settings.so_pin), pins_of_second
            )
            if not worker_set.parallel:
                second = worker_set.seconds.get(worker_set.first.id)
        except WorkerConfigError as exc:
            console.print(f"[red]Error:[/red] {escape(str(exc))}")
            raise typer.Exit(code=2) from None
        console.print(worker_set.summary())
    elif workers > 1:
        console.print(
            "[yellow]Warning:[/yellow] --workers needs --worker-config; one token is used"
        )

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
    original_target_binding = os.environ.get(TARGET_BINDING_ENV)
    original_attempt_id = os.environ.get("PKCS11_CHECK_ATTEMPT_ID")
    had_original_attempt_id = "PKCS11_CHECK_ATTEMPT_ID" in os.environ
    original_preflight_evidence = os.environ.get(PREFLIGHT_EVIDENCE_ENV)
    had_preflight_evidence = PREFLIGHT_EVIDENCE_ENV in os.environ
    original_counters_dir = os.environ.get(COUNTERS_DIR_ENV)
    had_counters_dir = COUNTERS_DIR_ENV in os.environ
    manifest_path: Path | None = None
    manifest_fd: int | None = None
    jsonl_path: Path | None = None
    jsonl_fd: int | None = None
    deselect_path: Path | None = None
    earlier_reports = _EarlierReports()
    end_of_time_factor: Callable[[], None] = lambda: None  # noqa: E731
    in_supervised_pytest = False
    # From the end of the tests until their reports are written, only the log has the results.
    unreported: Path | None = None
    keep_records = False
    preflight_evidence_path: Path | None = None
    # C1: the --isolation none counters tempdir, owned by this run and
    # removed in cleanup_owned_resources. Isolated runs use a retained
    # state sibling instead (resume continuity), never a temp.
    owned_counters_dir: Path | None = None
    log_folder: Path | None = None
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
        process_log.finish_run()
        end_of_time_factor()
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
        if original_target_binding is not None:
            os.environ[TARGET_BINDING_ENV] = original_target_binding
        else:
            os.environ.pop(TARGET_BINDING_ENV, None)
        if had_original_attempt_id:
            os.environ["PKCS11_CHECK_ATTEMPT_ID"] = original_attempt_id or ""
        else:
            os.environ.pop("PKCS11_CHECK_ATTEMPT_ID", None)
        if had_preflight_evidence:
            os.environ[PREFLIGHT_EVIDENCE_ENV] = original_preflight_evidence or ""
        else:
            os.environ.pop(PREFLIGHT_EVIDENCE_ENV, None)
        if had_counters_dir:
            os.environ[COUNTERS_DIR_ENV] = original_counters_dir or ""
        else:
            os.environ.pop(COUNTERS_DIR_ENV, None)
        _second_token.put(original_second)
        if worker_set is not None:
            worker_set.close()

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
        if in_supervised_pytest:  # pytest raised an error: the waiting process needs the files
            with suppress(Exception):
                artifact_guard_stack.close()
            return
        earlier_reports.discard()
        for path in (manifest_path, None if keep_records else jsonl_path, deselect_path):
            if path is not None:
                with suppress(Exception):
                    path.unlink(missing_ok=True)
        if log_folder is not None and not keep_records:
            shutil.rmtree(log_folder, ignore_errors=True)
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
        end_of_time_factor = use_time_factor(settings.time_factor)
        timeout = stretched(timeout)
        # A selection belongs to one run; only this run's own --uri may make one.
        os.environ.pop(TARGET_BINDING_ENV, None)
        _second_token.put(_second_token.NONE if second is None else second.given())
        if shard_binding is not None:
            # CI4: seed with the run id, before preflight/collection
            # children, so every observation is attempt-stamped.
            os.environ.pop("PKCS11_CHECK_ATTEMPT_ID", None)
            os.environ["PKCS11_CHECK_ATTEMPT_ID"] = shard_binding.attempt_id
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
        else:
            guard_paths = _none_guard_paths(output, output_file, junit_file)
        if guard_paths:
            try:
                artifact_guard_stack.enter_context(run_artifact_guard(*guard_paths))
            except (RunArtifactsLockedError, OSError) as exc:
                console.print(f"[red]Error:[/red] {escape(str(exc))}")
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
        if output == "json":
            json_folder = Path(output_file or "pkcs11-check-results.json").parent
            process_log.start_run(json_folder / process_log.FILE_NAME, resume=resume)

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
        effective_pin = _merged(pin, settings.pin)
        preflight_options: dict[str, Any] = {}
        if target_uri is not None:
            preflight_options["target_uri"] = target_uri
        if (
            second is not None
            or (worker_set is not None and worker_set.parallel)
            or os.environ.get(_CI_MODE_ENV) == "1"
        ):
            preflight_options["identify"] = True

        def look_up(target: WorkerTarget, path: Path, position: int) -> CapabilityManifest:
            return run_preflight_subprocess(
                module,
                interface=interface,
                slot=target.slot or 0,
                timeout=_preflight_timeout_seconds(timeout),
                output_path=path,
                counters=_dataclass_replace(census_counters, attempt=2 * position),
                target_uri=target.uri,
                identify=True,
            )

        try:
            with asking_for_token_flags(not effective_pin):
                manifest = run_preflight_subprocess(
                    module,
                    interface=interface,
                    slot=slot,
                    timeout=_preflight_timeout_seconds(timeout),
                    output_path=manifest_path,
                    counters=census_counters,
                    **preflight_options,
                )
            if worker_set is not None and worker_set.parallel and manifest.status != "ok":
                run_selection["failed_worker"] = worker_set.first.id
            elif worker_set is not None and worker_set.parallel:
                manifest = worker_set.preflight_others(module, manifest, manifest_path, look_up)
                if worker_set.failed is not None:
                    run_selection["failed_worker"] = worker_set.failed
                    console.print(f"[red]✗[/red] worker {worker_set.failed}:")
                elif worker_set.seconds:
                    console.print(worker_set.summary_of_seconds())
            elif second is not None and manifest.status == "ok":
                with tempfile.TemporaryDirectory(prefix="pkcs11-check-second-") as folder:
                    of_second = look_up(second.target, Path(folder) / "manifest.json", 1)
                if of_second.status != "ok":
                    manifest = of_second
                    console.print(f"[red]✗[/red] {second.target.id}:")
                else:
                    second.manifest = of_second
                    second.require_another_than(manifest)
                    _second_token.put(second.changes(module))
                    run_selection["second_token"] = second.description()
                    console.print(second.summary())
        except WorkerConfigError as exc:
            console.print(f"[red]Error:[/red] {escape(str(exc))}")
            raise typer.Exit(code=2) from None
        except KeyboardInterrupt:
            # B6: an operator interrupt is an incomplete run, not a crash --
            # exit 2 (or 1 when durable findings already exist), never 130.
            console.print("[yellow]Interrupted[/yellow] -- run incomplete.")
            raise typer.Exit(code=_resume_exit_code(state_file, 2) if resume else 2) from None
        # URI and CI slot selections carry a binding for every process using the position.
        target_binding: str | None = None
        ci_mode = os.environ.get(_CI_MODE_ENV) == "1"
        if (
            target_uri is not None
            and manifest.target_identity is not None
            and manifest.selected_slot_id is not None
        ):
            slot = manifest.slot_index
            if worker_set is None or not worker_set.parallel:
                run_selection["slot_index"] = slot
            target_binding = encode_binding(
                target_uri, module, slot, manifest.selected_slot_id, manifest.target_identity
            )
        elif (
            ci_mode
            and manifest.status == "ok"
            and manifest.selected_slot_id is not None
            and manifest.target_identity is not None
        ):
            target_binding = encode_binding(
                f"pkcs11:slot-id={manifest.selected_slot_id}",
                module,
                manifest.slot_index,
                manifest.selected_slot_id,
                manifest.target_identity,
            )
        bound: dict[str, Any] = {}
        if target_binding is not None:
            bound["target_binding"] = target_binding
        if (
            (target_uri is not None or ci_mode)
            and target_binding is None
            and manifest.status == "ok"
        ):
            selector = "--uri" if target_uri is not None else "The selected slot"
            console.print(f"[red]Error:[/red] {selector} did not resolve to a confirmed token")
            raise typer.Exit(code=_resume_exit_code(state_file, 2) if resume else 2)
        if (
            manifest.status == "ok"
            and target_binding is not None
            and (os.environ.get(_CI_RECEIPT_WRITE_ENV) or os.environ.get(_CI_RECEIPT_EXPECT_ENV))
        ):
            try:
                _ci_target_receipt(module, manifest, target_binding)
            except (OSError, ValueError) as exc:
                console.print(f"[red]Error:[/red] {escape(str(exc))}")
                raise typer.Exit(code=_resume_exit_code(state_file, 2) if resume else 2) from None
        if manifest.status != "ok":
            console.print(
                f"[red]Error:[/red] PKCS#11 preflight {manifest.status}: "
                + str(manifest.error).removeprefix("IndexError: ")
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
            written: Path | None = None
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
                # 039: snapshot (stream + summary) BEFORE retention
                # mutates the stream. After the prior_refused gate
                # (above); none on the refused path (ER1) or in
                # non-JSON modes (the writer publishes nothing there).
                _early_pairs: list[tuple[Path, str]] = []
                if not prior_refused and output == "json":
                    _early_pairs.append((_early_jsonl_path(output_file), "stream"))
                    _early_pairs.append(
                        (Path(output_file or "pkcs11-check-results.json"), "summary")
                    )
                _early_prior = (
                    PriorShardRollback(
                        _early_pairs,
                        on_warning=lambda message: console.print(
                            f"[yellow]Warning:[/yellow] {message}"
                        ),
                    )
                    if _early_pairs
                    else None
                )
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
                    rollback=_early_prior,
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
            if not resume and written is None:
                _name_old_reports(output, output_file, junit_file)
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
            if (
                not prior_refused
                and manifest.status == "error"
                and manifest.profile_discovery_blocked
            ):
                from pkcs11_check.core.profile_preflight import run_blocked_discovery

                run_blocked_discovery(
                    module, interface, slot, manifest.selected_slot_id, timeout, **bound
                )
            raise typer.Exit(code=preflight_exit_code)
        _say_how_it_ended(manifest.died_at_end)
        _say_how_workers_ended(worker_set)

        # U1: fail fast on a wrong PIN (one login probe, one message) instead
        # of per-test login tracebacks. Only when a PIN was actually supplied
        # (command line, environment or TOML file); other probe outcomes proceed to the run.
        # Without a PIN the token info tells whether one is missing. A token that does not
        # call itself initialized is asked for a session, which decides.
        uninitialized = _announce_missing_pin(manifest.token_flags)
        so_check = _so_pin_check(
            _merged(so_pin, settings.so_pin),
            _files_to_run(targets, state_file, resume=resume and destructive),
            destructive=destructive,
        )
        # Workers have a second token each, and all of those have an SO PIN or none has.
        seconds = [second] if second is not None else []
        if worker_set is not None:
            seconds = list(worker_set.seconds.values())
        so_check_of_second = _so_pin_check(
            next((each.so_pin for each in seconds if each.so_pin), None),
            _files_to_run(targets, state_file, resume=resume and destructive),
            destructive=destructive,
        )
        try_tested = effective_pin or so_check or (uninitialized and not profile_user)
        try_second = bool(so_check_of_second) or any(each.pin for each in seconds)
        if try_tested or try_second:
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
            selected: dict[str, Any] = dict(bound)
            if manifest.selected_slot_id is not None:
                selected["expected_slot_id"] = manifest.selected_slot_id
            if manifest.target_identity is not None and not profile_user:
                selected["expected_identity"] = manifest.target_identity
            selected.update(so_check)
            login_slot = slot
            try:
                login_probe = (
                    run_login_probe_subprocess(
                        module,
                        interface=interface,
                        slot=slot,
                        pin=(effective_pin or "").encode("utf-8", "surrogateescape"),
                        timeout=_login_timeout_seconds(timeout),
                        counters=probe_counters,
                        fresh_public_session=profile_user,
                        disposable=profile_disposable_receipt is not None,
                        **selected,
                    )
                    if try_tested
                    else LoginProbe(status="ok", detail="")
                )
                if (
                    worker_set is not None
                    and worker_set.parallel
                    and login_probe.status not in LOGIN_REFUSALS
                ):

                    def login(ready: PreparedTarget, own_pin: str, position: int) -> LoginProbe:
                        return run_login_probe_subprocess(
                            module,
                            interface=interface,
                            slot=ready.slot,
                            pin=own_pin.encode("utf-8", "surrogateescape"),
                            timeout=_login_timeout_seconds(timeout),
                            counters=_dataclass_replace(probe_counters, attempt=2 * position + 1),
                            expected_slot_id=ready.manifest.selected_slot_id,
                            expected_identity=ready.manifest.target_identity,
                            target_binding=ready.binding,
                            **_so_pin_check_of_worker(so_check or so_check_of_second),
                        )

                    refused = worker_set.check_logins(
                        login, login_probe, so_pin=bool(so_check or so_check_of_second)
                    )
                    if refused is not None and worker_set.failed is not None:
                        login_probe = refused
                        login_slot = worker_set.slot_of(worker_set.failed)
                        run_selection["failed_worker"] = worker_set.failed
                        console.print(f"[red]✗[/red] worker {worker_set.failed}:")
                elif worker_set is not None and worker_set.parallel:
                    run_selection["failed_worker"] = worker_set.first.id
                elif second is not None and try_second and login_probe.status not in LOGIN_REFUSALS:
                    # Its own PINs, to the slot that was found for it, once.
                    assert second.manifest is not None
                    of_second_token = run_login_probe_subprocess(
                        module,
                        interface=interface,
                        slot=second.slot,
                        pin=(second.pin or "").encode("utf-8", "surrogateescape"),
                        timeout=_login_timeout_seconds(timeout),
                        counters=_dataclass_replace(probe_counters, attempt=3),
                        expected_slot_id=second.manifest.selected_slot_id,
                        expected_identity=second.manifest.target_identity,
                        **so_check_of_second,
                    )
                    if of_second_token.status in LOGIN_REFUSALS:
                        login_probe, login_slot = of_second_token, second.slot
                        console.print(f"[red]✗[/red] {second.target.id}:")
            except WorkerConfigError as exc:
                console.print(f"[red]Error:[/red] {escape(str(exc))}")
                raise typer.Exit(code=2) from None
            except KeyboardInterrupt:
                # B6: same incomplete-run contract as the preflight arm above.
                console.print("[yellow]Interrupted[/yellow] -- run incomplete.")
                raise typer.Exit(code=_resume_exit_code(state_file, 2) if resume else 2) from None
            if manifest.died_at_end is None:
                _say_how_it_ended(login_probe.died_at_end)
            _say_how_workers_ended(worker_set)
            if login_probe.write_protected:
                console.print(
                    f"[yellow]Note:[/yellow] {escape(login_probe.detail)}. The tests run in "
                    "read-only sessions; those that need more are skipped."
                )
            refusal = _login_refusal(login_probe, login_slot)
            of_worker = worker_set is not None and worker_set.failed in {
                target.id for target in worker_set.targets
            }
            if refusal is not None and login_slot != slot and not of_worker:
                refusal = _second_token.refusal_text(refusal)
            if refusal is not None and not profile_user:
                console.print(f"[red]✗[/red] {escape(refusal)}", soft_wrap=True)
                raise typer.Exit(code=_resume_exit_code(state_file, 2) if resume else 2)
            if effective_pin and login_probe.status == "ok":
                os.environ[changed_pins.ACCEPTED_ENV] = "1"
            if login_probe.status in {"crashed", "timeout", "target_unconfirmed"}:
                # A provider that dies or hangs on a single login cannot
                # produce a meaningful suite result; refusing to run beats a
                # green public-only finish that hides the crash. Omit --pin
                # to run login-independent tests without this gate.
                console.print(
                    f"[red]✗[/red] login probe {login_probe.status} for slot {login_slot}"
                    f" ({escape(login_probe.detail)}) — refusing to run the suite"
                )
                # Exit 1 claims something happened: the requested JSON report
                # must exist (R19-1), mirroring the manifest-crash artifacts.
                probe_returncode = (
                    124
                    if login_probe.status == "timeout"
                    else (login_probe.returncode if isinstance(login_probe.returncode, int) else 1)
                )
                if login_probe.status == "target_unconfirmed":
                    probe_returncode = 1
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
                # 039: snapshot (stream + summary) BEFORE retention
                # mutates the stream. After the prior_refused gate
                # (above); none on the refused path (ER1) or in
                # non-JSON modes (the writer publishes nothing there).
                _login_pairs: list[tuple[Path, str]] = []
                if not prior_refused and output == "json":
                    _login_pairs.append((_early_jsonl_path(output_file), "stream"))
                    _login_pairs.append(
                        (Path(output_file or "pkcs11-check-results.json"), "summary")
                    )
                _login_prior = (
                    PriorShardRollback(
                        _login_pairs,
                        on_warning=lambda message: console.print(
                            f"[yellow]Warning:[/yellow] {message}"
                        ),
                    )
                    if _login_pairs
                    else None
                )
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
                    status=(
                        "error"
                        if login_probe.status == "target_unconfirmed"
                        else login_probe.status
                    ),
                    legacy_returncode=probe_returncode,
                    observation=None,
                    reason=(
                        login_probe.detail if login_probe.status == "target_unconfirmed" else None
                    ),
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
                    rollback=_login_prior,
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
                if not resume and login_written is None:
                    _name_old_reports(output, output_file, junit_file)
                # C7: a refused state is foreign evidence; it must not
                # upgrade this run's exit code (base 1 stands on its own).
                raise typer.Exit(
                    code=_resume_exit_code(state_file, 1) if resume and not prior_refused else 1
                )
            if profile_user and login_probe.status != "ok":
                # In Profile, do not begin any worker after denied or unknown
                # authentication. Do not retry the configured credential.
                known_refusals = {"pin_incorrect", "pin_locked", "token_not_recognized"}
                if login_probe.returncode == 0 and login_probe.status in known_refusals:
                    from pkcs11_check.core.profile_preflight import run_blocked_discovery

                    run_blocked_discovery(
                        module, interface, slot, manifest.selected_slot_id, timeout, **bound
                    )
                why = (
                    f"[red]Profile USER login refused ({login_probe.status}) for slot {slot}.[/red]"
                    if login_probe.status in known_refusals
                    else "[red]Profile USER login could not be confirmed[/red] "
                    f"for slot {slot}: {escape(login_probe.detail) or login_probe.status}."
                )
                console.print(f"{why} No profiling cases started.", soft_wrap=True)
                raise typer.Exit(2)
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
            profile_disposable_receipt=profile_disposable_receipt,
        )
        pytest_args.extend(native_profile_pytest_root_args())
        pytest_args.extend(native_profile_user_args())
        if thread_safe:
            pytest_args.append("--p11-thread-safe")
        pytest_args.extend(_opt_arg("--p11-manifest", str(manifest_path)))

        # C2: report_config, the artifact guard, the counters dir, the
        # barrier, and the fresh reset all ran before preflight above; the
        # runner repeats the reset when execution starts (and applies the
        # threaded barrier plan instead of re-running the barrier).
        target_args = targets or [_TESTCASES_DIR]
        try:
            # Shared with list-tests so the two commands cannot disagree about which
            # node-ids are in play (GH #6). The auto-discovered path is recorded
            # (not just announced) so the zero-match warning can name the file.
            auto_discovered_baseline: list[Path] = []

            def _announce_auto_discovered_baseline(path: Path) -> None:
                auto_discovered_baseline.append(path)
                console.print(f"[dim]Using auto-discovered disabled baseline: {path}[/dim]")

            disabled_nodeids, baseline_fingerprint = resolve_disabled_nodeids(
                disabled_tests_file=settings.disabled_tests_file,
                ignore=ignore_disabled_tests,
                on_auto_discover=_announce_auto_discovered_baseline,
            )
            baseline_source_path = settings.disabled_tests_file or (
                auto_discovered_baseline[0] if auto_discovered_baseline else None
            )
            if not _merged(so_pin, settings.so_pin) and profile_disposable_receipt is None:
                console.print(
                    "[dim]No SO PIN (P11TEST_SO_PIN or --so-pin): tests that log in as the "
                    "security officer are skipped.[/dim]"
                )
        except OSError as exc:
            console.print(f"[red]Error:[/red] {escape(str(exc))}", soft_wrap=True)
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
                    isolated_mode = isolation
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
                    if saved_run is not None:
                        units = as_saved(units, saved_run.units)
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
                    print_unresolved_moves(selection_plan.unresolved_moves, console=console)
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
                by_test = match or category or marker or skip_slow or only_slow
                if isolation == "file" and by_test and collected_items and shard_binding is None:
                    # No process for a file without a chosen test, as in the auto mode.
                    selection_plan = _dataclass_replace(
                        selection_plan,
                        units=files_with_tests(
                            selection_plan.units, collected_items, collection_skips or ()
                        ),
                    )
                try:
                    recovery_config = build_recovery_config(
                        mode=recover_mode, recover_cmd=recover_cmd
                    )
                except ValueError as exc:
                    console.print(f"[red]Error:[/red] {exc}")
                    setup_exit_code = _resume_exit_code(state_file, 2) if resume else 2
                    raise typer.Exit(code=setup_exit_code) from exc
                runner_kwargs: dict[str, Any] = {}
                if shard_binding is not None:
                    # Legacy call shape stays byte-identical when unplanned.
                    runner_kwargs["shard_binding"] = shard_binding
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
                if worker_set is not None:
                    runner_kwargs["workers"] = worker_set.run_workers(
                        pytest_args,
                        _worker_recheck(
                            module,
                            interface,
                            _preflight_timeout_seconds(timeout),
                            census_counters,
                        ),
                    )
                # Isolated path (fw#73): unit children read the flag value from
                # here (run_isolated_pytest_units copies os.environ); seeded late
                # so preflight/collection subprocesses do not inherit it. Restored
                # with the other run-scoped keys in restore_caller_environment.
                # The run id was seeded once before preflight and rides the same
                # bridge, so resume rounds stay attributable.
                os.environ[ISOLATION_ENV] = isolation
                # 039: the runner commit signal is explicit (two
                # channels, IX1 shape): the runner fires
                # on_summary_saved once the canonical summary is
                # durable, and raises PublicationError (from the
                # fault) after rolling a failed publication back.
                # Commit == "callback fired" on fresh and resume runs
                # alike -- the (mtime, ino) inference and the fresh
                # exists-check are removed (both false-committed on
                # mutating-but-failed publications).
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
                        choice=choice,
                        **bound,
                        # JX3: commit at summary save (the runner fires
                        # at each durable-summary point, before its
                        # secondaries).
                        on_summary_saved=(
                            _commit_selection_manifest
                            if canonical_selection_path is not None or review is not None
                            else None
                        ),
                        **runner_kwargs,
                    )
                except PublicationError as exc:
                    where_results = _where_the_results_are(
                        state_file, report_config, resumable=resumable
                    )
                    # The runner rolled the publication back (evidence
                    # on the carrier: arm + restored identities); the
                    # manifest stays uncommitted (the outer finally
                    # restores) -- the committed flag stands exactly as
                    # the callback left it and is NEVER re-derived here.
                    # The ORIGINAL fault re-raises so per-site routing
                    # is preserved exactly (X-ROUT). It is the cause of
                    # `exc`: with `exc` as its context, the two would
                    # refer to each other in a circle.
                    exc.fault.add_note(where_results)
                    raise exc.fault from None
                if review is not None and not selection_manifest_committed:
                    # No durable summary from this invocation: never annotate a prior run.
                    raise typer.Exit(review.exit_code(exit_code))
                _fold_preflight_evidence(report_config, preflight_evidence_path, output, console)
                if report_config is not None and report_config.output_format == "json":
                    _stamp_completed_run(
                        review=review,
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
            except KeyboardInterrupt:
                # B6: the runner already killed and reaped the in-flight child;
                # its OS kill status must not surface. This arm sits inside
                # the isolated-modes branch (Q2-M4), so the state consult is
                # unconditional: on a fresh run the file holds current-run
                # completed units (reset at start, saved per unit), on resume
                # it folds prior findings too -- either way a provider finding
                # upgrades 2 to 1, matching the non-isolated path's
                # report-evidence precedence. The records that the cut-off child had
                # written count too (with_interrupted_units).
                goes_on = " The same command with --resume goes on with it." if resumable else ""
                console.print(
                    f"[yellow]Interrupted[/yellow] -- run incomplete.{goes_on}", soft_wrap=True
                )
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
                for note in getattr(exc, "__notes__", ()):
                    console.print(escape(note), soft_wrap=True)
                collection_exit_code = 2
                if resume and not collection_refused:
                    collection_exit_code = _resume_exit_code(state_file, collection_exit_code)
                raise typer.Exit(code=collection_exit_code) from exc
            except OSError as exc:
                if not collection_phase and not hasattr(exc, "__notes__"):
                    exc.add_note(
                        _where_the_results_are(state_file, report_config, resumable=resumable)
                    )
                raise
            _warn_baseline_zero_match()
            if review is not None:
                exit_code = review.exit_code(exit_code)
            raise typer.Exit(code=exit_code)

        # Literal targets at the pytest boundary (tier-1 F1): a raw
        # `@file` would expand as a response file and a `--`-smuggled
        # `-k` would re-parse as a flag. Byte-identical for legitimate
        # spellings (same wrap as every other pytest boundary).
        args = [*pytest_target_args(target_args), *pytest_args]
        # Keep report-log evidence for every output mode. JSON moves this temp
        # file to the documented report.jsonl artifact; other modes clean it.
        results_path = Path(output_file or "pkcs11-check-results.json")
        if output == "json":
            results_path.parent.mkdir(parents=True, exist_ok=True)
        # C2: the guard was acquired once at startup (same paths as the
        # isolated layout for json, the xml for junit, none for rich);
        # nothing to acquire here.
        else:
            # Others can write to the common folder for temporary files, and some files have a
            # name that anybody can derive from the one of the log.
            log_folder = Path(tempfile.mkdtemp(prefix="pkcs11-check-log-"))
        jsonl_fd, jsonl_raw = tempfile.mkstemp(
            prefix="pkcs11-check-jsonl-",
            suffix=".jsonl",
            dir=log_folder or results_path.parent,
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
            reset_baseline_deselect_stats()
            # S44: the input is described as requested here; actual baseline
            # removals publish after the run from the hook's own observation
            # (input cardinality is not a removal count).
            console.print(
                "[yellow]"
                f"Disabled baseline [{baseline_fingerprint[:12]}]: "
                f"{len(disabled_nodeids)} nodeids requested "
                "(actual removals counted at collection)" + "[/yellow]"
            )
        if target_binding is not None:
            os.environ[TARGET_BINDING_ENV] = target_binding  # Tests run in this process.
        if output == "json":
            earlier_reports = _EarlierReports.set_aside(output_file, junit_file, run_provenance)
        elif output == "junit":
            old_junit = Path(output_file or "pkcs11-check-results.xml")
            if old_junit.is_file():  # pytest writes the new one into the same file
                old_junit.write_text("", encoding="utf-8")
        none_facts: dict[str, Any] = {
            "report_log": str(jsonl_path),
            "provenance": run_provenance,
            "clock": {
                "started_at": run_wall_start,
                "mono_start": run_mono_start,
                "mode": "fresh",
                "isolation": "none",
                "selection": run_selection,
            },
            "preflight_evidence": preflight_evidence_path,
            "selection": canonical_selection_path,
            "earlier": earlier_reports.pairs,
            "processes": process_log.hand_off(),
            "temporary": [
                path
                for path in (
                    manifest_path,
                    deselect_path,
                    preflight_evidence_path,
                    owned_counters_dir,
                    log_folder,
                )
                if path is not None
            ],
        }
        _supervise.hand_off(none_facts)
        if _supervise.is_run():
            os.environ[PROGRESS_ENV] = str(progress_file_for(jsonl_path))
            in_supervised_pytest = True
        os.environ[DEVICE_GONE_ENV] = device_gone.ONE_PROCESS
        first_failure = StopAtFirstFailure()
        try:
            if stop_on_failure:
                exit_code = pytest.main(args, plugins=[NoteTests(), first_failure])
            else:
                exit_code = pytest.main(args, plugins=[NoteTests()])
        finally:
            losses = device_gone.end()
            with suppress(OSError, ValueError):
                sys.stdout.flush()  # in a file or pipe, our lines would come before pytest's
        unreported = jsonl_path
        in_supervised_pytest = False
        not_run = list(first_failure.left) if exit_code == pytest.ExitCode.TESTS_FAILED else []
        os.environ.pop(PROGRESS_ENV, None)
        device_gone.print_losses(console, [("", losses)])
        if not_run:
            console.print(f"[red]INCOMPLETE[/red] {stopped_text(not_run)}")
        earlier_reports.put_back()
        if disabled_nodeids:
            _print_none_baseline_actual(baseline_fingerprint, disabled_nodeids)
        restore_caller_environment()
        if deselect_path is not None:
            with suppress(Exception):
                deselect_path.unlink(missing_ok=True)
        assert jsonl_path is not None
        # Check the test session alone: the preflight evidence added below has
        # sessions of its own.
        completion_verified = _ensure_nonisolated_completion_record(
            jsonl_path,
            returncode=int(exit_code),
            stdout="",
            stderr="",
        )
        try:
            changes = settle_log(jsonl_path)
        except OSError as exc:
            console.print(f"[red]ERROR:[/red] the tests were not compared: {escape(str(exc))}")
            exit_code = exit_code or 1
        else:
            for line in describe_changes(changes):
                console.print(escape(line), highlight=False, soft_wrap=True)
            if any(change.fails for change in changes):
                exit_code = exit_code or 1
        if preflight_evidence_path is not None:
            try:
                splice_preflight_evidence(jsonl_path, preflight_evidence_path)
            except OSError as exc:
                console.print(
                    f"[yellow]Warning:[/yellow] preflight counter evidence not folded: {exc}"
                )
        incomplete_cause = (
            ""
            if completion_verified
            else f"report log completion could not be verified for raw exit code {exit_code}"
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
                review=review,
                not_run=not_run,
                not_run_text=stopped_text(not_run),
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
            coverage = extract_coverage_from_jsonl(jsonl_path)
            # Damaged preflight evidence also makes the run incomplete.
            evidence_complete = completion_verified and completion.complete
            if completion_verified and not completion.complete:
                incomplete_cause = (
                    "the records of the capability check that ran before the tests are damaged"
                )
            junit_path = Path(output_file or "pkcs11-check-results.xml")
            announce_run_limits([detail], coverage)
            if evidence_complete and not not_run:
                announce_never_called(coverage, saved=False)
            if output == "junit":  # a report of an incomplete run gets it when it is written
                append_junit_run_limits(junit_path, [detail], coverage)
                for test in _refused_end([detail]):
                    message = str(test.get("longrepr"))
                    append_junit_error_case(junit_path, str(test["nodeid"]), "error", message)
                if not_run and evidence_complete:
                    append_junit_incomplete_case(junit_path, stopped_text(not_run))
            if (
                not evidence_complete
                and output == "junit"
                # The test session itself is sound, so keep its named cases.
                and not (
                    completion_verified
                    and append_junit_incomplete_case(junit_path, incomplete_cause)
                )
            ):
                _write_incomplete_none_junit(junit_path, detail, int(exit_code))
        unreported = None
        with suppress(OSError):  # the reports are complete, also if this note is not
            _supervise.hand_off(
                {**none_facts, "reported": True, "module_loaded": module_was_loaded()}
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
        end_errors: list[Mapping[str, Any]] = []
        if assembled_payload is not None:
            summary = assembled_payload.get("summary")
            none_incomplete = bool(
                isinstance(summary, Mapping) and summary.get("incomplete", False)
            )
            end_errors = _refused_end(assembled_payload.get("units", ()))
        elif none_scan is not None and raw_exit_code in {0, 1, 2, 3, 4}:
            file_counts, markers_by_target, completion = none_scan
            assert detail is not None
            none_units, none_summary = _assemble_none_units(
                detail,
                file_counts=file_counts,
                markers_by_target=markers_by_target,
                completion=completion,
            )
            none_incomplete = bool(none_summary.get("incomplete", False))
            end_errors = _refused_end(none_units)
        if public_exit_code == 0 and none_incomplete:
            public_exit_code = 1
        # pytest itself has shown the totals and the failed tests.
        end = _failed_test_lines({"units": [{"tests": end_errors}]}, None)
        if incomplete_cause or none_incomplete:
            cause = incomplete_cause or "reported units are incomplete"
            end.append(f"INCOMPLETE non-isolated pytest run: {cause}")
        if assembled_payload is not None:
            saved = Path(output_file or "pkcs11-check-results.json")
            end += end_of_run_lines([saved_in(saved.with_name("quality.json"))])
        elif detail:
            end += end_of_run_lines([detail])
        if assembled_payload is not None:
            end += time_limit_lines(assembled_payload)
        reports = _none_reports(output, output_file, junit_file)
        if reports or output == "rich":
            end.append(_reports_line(*reports))
        _print_lines(console, end)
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
        if review is not None:
            public_exit_code = review.exit_code(public_exit_code)
        raise typer.Exit(code=public_exit_code)
    except OSError as exc:
        if unreported is not None and unreported.exists():
            keep_records = True
            with suppress(OSError):
                _supervise.hand_off({})  # the tests have ended: nothing is left to finish
            exc.add_note("The reports of this run could not be written.")
            exc.add_note(_where_the_records_are(unreported))
        elif unreported is not None:
            exc.add_note(
                f"{output_file or 'pkcs11-check-results.json'} and report.jsonl have all results "
                "of this run. The reports that are written after them can be missing."
            )
        raise
    finally:
        if (
            canonical_selection_path is not None
            and not in_supervised_pytest  # the waiting process writes results.json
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
