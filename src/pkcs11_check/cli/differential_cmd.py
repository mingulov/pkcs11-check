"""pkcs11-check differential - N-way cross-provider agreement check on KAT vectors.

Loads several providers' report.jsonl artifacts and flags node-ids where the providers
that ran a deterministic known-answer vector disagree on the verdict - the odd-one-out is
a suspect (wrong crypto, a spurious rejection, or a crash). Restricted to KAT suites by
default (the sound target); pass --all to include every node-id.
"""

from __future__ import annotations

import json
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Any

import typer
from rich.console import Console
from rich.markup import escape

from pkcs11_check.core._jsonl_extract import extract_run_ids_from_jsonl
from pkcs11_check.core.child_progress import CUT_OFF_TYPE
from pkcs11_check.core.differential import (
    ProvenanceFingerprint,
    comparable_nodeids,
    comparison_components,
    find_disagreements,
    is_kat_nodeid,
    load_provider_attempts,
    provenance_fingerprint,
    provenance_fingerprints_agree,
)
from pkcs11_check.core.report_log import SessionCompletionTracker, lifecycle_failed
from pkcs11_check.core.run_metrics import run_is_incomplete
from pkcs11_check.provenance import same_runs, unknown_contract

console = Console()
_err = Console(stderr=True)


def _parse_provider_arg(arg: str) -> tuple[str, Path]:
    """Parse and validate a NAME=report.jsonl pair or a bare report path."""
    if "=" in arg:
        name, raw = arg.split("=", 1)
    else:
        raw = arg
        name = Path(raw.strip()).stem
    name = name.strip()
    raw = raw.strip()
    if not name:
        raise ValueError("provider name must not be empty")
    if not raw:
        raise ValueError("report path must not be empty")
    try:
        path = Path(raw).expanduser().resolve()
        is_file = path.is_file()
    except (OSError, RuntimeError) as exc:
        raise ValueError(f"cannot resolve report path {raw}: {exc}") from exc
    if not is_file:
        raise ValueError(f"report log is not a file: {path}")
    return name, path


def _iter_report_records_strict(path: Path) -> Iterator[dict[str, Any]]:
    """Yield records from one complete, structurally valid pytest report log."""
    seen_record = False
    session_active = False
    session_has_tests = False
    last_test = ""
    completion = SessionCompletionTracker()
    try:
        with path.open(encoding="utf-8") as report:
            for line_number, raw_line in enumerate(report, start=1):
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    record = json.loads(line)
                except json.JSONDecodeError as exc:
                    raise ValueError(
                        f"malformed report log {path}:{line_number}: {exc.msg}"
                    ) from exc
                except RecursionError:
                    raise ValueError(
                        f"malformed report log {path}:{line_number}: nested too deep"
                    ) from None
                if not isinstance(record, dict):
                    raise ValueError(
                        f"malformed report log {path}:{line_number}: expected JSON object"
                    )
                report_type = record.get("$report_type")
                if not isinstance(report_type, str) or not report_type:
                    raise ValueError(
                        f"malformed report log {path}:{line_number}: missing $report_type"
                    )
                if not seen_record and report_type in {"TestReport", "CollectReport"}:
                    raise ValueError(
                        f"malformed report log {path}:{line_number}: "
                        "first record is not SessionStart"
                    )
                if session_active and report_type in (CUT_OFF_TYPE, "TimeoutExpired"):
                    during = record.get("nodeid") or "an unknown test"
                    raise ValueError(
                        f"incomplete report log {path}:{line_number}: a test process ended early "
                        f"(crash, kill or timeout) during {during}"
                    )
                if report_type == "SessionStart":
                    if session_active:
                        # Logs up to 0.3.5 have no record of the early end.
                        after = f" after a record of {last_test}" if last_test else ""
                        raise ValueError(
                            f"incomplete report log {path}:{line_number}: the session before "
                            "this line has no end, so its test process ended early (crash, kill "
                            f"or timeout){after}"
                        )
                    last_test = ""
                    session_active = True
                    session_has_tests = False
                elif report_type == "SessionFinish":
                    exitstatus = record.get("exitstatus")
                    if (
                        not session_active
                        or not isinstance(exitstatus, int)
                        or isinstance(exitstatus, bool)
                    ):
                        raise ValueError(
                            f"malformed report log {path}:{line_number}: invalid SessionFinish"
                        )
                    # Pytest can still write a finish record on interruption.
                    # A no-tests session (5) may accompany other isolated units,
                    # but must not contradict a TestReport in this session.
                    if exitstatus not in (0, 1) and not (exitstatus == 5 and not session_has_tests):
                        raise ValueError(
                            f"incomplete report log (exitstatus {exitstatus}): {path}:{line_number}"
                        )
                    session_active = False
                elif report_type == "TestReport":
                    nodeid = record.get("nodeid")
                    when = record.get("when")
                    outcome = record.get("outcome")
                    if not session_active or not isinstance(nodeid, str) or not nodeid.strip():
                        raise ValueError(
                            f"malformed report log {path}:{line_number}: invalid TestReport nodeid"
                        )
                    if not isinstance(when, str) or when not in {"setup", "call", "teardown"}:
                        raise ValueError(
                            f"malformed report log {path}:{line_number}: invalid TestReport phase"
                        )
                    if not isinstance(outcome, str) or outcome not in {
                        "passed",
                        "failed",
                        "skipped",
                    }:
                        raise ValueError(
                            f"malformed report log {path}:{line_number}: invalid TestReport outcome"
                        )
                    session_has_tests = True
                    last_test = nodeid
                    if when == "teardown" and outcome != "passed":
                        raise ValueError(
                            f"incomplete report log ({outcome} teardown): {path}:{line_number}"
                        )
                elif report_type == "CollectReport":
                    nodeid = record.get("nodeid")
                    outcome = record.get("outcome")
                    if not session_active or not isinstance(nodeid, str):
                        raise ValueError(
                            f"malformed report log {path}:{line_number}: invalid CollectReport"
                        )
                    if nodeid == "":
                        # Root collection marker: the pytest-reportlog plugin emits
                        # nodeid "" for the pytest root, a legitimate session
                        # marker rather than a blank test id. Admit it only as an
                        # explicit empty string on passed collection; a failed
                        # root collection stays invalid.
                        if outcome != "passed":
                            raise ValueError(
                                f"malformed report log {path}:{line_number}: invalid CollectReport"
                            )
                    elif not nodeid.strip():
                        raise ValueError(
                            f"malformed report log {path}:{line_number}: invalid CollectReport"
                        )
                    if outcome == "failed":
                        raise ValueError(
                            f"incomplete report log {path}:{line_number}: failed CollectReport"
                        )
                    if outcome not in ("passed", "skipped"):
                        raise ValueError(
                            f"malformed report log {path}:{line_number}: invalid CollectReport"
                        )
                elif lifecycle_failed(record):
                    # Harness/finalization failures can follow SessionFinish.
                    raise ValueError(f"incomplete report log ({report_type}): {path}:{line_number}")
                # Global coverage/selection records can appear between sessions.
                completion.observe(record)
                seen_record = True
                yield record
    except (OSError, UnicodeError) as exc:
        raise ValueError(f"cannot read report log {path}: {exc}") from exc
    if not seen_record:
        raise ValueError(f"report log is empty: {path}")
    if not completion.complete:
        raise ValueError(f"incomplete report log (missing start/finish): {path}")


def _check_completion(payload: Mapping[str, Any], path: Path) -> None:
    """Check fields the completion policy consumes, retaining legacy sparse files."""
    summary = payload.get("summary", {})
    units = payload.get("units", [])
    if (
        not isinstance(summary, dict)
        or type(summary.get("incomplete", False)) is not bool
        or any(
            type(count) is not int or count < 0
            for count in (summary.get("timeout", 0), summary.get("crash_limited", 0))
        )
        or not isinstance(units, list)
        or any(
            not isinstance(unit, dict)
            or type(unit.get("incomplete", False)) is not bool
            or type(unit.get("completion_verified", True)) is not bool
            for unit in units
        )
    ):
        raise ValueError(f"invalid completion evidence in sibling results.json: {path}")
    if run_is_incomplete(summary, units):
        raise ValueError(f"incomplete sibling results.json: {path}")


def _check_sibling(report_path: Path, *, verify_provenance: bool) -> ProvenanceFingerprint | None:
    """Use one revision for both completion and provenance; do not retain the full run."""
    try:
        results_path = report_path.with_name("results.json")
        if not results_path.is_file():
            if not verify_provenance and not results_path.exists():
                return None
            raise ValueError(f"sibling results.json not found: {results_path}")
    except (OSError, RuntimeError) as exc:
        raise ValueError(f"cannot read provenance beside {report_path}: {exc}") from exc
    try:
        payload = json.loads(results_path.read_text(encoding="utf-8"))
    except (OSError, RuntimeError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"cannot read provenance from {results_path}: {exc}") from exc
    if not isinstance(payload, dict):
        raise ValueError(f"invalid sibling results.json: {results_path}")
    if (problem := unknown_contract(payload)) is not None:
        raise ValueError(f"cannot compare {results_path}: {problem}")
    same = same_runs(payload, extract_run_ids_from_jsonl(report_path))
    if same is False:
        raise ValueError(f"{results_path} and {report_path} are from different runs")
    if same is None:
        _err.print(
            f"[yellow]WARNING:[/yellow] nothing proves that {escape(str(results_path))} and "
            "the report log beside it are from the same run"
        )
    _check_completion(payload, results_path)
    if not verify_provenance:
        return None
    if (fingerprint := provenance_fingerprint(payload)) is None:
        if _names_resumed_run(payload):
            raise ValueError(
                f"a resumed run does not have one known version of pkcs11-check and of the "
                f"test data for all of its results: {results_path}. Run that provider "
                "again without --resume. "
                "The other way, --allow-unverified-provenance, skips every provenance "
                "check, so it can hide a real difference in the tests or the test data."
            )
        raise ValueError(f"incomplete framework/test-data provenance: {results_path}")
    return fingerprint


def _names_resumed_run(payload: Mapping[str, Any]) -> bool:
    provenance = payload.get("provenance")
    if not isinstance(provenance, Mapping):
        return False
    framework = provenance.get("framework")
    if isinstance(framework, Mapping) and "used_versions" in framework:
        return True
    entries = provenance.get("test_data")
    return isinstance(entries, list) and any(
        isinstance(entry, Mapping) and "used_commits" in entry for entry in entries
    )


def differential_command(
    providers: list[str] = typer.Argument(  # noqa: B008
        ..., help="Provider report logs as NAME=report.jsonl (>= 2)"
    ),
    include_all: bool = typer.Option(
        False, "--all", help="Compare every node-id, not only deterministic KAT suites"
    ),
    min_providers: int = typer.Option(
        2, "--min-providers", help="Min providers that must have run a node-id to compare it"
    ),
    allow_unverified_provenance: bool = typer.Option(
        False,
        "--allow-unverified-provenance",
        help="Compare despite missing/mismatched sibling results.json provenance (warns)",
    ),
) -> None:
    """Diff N providers' KAT verdicts and report the odd-one-out per disagreeing node-id."""
    if len(providers) < 2:
        _err.print("[red]Error:[/red] need at least two providers to compare")
        raise typer.Exit(code=2)

    parsed_inputs: list[tuple[str, Path]] = []
    seen_names: set[str] = set()
    seen_paths: set[Path] = set()
    for arg in providers:
        try:
            name, path = _parse_provider_arg(arg)
        except ValueError as exc:
            _err.print(f"[red]Error:[/red] {escape(str(exc))}")
            raise typer.Exit(code=2) from exc
        if name in seen_names:
            _err.print(f"[red]Error:[/red] duplicate provider name: {escape(str(name))}")
            raise typer.Exit(code=2)
        if path in seen_paths:
            _err.print(f"[red]Error:[/red] duplicate report path: {escape(str(path))}")
            raise typer.Exit(code=2)
        seen_names.add(name)
        seen_paths.add(path)
        parsed_inputs.append((name, path))

    if min_providers < 2:
        _err.print("[red]Error:[/red] --min-providers must be at least 2")
        raise typer.Exit(code=2)
    if min_providers > len(parsed_inputs):
        _err.print(
            f"[red]Error:[/red] --min-providers {min_providers} exceeds "
            f"{len(parsed_inputs)} unique provider inputs"
        )
        raise typer.Exit(code=2)

    per_provider: dict[str, dict[str, str]] = {}
    per_provider_mixed: dict[str, dict[str, frozenset[str]]] = {}
    for name, path in parsed_inputs:
        try:
            outcomes, mixed = load_provider_attempts(_iter_report_records_strict(path))
            if not outcomes:
                raise ValueError(f"report log contains no test outcomes: {path}")
        except ValueError as exc:
            _err.print(f"[red]Error:[/red] {escape(str(exc))}")
            raise typer.Exit(code=2) from exc
        per_provider[name] = outcomes
        per_provider_mixed[name] = mixed

    fingerprints: list[ProvenanceFingerprint] = []
    try:
        for _, path in parsed_inputs:
            fingerprint = _check_sibling(path, verify_provenance=not allow_unverified_provenance)
            if fingerprint is not None:
                fingerprints.append(fingerprint)
    except ValueError as exc:
        _err.print(f"[red]Error:[/red] {escape(str(exc))}")
        raise typer.Exit(code=2) from exc

    if allow_unverified_provenance:
        _err.print("[yellow]WARNING: provenance verification disabled[/yellow]")
    elif not provenance_fingerprints_agree(fingerprints):
        _err.print("[red]Error:[/red] incompatible framework/test-data provenance across providers")
        raise typer.Exit(code=2)

    nodeid_filter = None
    if not include_all:
        kat = {n for outs in per_provider.values() for n in outs if is_kat_nodeid(n)}
        nodeid_filter = frozenset(kat)

    comparable = comparable_nodeids(
        per_provider, min_providers=min_providers, nodeid_filter=nodeid_filter
    )
    scope = "node-ids" if include_all else "deterministic KAT node-ids"
    if not comparable:
        _err.print(f"[red]Error:[/red] no comparable {scope} across provider inputs")
        raise typer.Exit(code=2)
    components = comparison_components(per_provider, nodeids=comparable)
    if len(components) != 1:
        groups = " | ".join(",".join(sorted(component)) for component in components)
        _err.print(f"[red]Error:[/red] provider evidence is disconnected: {escape(str(groups))}")
        raise typer.Exit(code=2)

    disagreements = find_disagreements(
        per_provider,
        min_providers=min_providers,
        nodeid_filter=nodeid_filter,
        per_provider_mixed=per_provider_mixed,
    )

    for d in disagreements:
        verdicts = ", ".join(f"{p}={c}" for p, c in sorted(d.outcomes.items()))
        console.print(
            f"[yellow]DISAGREE[/yellow] {escape(d.nodeid)}\n"
            f"  majority={escape(d.majority)}  "
            f"odd-one-out={escape(', '.join(d.minority_providers))}\n"
            f"  verdicts: {escape(verdicts)}"
        )
        if d.mixed_providers:
            mixed_desc = ", ".join(
                f"{p}={'/'.join(sorted(per_provider_mixed[p][d.nodeid]))}"
                for p in d.mixed_providers
            )
            console.print(f"  mixed attempts: {escape(mixed_desc)}")
    _err.print(
        f"[dim]{len(disagreements)} disagreement(s) across {len(per_provider)} providers; "
        f"{len(comparable)} comparable {scope}[/dim]"
    )
    if disagreements:
        raise typer.Exit(code=1)
