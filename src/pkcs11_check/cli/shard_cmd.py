"""pkcs11-check shard-units / merge-shards — multi-container parallel sharding.

These two commands enable PKCS#11-safe parallelism: split the test files into N
balanced shards, run each shard in its own container (its own server+token, one
serial process — never concurrent same-token access), then merge the N artifact
directories back into one combined result set. See docs/server-pool-design-*.md.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import shlex
import tempfile
from collections import Counter
from collections.abc import Mapping
from contextlib import nullcontext
from pathlib import Path
from typing import Any, NoReturn

import typer
from rich.console import Console

from pkcs11_check import __version__ as _package_version
from pkcs11_check.cli._choices import InterfaceChoice, slow_selection_conflict
from pkcs11_check.cli._expected import Review, request_review
from pkcs11_check.cli._selection import _build_list_selection_args, enabled_listing_pairs
from pkcs11_check.cli._target_options import reject_independent_target
from pkcs11_check.config import SelectionConfig
from pkcs11_check.core._unit_discovery import collect_pytest_nodeids_with_files
from pkcs11_check.core.characterization.shard_scope import (
    PUBLIC_PROFILE_PYTEST_ARGS,
    public_profile_credentials,
)
from pkcs11_check.core.client_module import observe_client_module
from pkcs11_check.core.collection import CollectedSkip
from pkcs11_check.core.collection_identity import (
    NORECURSEDIRS_RESET,
    admission_exclusions,
    append_closed_policy_args,
    collect_portable_shard_items,
    collection_identity_v2,
    isolation_policy_sha256,
    safety_reason,
)
from pkcs11_check.core.corpus_witness import missing_corpus_witnesses
from pkcs11_check.core.disabled_baseline import (
    disabled_content_digest as _disabled_content_digest,
)
from pkcs11_check.core.disabled_baseline import (
    resolve_disabled_nodeids,
)
from pkcs11_check.core.merge import (
    PlannedMergeRefusedError,
    merge_planned_shard_dirs,
    merge_shard_dirs,
)
from pkcs11_check.core.preflight import (
    capability_identity_v1,
    run_preflight_subprocess,
)
from pkcs11_check.core.run_metrics import MERGE_FAILURE_OUTCOMES
from pkcs11_check.core.shard_execution import shard_file_sha256
from pkcs11_check.core.shard_plan import (
    INDEPENDENT_SCHEMA,
    DurationHistory,
    SelectionIdentity,
    ShardPlanError,
    TargetPolicy,
    _node_digest,
    build_shard_plan,
    load_shard_plan,
)
from pkcs11_check.core.sharding import place_planned_files, place_weighted_files, plan_shards
from pkcs11_check.core.target_runtime import child_target_environment
from pkcs11_check.core.test_selection import (
    duration_by_unit_from_results,
    get_testcases_root,
)
from pkcs11_check.provenance import _fetched_receipt, corpus_receipt_v1
from pkcs11_check.testcases.data import SOURCES_TOML, resolve_data_dir

console = Console()

#: pytest's registered norecursedirs default, space-joined (pinned by test).
_NORECURSEDIRS_RESET = NORECURSEDIRS_RESET
_err = Console(stderr=True)


def _merge_exit_code(summary: Mapping[str, Any]) -> int:
    """Public exit code for a merged summary (CI1).

    Incomplete evidence or any provider-failure outcome exits 1; a complete
    clean run -- including xfail-only -- exits 0 (the XFAIL policy is
    unchanged: expected deviations stay success).
    """
    if bool(summary.get("incomplete", False)):
        return 1
    for key in MERGE_FAILURE_OUTCOMES:
        if int(summary.get(key, 0) or 0) > 0:
            return 1
    return 0


def _default_testcases_dir() -> Path:
    """U10: the shipped testcases dir, wherever the package is installed."""
    try:
        return get_testcases_root()
    except (ImportError, AttributeError, TypeError) as exc:
        console.print(f"[red]Error:[/red] cannot locate the installed testcases: {exc}")
        raise typer.Exit(code=2) from exc


def _selected_file_counts(root: Path, units: list[str], args: list[str]) -> dict[str, int]:
    """Project admitted IDs onto their proven owners, never path-looking ID text."""
    by_path = {Path(unit).resolve(): unit for unit in units}
    if len(by_path) != len(units):
        raise ValueError("ambiguous file aliases under the testcases root")
    skips: list[CollectedSkip] = []
    pairs = collect_pytest_nodeids_with_files(
        [str(root)], args, require_parseable=True, skips_out=skips
    )
    if skips:
        raise ValueError(f"collection skipped {len(skips)} unit(s), first: {skips[0].nodeid}")
    pairs = enabled_listing_pairs(pairs, stderr=_err)
    if not pairs:
        raise ValueError("no selected node-ids; refusing an empty target list")
    if len({display for display, _ in pairs}) != len(pairs):
        raise ValueError("duplicate selected node-id")
    counts: dict[str, int] = {}
    base = root.resolve()
    for owner, count in Counter(owner for _, owner in pairs).items():
        resolved = Path(owner).resolve()
        unit = by_path.get(resolved)
        if unit is None or not resolved.is_relative_to(base) or unit in counts:
            raise ValueError(f"cannot assign selected file owner {owner}")
        counts[unit] = count
    return counts


def shard_units_command(
    shards: int = typer.Option(..., "--shards", "-n", help="Number of shards (>=1)"),
    testcases_dir: Path | None = typer.Option(
        None, "--testcases", help="Directory of test files to shard (default: shipped testcases)"
    ),
    prior_results: Path | None = typer.Option(
        None,
        "--prior-results",
        help="A prior results.json; per-file durations balance shards (LPT)",
    ),
    output_format: str = typer.Option(
        "lines", "--format", help="Output: 'lines' (one shard/line) or 'json'"
    ),
    match: str | None = typer.Option(None, "--match", help="Node-id name pattern (pytest -k)"),
    marker: str | None = typer.Option(None, "--marker", help="Marker expression (pytest -m)"),
    category: str | None = typer.Option(None, "--category", "-c", help="Category (pytest -k)"),
    skip_slow: bool = typer.Option(False, "--skip-slow", help="Exclude slow tests"),
    only_slow: bool = typer.Option(False, "--only-slow", help="Only slow tests"),
    module: Path | None = typer.Option(
        None, "--module", "-m", help="As in list-tests, collect mechanism-driven variants too."
    ),
    interface: InterfaceChoice = typer.Option(
        "auto", "--interface", "-i", help="Interface version"
    ),
    slot: int = typer.Option(0, "--slot", min=0, help="Slot index"),
) -> None:
    """Plan N balanced shards of test FILES (heavy files spread via LPT).

    With ``--format lines`` (default) prints one shard per line as a
    shlex-quoted file list consumable by a shell launcher. With ``json``
    prints ``{"shards": [[files...], ...]}``.

    Selectors or --module opt into list-tests collection. Balance by selected
    node-id count and repeat the same selection on workers. Use plan-shards
    when you need to verify membership, not just choose candidate files.
    """
    if shards < 1:
        console.print("[red]Error:[/red] --shards must be >= 1")
        raise typer.Exit(code=2)

    root = testcases_dir if testcases_dir is not None else _default_testcases_dir()
    units = sorted(str(p) for p in root.rglob("test_*.py"))
    if not units:
        console.print(f"[red]Error:[/red] no test_*.py files under {root}")
        raise typer.Exit(code=2)

    if output_format not in ("lines", "json"):
        typer.echo("Expected --format lines or --format json", err=True)
        raise typer.Exit(2)
    if conflict := slow_selection_conflict(skip_slow=skip_slow, only_slow=only_slow):
        typer.echo(conflict, err=True)
        raise typer.Exit(2)
    if any(v is not None and not v.strip() for v in (marker, match, category)):
        typer.echo("Refusing an empty selection expression", err=True)
        raise typer.Exit(2)
    if module is None and (interface != "auto" or slot):
        typer.echo("--interface and --slot require --module", err=True)
        raise typer.Exit(2)

    counts = None
    if marker or match or category or skip_slow or only_slow or module is not None:
        if prior_results is not None:
            typer.echo("Cannot mix selection counts with --prior-results", err=True)
            raise typer.Exit(2)
        args = _build_list_selection_args(
            match=match,
            marker=marker,
            category=category,
            skip_slow=skip_slow,
            only_slow=only_slow,
            module=module,
            interface=interface,
            slot=slot,
        )
        try:
            counts = _selected_file_counts(root, units, args)
        except (OSError, ValueError) as exc:
            typer.echo(f"Cannot project selection: {exc}", err=True)
            raise typer.Exit(2) from exc
        groups = place_weighted_files(sorted(counts), shards, counts)
        typer.echo(
            "Whole files only: repeat the selection, baseline and collection settings on every "
            "worker. Use plan-shards for verified coverage.",
            err=True,
        )
        if module is None:
            typer.echo("No --module: provider-specific parameter names may be absent.", err=True)
    else:
        durations = None
        if prior_results is not None:
            if not prior_results.exists():
                console.print(f"[red]Error:[/red] --prior-results not found: {prior_results}")
                raise typer.Exit(code=2)
            durations = duration_by_unit_from_results(prior_results)
        groups = plan_shards(units, shards, duration_by_unit=durations)

    if output_format == "json":
        payload: dict[str, object] = {"shards": groups}
        if counts is not None:
            payload["selected_nodeids_per_shard"] = [
                sum(counts[unit] for unit in group) for group in groups
            ]
        typer.echo(json.dumps(payload))
    else:
        # S37: every group is encoded before anything prints, so a refusal
        # never leaves a partial batch on stdout. A blank row would launch
        # the consumer's default suite instead of idling, and a multi-line
        # row would desynchronize the one-shard-per-line framing: both
        # refuse with a pointer to the JSON plan, which keeps idle ordinals.
        rows = [shlex.join(group) for group in groups]
        if any(not row or row.splitlines() != [row] for row in rows):
            typer.echo("Cannot represent this plan safely; use --format json", err=True)
            raise typer.Exit(code=2)
        for row in rows:
            typer.echo(row)


def _merge_planned_command(
    shard_dirs: list[Path],
    output: Path,
    plan_path: Path,
    *,
    project_vector_costs: Path | None = None,
    require_vectors: str | None = None,
    record_vector_checks: bool = False,
    preserve_vector_checks: Path | None = None,
    expect_receipts: Path | None = None,
    review: Review | None = None,
    case_junit: bool = False,
) -> None:
    """Strict planned merge (CI5): precedence invalid(2, no publication)
    > worker-recorded 2/3 (2, diagnostic bundle) > findings/incomplete
    (1) > clean (0)."""
    try:
        expected_plan = load_shard_plan(plan_path)
    except (ShardPlanError, OSError, ValueError) as exc:
        console.print(f"[red]Error:[/red] plan does not strict-load: {exc}")
        raise typer.Exit(code=2) from exc
    resolved_plan = plan_path.resolve()
    plan_dir = resolved_plan if resolved_plan.is_dir() else resolved_plan.parent
    try:
        merged = merge_planned_shard_dirs(
            shard_dirs,
            output,
            plan=expected_plan,
            plan_dir=plan_dir,
            expected_policy=review.policy if review is not None else None,
            fail_on_now_passing=review.fail_on_now_passing if review is not None else False,
            project_vector_costs=project_vector_costs,
            require_vectors=require_vectors,
            record_vector_checks=record_vector_checks,
            preserve_vector_checks=preserve_vector_checks,
            expect_receipts=expect_receipts,
            case_junit=case_junit,
        )
    except (
        PlannedMergeRefusedError,
        ValueError,
        OSError,
        TypeError,
        AttributeError,
        KeyError,
        IndexError,
        RecursionError,
    ) as exc:
        console.print(f"[red]Error:[/red] planned merge refused: {exc}")
        raise typer.Exit(code=2) from exc
    summary = merged.get("summary", {})
    if not isinstance(summary, dict):
        summary = {}
    shards_block = merged.get("shards") if isinstance(merged.get("shards"), dict) else {}
    plan_block = shards_block.get("plan") if isinstance(shards_block, dict) else None
    dispositions = plan_block.get("shards", []) if isinstance(plan_block, dict) else []
    worker_diagnostic = any(
        isinstance(d, dict) and d.get("worker_exit_code") in (2, 3) for d in dispositions
    )
    missing_ids = plan_block.get("missing_shard_ids", []) if isinstance(plan_block, dict) else []
    advisory = [
        row["module_difference"]
        for row in dispositions
        if isinstance(row, dict) and row.get("module_difference") in ("different", "unavailable")
    ]
    if advisory:
        typer.echo(
            f"Client module observation: {advisory.count('different')} different, "
            f"{advisory.count('unavailable')} unavailable; advisory only.",
            err=True,
        )
    comparison = plan_block.get("worker_comparison") if isinstance(plan_block, dict) else None
    if isinstance(comparison, dict):
        different = [
            name.replace("_", " ")
            for name, row in comparison["fields"].items()
            if row["state"] == "different"
        ]
        if different:
            typer.echo(
                f"Observed worker differences: {', '.join(different)}; advisory only.", err=True
            )
    console.print(
        f"[green]Merged[/green] planned {len(dispositions)} shard(s) "
        f"(missing={missing_ids}) -> {output}  "
        f"total={summary.get('total', 0)} "
        f"passed={summary.get('passed', 0)} failed={summary.get('failed', 0)} "
        f"crashed={summary.get('crashed', 0)} timeout={summary.get('timeout', 0)} "
        f"xfailed={summary.get('xfailed', 0)} xpassed={summary.get('xpassed', 0)} "
        f"skipped={summary.get('skipped', 0)} error={summary.get('error', 0)} "
        f"crash_limited={summary.get('crash_limited', 0)} "
        f"incomplete={summary.get('incomplete', False)}"
    )
    vector_block = plan_block.get("vector_coverage") if isinstance(plan_block, dict) else None
    if isinstance(vector_block, dict):
        console.print(
            f"vectors: {vector_block['status']} planned={vector_block['planned']} "
            f"attempted={vector_block['attempted']} checked={vector_block['checked']} "
            f"positive={vector_block['positive_checks']} "
            f"unsupported={vector_block['states'].get('unsupported', 0)} "
            f"skipped-teardowns={vector_block['skipped_teardowns']}"
        )
    requirement = plan_block.get("vector_requirement") if isinstance(plan_block, dict) else None
    satisfied = True
    if isinstance(requirement, dict):
        satisfied = requirement["satisfied"] is True
        console.print(
            f"vector-requirement: {requirement['policy']} satisfied={satisfied} "
            f"files-without-checks={len(requirement['without_checks'])}"
        )
    checks = plan_block.get("vector_checks") if isinstance(plan_block, dict) else None
    if isinstance(checks, dict):
        satisfied = satisfied and checks["satisfied"] is True
        message = f"vector-checks: {checks['status']}"
        if checks["retained"] is not None:
            message += (
                f" retained={checks['retained']} lost={checks['lost']} gained={checks['gained']}"
            )
        if checks["recorded_sha256"] is not None:
            message += " saved=vector-checks.json"
        typer.echo(message)
    projection = plan_block.get("vector_cost_projection") if isinstance(plan_block, dict) else None
    if isinstance(projection, dict):
        detail = (
            projection["reason"]
            if projection["status"] == "ignored"
            else "prior peak vector call sum (us)="
            + str(projection["peak_vector_call_us"] or "unknown")
            + "; not wall time"
        )
        console.print(f"vector-costs: {projection['status']} {detail}")
    code = (
        2
        if worker_diagnostic
        else int(bool(missing_ids or _merge_exit_code(summary) or not satisfied))
    )
    if review is not None:
        review.block = merged["expected_failures"]
        code = review.exit_code(code)
    if code:
        raise typer.Exit(code=code)


def merge_shards_command(
    shard_dirs: list[Path] | None = typer.Argument(
        None, help="Shard artifact directories (each with results.json + report.jsonl)"
    ),
    output: Path = typer.Option(..., "--output", "-o", help="Combined output directory"),
    plan: Path | None = typer.Option(
        None,
        "--plan",
        help="Expected shard plan (plan.json); strict planned merge (CI5)",
    ),
    case_junit: bool = typer.Option(
        False,
        "--case-junit",
        help="Publish junit.xml for every admitted case in the merged bundle; requires --plan.",
    ),
    expected_failures: Path | None = typer.Option(
        None,
        "--expected-failures",
        help="Review observed findings against a TOML file; needs --plan.",
    ),
    fail_on_now_passing: bool = typer.Option(
        False, "--fail-on-now-passing", help="Fail if a reviewed case now passes."
    ),
    expected_count: int | None = typer.Option(
        None,
        "--expect",
        min=1,
        help="Expected number of legacy shard directories. Use --plan for roster checks.",
    ),
    expect_receipts: Path | None = typer.Option(
        None,
        "--expect-receipts",
        help="Require issued attempts and receipt hashes from a trusted index; needs --plan.",
    ),
    require_vectors: str | None = typer.Option(
        None,
        "--require-vectors",
        help=(
            "Require a positive check per declared file plus only typed absences "
            "(applicable), or a positive check for every declared case (all). "
            "Requires --plan."
        ),
    ),
    record_vector_checks: bool = typer.Option(
        False,
        "--record-vector-checks",
        help="Require a clean positive vector reference and save vector-checks.json; needs --plan.",
    ),
    preserve_vector_checks: Path | None = typer.Option(
        None,
        "--preserve-vector-checks",
        help="Require all positive IDs from a compatible vector-checks.json; needs --plan.",
    ),
    project_vector_costs: Path | None = typer.Option(
        None,
        "--project-vector-costs",
        help="Project observed vector call times onto a compatible proposed plan; requires --plan.",
    ),
) -> None:
    """Merge N shard artifact directories into one combined result set."""
    shard_dirs = list(shard_dirs or [])
    if expected_count is not None and plan is not None:
        typer.echo("Error: --expect cannot be combined with --plan", err=True)
        raise typer.Exit(2)
    if expected_failures is not None and plan is None:
        typer.echo("Error: --expected-failures requires --plan", err=True)
        raise typer.Exit(2)
    review = request_review(expected_failures, fail_on_now_passing=fail_on_now_passing)
    if plan is not None:
        _merge_planned_command(
            shard_dirs,
            output,
            plan,
            review=review,
            project_vector_costs=project_vector_costs,
            require_vectors=require_vectors,
            record_vector_checks=record_vector_checks,
            preserve_vector_checks=preserve_vector_checks,
            expect_receipts=expect_receipts,
            case_junit=case_junit,
        )
        return
    if record_vector_checks or preserve_vector_checks is not None:
        typer.echo("Error: vector check policies require --plan", err=True)
        raise typer.Exit(2)
    if case_junit:
        console.print("[red]Error:[/red] --case-junit requires --plan")
        raise typer.Exit(code=2)
    if expect_receipts is not None:
        console.print("[red]Error:[/red] --expect-receipts requires --plan")
        raise typer.Exit(code=2)
    if require_vectors is not None:
        console.print("[red]Error:[/red] --require-vectors requires --plan")
        raise typer.Exit(code=2)
    if project_vector_costs is not None:
        console.print("[red]Error:[/red] --project-vector-costs requires --plan")
        raise typer.Exit(code=2)
    existing = [
        d
        for d in shard_dirs
        if (d / "results.json").exists()
        or (d / "report.jsonl").exists()
        or (d / "selection.json").exists()
    ]
    if not existing:
        console.print(
            "[red]Error:[/red] no shard dirs with results.json/report.jsonl/selection.json found"
        )
        raise typer.Exit(code=2)

    # F-014: pass every requested dir through to validation. Pre-filtering here
    # silently dropped mistyped paths with a clean exit; the merge layer warns
    # per skipped dir and marks the summary incomplete instead.
    try:
        merged = merge_shard_dirs(shard_dirs, output, expected_count=expected_count)
    except ValueError as exc:
        console.print(f"[red]Error:[/red] merge refused: {exc}")
        raise typer.Exit(code=2) from exc
    summary = merged.get("summary", {})
    skipped = len(shard_dirs) - len(existing)
    scope = (
        f"{len(existing)} of {len(shard_dirs)} shards ({skipped} skipped, see warnings)"
        if skipped
        else f"{len(existing)} shards"
    )
    console.print(
        f"[green]Merged[/green] {scope} -> {output}  "
        f"total={summary.get('total', 0)} "
        f"passed={summary.get('passed', 0)} failed={summary.get('failed', 0)} "
        f"crashed={summary.get('crashed', 0)} timeout={summary.get('timeout', 0)} "
        f"xfailed={summary.get('xfailed', 0)} xpassed={summary.get('xpassed', 0)} "
        f"skipped={summary.get('skipped', 0)} error={summary.get('error', 0)} "
        f"crash_limited={summary.get('crash_limited', 0)} "
        f"incomplete={summary.get('incomplete', False)}"
    )
    if _merge_exit_code(summary):
        raise typer.Exit(code=1)


# --- plan-shards: CI3 shard planner ------------------------------------------


def _planner_fail(message: str) -> NoReturn:
    _err.print(f"[red]plan-shards:[/red] {message}")
    raise typer.Exit(code=2)


def _strict_json_object(raw: bytes, label: str) -> dict[str, Any]:
    def no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for key, item in pairs:
            if key in out:
                raise ValueError(f"{label}: duplicate JSON key {key!r}")
            out[key] = item
        return out

    try:
        parsed = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=no_duplicates,
            parse_constant=lambda name: (_ for _ in ()).throw(
                ValueError(f"{label}: non-finite value {name}")
            ),
        )
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise ValueError(f"{label}: invalid JSON: {exc}") from exc
    except RecursionError as exc:
        raise ValueError(f"{label}: JSON nested too deeply") from exc
    if not isinstance(parsed, dict):
        raise ValueError(f"{label}: must be a JSON object")
    return parsed


def _validate_runtime_sha256(value: str) -> str:
    if len(value) != 64 or any(c not in "0123456789abcdef" for c in value):
        raise ValueError("--runtime-equivalence-sha256 must be a sha256 hex digest")
    return value


def _history_workload_sha256(
    identity_payload_sha256: str,
    selection: SelectionIdentity,
    capability_digest: str,
    *,
    module_sha256: str,
    corpus_sha256: str,
    runtime_sha256: str,
    roster_sha256: str,
) -> str:
    """Identity a duration-history file must carry to be accepted.

    Binds the IN4 tree payload, the normalised selection, the capability
    digest, the module/corpus/runtime digests, and the admitted roster:
    the same filenames under a different provider, corpus, or selector
    are a different workload and must not reuse costs.
    """
    payload = json.dumps(
        {
            "in4_payload_sha256": identity_payload_sha256,
            "module_sha256": module_sha256,
            "corpus_sha256": corpus_sha256,
            "runtime_sha256": runtime_sha256,
            "roster_sha256": roster_sha256,
            "selection": {
                "match": selection.match,
                "marker": selection.marker,
                "category": selection.category,
                "skip_slow": selection.skip_slow,
                "only_slow": selection.only_slow,
                "disabled_baseline_sha256": selection.disabled_baseline_sha256,
                "isolation": selection.isolation,
                "isolation_policy_sha256": selection.isolation_policy_sha256,
                "destructive": selection.destructive,
                "ckr_strict": selection.ckr_strict,
            },
            "capability_digest": capability_digest,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


_safety_reason = safety_reason


def _read_duration_history(
    path: Path | None,
) -> tuple[DurationHistory, dict[str, float] | None, str | None]:
    """Read {schema:1, files:{...}, selection_identity_sha256: workload sha}.

    The identity is the _history_workload_sha256 digest; missing/invalid
    identity, malformed entries, or aggregate overflow downgrade the
    history to ignored rather than failing the plan.
    """
    if path is None:
        return (
            DurationHistory(status="absent", receipt_sha256=None, ignored_reason=None),
            None,
            None,
        )
    if not path.is_file():
        raise ValueError(f"duration history file not found: {path}")
    raw = path.read_bytes()
    receipt_sha = hashlib.sha256(raw).hexdigest()
    try:
        obj = _strict_json_object(raw, "duration history file")
        allowed = {"schema", "files", "selection_identity_sha256"}
        if (
            not {"schema", "files"} <= set(obj) <= allowed
            or type(obj["schema"]) is not int
            or obj["schema"] != 1
        ):
            raise ValueError("duration history file: expected {schema: 1, files: {...}}")
        identity_sha = obj.get("selection_identity_sha256")
        if identity_sha is None:
            raise ValueError("duration history file: selection_identity_sha256 missing")
        if (
            type(identity_sha) is not str
            or len(identity_sha) != 64
            or any(c not in "0123456789abcdef" for c in identity_sha)
        ):
            raise ValueError("duration history file: invalid selection_identity_sha256")
        files = obj["files"]
        if not isinstance(files, dict):
            raise ValueError("duration history file: 'files' must be an object")
        costs: dict[str, float] = {}
        for file_path, seconds in files.items():
            if (
                not isinstance(file_path, str)
                or isinstance(seconds, bool)
                or not isinstance(seconds, (int, float))
                or not math.isfinite(seconds)
                or seconds < 0
            ):
                raise ValueError(f"duration history file: invalid entry for {file_path!r}")
            costs[file_path] = float(seconds)
        # Individually finite weights can still overflow in aggregate
        # (two 1e308 entries); such a history downgrades like any other
        # unusable one instead of crashing placement.
        math.fsum(costs.values())
    except (ValueError, OverflowError) as exc:
        return (
            DurationHistory(
                status="ignored",
                receipt_sha256=receipt_sha,
                ignored_reason=str(exc),
            ),
            None,
            None,
        )
    return (
        DurationHistory(status="accepted", receipt_sha256=receipt_sha, ignored_reason=None),
        costs,
        identity_sha,
    )


def _independent_duration_history(path: Path | None) -> DurationHistory:
    """Keep the submitted history receipt, never use it to price independent targets."""
    if path is None:
        return DurationHistory(status="absent", receipt_sha256=None, ignored_reason=None)
    if not path.is_file():
        raise ValueError("duration history file not found")
    return DurationHistory(
        status="ignored",
        receipt_sha256=shard_file_sha256(path),
        ignored_reason="independent timing identity is unconfirmed",
    )


def _pin_manifest() -> dict[str, dict[str, object]]:
    """Bundled sources.toml pins (seam for tests)."""
    import tomllib

    with open(SOURCES_TOML, "rb") as handle:
        loaded: dict[str, dict[str, object]] = tomllib.load(handle)
    return loaded


def _check_corpus_pins(data_dir: Path, *, facts: dict[str, tuple[int, str]] | None = None) -> None:
    """Refuse stale/foreign corpus receipts (signed mismatch states).

    Every package entry recorded in versions.json must match its
    sources.toml pin by the same metadata check fetch uses for freshness.
    For newly stamped data, compare extracted bytes using facts from
    the exact corpus digest. Mismatch or unknown identity refuses.
    A pinned package DIRECTORY present on disk without a complete
    matching receipt is unknown identity and also refuses: presence
    on disk is not proof of fetch provenance. Packages with neither
    directory nor entry were never fetched; selected families needing
    them are refused by the witness checks instead.
    """
    try:
        with (data_dir / "versions.json").open("rb") as handle:
            raw = handle.read(2 * 1024 * 1024 + 1)
        parsed = _strict_json_object(raw, "versions.json") if len(raw) <= 2 * 1024 * 1024 else None
    except (OSError, ValueError, RecursionError):
        parsed = None
    if not isinstance(parsed, dict):
        # Unreachable in the current call order (the corpus-receipt gate
        # already refused absent/error corpora); fail closed regardless.
        _planner_fail("corpus versions.json unparseable (mismatch)")
    from pkcs11_check.core.corpus_snapshot import (
        DIGEST_FIELD,
        group_payloads,
        matches_source_pin,
        payload_digest,
    )

    pins = _pin_manifest()
    payloads = group_payloads(facts or {})
    for name, entry in sorted(parsed.items()):
        if name in pins and _fetched_receipt(entry) is None:
            _planner_fail(f"corpus package {name!r} receipt identity unknown (mismatch)")
        if not isinstance(entry, dict) or not ("commit" in entry or "archive_sha256" in entry):
            continue  # non-package top-level scalar
        receipt = _fetched_receipt(entry)
        if receipt is None:
            _planner_fail(f"corpus package {name!r} receipt identity unknown (mismatch)")
        pin = pins.get(name)
        if pin is None:
            _planner_fail(f"corpus package {name!r} has no sources.toml pin (mismatch)")
        if not matches_source_pin(pin, entry):
            _planner_fail(f"corpus package {name!r} receipt does not match its pin (mismatch)")
        if DIGEST_FIELD in entry and (
            not payloads.get(name) or payload_digest(payloads[name]) != entry[DIGEST_FIELD]
        ):
            _planner_fail(f"corpus package {name!r} extracted payload mismatch")
    for name in sorted(pins):
        if (data_dir / name).is_dir() and name not in parsed:
            _planner_fail(f"corpus package {name!r} present on disk but unrecorded (mismatch)")


def inspect_plan_command(
    plan: Path = typer.Argument(..., help="Existing plan bundle directory"),
    review: Path | None = typer.Option(
        None, "--review", help="Optional plan-bound JSON annotations"
    ),
    review_above: int | None = typer.Option(
        None, "--review-above", help="Require review above this many cases per file per shard"
    ),
    warn_above_ms: int | None = typer.Option(
        None, "--warn-above-ms", help="Advisory elapsed_ms only; never alters exit code"
    ),
) -> None:
    """Verify a plan and emit JSON. Exit 1 requests review; 2 means invalid input."""
    from pkcs11_check.core.plan_shape import inspect_plan

    try:
        policy = None
        if review is not None:
            limit = 1024 * 1024
            if not review.is_file():
                raise ValueError("expected a review file")
            with review.open("rb") as stream:
                raw = stream.read(limit + 1)
            if len(raw) > limit:
                raise ValueError("review exceeds 1 MiB")
            policy = _strict_json_object(raw, "review")
        result = inspect_plan(
            load_shard_plan(plan),
            review=policy,
            review_above=review_above,
            warn_above_ms=warn_above_ms,
        )
        code = int(bool(result["review_required"]))
    except (ValueError, OSError) as exc:
        result = {"schema": 1, "status": "error", "errors": [str(exc)]}
        code = 2
    typer.echo(json.dumps(result, sort_keys=True, allow_nan=False))
    if code:
        raise typer.Exit(code=code)


def _cold_file_advisory(placement: list[list[str]]) -> str | None:
    """Compare file counts, not times. Never change the proposed placement."""
    if not placement:
        return None
    sizes = [len(files) for files in placement]
    total = sum(sizes)
    ceiling = (total + len(sizes) - 1) // len(sizes)
    peak = max(sizes)
    if peak <= ceiling:
        return None
    return (
        f"Whole-file concentration: peak_files={peak}/{total}, "
        f"equal-count ceiling={ceiling} (not a time estimate). "
        "If tagged files are cheap or unsupported, idle workers cannot take "
        "work from another fixed shard. Inspect the plan before dispatch."
    )


def _independent_planner_env(base: Mapping[str, str]) -> dict[str, str]:
    # The planner already selected its exact slot. Neither metadata nor
    # collect-only needs the ambient credential or selector settings.
    env = {
        key: value
        for key, value in base.items()
        if key.upper() not in {"P11TEST_PIN", "P11TEST_SO_PIN", "P11TEST_SLOT", "P11TEST_URI"}
    }
    env.update(PYTHONSAFEPATH="1", PYTHONDONTWRITEBYTECODE="1")
    return child_target_environment(env, inherit_scope=False)


def plan_shards_command(
    ctx: typer.Context,
    shards: int = typer.Option(..., "--shards", min=1, help="Number of shards"),
    testcases: Path | None = typer.Option(
        None, "--testcases", help="Testcases root (default: bundled suite)"
    ),
    profile_targets: list[str] | None = typer.Option(
        None,
        "--profile-target",
        help="Exact bundled read-only profile file; repeat to select multiple files.",
    ),
    match: str | None = typer.Option(None, "--match", help="Node-id name pattern (pytest -k)"),
    marker: str | None = typer.Option(None, "--marker", help="Marker expression (pytest -m)"),
    category: str | None = typer.Option(None, "--category", "-c", help="Category (pytest -k)"),
    skip_slow: bool = typer.Option(False, "--skip-slow", help="Exclude slow tests"),
    only_slow: bool = typer.Option(False, "--only-slow", help="Only slow tests"),
    ignore_disabled_tests: bool = typer.Option(
        False, "--ignore-disabled-tests", help="Do not apply the disabled baseline"
    ),
    module: Path = typer.Option(..., "--module", help="PKCS#11 module under test"),
    interface: InterfaceChoice = typer.Option(
        "auto", "--interface", "-i", help="Interface version"
    ),
    slot: int = typer.Option(0, "--slot", help="Token-present slot index"),
    # Recognize the interim spelling only to give an explicit migration hint.
    uri: str | None = typer.Option(None, "--uri", hidden=True),
    independent_workers: bool = typer.Option(
        False, "--independent-workers", help="Write a v3 plan for explicitly independent workers"
    ),
    isolation: str = typer.Option(
        "file", "--isolation", help="Bound execution isolation: auto, file, or test"
    ),
    destructive: bool = typer.Option(False, "--destructive", help="Enable destructive tests"),
    ckr_strict: bool = typer.Option(False, "--ckr-strict", help="Bind CKR-strict reference mode"),
    runtime_equivalence_sha256: str | None = typer.Option(
        None,
        "--runtime-equivalence-sha256",
        help="SHA-256 of runtime-equivalence evidence (required unless writing a v3 plan)",
    ),
    vector_layout: str | None = typer.Option(
        None,
        "--vector-layout",
        help=(
            "Declared vectors: wide (default for multiple files), stripe (compact), "
            "digital (rotate compact ranks), pair (exactly two declared files only)."
        ),
    ),
    whole_files: bool = typer.Option(
        False,
        "--whole-files",
        help="Use legacy whole-file LPT, without vector splitting or cold redistribution",
    ),
    duration_history: Path | None = typer.Option(
        None,
        "--duration-history",
        help="Identity-bound file timings for legacy plans; v3 records but does not reuse them.",
    ),
    out: Path = typer.Option(
        ..., "--out", "--output", "-o", help="Plan bundle directory to create"
    ),
) -> None:
    """Plan a sharded run: collect, admit, balance, and write the plan bundle.

    Exit 0 writes the bundle and prints plan_id/transport_id. Any admission
    or configuration refusal exits 2 and writes no plan.
    """
    try:
        if independent_workers:
            env, toml = reject_independent_target(ctx, uri, option="--independent-workers")
            for key, label in (("pin", "PIN"), ("so_pin", "SO PIN")):
                for settings, source in ((env, "the environment"), (toml, "pkcs11_check.toml")):
                    if settings.get(key) not in (None, ""):
                        raise ValueError(
                            f"Remove the global {label} from {source} before independent planning."
                        )
        elif uri is not None:
            raise ValueError(
                "plan-shards does not accept --uri. For one target use test or profile --uri; "
                "for independent targets use --independent-workers and put each URI "
                "in the worker list."
            )
        _plan_shards_inner(
            shards=shards,
            testcases=testcases,
            profile_targets=profile_targets,
            match=match,
            marker=marker,
            category=category,
            skip_slow=skip_slow,
            only_slow=only_slow,
            ignore_disabled_tests=ignore_disabled_tests,
            module=module,
            interface=interface,
            slot=slot,
            independent_workers=independent_workers,
            isolation=isolation,
            destructive=destructive,
            ckr_strict=ckr_strict,
            runtime_equivalence_sha256=runtime_equivalence_sha256,
            duration_history=duration_history,
            whole_files=whole_files,
            vector_layout=vector_layout,
            out=out,
        )
    except ShardPlanError as exc:
        _planner_fail(str(exc))
    except (ValueError, OSError) as exc:
        _planner_fail(str(exc))


def _plan_shards_inner(
    *,
    shards: int,
    testcases: Path | None,
    match: str | None,
    marker: str | None,
    category: str | None,
    skip_slow: bool,
    only_slow: bool,
    ignore_disabled_tests: bool,
    module: Path,
    interface: str,
    slot: int,
    independent_workers: bool,
    isolation: str,
    destructive: bool,
    ckr_strict: bool,
    runtime_equivalence_sha256: str | None,
    duration_history: Path | None,
    profile_targets: list[str] | None = None,
    whole_files: bool = False,
    vector_layout: str | None = None,
    out: Path,
) -> None:
    from pkcs11_check.core.vector_partition import ALGORITHM, DIGITAL, PAIR, WIDE, partition_cases

    layouts = {"stripe": ALGORITHM, "digital": DIGITAL, "pair": PAIR, "wide": WIDE}
    if vector_layout is not None and (whole_files or vector_layout not in layouts):
        _planner_fail(
            "--vector-layout requires stripe, digital, wide or pair; excludes --whole-files"
        )
    vector_algorithm = layouts[vector_layout] if vector_layout is not None else None
    if isolation not in ("auto", "file", "test"):
        _planner_fail(f"planned mode isolation must be auto, file, or test (got {isolation!r})")
    if match and category:
        _planner_fail("--match and --category are mutually exclusive")
    if conflict := slow_selection_conflict(skip_slow=skip_slow, only_slow=only_slow):
        _planner_fail(conflict)
    if independent_workers:
        from pkcs11_check.cli._independent_test import require_independent_installation

        require_independent_installation()
        slot = 0
    elif slot < 0:
        _planner_fail(f"slot must be >= 0 (got {slot})")
    # Closed pytest policy: ambient addopts/plugin injection is refused,
    # and collection children run with plugin autoload disabled (the
    # product plugin is loaded explicitly via -p), so no ambient plugin
    # can shape the bound roster invisibly (spec01 closed policy).
    for env_var in (
        "PYTEST_ADDOPTS",
        "PYTEST_PLUGINS",
        "PKCS11_CHECK_DESELECT_FILE",
        "PKCS11_CHECK_SELECTION_MANIFEST",
    ):
        if os.environ.get(env_var):
            _planner_fail(
                f"ambient {env_var} refused in planned mode; "
                "unset it so collection policy is closed"
            )
    try:
        root = (testcases or get_testcases_root()).resolve()
    except (ImportError, AttributeError) as exc:
        _planner_fail(f"cannot resolve testcases root: {exc}")
    targets = [str(root)]
    if profile_targets:
        from pkcs11_check.cli.profile_cmd import _selector
        from pkcs11_check.testcases.characterization import probe_files

        if root != get_testcases_root().resolve() or destructive or ignore_disabled_tests:
            _planner_fail(
                "Profile plans require the bundled read-only suite and the disabled baseline."
            )
        allowed = set(probe_files(root))
        files: set[Path] = set()
        for spelling in profile_targets:
            file, node = _selector(spelling, root, allowed)
            if node is not None:
                _planner_fail("--profile-target takes exact profile files, not case IDs.")
            files.add(file)
        targets = sorted(map(str, files))

    if not independent_workers and runtime_equivalence_sha256 is None:
        _planner_fail("Missing option '--runtime-equivalence-sha256'")
    runtime_sha = (
        None
        if runtime_equivalence_sha256 is None
        else _validate_runtime_sha256(runtime_equivalence_sha256)
    )
    estimated_costs: dict[str, float] | None = None
    history_identity_sha = None
    if not independent_workers:
        history, estimated_costs, history_identity_sha = _read_duration_history(duration_history)
    else:
        history = _independent_duration_history(duration_history)

    data_dir = resolve_data_dir()
    if independent_workers:
        # The closed collector will not inherit the caller's working directory.
        data_dir = data_dir.absolute()
    file_facts: dict[str, tuple[int, str]] = {}
    corpus = corpus_receipt_v1(data_dir, file_facts=file_facts)
    if corpus.state != "present" or corpus.sha256 is None:
        _planner_fail(
            f"corpus receipt not present (state={corpus.state}"
            + (f", detail={corpus.detail}" if corpus.detail else "")
            + "); planned admission requires a resolvable corpus"
        )

    _check_corpus_pins(data_dir, facts=file_facts)
    del file_facts

    if not module.is_file():
        _planner_fail(f"module not found: {module}")
    # Resolve once: a bare library name hashes against the cwd file but
    # the dynamic loader searches its own paths, so hash and probe
    # could otherwise bind different libraries.
    module = module.resolve()
    module_sha = shard_file_sha256(module) if not independent_workers else None
    initial_module = observe_client_module(module) if independent_workers else None
    if initial_module is not None and initial_module.unavailable_reason in (
        "changed_during_read",
        "not_available",
        "not_regular",
    ):
        _planner_fail("module changed during planning; refusing to bind")
    _plan_tmp = tempfile.TemporaryDirectory(prefix="pkcs11-check-plan-")
    tmp = _plan_tmp.__enter__()
    try:
        collection_cwd = None
        if independent_workers:
            collection_cwd = Path(tmp) / "collection"
            collection_cwd.mkdir(mode=0o700)
        manifest_path = Path(tmp) / "planner-manifest.json"
        # Pinned empty config: collection policy cannot be shaped by a
        # discovered ancestor ini. --rootdir (selection args) keeps the
        # intended suite root so nodeids stay in their normal form.
        pinned_ini = Path(tmp) / "pinned-pytest.ini"
        pinned_ini.write_text("[pytest]\n", encoding="utf-8")
        with public_profile_credentials() if profile_targets else nullcontext():
            if not independent_workers:
                manifest = run_preflight_subprocess(
                    module, interface=interface, slot=slot, timeout=120, output_path=manifest_path
                )
            else:
                manifest = run_preflight_subprocess(
                    module,
                    interface=interface,
                    slot=slot,
                    timeout=120,
                    output_path=manifest_path,
                    provider_environment=_independent_planner_env(os.environ),
                )
        if manifest.status != "ok":
            _planner_fail(f"planner preflight refused admission (status={manifest.status})")
        if (
            manifest.error
            or not isinstance(manifest.mechanism_info, dict)
            or any(
                not isinstance(info, dict) or "error" in info
                for info in manifest.mechanism_info.values()
            )
        ):
            _planner_fail("planner preflight reported errors; refusing before collection")
        if independent_workers and manifest.slot_index != slot:
            _planner_fail("planner preflight selected an unexpected slot ordinal")
        preflight_raw = manifest_path.read_bytes()
        capability = capability_identity_v1(manifest)

        with public_profile_credentials() if profile_targets else nullcontext():
            child_env = {
                **os.environ,
                "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1",
                # Resolve the corpus the parent hashed, never a different root.
                "PKCS11_CHECK_DATA_DIR": str(data_dir),
            }
            if independent_workers:
                child_env = _independent_planner_env(child_env)

        def collect_portable(
            targets: list[str], args: list[str]
        ) -> list[tuple[str, str, str, tuple[str, ...]]]:
            try:
                if collection_cwd is None:
                    return collect_portable_shard_items(targets, args, root=root, env=child_env)
                return collect_portable_shard_items(
                    targets, args, root=root, env=child_env, cwd=collection_cwd
                )
            except ShardPlanError as exc:
                _planner_fail(str(exc))

        def selection_args(**overrides: object) -> list[str]:
            base: dict[str, object] = {
                "match": None,
                "marker": None,
                "category": None,
                "skip_slow": False,
                "only_slow": False,
                "module": module,
                "interface": interface,
                "slot": slot,
            }
            base.update(overrides)
            built = _build_list_selection_args(**base)  # type: ignore[arg-type]
            if destructive:
                built.append("--p11-destructive")
            if profile_targets:
                built.extend(PUBLIC_PROFILE_PYTEST_ARGS)
            return append_closed_policy_args(
                built, pinned_ini=pinned_ini, root=root, manifest_path=manifest_path
            )

        # Plan-start identity snapshot: taken before ANY collection so
        # tree drift during the first passes is caught by the final
        # comparison instead of silently becoming the baseline.
        identity_early = collection_identity_v2(Path(__file__).resolve().parent.parent, root)

        # Eligible: the collectable universe BEFORE selectors (spec step 3).
        eligible_forms = collect_portable(targets, selection_args())
        eligible = tuple(sorted(p for p, _d, _c, _m in eligible_forms))

        # Selected: collectors with selectors applied (spec step 4). With no
        # selectors the eligible collect already is the selected collect.
        has_selectors = bool(match or marker or category or skip_slow or only_slow)
        if has_selectors:
            selected_forms = collect_portable(
                targets,
                selection_args(
                    match=match,
                    marker=marker,
                    category=category,
                    skip_slow=skip_slow,
                    only_slow=only_slow,
                ),
            )
            selected = tuple(sorted(p for p, _d, _c, _m in selected_forms))
            if not set(selected) <= set(eligible):
                _planner_fail(
                    "selected roster is not a subset of eligible roster (collection drift)"
                )
        else:
            selected_forms = eligible_forms
            selected = eligible

        # Resolve only the inputs consumed by the selected files. Membership
        # in a directory is not evidence that a specific corpus was used.
        selected_files = {n.partition("::")[0] for n in selected}
        missing_witnesses = missing_corpus_witnesses(
            root=root, data_dir=data_dir, selected_files=selected_files
        )
        if missing_witnesses:
            _planner_fail(
                "selected corpus families lack required corpus files: "
                + "; ".join(missing_witnesses)
            )

        # Admitted: disabled-baseline exclusions with typed reasons.
        disabled: set[str] = set()
        baseline_digest: str | None = None
        if not ignore_disabled_tests:
            disabled, _fingerprint = resolve_disabled_nodeids(
                disabled_tests_file=SelectionConfig().disabled_tests_file,
                on_auto_discover=lambda path: _err.print(
                    f"[dim]Excluding the auto-discovered disabled baseline: {path}[/dim]"
                ),
            )
            if disabled:
                baseline_digest = _disabled_content_digest(disabled)
        exclusions = admission_exclusions(
            selected_forms,
            disabled=disabled,
            destructive_enabled=destructive,
            root=root,
        )

        admitted = tuple(n for n in selected if n not in exclusions)

        by_file: dict[str, list[str]] = {}
        for nodeid in admitted:
            by_file.setdefault(nodeid.partition("::")[0], []).append(nodeid)
        affinity_groups = tuple(
            (file_path, tuple(members)) for file_path, members in sorted(by_file.items())
        )
        admitted_files = {file_path for file_path, _m in affinity_groups}
        from pkcs11_check.core.vector_dispatch import vector_declarations

        # A family with no collected parameters can produce a NOTSET
        # placeholder. It cannot grant an independent work unit, but
        # must not veto an unrelated selection either. For each file in
        # scope still validate ALL eligible siblings, even those hidden
        # by selectors, before accepting a file-wide declaration.
        declared = (
            set()
            if whole_files
            else vector_declarations(
                [row for row in eligible_forms if row[0].partition("::")[0] in selected_files]
                if has_selectors
                else eligible_forms
            )
        )
        if not whole_files and vector_declarations(selected_forms) != declared:
            _planner_fail("independent vector declaration drift in selection")
        vector_files = tuple(sorted(declared & admitted_files))
        if not vector_files and vector_algorithm is not None:
            _planner_fail("--vector-layout requires admitted vector files")

        selection = SelectionIdentity(
            match=match,
            marker=marker,
            category=category,
            skip_slow=skip_slow,
            only_slow=only_slow,
            disabled_baseline_sha256=baseline_digest,
            isolation=isolation,
            isolation_policy_sha256=isolation_policy_sha256(isolation),
            destructive=destructive,
            ckr_strict=ckr_strict,
        )
        workload_sha256 = None
        if module_sha is not None and runtime_sha is not None:
            # History identity binds to the workload (trees + selection +
            # capabilities): a history bound to a different workload is
            # ignored outright, never silently consumed under this plan.
            # Canonical JSONL framing (same as roster sidecars): portable
            # ids may contain literal newlines, so plain joining is ambiguous.
            workload_sha256 = _history_workload_sha256(
                identity_early.payload_sha256(),
                selection,
                capability.digest(),
                module_sha256=module_sha,
                corpus_sha256=corpus.sha256 or "",
                runtime_sha256=runtime_sha,
                roster_sha256=_node_digest(admitted),
            )
            if history.status == "accepted" and history_identity_sha != workload_sha256:
                history = DurationHistory(
                    status="ignored",
                    receipt_sha256=history.receipt_sha256,
                    ignored_reason="duration history identity does not match this selection",
                )
                estimated_costs = None

            # Duration history is accepted only when complete for the admitted
            # files (spec01); anything else downgrades to an ignored receipt.
            if history.status == "accepted" and estimated_costs is not None:
                if set(estimated_costs) != admitted_files:
                    history = DurationHistory(
                        status="ignored",
                        receipt_sha256=history.receipt_sha256,
                        ignored_reason=(
                            "duration history does not cover exactly the admitted files"
                        ),
                    )
                    estimated_costs = None

        guard_single_owner = not whole_files and not vector_files and history.status != "accepted"
        spread = False
        # Per-shard recomposition (spec step 6): recollect each shard's scoped
        # targets under the same selection and prove exact recomposition
        # BEFORE anything is published.
        if admitted:
            if vector_files:
                if history.status == "accepted":
                    history = DurationHistory(
                        status="ignored",
                        receipt_sha256=history.receipt_sha256,
                        ignored_reason="file history is not a vector cost model",
                    )
                    estimated_costs = None
                slots = partition_cases(by_file, vector_files, shards, algorithm=vector_algorithm)
                placement = [sorted({n.partition("::")[0] for n in group}) for group in slots]
            else:
                if shards > len(by_file):
                    _planner_fail(
                        f"shard count {shards} exceeds nonempty affinity groups "
                        f"{len(by_file)}; planned mode does not create empty shards"
                    )
                placement, _, spread = place_planned_files(
                    by_file,
                    shards,
                    duration_by_unit=estimated_costs,
                    guard_single_owner=guard_single_owner,
                )
                if history.status != "accepted":
                    advisory = _cold_file_advisory(placement)
                    if advisory is not None:
                        _err.print(advisory, soft_wrap=True)
            sel_args = selection_args(
                match=match,
                marker=marker,
                category=category,
                skip_slow=skip_slow,
                only_slow=only_slow,
            )

            def _prove_scoped(file_list: list[str]) -> None:
                shard_files = file_list
                scoped = collect_portable([str(root / f) for f in sorted(shard_files)], sel_args)
                # Scoped recollect sees the selected universe (collection does
                # not apply the disabled baseline); planned shards hold the
                # admitted subset, so exclusions leave the comparison set.
                # Safety policy is re-derived from the SCOPED markers: a
                # hook that gates a marker only for file-scoped collection
                # must fail the proof, not slip past the stale exclusion set.
                if not whole_files and vector_declarations(scoped) != declared & set(shard_files):
                    _planner_fail("independent vector declaration drift in scoped collection")
                scoped_ids = {p for p, _d, _c, _m in scoped}
                scoped_safety = {
                    portable
                    for portable, _d, _c, markers in scoped
                    if _safety_reason(markers, destructive_enabled=destructive) is not None
                }
                # Bidirectional membership, not reason equality: a
                # disabled+safety item legitimately carries the disabled
                # reason in the plan while the scoped pass derives safety.
                for portable in sorted(scoped_safety):
                    if portable not in exclusions:
                        _planner_fail(
                            "safety policy drift in scoped recollection for "
                            f"{sorted(shard_files)}: {portable} newly safety-gated"
                        )
                planned_safety = {
                    portable
                    for portable, reason in exclusions.items()
                    if reason.startswith("safety skip")
                }
                # Safety exclusions must reappear scoped (vanish = drift);
                # disabled exclusions may legitimately be deselected by a
                # scope-aware hook without affecting the admitted set.
                planned_safety_scoped = {
                    portable
                    for portable in planned_safety
                    if portable.partition("::")[0] in shard_files
                }
                if not planned_safety_scoped <= scoped_ids:
                    _planner_fail(
                        "safety-excluded node vanished from scoped recollection for "
                        f"{sorted(shard_files)}: {sorted(planned_safety_scoped - scoped_ids)}"
                    )
                for portable in sorted(planned_safety & scoped_ids):
                    if portable not in scoped_safety:
                        _planner_fail(
                            "safety policy drift in scoped recollection for "
                            f"{sorted(shard_files)}: {portable} lost its safety marker"
                        )
                scoped_set = {p for p, _d, _c, _m in scoped} - set(exclusions)
                expected = {n for f in shard_files for n in by_file.get(f, [])}
                if scoped_set != expected:
                    _planner_fail(
                        "shard recomposition mismatch for "
                        f"{sorted(shard_files)}: recollected "
                        f"{sorted(scoped_set)} != planned {sorted(expected)}"
                    )

            # Identical parent scopes need the same proof, not another
            # interpreter and a full data parse for each projection.
            scopes = dict.fromkeys(tuple(sorted(files)) for files in placement)
            for shard_files in scopes:
                if not shard_files:
                    continue
                _prove_scoped(list(shard_files))

            # Exclusion-only files never enter placement, so the shard
            # proof above never visits them: prove their scoped
            # collection too, or safety drift there escapes entirely.
            exclusion_only = sorted(selected_files - admitted_files)
            if exclusion_only:
                _prove_scoped(exclusion_only)

        # Final binding pass: corpus, module, and identity are hashed
        # AFTER every collection (including recomposition), so the bound
        # receipt describes the bytes actually consumed. Any drift from
        # the early snapshot refuses the plan instead of binding stale
        # evidence.
        corpus_final = corpus_receipt_v1(data_dir)
        if corpus_final.state != "present" or corpus_final.sha256 is None:
            _planner_fail("corpus changed during planning; refusing to bind")
        if corpus_final.sha256 != corpus.sha256:
            _planner_fail("corpus changed during planning; refusing to bind")
        corpus = corpus_final
        corpus_sha256_bound = corpus_final.sha256
        observed_module = None
        if initial_module is None:
            module_sha_final = shard_file_sha256(module)
            if module_sha_final != module_sha:
                _planner_fail(
                    "module changed during planning; refusing to bind capabilities "
                    "from a different module than the bound digest"
                )
            module_sha = module_sha_final
        else:
            final_module = observe_client_module(module)
            if final_module.unavailable_reason in (
                "changed_during_read",
                "not_available",
                "not_regular",
            ) or (
                initial_module.sha256 is not None
                and final_module.sha256 is not None
                and initial_module.sha256 != final_module.sha256
            ):
                _planner_fail("module changed during planning; refusing to bind")
            # Do not publish a late-only hash as the observation of a run we could not hash earlier.
            observed_module = initial_module if initial_module.sha256 is None else final_module
        identity = collection_identity_v2(Path(__file__).resolve().parent.parent, root)
        if identity.payload_sha256() != identity_early.payload_sha256():
            _planner_fail("package or collected-root tree changed during planning")
        plan = build_shard_plan(
            out,
            eligible=eligible,
            selected=selected,
            admitted=admitted,
            exclusions=exclusions,
            affinity_groups=affinity_groups,
            num_shards=shards,
            selection=selection,
            capability_identity=capability,
            corpus_receipt_sha256=corpus_sha256_bound,
            product_tree_sha256=identity.payload_sha256(),
            package_version=str(_package_version),
            schema=INDEPENDENT_SCHEMA if independent_workers else None,
            target_policy=TargetPolicy() if independent_workers else None,
            planner_module_observation=observed_module,
            module_sha256=module_sha,
            runtime_equivalence_sha256=runtime_sha,
            requested_interface=interface,
            slot_selector_value=int(slot) if not independent_workers else None,
            duration_history=history,
            planner_preflight_raw=preflight_raw,
            estimated_costs=estimated_costs,
            guard_single_owner=guard_single_owner,
            vector_files=vector_files,
            vector_algorithm=vector_algorithm,
        )
        console.print(f"plan_id: {plan.plan_id}")
        console.print(f"transport_id: {plan.transport_id}")
        console.print(f"plan_dir: {out}")
        if observed_module is not None and observed_module.sha256 is None:
            _err.print(
                "Planner client module digest unavailable; backend equivalence is not inferred."
            )
        if independent_workers and history.status == "ignored":
            _err.print("Duration history ignored: independent timing identity is unconfirmed.")
        if plan.vector_files:
            console.print(
                f"{plan.vector_algorithm}: {len(plan.vector_files)} declared file(s), "
                "case-count proxy; duration and applicability unknown"
            )
        else:
            status = plan.duration_history.status
            basis = "file-duration-history" if status == "accepted" else "basename-hints"
            layout = "spread-single-owner" if spread else "lpt"
            console.print(
                f"whole-files: weights={basis} history={status} layout={layout}", soft_wrap=True
            )
            if workload_sha256 is not None:
                console.print(f"selection_identity_sha256: {workload_sha256}", soft_wrap=True)
        for assignment in plan.shards:
            console.print(
                f"shard {assignment.shard_id}: ids={len(assignment.nodeids)} "
                f"files={len(assignment.files)}"
            )
        console.print(
            f"eligible={len(plan.eligible)} admitted={len(plan.admitted)} "
            f"excluded={len(plan.exclusions)} shards={len(plan.shards)}"
        )
    finally:
        _plan_tmp.__exit__(None, None, None)
