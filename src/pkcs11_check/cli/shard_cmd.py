"""pkcs11-check shard-units / merge-shards — multi-container parallel sharding.

These two commands enable PKCS#11-safe parallelism: split the test files into N
balanced shards, run each shard in its own container (its own server+token, one
serial process — never concurrent same-token access), then merge the N artifact
directories back into one combined result set. See docs/server-pool-design-*.md.
"""

from __future__ import annotations

import json
import shlex
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import typer
from rich.console import Console

from pkcs11_check.core.merge import merge_shard_dirs
from pkcs11_check.core.sharding import duration_by_unit_from_results, plan_shards
from pkcs11_check.core.test_selection import get_testcases_root

console = Console()

#: Merged-summary outcomes that fail the merge exit code. Passed, skipped,
#: xfailed, and xpassed (non-strict default) are clean; timeout and
#: crash_limited already force ``incomplete`` via run_is_incomplete, and are
#: listed explicitly so the policy does not depend on that recomputation.
_MERGE_FAILURE_OUTCOMES: tuple[str, ...] = (
    "failed",
    "error",
    "crashed",
    "timeout",
    "crash_limited",
)


def _merge_exit_code(summary: Mapping[str, Any]) -> int:
    """Public exit code for a merged summary (CI1).

    Incomplete evidence or any provider-failure outcome exits 1; a complete
    clean run -- including xfail-only -- exits 0 (the XFAIL policy is
    unchanged: expected deviations stay success).
    """
    if bool(summary.get("incomplete", False)):
        return 1
    for key in _MERGE_FAILURE_OUTCOMES:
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
) -> None:
    """Plan N balanced shards of test FILES (heavy files spread via LPT).

    With ``--format lines`` (default) prints one shard per line as a
    shlex-quoted file list consumable by a shell launcher. With ``json``
    prints ``{"shards": [[files...], ...]}``.
    """
    if shards < 1:
        console.print("[red]Error:[/red] --shards must be >= 1")
        raise typer.Exit(code=2)

    root = testcases_dir if testcases_dir is not None else _default_testcases_dir()
    units = sorted(str(p) for p in root.rglob("test_*.py"))
    if not units:
        console.print(f"[red]Error:[/red] no test_*.py files under {root}")
        raise typer.Exit(code=2)

    durations = None
    if prior_results is not None:
        if not prior_results.exists():
            console.print(f"[red]Error:[/red] --prior-results not found: {prior_results}")
            raise typer.Exit(code=2)
        durations = duration_by_unit_from_results(prior_results)

    groups = plan_shards(units, shards, duration_by_unit=durations)

    if output_format == "json":
        typer.echo(json.dumps({"shards": groups}))
    elif output_format == "lines":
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
    else:
        typer.echo("Expected --format lines or --format json", err=True)
        raise typer.Exit(code=2)


def merge_shards_command(
    shard_dirs: list[Path] = typer.Argument(
        ..., help="Shard artifact directories (each with results.json + report.jsonl)"
    ),
    output: Path = typer.Option(..., "--output", "-o", help="Combined output directory"),
) -> None:
    """Merge N shard artifact directories into one combined result set."""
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
    merged = merge_shard_dirs(shard_dirs, output)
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
