"""pkcs11-check state command - inspect isolated runner state and policy files."""

from __future__ import annotations

import json
from pathlib import Path
from typing import NoReturn

import typer
from rich.console import Console
from rich.markup import escape
from rich.table import Table

from pkcs11_check.core._json_input import read_json_object
from pkcs11_check.core._run_units import _state_summary
from pkcs11_check.core.file_runner import load_isolation_policy, load_run_state

console = Console()


def _fail(reason: str) -> NoReturn:
    console.print(f"[red]Error:[/red] {escape(reason)}", soft_wrap=True)
    raise typer.Exit(code=2)


def _render_state_file(path: Path) -> None:
    try:
        # Read once: a running run replaces the file after each unit, and every
        # number shown has to be of the same checkpoint.
        state = load_run_state(path, look_only=True)
    except (AttributeError, KeyError, TypeError, ValueError) as exc:
        _fail(f"damaged state file {path}: {type(exc).__name__}: {exc}")
    if state is None:
        _fail(f"State file not found: {path}")

    console.print(f"[bold]State File:[/bold] {escape(str(path))}")
    console.print(f"[bold]Units:[/bold] {len(state.units)}")
    console.print(f"[bold]Results:[/bold] {len(state.results)}")
    console.print(f"[bold]Fingerprint:[/bold] {state.fingerprint}")

    counts = _state_summary(state)
    del counts["total"]
    # Not a status: a unit can have one and still no verified completion.
    unverified = counts.pop("incomplete")

    summary = Table(title="Status Summary")
    summary.add_column("Status", style="cyan")
    summary.add_column("Count", justify="right")
    for status, count in sorted(counts.items()):
        summary.add_row(status, str(count))
    console.print(summary)
    console.print(f"[bold]Completion not verified:[/bold] {unverified}")

    interesting = [result for result in state.results if result.status not in {"passed", "empty"}]
    if interesting:
        details = Table(title="Interesting Units")
        details.add_column("Target", style="cyan")
        details.add_column("Status")
        details.add_column("Seconds", justify="right")
        for result in interesting:
            details.add_row(escape(result.target), result.status, f"{result.duration_s:.1f}")
        console.print(details)


def _render_policy_file(path: Path) -> None:
    try:
        policies = load_isolation_policy(path)
    except (TypeError, ValueError) as exc:
        _fail(f"damaged policy file {path}: {exc}")
    console.print(f"[bold]Policy File:[/bold] {escape(str(path))}")
    console.print(f"[bold]Backends:[/bold] {len(policies)}")

    table = Table(title="Backend Policies")
    table.add_column("Fingerprint", style="cyan")
    table.add_column("Promoted Files", justify="right")
    table.add_column("Crashing Tests", justify="right")
    for fingerprint, policy in sorted(policies.items()):
        table.add_row(
            fingerprint[:12],
            str(len(policy.promoted_files)),
            str(len(policy.crashed_tests)),
        )
    console.print(table)


def state_command(
    path: Path = typer.Argument(..., help="Path to an isolation state or policy JSON file"),
    output: str = typer.Option("rich", "--output", "-o", help="Output: rich, json"),
) -> None:
    """Inspect isolated runner state and adaptive policy files."""
    if not path.exists():
        _fail(f"File not found: {path}")
    if output not in ("rich", "json"):
        _fail(f"Unsupported output format: {output}")
    try:
        data = read_json_object(path)
    except ValueError as exc:
        _fail(str(exc))
    if output == "json":
        console.print_json(json.dumps(data))
        return
    if "results" in data and "units" in data:
        _render_state_file(path)
        return
    if "backends" in data:
        _render_policy_file(path)
        return

    _fail(f"Unrecognized file type: {path}")
