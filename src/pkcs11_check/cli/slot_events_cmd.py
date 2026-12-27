"""pkcs11-check slot-events command - watch one token leave its slot and come back."""

from __future__ import annotations

import json
from functools import partial
from pathlib import Path
from typing import Annotated, Any

import typer
from rich.console import Console

from pkcs11_check.cli._choices import InterfaceChoice, StatusOutputChoice, absolute_path
from pkcs11_check.cli._target_options import URI_HELP, canonical_uri
from pkcs11_check.cli.info_cmd import (
    ERROR_LIMIT,
    InfoQueryError,
    _local_text,
    _progress,
    _run_isolated,
)
from pkcs11_check.core.loader import load_module
from pkcs11_check.core.slot_observation import Outcome, Report, Slot, observe
from pkcs11_check.core.target_binding import WrongSlotError, choose_slot
from pkcs11_check.core.time_factor import refused_factor
from pkcs11_check.raw.bootstrap import slot_positions

console = Console()
errors = Console(stderr=True)
#: For reading the slots before and after the watch, on a slow module too.
_SPARE_SECONDS = 120


def _watch(module: str, interface: str, slot: int, uri: str | None, seconds: int) -> Report:
    """Runs in a process of its own."""
    raw = load_module(Path(module), interface=interface).raw
    try:
        _, slot_id = choose_slot(raw, slot_positions(raw), slot, uri)
        report = observe(
            raw,
            slot_id,
            seconds,
            tell=partial(_progress, "event"),
            ready=partial(_progress, "ready"),
        )
        _progress("report", report)  # the last call may crash
        return report
    finally:
        raw.C_Finalize(None)


def _print_slots(title: str, slots: list[Slot]) -> None:
    console.print(f"{title}:")
    for each in slots:
        what = each.token or (each.refused if each.refused else "no token")
        console.print(f"  slot ID {each.slot_id}: {what}", highlight=False, soft_wrap=True)


def slot_events_command(
    module: Path = typer.Option(
        ..., "--module", "-m", callback=absolute_path, help="Path to PKCS#11 module"
    ),
    interface: InterfaceChoice = typer.Option(
        "auto", "--interface", "-i", help="Interface version"
    ),
    slot: int = typer.Option(0, "--slot", help="Slot index (0-based, NOT the provider's slot ID)"),
    uri: Annotated[str | None, typer.Option("--uri", help=URI_HELP)] = None,
    seconds: int = typer.Option(
        60, "--seconds", min=1, max=3600, help="Watch for at most this long"
    ),
    output: StatusOutputChoice = typer.Option("rich", "--output", help="rich or json"),
    ctx: typer.Context = None,  # type: ignore[assignment]  # injected by typer
) -> None:
    """Watch one token leave its slot and come back, and report what the module tells.

    Take the token out when asked, wait for the message, and put it back. No PIN is used and
    nothing is written. The exit code is 0 only if an event for this token was confirmed.
    """
    if problem := refused_factor():
        errors.print(f"[red]Error:[/red] {_local_text(problem, ERROR_LIMIT)}", soft_wrap=True)
        raise typer.Exit(code=2)
    target = canonical_uri(ctx, uri) if uri is not None else None
    reports: list[Report] = []
    if not module.exists():
        errors.print(f"[red]Error:[/red] Module not found: {_local_text(str(module), ERROR_LIMIT)}")
        raise typer.Exit(code=3)

    def show(kind: str, told: Any) -> None:
        # Not in the JSON output, which a script reads.
        if kind == "ready":
            errors.print(
                f"Watching slot ID {told.slot_id} for up to {seconds} s. "
                "Take the token out now, wait for the message, and put it back."
            )
        elif kind == "event":
            errors.print(f"{told.seconds} s: event for slot ID {told.slot_id}: {told.what}")
        elif kind == "report":
            reports.append(told)

    fault = ""
    try:
        report: Report = _run_isolated(
            _watch,
            str(module),
            interface,
            slot,
            target,
            seconds,
            timeout=seconds + _SPARE_SECONDS,
            observe=show,
        )
    except (InfoQueryError, WrongSlotError) as exc:
        fault = f"[red]Error:[/red] {_local_text(str(exc), ERROR_LIMIT)}"
        if not reports:
            errors.print(fault, soft_wrap=True)
            raise typer.Exit(code=2 if isinstance(exc, WrongSlotError) else 3) from None
        report = reports[-1]
    if output == "json":
        typer.echo(json.dumps(report.as_json(), indent=2))
    else:
        _print_slots("Slots before", report.before)
        _print_slots("Slots after", report.after)
        detail = f" ({report.detail})" if report.detail else ""
        console.print(f"Result: {report.outcome}{detail}", highlight=False, soft_wrap=True)
        if report.came_back:
            console.print(
                f"The token came back. --slot was {report.position_before} "
                f"and is {report.position_after} now."
            )
    if fault:
        errors.print(f"{fault}. This was in C_Finalize, after the result above.", soft_wrap=True)
        raise typer.Exit(code=3)
    if report.outcome is not Outcome.CONFIRMED:
        raise typer.Exit(code=1)
