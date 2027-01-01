"""pkcs11-check compliance-report command."""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import typer
from rich.console import Console
from rich.markup import escape
from rich.table import Table

from pkcs11_check.cli._choices import InterfaceChoice, absolute_path
from pkcs11_check.cli.info_cmd import (
    InfoQueryCrashError,
    InfoQueryError,
    _run_isolated,
    tell_of_the_end,
)
from pkcs11_check.compliance_report import (
    collect_compliance_module_probe,
    generate_report,
    unknown_module_probe,
    validate_results_input,
)
from pkcs11_check.core.deviations import WORD

console = Console()
#: Not in the output: a script can read that.
errors = Console(stderr=True)


def compliance_report_command(
    module: Path = typer.Option(
        ..., "--module", "-m", callback=absolute_path, help="Path to PKCS#11 module"
    ),
    interface: InterfaceChoice = typer.Option(
        "auto", "--interface", "-i", help="Interface version"
    ),
    output: str = typer.Option("json", "--output", "-o", help="Output format: json|summary"),
    results: Path | None = typer.Option(None, "--results", help="JSON test results file"),
    slot: int = typer.Option(0, "--slot", "-s", min=0, help="Slot index to probe"),
) -> None:
    """Generate machine-readable PKCS#11 compliance report."""
    if output not in ("json", "summary"):
        errors.print(f"[red]Error:[/red] Unknown output format: {output!r}")
        raise typer.Exit(code=2)
    if not module.exists():
        errors.print(f"[red]Error:[/red] Module not found: {escape(str(module))}")
        raise typer.Exit(code=3)

    # An explicitly requested results file is read and shape-checked once,
    # before probing: unavailable or unreadable input is a command input
    # failure (usage exit), never silently inventory-only and never a
    # provider finding. Omitting --results stays a supported inventory run.
    # The validated payload is threaded into report generation so a
    # mid-report replacement cannot mix summary versions.
    validated_results: Mapping[str, Any] | None = None
    if results is not None:
        try:
            results_present = results.exists()
        except OSError as exc:
            errors.print(
                "[red]Error:[/red] cannot read results file " + escape(f"{results}: {exc}")
            )
            raise typer.Exit(code=2) from exc
        if not results_present:
            errors.print(f"[red]Error:[/red] Results file not found: {escape(str(results))}")
            raise typer.Exit(code=2)
        try:
            validated_results = validate_results_input(results)
        except ValueError as exc:
            errors.print(f"[red]Error:[/red] {escape(str(exc))}")
            raise typer.Exit(code=2) from exc

    # H-11: probe via info's spawn helper, like every sibling command. The
    # untrusted module is loaded only in the child; a segfault there is a
    # reported finding (exit 3), never a dead CLI process.
    faults: list[str] = []
    try:
        probe = _run_isolated(
            collect_compliance_module_probe, str(module), interface, slot, ended=faults.append
        )
    except InfoQueryCrashError as exc:
        probe = unknown_module_probe(str(exc))
    except InfoQueryError as exc:
        probe = unknown_module_probe(f"the module could not be loaded: {exc}")

    try:
        report = generate_report(
            module_path=str(module),
            module_probe=probe,
            test_results_path=results,
            slot_index=slot,
            test_results_payload=validated_results,
        )
    except ValueError as exc:
        errors.print(f"[red]Error:[/red] {escape(str(exc))}")
        raise typer.Exit(code=2) from exc

    if output == "json":
        typer.echo(json.dumps(report, indent=2))
    else:
        _print_summary(report)
    tell_of_the_end(faults)
    if error := report["mechanisms_error"]:
        # The rest of the report stands, but nobody may read it as an answer of the module.
        typer.echo(f"Error: the mechanisms are not known: {error}", err=True)
        raise typer.Exit(code=2 if probe.get("slot_missing") else 3)
    if faults:
        raise typer.Exit(code=3)


def _print_summary(report: dict[str, object]) -> None:
    """Print a rich summary of the compliance report."""
    agg: dict[str, object] = report.get("aggregate", {})  # type: ignore[assignment]

    console.print("\n[bold]PKCS#11 Compliance Report[/bold]")
    console.print(f"  Module: {escape(str(report.get('module', 'unknown')))}")
    console.print(f"  Interface: v{report.get('interface_version', '?')}")
    console.print(f"  Timestamp: {report.get('timestamp', '?')}")

    # Saved-run totals from the selected summary itself, so FAIL/XFAIL
    # stay visible without a per-function trace. Absent keys are
    # unknown, never printed as zero.
    run_summary = report.get("run_summary")
    if isinstance(run_summary, dict):
        labels = (
            ("passed", "PASS"),
            ("failed", "FAIL"),
            ("skipped", "SKIP"),
            ("xfailed", WORD.upper()),
            ("xpassed", "XPASS"),
            ("error", "ERROR"),
            ("crashed", "CRASHED"),
            ("timeout", "TIMEOUT"),
            ("crash_limited", "CRASH_LIMITED"),
        )
        parts = [f"{label} {run_summary[key]}" for key, label in labels if key in run_summary]
        total = run_summary.get("total")
        head = f"Saved run: {total} outcomes. " if total is not None else "Saved run: "
        incomplete = run_summary.get("incomplete")
        tail = ""
        if isinstance(incomplete, bool):
            tail = f" Incomplete: {'yes' if incomplete else 'no'}."
        console.print(f"  {head}{', '.join(parts)}.{tail}")

    # Mechanism summary
    mechs_sup = agg.get("mechanisms_supported", 0)
    mechs_total = agg.get("mechanisms_total", 0)
    if error := report.get("mechanisms_error"):
        console.print(f"\n[bold]Mechanisms:[/bold] unknown, {escape(str(error))}")
    else:
        console.print(f"\n[bold]Mechanisms:[/bold] {mechs_sup}/{mechs_total} supported")

    mechanisms: dict[str, str] = report.get("mechanisms", {})  # type: ignore[assignment]
    mech_table = Table(show_header=True)
    mech_table.add_column("Mechanism", style="cyan")
    mech_table.add_column("Status")
    for name, status in sorted(mechanisms.items()):
        style = "green" if status == "SUPPORTED" else "dim"
        mech_table.add_row(name, f"[{style}]{status}[/{style}]")
    if not error:
        console.print(mech_table)
    if isinstance(others := report.get("other_mechanisms"), list) and others:
        console.print(
            f"  The token has {len(others)} more that are not in this table: "
            + escape(", ".join(map(str, others)))
        )

    # Function summary
    functions: dict[str, dict[str, object]] = report.get("functions", {})  # type: ignore[assignment]
    called, tested = agg.get("functions_called"), agg.get("functions_tested")
    funcs_total = agg.get("functions_total", 0)
    gap = report.get("coverage_gap")
    more = f" or more: {escape(str(gap))}" if gap else ""
    if called is not None:
        console.print(f"\n[bold]Functions:[/bold] {called}/{funcs_total} called{more}")
    elif tested is not None:
        console.print(f"\n[bold]Functions:[/bold] {tested}/{funcs_total} tested{more}")
    elif gap:
        console.print(f"\n[bold]Functions:[/bold] unknown: {escape(str(gap))}", soft_wrap=True)
    else:
        console.print("\n[bold]Functions:[/bold] unknown without --results")
    if called and any(info.get("status") == "CALLED" for info in functions.values()):
        console.print(
            "  CALLED: what the tests found with this function is unknown. A run with "
            "--rv-trace records it.",
            soft_wrap=True,
        )
    func_table = Table(show_header=True)
    func_table.add_column("Function", style="cyan")
    func_table.add_column("Status")
    func_table.add_column("Calls", justify="right")
    func_table.add_column("Passed", justify="right")
    func_table.add_column("Failed", justify="right")
    func_table.add_column("Deviations", justify="right")
    for name, info in functions.items():
        status = str(info.get("status", "?"))
        style_map = {
            "PASS": "green",
            "FAIL": "red",
            "ERROR": "red",
            "CRASHED": "red",
            "TIMEOUT": "red",
            "XFAIL": "yellow",
            "XPASS": "yellow",
            "SKIP": "yellow",
            "UNKNOWN": "yellow",
            "NOT_TESTED": "dim",
        }
        style = style_map.get(status, "white")
        func_table.add_row(
            name,
            f"[{style}]{WORD.upper() if status == 'XFAIL' else status}[/{style}]",
            *(
                "?" if info.get(column) is None else str(info[column])
                for column in ("calls", "passed", "failed", "xfailed")
            ),
        )
    console.print(func_table)

    # CKR coverage (executed-count proxy; family reach is the legacy
    # uncapped family count and is not checks executed)
    ckr: dict[str, object] = report.get("ckr_coverage", {})  # type: ignore[assignment]
    ckr_pct = agg.get("ckr_coverage_pct", 0)
    reach_suffix = ""
    if "family_reach" in ckr:
        reach_suffix = f" (executed-count proxy; family reach {ckr.get('family_reach', 0)})"
    console.print(
        f"\n[bold]CKR Coverage:[/bold] {ckr.get('tested', 0)}"
        f"/{ckr.get('total_specs', 0)} specs"
        f" ({ckr_pct}%){reach_suffix}"
    )

    # Compliance notes
    notes: list[dict[str, str]] = report.get("compliance_notes", [])  # type: ignore[assignment]
    if notes:
        console.print(f"\n[bold]Compliance Notes:[/bold] {len(notes)}")
        for n in notes[:10]:
            console.print(f"  [{n.get('level', '?')}] {n.get('description', '')}", markup=False)
        if len(notes) > 10:
            console.print(f"  ... and {len(notes) - 10} more")
