"""pkcs11-check compare-coverage command."""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any, NoReturn

import typer
from rich.console import Console
from rich.markup import escape

from pkcs11_check.core._json_input import read_json_object
from pkcs11_check.core.quality_audit import compare_mechanism_coverage_states

console = Console()


def compare_coverage_command(
    baseline: Path = typer.Argument(
        ...,
        help="Baseline artifact directory, coverage.json, or results.json with embedded coverage",
    ),
    candidate: Path = typer.Argument(
        ...,
        help="Candidate artifact directory, coverage.json, or results.json with embedded coverage",
    ),
    output: str = typer.Option("summary", "--output", "-o", help="Output: summary|json"),
    fail_on_loss: bool = typer.Option(
        False,
        "--fail-on-loss",
        help="Exit 1 when the candidate loses any baseline mechanism coverage state",
    ),
) -> None:
    """Compare provider-local mechanism coverage states between two artifacts."""
    baseline_path, baseline_payload = _load_coverage_payload(baseline)
    candidate_path, candidate_payload = _load_coverage_payload(candidate)
    try:
        comparison = compare_mechanism_coverage_states(baseline_payload, candidate_payload)
    except ValueError as exc:
        _input_error(f"cannot compare {baseline_path} with {candidate_path}: {exc}")
    comparison["baseline"] = str(baseline_path)
    comparison["candidate"] = str(candidate_path)

    if output == "json":
        typer.echo(json.dumps(comparison, indent=2))
    elif output == "summary":
        _print_summary(comparison)
    else:
        console.print(f"[red]Error:[/red] Unknown output format: {escape(repr(output))}")
        raise typer.Exit(code=2)

    if fail_on_loss and comparison["has_loss"]:
        raise typer.Exit(code=1)


def _die_json(code: int, detail: object) -> NoReturn:
    """Emit the adopted error envelope on stdout, then exit with `code`.

    Byte-identical to the ``output == "json"`` arm of
    ``pkcs11_check.cli.evidence_cmd._die`` (``{"status": "error", "errors":
    [...]}`` via ``typer.echo``); inlined here rather than imported so this
    module keeps its existing dependency shape (``compare_coverage_command``
    likewise inlines its format error instead of importing ``_check_output``).
    A test pins the two byte-identical for the same detail.
    """
    typer.echo(json.dumps({"status": "error", "errors": [str(detail)]}, indent=2))
    raise typer.Exit(code=code)


def compare_results_command(
    baseline: Path = typer.Argument(..., help="Baseline results.json"),
    current: Path = typer.Argument(..., help="Current results.json"),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Show per-target detail"),
    no_fail: bool = typer.Option(False, "--no-fail", help="Report but exit 0 even on regression"),
    output: str = typer.Option("text", "--output", help="Output: text|json"),
    require_complete: bool = typer.Option(
        False,
        "--require-complete",
        help="Exit 4 if nothing got worse but not every baseline test is accounted for",
    ),
) -> None:
    """Compare two pkcs11-check results.json files and report regressions."""
    from pkcs11_check.core._compare_evidence import (
        EVIDENCE_INCOMPLETE_EXIT,
        evidence_block,
        evidence_gaps,
        render_evidence,
    )
    from pkcs11_check.core.compare_results import (
        SHOWN_CASES,
        check_contract,
        compare_results,
        files_with_only_skips,
        follow_moved_files,
        project_results,
        project_side_info,
        read_results,
        render_json,
        render_text,
    )
    from pkcs11_check.core.moved_tests import MovedTestsError

    if output not in ("text", "json"):
        console.print(f"[red]Error:[/red] Unknown output format: {escape(repr(output))}")
        raise typer.Exit(code=2)

    if require_complete and no_fail:
        conflict = "--require-complete and --no-fail contradict each other; use one of them"
        if output == "json":
            _die_json(2, conflict)
        console.print(f"[red]Error:[/red] {conflict}", soft_wrap=True)
        raise typer.Exit(code=2)

    for path in (baseline, current):
        if not path.exists():
            if output == "json":
                _die_json(2, f"{path} not found")
            console.print(f"[red]Error:[/red] {escape(str(path))} not found", soft_wrap=True)
            raise typer.Exit(code=2)

    def refuse(exc: ValueError) -> NoReturn:
        if output == "json":
            _die_json(2, exc)
        console.print(f"[red]Error:[/red] {escape(str(exc))}", soft_wrap=True)
        raise typer.Exit(code=2) from exc

    try:
        # One read for each file: an input can be a pipe.
        base_data, curr_data = read_results(baseline), read_results(current)
        check_contract(((baseline, base_data), (current, curr_data)))
    except ValueError as exc:
        refuse(exc)
    try:
        base_map, base_summary = project_results(base_data)
        curr_map, curr_summary = project_results(curr_data)
        comparison, base_map, curr_map = follow_moved_files(
            compare_results(
                base_map, base_summary, curr_map, curr_summary, files_with_only_skips(base_data)
            ),
            (baseline, base_data, base_map, base_summary),
            (current, curr_data, curr_map, curr_summary),
        )
        base_side, curr_side = project_side_info(base_data), project_side_info(curr_data)
        gaps = evidence_gaps(comparison, base_side, curr_side) if require_complete else ()
        if output == "json":
            typer.echo(
                render_json(
                    comparison,
                    base_map=base_map,
                    curr_map=curr_map,
                    base_side=base_side,
                    curr_side=curr_side,
                    evidence=evidence_block(comparison, gaps) if require_complete else None,
                )
            )
        else:
            names = [path.name for path in (baseline, current)]
            if names[0] == names[1]:
                names = [str(path) for path in (baseline, current)]
            console.print(
                render_text(
                    comparison,
                    baseline_name=names[0],
                    current_name=names[1],
                    verbose=verbose,
                    base_side=base_side,
                    curr_side=curr_side,
                ),
                markup=False,
                soft_wrap=True,
            )
            if require_complete:
                console.print(
                    render_evidence(comparison, gaps, shown=None if verbose else SHOWN_CASES),
                    markup=False,
                    soft_wrap=True,
                )
    except MovedTestsError as exc:
        refuse(exc)
    except Exception as exc:
        # A fault of this command, not of its input.
        if output == "json":
            _die_json(1, str(exc))
        raise

    if comparison.has_regressions and not no_fail:
        raise typer.Exit(code=1)
    if gaps:
        raise typer.Exit(code=EVIDENCE_INCOMPLETE_EXIT)


def _input_error(reason: str) -> NoReturn:
    console.print(f"[red]Error:[/red] {escape(reason)}", soft_wrap=True)
    raise typer.Exit(code=2)


def _load_coverage_payload(path: Path) -> tuple[Path, Mapping[str, Any]]:
    coverage_path = path / "coverage.json" if path.is_dir() else path
    if not coverage_path.exists():
        _input_error(f"coverage artifact not found: {coverage_path}")
    try:
        payload = read_json_object(coverage_path)
    except ValueError as exc:
        _input_error(str(exc))

    embedded = payload.get("coverage")
    if isinstance(embedded, Mapping):
        return coverage_path, embedded
    if isinstance(payload.get("mechanism_coverage"), Mapping):
        return coverage_path, payload

    _input_error(f"no mechanism_coverage found in {coverage_path}")


def _print_summary(comparison: Mapping[str, Any]) -> None:
    gaps = comparison.get("incomplete")
    for side, gap in gaps.items() if isinstance(gaps, Mapping) else ():
        console.print(
            f"INCOMPLETE: {side} coverage: {gap}. What these processes called is not known.",
            markup=False,
            soft_wrap=True,
        )
    lost_by_state = comparison.get("lost_by_state")
    if not isinstance(lost_by_state, Mapping) or not lost_by_state:
        console.print("[green]No mechanism coverage state loss[/green]")
        return

    console.print("[red]Mechanism coverage state loss detected[/red]")
    for state, names in lost_by_state.items():
        if not isinstance(names, list):
            continue
        console.print(f"  {state}: {', '.join(str(name) for name in names)}")
