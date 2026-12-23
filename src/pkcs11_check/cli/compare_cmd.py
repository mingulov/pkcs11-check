"""pkcs11-check compare-coverage command."""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any, NoReturn

import typer
from rich.console import Console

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
    comparison = compare_mechanism_coverage_states(baseline_payload, candidate_payload)
    comparison["baseline"] = str(baseline_path)
    comparison["candidate"] = str(candidate_path)

    if output == "json":
        typer.echo(json.dumps(comparison, indent=2))
    elif output == "summary":
        _print_summary(comparison)
    else:
        console.print(f"[red]Error:[/red] Unknown output format: {output!r}")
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
) -> None:
    """Compare two pkcs11-check results.json files and report regressions."""
    from pkcs11_check.core.compare_results import (
        compare_results,
        follow_moved_files,
        project_results,
        project_side_info,
        render_json,
        render_text,
    )
    from pkcs11_check.core.moved_tests import MovedTestsError

    if output not in ("text", "json"):
        console.print(f"[red]Error:[/red] Unknown output format: {output!r}")
        raise typer.Exit(code=2)

    for path in (baseline, current):
        if not path.exists():
            if output == "json":
                _die_json(2, f"{path} not found")
            console.print(f"[red]Error:[/red] {path} not found")
            raise typer.Exit(code=2)
    try:
        # One read for each file: an input can be a pipe.
        base_data = json.loads(baseline.read_text(encoding="utf-8"))
        curr_data = json.loads(current.read_text(encoding="utf-8"))
        base_map, base_summary = project_results(base_data)
        curr_map, curr_summary = project_results(curr_data)
        comparison, base_map, curr_map = follow_moved_files(
            compare_results(base_map, base_summary, curr_map, curr_summary),
            (baseline, base_data, base_map, base_summary),
            (current, curr_data, curr_map, curr_summary),
        )
        if output == "json":
            typer.echo(
                render_json(
                    comparison,
                    base_map=base_map,
                    curr_map=curr_map,
                    base_side=project_side_info(base_data),
                    curr_side=project_side_info(curr_data),
                )
            )
        else:
            console.print(
                render_text(
                    comparison,
                    baseline_name=baseline.name,
                    current_name=current.name,
                    verbose=verbose,
                    base_side=project_side_info(base_data),
                    curr_side=project_side_info(curr_data),
                ),
                markup=False,
            )
    except json.JSONDecodeError as exc:
        if output == "json":
            _die_json(2, f"invalid results JSON: {exc}")
        console.print(f"[red]Error:[/red] invalid results JSON: {exc}")
        raise typer.Exit(code=2) from exc
    except MovedTestsError as exc:
        if output == "json":
            _die_json(2, exc)
        console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    except Exception as exc:
        # Structurally-invalid-but-parseable payloads: text mode re-raises the
        # original fault so bytes + channel + code stay identical to before;
        # JSON mode carries the adopted envelope with the preserved exit 1.
        if output == "json":
            _die_json(1, str(exc))
        raise

    if comparison.has_regressions and not no_fail:
        raise typer.Exit(code=1)


def _load_coverage_payload(path: Path) -> tuple[Path, Mapping[str, Any]]:
    coverage_path = path / "coverage.json" if path.is_dir() else path
    if not coverage_path.exists():
        console.print(f"[red]Error:[/red] coverage artifact not found: {coverage_path}")
        raise typer.Exit(code=2)
    try:
        payload = json.loads(coverage_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        console.print(f"[red]Error:[/red] invalid JSON in {coverage_path}: {exc}")
        raise typer.Exit(code=2) from exc
    if not isinstance(payload, Mapping):
        console.print(f"[red]Error:[/red] coverage artifact is not a JSON object: {coverage_path}")
        raise typer.Exit(code=2)

    embedded = payload.get("coverage")
    if isinstance(embedded, Mapping):
        return coverage_path, embedded
    if isinstance(payload.get("mechanism_coverage"), Mapping):
        return coverage_path, payload

    console.print(f"[red]Error:[/red] no mechanism_coverage found in {coverage_path}")
    raise typer.Exit(code=2)


def _print_summary(comparison: Mapping[str, Any]) -> None:
    lost_by_state = comparison.get("lost_by_state")
    if not isinstance(lost_by_state, Mapping) or not lost_by_state:
        console.print("[green]No mechanism coverage state loss[/green]")
        return

    console.print("[red]Mechanism coverage state loss detected[/red]")
    for state, names in lost_by_state.items():
        if not isinstance(names, list):
            continue
        console.print(f"  {state}: {', '.join(str(name) for name in names)}")
