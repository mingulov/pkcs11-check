"""pkcs11-check list-tests command - enumerate node-ids matching a selection.

Prints matching pytest node-ids one per line to stdout (pipeable into a disabled-tests
file); count and diagnostics go to stderr. Collection-only: no provider run.
"""

from __future__ import annotations

from pathlib import Path

import typer
from rich.console import Console

from pkcs11_check.cli._choices import InterfaceChoice, slow_selection_conflict
from pkcs11_check.cli.test_cmd import _TESTCASES_DIR, _combine_marker, _opt_arg
from pkcs11_check.config import SelectionConfig
from pkcs11_check.core._run_units import _absolute_nodeid
from pkcs11_check.core._unit_discovery import collect_pytest_nodeids_with_files
from pkcs11_check.core.disabled_baseline import resolve_disabled_nodeids
from pkcs11_check.core.nodeids import normalize_nodeid
from pkcs11_check.core.test_selection import prepare_selection_matcher

_err = Console(stderr=True)


def _build_list_selection_args(
    *,
    match: str | None,
    marker: str | None,
    category: str | None,
    skip_slow: bool,
    only_slow: bool,
    module: Path | None,
    interface: str,
    slot: int,
) -> list[str]:
    """Build the pytest args for the collection subprocess (module trio + -m/-k selection)."""
    args: list[str] = []
    if module is not None:
        args += (
            _opt_arg("--p11-module", str(module))
            + _opt_arg("--p11-interface", interface)
            + _opt_arg("--p11-slot", slot)
        )
    combined_marker = _combine_marker(marker, skip_slow=skip_slow, only_slow=only_slow)
    if combined_marker:
        args += _opt_arg("-m", combined_marker)
    if match:
        args += _opt_arg("-k", match)
    elif category:
        args += _opt_arg("-k", category)
    return args


def enumerate_nodeids(
    targets: list[str],
    *,
    match: str | None,
    marker: str | None,
    category: str | None,
    skip_slow: bool,
    only_slow: bool,
    module: Path | None,
    interface: str,
    slot: int,
    include_disabled: bool = False,
) -> list[str]:
    """Collect node-ids matching the selection, sorted and de-duplicated.

    Empty ``targets`` defaults to the testcases dir. Raises ValueError on a pytest
    collection error (propagated from the structured collector).

    Disabled node-ids are excluded by default, so the listing matches what ``test`` would
    actually run; ``include_disabled`` keeps them (useful to audit an existing baseline).
    The baseline comes from the same four-layer config ``test`` uses, so
    ``P11TEST_DISABLED_TESTS_FILE`` and the TOML key apply here too (GH #6).
    Exclusion uses the same prepared selection decision as the isolated
    planners (exact-first plus the ``testcases/`` tail and physical-alias
    fallbacks, frozen over the full listed set), applied to each item's
    (display id, canonical id, proven file) before projecting to printable
    ids -- so a baseline entry excludes here exactly when it excludes in
    ``test`` (S44), for the same matcher inputs. The listing has no
    resume-state input, so where the planner additionally applies its
    stale resume-unit suppression the two can still differ on that
    corner alone.
    """
    collect_targets = targets or [_TESTCASES_DIR]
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
    pairs = collect_pytest_nodeids_with_files(collect_targets, args, require_parseable=True)
    if include_disabled:
        return sorted({display_id for display_id, _proven_file in pairs})
    disabled, _ = resolve_disabled_nodeids(
        disabled_tests_file=SelectionConfig().disabled_tests_file,
        on_auto_discover=lambda path: _err.print(
            f"[dim]Excluding the auto-discovered disabled baseline: {path}[/dim]"
        ),
    )
    if not disabled:
        return sorted({display_id for display_id, _proven_file in pairs})
    prepared: list[tuple[str, str, str, str]] = []
    item_forms: list[tuple[str, str]] = []
    for display_id, proven_file in pairs:
        display = normalize_nodeid(display_id)
        file_key = str(Path(proven_file).resolve())
        canonical = normalize_nodeid(_absolute_nodeid(file_key, display))
        prepared.append((display, canonical, file_key, display.partition("::")[2]))
        item_forms.append((display, canonical))
    matcher = prepare_selection_matcher(disabled, item_forms)
    return sorted(
        {
            display
            for display, canonical, file_key, tail in prepared
            if not matcher.matches((display, canonical), file_key=file_key, tail=tail)
        }
    )


def _emit_nodeids(nodeids: list[str]) -> None:
    """Write node-ids to stdout, one per line, plain (pipeable)."""
    if nodeids:
        print("\n".join(nodeids))


def list_tests_command(
    targets: list[str] = typer.Argument(  # noqa: B008
        None, help="Paths to scope collection (default: all test cases)"
    ),
    match: str | None = typer.Option(None, "--match", help="Node-id name pattern (pytest -k)"),
    marker: str | None = typer.Option(None, "--marker", help="Marker expression (pytest -m)"),
    category: str | None = typer.Option(None, "--category", "-c", help="Category (pytest -k)"),
    skip_slow: bool = typer.Option(False, "--skip-slow", help="Exclude slow tests"),
    only_slow: bool = typer.Option(False, "--only-slow", help="Only slow tests"),
    module: Path | None = typer.Option(
        None, "--module", "-m", help="Optional module: enumerate mechanism-driven variants too"
    ),
    interface: InterfaceChoice = typer.Option(
        "auto", "--interface", "-i", help="Interface version"
    ),
    slot: int = typer.Option(0, "--slot", help="Slot index"),
    include_disabled: bool = typer.Option(
        False,
        "--include-disabled",
        help="Also list node-ids the configured disabled baseline excludes",
    ),
) -> None:
    """Enumerate pytest node-ids matching a selection, one per line to stdout.

    For building disabled-tests files without repeated live runs (issue #6). Node-ids
    are forward-slash on every platform. Diagnostics go to stderr, so
    ``list-tests --match X > disabled.txt`` yields a clean file.
    """
    if conflict := slow_selection_conflict(skip_slow=skip_slow, only_slow=only_slow):
        _err.print(f"[red]Error:[/red] {conflict}")
        raise typer.Exit(code=2)
    try:
        nodeids = enumerate_nodeids(
            list(targets or []),
            match=match,
            marker=marker,
            category=category,
            skip_slow=skip_slow,
            only_slow=only_slow,
            module=module,
            interface=interface,
            slot=slot,
            include_disabled=include_disabled,
        )
    except ValueError as exc:
        _err.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=1) from exc
    except FileNotFoundError as exc:
        _err.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    _emit_nodeids(nodeids)
    selection = match or marker or category or "all"
    _err.print(f"[dim]{len(nodeids)} node-ids matched ({selection})[/dim]")
