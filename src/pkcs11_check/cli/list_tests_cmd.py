"""pkcs11-check list-tests command - enumerate node-ids matching a selection.

Prints matching pytest node-ids one per line to stdout (pipeable into a disabled-tests
file); count and diagnostics go to stderr. Collection-only: no provider run.
``--check-moves`` and ``--preview-effects`` say something about the tests instead.
"""

from __future__ import annotations

import json
import sys
from collections import Counter
from dataclasses import replace
from pathlib import Path
from typing import Literal

import typer
from rich.console import Console
from rich.markup import escape

from pkcs11_check.cli._choices import InterfaceChoice, absolute_path, slow_selection_conflict
from pkcs11_check.cli._selection import (
    _TESTCASES_DIR,
    _build_list_selection_args,
    enabled_listing_pairs,
    follow_moved_targets,
    warn_unknown_variables,
)
from pkcs11_check.config import ConfigurationError
from pkcs11_check.config_layers import load_selection_config
from pkcs11_check.core._unit_discovery import (
    collect_pytest_nodeids_with_files,
    load_isolation_policy,
)
from pkcs11_check.core.disabled_baseline import resolve_disabled_nodeids
from pkcs11_check.core.effects import (
    effects_json,
    effects_lines,
    preview_effects,
    shipped_effects,
)
from pkcs11_check.core.expected_failures import load_policy
from pkcs11_check.core.moved_tests import shipped_moved_tests
from pkcs11_check.core.policy_moves import (
    Finding,
    check_policies,
    files_to_collect,
    id_items,
)
from pkcs11_check.core.pytest_settings import settings_for
from pkcs11_check.core.test_selection import get_testcases_root

_err = Console(stderr=True)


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
    pairs = _selected_pairs(
        targets,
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
    return sorted({display for display, _ in pairs})


def _selected_pairs(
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
    include_disabled: bool,
) -> list[tuple[str, str]]:
    """The (display id, file) pairs of the listing, also for the preview of the effects."""
    # A wrong setting refuses the listing before anything is collected, also with
    # ``include_disabled``, which never reaches the baseline that reads the settings.
    load_selection_config()
    collect_targets = follow_moved_targets(targets, console=_err) or [_TESTCASES_DIR]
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
    args += settings_for(collect_targets)
    pairs = collect_pytest_nodeids_with_files(collect_targets, args, require_parseable=True)
    if not include_disabled:
        pairs = enabled_listing_pairs(pairs, stderr=_err)
    return pairs


_DEFAULT_POLICY_FILE = Path(".pkcs11-check-isolation-policy.json")


def check_moves(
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
    expected_failures: Path | None,
    policy_file: Path | None,
) -> list[Finding]:
    """Read the saved policies and compare them with the recorded moves. Writes nothing."""
    disabled_file = load_selection_config().disabled_tests_file
    disabled, _ = resolve_disabled_nodeids(disabled_tests_file=disabled_file)
    expected = []
    if expected_failures is not None:
        expected = [case["nodeid"] for case in load_policy(expected_failures).cases.values()]
    if policy_file is not None and not policy_file.is_file():
        raise FileNotFoundError(f"isolation policy file not found: {policy_file}")
    policies = load_isolation_policy(policy_file or _DEFAULT_POLICY_FILE)
    moved = shipped_moved_tests()
    root = get_testcases_root()

    def collect(paths: list[str], *, narrowed: bool) -> list[tuple[str, str]]:
        args = _build_list_selection_args(
            match=match if narrowed else None,
            marker=marker if narrowed else None,
            category=category if narrowed else None,
            skip_slow=narrowed and skip_slow,
            only_slow=narrowed and only_slow,
            module=module,
            interface=interface,
            slot=slot,
        )
        args += settings_for(paths)
        return collect_pytest_nodeids_with_files(paths, args, require_parseable=True)

    named = files_to_collect([*expected, *disabled], moved, root)
    inventory = id_items(collect(named, narrowed=False)) if named else []
    selection = None
    if targets or match or marker or category or skip_slow or only_slow:
        paths = follow_moved_targets(targets, console=_err) or [_TESTCASES_DIR]
        selection = id_items(collect(paths, narrowed=True))
    findings = check_policies(
        expected=expected,
        disabled=disabled,
        promotions={key: policy.promoted_files for key, policy in policies.items()},
        inventory=inventory,
        selection=selection,
        moved=moved,
        root=root,
    )
    sources = {
        "expected failures": expected_failures,
        "disabled entry": disabled_file or "disabled-tests.txt of the data directory",
    }
    return [
        replace(finding, policy=f"{finding.policy} ({sources[finding.policy]})")
        if finding.policy in sources
        else finding
        for finding in findings
    ]


def _shown(text: str) -> str:
    """One line, whatever a saved file holds."""
    return text if text.isprintable() else ascii(text)


def _emit_findings(findings: list[Finding]) -> None:
    lines = []
    for finding in findings:
        lines.append(_shown(f"{finding.status}: {finding.policy}: {finding.original}"))
        if finding.current is not None:
            lines.append(_shown(f"  current: {finding.current}"))
        lines.append(_shown(f"  {finding.effect}"))
    _emit_nodeids(lines)
    counts = Counter(finding.status for finding in findings)
    summary = ", ".join(f"{count} {status}" for status, count in sorted(counts.items()))
    _err.print(f"[dim]Saved policies: {summary or 'no entry is affected'}[/dim]")


def _preview(pairs: list[tuple[str, str]], *, module: Path | None, as_json: bool) -> list[str]:
    """Write what the tests of ``pairs`` may do to the token. Returns their ids."""
    metadata = shipped_effects()
    cases = preview_effects(pairs, metadata, get_testcases_root())
    if as_json:
        lines = [json.dumps(effects_json(cases, metadata, module=module), indent=2)]
    else:
        lines = [_shown(line) for line in effects_lines(cases, metadata, module=module)]
    _emit_nodeids(lines)
    return [case.nodeid for case in cases]


def _emit_nodeids(nodeids: list[str]) -> None:
    """Write a redirected listing in the disabled-file reader's UTF-8 format."""
    if not nodeids:
        return
    listing = "\n".join(nodeids) + "\n"
    stream = sys.stdout
    sink = getattr(stream, "buffer", None)
    if sink is None or stream.isatty():
        # Respect terminal settings and text-only capture in embedding applications.
        stream.write(listing)
    else:
        # A pipe/file is data, not a localised display. Do not change global stream settings.
        stream.flush()
        sink.write(listing.encode("utf-8"))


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
        None,
        "--module",
        "-m",
        callback=absolute_path,
        help="Optional module: enumerate mechanism-driven variants too",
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
    moves: bool = typer.Option(
        False,
        "--check-moves",
        help="Instead of node-ids, list the saved policies that a moved test file affects "
        "(disabled entries, isolation promotions, expected failures). Changes no file",
    ),
    expected_failures: Path | None = typer.Option(
        None, "--expected-failures", help="With --check-moves: the reviewed list to check"
    ),
    policy_file: Path | None = typer.Option(
        None,
        "--policy-file",
        help=f"With --check-moves: isolation policy file (default: {_DEFAULT_POLICY_FILE})",
    ),
    effects: bool = typer.Option(
        False,
        "--preview-effects",
        help="Instead of node-ids, show which of the selected tests may write to the token, "
        "want further sessions or act on the whole token. Runs no test",
    ),
    output: Literal["text", "json"] | None = typer.Option(
        None, "--output", help="With --preview-effects: text (default) or json"
    ),
) -> None:
    """Enumerate pytest node-ids matching a selection, one per line to stdout.

    For building disabled-tests files without repeated live runs (issue #6). Node-ids
    are forward-slash on every platform. Diagnostics go to stderr, so
    ``list-tests --match X > disabled.txt`` yields a clean UTF-8 file.
    """
    if conflict := slow_selection_conflict(skip_slow=skip_slow, only_slow=only_slow):
        _err.print(f"[red]Error:[/red] {conflict}")
        raise typer.Exit(code=2)
    if not moves and (expected_failures or policy_file):
        _err.print("[red]Error:[/red] --expected-failures and --policy-file need --check-moves")
        raise typer.Exit(code=2)
    if effects and moves:
        _err.print("[red]Error:[/red] --preview-effects and --check-moves are mutually exclusive")
        raise typer.Exit(code=2)
    if output and not effects:
        _err.print("[red]Error:[/red] --output needs --preview-effects")
        raise typer.Exit(code=2)
    if moves:
        try:
            findings = check_moves(
                list(targets or []),
                match=match,
                marker=marker,
                category=category,
                skip_slow=skip_slow,
                only_slow=only_slow,
                module=module,
                interface=interface,
                slot=slot,
                expected_failures=expected_failures,
                policy_file=policy_file,
            )
        except (ValueError, OSError, RecursionError) as exc:
            _err.print(f"[red]Error:[/red] {escape(str(exc))}", soft_wrap=True)
            raise typer.Exit(code=2) from None
        warn_unknown_variables(_err)
        _emit_findings(findings)
        return
    try:
        if effects:
            nodeids = _preview(
                _selected_pairs(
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
                ),
                module=module,
                as_json=output == "json",
            )
        else:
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
    except ConfigurationError as exc:
        _err.print(f"[red]Error:[/red] {escape(str(exc))}", soft_wrap=True)
        raise typer.Exit(code=2) from None
    except ValueError as exc:
        _err.print(f"[red]Error:[/red] {escape(str(exc))}")
        raise typer.Exit(code=1) from exc
    except OSError as exc:
        _err.print(f"[red]Error:[/red] {escape(str(exc))}", soft_wrap=True)
        raise typer.Exit(code=2) from exc
    warn_unknown_variables(_err)
    if not effects:
        _emit_nodeids(nodeids)
    selection = match or marker or category or "all"
    _err.print(f"[dim]{len(nodeids)} node-ids matched ({selection})[/dim]")
    if not nodeids:
        _err.print(
            "[yellow]Warning:[/yellow] the selection is empty. Nothing was checked, and "
            "test ends with exit code 2 for it.",
            soft_wrap=True,
        )
