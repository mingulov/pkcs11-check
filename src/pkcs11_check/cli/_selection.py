"""Pytest selection arguments shared by listing, planning and execution.

No command imports: a worker must be able to rebuild the planner's selection
without depending on either CLI implementation. Only raw markers are expanded.
"""

from __future__ import annotations

import os
import re
from collections.abc import Iterable
from pathlib import Path

from rich.console import Console
from rich.markup import escape

from pkcs11_check.config_layers import load_selection_config
from pkcs11_check.core._run_units import _absolute_nodeid
from pkcs11_check.core.disabled_baseline import (
    format_unresolved_moves,
    resolve_disabled_nodeids,
)
from pkcs11_check.core.moved_tests import shipped_moved_tests
from pkcs11_check.core.nodeids import normalize_nodeid
from pkcs11_check.core.test_selection import prepare_selection_matcher

_TESTCASES_DIR = str(Path(__file__).parent.parent / "testcases")


def _combine_marker(marker: str | None, *, skip_slow: bool, only_slow: bool) -> str | None:
    """Combine an explicit --marker expression with the --skip-slow/--only-slow flags."""
    slow_expr: str | None = None
    if only_slow:
        slow_expr = "slow"
    elif skip_slow:
        slow_expr = "not slow"
    if slow_expr is None:
        return marker
    if marker:
        return f"({marker}) and ({slow_expr})"
    return slow_expr


def _opt_arg(option: str, value: object) -> list[str]:
    """Render one option+value pair for a pytest child argv.

    Values starting with ``-`` or ``@`` ride ATTACHED (``--opt=value``,
    valid for short options too: argparse strips the ``=``) because a
    separate option-looking value either errors (``--opt`` expects one
    argument) or, for ``@``, expands as a response file. All other
    values ride separate, byte-identical to before.
    """
    text = str(value)
    if text.startswith(("-", "@")):
        return [f"{option}={text}"]
    return [option, text]


def effective_keyword(*, match: str | None, category: str | None) -> str | None:
    """An explicit match takes precedence over a category, not their union."""
    return match or category


def may_use_so_pin(targets: Iterable[str]) -> bool:
    """Whether a test file among ``targets`` names the SO PIN; no targets means every file."""
    named = re.compile("so_pin|so_session", re.IGNORECASE)
    for target in list(targets) or [_TESTCASES_DIR]:
        path = Path(target.partition("::")[0])
        for file in [path] if path.is_file() else path.rglob("test_*.py"):
            if named.search(file.read_text(encoding="utf-8", errors="replace")):
                return True
    return False


def pytest_filter_args(*, marker: str | None, match: str | None, category: str | None) -> list[str]:
    """Render a previously combined marker and the effective keyword exactly once."""
    args = _opt_arg("-m", marker) if marker else []
    keyword = effective_keyword(match=match, category=category)
    if keyword:
        args += _opt_arg("-k", keyword)
    return args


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
    return args + pytest_filter_args(marker=combined_marker, match=match, category=category)


def follow_moved_targets(targets: list[str], *, console: Console) -> list[str]:
    """Replace a path that is gone with the place its file moved to, and say so."""
    current: list[str] = []
    for target in targets:
        head = target.partition("::")[0]
        if not Path(head).exists():
            moved = shipped_moved_tests()
            # A path given from inside the tree names testcases/ only once it is absolute.
            absolute = os.path.abspath(head) + target.removeprefix(head)
            new = moved.new_nodeid(target) or moved.new_nodeid(absolute)
            if new is not None and Path(new.partition("::")[0]).is_file():
                console.print(
                    f"[yellow]Moved test file:[/yellow] {escape(target)} is now {escape(new)}",
                    soft_wrap=True,
                )
                target = new
        current.append(target)
    return current


def print_unresolved_moves(unresolved: Iterable[tuple[str, str]], *, console: Console) -> None:
    """Warn before a run or a listing that a disabled entry excludes nothing."""
    for line in format_unresolved_moves(unresolved):
        console.print(f"[yellow]Warning:[/yellow] {escape(line)}", soft_wrap=True)


def enabled_listing_pairs(
    pairs: list[tuple[str, str]], *, stderr: Console
) -> list[tuple[str, str]]:
    """Apply the baseline to the complete listing before projecting IDs or owners."""
    disabled, _ = resolve_disabled_nodeids(
        disabled_tests_file=load_selection_config().disabled_tests_file,
        on_auto_discover=lambda path: stderr.print(
            f"[dim]Excluding the auto-discovered disabled baseline: {path}[/dim]"
        ),
    )
    if not disabled:
        return pairs
    prepared: list[tuple[str, str, str, str]] = []
    item_forms: list[tuple[str, str]] = []
    for display_id, proven_file in pairs:
        display = normalize_nodeid(display_id)
        file_key = str(Path(proven_file).resolve())
        canonical = normalize_nodeid(_absolute_nodeid(file_key, display))
        prepared.append((display, canonical, file_key, display.partition("::")[2]))
        item_forms.append((display, canonical))
    matcher = prepare_selection_matcher(disabled, item_forms)
    print_unresolved_moves(matcher.unresolved_moves, console=stderr)
    return [
        (display, file_key)
        for display, canonical, file_key, tail in prepared
        if not matcher.matches((display, canonical), file_key=file_key, tail=tail)
    ]
