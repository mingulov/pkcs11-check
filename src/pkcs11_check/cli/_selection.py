"""Pytest selection arguments shared by listing, planning and execution.

No command imports: a worker must be able to rebuild the planner's selection
without depending on either CLI implementation. Only raw markers are expanded.
"""

from __future__ import annotations

from pathlib import Path

from rich.console import Console

from pkcs11_check.config import SelectionConfig
from pkcs11_check.core._run_units import _absolute_nodeid
from pkcs11_check.core.disabled_baseline import resolve_disabled_nodeids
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


def enabled_listing_pairs(
    pairs: list[tuple[str, str]], *, stderr: Console
) -> list[tuple[str, str]]:
    """Apply the baseline to the complete listing before projecting IDs or owners."""
    disabled, _ = resolve_disabled_nodeids(
        disabled_tests_file=SelectionConfig().disabled_tests_file,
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
    return [
        (display, file_key)
        for display, canonical, file_key, tail in prepared
        if not matcher.matches((display, canonical), file_key=file_key, tail=tail)
    ]
