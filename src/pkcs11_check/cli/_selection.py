"""Pytest selection arguments shared by listing, planning and execution.

No command imports: a worker must be able to rebuild the planner's selection
without depending on either CLI implementation. Only raw markers are expanded.
"""

from __future__ import annotations

import os
import re
from collections.abc import Iterable
from pathlib import Path, PurePath

from rich.console import Console
from rich.markup import escape

from pkcs11_check.config_layers import find_unknown_variables, load_selection_config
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
    """Whether a test file among ``targets`` names the SO PIN."""
    named = re.compile("so_pin|so_session", re.IGNORECASE)
    for target in targets:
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


def _shipped_path(head: str) -> str | None:
    """Where ``head`` would be in the shipped testcases, or None if it leads elsewhere."""
    relative = PurePath(head)
    if relative.parts[:1] == ("testcases",):
        relative = relative.relative_to("testcases")
    if relative.is_absolute() or relative.drive or ".." in relative.parts:
        return None
    return str(Path(_TESTCASES_DIR) / relative)


def _with_its_folder(head: str) -> str | None:
    """The path that a short name means: a test file of the suite, or an ID of a report.

    The IDs in the reports have no slash at the start.
    """
    shipped = _shipped_path(head)
    if shipped is not None and Path(shipped).exists():
        return shipped
    from_root = Path(os.path.abspath(os.sep)) / head
    return str(from_root) if head.endswith(".py") and from_root.is_file() else None


def follow_moved_targets(targets: list[str], *, console: Console) -> list[str]:
    """Complete a short name, and replace a path that is gone with the place its file moved to.

    A path that exists always counts as it is given. A move is announced.
    """
    current: list[str] = []
    for target in targets:
        head = target.partition("::")[0]
        if head and not Path(head).exists():
            rest = target.removeprefix(head)
            if (found := _with_its_folder(head)) is not None:
                current.append(found + rest)
                continue
            moved = shipped_moved_tests()
            # A path given from inside the tree names testcases/ only once it is absolute. From
            # any other folder the file is only in the shipped testcases.
            places = (head, os.path.abspath(head), _shipped_path(head))
            candidates = (moved.new_nodeid(place + rest) for place in places if place is not None)
            new = next((c for c in candidates if c and Path(c.partition("::")[0]).is_file()), None)
            if new is not None:
                console.print(
                    f"[yellow]Moved test file:[/yellow] {escape(target)} is now {escape(new)}",
                    soft_wrap=True,
                )
                target = new
        current.append(target)
    return current


def mistake_in_the_choice(
    targets: Iterable[str],
    *,
    marker: str | None,
    match: str | None,
    category: str | None,
    policy_file: Path | None,
) -> str | None:
    """What is wrong with the choice of the tests, as far as that shows without the module.

    The run finds it as well, but only after a login, and each login with a wrong PIN counts.
    """
    from _pytest.mark import expression

    from pkcs11_check.core._unit_discovery import (
        _validate_pytest_target_exists,
        load_isolation_policy,
    )

    try:
        for target in targets:
            _validate_pytest_target_exists(target)
        if policy_file is not None:
            load_isolation_policy(policy_file)
    except (OSError, ValueError) as exc:
        return str(exc)
    wrong: type[Exception] = getattr(expression, "ParseError", SyntaxError)  # by the version
    keyword = "--match" if match else "--category"
    for option, text in (
        ("--marker", marker),
        (keyword, effective_keyword(match=match, category=category)),
    ):
        try:
            if text:
                expression.Expression.compile(text)
        except wrong as exc:
            return f"{option} cannot be read: {text}: {getattr(exc, 'msg', None) or exc}"
    return None


def warn_unknown_variables(console: Console) -> None:
    """Name each ``P11TEST_`` variable that nothing reads, as ``test`` does."""
    for text in find_unknown_variables(os.environ):
        console.print(f"[yellow]Warning:[/yellow] {escape(text)}", soft_wrap=True)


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
