"""A typer group that imports a command module only when that command is used.

Listing the commands (top-level help, completion of command names, typo
suggestions) needs names and summaries only, so those come from a table and no
command module is imported. ``tests/test_cli_startup.py`` compares every stored
summary with the command it describes.

Deferring an import must not soften its failure. See ``LazyGroup._load``.
"""

from __future__ import annotations

import importlib
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from functools import partial
from typing import TYPE_CHECKING, Any, ClassVar

import typer
from typer.core import TyperCommand, TyperGroup
from typer.main import get_command

if TYPE_CHECKING:
    # Annotations only: typer releases before the vendored click have no such module.
    from typer import _click


@dataclass(frozen=True)
class LazyCommand:
    """Where a command lives, and what the top-level listing says about it."""

    name: str
    module: str
    function: str
    summary: str
    """First paragraph of the command function's docstring."""
    epilog: str | None = None


def _never_loaded(name: str) -> None:
    """Callback of a placeholder: running one must never look like success."""
    raise RuntimeError(f"command {name!r} was listed but never loaded")


class LazyGroup(TyperGroup):
    """A group holding placeholders until a command is actually asked for."""

    lazy_commands: ClassVar[tuple[LazyCommand, ...]] = ()

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._unloaded = {spec.name: spec for spec in self.lazy_commands}
        self._listing = False
        # Under python -OO the real commands have no help text either.
        stripped = sys.flags.optimize >= 2
        placeholders = {
            spec.name: TyperCommand(
                name=spec.name,
                callback=partial(_never_loaded, spec.name),
                help=None if stripped else spec.summary,
                rich_markup_mode=self.rich_markup_mode,
            )
            for spec in self.lazy_commands
        }
        # Names are all present from the start, ahead of the directly registered
        # commands, so order and typo suggestions need no import.
        self.commands = {**placeholders, **self.commands}

    @contextmanager
    def listing(self) -> Iterator[None]:
        """Hand out placeholders instead of loading, for help and completion lists."""
        previous, self._listing = self._listing, True
        try:
            yield
        finally:
            self._listing = previous

    def get_command(self, ctx: _click.Context, cmd_name: str) -> _click.Command | None:
        spec = None if self._listing else self._unloaded.get(cmd_name)
        if spec is not None:
            self.commands[cmd_name] = self._load(spec)
            del self._unloaded[cmd_name]
        return self.commands.get(cmd_name)

    def _load(self, spec: LazyCommand) -> _click.Command:
        try:
            function = getattr(importlib.import_module(spec.module), spec.function)
            # A Typer app with one command and no callback yields that command itself.
            single = typer.Typer(
                add_completion=False,
                rich_markup_mode=self.rich_markup_mode,
                pretty_exceptions_show_locals=False,
            )
            single.command(spec.name, epilog=spec.epilog)(function)
            return get_command(single)
        except Exception as error:
            # A broken install or configuration fails as it would at startup: the
            # interpreter's own traceback and exit status 1. Raised from inside a
            # running command (``profile`` dispatches ``test``), the original
            # error could be caught there and reported as something else.
            sys.__excepthook__(type(error), error, error.__traceback__)
            raise SystemExit(1) from error

    def format_help(self, ctx: _click.Context, formatter: _click.HelpFormatter) -> None:
        with self.listing():
            super().format_help(ctx, formatter)

    def shell_complete(
        self, ctx: _click.Context, incomplete: str
    ) -> list[_click.shell_completion.CompletionItem]:
        with self.listing():
            return super().shell_complete(ctx, incomplete)
