"""`pkcs11-check crash-calls` -- name the C_* call in which each process ended."""

from __future__ import annotations

from pathlib import Path

import typer
from rich.console import Console
from rich.markup import escape

from pkcs11_check.core.crash_journal import journal_files, summarize_crash_journals

console = Console()


def _error(reason: str) -> None:
    console.print(f"[red]Error:[/red] {reason}", soft_wrap=True)


def crash_calls_command(
    journal_dir: Path = typer.Argument(
        ...,
        help="Directory of CK_RV crash journals "
        "(PKCS11_CHECK_RV_TRACE_JOURNAL_DIR from an isolated run)",
    ),
) -> None:
    """Show the C_* calls that did not return: the module crashed, hung or was killed there.

    Reads the write-ahead journals written when crash journaling is enabled
    (``PKCS11_CHECK_RV_TRACE_JOURNAL_DIR=<dir>``). The journal of a process that ended
    in a call has no return for it. It does not say whether that was a crash or a
    hang that the runner ended; the results of the run do. Exit 2: no folder, no
    journal, or a journal that cannot be read.
    """
    folder = escape(str(journal_dir))
    if not journal_dir.is_dir():
        _error(f"not a folder: {folder}")
        raise typer.Exit(code=2)
    total = len(journal_files(journal_dir))
    if not total:
        _error(
            f"no journals in {folder}. A run with --isolation auto, file or test writes them "
            "with PKCS11_CHECK_RV_TRACE_JOURNAL_DIR=<folder>, one with none does not; "
            "report.jsonl is no journal."
        )
        raise typer.Exit(code=2)
    unreadable: list[str] = []
    rows = summarize_crash_journals(journal_dir, unreadable)
    console.print(
        f"[bold]{len(rows)} of {total} journal(s) end in a call that did not return "
        f"(crash, hang or kill)[/bold] in {folder}",
        soft_wrap=True,
    )
    for r in rows:
        mech = r.get("mech")
        shown = ("mech_params", "in_len", "out_form", "out_cap", "out_len")
        extras = "".join(f" {k}={r[k]}" for k in shown if k in r)
        console.print(
            f"  [red]{r['fn']}[/red] i={r['i']} mech={mech}{extras}  "
            f"[dim]{escape(r['journal'])}[/dim]"
        )
    for problem in unreadable:
        _error(f"cannot read {escape(problem)}")
    if unreadable:
        raise typer.Exit(code=2)
