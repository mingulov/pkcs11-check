"""The command ``pkcs11-check-report page``."""

from __future__ import annotations

import argparse
import io
import sys
from collections.abc import Sequence
from pathlib import Path

from pkcs11_check.core._file_replace import UNENCODABLE, output_problem
from pkcs11_check.report.page.compose import page, short_page
from pkcs11_check.report.page.run import NoRunError, Run, read_run


def _arguments(argv: Sequence[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="pkcs11-check-report page",
        description="Make one Markdown page from the folder of a run: the result, what changed "
        "since an earlier run, the problems by cause, the module and its token, and each "
        "mechanism. The folder has results.json and report.jsonl. A folder 'profile' in it can "
        "have the Provider Behavior Profile.",
    )
    parser.add_argument("run", type=Path, help="the folder of the run")
    parser.add_argument("--before", type=Path, metavar="FOLDER", help="the folder of an older run")
    parser.add_argument("--name", default="", help="the title (default: the file of the module)")
    parser.add_argument(
        "--before-name", default="", metavar="NAME", help="what to call the older run, as v1.2.0"
    )
    parser.add_argument("--short", action="store_true", help="about ten lines, for release notes")
    parser.add_argument("--output", type=Path, metavar="FILE", help="write to a file")
    return parser.parse_args(argv)


def _before(folder: Path | None) -> Run | None:
    """The older run. The page is still useful without it, so a damaged one is only a warning."""
    if folder is None:
        return None
    try:
        return read_run(folder)
    except NoRunError as exc:
        print(f"warning: no comparison: {exc}", file=sys.stderr)
        return None


def main(argv: Sequence[str]) -> int:
    """0: the page was made. 2: there is no run in the folder."""
    given = _arguments(argv)
    try:
        run = read_run(given.run)
    except NoRunError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    make = short_page if given.short else page
    text = make(run, _before(given.before), name=given.name, since=given.before_name)
    if given.output is None:
        if isinstance(sys.stdout, io.TextIOWrapper):  # Windows writes another encoding to a file.
            sys.stdout.reconfigure(encoding="utf-8", errors=UNENCODABLE)
        sys.stdout.write(text)
        return 0
    inputs = [
        folder / part / name
        for folder in (given.run, given.before)
        if folder is not None
        for part in ("", "profile")
        for name in ("results.json", "report.jsonl")
    ]
    if problem := output_problem([given.output], inputs):
        print(f"error: {problem}", file=sys.stderr)
        return 2
    try:
        given.output.write_text(text, encoding="utf-8", errors=UNENCODABLE)
    except OSError as exc:
        print(f"error: cannot write {given.output}: {exc.strerror}", file=sys.stderr)
        return 2
    return 0
