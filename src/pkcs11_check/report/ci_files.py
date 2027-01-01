"""The files of a CI report: how they are written, and how ``ci.json`` is read again."""

from __future__ import annotations

import contextlib
import json
from collections.abc import Iterator, Mapping, Sequence
from pathlib import Path
from typing import Any

from pkcs11_check.core._file_replace import write_whole_text
from pkcs11_check.core._json_input import read_json_object
from pkcs11_check.core._run_guard import run_artifact_guard
from pkcs11_check.provenance import known_run_ids

SCHEMA = "pkcs11-check/ci/1"
CI_FILE = "ci.json"
#: How a text that is not ASCII gets into ``outputs.txt``.
_ASCII = str.maketrans({"·": "-", "→": "->", "…": "...", "–": "-"})


@contextlib.contextmanager
def report_output(output: Path, inputs: Sequence[Path]) -> Iterator[Path]:
    """Reserve an empty folder for a report, apart from the files that it is made from."""
    output = output.resolve()
    for path in inputs:
        source = path.resolve()
        if output.is_relative_to(source) or source.is_relative_to(output):
            raise ValueError("the folder for the report and the older reports must be apart")
    output.parent.mkdir(parents=True, exist_ok=True)
    with run_artifact_guard(output):
        output.mkdir(exist_ok=True)
        if any(output.iterdir()):
            raise ValueError("the folder for the report must be new or empty")
        yield output


def saved_notes(folder: Path, results: Mapping[str, Any]) -> dict[str, Any]:
    """The ``ci.json`` of a saved report, or nothing if it has none of this run."""
    try:
        notes = read_json_object(folder / CI_FILE)
    except ValueError:
        return {}
    ids = known_run_ids(results.get("run_ids"))
    same = notes.get("schema") == SCHEMA and known_run_ids(notes.get("run_ids")) == ids
    return notes if same else {}


def _output(value: object) -> str:
    if isinstance(value, bool):
        return str(value).lower()
    line = " ".join(str("" if value is None else value).split()).translate(_ASCII)
    return line.encode("ascii", "replace").decode("ascii")


def write_files(
    output: Path,
    *,
    page: str,
    summary: str,
    outputs: Mapping[str, object],
    receipt: Mapping[str, Any],
) -> None:
    """Write the four files. ``ci.json`` comes last: with it, all of them are there."""
    lines = (f"{key}={_output(value)}\n" for key, value in outputs.items())
    for name, text in (
        ("page.md", page),
        ("summary.md", summary),
        ("outputs.txt", "".join(lines)),
        (CI_FILE, json.dumps(receipt, indent=2, allow_nan=False) + "\n"),
    ):
        write_whole_text(output / name, text, newline="\n")
